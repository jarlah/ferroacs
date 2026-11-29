//! `/api/v1` handlers. Every handler authorises against the caller's role and scopes.

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use ferroacs_model::api::{
    AuthConfig, DeviceCommand, DeviceCommandKind, NewDeviceCommand, SessionLogEntry, UnitTypeExport,
};
use ferroacs_model::device::{FileKind, PendingAction, ProvisioningMode, Quirks};
use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{
    DeviceId, FileId, FileName, GroupId, HeartbeatId, JobId, OidcSubject, ProfileId, ProfileName,
    ProviderId, SoftwareVersion, SyslogEventId, TriggerId, UnitTypeId, UnitTypeName, UserId,
    Username,
};
use ferroacs_model::job::{DeviceJobStatus, JobStatus};
use ferroacs_model::param::{ParameterPath, TypedValue};
use ferroacs_model::schema::{ParamConstraint, ParamDef, ParamFlags};
use ferroacs_storage::devices::{self, DeviceQuery};
use ferroacs_storage::events;
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::jobs_admin::{self, JobInput};
use ferroacs_storage::syslog::{
    self, HeartbeatInput, SearchFilter, SyslogEventInput, TriggerInput,
};
use ferroacs_storage::unit_types::{self, NewUnitType};
use ferroacs_storage::users::{self, Authority, OidcIdentity, Role, Scope};
use ferroacs_storage::{files, profiles};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiError, ApiResult, Auth, MAX_TOKEN_DAYS, new_password_hash};
use crate::app::AppState;
use crate::oidc::OidcConfig;
use crate::oidc::config::ScopeMapping;

type S = State<AppState>;

#[allow(clippy::unnecessary_wraps)] // lets handlers end with `ok()`
fn ok() -> ApiResult<Value> {
    Ok(Json(json!({ "ok": true })))
}

// ---- status ----------------------------------------------------------------------------

#[derive(Serialize)]
struct Status {
    version: &'static str,
    node_id: String,
    user: String,
    role: Role,
    devices: i64,
    cr_queue: i64,
    /// As this node sees them; left out without `[oidc]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    oidc_providers: Vec<ProviderStatus>,
}

#[derive(Serialize)]
struct ProviderStatus {
    id: ProviderId,
    /// `up` or `unavailable`.
    status: &'static str,
    last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    last_jwks_refresh: Option<time::OffsetDateTime>,
}

fn provider_statuses(st: &AppState) -> Vec<ProviderStatus> {
    st.oidc
        .iter()
        .flat_map(|providers| providers.status())
        .map(|(id, s)| ProviderStatus {
            id: id.clone(),
            status: if s.up { "up" } else { "unavailable" },
            last_error: s.last_error,
            last_jwks_refresh: s.last_jwks_refresh,
        })
        .collect()
}

async fn status(State(st): S, auth: Auth) -> ApiResult<Status> {
    Ok(Json(Status {
        version: env!("CARGO_PKG_VERSION"),
        node_id: st.node_id.clone(),
        user: auth.user.username.to_string(),
        role: auth.user.role,
        devices: devices::count(&st.pool, None, &GroupFilter::all()).await?,
        cr_queue: ferroacs_storage::cr_queue::pending(&st.pool).await?,
        oidc_providers: provider_statuses(&st),
    }))
}

// ---- unit types ------------------------------------------------------------------------

async fn ut_list(State(st): S, auth: Auth) -> ApiResult<Vec<unit_types::UnitType>> {
    Ok(Json(
        unit_types::list(&st.pool)
            .await?
            .into_iter()
            .filter(|u| auth.can_see(u.id))
            .collect(),
    ))
}

async fn ut_create(State(st): S, auth: Auth, Json(n): Json<NewUnitType>) -> ApiResult<Value> {
    auth.require_admin()?;
    let id = unit_types::create(&st.pool, &n).await?;
    profiles::create(&st.pool, id, &ProfileName::try_from("default")?).await?;
    Ok(Json(json!({ "id": id })))
}

async fn ut_get(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<unit_types::UnitType> {
    auth.read(UnitTypeId(id), None)?;
    Ok(Json(unit_types::get(&st.pool, UnitTypeId(id)).await?))
}

async fn ut_update(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(n): Json<NewUnitType>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(id), None)?;
    let old = unit_types::get(&st.pool, UnitTypeId(id)).await?;
    unit_types::update(&st.pool, UnitTypeId(id), &n).await?;
    if old.name != n.name {
        warn_renamed(
            &st,
            |m| m.unit_type == old.name,
            "unit type",
            old.name.as_str(),
        );
    }
    ok()
}

/// A `scope_map` names unit types and profiles, so renaming one it names breaks the entry.
fn warn_renamed(st: &AppState, refers: impl Fn(&ScopeMapping) -> bool, what: &str, old_name: &str) {
    let Some(oidc) = &st.config.oidc else { return };
    for (provider, _) in oidc.scope_mappings().filter(|(_, m)| refers(m)) {
        tracing::warn!(%provider, old_name, "renamed a {what} that a scope_map entry refers to; update the configuration");
    }
}

#[derive(Deserialize)]
struct Cascade {
    #[serde(default)]
    cascade: bool,
}

async fn ut_delete(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Query(c): Query<Cascade>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    unit_types::delete(&st.pool, UnitTypeId(id), c.cascade).await?;
    ok()
}

async fn ut_params_put(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(defs): Json<Vec<ParamDef>>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(id), None)?;
    unit_types::upsert_params(&st.pool, UnitTypeId(id), &defs).await?;
    ok()
}

async fn ut_param_delete(
    State(st): S,
    auth: Auth,
    Path((id, path)): Path<(i64, String)>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(id), None)?;
    unit_types::delete_param(&st.pool, UnitTypeId(id), &ParameterPath::try_from(path)?).await?;
    ok()
}

/// FreeACS `unittypeexport`: unit type with parameters, profiles and groups.
async fn ut_export(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<UnitTypeExport> {
    let ut = UnitTypeId(id);
    auth.read(ut, None)?;
    Ok(Json(UnitTypeExport {
        unit_type: unit_types::get(&st.pool, ut).await?,
        profiles: profiles::list(&st.pool, ut).await?,
        groups: groups::list(&st.pool, ut).await?,
    }))
}

#[derive(Deserialize)]
struct ImportQuery {
    name: Option<String>,
}

/// FreeACS `unittypeimport`: creates a unit type with its schema, quirks, profiles and groups (D-13).
async fn ut_import(
    State(st): S,
    auth: Auth,
    Query(q): Query<ImportQuery>,
    Json(bundle): Json<UnitTypeExport>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    let name = match q.name {
        Some(n) => UnitTypeName::try_from(n)?,
        None => bundle.unit_type.name.clone(),
    };
    let ut_id = unit_types::create(
        &st.pool,
        &NewUnitType {
            name,
            vendor: bundle.unit_type.vendor.clone(),
            description: bundle.unit_type.description.clone(),
            protocol: bundle.unit_type.protocol,
        },
    )
    .await?;
    let defs: Vec<ParamDef> = bundle.unit_type.schema.iter().cloned().collect();
    if !defs.is_empty() {
        unit_types::upsert_params(&st.pool, ut_id, &defs).await?;
    }
    if !bundle.unit_type.quirks.0.is_empty() || !bundle.unit_type.version_quirks.is_empty() {
        unit_types::set_quirks(
            &st.pool,
            ut_id,
            &bundle.unit_type.quirks,
            &bundle.unit_type.version_quirks,
        )
        .await?;
    }
    let mut profile_map = std::collections::HashMap::<ProfileId, ProfileId>::new();
    for p in &bundle.profiles {
        let new_pid = profiles::create(&st.pool, ut_id, &p.name).await?;
        let mut updated = p.clone();
        updated.id = new_pid;
        updated.unit_type_id = ut_id;
        // File IDs are local to the source installation.
        updated.firmware_file_id = None;
        if !updated.rules.trim().is_empty() {
            let ut = unit_types::get(&st.pool, ut_id).await?;
            ferroacs_rules::compile(&updated.rules, &ut.schema)
                .map_err(|e| ApiError::bad(format!("profile {} rules: {e}", p.name)))?;
        }
        profiles::update(&st.pool, &updated).await?;
        profile_map.insert(p.id, new_pid);
    }
    if bundle.profiles.is_empty() {
        profiles::create(&st.pool, ut_id, &ProfileName::try_from("default")?).await?;
    }
    // Import groups topologically so parents exist before children.
    let mut group_map = std::collections::HashMap::<GroupId, GroupId>::new();
    let mut pending: Vec<&groups::Group> = bundle.groups.iter().collect();
    let mut imported_groups = 0usize;
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        for g in pending {
            let ready = g.parent_id.is_none_or(|pid| group_map.contains_key(&pid));
            if !ready {
                next.push(g);
                continue;
            }
            let new_gid = groups::create(
                &st.pool,
                ut_id,
                &GroupInput {
                    name: g.name.clone(),
                    description: g.description.clone(),
                    parent_id: g.parent_id.and_then(|pid| group_map.get(&pid).copied()),
                    profile_id: g.profile_id.and_then(|pid| profile_map.get(&pid).copied()),
                    filter: g.filter.clone(),
                },
            )
            .await?;
            group_map.insert(g.id, new_gid);
            imported_groups += 1;
        }
        if next.len() == before {
            return Err(ApiError::bad(
                "group parent cycle or missing parent in import",
            ));
        }
        pending = next;
    }
    Ok(Json(json!({
        "id": ut_id,
        "params": defs.len(),
        "profiles": profile_map.len().max(1),
        "groups": imported_groups,
    })))
}

#[derive(Deserialize)]
struct QuirksBody {
    #[serde(default)]
    quirks: Quirks,
    #[serde(default)]
    version_quirks: std::collections::BTreeMap<String, Quirks>,
}

async fn ut_quirks_put(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(q): Json<QuirksBody>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(id), None)?;
    unit_types::set_quirks(&st.pool, UnitTypeId(id), &q.quirks, &q.version_quirks).await?;
    ok()
}

#[derive(Deserialize)]
struct GenerateParamsBody {
    device_id: String,
}

/// Generates unit type parameter definitions from a device's reported tree (D-04 `generate`).
async fn ut_params_generate(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(body): Json<GenerateParamsBody>,
) -> ApiResult<Value> {
    let ut_id = UnitTypeId(id);
    auth.write(ut_id, None)?;
    let dev = device_of(&st, &auth, &body.device_id, false).await?;
    if dev.summary.unit_type_id != ut_id {
        return Err(ApiError::bad("device does not belong to this unit type"));
    }
    let ut = unit_types::get(&st.pool, ut_id).await?;
    let defs: Vec<ParamDef> = dev
        .params
        .iter()
        .filter(|(path, _)| ut.schema.get(path).is_none())
        .map(|(path, e)| ParamDef {
            path: path.clone(),
            ty: e.t,
            flags: match (
                e.w == Some(true),
                crate::provisioning::is_hidden(path.name()),
            ) {
                (true, true) => "RWC".parse().unwrap_or(ParamFlags::READ_WRITE),
                (true, false) => ParamFlags::READ_WRITE,
                (false, _) => ParamFlags::READ_ONLY,
            },
            constraint: None,
        })
        .collect();
    let added = defs.len();
    if !defs.is_empty() {
        unit_types::upsert_params(&st.pool, ut_id, &defs).await?;
    }
    Ok(Json(json!({ "added": added })))
}

/// Generates an enum constraint on a parameter from values reported across devices (D-04 `generateenum`).
async fn ut_param_generate_enum(
    State(st): S,
    auth: Auth,
    Path((id, path)): Path<(i64, String)>,
) -> ApiResult<Value> {
    let ut_id = UnitTypeId(id);
    auth.write(ut_id, None)?;
    let path = ParameterPath::try_from(path)?;
    let ut = unit_types::get(&st.pool, ut_id).await?;
    let mut def = ut
        .schema
        .get(&path)
        .cloned()
        .ok_or_else(|| ApiError::bad(format!("{path} is not a parameter of this unit type")))?;
    let values = devices::distinct_param_values(&st.pool, ut_id, &path).await?;
    if values.is_empty() {
        return Err(ApiError::bad(format!(
            "no devices of unit type {id} have reported a non-empty value for {path}"
        )));
    }
    def.constraint = Some(ParamConstraint::Enum(values.clone()));
    unit_types::upsert_params(&st.pool, ut_id, &[def]).await?;
    Ok(Json(json!({ "path": path, "values": values })))
}

// ---- profiles --------------------------------------------------------------------------

async fn profile_list(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
) -> ApiResult<Vec<profiles::Profile>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(
        profiles::list(&st.pool, UnitTypeId(ut))
            .await?
            .into_iter()
            .filter(|p| auth.read(p.unit_type_id, Some(p.id)).is_ok())
            .collect(),
    ))
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn profile_create(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
    Json(b): Json<NameBody>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    let id = profiles::create(&st.pool, UnitTypeId(ut), &ProfileName::try_from(b.name)?).await?;
    Ok(Json(json!({ "id": id })))
}

async fn profile_get(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
) -> ApiResult<profiles::Profile> {
    let p = profiles::get(&st.pool, ProfileId(id)).await?;
    auth.read(p.unit_type_id, Some(p.id))?;
    Ok(Json(p))
}

async fn profile_update(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(mut p): Json<profiles::Profile>,
) -> ApiResult<Value> {
    let cur = profiles::get(&st.pool, ProfileId(id)).await?;
    auth.write(cur.unit_type_id, Some(cur.id))?;
    p.id = cur.id;
    p.unit_type_id = cur.unit_type_id;
    // Rules are type-checked before they are stored (ADR-0013).
    if !p.rules.trim().is_empty() {
        let ut = unit_types::get(&st.pool, cur.unit_type_id).await?;
        ferroacs_rules::compile(&p.rules, &ut.schema)
            .map_err(|e| ApiError::bad(format!("rules: {e}")))?;
    }
    profiles::update(&st.pool, &p).await?;
    if cur.name != p.name {
        let unit_type = unit_types::get(&st.pool, cur.unit_type_id).await?.name;
        let refers =
            |m: &ScopeMapping| m.unit_type == unit_type && m.profile.as_ref() == Some(&cur.name);
        warn_renamed(&st, refers, "profile", cur.name.as_str());
    }
    ok()
}

async fn profile_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    let cur = profiles::get(&st.pool, ProfileId(id)).await?;
    auth.write(cur.unit_type_id, None)?;
    profiles::delete(&st.pool, cur.id).await?;
    ok()
}

async fn profile_param_put(
    State(st): S,
    auth: Auth,
    Path((id, path)): Path<(i64, String)>,
    Json(v): Json<TypedValue>,
) -> ApiResult<Value> {
    let cur = profiles::get(&st.pool, ProfileId(id)).await?;
    auth.write(cur.unit_type_id, Some(cur.id))?;
    let path = ParameterPath::try_from(path)?;
    check_value(&st, cur.unit_type_id, &path, &v).await?;
    profiles::set_param(&st.pool, cur.id, &path, &v).await?;
    ok()
}

async fn profile_param_delete(
    State(st): S,
    auth: Auth,
    Path((id, path)): Path<(i64, String)>,
) -> ApiResult<Value> {
    let cur = profiles::get(&st.pool, ProfileId(id)).await?;
    auth.write(cur.unit_type_id, Some(cur.id))?;
    profiles::delete_param(&st.pool, cur.id, &ParameterPath::try_from(path)?).await?;
    ok()
}

async fn profile_devices_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    let cur = profiles::get(&st.pool, ProfileId(id)).await?;
    auth.write(cur.unit_type_id, Some(cur.id))?;
    let n = devices::delete_by_profile(&st.pool, cur.id).await?;
    Ok(Json(json!({ "deleted": n })))
}

/// Desired values must exist in the unit type, be writable, and satisfy type and constraint.
async fn check_value(
    st: &AppState,
    ut: UnitTypeId,
    path: &ParameterPath,
    v: &TypedValue,
) -> Result<(), ApiError> {
    let ut = unit_types::get(&st.pool, ut).await?;
    let def = ut
        .schema
        .get(path)
        .ok_or_else(|| ApiError::bad(format!("{path} is not a parameter of this unit type")))?;
    if !def.flags.is_writable() {
        return Err(ApiError::bad(format!("{path} is read-only")));
    }
    def.check_value(v.value())?;
    if let Some(ferroacs_model::schema::ParamConstraint::Regex(re)) = &def.constraint {
        let ok = regex_lite_match(re, v.value());
        if !ok {
            return Err(ApiError::bad(format!(
                "{:?} does not match {re}",
                v.value()
            )));
        }
    }
    Ok(())
}

fn regex_lite_match(re: &str, v: &str) -> bool {
    regex::Regex::new(&format!("^(?:{re})$")).is_ok_and(|r| r.is_match(v))
}

// ---- devices ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct DeviceListQuery {
    unit_type: Option<i64>,
    profile: Option<i64>,
    group: Option<i64>,
    search: Option<String>,
    after: Option<String>,
    limit: Option<i64>,
}

async fn device_list(
    State(st): S,
    auth: Auth,
    Query(q): Query<DeviceListQuery>,
) -> ApiResult<Vec<devices::DeviceSummary>> {
    let mut filter = GroupFilter::all();
    let mut unit_type = q.unit_type.map(UnitTypeId);
    if let Some(g) = q.group {
        let g = groups::get(&st.pool, GroupId(g)).await?;
        filter = g.effective_filter;
        unit_type = Some(g.unit_type_id);
    }
    match unit_type {
        Some(ut) => auth.read(ut, q.profile.map(ProfileId))?,
        None if auth.user.role == Role::Admin => {}
        None => return Err(ApiError::bad("unit_type is required for scoped users")),
    }
    let list = devices::list(
        &st.pool,
        &DeviceQuery {
            unit_type,
            profile: q.profile.map(ProfileId),
            filter,
            search: q.search,
            after: q.after.map(DeviceId::try_from).transpose()?,
            limit: q.limit.unwrap_or(100),
        },
    )
    .await?;
    Ok(Json(
        list.into_iter()
            .filter(|d| auth.read(d.unit_type_id, Some(d.profile_id)).is_ok())
            .collect(),
    ))
}

async fn device_create(
    State(st): S,
    auth: Auth,
    Json(d): Json<devices::NewDevice>,
) -> ApiResult<Value> {
    auth.write(d.unit_type_id, Some(d.profile_id))?;
    devices::create(&st.pool, &d).await?;
    ok()
}

async fn device_of(
    st: &AppState,
    auth: &Auth,
    id: &str,
    write: bool,
) -> Result<devices::Detail, ApiError> {
    let d = devices::detail(&st.pool, &DeviceId::try_from(id)?).await?;
    let (ut, p) = (d.summary.unit_type_id, Some(d.summary.profile_id));
    if write {
        auth.write(ut, p)?;
    } else {
        auth.read(ut, p)?;
    }
    Ok(d)
}

async fn device_get(
    State(st): S,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<devices::Detail> {
    Ok(Json(device_of(&st, &auth, &id, false).await?))
}

async fn device_delete(State(st): S, auth: Auth, Path(id): Path<String>) -> ApiResult<Value> {
    let d = device_of(&st, &auth, &id, true).await?;
    devices::delete(&st.pool, &d.summary.device_id).await?;
    ok()
}

async fn device_override_put(
    State(st): S,
    auth: Auth,
    Path((id, path)): Path<(String, String)>,
    Json(v): Json<TypedValue>,
) -> ApiResult<Value> {
    let d = device_of(&st, &auth, &id, true).await?;
    let path = ParameterPath::try_from(path)?;
    check_value(&st, d.summary.unit_type_id, &path, &v).await?;
    devices::set_override(&st.pool, &d.summary.device_id, &path, &v).await?;
    ok()
}

async fn device_override_delete(
    State(st): S,
    auth: Auth,
    Path((id, path)): Path<(String, String)>,
) -> ApiResult<Value> {
    let d = device_of(&st, &auth, &id, true).await?;
    let path = (path != "*")
        .then(|| ParameterPath::try_from(path))
        .transpose()?;
    devices::delete_override(&st.pool, &d.summary.device_id, path.as_ref()).await?;
    ok()
}

async fn device_kick(
    State(st): S,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<crate::cr::KickResult> {
    let d = device_of(&st, &auth, &id, true).await?;
    Ok(Json(crate::cr::kick(&st, &d.summary.device_id).await?))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum DeviceAction {
    Reboot,
    FactoryReset,
    Cancel,
    Mode {
        mode: ProvisioningMode,
    },
    Discover,
    Move {
        profile_id: ProfileId,
    },
    Comment {
        comment: String,
        inspection_message: Option<String>,
    },
    /// Enable (`Some(minutes)` > 0) or disable (`None` or <= 0) raw conversation logging (P-21).
    Debug {
        minutes: Option<i64>,
    },
}

/// One-shot operations (FreeACS shell `provision`, `readall`, `regular`, `moveunit`, Reset/Restart).
async fn device_action(
    State(st): S,
    auth: Auth,
    Path(id): Path<String>,
    Json(a): Json<DeviceAction>,
) -> ApiResult<Value> {
    let d = device_of(&st, &auth, &id, true).await?;
    let id = &d.summary.device_id;
    match a {
        DeviceAction::Reboot => {
            devices::set_pending_action(&st.pool, id, Some(PendingAction::Reboot)).await?;
        }
        DeviceAction::FactoryReset => {
            devices::set_pending_action(&st.pool, id, Some(PendingAction::FactoryReset)).await?;
        }
        DeviceAction::Cancel => devices::set_pending_action(&st.pool, id, None).await?,
        DeviceAction::Mode { mode } => devices::set_mode(&st.pool, id, mode, false).await?,
        DeviceAction::Discover => devices::set_mode(&st.pool, id, d.mode, true).await?,
        DeviceAction::Move { profile_id } => {
            auth.write(d.summary.unit_type_id, Some(profile_id))?;
            devices::set_profile(&st.pool, id, profile_id).await?;
        }
        DeviceAction::Comment {
            comment,
            inspection_message,
        } => {
            devices::set_comment(&st.pool, id, &comment, inspection_message.as_deref()).await?;
        }
        DeviceAction::Debug { minutes } => {
            let until = minutes
                .filter(|&m| m > 0)
                .map(|m| time::OffsetDateTime::now_utc() + time::Duration::minutes(m.min(10_080)));
            devices::set_debug_until(&st.pool, id, until).await?;
        }
    }
    ok()
}

#[derive(Deserialize, Default)]
struct LimitQuery {
    limit: Option<i64>,
}

async fn device_session_log(
    State(st): S,
    auth: Auth,
    Path(id): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Vec<SessionLogEntry>> {
    let d = device_of(&st, &auth, &id, false).await?;
    Ok(Json(
        events::session_logs(&st.pool, &d.summary.device_id, q.limit.unwrap_or(200)).await?,
    ))
}

async fn device_commands_list(
    State(st): S,
    auth: Auth,
    Path(id): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Vec<DeviceCommand>> {
    let d = device_of(&st, &auth, &id, false).await?;
    Ok(Json(
        ferroacs_storage::commands::list_for_device(
            &st.pool,
            &d.summary.device_id,
            q.limit.unwrap_or(50),
        )
        .await?,
    ))
}

async fn device_commands_create(
    State(st): S,
    auth: Auth,
    Path(id): Path<String>,
    Json(req): Json<NewDeviceCommand>,
) -> ApiResult<Value> {
    let d = device_of(&st, &auth, &id, true).await?;
    let token = matches!(req.command, DeviceCommandKind::Upload { .. })
        .then(|| uuid::Uuid::new_v4().simple().to_string());
    let cmd = ferroacs_storage::commands::create(
        &st.pool,
        &d.summary.device_id,
        &req.command,
        token.as_deref(),
        Some(auth.user.username.as_str()),
    )
    .await?;
    let kick_result = if req.kick {
        crate::cr::kick(&st, &d.summary.device_id).await.ok()
    } else {
        None
    };
    Ok(Json(json!({
        "id": cmd.id,
        "command": cmd,
        "kick": kick_result,
    })))
}

async fn command_get(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<DeviceCommand> {
    let cmd = ferroacs_storage::commands::get(&st.pool, id)
        .await?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "command not found".into()))?;
    device_of(&st, &auth, cmd.device_id.as_str(), false).await?;
    Ok(Json(cmd))
}

async fn device_syslog(
    State(st): S,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<Vec<syslog::Row>> {
    let d = device_of(&st, &auth, &id, false).await?;
    Ok(Json(
        syslog::search(
            &st.pool,
            &SearchFilter {
                device_id: Some(d.summary.device_id),
                limit: 200,
                ..SearchFilter::default()
            },
        )
        .await?,
    ))
}

// ---- groups ----------------------------------------------------------------------------

async fn group_list(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
) -> ApiResult<Vec<groups::Group>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(groups::list(&st.pool, UnitTypeId(ut)).await?))
}

async fn group_create(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
    Json(g): Json<GroupInput>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    Ok(Json(
        json!({ "id": groups::create(&st.pool, UnitTypeId(ut), &g).await? }),
    ))
}

async fn group_get(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    let g = groups::get(&st.pool, GroupId(id)).await?;
    auth.read(g.unit_type_id, None)?;
    let count = groups::count_devices(&st.pool, g.id).await?;
    Ok(Json(
        json!({ "group": g, "devices": count, "jsonpath": g.effective_filter.to_jsonpath() }),
    ))
}

async fn group_update(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(g): Json<GroupInput>,
) -> ApiResult<Value> {
    let cur = groups::get(&st.pool, GroupId(id)).await?;
    auth.write(cur.unit_type_id, None)?;
    groups::update(&st.pool, cur.id, &g).await?;
    ok()
}

async fn group_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    let cur = groups::get(&st.pool, GroupId(id)).await?;
    auth.write(cur.unit_type_id, None)?;
    groups::delete(&st.pool, cur.id).await?;
    ok()
}

// ---- jobs ------------------------------------------------------------------------------

async fn job_list(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
) -> ApiResult<Vec<jobs_admin::Job>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(jobs_admin::list(&st.pool, UnitTypeId(ut)).await?))
}

async fn job_create(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
    Json(j): Json<JobInput>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    Ok(Json(
        json!({ "id": jobs_admin::create(&st.pool, UnitTypeId(ut), &j).await? }),
    ))
}

async fn job_get(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<jobs_admin::Job> {
    let j = jobs_admin::get(&st.pool, JobId(id)).await?;
    auth.read(j.unit_type_id, None)?;
    Ok(Json(j))
}

async fn job_update(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(j): Json<JobInput>,
) -> ApiResult<Value> {
    let cur = jobs_admin::get(&st.pool, JobId(id)).await?;
    auth.write(cur.unit_type_id, None)?;
    jobs_admin::update(&st.pool, cur.id, &j).await?;
    ok()
}

async fn job_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    let cur = jobs_admin::get(&st.pool, JobId(id)).await?;
    auth.write(cur.unit_type_id, None)?;
    jobs_admin::delete(&st.pool, cur.id).await?;
    ok()
}

#[derive(Deserialize)]
struct StatusBody {
    status: JobStatus,
}

async fn job_status(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(b): Json<StatusBody>,
) -> ApiResult<Value> {
    let cur = jobs_admin::get(&st.pool, JobId(id)).await?;
    auth.write(cur.unit_type_id, None)?;
    jobs_admin::set_status(&st.pool, cur.id, b.status, None).await?;
    ok()
}

#[derive(Deserialize)]
struct JobDevicesQuery {
    status: Option<DeviceJobStatus>,
    limit: Option<i64>,
}

async fn job_devices(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Query(q): Query<JobDevicesQuery>,
) -> ApiResult<Vec<jobs_admin::JobDevice>> {
    let cur = jobs_admin::get(&st.pool, JobId(id)).await?;
    auth.read(cur.unit_type_id, None)?;
    Ok(Json(
        jobs_admin::devices(&st.pool, cur.id, q.status, q.limit.unwrap_or(1000)).await?,
    ))
}

async fn job_retry_failed(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    let cur = jobs_admin::get(&st.pool, JobId(id)).await?;
    auth.write(cur.unit_type_id, None)?;
    Ok(Json(
        json!({ "retried": jobs_admin::retry_failed(&st.pool, cur.id).await? }),
    ))
}

// ---- files -----------------------------------------------------------------------------

async fn file_list(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
) -> ApiResult<Vec<files::FileMeta>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(files::list(&st.pool, UnitTypeId(ut)).await?))
}

#[derive(Deserialize)]
struct UploadQuery {
    name: String,
    kind: FileKind,
    version: Option<String>,
    #[serde(default)]
    description: String,
    target_name: Option<String>,
}

async fn file_upload(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
    Query(q): Query<UploadQuery>,
    body: Bytes,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    let id = files::create(
        &st.pool,
        UnitTypeId(ut),
        &files::NewFile {
            name: FileName::try_from(q.name)?,
            kind: q.kind,
            version: q.version.map(SoftwareVersion::try_from).transpose()?,
            description: q.description,
            target_name: q.target_name,
            owner: Some(auth.user.username.to_string()),
        },
        &body,
    )
    .await?;
    Ok(Json(json!({ "id": id })))
}

async fn file_download(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
) -> Result<Response, ApiError> {
    let meta = files::get(&st.pool, FileId(id)).await?;
    auth.read(meta.unit_type_id, None)?;
    let bytes = files::content(&st.pool, meta.id, meta.name.as_str())
        .await?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "file".into()))?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn file_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    let meta = files::get(&st.pool, FileId(id)).await?;
    auth.write(meta.unit_type_id, None)?;
    files::delete(&st.pool, meta.id).await?;
    ok()
}

// ---- syslog, events, heartbeats, triggers ----------------------------------------------

#[derive(Deserialize, Default)]
struct SyslogQuery {
    device_id: Option<String>,
    unit_type: Option<i64>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    from: Option<time::OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    to: Option<time::OffsetDateTime>,
    max_severity: Option<i16>,
    facility: Option<i16>,
    event_no: Option<i32>,
    contains: Option<String>,
    limit: Option<i64>,
}

async fn syslog_search(
    State(st): S,
    auth: Auth,
    Query(q): Query<SyslogQuery>,
) -> ApiResult<Vec<syslog::Row>> {
    match q.unit_type {
        Some(ut) => auth.read(UnitTypeId(ut), None)?,
        None => auth.require_admin()?,
    }
    Ok(Json(
        syslog::search(
            &st.pool,
            &SearchFilter {
                device_id: q.device_id.map(DeviceId::try_from).transpose()?,
                unit_type_id: q.unit_type.map(UnitTypeId),
                from: q.from,
                to: q.to,
                max_severity: q.max_severity,
                facility: q.facility,
                event_no: q.event_no,
                contains: q.contains,
                limit: q.limit.unwrap_or(500),
            },
        )
        .await?,
    ))
}

async fn event_list(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
) -> ApiResult<Vec<syslog::SyslogEvent>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(syslog::events(&st.pool, &[ut]).await?))
}

async fn event_create(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
    Json(e): Json<SyslogEventInput>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    Ok(Json(
        json!({ "id": syslog::create_event(&st.pool, UnitTypeId(ut), &e).await? }),
    ))
}

async fn event_update(
    State(st): S,
    auth: Auth,
    Path((ut, id)): Path<(i64, i64)>,
    Json(e): Json<SyslogEventInput>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    syslog::update_event(&st.pool, SyslogEventId(id), &e).await?;
    ok()
}

async fn event_delete(
    State(st): S,
    auth: Auth,
    Path((ut, id)): Path<(i64, i64)>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    syslog::delete_event(&st.pool, SyslogEventId(id)).await?;
    ok()
}

async fn hb_list(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
) -> ApiResult<Vec<syslog::Heartbeat>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(
        syslog::heartbeats(&st.pool, Some(UnitTypeId(ut))).await?,
    ))
}

async fn hb_create(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
    Json(h): Json<HeartbeatInput>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    Ok(Json(
        json!({ "id": syslog::create_heartbeat(&st.pool, UnitTypeId(ut), &h).await? }),
    ))
}

async fn hb_delete(State(st): S, auth: Auth, Path((ut, id)): Path<(i64, i64)>) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    syslog::delete_heartbeat(&st.pool, HeartbeatId(id)).await?;
    ok()
}

async fn trigger_list(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
) -> ApiResult<Vec<syslog::Trigger>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(
        syslog::triggers(&st.pool, Some(UnitTypeId(ut))).await?,
    ))
}

async fn trigger_create(
    State(st): S,
    auth: Auth,
    Path(ut): Path<i64>,
    Json(t): Json<TriggerInput>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    Ok(Json(
        json!({ "id": syslog::create_trigger(&st.pool, UnitTypeId(ut), &t).await? }),
    ))
}

async fn trigger_delete(
    State(st): S,
    auth: Auth,
    Path((ut, id)): Path<(i64, i64)>,
) -> ApiResult<Value> {
    auth.write(UnitTypeId(ut), None)?;
    syslog::delete_trigger(&st.pool, TriggerId(id)).await?;
    ok()
}

async fn trigger_releases(
    State(st): S,
    auth: Auth,
    Path((ut, id)): Path<(i64, i64)>,
) -> ApiResult<Vec<syslog::Release>> {
    auth.read(UnitTypeId(ut), None)?;
    Ok(Json(syslog::releases(&st.pool, TriggerId(id), 200).await?))
}

// ---- users, permissions, tokens ----------------------------------------------------------

#[derive(Deserialize)]
struct UserInput {
    username: String,
    #[serde(default)]
    full_name: String,
    password: Option<String>,
    role: Role,
    /// Only on create; existing users are linked through `/users/{id}/oidc-identity`.
    oidc: Option<IdentityInput>,
}

#[derive(Deserialize)]
struct IdentityInput {
    /// Optional when exactly one provider is configured.
    provider: Option<ProviderId>,
    subject: OidcSubject,
}

/// The identity to store for `input`.
fn identity(st: &AppState, input: IdentityInput) -> Result<OidcIdentity, ApiError> {
    st.config
        .oidc
        .as_ref()
        .ok_or_else(|| ApiError::bad("OIDC is not configured"))?
        .identity(input.provider.as_ref(), input.subject)
        .map_err(|e| ApiError::bad(e.to_string()))
}

#[derive(Serialize)]
struct ListedUser {
    #[serde(flatten)]
    user: users::User,
    /// Id of the provider the user is linked to; `null` if unlinked or no longer configured.
    provider: Option<ProviderId>,
}

async fn user_list(State(st): S, auth: Auth) -> ApiResult<Vec<ListedUser>> {
    auth.require_admin()?;
    let providers = st
        .config
        .oidc
        .as_ref()
        .map(OidcConfig::provider_infos)
        .unwrap_or_default();
    Ok(Json(
        users::list_with_identities(&st.pool)
            .await?
            .into_iter()
            .map(|(user, identity)| ListedUser {
                user,
                provider: identity.and_then(|i| {
                    providers
                        .iter()
                        .find(|p| p.issuer == i.issuer)
                        .map(|p| p.id.clone())
                }),
            })
            .collect(),
    ))
}

/// With OIDC on nobody has a password to set. An empty one counts as none.
fn refuse_password(st: &AppState, password: Option<&str>) -> Result<(), ApiError> {
    if st.config.oidc.is_some() && password.is_some_and(|p| !p.is_empty()) {
        return Err(ApiError::bad("passwords are disabled; use OIDC"));
    }
    Ok(())
}

async fn user_create(State(st): S, auth: Auth, Json(u): Json<UserInput>) -> ApiResult<Value> {
    auth.require_admin()?;
    refuse_password(&st, u.password.as_deref())?;
    let identity = u.oidc.map(|i| identity(&st, i)).transpose()?;
    // With OIDC there are no passwords, and a user can be linked later. Without it, a
    // password is optional only for a user who is linked to an IdP identity.
    let hash = match u.password {
        _ if st.config.oidc.is_some() => None,
        Some(p) => Some(new_password_hash(&p)?),
        None if identity.is_some() => None,
        None => {
            return Err(ApiError::bad("password of at least 8 characters required"));
        }
    };
    let id = users::insert(
        &st.pool,
        users::NewUser {
            username: &Username::try_from(u.username)?,
            full_name: &u.full_name,
            password_hash: hash.as_deref(),
            role: u.role,
            identity: identity.as_ref(),
        },
    )
    .await?;
    Ok(Json(json!({ "id": id })))
}

async fn user_update(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(u): Json<UserInput>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    if u.oidc.is_some() {
        return Err(ApiError::bad(
            "link an existing user with PUT /api/v1/users/{id}/oidc-identity",
        ));
    }
    refuse_password(&st, u.password.as_deref())?;
    // An empty password, like a missing one, keeps the current one.
    let hash = u
        .password
        .filter(|p| !p.is_empty())
        .map(|p| new_password_hash(&p))
        .transpose()?;
    users::update(&st.pool, UserId(id), &u.full_name, u.role, hash.as_deref()).await?;
    ok()
}

async fn user_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    auth.require_admin()?;
    if auth.user.id == UserId(id) {
        return Err(ApiError::bad("you cannot delete yourself"));
    }
    users::delete(&st.pool, UserId(id)).await?;
    ok()
}

/// Links, relinks (`Some`) or unlinks a user and reports what that revoked.
async fn change_identity(
    st: &AppState,
    auth: &Auth,
    id: UserId,
    identity: Option<&OidcIdentity>,
) -> ApiResult<Value> {
    let revoked = users::set_identity(&st.pool, id, identity).await?;
    tracing::info!(
        user_id = %id,
        by = %auth.user.username,
        linked = identity.is_some(),
        sessions_revoked = revoked.sessions,
        tokens_revoked = revoked.api_tokens,
        "OIDC identity changed"
    );
    Ok(Json(json!({ "ok": true, "revoked": revoked })))
}

async fn identity_put(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(input): Json<IdentityInput>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    let identity = identity(&st, input)?;
    change_identity(&st, &auth, UserId(id), Some(&identity)).await
}

/// Also works without `[oidc]`, to clear links left from when it was configured.
async fn identity_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    auth.require_admin()?;
    change_identity(&st, &auth, UserId(id), None).await
}

async fn perm_list(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Vec<(i64, Scope)>> {
    auth.require_admin()?;
    Ok(Json(users::scopes(&st.pool, UserId(id)).await?))
}

async fn perm_add(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
    Json(s): Json<Scope>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    let managed = scope_managing_issuers(&st);
    let id = users::add_scope(&st.pool, UserId(id), s, &managed).await?;
    Ok(Json(json!({ "id": id })))
}

/// The issuers whose `scope_map` decides the scopes of their users.
fn scope_managing_issuers(st: &AppState) -> Vec<String> {
    st.config
        .oidc
        .as_ref()
        .map(OidcConfig::scope_managing_issuers)
        .unwrap_or_default()
}

async fn perm_delete(
    State(st): S,
    auth: Auth,
    Path((_, pid)): Path<(i64, i64)>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    users::delete_scope(&st.pool, pid, &scope_managing_issuers(&st)).await?;
    ok()
}

async fn user_sessions(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Vec<users::UiSession>> {
    auth.require_admin()?;
    let user = users::get(&st.pool, UserId(id)).await?;
    Ok(Json(users::sessions(&st.pool, user.id).await?))
}

async fn user_session_delete(
    State(st): S,
    auth: Auth,
    Path((id, id_hash)): Path<(i64, String)>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    end_session(&st, &auth, UserId(id), &id_hash).await
}

async fn user_sessions_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    auth.require_admin()?;
    end_sessions(&st, &auth, UserId(id)).await
}

/// The caller's own UI sessions.
async fn session_list(State(st): S, auth: Auth) -> ApiResult<Vec<users::UiSession>> {
    Ok(Json(users::sessions(&st.pool, auth.user.id).await?))
}

async fn session_delete(State(st): S, auth: Auth, Path(id_hash): Path<String>) -> ApiResult<Value> {
    end_session(&st, &auth, auth.user.id, &id_hash).await
}

async fn sessions_delete(State(st): S, auth: Auth) -> ApiResult<Value> {
    end_sessions(&st, &auth, auth.user.id).await
}

async fn end_session(st: &AppState, auth: &Auth, user: UserId, id_hash: &str) -> ApiResult<Value> {
    users::revoke_session(&st.pool, user, id_hash).await?;
    tracing::info!(user_id = %user, by = %auth.user.username, "UI session revoked");
    ok()
}

async fn end_sessions(st: &AppState, auth: &Auth, user: UserId) -> ApiResult<Value> {
    let revoked = users::revoke_sessions(&st.pool, user).await?;
    tracing::info!(user_id = %user, by = %auth.user.username, revoked, "UI sessions revoked");
    Ok(Json(json!({ "ok": true, "revoked": revoked })))
}

async fn user_tokens(
    State(st): S,
    auth: Auth,
    Path(id): Path<i64>,
) -> ApiResult<Vec<users::Token>> {
    auth.require_admin()?;
    let user = users::get(&st.pool, UserId(id)).await?;
    Ok(Json(users::tokens(&st.pool, user.id).await?))
}

async fn user_token_delete(
    State(st): S,
    auth: Auth,
    Path((id, token)): Path<(i64, i64)>,
) -> ApiResult<Value> {
    auth.require_admin()?;
    users::delete_token(&st.pool, UserId(id), token).await?;
    tracing::info!(user_id = id, by = %auth.user.username, token_id = token, "API token revoked");
    ok()
}

async fn user_tokens_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    auth.require_admin()?;
    let revoked = users::revoke_tokens(&st.pool, UserId(id)).await?;
    tracing::info!(user_id = id, by = %auth.user.username, revoked, "API tokens revoked");
    Ok(Json(json!({ "ok": true, "revoked": revoked })))
}

/// Ends every session and token of a user at once.
async fn user_revoke_access(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    auth.require_admin()?;
    let revoked = users::revoke_access(&st.pool, UserId(id)).await?;
    tracing::info!(
        user_id = id,
        by = %auth.user.username,
        sessions_revoked = revoked.sessions,
        tokens_revoked = revoked.api_tokens,
        "access revoked"
    );
    Ok(Json(json!({ "ok": true, "revoked": revoked })))
}

#[derive(Deserialize)]
struct TokenInput {
    name: String,
    #[serde(default)]
    days: Option<i64>,
}

/// Creates an API token for the caller; the secret is returned once.
///
/// With OIDC, a token does not learn of its owner's removal at the IdP, so it must expire
/// within `api_token_max_days`. A sign-in (a UI session or an IdP access token) creates none,
/// because the token would outlive it by far. Only another API token does, and the new one
/// expires no later than that token.
async fn token_create(State(st): S, auth: Auth, Json(t): Json<TokenInput>) -> ApiResult<Value> {
    if st.config.oidc.is_some() && !matches!(auth.authority, Authority::ApiToken { .. }) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "signing in does not allow creating API tokens, which would outlive the sign-in; ask an operator to run `ferroacs-server token create`".into(),
        ));
    }
    let max = st
        .config
        .oidc
        .as_ref()
        .map_or(MAX_TOKEN_DAYS, |o| o.api_token_max_days);
    let allowed = |d: i64| (1..=i64::from(max)).contains(&d);
    let missing = st.config.oidc.is_some() && t.days.is_none();
    if missing || t.days.is_some_and(|d| !allowed(d)) {
        return Err(ApiError::bad(format!("days must be between 1 and {max}")));
    }
    let secret = super::new_token_secret();
    let mut expires = t
        .days
        .map(|d| time::OffsetDateTime::now_utc() + time::Duration::days(d));
    if st.config.oidc.is_some()
        && let Authority::ApiToken { hash } = &auth.authority
        && let Some(parent) = users::token_expiry(&st.pool, hash).await?
    {
        expires = expires.map(|e| e.min(parent));
    }
    let id = users::create_token(
        &st.pool,
        auth.user.id,
        &t.name,
        &secret,
        expires,
        &auth.authority,
    )
    .await?;
    Ok(Json(json!({ "id": id, "token": secret })))
}

async fn token_list(State(st): S, auth: Auth) -> ApiResult<Vec<users::Token>> {
    Ok(Json(users::tokens(&st.pool, auth.user.id).await?))
}

async fn token_delete(State(st): S, auth: Auth, Path(id): Path<i64>) -> ApiResult<Value> {
    users::delete_token(&st.pool, auth.user.id, id).await?;
    ok()
}

#[derive(Deserialize)]
struct LoginInput {
    username: String,
    password: String,
}

/// How long a password login lasts, as a UI session or as a token.
const LOGIN_TTL: time::Duration = time::Duration::hours(12);

/// The user whose password this is. With OIDC on there are no password logins.
async fn password_user(st: &AppState, l: &LoginInput) -> Result<users::User, ApiError> {
    if st.config.oidc.is_some() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "password login is disabled; use OIDC".into(),
        ));
    }
    let invalid = || ApiError(StatusCode::UNAUTHORIZED, "invalid credentials".into());
    let (user, hash) = users::by_username(&st.pool, &l.username)
        .await?
        .ok_or_else(invalid)?;
    if !super::verify_password(&l.password, hash.as_deref()) {
        return Err(invalid());
    }
    Ok(user)
}

/// UI login: sets the session cookie (U-04).
async fn login(State(st): S, Json(l): Json<LoginInput>) -> Result<Response, ApiError> {
    let user = password_user(&st, &l).await?;
    let secret = super::new_session_secret();
    users::create_session(&st.pool, user.id, &secret, LOGIN_TTL, &Authority::Standing).await?;
    let cookie = super::set_cookie(
        super::UI_COOKIE,
        &secret,
        "/",
        LOGIN_TTL.whole_seconds(),
        st.config.secure_cookies(),
    );
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "user": user })),
    )
        .into_response())
}

#[derive(Serialize)]
struct LoginToken {
    user: users::User,
    token: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: time::OffsetDateTime,
}

/// Login for the CLI and other API clients: the password is sent once, for a token that
/// expires.
async fn login_token(State(st): S, Json(l): Json<LoginInput>) -> ApiResult<LoginToken> {
    let user = password_user(&st, &l).await?;
    let token = super::new_token_secret();
    let expires_at = time::OffsetDateTime::now_utc() + LOGIN_TTL;
    users::create_login_token(&st.pool, user.id, &token, expires_at).await?;
    Ok(Json(LoginToken {
        user,
        token,
        expires_at,
    }))
}

/// Ends the UI session, or the password login behind a bearer token.
async fn logout(State(st): S, headers: axum::http::HeaderMap) -> Result<Response, ApiError> {
    if let Some(token) = super::bearer(&headers) {
        users::delete_login_token(&st.pool, token).await?;
    }
    if let Some(s) = super::cookie_value(&headers, super::UI_COOKIE) {
        users::delete_session(&st.pool, &s).await?;
    }
    let cookie = super::set_cookie(super::UI_COOKIE, "", "/", 0, st.config.secure_cookies());
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "ok": true }))).into_response())
}

/// How to sign in. Unauthenticated: it is asked before signing in, and holds no secret.
async fn auth_config(State(st): S) -> Json<AuthConfig> {
    let oidc = st.config.oidc.as_ref();
    Json(AuthConfig {
        oidc: oidc.is_some(),
        providers: oidc.map(OidcConfig::cli_providers).unwrap_or_default(),
    })
}

async fn whoami(auth: Auth) -> ApiResult<users::User> {
    Ok(Json(auth.user))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/status", get(status))
        .route("/auth/config", get(auth_config))
        .route("/login", post(login))
        .route("/login/token", post(login_token))
        .route("/logout", post(logout))
        .route("/whoami", get(whoami))
        .route("/unit-types", get(ut_list).post(ut_create))
        .route("/unit-types/import", post(ut_import))
        .route(
            "/unit-types/{id}",
            get(ut_get).put(ut_update).delete(ut_delete),
        )
        .route("/unit-types/{id}/export", get(ut_export))
        .route("/unit-types/{id}/quirks", put(ut_quirks_put))
        .route("/unit-types/{id}/params", put(ut_params_put))
        .route("/unit-types/{id}/params/generate", post(ut_params_generate))
        .route("/unit-types/{id}/params/{path}", delete(ut_param_delete))
        .route(
            "/unit-types/{id}/params/{path}/generate-enum",
            post(ut_param_generate_enum),
        )
        .route(
            "/unit-types/{id}/profiles",
            get(profile_list).post(profile_create),
        )
        .route(
            "/unit-types/{id}/groups",
            get(group_list).post(group_create),
        )
        .route("/unit-types/{id}/jobs", get(job_list).post(job_create))
        .route(
            "/unit-types/{id}/files",
            get(file_list)
                .post(file_upload)
                .layer(DefaultBodyLimit::max(1024 * 1024 * 1024)),
        )
        .route(
            "/unit-types/{id}/syslog-events",
            get(event_list).post(event_create),
        )
        .route(
            "/unit-types/{ut}/syslog-events/{id}",
            put(event_update).delete(event_delete),
        )
        .route("/unit-types/{id}/heartbeats", get(hb_list).post(hb_create))
        .route("/unit-types/{ut}/heartbeats/{id}", delete(hb_delete))
        .route(
            "/unit-types/{id}/triggers",
            get(trigger_list).post(trigger_create),
        )
        .route("/unit-types/{ut}/triggers/{id}", delete(trigger_delete))
        .route(
            "/unit-types/{ut}/triggers/{id}/releases",
            get(trigger_releases),
        )
        .route(
            "/profiles/{id}",
            get(profile_get).put(profile_update).delete(profile_delete),
        )
        .route(
            "/profiles/{id}/params/{path}",
            put(profile_param_put).delete(profile_param_delete),
        )
        .route("/profiles/{id}/devices", delete(profile_devices_delete))
        .route(
            "/groups/{id}",
            get(group_get).put(group_update).delete(group_delete),
        )
        .route("/devices", get(device_list).post(device_create))
        .route("/devices/{id}", get(device_get).delete(device_delete))
        .route(
            "/devices/{id}/overrides/{path}",
            put(device_override_put).delete(device_override_delete),
        )
        .route("/devices/{id}/kick", post(device_kick))
        .route("/devices/{id}/action", post(device_action))
        .route("/devices/{id}/syslog", get(device_syslog))
        .route("/devices/{id}/session-log", get(device_session_log))
        .route(
            "/devices/{id}/commands",
            get(device_commands_list).post(device_commands_create),
        )
        .route("/commands/{id}", get(command_get))
        .route(
            "/jobs/{id}",
            get(job_get).put(job_update).delete(job_delete),
        )
        .route("/jobs/{id}/status", post(job_status))
        .route("/jobs/{id}/devices", get(job_devices))
        .route("/jobs/{id}/retry-failed", post(job_retry_failed))
        .route("/files/{id}", get(file_download).delete(file_delete))
        .route("/syslog", get(syslog_search))
        .route("/users", get(user_list).post(user_create))
        .route("/users/{id}", put(user_update).delete(user_delete))
        .route(
            "/users/{id}/oidc-identity",
            put(identity_put).delete(identity_delete),
        )
        .route("/users/{id}/permissions", get(perm_list).post(perm_add))
        .route("/users/{id}/permissions/{pid}", delete(perm_delete))
        .route(
            "/users/{id}/sessions",
            get(user_sessions).delete(user_sessions_delete),
        )
        .route(
            "/users/{id}/sessions/{id_hash}",
            delete(user_session_delete),
        )
        .route(
            "/users/{id}/tokens",
            get(user_tokens).delete(user_tokens_delete),
        )
        .route("/users/{id}/tokens/{token}", delete(user_token_delete))
        .route("/users/{id}/revoke-access", post(user_revoke_access))
        .route("/sessions", get(session_list).delete(sessions_delete))
        .route("/sessions/{id_hash}", delete(session_delete))
        .route("/tokens", get(token_list).post(token_create))
        .route("/tokens/{id}", delete(token_delete))
}
