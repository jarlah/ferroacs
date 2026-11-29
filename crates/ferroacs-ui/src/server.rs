//! Server functions (`/ui-fn/*`). Each one authenticates the caller from the session cookie and
//! applies the same [`Principal`](ferroacs_model::api::Principal) checks as the REST API.

use ferroacs_model::api::{
    Count, DashboardStats, Detail, DeviceCommand, DeviceSummary, FileMeta, Group, Heartbeat, Job,
    JobDevice, Profile, Release, Row, SeriesPoint, SyslogEvent, Token, Trigger, UiSession,
    UnitType, User,
};
use leptos::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "ssr")]
#[derive(Clone)]
pub struct Ctx {
    pub pool: sqlx::PgPool,
    /// Add `Secure` to session cookies (served over HTTPS).
    pub secure_cookies: bool,
    /// Configured OIDC providers, in file order; empty without `[oidc]`.
    pub providers: std::sync::Arc<[ferroacs_model::api::ProviderInfo]>,
    /// Set when OIDC is on: people sign in through a provider, and there are no passwords.
    pub oidc: Option<std::sync::Arc<dyn Oidc>>,
}

/// What the UI asks of the server's OIDC providers.
#[cfg(feature = "ssr")]
pub trait Oidc: Send + Sync {
    /// The providers offered for UI login, in file order.
    fn login_providers(&self) -> Vec<LoginProvider>;
    /// Where to send the browser to end the session at the IdP, if its provider offers that.
    fn logout_url(
        &self,
        issuer: String,
        id_token: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>;
}

/// An OIDC provider as the sign-in page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginProvider {
    pub id: String,
    pub display_name: String,
    /// Whether the server can currently reach it.
    pub available: bool,
}

#[cfg(feature = "ssr")]
mod ssr {
    use ferroacs_model::api::Principal;
    use ferroacs_storage::users;
    use leptos::prelude::*;

    pub const COOKIE: &str = "ferroacs_ui";

    pub fn err(e: impl std::fmt::Display) -> ServerFnError {
        ServerFnError::new(e.to_string())
    }

    pub async fn session() -> Result<Option<String>, ServerFnError> {
        let headers: axum::http::HeaderMap = leptos_axum::extract().await?;
        Ok(headers
            .get_all(axum::http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .find_map(|kv| {
                kv.trim()
                    .strip_prefix(&format!("{COOKIE}="))
                    .map(str::to_owned)
            }))
    }

    /// The pool and the logged-in principal, or an "unauthenticated" error.
    pub async fn auth() -> Result<(sqlx::PgPool, Principal), ServerFnError> {
        auth_session().await.map(|(pool, p, _)| (pool, p))
    }

    /// [`auth`], with the hash that names the caller's session.
    pub async fn auth_session() -> Result<(sqlx::PgPool, Principal, String), ServerFnError> {
        // Context is read before the first await: it is gone afterwards during server
        // rendering.
        let ctx = expect_context::<super::Ctx>();
        let (pool, idp_only) = (ctx.pool, ctx.oidc.is_some());
        let secret = session()
            .await?
            .ok_or_else(|| ServerFnError::new("unauthenticated"))?;
        let id = users::user_for_session(&pool, &secret, idp_only)
            .await
            .map_err(err)?
            .ok_or_else(|| ServerFnError::new("unauthenticated"))?;
        let user = users::get(&pool, id).await.map_err(err)?;
        let p = users::principal(&pool, user).await.map_err(err)?;
        Ok((pool, p, users::sha256_hex(&secret)))
    }

    pub fn deny() -> ServerFnError {
        ServerFnError::new("not permitted")
    }
}

#[cfg(feature = "ssr")]
use ssr::{auth, auth_session, deny, err};

const P: &str = "/ui-fn";

#[server(prefix = "/ui-fn")]
pub async fn whoami() -> Result<Option<User>, ServerFnError> {
    match auth().await {
        Ok((_, p)) => Ok(Some(p.user)),
        Err(_) => Ok(None),
    }
}

/// How people sign in: `None` for username and password, else through one of these OIDC
/// providers.
#[server(prefix = "/ui-fn")]
pub async fn auth_config() -> Result<Option<Vec<LoginProvider>>, ServerFnError> {
    Ok(expect_context::<Ctx>()
        .oidc
        .map(|oidc| oidc.login_providers()))
}

#[server(prefix = "/ui-fn")]
pub async fn login(username: String, password: String) -> Result<User, ServerFnError> {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    let ctx = expect_context::<Ctx>();
    if ctx.oidc.is_some() {
        return Err(ServerFnError::new(
            "Password login is disabled; sign in through your identity provider",
        ));
    }
    let pool = ctx.pool;
    let bad = || ServerFnError::new("Invalid username or password");
    let (user, hash) = ferroacs_storage::users::by_username(&pool, &username)
        .await
        .map_err(err)?
        .ok_or_else(bad)?;
    // A user without a password never matches.
    let ok = hash
        .as_deref()
        .and_then(|h| PasswordHash::new(h).ok())
        .is_some_and(|h| {
            argon2::Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        });
    if !ok {
        return Err(bad());
    }
    let secret = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    ferroacs_storage::users::create_session(
        &pool,
        user.id,
        &secret,
        time::Duration::hours(12),
        &ferroacs_storage::users::Authority::Standing,
    )
    .await
    .map_err(err)?;
    let resp = expect_context::<leptos_axum::ResponseOptions>();
    let secure = if expect_context::<Ctx>().secure_cookies {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200{secure}",
        ssr::COOKIE
    );
    if let Ok(v) = axum::http::HeaderValue::from_str(&cookie) {
        resp.insert_header(axum::http::header::SET_COOKIE, v);
    }
    Ok(user)
}

/// Ends the session. Returns the identity provider's logout URL when the session came from
/// one that offers it; the browser goes there to sign out of it too.
#[server(prefix = "/ui-fn")]
pub async fn logout() -> Result<Option<String>, ServerFnError> {
    let ctx = expect_context::<Ctx>();
    // Context is read before the first await.
    let resp = expect_context::<leptos_axum::ResponseOptions>();
    let mut ended = None;
    if let Some(s) = ssr::session().await? {
        ended = ferroacs_storage::users::delete_session(&ctx.pool, &s)
            .await
            .map_err(err)?;
    }
    let secure = if ctx.secure_cookies { "; Secure" } else { "" };
    if let Ok(v) = axum::http::HeaderValue::from_str(&format!(
        "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}",
        ssr::COOKIE
    )) {
        resp.insert_header(axum::http::header::SET_COOKIE, v);
    }
    Ok(match (ctx.oidc, ended) {
        (Some(oidc), Some(idp)) => oidc.logout_url(idp.issuer, idp.id_token).await,
        _ => None,
    })
}

// ---- dashboard & reports ----------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Dashboard {
    pub stats: DashboardStats,
    pub provisioning: Vec<SeriesPoint>,
    pub syslog: Vec<SeriesPoint>,
    pub versions: Vec<Count>,
}

#[server(prefix = "/ui-fn")]
pub async fn get_dashboard(hours: i64) -> Result<Dashboard, ServerFnError> {
    use ferroacs_storage::reports;
    let (pool, p) = auth().await?;
    let scope: Option<Vec<i64>> = p
        .scopes
        .as_ref()
        .map(|s| s.iter().map(|x| x.unit_type_id.get()).collect());
    let single = scope
        .as_ref()
        .and_then(|s| (s.len() == 1).then(|| ferroacs_model::ids::UnitTypeId(s[0])));
    if scope.as_ref().is_some_and(|s| s.len() != 1)
        && !p.is_admin()
        && scope.as_ref().is_some_and(Vec::is_empty)
    {
        return Ok(Dashboard::default());
    }
    Ok(Dashboard {
        stats: reports::dashboard(&pool, scope.as_deref())
            .await
            .map_err(err)?,
        provisioning: reports::provisioning_hourly(&pool, single, hours)
            .await
            .map_err(err)?,
        syslog: reports::syslog_hourly(&pool, single, hours)
            .await
            .map_err(err)?,
        versions: reports::software_versions(&pool, single)
            .await
            .map_err(err)?,
    })
}

// ---- devices ------------------------------------------------------------------------------

#[server(prefix = "/ui-fn")]
pub async fn search_devices(
    search: String,
    unit_type: Option<i64>,
    after: Option<String>,
) -> Result<Vec<DeviceSummary>, ServerFnError> {
    use ferroacs_storage::devices::{self, DeviceQuery};
    let (pool, p) = auth().await?;
    let list = devices::list(
        &pool,
        &DeviceQuery {
            unit_type: unit_type.map(ferroacs_model::ids::UnitTypeId),
            search: (!search.trim().is_empty()).then(|| search.trim().to_owned()),
            after: after.and_then(|a| ferroacs_model::ids::DeviceId::try_from(a).ok()),
            limit: 100,
            ..DeviceQuery::default()
        },
    )
    .await
    .map_err(err)?;
    Ok(list
        .into_iter()
        .filter(|d| p.can_read(d.unit_type_id, Some(d.profile_id)))
        .collect())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceView {
    pub detail: Detail,
    pub unit_type: String,
    pub profile: String,
    pub profiles: Vec<(i64, String)>,
    pub syslog: Vec<Row>,
    pub commands: Vec<DeviceCommand>,
    pub can_write: bool,
}

#[server(prefix = "/ui-fn")]
pub async fn get_device(id: String) -> Result<DeviceView, ServerFnError> {
    use ferroacs_storage::{commands, devices, profiles, syslog, unit_types};
    let (pool, p) = auth().await?;
    let id = ferroacs_model::ids::DeviceId::try_from(id).map_err(err)?;
    let detail = devices::detail(&pool, &id).await.map_err(err)?;
    let (ut, pr) = (detail.summary.unit_type_id, detail.summary.profile_id);
    if !p.can_read(ut, Some(pr)) {
        return Err(deny());
    }
    let profs = profiles::list(&pool, ut).await.map_err(err)?;
    let cmds = commands::list_for_device(&pool, &id, 50)
        .await
        .map_err(err)?;
    Ok(DeviceView {
        unit_type: unit_types::get(&pool, ut)
            .await
            .map_err(err)?
            .name
            .to_string(),
        profile: profs
            .iter()
            .find(|x| x.id == pr)
            .map(|x| x.name.to_string())
            .unwrap_or_default(),
        profiles: profs
            .iter()
            .map(|x| (x.id.get(), x.name.to_string()))
            .collect(),
        syslog: syslog::search(
            &pool,
            &syslog::SearchFilter {
                device_id: Some(id),
                limit: 50,
                ..Default::default()
            },
        )
        .await
        .map_err(err)?,
        commands: cmds,
        can_write: p.can_write(ut, Some(pr)),
        detail,
    })
}

/// Enqueues an on-demand TR-069 / TR-369 command from the device page.
#[server(prefix = "/ui-fn")]
pub async fn enqueue_command(
    id: String,
    payload_json: String,
    kick: bool,
) -> Result<i64, ServerFnError> {
    use ferroacs_model::api::DeviceCommandKind;
    use ferroacs_storage::{commands, cr_queue, devices};
    let (pool, p) = auth().await?;
    let did = ferroacs_model::ids::DeviceId::try_from(id).map_err(err)?;
    let d = devices::detail(&pool, &did).await.map_err(err)?;
    if !p.can_write(d.summary.unit_type_id, Some(d.summary.profile_id)) {
        return Err(deny());
    }
    let kind: DeviceCommandKind = serde_json::from_str(&payload_json)
        .map_err(|e| ServerFnError::new(format!("Invalid command: {e}")))?;
    let token = matches!(kind, DeviceCommandKind::Upload { .. })
        .then(|| uuid::Uuid::new_v4().simple().to_string());
    let cmd = commands::create(
        &pool,
        &did,
        &kind,
        token.as_deref(),
        Some(p.user.username.as_str()),
    )
    .await
    .map_err(err)?;
    if kick {
        let _ = cr_queue::enqueue(&pool, &did, "ui").await;
    }
    Ok(cmd.id)
}

/// Device actions: kick, reboot, factory_reset, cancel, read_all, regular, discover, move:<id>.
#[server(prefix = "/ui-fn")]
pub async fn device_action(id: String, action: String) -> Result<String, ServerFnError> {
    use ferroacs_model::device::{PendingAction, ProvisioningMode};
    use ferroacs_storage::devices;
    let (pool, p) = auth().await?;
    let did = ferroacs_model::ids::DeviceId::try_from(id).map_err(err)?;
    let d = devices::detail(&pool, &did).await.map_err(err)?;
    if !p.can_write(d.summary.unit_type_id, Some(d.summary.profile_id)) {
        return Err(deny());
    }
    match action.as_str() {
        "kick" => {
            ferroacs_storage::cr_queue::enqueue(&pool, &did, "ui")
                .await
                .map_err(err)?;
            return Ok("Connection request queued".into());
        }
        "reboot" => devices::set_pending_action(&pool, &did, Some(PendingAction::Reboot))
            .await
            .map_err(err)?,
        "factory_reset" => {
            devices::set_pending_action(&pool, &did, Some(PendingAction::FactoryReset))
                .await
                .map_err(err)?;
        }
        "cancel" => devices::set_pending_action(&pool, &did, None)
            .await
            .map_err(err)?,
        "read_all" => devices::set_mode(&pool, &did, ProvisioningMode::ReadAll, false)
            .await
            .map_err(err)?,
        "regular" => devices::set_mode(&pool, &did, ProvisioningMode::Regular, false)
            .await
            .map_err(err)?,
        "discover" => devices::set_mode(&pool, &did, d.mode, true)
            .await
            .map_err(err)?,
        other => {
            if let Some(profile) = other
                .strip_prefix("move:")
                .and_then(|x| x.parse::<i64>().ok())
            {
                let pid = ferroacs_model::ids::ProfileId(profile);
                if !p.can_write(d.summary.unit_type_id, Some(pid)) {
                    return Err(deny());
                }
                devices::set_profile(&pool, &did, pid).await.map_err(err)?;
            } else {
                return Err(ServerFnError::new("unknown action"));
            }
        }
    }
    Ok("Saved; applied at the next session".into())
}

#[server(prefix = "/ui-fn")]
pub async fn set_override(
    id: String,
    path: String,
    ty: String,
    value: String,
) -> Result<(), ServerFnError> {
    use ferroacs_storage::{devices, unit_types};
    let (pool, p) = auth().await?;
    let did = ferroacs_model::ids::DeviceId::try_from(id).map_err(err)?;
    let d = devices::detail(&pool, &did).await.map_err(err)?;
    if !p.can_write(d.summary.unit_type_id, Some(d.summary.profile_id)) {
        return Err(deny());
    }
    let path = ferroacs_model::param::ParameterPath::try_from(path).map_err(err)?;
    let def = unit_types::get(&pool, d.summary.unit_type_id)
        .await
        .map_err(err)?
        .schema
        .get(&path)
        .cloned();
    let ty = def.as_ref().map_or_else(
        || ferroacs_model::param::ParamType::from_wire(&ty),
        |d| d.ty,
    );
    let v = ferroacs_model::param::TypedValue::new(ty, value).map_err(err)?;
    if let Some(def) = def {
        if !def.flags.is_writable() {
            return Err(ServerFnError::new(format!("{path} is read-only")));
        }
        def.check_value(v.value()).map_err(err)?;
    } else {
        return Err(ServerFnError::new(format!(
            "{path} is not a parameter of this unit type"
        )));
    }
    devices::set_override(&pool, &did, &path, &v)
        .await
        .map_err(err)
}

#[server(prefix = "/ui-fn")]
pub async fn delete_override(id: String, path: String) -> Result<(), ServerFnError> {
    use ferroacs_storage::devices;
    let (pool, p) = auth().await?;
    let did = ferroacs_model::ids::DeviceId::try_from(id).map_err(err)?;
    let d = devices::detail(&pool, &did).await.map_err(err)?;
    if !p.can_write(d.summary.unit_type_id, Some(d.summary.profile_id)) {
        return Err(deny());
    }
    let path = ferroacs_model::param::ParameterPath::try_from(path).map_err(err)?;
    devices::delete_override(&pool, &did, Some(&path))
        .await
        .map_err(err)
}

// ---- unit types, profiles, groups ----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitTypeRow {
    pub unit_type: UnitType,
    pub devices: i64,
    pub profiles: usize,
}

#[server(prefix = "/ui-fn")]
pub async fn unit_types() -> Result<Vec<UnitTypeRow>, ServerFnError> {
    use ferroacs_storage::{devices, profiles, unit_types};
    let (pool, p) = auth().await?;
    let mut out = Vec::new();
    for ut in unit_types::list(&pool)
        .await
        .map_err(err)?
        .into_iter()
        .filter(|u| p.can_see(u.id))
    {
        let n = devices::count(
            &pool,
            Some(ut.id),
            &ferroacs_model::group::GroupFilter::all(),
        )
        .await
        .map_err(err)?;
        let pr = profiles::list(&pool, ut.id).await.map_err(err)?.len();
        out.push(UnitTypeRow {
            unit_type: ut,
            devices: n,
            profiles: pr,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitTypeView {
    pub unit_type: UnitType,
    pub profiles: Vec<Profile>,
    pub groups: Vec<Group>,
    pub jobs: Vec<Job>,
    pub files: Vec<FileMeta>,
    pub events: Vec<SyslogEvent>,
    pub heartbeats: Vec<Heartbeat>,
    pub triggers: Vec<Trigger>,
    pub can_write: bool,
}

#[server(prefix = "/ui-fn")]
pub async fn get_unit_type(id: i64) -> Result<UnitTypeView, ServerFnError> {
    use ferroacs_storage::{files, groups, jobs_admin, profiles, syslog, unit_types};
    let (pool, p) = auth().await?;
    let ut = ferroacs_model::ids::UnitTypeId(id);
    if !p.can_read(ut, None) {
        return Err(deny());
    }
    Ok(UnitTypeView {
        unit_type: unit_types::get(&pool, ut).await.map_err(err)?,
        profiles: profiles::list(&pool, ut).await.map_err(err)?,
        groups: groups::list(&pool, ut).await.map_err(err)?,
        jobs: jobs_admin::list(&pool, ut).await.map_err(err)?,
        files: files::list(&pool, ut).await.map_err(err)?,
        events: syslog::events(&pool, &[id]).await.map_err(err)?,
        heartbeats: syslog::heartbeats(&pool, Some(ut)).await.map_err(err)?,
        triggers: syslog::triggers(&pool, Some(ut)).await.map_err(err)?,
        can_write: p.can_write(ut, None),
    })
}

#[server(prefix = "/ui-fn")]
pub async fn create_unit_type(
    name: String,
    protocol: String,
    vendor: String,
) -> Result<i64, ServerFnError> {
    use ferroacs_storage::{profiles, unit_types};
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    let id = unit_types::create(
        &pool,
        &unit_types::NewUnitType {
            name: ferroacs_model::ids::UnitTypeName::try_from(name).map_err(err)?,
            vendor,
            description: String::new(),
            protocol: protocol.parse().map_err(err)?,
        },
    )
    .await
    .map_err(err)?;
    profiles::create(
        &pool,
        id,
        &ferroacs_model::ids::ProfileName::try_from("default").map_err(err)?,
    )
    .await
    .map_err(err)?;
    Ok(id.get())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileView {
    pub profile: Profile,
    pub unit_type: UnitType,
    pub can_write: bool,
}

#[server(prefix = "/ui-fn")]
pub async fn get_profile(id: i64) -> Result<ProfileView, ServerFnError> {
    use ferroacs_storage::{profiles, unit_types};
    let (pool, p) = auth().await?;
    let pr = profiles::get(&pool, ferroacs_model::ids::ProfileId(id))
        .await
        .map_err(err)?;
    if !p.can_read(pr.unit_type_id, Some(pr.id)) {
        return Err(deny());
    }
    Ok(ProfileView {
        unit_type: unit_types::get(&pool, pr.unit_type_id).await.map_err(err)?,
        can_write: p.can_write(pr.unit_type_id, Some(pr.id)),
        profile: pr,
    })
}

/// Sets (`value = Some`) or removes a profile value.
#[server(prefix = "/ui-fn")]
pub async fn set_profile_param(
    id: i64,
    path: String,
    value: Option<String>,
) -> Result<(), ServerFnError> {
    use ferroacs_storage::{profiles, unit_types};
    let (pool, p) = auth().await?;
    let pr = profiles::get(&pool, ferroacs_model::ids::ProfileId(id))
        .await
        .map_err(err)?;
    if !p.can_write(pr.unit_type_id, Some(pr.id)) {
        return Err(deny());
    }
    let path = ferroacs_model::param::ParameterPath::try_from(path).map_err(err)?;
    match value {
        None => profiles::delete_param(&pool, pr.id, &path)
            .await
            .map_err(err),
        Some(v) => {
            let ut = unit_types::get(&pool, pr.unit_type_id).await.map_err(err)?;
            let def = ut.schema.get(&path).ok_or_else(|| {
                ServerFnError::new(format!("{path} is not a parameter of this unit type"))
            })?;
            if !def.flags.is_writable() {
                return Err(ServerFnError::new(format!("{path} is read-only")));
            }
            def.check_value(&v).map_err(err)?;
            let tv = ferroacs_model::param::TypedValue::new(def.ty, v).map_err(err)?;
            profiles::set_param(&pool, pr.id, &path, &tv)
                .await
                .map_err(err)
        }
    }
}

/// Saves rules and the service window; rules are type-checked first (ADR-0013).
#[server(prefix = "/ui-fn")]
pub async fn save_profile(id: i64, rules: String, window: String) -> Result<(), ServerFnError> {
    use ferroacs_storage::{profiles, unit_types};
    let (pool, p) = auth().await?;
    let mut pr = profiles::get(&pool, ferroacs_model::ids::ProfileId(id))
        .await
        .map_err(err)?;
    if !p.can_write(pr.unit_type_id, Some(pr.id)) {
        return Err(deny());
    }
    if !rules.trim().is_empty() {
        let ut = unit_types::get(&pool, pr.unit_type_id).await.map_err(err)?;
        ferroacs_rules::compile(&rules, &ut.schema)
            .map_err(|e| ServerFnError::new(format!("Rules: {e}")))?;
    }
    pr.service_window = serde_json::from_str(&window)
        .map_err(|e| ServerFnError::new(format!("Service window: {e}")))?;
    pr.rules = rules;
    profiles::update(&pool, &pr).await.map_err(err)
}

#[server(prefix = "/ui-fn")]
pub async fn create_profile(unit_type: i64, name: String) -> Result<i64, ServerFnError> {
    let (pool, p) = auth().await?;
    let ut = ferroacs_model::ids::UnitTypeId(unit_type);
    if !p.can_write(ut, None) {
        return Err(deny());
    }
    let id = ferroacs_storage::profiles::create(
        &pool,
        ut,
        &ferroacs_model::ids::ProfileName::try_from(name).map_err(err)?,
    )
    .await
    .map_err(err)?;
    Ok(id.get())
}

#[server(prefix = "/ui-fn")]
pub async fn create_group(
    unit_type: i64,
    name: String,
    parent: Option<i64>,
    filter: String,
) -> Result<i64, ServerFnError> {
    let (pool, p) = auth().await?;
    let ut = ferroacs_model::ids::UnitTypeId(unit_type);
    if !p.can_write(ut, None) {
        return Err(deny());
    }
    let filter: ferroacs_model::group::GroupFilter =
        serde_json::from_str(if filter.trim().is_empty() {
            "[]"
        } else {
            &filter
        })
        .map_err(|e| ServerFnError::new(format!("Filter: {e}")))?;
    let id = ferroacs_storage::groups::create(
        &pool,
        ut,
        &ferroacs_storage::groups::GroupInput {
            name: ferroacs_model::ids::GroupName::try_from(name).map_err(err)?,
            description: String::new(),
            parent_id: parent.map(ferroacs_model::ids::GroupId),
            profile_id: None,
            filter,
        },
    )
    .await
    .map_err(err)?;
    Ok(id.get())
}

#[server(prefix = "/ui-fn")]
pub async fn group_count(id: i64) -> Result<i64, ServerFnError> {
    let (pool, p) = auth().await?;
    let g = ferroacs_storage::groups::get(&pool, ferroacs_model::ids::GroupId(id))
        .await
        .map_err(err)?;
    if !p.can_read(g.unit_type_id, None) {
        return Err(deny());
    }
    ferroacs_storage::groups::count_devices(&pool, g.id)
        .await
        .map_err(err)
}

// ---- jobs -----------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobRow {
    pub job: Job,
    pub unit_type: String,
}

#[server(prefix = "/ui-fn")]
pub async fn all_jobs() -> Result<Vec<JobRow>, ServerFnError> {
    use ferroacs_storage::{jobs_admin, unit_types};
    let (pool, p) = auth().await?;
    let mut out = Vec::new();
    for ut in unit_types::list(&pool)
        .await
        .map_err(err)?
        .into_iter()
        .filter(|u| p.can_see(u.id))
    {
        for j in jobs_admin::list(&pool, ut.id).await.map_err(err)? {
            out.push(JobRow {
                job: j,
                unit_type: ut.name.to_string(),
            });
        }
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.job.created_at));
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobView {
    pub job: Job,
    pub group_size: i64,
    pub devices: Vec<JobDevice>,
    pub series: Vec<SeriesPoint>,
    pub can_write: bool,
}

#[server(prefix = "/ui-fn")]
pub async fn get_job(id: i64) -> Result<JobView, ServerFnError> {
    use ferroacs_storage::{groups, jobs_admin, reports};
    let (pool, p) = auth().await?;
    let j = jobs_admin::get(&pool, ferroacs_model::ids::JobId(id))
        .await
        .map_err(err)?;
    if !p.can_read(j.unit_type_id, None) {
        return Err(deny());
    }
    Ok(JobView {
        group_size: groups::count_devices(&pool, j.group_id)
            .await
            .map_err(err)?,
        devices: jobs_admin::devices(&pool, j.id, None, 200)
            .await
            .map_err(err)?,
        series: reports::job_hourly(&pool, id, 72).await.map_err(err)?,
        can_write: p.can_write(j.unit_type_id, None),
        job: j,
    })
}

#[server(prefix = "/ui-fn")]
pub async fn job_status(id: i64, status: String) -> Result<(), ServerFnError> {
    use ferroacs_storage::jobs_admin;
    let (pool, p) = auth().await?;
    let j = jobs_admin::get(&pool, ferroacs_model::ids::JobId(id))
        .await
        .map_err(err)?;
    if !p.can_write(j.unit_type_id, None) {
        return Err(deny());
    }
    if status == "retry_failed" {
        jobs_admin::retry_failed(&pool, j.id).await.map_err(err)?;
        return Ok(());
    }
    jobs_admin::set_status(&pool, j.id, status.parse().map_err(err)?, None)
        .await
        .map_err(err)
}

/// Creates a job from the wizard (JSON `JobInput`).
#[server(prefix = "/ui-fn")]
pub async fn create_job(unit_type: i64, input: String) -> Result<i64, ServerFnError> {
    use ferroacs_storage::jobs_admin;
    let (pool, p) = auth().await?;
    let ut = ferroacs_model::ids::UnitTypeId(unit_type);
    if !p.can_write(ut, None) {
        return Err(deny());
    }
    let input: jobs_admin::JobInput =
        serde_json::from_str(&input).map_err(|e| ServerFnError::new(format!("Job: {e}")))?;
    Ok(jobs_admin::create(&pool, ut, &input)
        .await
        .map_err(err)?
        .get())
}

// ---- syslog, triggers ------------------------------------------------------------------------

#[server(prefix = "/ui-fn")]
pub async fn syslog_search(
    contains: String,
    max_severity: Option<i16>,
    unit_type: Option<i64>,
) -> Result<Vec<Row>, ServerFnError> {
    use ferroacs_storage::syslog;
    let (pool, p) = auth().await?;
    if let Some(ut) = unit_type {
        if !p.can_read(ferroacs_model::ids::UnitTypeId(ut), None) {
            return Err(deny());
        }
    } else if !p.is_admin() {
        return Err(ServerFnError::new("pick a unit type"));
    }
    syslog::search(
        &pool,
        &syslog::SearchFilter {
            unit_type_id: unit_type.map(ferroacs_model::ids::UnitTypeId),
            contains: (!contains.trim().is_empty()).then(|| contains.trim().to_owned()),
            max_severity,
            limit: 300,
            ..Default::default()
        },
    )
    .await
    .map_err(err)
}

#[server(prefix = "/ui-fn")]
pub async fn trigger_releases(unit_type: i64, trigger: i64) -> Result<Vec<Release>, ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.can_read(ferroacs_model::ids::UnitTypeId(unit_type), None) {
        return Err(deny());
    }
    ferroacs_storage::syslog::releases(&pool, ferroacs_model::ids::TriggerId(trigger), 100)
        .await
        .map_err(err)
}

// ---- users & cluster --------------------------------------------------------------------------

/// The IdP identity a user is linked to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkedIdentity {
    /// The provider's display name, or the issuer when no provider is configured for it.
    pub provider: String,
    /// `None` when no provider is configured for the issuer.
    pub provider_id: Option<String>,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserRow {
    pub user: User,
    pub identity: Option<LinkedIdentity>,
    pub scopes: Vec<(i64, i64, Option<i64>)>,
    /// The identity provider decides the scopes, so they cannot be changed here.
    pub scopes_managed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UserList {
    /// Whether users get passwords; not while OIDC is on.
    pub passwords: bool,
    /// Providers users can be linked to: `(id, display name)`.
    pub providers: Vec<(String, String)>,
    pub users: Vec<UserRow>,
}

/// One user with the providers they can be linked to.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserView {
    pub providers: Vec<(String, String)>,
    pub row: UserRow,
}

#[cfg(feature = "ssr")]
async fn user_row(
    pool: &sqlx::PgPool,
    providers: &[ferroacs_model::api::ProviderInfo],
    user: User,
    identity: Option<ferroacs_model::api::OidcIdentity>,
) -> Result<UserRow, ServerFnError> {
    let scopes = ferroacs_storage::users::scopes(pool, user.id)
        .await
        .map_err(err)?
        .into_iter()
        .map(|(id, s)| {
            (
                id,
                s.unit_type_id.get(),
                s.profile_id.map(ferroacs_model::ids::ProfileId::get),
            )
        })
        .collect();
    let scopes_managed = identity.as_ref().is_some_and(|i| {
        providers
            .iter()
            .any(|p| p.manages_scopes && p.issuer == i.issuer)
    });
    let identity = identity.map(|i| {
        let configured = providers.iter().find(|p| p.issuer == i.issuer);
        LinkedIdentity {
            provider_id: configured.map(|p| p.id.to_string()),
            provider: configured.map_or(i.issuer, |p| p.display_name.clone()),
            subject: i.subject.into_inner(),
        }
    });
    Ok(UserRow {
        user,
        identity,
        scopes,
        scopes_managed,
    })
}

#[cfg(feature = "ssr")]
fn provider_choices(providers: &[ferroacs_model::api::ProviderInfo]) -> Vec<(String, String)> {
    providers
        .iter()
        .map(|p| (p.id.to_string(), p.display_name.clone()))
        .collect()
}

#[server(prefix = "/ui-fn")]
pub async fn users() -> Result<UserList, ServerFnError> {
    // Context is read before the first await: it is gone afterwards during server rendering.
    let ctx = expect_context::<Ctx>();
    let (passwords, providers) = (ctx.oidc.is_none(), ctx.providers);
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    let mut out = Vec::new();
    for (u, identity) in ferroacs_storage::users::list_with_identities(&pool)
        .await
        .map_err(err)?
    {
        out.push(user_row(&pool, &providers, u, identity).await?);
    }
    Ok(UserList {
        passwords,
        providers: provider_choices(&providers),
        users: out,
    })
}

#[server(prefix = "/ui-fn")]
pub async fn user_detail(id: i64) -> Result<UserView, ServerFnError> {
    let providers = expect_context::<Ctx>().providers;
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    let (user, identity) = ferroacs_storage::users::list_with_identities(&pool)
        .await
        .map_err(err)?
        .into_iter()
        .find(|(u, _)| u.id.get() == id)
        .ok_or_else(|| ServerFnError::new("User not found"))?;
    Ok(UserView {
        providers: provider_choices(&providers),
        row: user_row(&pool, &providers, user, identity).await?,
    })
}

/// The issuers whose `scope_map` decides the scopes of their users.
#[cfg(feature = "ssr")]
fn scope_managing_issuers(providers: &[ferroacs_model::api::ProviderInfo]) -> Vec<String> {
    providers
        .iter()
        .filter(|p| p.manages_scopes)
        .map(|p| p.issuer.clone())
        .collect()
}

/// The identity for a subject at the provider with id `provider`.
#[cfg(feature = "ssr")]
fn identity(
    providers: &[ferroacs_model::api::ProviderInfo],
    provider: &str,
    subject: String,
) -> Result<ferroacs_model::api::OidcIdentity, ServerFnError> {
    let issuer = providers
        .iter()
        .find(|p| p.id.as_str() == provider)
        .ok_or_else(|| ServerFnError::new("Unknown OIDC provider"))?
        .issuer
        .clone();
    Ok(ferroacs_model::api::OidcIdentity {
        issuer,
        subject: subject.try_into().map_err(err)?,
    })
}

/// Creates a user. An empty `subject` means not linked to an IdP. Without OIDC such a user
/// requires a password; with OIDC nobody has one.
#[server(prefix = "/ui-fn")]
pub async fn create_user(
    username: String,
    password: String,
    role: String,
    provider: String,
    subject: String,
) -> Result<(), ServerFnError> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    let ctx = expect_context::<Ctx>();
    let (oidc, providers) = (ctx.oidc.is_some(), ctx.providers);
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    if oidc && !password.is_empty() {
        return Err(ServerFnError::new(
            "Passwords are disabled; users sign in through an identity provider",
        ));
    }
    let identity = (!subject.is_empty())
        .then(|| identity(&providers, &provider, subject))
        .transpose()?;
    let hash = if oidc || (password.is_empty() && identity.is_some()) {
        None
    } else {
        if password.len() < 8 {
            return Err(ServerFnError::new(
                "Password must have at least 8 characters",
            ));
        }
        let salt = SaltString::encode_b64(uuid::Uuid::new_v4().as_bytes()).map_err(err)?;
        let hash = argon2::Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(err)?;
        Some(hash.to_string())
    };
    ferroacs_storage::users::insert(
        &pool,
        ferroacs_storage::users::NewUser {
            username: &ferroacs_model::ids::Username::try_from(username).map_err(err)?,
            full_name: "",
            password_hash: hash.as_deref(),
            role: role.parse().map_err(err)?,
            identity: identity.as_ref(),
        },
    )
    .await
    .map_err(err)?;
    Ok(())
}

/// Links or relinks a user. Returns whether that ended the caller's own session.
#[server(prefix = "/ui-fn")]
pub async fn link_identity(
    user: i64,
    provider: String,
    subject: String,
) -> Result<bool, ServerFnError> {
    let providers = expect_context::<Ctx>().providers;
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    let identity = identity(&providers, &provider, subject)?;
    let revoked = ferroacs_storage::users::set_identity(
        &pool,
        ferroacs_model::ids::UserId(user),
        Some(&identity),
    )
    .await
    .map_err(err)?;
    Ok(p.user.id.get() == user && revoked.sessions > 0)
}

/// Unlinks a user. Returns whether that ended the caller's own session.
#[server(prefix = "/ui-fn")]
pub async fn unlink_identity(user: i64) -> Result<bool, ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    let revoked =
        ferroacs_storage::users::set_identity(&pool, ferroacs_model::ids::UserId(user), None)
            .await
            .map_err(err)?;
    Ok(p.user.id.get() == user && revoked.sessions > 0)
}

#[server(prefix = "/ui-fn")]
pub async fn delete_user(id: i64) -> Result<(), ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.is_admin() || p.user.id.get() == id {
        return Err(deny());
    }
    ferroacs_storage::users::delete(&pool, ferroacs_model::ids::UserId(id))
        .await
        .map_err(err)
}

/// A session of a user, as their page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRow {
    pub session: UiSession,
    /// The session the page is being viewed with.
    pub current: bool,
}

#[server(prefix = "/ui-fn")]
pub async fn user_sessions(user: i64) -> Result<Vec<SessionRow>, ServerFnError> {
    let (pool, p, own) = auth_session().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    let sessions = ferroacs_storage::users::sessions(&pool, ferroacs_model::ids::UserId(user))
        .await
        .map_err(err)?;
    Ok(sessions
        .into_iter()
        .map(|session| SessionRow {
            current: session.id_hash == own,
            session,
        })
        .collect())
}

/// Ends one session of a user. Returns whether it was the caller's own.
#[server(prefix = "/ui-fn")]
pub async fn revoke_session(user: i64, id_hash: String) -> Result<bool, ServerFnError> {
    let (pool, p, own) = auth_session().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::revoke_session(&pool, ferroacs_model::ids::UserId(user), &id_hash)
        .await
        .map_err(err)?;
    Ok(id_hash == own)
}

/// Ends every session of a user. Returns whether that included the caller's own.
#[server(prefix = "/ui-fn")]
pub async fn revoke_sessions(user: i64) -> Result<bool, ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::revoke_sessions(&pool, ferroacs_model::ids::UserId(user))
        .await
        .map_err(err)?;
    Ok(p.user.id.get() == user)
}

#[server(prefix = "/ui-fn")]
pub async fn user_tokens(user: i64) -> Result<Vec<Token>, ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::tokens(&pool, ferroacs_model::ids::UserId(user))
        .await
        .map_err(err)
}

#[server(prefix = "/ui-fn")]
pub async fn revoke_token(user: i64, token: i64) -> Result<(), ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::delete_token(&pool, ferroacs_model::ids::UserId(user), token)
        .await
        .map_err(err)
}

#[server(prefix = "/ui-fn")]
pub async fn revoke_tokens(user: i64) -> Result<(), ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::revoke_tokens(&pool, ferroacs_model::ids::UserId(user))
        .await
        .map_err(err)?;
    Ok(())
}

/// Ends every session and token of a user at once. Returns whether that included the caller's
/// own session.
#[server(prefix = "/ui-fn")]
pub async fn revoke_access(user: i64) -> Result<bool, ServerFnError> {
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::revoke_access(&pool, ferroacs_model::ids::UserId(user))
        .await
        .map_err(err)?;
    Ok(p.user.id.get() == user)
}

#[server(prefix = "/ui-fn")]
pub async fn grant(user: i64, unit_type: i64, profile: Option<i64>) -> Result<(), ServerFnError> {
    // Context is read before the first await.
    let managed = scope_managing_issuers(&expect_context::<Ctx>().providers);
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::add_scope(
        &pool,
        ferroacs_model::ids::UserId(user),
        ferroacs_model::api::Scope {
            unit_type_id: ferroacs_model::ids::UnitTypeId(unit_type),
            profile_id: profile.map(ferroacs_model::ids::ProfileId),
        },
        &managed,
    )
    .await
    .map_err(err)?;
    Ok(())
}

#[server(prefix = "/ui-fn")]
pub async fn revoke(permission: i64) -> Result<(), ServerFnError> {
    let managed = scope_managing_issuers(&expect_context::<Ctx>().providers);
    let (pool, p) = auth().await?;
    if !p.is_admin() {
        return Err(deny());
    }
    ferroacs_storage::users::delete_scope(&pool, permission, &managed)
        .await
        .map_err(err)
}

#[server(prefix = "/ui-fn")]
pub async fn nodes() -> Result<Vec<ferroacs_model::api::NodeInfo>, ServerFnError> {
    let (pool, _) = auth().await?;
    ferroacs_storage::nodes::list(&pool).await.map_err(err)
}

/// The prefix server functions are mounted under (kept in sync with the server router).
pub const PREFIX: &str = P;
