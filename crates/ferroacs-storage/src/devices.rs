//! Devices: one row each (ADR-0003).

use std::collections::BTreeMap;

use ferroacs_model::device::{FileKind, FileRef, PendingAction, Protocol, ProvisioningMode};
use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{
    DeviceId, FileId, GroupId, JobId, Oui, ParameterKey, ProductClass, ProfileId, SerialNumber,
    SoftwareVersion, UnitTypeId,
};
use ferroacs_model::job::{CurrentJob, JobHistory, JobKind, JobStatus, Repeat, Stage, StopRules};
use ferroacs_model::param::{ParameterPath, ParameterTree, TypedValue};
use ferroacs_model::window::{ActionClass, ServiceWindowPolicy};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use crate::error::{StorageError, StorageResult, parse};

pub type Values = BTreeMap<ParameterPath, TypedValue>;

/// A job in status STARTED for the device's unit type, as needed by job selection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveJob {
    pub id: JobId,
    pub kind: JobKind,
    pub class: ActionClass,
    pub status: JobStatus,
    pub group_id: GroupId,
    pub filter: GroupFilter,
    pub depends_on: Option<JobId>,
    pub repeat_count: Option<u32>,
    pub repeat_interval_secs: Option<u32>,
    pub stages: Vec<Stage>,
    pub current_stage: u32,
    pub params: Values,
    pub file: Option<FileRef>,
    pub stop_rules: String,
}

impl ActiveJob {
    pub fn repeat(&self) -> Option<Repeat> {
        match (self.repeat_count, self.repeat_interval_secs) {
            (Some(count), Some(interval_secs)) if count > 0 => Some(Repeat {
                count,
                interval_secs,
            }),
            _ => None,
        }
    }

    pub fn stop_rules(&self) -> StopRules {
        self.stop_rules.parse().unwrap_or_default()
    }
}

/// Everything a session needs, loaded in one query. The device parameter tree is loaded
/// separately ([`load_params`]) and only when needed; the unit type schema is fetched through
/// the server's version-keyed memo (ADR-0016) using `unit_type_version`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bundle {
    pub device_id: DeviceId,
    pub protocol: Protocol,
    pub unit_type_id: UnitTypeId,
    pub unit_type_version: OffsetDateTime,
    pub profile_id: ProfileId,
    pub profile_name: String,
    pub profile_params: Values,
    pub profile_rules: String,
    pub profile_version: OffsetDateTime,
    pub service_window: ServiceWindowPolicy,
    pub firmware: Option<FileRef>,
    pub serial: Option<SerialNumber>,
    pub oui: Option<String>,
    pub product_class: Option<String>,
    pub hardware_version: Option<String>,
    pub ip: Option<String>,
    pub software_version: Option<SoftwareVersion>,
    pub periodic_interval: Option<u32>,
    pub overrides: Values,
    pub mode: ProvisioningMode,
    pub pending_action: Option<PendingAction>,
    pub discover_requested: bool,
    pub applied_key: Option<ParameterKey>,
    pub last_verified_at: Option<OffsetDateTime>,
    pub current_job: Option<CurrentJob>,
    pub job_history: JobHistory,
    pub in_disruptive_chain: bool,
    pub cpe_username: Option<String>,
    pub cpe_password_hash: Option<String>,
    pub cpe_digest_ha1: Option<String>,
    pub debug_until: Option<OffsetDateTime>,
    pub first_seen_at: Option<OffsetDateTime>,
    pub cr_username: Option<String>,
    pub cr_password: Option<String>,
    pub active_jobs: Vec<ActiveJob>,
}

#[allow(clippy::struct_field_names)]
struct BundleRow {
    device_id: DeviceId,
    protocol: String,
    unit_type_id: UnitTypeId,
    unit_type_version: OffsetDateTime,
    profile_id: ProfileId,
    profile_name: String,
    profile_params: Json<Values>,
    profile_rules: String,
    profile_version: OffsetDateTime,
    service_window: Json<ServiceWindowPolicy>,
    fw_id: Option<FileId>,
    fw_name: Option<String>,
    fw_size: Option<i64>,
    fw_sha256: Option<String>,
    fw_version: Option<String>,
    fw_target: Option<String>,
    serial: Option<String>,
    oui: Option<String>,
    product_class: Option<String>,
    hardware_version: Option<String>,
    ip: Option<String>,
    software_version: Option<String>,
    periodic_interval: Option<i32>,
    overrides: Json<Values>,
    provisioning_mode: String,
    pending_action: Option<String>,
    discover_requested: bool,
    applied_key: Option<String>,
    last_verified_at: Option<OffsetDateTime>,
    current_job: Option<Json<CurrentJob>>,
    job_history: Json<JobHistory>,
    in_disruptive_chain: bool,
    cpe_username: Option<String>,
    cpe_password_hash: Option<String>,
    cpe_digest_ha1: Option<String>,
    debug_until: Option<OffsetDateTime>,
    first_seen_at: Option<OffsetDateTime>,
    cr_username: Option<String>,
    cr_password: Option<String>,
    active_jobs: Json<Vec<ActiveJob>>,
}

fn opt<T: std::str::FromStr<Err = ferroacs_model::ids::InvalidValue>>(
    s: Option<&str>,
) -> StorageResult<Option<T>> {
    s.map(|s| parse("devices", s)).transpose()
}

fn lenient<T: TryFrom<String>>(s: Option<String>) -> Option<T> {
    s.and_then(|s| T::try_from(s).ok())
}

/// Builds the public URL path of a stored file.
pub fn file_url_path(id: FileId, name: &str) -> String {
    format!("files/{id}/{name}")
}

impl TryFrom<BundleRow> for Bundle {
    type Error = StorageError;
    fn try_from(r: BundleRow) -> StorageResult<Self> {
        let firmware = match (r.fw_id, r.fw_name, r.fw_size, r.fw_sha256) {
            (Some(id), Some(name), Some(size), Some(sha)) => Some(FileRef {
                id,
                kind: FileKind::Firmware,
                url_path: file_url_path(id, &name),
                size: u64::try_from(size).unwrap_or(0),
                sha256_hex: sha,
                version: lenient(r.fw_version),
                target_name: r.fw_target,
            }),
            _ => None,
        };
        Ok(Self {
            device_id: r.device_id,
            protocol: parse("devices", &r.protocol)?,
            unit_type_id: r.unit_type_id,
            unit_type_version: r.unit_type_version,
            profile_id: r.profile_id,
            profile_name: r.profile_name,
            profile_params: r.profile_params.0,
            profile_rules: r.profile_rules,
            profile_version: r.profile_version,
            service_window: r.service_window.0,
            firmware,
            serial: lenient(r.serial),
            oui: r.oui,
            product_class: r.product_class,
            hardware_version: r.hardware_version,
            ip: r.ip,
            software_version: lenient(r.software_version),
            periodic_interval: r.periodic_interval.and_then(|v| u32::try_from(v).ok()),
            overrides: r.overrides.0,
            mode: parse("devices", &r.provisioning_mode)?,
            pending_action: opt(r.pending_action.as_deref())?,
            discover_requested: r.discover_requested,
            applied_key: lenient(r.applied_key),
            last_verified_at: r.last_verified_at,
            current_job: r.current_job.map(|j| j.0),
            job_history: r.job_history.0,
            in_disruptive_chain: r.in_disruptive_chain,
            cpe_username: r.cpe_username,
            cpe_password_hash: r.cpe_password_hash,
            cpe_digest_ha1: r.cpe_digest_ha1,
            debug_until: r.debug_until,
            first_seen_at: r.first_seen_at,
            cr_username: r.cr_username,
            cr_password: r.cr_password,
            active_jobs: r.active_jobs.0,
        })
    }
}

/// Loads the session bundle: device + profile + firmware file + active jobs (one round trip).
pub async fn load_bundle(pool: &PgPool, id: &DeviceId) -> StorageResult<Option<Bundle>> {
    sqlx::query_as!(
        BundleRow,
        r#"SELECT d.device_id AS "device_id: DeviceId", d.protocol, d.unit_type_id AS "unit_type_id: UnitTypeId",
                  u.updated_at AS unit_type_version,
                  d.profile_id AS "profile_id: ProfileId", p.name AS profile_name, p.params AS "profile_params: Json<Values>", p.rules AS profile_rules,
                  p.updated_at AS profile_version,
                  p.service_window AS "service_window: Json<ServiceWindowPolicy>",
                  f.id AS "fw_id?: FileId", f.name AS "fw_name?", f.size AS "fw_size?", f.sha256 AS "fw_sha256?",
                  f.version AS "fw_version?", f.target_name AS "fw_target?",
                  d.serial, d.oui, d.product_class, d.hardware_version, d.ip, d.software_version, d.periodic_interval, d.overrides AS "overrides: Json<Values>",
                  d.provisioning_mode, d.pending_action, d.discover_requested, d.applied_key, d.last_verified_at,
                  d.current_job AS "current_job: Json<CurrentJob>", d.job_history AS "job_history: Json<JobHistory>",
                  d.in_disruptive_chain, d.cpe_username, d.cpe_password_hash, d.cpe_digest_ha1, d.debug_until,
                  d.first_seen_at, d.cr_username, d.cr_password,
                  (SELECT coalesce(jsonb_agg(jsonb_build_object(
                        'id', j.id, 'kind', j.kind, 'class', j.action_class, 'status', j.status,
                        'group_id', j.group_id, 'filter', g.effective_filter, 'depends_on', j.depends_on,
                        'repeat_count', j.repeat_count, 'repeat_interval_secs', j.repeat_interval_secs,
                        'stages', j.stages, 'current_stage', j.current_stage, 'params', j.params,
                        'stop_rules', j.stop_rules,
                        'file', CASE WHEN jf.id IS NULL THEN NULL ELSE jsonb_build_object(
                            'id', jf.id, 'kind', jf.kind, 'url_path', 'files/' || jf.id || '/' || jf.name,
                            'size', jf.size, 'sha256_hex', jf.sha256, 'version', jf.version,
                            'target_name', jf.target_name) END
                     ) ORDER BY j.id), '[]'::jsonb)
                   FROM jobs j JOIN groups g ON g.id = j.group_id LEFT JOIN files jf ON jf.id = j.file_id
                   WHERE j.unit_type_id = d.unit_type_id AND j.status = 'started' AND j.kind <> 'kick')
                   AS "active_jobs!: Json<Vec<ActiveJob>>"
           FROM devices d
           JOIN profiles p ON p.id = d.profile_id
           JOIN unit_types u ON u.id = d.unit_type_id
           LEFT JOIN files f ON f.id = p.firmware_file_id
           WHERE d.device_id = $1"#,
        id as &DeviceId
    )
    .fetch_optional(pool)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

/// Loads the device parameter tree.
pub async fn load_params(pool: &PgPool, id: &DeviceId) -> StorageResult<ParameterTree> {
    let row = sqlx::query_scalar!(
        r#"SELECT params AS "params: Json<ParameterTree>" FROM devices WHERE device_id = $1"#,
        id as &DeviceId
    )
    .fetch_optional(pool)
    .await?
    .ok_or(StorageError::NotFound("device"))?;
    Ok(row.0)
}

/// A device to create (pre-provisioning via API, or auto-registration).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewDevice {
    pub device_id: DeviceId,
    pub protocol: Protocol,
    pub unit_type_id: UnitTypeId,
    pub profile_id: ProfileId,
    pub oui: Option<Oui>,
    pub product_class: Option<ProductClass>,
    pub serial: Option<SerialNumber>,
    /// Connection-request credentials the ACS will set on the device (SD-29).
    pub cr_username: Option<String>,
    pub cr_password: Option<String>,
}

pub async fn create(pool: &PgPool, d: &NewDevice) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO devices (device_id, protocol, unit_type_id, profile_id, oui, product_class, serial, cr_username, cr_password)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        &d.device_id as &DeviceId,
        d.protocol.as_str(),
        d.unit_type_id as UnitTypeId,
        d.profile_id as ProfileId,
        d.oui.as_ref().map(Oui::as_str),
        d.product_class.as_ref().map(ProductClass::as_str),
        d.serial.as_ref().map(SerialNumber::as_str),
        d.cr_username.as_deref(),
        d.cr_password.as_deref(),
    )
    .execute(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "device"))?;
    Ok(())
}

/// Like [`create`] but a no-op if the device exists (concurrent auto-registration).
pub async fn create_if_missing(pool: &PgPool, d: &NewDevice) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO devices (device_id, protocol, unit_type_id, profile_id, oui, product_class, serial, cr_username, cr_password)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (device_id) DO NOTHING",
        &d.device_id as &DeviceId,
        d.protocol.as_str(),
        d.unit_type_id as UnitTypeId,
        d.profile_id as ProfileId,
        d.oui.as_ref().map(Oui::as_str),
        d.product_class.as_ref().map(ProductClass::as_str),
        d.serial.as_ref().map(SerialNumber::as_str),
        d.cr_username.as_deref(),
        d.cr_password.as_deref(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Facts reported at the start of a session (CWMP Inform / USP Boot!/Periodic!).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reported {
    pub ip: Option<String>,
    pub software_version: Option<SoftwareVersion>,
    pub hardware_version: Option<String>,
    pub connection_request_url: Option<String>,
    pub udp_connection_request_address: Option<String>,
}

/// Changes to persist at the end of a session. `None` means "leave unchanged".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionEnd {
    pub reported: Reported,
    pub now: Option<OffsetDateTime>,
    pub params: Option<ParameterTree>,
    pub periodic_interval: Option<u32>,
    pub applied_key: Option<ParameterKey>,
    pub verified: bool,
    /// `Some(None)` clears the current job.
    pub current_job: Option<Option<CurrentJob>>,
    pub job_history: Option<JobHistory>,
    pub overrides: Option<Values>,
    pub clear_pending_action: bool,
    pub clear_discover: bool,
    pub in_disruptive_chain: Option<bool>,
}

/// Applies a [`SessionEnd`] inside the caller's transaction.
#[allow(clippy::too_many_lines)]
pub async fn end_session(
    tx: &mut Transaction<'_, Postgres>,
    id: &DeviceId,
    e: &SessionEnd,
) -> StorageResult<()> {
    let now = e.now.unwrap_or_else(OffsetDateTime::now_utc);
    let pii = e.periodic_interval.and_then(|v| i32::try_from(v).ok());
    let set_job = e.current_job.is_some();
    let job = e.current_job.clone().flatten().map(Json);
    sqlx::query!(
        r#"UPDATE devices SET
              last_inform_at = $2,
              first_seen_at = COALESCE(first_seen_at, $2),
              ip = COALESCE($3, ip),
              software_version = COALESCE($4, software_version),
              hardware_version = COALESCE($5, hardware_version),
              connection_request_url = COALESCE($6, connection_request_url),
              udp_connection_request_address = COALESCE($7, udp_connection_request_address),
              params = COALESCE($8, params),
              periodic_interval = COALESCE($9, periodic_interval),
              next_inform_due = $2 + make_interval(secs => COALESCE($9, periodic_interval, 86400)),
              applied_key = COALESCE($10, applied_key),
              last_verified_at = CASE WHEN $11 THEN $2 ELSE last_verified_at END,
              current_job = CASE WHEN $12 THEN $13 ELSE current_job END,
              job_history = COALESCE($14, job_history),
              overrides = COALESCE($15, overrides),
              pending_action = CASE WHEN $16 THEN NULL ELSE pending_action END,
              discover_requested = CASE WHEN $17 THEN false ELSE discover_requested END,
              in_disruptive_chain = COALESCE($18, in_disruptive_chain),
              updated_at = now()
           WHERE device_id = $1"#,
        id as &DeviceId,
        now,
        e.reported.ip.as_deref(),
        e.reported
            .software_version
            .as_ref()
            .map(SoftwareVersion::as_str),
        e.reported.hardware_version.as_deref(),
        e.reported.connection_request_url.as_deref(),
        e.reported.udp_connection_request_address.as_deref(),
        e.params.as_ref().map(Json) as _,
        pii,
        e.applied_key.as_ref().map(ParameterKey::as_str),
        e.verified,
        set_job,
        job as _,
        e.job_history.as_ref().map(Json) as _,
        e.overrides.as_ref().map(Json) as _,
        e.clear_pending_action,
        e.clear_discover,
        e.in_disruptive_chain,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Device summary for lists and the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceSummary {
    pub device_id: DeviceId,
    pub protocol: Protocol,
    pub unit_type_id: UnitTypeId,
    pub profile_id: ProfileId,
    pub serial: Option<String>,
    pub software_version: Option<String>,
    pub ip: Option<String>,
    pub last_inform_at: Option<OffsetDateTime>,
    pub next_inform_due: Option<OffsetDateTime>,
}

struct SummaryRow {
    device_id: DeviceId,
    protocol: String,
    unit_type_id: UnitTypeId,
    profile_id: ProfileId,
    serial: Option<String>,
    software_version: Option<String>,
    ip: Option<String>,
    last_inform_at: Option<OffsetDateTime>,
    next_inform_due: Option<OffsetDateTime>,
}

impl TryFrom<SummaryRow> for DeviceSummary {
    type Error = StorageError;
    fn try_from(r: SummaryRow) -> StorageResult<Self> {
        Ok(Self {
            device_id: r.device_id,
            protocol: parse("devices", &r.protocol)?,
            unit_type_id: r.unit_type_id,
            profile_id: r.profile_id,
            serial: r.serial,
            software_version: r.software_version,
            ip: r.ip,
            last_inform_at: r.last_inform_at,
            next_inform_due: r.next_inform_due,
        })
    }
}

/// Filter for device lists; the group filter is rendered to jsonpath and bound (ADR-0005).
#[derive(Debug, Clone, Default)]
pub struct DeviceQuery {
    pub unit_type: Option<UnitTypeId>,
    pub profile: Option<ProfileId>,
    pub filter: GroupFilter,
    /// Substring search over device id, serial and IP.
    pub search: Option<String>,
    pub after: Option<DeviceId>,
    pub limit: i64,
}

pub async fn list(pool: &PgPool, q: &DeviceQuery) -> StorageResult<Vec<DeviceSummary>> {
    let jsonpath = q.filter.to_jsonpath();
    let search = q.search.as_ref().map(|s| format!("%{}%", escape_like(s)));
    sqlx::query_as!(
        SummaryRow,
        r#"SELECT device_id AS "device_id: DeviceId", protocol, unit_type_id AS "unit_type_id: UnitTypeId",
                  profile_id AS "profile_id: ProfileId", serial, software_version, ip, last_inform_at, next_inform_due
           FROM devices
           WHERE ($1::bigint IS NULL OR unit_type_id = $1)
             AND ($2::bigint IS NULL OR profile_id = $2)
             AND params @@ $3::text::jsonpath
             AND ($4::text IS NULL OR device_id ILIKE $4 OR serial ILIKE $4 OR ip ILIKE $4)
             AND ($5::text IS NULL OR device_id > $5)
           ORDER BY device_id
           LIMIT $6"#,
        q.unit_type as Option<UnitTypeId>,
        q.profile as Option<ProfileId>,
        jsonpath,
        search,
        q.after.as_ref().map(DeviceId::as_str),
        q.limit.clamp(1, 10_000),
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}

pub async fn count(
    pool: &PgPool,
    unit_type: Option<UnitTypeId>,
    filter: &GroupFilter,
) -> StorageResult<i64> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM devices
           WHERE ($1::bigint IS NULL OR unit_type_id = $1) AND params @@ $2::text::jsonpath"#,
        unit_type as Option<UnitTypeId>,
        filter.to_jsonpath(),
    )
    .fetch_one(pool)
    .await?)
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub async fn delete(pool: &PgPool, id: &DeviceId) -> StorageResult<()> {
    let n = sqlx::query!("DELETE FROM devices WHERE device_id = $1", id as &DeviceId)
        .execute(pool)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("device"));
    }
    sqlx::query!(
        "DELETE FROM job_devices WHERE device_id = $1",
        id as &DeviceId
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Merges reported values into the stored tree without loading it: each reported entry is
/// merged key-wise into the existing `{v, t, w}` object, so a GPV report keeps the writability
/// learnt from GetParameterNames.
pub async fn merge_params(
    pool: &PgPool,
    id: &DeviceId,
    patch: &ParameterTreePatch,
) -> StorageResult<()> {
    sqlx::query!(
        r#"UPDATE devices SET params = params || coalesce((
               SELECT jsonb_object_agg(e.k, coalesce(params -> e.k, '{"v":""}'::jsonb) || e.v)
               FROM jsonb_each($2) AS e(k, v)), '{}'::jsonb),
               updated_at = now()
           WHERE device_id = $1"#,
        id as &DeviceId,
        Json(&patch.0) as _,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// A partial update of parameter entries: path -> {v?, t?, w?}.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParameterTreePatch(pub BTreeMap<ParameterPath, PatchEntry>);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PatchEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t: Option<ferroacs_model::param::ParamType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub w: Option<bool>,
}

impl ParameterTreePatch {
    pub fn value(&mut self, path: ParameterPath, v: String, t: ferroacs_model::param::ParamType) {
        let e = self.0.entry(path).or_default();
        e.v = Some(v);
        e.t = Some(t);
    }

    pub fn writable(&mut self, path: ParameterPath, w: bool) {
        self.0.entry(path).or_default().w = Some(w);
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Per-device CPE credentials (digest HA1) by username.
pub async fn credentials_by_username(
    pool: &PgPool,
    username: &str,
) -> StorageResult<Option<String>> {
    Ok(sqlx::query_scalar!(
        "SELECT cpe_digest_ha1 FROM devices WHERE cpe_username = $1 AND cpe_digest_ha1 IS NOT NULL LIMIT 1",
        username
    )
    .fetch_optional(pool)
    .await?
    .flatten())
}

/// Sets per-device CPE credentials (stored as digest HA1) and connection-request credentials.
pub async fn set_credentials(
    pool: &PgPool,
    id: &DeviceId,
    cpe: Option<(&str, &str)>,
    connection_request: Option<(&str, &str)>,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE devices SET cpe_username = $2, cpe_digest_ha1 = $3, cr_username = $4, cr_password = $5, updated_at = now()
         WHERE device_id = $1",
        id as &DeviceId,
        cpe.map(|c| c.0),
        cpe.map(|c| c.1),
        connection_request.map(|c| c.0),
        connection_request.map(|c| c.1),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Mutable device state re-read under a row lock (see docs/adr/0017-locking.md).
#[derive(Debug, Clone)]
pub struct Locked {
    pub current_job: Option<CurrentJob>,
    pub job_history: JobHistory,
    pub overrides: Values,
}

/// Locks the device row for the rest of `tx` (`SELECT … FOR UPDATE`) and returns its mutable
/// state. Lock order everywhere: device row, then job rows.
pub async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    id: &DeviceId,
) -> StorageResult<Option<Locked>> {
    Ok(sqlx::query!(
        r#"SELECT current_job AS "current_job: Json<CurrentJob>", job_history AS "job_history: Json<JobHistory>",
                  overrides AS "overrides: Json<Values>"
           FROM devices WHERE device_id = $1 FOR UPDATE"#,
        id as &DeviceId
    )
    .fetch_optional(&mut **tx)
    .await?
    .map(|r| Locked {
        current_job: r.current_job.map(|j| j.0),
        job_history: r.job_history.0,
        overrides: r.overrides.0,
    }))
}

/// What a connection request needs to know about a device.
#[derive(Debug, Clone)]
pub struct CrInfo {
    pub device_id: DeviceId,
    pub protocol: Protocol,
    pub connection_request_url: Option<String>,
    pub udp_connection_request_address: Option<String>,
    pub ip: Option<String>,
    pub cr_username: Option<String>,
    pub cr_password: Option<String>,
}

pub async fn cr_info(pool: &PgPool, id: &DeviceId) -> StorageResult<Option<CrInfo>> {
    sqlx::query!(
        r#"SELECT device_id AS "device_id: DeviceId", protocol, connection_request_url, udp_connection_request_address,
                  ip, cr_username, cr_password
           FROM devices WHERE device_id = $1"#,
        id as &DeviceId
    )
    .fetch_optional(pool)
    .await?
    .map(|r| {
        Ok(CrInfo {
            device_id: r.device_id,
            protocol: parse("devices", &r.protocol)?,
            connection_request_url: r.connection_request_url,
            udp_connection_request_address: r.udp_connection_request_address,
            ip: r.ip,
            cr_username: r.cr_username,
            cr_password: r.cr_password,
        })
    })
    .transpose()
}

/// Updates the UDP connection-request address learnt by the STUN server (TR-111 Part 2).
/// The device is identified by its STUN USERNAME, which ferroacs sets to the CR username.
pub async fn set_udp_binding(
    pool: &PgPool,
    stun_username: &str,
    address: &str,
) -> StorageResult<u64> {
    Ok(sqlx::query!(
        "UPDATE devices SET udp_connection_request_address = $2, updated_at = now()
         WHERE cr_username = $1 AND udp_connection_request_address IS DISTINCT FROM $2",
        stun_username,
        address
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Operator request for a one-shot disruptive action (FreeACS `Reset=1` / `Restart=1`).
pub async fn set_pending_action(
    pool: &PgPool,
    id: &DeviceId,
    action: Option<PendingAction>,
) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE devices SET pending_action = $2, updated_at = now() WHERE device_id = $1",
        id as &DeviceId,
        action.map(PendingAction::as_str),
    )
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("device"));
    }
    Ok(())
}

/// Provisioning mode (FreeACS `readall` / `regular`) and discovery request.
pub async fn set_mode(
    pool: &PgPool,
    id: &DeviceId,
    mode: ProvisioningMode,
    discover: bool,
) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE devices SET provisioning_mode = $2, discover_requested = discover_requested OR $3, updated_at = now()
         WHERE device_id = $1",
        id as &DeviceId,
        mode.as_str(),
        discover,
    )
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("device"));
    }
    Ok(())
}

/// Removes every stored parameter under the given object paths (before merging a fresh read of
/// those objects, so instances the device deleted do not linger).
pub async fn prune_objects(pool: &PgPool, id: &DeviceId, objects: &[String]) -> StorageResult<()> {
    if objects.is_empty() {
        return Ok(());
    }
    let patterns: Vec<String> = objects
        .iter()
        .map(|o| {
            format!(
                "{}%",
                o.replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            )
        })
        .collect();
    sqlx::query!(
        r#"UPDATE devices SET params = (
               SELECT coalesce(jsonb_object_agg(k, v), '{}'::jsonb) FROM jsonb_each(params) AS e(k, v)
               WHERE NOT (k LIKE ANY($2)))
           WHERE device_id = $1"#,
        id as &DeviceId,
        &patterns,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Full device view for the API/UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detail {
    pub summary: DeviceSummary,
    pub params: ParameterTree,
    pub overrides: Values,
    pub mode: ProvisioningMode,
    pub pending_action: Option<PendingAction>,
    pub current_job: Option<CurrentJob>,
    pub job_history: JobHistory,
    pub comment: String,
    pub inspection_message: Option<String>,
    pub first_seen_at: Option<OffsetDateTime>,
    pub periodic_interval: Option<i32>,
    pub connection_request_url: Option<String>,
    pub udp_connection_request_address: Option<String>,
}

pub async fn detail(pool: &PgPool, id: &DeviceId) -> StorageResult<Detail> {
    let r = sqlx::query!(
        r#"SELECT device_id AS "device_id: DeviceId", protocol, unit_type_id AS "unit_type_id: UnitTypeId",
                  profile_id AS "profile_id: ProfileId", serial, software_version, ip, last_inform_at, next_inform_due,
                  params AS "params: Json<ParameterTree>", overrides AS "overrides: Json<Values>", provisioning_mode,
                  pending_action, current_job AS "current_job: Json<CurrentJob>", job_history AS "job_history: Json<JobHistory>",
                  comment, inspection_message, first_seen_at, periodic_interval, connection_request_url,
                  udp_connection_request_address
           FROM devices WHERE device_id = $1"#,
        id as &DeviceId
    )
    .fetch_optional(pool)
    .await?
    .ok_or(StorageError::NotFound("device"))?;
    Ok(Detail {
        summary: DeviceSummary {
            device_id: r.device_id,
            protocol: parse("devices", &r.protocol)?,
            unit_type_id: r.unit_type_id,
            profile_id: r.profile_id,
            serial: r.serial,
            software_version: r.software_version,
            ip: r.ip,
            last_inform_at: r.last_inform_at,
            next_inform_due: r.next_inform_due,
        },
        params: r.params.0,
        overrides: r.overrides.0,
        mode: parse("devices", &r.provisioning_mode)?,
        pending_action: opt(r.pending_action.as_deref())?,
        current_job: r.current_job.map(|j| j.0),
        job_history: r.job_history.0,
        comment: r.comment,
        inspection_message: r.inspection_message,
        first_seen_at: r.first_seen_at,
        periodic_interval: r.periodic_interval,
        connection_request_url: r.connection_request_url,
        udp_connection_request_address: r.udp_connection_request_address,
    })
}

pub async fn set_override(
    pool: &PgPool,
    id: &DeviceId,
    path: &ParameterPath,
    value: &TypedValue,
) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE devices SET overrides = overrides || jsonb_build_object($2::text, $3::jsonb), updated_at = now() WHERE device_id = $1",
        id as &DeviceId,
        path.as_str(),
        Json(value) as _,
    )
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("device"));
    }
    Ok(())
}

/// Removes one override, or all of them with `None` (FreeACS `delallparams`).
pub async fn delete_override(
    pool: &PgPool,
    id: &DeviceId,
    path: Option<&ParameterPath>,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE devices SET overrides = CASE WHEN $2::text IS NULL THEN '{}'::jsonb ELSE overrides - $2::text END, updated_at = now()
         WHERE device_id = $1",
        id as &DeviceId,
        path.map(ParameterPath::as_str),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Moves a device to another profile of the same unit type (FreeACS `moveunit`).
pub async fn set_profile(pool: &PgPool, id: &DeviceId, profile: ProfileId) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE devices d SET profile_id = $2, updated_at = now() FROM profiles p
         WHERE d.device_id = $1 AND p.id = $2 AND p.unit_type_id = d.unit_type_id",
        id as &DeviceId,
        profile as ProfileId,
    )
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::Conflict(
            "device not found or profile belongs to another unit type".into(),
        ));
    }
    Ok(())
}

pub async fn set_comment(
    pool: &PgPool,
    id: &DeviceId,
    comment: &str,
    inspection: Option<&str>,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE devices SET comment = $2, inspection_message = $3, updated_at = now() WHERE device_id = $1",
        id as &DeviceId,
        comment,
        inspection,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Deletes all devices of a profile (FreeACS `delallunits`).
pub async fn delete_by_profile(pool: &PgPool, profile: ProfileId) -> StorageResult<u64> {
    Ok(sqlx::query!(
        "DELETE FROM devices WHERE profile_id = $1",
        profile as ProfileId
    )
    .execute(pool)
    .await?
    .rows_affected())
}
