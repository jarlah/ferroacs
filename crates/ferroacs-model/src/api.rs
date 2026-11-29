//! Plain data types shared by storage, the REST API, the CLI and the (wasm) UI. Changing one
//! of these breaks every consumer at compile time.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::device::{FileKind, FileRef, PendingAction, Protocol, ProvisioningMode, Quirks};
use crate::group::GroupFilter;
use crate::ids::{
    DeviceId, FileId, FileName, GroupId, GroupName, HeartbeatId, JobId, JobName, Name, OidcSubject,
    Oui, ProductClass, ProfileId, ProfileName, ProviderId, SerialNumber, SoftwareVersion,
    SyslogEventId, TriggerId, UnitTypeId, UnitTypeName, UserId, Username,
};
use crate::job::{
    CurrentJob, DeviceJobStatus, JobCounters, JobHistory, JobKind, JobStatus, Repeat, Stage,
    StopRules,
};
use crate::param::{ParameterPath, ParameterTree, TypedValue};
use crate::schema::Schema;
use crate::syslog_expr::SyslogExpr;
use crate::trigger::{NotifyType, StorePolicy, Thresholds, TriggerAction, TriggerKind};
use crate::window::{ActionClass, ServiceWindowPolicy};

/// Desired values: path → typed value.
pub type Values = BTreeMap<ParameterPath, TypedValue>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitType {
    pub id: UnitTypeId,
    pub name: UnitTypeName,
    pub vendor: String,
    pub description: String,
    pub protocol: Protocol,
    pub schema: Schema,
    pub quirks: Quirks,
    pub version_quirks: BTreeMap<String, Quirks>,
}

impl UnitType {
    /// Quirks for a software version: a version-specific entry replaces the unit type's
    /// (FreeACS `quirks.<unittype>.<version>` semantics).
    pub fn quirks_for(&self, version: Option<&SoftwareVersion>) -> &Quirks {
        version
            .and_then(|v| self.version_quirks.get(v.as_str()))
            .unwrap_or(&self.quirks)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: ProfileId,
    pub unit_type_id: UnitTypeId,
    pub name: ProfileName,
    pub params: Values,
    pub service_window: ServiceWindowPolicy,
    pub firmware_file_id: Option<FileId>,
    pub rules: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub unit_type_id: UnitTypeId,
    pub name: GroupName,
    pub description: String,
    pub parent_id: Option<GroupId>,
    pub profile_id: Option<ProfileId>,
    pub filter: GroupFilter,
    pub effective_filter: GroupFilter,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupInput {
    pub name: GroupName,
    pub description: String,
    pub parent_id: Option<GroupId>,
    pub profile_id: Option<ProfileId>,
    pub filter: GroupFilter,
}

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
    #[serde(default)]
    pub debug_until: Option<OffsetDateTime>,
}

/// One raw protocol exchange captured while `debug_until` is active (P-21).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLogEntry {
    pub time: OffsetDateTime,
    pub direction: String,
    pub body: String,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: JobId,
    pub unit_type_id: UnitTypeId,
    pub group_id: GroupId,
    pub name: JobName,
    pub description: String,
    pub kind: JobKind,
    pub class: ActionClass,
    pub status: JobStatus,
    pub file_id: Option<FileId>,
    pub params: Values,
    pub stop_rules: StopRules,
    pub unconfirmed_timeout_secs: u32,
    pub depends_on: Option<JobId>,
    pub repeat_count: Option<u32>,
    pub repeat_interval_secs: Option<u32>,
    pub stages: Vec<Stage>,
    pub current_stage: u32,
    pub stage_filled_at: Option<OffsetDateTime>,
    pub stage_limit: Option<i64>,
    pub started_count: i64,
    pub counters: JobCounters,
    pub paused_reason: Option<String>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub completed_at: Option<OffsetDateTime>,
}

/// Operator input for creating or editing a job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobInput {
    pub name: JobName,
    pub description: String,
    pub group_id: GroupId,
    pub kind: JobKind,
    /// Defaults to the kind's class.
    pub class: Option<ActionClass>,
    pub file_id: Option<FileId>,
    pub params: Values,
    pub stop_rules: StopRules,
    pub unconfirmed_timeout_secs: u32,
    pub depends_on: Option<JobId>,
    pub repeat_count: Option<u32>,
    pub repeat_interval_secs: Option<u32>,
    pub stages: Vec<Stage>,
}

impl JobInput {
    /// Cross-field validation that types alone cannot express.
    pub fn validate(&self) -> Result<(), String> {
        if self.kind.requires_file() && self.file_id.is_none() {
            return Err(format!("{} jobs need a file", self.kind.as_str()));
        }
        if self.kind != JobKind::Config && !self.params.is_empty() {
            return Err("only config jobs take parameters".into());
        }
        if self.kind == JobKind::Config && self.params.is_empty() {
            return Err("config jobs need at least one parameter".into());
        }
        if self.repeat_count.is_some() != self.repeat_interval_secs.is_some() {
            return Err("repeat count and interval go together".into());
        }
        if self.unconfirmed_timeout_secs < 60 {
            return Err("unconfirmed timeout must be at least 60 seconds".into());
        }
        Ok(())
    }
}

/// A device's run of a job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobDevice {
    pub device_id: DeviceId,
    pub status: DeviceJobStatus,
    pub runs: i32,
    pub reason: Option<String>,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub id: FileId,
    pub unit_type_id: UnitTypeId,
    pub name: FileName,
    pub kind: FileKind,
    pub version: Option<SoftwareVersion>,
    pub description: String,
    pub target_name: Option<String>,
    pub size: i64,
    pub sha256: String,
    pub owner: Option<String>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub time: OffsetDateTime,
    pub device_id: Option<String>,
    pub ip: String,
    pub facility: i16,
    pub severity: i16,
    pub hostname: String,
    pub tag: String,
    pub message: String,
    pub event_no: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyslogEvent {
    pub id: SyslogEventId,
    pub unit_type_id: UnitTypeId,
    pub event_no: i32,
    pub name: Name,
    pub description: String,
    pub group_id: Option<GroupId>,
    pub expression: SyslogExpr,
    pub store_policy: StorePolicy,
    pub delete_limit: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyslogEventInput {
    pub event_no: i32,
    pub name: Name,
    pub description: String,
    pub group_id: Option<GroupId>,
    pub expression: SyslogExpr,
    pub store_policy: StorePolicy,
    pub delete_limit: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub id: HeartbeatId,
    pub unit_type_id: UnitTypeId,
    pub name: Name,
    pub group_id: GroupId,
    pub expression: SyslogExpr,
    pub timeout_hours: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatInput {
    pub name: Name,
    pub group_id: GroupId,
    pub expression: SyslogExpr,
    pub timeout_hours: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trigger {
    pub id: TriggerId,
    pub unit_type_id: UnitTypeId,
    pub name: Name,
    pub description: String,
    pub kind: TriggerKind,
    pub notify: NotifyType,
    pub active: bool,
    pub group_id: Option<GroupId>,
    pub parent_id: Option<TriggerId>,
    pub syslog_event_id: Option<SyslogEventId>,
    pub eval_period_minutes: i32,
    pub notify_interval_hours: Option<i32>,
    pub thresholds: Thresholds,
    pub actions: Vec<TriggerAction>,
    pub last_notified_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerInput {
    pub name: Name,
    pub description: String,
    pub kind: TriggerKind,
    pub notify: NotifyType,
    pub active: bool,
    pub group_id: Option<GroupId>,
    pub parent_id: Option<TriggerId>,
    pub syslog_event_id: Option<SyslogEventId>,
    pub eval_period_minutes: i32,
    pub notify_interval_hours: Option<i32>,
    pub thresholds: Thresholds,
    pub actions: Vec<TriggerAction>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Release {
    pub id: i64,
    pub trigger_id: TriggerId,
    pub no_events: i32,
    pub no_events_per_device: i32,
    pub no_devices: i32,
    pub first_event_at: OffsetDateTime,
    pub released_at: OffsetDateTime,
    pub notified_at: Option<OffsetDateTime>,
    pub action_results: serde_json::Value,
}

/// What a user may do (FreeACS: admin flag + access list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Everything, including users and permissions.
    Admin,
    /// Read and write within the permitted unit types/profiles.
    Operator,
    /// Read within the permitted unit types/profiles.
    ReadOnly,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::ReadOnly => "read_only",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = crate::ids::InvalidValue;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "admin" => Ok(Self::Admin),
            "operator" => Ok(Self::Operator),
            "read_only" => Ok(Self::ReadOnly),
            _ => Err(crate::ids::InvalidValue::new("role", "unknown", s)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: Username,
    pub full_name: String,
    pub role: Role,
}

/// The identity at an IdP that a user is linked to. Keyed by issuer, not by provider id, so
/// links survive a rename of the provider's config table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIdentity {
    /// The `iss` claim the subject belongs to.
    pub issuer: String,
    pub subject: OidcSubject,
}

/// The non-secret part of a configured OIDC provider that user management needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub id: ProviderId,
    pub display_name: String,
    pub issuer: String,
    /// The provider's `scope_map` decides the scopes of its users, who cannot be given any
    /// here.
    pub manages_scopes: bool,
}

/// `GET /api/v1/auth/config`: what a client needs to know before it can sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    /// Whether people sign in through an identity provider; otherwise with a password.
    pub oidc: bool,
    /// The providers `ferroacs login` can use, in file order.
    pub providers: Vec<CliProvider>,
}

/// The non-secret part of a provider that a command-line client signs in with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliProvider {
    pub id: ProviderId,
    pub display_name: String,
    pub issuer: String,
    pub cli: PublicClient,
    /// The `aud` the server requires on access tokens; absent when it accepts none from this
    /// provider.
    pub audience: Option<String>,
}

/// A public OAuth client: it has no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicClient {
    pub client_id: String,
    pub scopes: Vec<String>,
}

/// Why an OIDC login did not end in a session. The sign-in page gets the code in its
/// `error` query parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFailure {
    ProviderUnavailable,
    ProviderMismatch,
    InvalidState,
    AccessDenied,
    IdpError,
    LoginFailed,
    NotProvisioned,
    NoRole,
    UsernameTaken,
    InvalidUsername,
}

impl LoginFailure {
    pub const ALL: [Self; 10] = [
        Self::ProviderUnavailable,
        Self::ProviderMismatch,
        Self::InvalidState,
        Self::AccessDenied,
        Self::IdpError,
        Self::LoginFailed,
        Self::NotProvisioned,
        Self::NoRole,
        Self::UsernameTaken,
        Self::InvalidUsername,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::ProviderUnavailable => "provider_unavailable",
            Self::ProviderMismatch => "provider_mismatch",
            Self::InvalidState => "invalid_state",
            Self::AccessDenied => "access_denied",
            Self::IdpError => "idp_error",
            Self::LoginFailed => "login_failed",
            Self::NotProvisioned => "not_provisioned",
            Self::NoRole => "no_role",
            Self::UsernameTaken => "username_taken",
            Self::InvalidUsername => "invalid_username",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.code() == code)
    }

    /// What the person signing in is told.
    pub const fn message(self) -> &'static str {
        match self {
            Self::ProviderUnavailable => {
                "The identity provider is not available. Try again in a moment."
            }
            Self::ProviderMismatch => {
                "The answer came from another identity provider than the one you started with."
            }
            Self::InvalidState => {
                "The sign-in expired or was started in another browser. Please try again."
            }
            Self::AccessDenied => "The identity provider did not grant access.",
            Self::IdpError => "The identity provider reported an error.",
            Self::LoginFailed => "Sign-in failed. Please try again.",
            Self::NotProvisioned => "Not provisioned in ferroacs; ask an administrator.",
            Self::NoRole => {
                "Your account has no role in ferroacs; ask an administrator for access."
            }
            Self::UsernameTaken => {
                "Your username belongs to another ferroacs account; ask an administrator."
            }
            Self::InvalidUsername => {
                "Your username cannot be used in ferroacs; ask an administrator."
            }
        }
    }
}

/// What changing a user's identity took away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revoked {
    pub sessions: u64,
    pub api_tokens: u64,
}

/// A permission: a unit type, optionally narrowed to one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub unit_type_id: UnitTypeId,
    pub profile_id: Option<ProfileId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub id: i64,
    pub user_id: UserId,
    pub name: String,
    /// Made by signing in with a password, not as a personal API token.
    pub password_login: bool,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
}

/// A signed-in UI session, as admins and its user see it. It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSession {
    /// Hash of the session cookie: it names the session, and cannot be used to sign in.
    pub id_hash: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// The latest request made with it, recorded at most every five minutes.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// The identity provider's id of the session it came from, if the provider gave one.
    pub oidc_sid: Option<String>,
}

/// An authenticated caller and what they may touch. One implementation for the REST API and
/// the UI's server functions, so their permissions cannot drift apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub user: User,
    /// `None` for admins (everything).
    pub scopes: Option<Vec<Scope>>,
}

impl Principal {
    pub fn is_admin(&self) -> bool {
        self.user.role == Role::Admin
    }

    pub fn can_see(&self, ut: UnitTypeId) -> bool {
        self.scopes
            .as_ref()
            .is_none_or(|s| s.iter().any(|x| x.unit_type_id == ut))
    }

    /// Read access to (unit type, profile).
    pub fn can_read(&self, ut: UnitTypeId, profile: Option<ProfileId>) -> bool {
        self.scopes.as_ref().is_none_or(|s| {
            s.iter().any(|x| {
                x.unit_type_id == ut
                    && (x.profile_id.is_none() || profile.is_none() || x.profile_id == profile)
            })
        })
    }

    /// Write access to (unit type, profile); unit-type-wide changes need a unit-type-wide scope.
    pub fn can_write(&self, ut: UnitTypeId, profile: Option<ProfileId>) -> bool {
        self.user.role != Role::ReadOnly
            && self.scopes.as_ref().is_none_or(|s| {
                s.iter().any(|x| {
                    x.unit_type_id == ut
                        && (x.profile_id.is_none()
                            || (profile.is_some() && x.profile_id == profile))
                })
            })
    }
}

/// Headline numbers for the dashboard (UI-16).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardStats {
    pub devices: i64,
    pub active_24h: i64,
    pub unit_types: i64,
    pub jobs_running: i64,
    pub sessions_24h: i64,
    pub errors_24h: i64,
    pub syslog_24h: i64,
}

/// One point of a bucketed series: `key` distinguishes series (outcome, severity, …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeriesPoint {
    pub bucket: OffsetDateTime,
    pub key: String,
    pub value: i64,
}

/// A labelled count (software versions, profiles, …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Count {
    pub key: String,
    pub value: i64,
}

/// Full unit-type bundle for export/import (D-13, FreeACS `unittypeexport` / `unittypeimport`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitTypeExport {
    pub unit_type: UnitType,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub groups: Vec<Group>,
}

/// A server node and its last heartbeat (M-01, UI-17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub node_id: String,
    pub hostname: String,
    pub version: String,
    pub started_at: OffsetDateTime,
    pub heartbeat_at: OffsetDateTime,
}

/// Execution status of an on-demand TR-069 / TR-369 command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCommandStatus {
    Pending,
    Sent,
    Completed,
    Failed,
}

impl DeviceCommandStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

impl std::str::FromStr for DeviceCommandStatus {
    type Err = crate::ids::InvalidValue;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "sent" => Ok(Self::Sent),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            _ => Err(crate::ids::InvalidValue::new(
                "command_status",
                "unknown",
                s,
            )),
        }
    }
}

/// Input entry for CWMP `SetParameterAttributes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAttrInput {
    pub name: String,
    #[serde(default)]
    pub notification_change: bool,
    #[serde(default)]
    pub notification: u8,
    #[serde(default)]
    pub access_list_change: bool,
    #[serde(default)]
    pub access_list: Vec<String>,
}

/// Input operation for CWMP `ChangeDUState`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DuOpInput {
    Install {
        url: String,
        #[serde(default)]
        uuid: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        execution_env_ref: String,
    },
    Update {
        #[serde(default)]
        uuid: String,
        #[serde(default)]
        version: String,
        #[serde(default)]
        url: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
    },
    Uninstall {
        #[serde(default)]
        url: String,
        #[serde(default)]
        uuid: String,
        #[serde(default)]
        version: String,
        #[serde(default)]
        execution_env_ref: String,
    },
}

const fn default_true() -> bool {
    true
}

/// On-demand TR-069 / TR-369 command payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeviceCommandKind {
    /// CWMP `AddObject` (with optional follow-up SPV for `params`) or USP `Add`.
    AddObject {
        object: String,
        #[serde(default)]
        params: BTreeMap<String, String>,
    },
    /// CWMP `DeleteObject` or USP `Delete`.
    DeleteObject { object: String },
    /// USP `Operate` (e.g. `Device.SelfTestDiagnostics()`, `Device.IP.Diagnostics.IPPing()`).
    Operate {
        command: String,
        #[serde(default)]
        args: BTreeMap<String, String>,
    },
    /// USP `GetInstances` (with CWMP `GetParameterNames` fallback).
    GetInstances {
        paths: Vec<String>,
        #[serde(default)]
        first_level_only: bool,
    },
    /// CWMP `GetParameterAttributes`.
    GetAttributes { names: Vec<String> },
    /// CWMP `SetParameterAttributes`.
    SetAttributes { attrs: Vec<SetAttrInput> },
    /// CWMP `Upload` to the ACS upload sink (`/uploads/{id}/{token}`).
    Upload {
        file_type: String,
        #[serde(default)]
        delay_seconds: u32,
    },
    /// CWMP `ScheduleInform`.
    ScheduleInform { delay_seconds: u32 },
    /// CWMP `ChangeDUState` (install / update / uninstall deployment units).
    ChangeDuState { operations: Vec<DuOpInput> },
    /// USP `GetSupportedProtocol`.
    GetSupportedProtocol,
    /// USP `Add` on `Device.LocalAgent.Subscription.`.
    Subscribe {
        id: String,
        notif_type: String,
        reference_list: String,
        #[serde(default = "default_true")]
        persistent: bool,
    },
    /// USP `Delete` matching a `Device.LocalAgent.Subscription.` instance by `ID`.
    Unsubscribe { id: String },
}

impl DeviceCommandKind {
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::AddObject { .. } => "add_object",
            Self::DeleteObject { .. } => "delete_object",
            Self::Operate { .. } => "operate",
            Self::GetInstances { .. } => "get_instances",
            Self::GetAttributes { .. } => "get_attributes",
            Self::SetAttributes { .. } => "set_attributes",
            Self::Upload { .. } => "upload",
            Self::ScheduleInform { .. } => "schedule_inform",
            Self::ChangeDuState { .. } => "change_du_state",
            Self::GetSupportedProtocol => "get_supported_protocol",
            Self::Subscribe { .. } => "subscribe",
            Self::Unsubscribe { .. } => "unsubscribe",
        }
    }
}

/// Request body for `POST /api/v1/devices/{id}/commands`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewDeviceCommand {
    #[serde(flatten)]
    pub command: DeviceCommandKind,
    #[serde(default)]
    pub kick: bool,
}

/// Persisted on-demand device command record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceCommand {
    pub id: i64,
    pub device_id: DeviceId,
    pub kind: String,
    pub status: DeviceCommandStatus,
    pub command_key: Option<String>,
    pub payload: DeviceCommandKind,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
    pub created_by: Option<String>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_device_command_roundtrip() {
        let cases = [
            NewDeviceCommand {
                command: DeviceCommandKind::GetSupportedProtocol,
                kick: true,
            },
            NewDeviceCommand {
                command: DeviceCommandKind::Operate {
                    command: "Device.SelfTestDiagnostics()".into(),
                    args: BTreeMap::new(),
                },
                kick: false,
            },
            NewDeviceCommand {
                command: DeviceCommandKind::AddObject {
                    object: "Device.NAT.PortMapping.".into(),
                    params: BTreeMap::from([("Enable".into(), "true".into())]),
                },
                kick: true,
            },
        ];
        for c in cases {
            let json = serde_json::to_string(&c).unwrap();
            let back: NewDeviceCommand = serde_json::from_str(&json).unwrap();
            assert_eq!(back, c);
        }
    }
}
