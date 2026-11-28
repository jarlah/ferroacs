//! Jobs: kinds, statuses, stop rules, staged rollout, selection and verification.
//!
//! Selection and verification are pure functions; storage supplies the inputs and performs the
//! atomic admission (`started_count < cap`) for staged rollouts.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::ids::{CommandKey, DeviceId, InvalidValue, JobId, ParameterKey, SoftwareVersion};
use crate::window::{ActionClass, MIN_PERIODIC_INTERVAL, ServiceWindowPolicy};

/// What a job does to each device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    /// Apply the job's parameter values.
    Config,
    /// Send a connection request to every device in the group.
    Kick,
    /// Factory reset.
    Reset,
    /// Reboot.
    Restart,
    /// Firmware upgrade from the job's file.
    Software,
    /// Download of a vendor configuration file (FreeACS `TR069_SCRIPT`).
    VendorConfig,
}

impl JobKind {
    pub const ALL: [Self; 6] = [
        Self::Config,
        Self::Kick,
        Self::Reset,
        Self::Restart,
        Self::Software,
        Self::VendorConfig,
    ];

    /// Service window class unless the job overrides it.
    pub const fn default_class(self) -> ActionClass {
        match self {
            Self::Config | Self::Kick => ActionClass::Regular,
            Self::Reset | Self::Restart | Self::Software | Self::VendorConfig => {
                ActionClass::Disruptive
            }
        }
    }

    pub const fn requires_file(self) -> bool {
        match self {
            Self::Software | Self::VendorConfig => true,
            Self::Config | Self::Kick | Self::Reset | Self::Restart => false,
        }
    }

    pub const fn is_download(self) -> bool {
        self.requires_file()
    }

    /// Whether the job runs inside device sessions (KICK is driven server-side).
    pub const fn runs_in_session(self) -> bool {
        match self {
            Self::Kick => false,
            Self::Config | Self::Reset | Self::Restart | Self::Software | Self::VendorConfig => {
                true
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Kick => "kick",
            Self::Reset => "reset",
            Self::Restart => "restart",
            Self::Software => "software",
            Self::VendorConfig => "vendor_config",
        }
    }
}

impl FromStr for JobKind {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| InvalidValue::new("job kind", "unknown", s))
    }
}

/// Lifecycle of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Ready,
    Started,
    Paused,
    Completed,
}

impl JobStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Started => "started",
            Self::Paused => "paused",
            Self::Completed => "completed",
        }
    }

    /// Legal operator transitions. `Completed` is terminal.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Ready | Self::Paused, Self::Started)
                | (Self::Started, Self::Paused)
                | (Self::Ready | Self::Started | Self::Paused, Self::Completed)
        )
    }
}

impl FromStr for JobStatus {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        [Self::Ready, Self::Started, Self::Paused, Self::Completed]
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| InvalidValue::new("job status", "unknown", s))
    }
}

/// Per-device outcome of a job run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceJobStatus {
    Started,
    CompletedOk,
    ConfirmedFailed,
    UnconfirmedFailed,
    Stopped,
}

impl DeviceJobStatus {
    pub const ALL: [Self; 5] = [
        Self::Started,
        Self::CompletedOk,
        Self::ConfirmedFailed,
        Self::UnconfirmedFailed,
        Self::Stopped,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::CompletedOk => "completed_ok",
            Self::ConfirmedFailed => "confirmed_failed",
            Self::UnconfirmedFailed => "unconfirmed_failed",
            Self::Stopped => "stopped",
        }
    }

    pub const fn is_failure(self) -> bool {
        match self {
            Self::ConfirmedFailed | Self::UnconfirmedFailed => true,
            Self::Started | Self::CompletedOk | Self::Stopped => false,
        }
    }
}

impl FromStr for DeviceJobStatus {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| InvalidValue::new("device job status", "unknown", s))
    }
}

/// Which failures a stop rule counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// `a`
    Any,
    /// `c`
    Confirmed,
    /// `u`
    Unconfirmed,
}

impl FailureKind {
    fn letter(self) -> char {
        match self {
            Self::Any => 'a',
            Self::Confirmed => 'c',
            Self::Unconfirmed => 'u',
        }
    }

    fn counts(self, s: DeviceJobStatus) -> bool {
        match self {
            Self::Any => s.is_failure(),
            Self::Confirmed => s == DeviceJobStatus::ConfirmedFailed,
            Self::Unconfirmed => s == DeviceJobStatus::UnconfirmedFailed,
        }
    }
}

/// A job stop rule (FreeACS syntax `([acunt])(\d+)/?(\d*)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum StopRule {
    /// Pause after `count` failures in total (`aN`, `cN`, `uN`).
    Failures { kind: FailureKind, count: u32 },
    /// Pause after `count` failures among the last `window` results (`aN/M`, …);
    /// `2 <= count < window`, `3 <= window <= 10000`.
    FailureRate {
        kind: FailureKind,
        count: u32,
        window: u32,
    },
    /// Pause after `count` devices processed the job (`nN`), OK or failed.
    Processed { count: u32 },
    /// Pause at a deadline (`tN`, N = Unix time in milliseconds, as in FreeACS).
    Deadline {
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
    },
}

impl FromStr for StopRule {
    type Err = InvalidValue;
    fn from_str(raw: &str) -> Result<Self, InvalidValue> {
        let err = |r| InvalidValue::new("stop rule", r, raw);
        let s = raw.trim();
        let mut chars = s.chars();
        let letter = chars.next().ok_or_else(|| err("empty"))?;
        let rest = chars.as_str();
        let (n, m) = match rest.split_once('/') {
            Some((n, m)) => (n, Some(m)),
            None => (rest, None),
        };
        let n: u64 = n.parse().map_err(|_| err("expected a number"))?;
        let m: Option<u32> = m
            .map(|m| m.parse().map_err(|_| err("expected a number after '/'")))
            .transpose()?;
        let kind = match letter {
            'a' => Some(FailureKind::Any),
            'c' => Some(FailureKind::Confirmed),
            'u' => Some(FailureKind::Unconfirmed),
            _ => None,
        };
        match (letter, kind, m) {
            (_, Some(kind), None) => Ok(Self::Failures {
                kind,
                count: u32::try_from(n).map_err(|_| err("too large"))?,
            }),
            (_, Some(kind), Some(window)) => {
                let count = u32::try_from(n).map_err(|_| err("too large"))?;
                if !(3..=10_000).contains(&window) || count < 2 || count >= window {
                    return Err(err("fraction rules need 2 <= N < M and 3 <= M <= 10000"));
                }
                Ok(Self::FailureRate {
                    kind,
                    count,
                    window,
                })
            }
            ('n', None, None) => Ok(Self::Processed {
                count: u32::try_from(n).map_err(|_| err("too large"))?,
            }),
            ('t', None, None) => {
                let ms = i128::from(n) * 1_000_000;
                let at = OffsetDateTime::from_unix_timestamp_nanos(ms)
                    .map_err(|_| err("timestamp out of range"))?;
                Ok(Self::Deadline { at })
            }
            _ => Err(err("expected a, c, u, n or t followed by a number")),
        }
    }
}

impl fmt::Display for StopRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failures { kind, count } => write!(f, "{}{count}", kind.letter()),
            Self::FailureRate {
                kind,
                count,
                window,
            } => write!(f, "{}{count}/{window}", kind.letter()),
            Self::Processed { count } => write!(f, "n{count}"),
            Self::Deadline { at } => write!(f, "t{}", at.unix_timestamp_nanos() / 1_000_000),
        }
    }
}

/// Aggregated results of a job used to evaluate stop rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobCounters {
    pub completed_ok: u64,
    pub confirmed_failed: u64,
    pub unconfirmed_failed: u64,
}

impl JobCounters {
    pub fn processed(&self) -> u64 {
        self.completed_ok + self.confirmed_failed + self.unconfirmed_failed
    }

    fn failures(&self, kind: FailureKind) -> u64 {
        match kind {
            FailureKind::Any => self.confirmed_failed + self.unconfirmed_failed,
            FailureKind::Confirmed => self.confirmed_failed,
            FailureKind::Unconfirmed => self.unconfirmed_failed,
        }
    }
}

/// Parsed stop rules of a job. Serialised in the FreeACS syntax (`"a10/100,n500"`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StopRules(pub Vec<StopRule>);

impl TryFrom<String> for StopRules {
    type Error = InvalidValue;
    fn try_from(s: String) -> Result<Self, InvalidValue> {
        s.parse()
    }
}

impl From<StopRules> for String {
    fn from(r: StopRules) -> String {
        r.to_string()
    }
}

impl FromStr for StopRules {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        s.split([',', ' '])
            .filter(|p| !p.trim().is_empty())
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }
}

impl fmt::Display for StopRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, r) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{r}")?;
        }
        Ok(())
    }
}

impl StopRules {
    /// Largest window any fraction rule needs (how many recent results storage must load).
    pub fn max_window(&self) -> u32 {
        self.0
            .iter()
            .map(|r| match r {
                StopRule::FailureRate { window, .. } => *window,
                StopRule::Failures { .. }
                | StopRule::Processed { .. }
                | StopRule::Deadline { .. } => 0,
            })
            .max()
            .unwrap_or(0)
    }

    /// First tripped rule, if any. `recent` holds finished results, newest first.
    pub fn tripped(
        &self,
        counters: &JobCounters,
        recent: &[DeviceJobStatus],
        now: OffsetDateTime,
    ) -> Option<StopRule> {
        self.0.iter().copied().find(|rule| match rule {
            StopRule::Deadline { at } => now >= *at,
            StopRule::Failures { kind, count } => counters.failures(*kind) >= u64::from(*count),
            StopRule::Processed { count } => counters.processed() >= u64::from(*count),
            StopRule::FailureRate {
                kind,
                count,
                window,
            } => {
                let w = usize::try_from(*window).unwrap_or(usize::MAX);
                let fails = recent.iter().take(w).filter(|s| kind.counts(**s)).count();
                fails >= usize::try_from(*count).unwrap_or(usize::MAX)
            }
        })
    }
}

/// Cap of one rollout stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum StageCap {
    /// Percent of the target group (1..=100); also restricts eligibility to the canary bucket.
    Percent(u8),
    /// Absolute number of devices.
    Count(u32),
}

/// One rollout stage (ADR-0008).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Stage {
    pub cap: StageCap,
    /// Minimum time after the stage filled before the next stage opens.
    pub soak_secs: u32,
}

impl Stage {
    /// Number of devices that may have started the job when this stage is active.
    pub fn limit(&self, group_size: u64) -> u64 {
        match self.cap {
            StageCap::Percent(p) => (group_size * u64::from(p.min(100))).div_ceil(100),
            StageCap::Count(n) => u64::from(n),
        }
    }

    /// Whether a device is in the canary population of this stage.
    pub fn admits(&self, bucket: CanaryBucket) -> bool {
        match self.cap {
            StageCap::Percent(p) => bucket.0 < u16::from(p.min(100)) * 100,
            StageCap::Count(_) => true,
        }
    }
}

/// Deterministic per-(device, job) bucket in `0..10000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanaryBucket(pub u16);

impl CanaryBucket {
    pub fn of(device: &DeviceId, job: JobId) -> Self {
        let mut h = Sha256::new();
        h.update(device.as_str().as_bytes());
        h.update([0]);
        h.update(job.get().to_be_bytes());
        let d = h.finalize();
        let v = u16::from_be_bytes([d[0], d[1]]);
        Self(v % 10_000)
    }
}

/// Repeat schedule of a repeatable job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Repeat {
    /// Runs per device (≥ 1).
    pub count: u32,
    pub interval_secs: u32,
}

/// A job as seen by the selection logic during a device session.
#[derive(Debug, Clone, PartialEq)]
pub struct JobCandidate {
    pub id: JobId,
    pub kind: JobKind,
    pub class: ActionClass,
    pub status: JobStatus,
    pub depends_on: Option<JobId>,
    pub repeat: Option<Repeat>,
    /// Evaluated by the caller with the job group's effective filter.
    pub group_match: bool,
    /// Canary eligibility for the current stage (true when the job has no stages).
    pub stage_admits: bool,
}

/// What a device remembers about a job (one entry per job; latest run).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobHistoryEntry {
    pub runs: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub last_run: OffsetDateTime,
    pub last_status: DeviceJobStatus,
}

pub type JobHistory = BTreeMap<JobId, JobHistoryEntry>;

/// Result of job selection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JobSelection {
    /// Jobs that may run now, in priority order. Storage tries to admit them in order.
    pub runnable: Vec<JobId>,
    /// Seconds until the earliest job that is due later (feeds the PII decision).
    pub next_due_secs: Option<u32>,
}

/// Inputs that do not depend on the job.
#[derive(Debug, Clone, Copy)]
pub struct SelectionContext<'a> {
    pub now: OffsetDateTime,
    pub windows: &'a ServiceWindowPolicy,
    pub downloads_available: bool,
    /// The previous session ran a disruptive job: ignore the window for follow-ups.
    pub in_disruptive_chain: bool,
}

/// Port of FreeACS `JobLogic.getJob` with fixes:
/// - a dependency is satisfied only if the dependency *completed OK* on this device (FreeACS
///   accepted any history entry, including failures);
/// - the concurrent download limit is cluster-wide (`downloads_available` comes from Postgres).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn select_jobs(
    candidates: &[JobCandidate],
    history: &JobHistory,
    ctx: SelectionContext<'_>,
) -> JobSelection {
    let mut runnable: Vec<(u8, OffsetDateTime, JobId)> = Vec::new();
    let mut next_due: Option<u32> = None;
    let mut note_due = |secs: u32| {
        next_due = Some(next_due.map_or(secs, |d| d.min(secs)));
    };
    for job in candidates {
        if job.status != JobStatus::Started || !job.kind.runs_in_session() || !job.group_match {
            continue;
        }
        if !job.stage_admits {
            continue;
        }
        if let Some(dep) = job.depends_on {
            let ok = history
                .get(&dep)
                .is_some_and(|h| h.last_status == DeviceJobStatus::CompletedOk);
            if !ok {
                continue;
            }
        }
        let entry = history.get(&job.id);
        match (job.repeat, entry) {
            (None, Some(_)) => continue,
            (Some(r), Some(h)) if h.runs >= r.count => continue,
            (None | Some(_), None) | (Some(_), Some(_)) => {}
        }
        if job.kind.is_download() && !ctx.downloads_available {
            continue;
        }
        match job.repeat {
            Some(r) => {
                let last = entry.map(|h| h.last_run);
                let Some(nrt) = ctx.windows.next_repeat(
                    job.class,
                    ctx.now,
                    last,
                    Duration::seconds(i64::from(r.interval_secs)),
                ) else {
                    continue;
                };
                let secs = (nrt - ctx.now).whole_seconds().max(0);
                if secs > i64::from(MIN_PERIODIC_INTERVAL) {
                    note_due(u32::try_from(secs).unwrap_or(u32::MAX));
                } else {
                    runnable.push((2, nrt, job.id));
                }
            }
            None => {
                if !ctx.in_disruptive_chain && !ctx.windows.allows(job.class, ctx.now) {
                    note_due(ctx.windows.standard_pii(
                        job.class,
                        ctx.now,
                        crate::window::Jitter::MID,
                    ));
                } else {
                    let prio = u8::from(job.depends_on.is_some());
                    runnable.push((prio, ctx.now, job.id));
                }
            }
        }
    }
    // Priority: non-repeatable independent (0), non-repeatable dependent (1), then the
    // repeatable job due first (2). Only one repeatable job is offered, as in FreeACS.
    runnable.sort();
    let mut seen_repeatable = false;
    let runnable = runnable
        .into_iter()
        .filter(|(p, _, _)| {
            if *p == 2 {
                let first = !seen_repeatable;
                seen_repeatable = true;
                first
            } else {
                true
            }
        })
        .map(|(_, _, id)| id)
        .collect();
    JobSelection {
        runnable,
        next_due_secs: next_due,
    }
}

/// What the ACS expects to observe once a device has executed its current job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "expect", rename_all = "snake_case")]
pub enum Expectation {
    /// CWMP: ParameterKey reported in the next Inform; USP: Set response success.
    ParameterKey { key: ParameterKey },
    /// TransferComplete (CommandKey) without fault, then this software version.
    Firmware {
        command_key: CommandKey,
        version: Option<SoftwareVersion>,
    },
    /// TransferComplete (CommandKey) without fault.
    ConfigFile { command_key: CommandKey },
    /// `M Reboot` with this CommandKey, or a boot.
    Reboot { command_key: CommandKey },
    /// `0 BOOTSTRAP` (TR-069) / Boot! with FactoryReset cause (USP).
    FactoryReset,
    /// Nothing to verify (KICK, or the parameterkey quirk).
    Nothing,
}

/// A fault reported by the device (CWMP FaultStruct, USP error).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFault {
    pub code: u32,
    pub message: String,
}

/// Protocol-independent facts observed at the start of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DeviceEvent {
    Bootstrap,
    Boot,
    Periodic,
    Scheduled,
    ValueChange,
    ConnectionRequest,
    /// TR-069 `M Reboot` / USP Reboot() OperationComplete.
    RebootCompleted {
        command_key: Option<CommandKey>,
    },
    /// TR-069 TransferComplete / USP Download() OperationComplete.
    TransferComplete {
        command_key: Option<CommandKey>,
        fault: Option<DeviceFault>,
    },
    /// TR-069 `M ScheduleInform`, `8 DIAGNOSTICS COMPLETE`, vendor events, ...
    Other {
        code: String,
    },
}

/// The task a device is currently executing (stored in the device row): a job, or a
/// device-level action (operator reboot/reset, profile firmware target) when `job_id` is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentJob {
    pub job_id: Option<JobId>,
    pub kind: JobKind,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub expect: Expectation,
}

/// Verification result for the current job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    /// Finished with a status and an optional reason.
    Done(DeviceJobStatus, Option<String>),
    /// No evidence yet; keep STARTED (the unconfirmed-timeout sweeper ends it eventually).
    Pending,
}

/// Evidence available in a session.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    pub events: &'a [DeviceEvent],
    pub parameter_key: Option<&'a ParameterKey>,
    pub software_version: Option<&'a SoftwareVersion>,
}

fn transfer_result<'a>(
    events: &'a [DeviceEvent],
    key: &CommandKey,
) -> Option<Option<&'a DeviceFault>> {
    events.iter().find_map(|e| match e {
        DeviceEvent::TransferComplete { command_key, fault }
            if command_key.as_ref() == Some(key) =>
        {
            Some(fault.as_ref())
        }
        _ => None,
    })
}

/// Port of FreeACS `JobLogic.checkJobOK`, verifying against protocol evidence (SD-05, SD-24).
///
/// `job_status` is the job's current status, `None` for device-level tasks.
pub fn verify(
    current: &CurrentJob,
    job_status: Option<JobStatus>,
    ev: Evidence<'_>,
) -> Verification {
    if job_status.is_some_and(|s| s != JobStatus::Started) {
        return Verification::Done(
            DeviceJobStatus::Stopped,
            Some("job no longer started".into()),
        );
    }
    match &current.expect {
        Expectation::Nothing => Verification::Done(DeviceJobStatus::CompletedOk, None),
        Expectation::ParameterKey { key } => {
            if ev.parameter_key == Some(key) {
                Verification::Done(DeviceJobStatus::CompletedOk, None)
            } else {
                Verification::Done(
                    DeviceJobStatus::ConfirmedFailed,
                    Some(format!(
                        "ParameterKey is {:?}, expected {key}",
                        ev.parameter_key.map(ParameterKey::as_str)
                    )),
                )
            }
        }
        Expectation::Firmware {
            command_key,
            version,
        } => {
            let version_ok = version
                .as_ref()
                .is_some_and(|v| ev.software_version == Some(v));
            match transfer_result(ev.events, command_key) {
                Some(Some(fault)) => Verification::Done(
                    DeviceJobStatus::ConfirmedFailed,
                    Some(format!("transfer fault {}: {}", fault.code, fault.message)),
                ),
                Some(None) if version.is_none() || version_ok => {
                    Verification::Done(DeviceJobStatus::CompletedOk, None)
                }
                // USP reports OperationComplete before activating the image (ADR-0007): until the
                // device has rebooted, a successful transfer with the old version is pending.
                Some(None)
                    if !ev
                        .events
                        .iter()
                        .any(|e| matches!(e, DeviceEvent::Boot | DeviceEvent::Bootstrap)) =>
                {
                    Verification::Pending
                }
                Some(None) => Verification::Done(
                    DeviceJobStatus::ConfirmedFailed,
                    Some(format!(
                        "transfer OK but software version is {:?}",
                        ev.software_version.map(SoftwareVersion::as_str)
                    )),
                ),
                None if version_ok => Verification::Done(DeviceJobStatus::CompletedOk, None),
                None => Verification::Pending,
            }
        }
        Expectation::ConfigFile { command_key } => match transfer_result(ev.events, command_key) {
            Some(Some(fault)) => Verification::Done(
                DeviceJobStatus::ConfirmedFailed,
                Some(format!("transfer fault {}: {}", fault.code, fault.message)),
            ),
            Some(None) => Verification::Done(DeviceJobStatus::CompletedOk, None),
            None => Verification::Pending,
        },
        Expectation::Reboot { command_key } => {
            let rebooted = ev.events.iter().any(|e| match e {
                DeviceEvent::RebootCompleted { command_key: k } => {
                    k.is_none() || k.as_ref() == Some(command_key)
                }
                DeviceEvent::Boot | DeviceEvent::Bootstrap => true,
                _ => false,
            });
            if rebooted {
                Verification::Done(DeviceJobStatus::CompletedOk, None)
            } else {
                Verification::Pending
            }
        }
        Expectation::FactoryReset => {
            if ev.events.contains(&DeviceEvent::Bootstrap) {
                Verification::Done(DeviceJobStatus::CompletedOk, None)
            } else {
                Verification::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use time::macros::datetime;

    #[test]
    fn stop_rule_parsing() {
        assert_eq!(
            "a5".parse::<StopRule>().unwrap(),
            StopRule::Failures {
                kind: FailureKind::Any,
                count: 5
            }
        );
        assert_eq!(
            "c3/10".parse::<StopRule>().unwrap(),
            StopRule::FailureRate {
                kind: FailureKind::Confirmed,
                count: 3,
                window: 10
            }
        );
        assert!("a1/10".parse::<StopRule>().is_err());
        assert!("a10/10".parse::<StopRule>().is_err());
        assert!("a2/2".parse::<StopRule>().is_err());
        assert!("a2/10001".parse::<StopRule>().is_err());
        assert!("n5/10".parse::<StopRule>().is_err());
        assert!("x5".parse::<StopRule>().is_err());
        let rules: StopRules = "a5, n100 u2/5 t1800000000000".parse().unwrap();
        assert_eq!(rules.0.len(), 4);
        assert_eq!(rules.to_string(), "a5,n100,u2/5,t1800000000000");
        assert_eq!(rules.max_window(), 5);
    }

    #[test]
    fn stop_rule_tripping() {
        let rules: StopRules = "c2/4,n10".parse().unwrap();
        let now = datetime!(2026-11-30 0:00 UTC);
        use DeviceJobStatus as S;
        let c = JobCounters {
            completed_ok: 3,
            confirmed_failed: 2,
            unconfirmed_failed: 0,
        };
        assert_eq!(
            rules.tripped(
                &c,
                &[S::ConfirmedFailed, S::CompletedOk, S::ConfirmedFailed],
                now
            ),
            Some(rules.0[0])
        );
        assert_eq!(
            rules.tripped(
                &c,
                &[
                    S::CompletedOk,
                    S::CompletedOk,
                    S::CompletedOk,
                    S::CompletedOk,
                    S::ConfirmedFailed
                ],
                now
            ),
            None
        );
        let c10 = JobCounters {
            completed_ok: 10,
            ..JobCounters::default()
        };
        assert_eq!(rules.tripped(&c10, &[], now), Some(rules.0[1]));
    }

    fn cand(id: i64) -> JobCandidate {
        JobCandidate {
            id: JobId(id),
            kind: JobKind::Config,
            class: ActionClass::Regular,
            status: JobStatus::Started,
            depends_on: None,
            repeat: None,
            group_match: true,
            stage_admits: true,
        }
    }

    fn ctx(w: &ServiceWindowPolicy) -> SelectionContext<'_> {
        SelectionContext {
            now: datetime!(2026-11-30 10:00 UTC),
            windows: w,
            downloads_available: true,
            in_disruptive_chain: false,
        }
    }

    #[test]
    fn selection_priority_and_filters() {
        let w = ServiceWindowPolicy::default();
        let mut dep = cand(2);
        dep.depends_on = Some(JobId(9));
        let mut rep = cand(3);
        rep.repeat = Some(Repeat {
            count: 3,
            interval_secs: 60,
        });
        let mut nomatch = cand(4);
        nomatch.group_match = false;
        let mut dl = cand(5);
        dl.kind = JobKind::Software;
        dl.class = ActionClass::Disruptive;
        let mut history = JobHistory::new();
        history.insert(
            JobId(9),
            JobHistoryEntry {
                runs: 1,
                last_run: datetime!(2026-11-29 10:00 UTC),
                last_status: DeviceJobStatus::CompletedOk,
            },
        );
        let all = [rep.clone(), dep.clone(), cand(1), nomatch, dl];
        let mut c = ctx(&w);
        c.downloads_available = false;
        let sel = select_jobs(&all, &history, c);
        assert_eq!(sel.runnable, vec![JobId(1), JobId(2), JobId(3)]);

        // Failed dependency blocks (fix of FreeACS behaviour).
        history.get_mut(&JobId(9)).unwrap().last_status = DeviceJobStatus::ConfirmedFailed;
        let sel = select_jobs(&[dep], &history, ctx(&w));
        assert_eq!(sel.runnable, Vec::<JobId>::new());
    }

    #[test]
    fn selection_history_and_window() {
        let w = ServiceWindowPolicy {
            regular: "mo-fr:2000-2200".parse().unwrap(),
            ..ServiceWindowPolicy::default()
        };
        let mut history = JobHistory::new();
        history.insert(
            JobId(1),
            JobHistoryEntry {
                runs: 1,
                last_run: datetime!(2026-11-29 10:00 UTC),
                last_status: DeviceJobStatus::CompletedOk,
            },
        );
        let sel = select_jobs(&[cand(1), cand(2)], &history, ctx(&w));
        assert_eq!(sel.runnable, Vec::<JobId>::new());
        // Job 2 is outside the window and due when the window opens (20:00 = 10 h away).
        let due = sel.next_due_secs.unwrap();
        assert!((36_000..=36_000 + 7_200).contains(&due), "{due}");
        let mut chain = ctx(&w);
        chain.in_disruptive_chain = true;
        assert_eq!(
            select_jobs(&[cand(2)], &history, chain).runnable,
            vec![JobId(2)]
        );
    }

    #[test]
    fn verification() {
        let key = ParameterKey::try_from("abc").unwrap();
        let ck = CommandKey::try_from("job-5").unwrap();
        let v = SoftwareVersion::try_from("2.0").unwrap();
        let cur = |expect| CurrentJob {
            job_id: Some(JobId(5)),
            kind: JobKind::Software,
            started_at: datetime!(2026-11-30 10:00 UTC),
            expect,
        };
        fn ev<'a>(
            events: &'a [DeviceEvent],
            parameter_key: Option<&'a ParameterKey>,
            software_version: Option<&'a SoftwareVersion>,
        ) -> Evidence<'a> {
            Evidence {
                events,
                parameter_key,
                software_version,
            }
        }
        let fw = cur(Expectation::Firmware {
            command_key: ck.clone(),
            version: Some(v.clone()),
        });
        assert_eq!(
            verify(&fw, Some(JobStatus::Started), ev(&[], None, None)),
            Verification::Pending
        );
        assert_eq!(
            verify(&fw, Some(JobStatus::Started), ev(&[], None, Some(&v))),
            Verification::Done(DeviceJobStatus::CompletedOk, None)
        );
        let events = [DeviceEvent::TransferComplete {
            command_key: Some(ck.clone()),
            fault: Some(DeviceFault {
                code: 9010,
                message: "download failed".into(),
            }),
        }];
        assert!(matches!(
            verify(&fw, Some(JobStatus::Started), ev(&events, None, None)),
            Verification::Done(DeviceJobStatus::ConfirmedFailed, Some(_))
        ));
        // Transfer OK before the reboot (USP OperationComplete): pending, not failed.
        let ok_transfer = [DeviceEvent::TransferComplete {
            command_key: Some(ck.clone()),
            fault: None,
        }];
        let old = SoftwareVersion::try_from("1.0").unwrap();
        assert_eq!(
            verify(
                &fw,
                Some(JobStatus::Started),
                ev(&ok_transfer, None, Some(&old))
            ),
            Verification::Pending
        );
        let after_boot = [ok_transfer[0].clone(), DeviceEvent::Boot];
        assert!(matches!(
            verify(
                &fw,
                Some(JobStatus::Started),
                ev(&after_boot, None, Some(&old))
            ),
            Verification::Done(DeviceJobStatus::ConfirmedFailed, _)
        ));
        assert!(matches!(
            verify(&fw, Some(JobStatus::Paused), ev(&[], None, None)),
            Verification::Done(DeviceJobStatus::Stopped, _)
        ));
        let cfg = cur(Expectation::ParameterKey { key: key.clone() });
        assert_eq!(
            verify(&cfg, Some(JobStatus::Started), ev(&[], Some(&key), None)),
            Verification::Done(DeviceJobStatus::CompletedOk, None)
        );
        let rb = cur(Expectation::Reboot { command_key: ck });
        assert_eq!(
            verify(&rb, Some(JobStatus::Started), ev(&[], None, None)),
            Verification::Pending
        );
        assert_eq!(
            verify(
                &rb,
                Some(JobStatus::Started),
                ev(&[DeviceEvent::Boot], None, None)
            ),
            Verification::Done(DeviceJobStatus::CompletedOk, None)
        );
        assert_eq!(
            verify(
                &cur(Expectation::FactoryReset),
                Some(JobStatus::Started),
                ev(&[DeviceEvent::Boot], None, None)
            ),
            Verification::Pending
        );
    }

    #[test]
    fn stages() {
        let s = Stage {
            cap: StageCap::Percent(10),
            soak_secs: 3600,
        };
        assert_eq!(s.limit(1000), 100);
        assert_eq!(s.limit(5), 1);
        assert!(s.admits(CanaryBucket(999)));
        assert!(!s.admits(CanaryBucket(1000)));
    }

    proptest! {
        #[test]
        fn canary_buckets_are_uniform_enough(n in 2000usize..3000) {
            let job = JobId(7);
            let inside = (0..n)
                .filter(|i| CanaryBucket::of(&DeviceId::try_from(format!("dev-{i}")).unwrap(), job).0 < 1000)
                .count();
            // ~10 %; allow wide tolerance.
            prop_assert!(inside > n / 20 && inside < n / 6, "{inside} of {n}");
        }

        #[test]
        fn stop_rules_roundtrip(s in "[acu][0-9]{1,4}(/[0-9]{1,4})?|n[0-9]{1,6}") {
            if let Ok(r) = s.parse::<StopRule>() {
                prop_assert_eq!(r.to_string().parse::<StopRule>().unwrap(), r);
            }
        }
    }
}
