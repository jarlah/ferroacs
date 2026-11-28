//! The protocol-agnostic provisioning decision engine.
//!
//! A session runs in two phases:
//! 1. [`plan_reads`]: after the device announced itself (CWMP Inform / USP Boot!/Periodic!),
//!    decide what to read. In steady state this is [`ReadPlan::Nothing`]: the ParameterKey fast
//!    path (ADR-0004).
//! 2. [`decide`]: with the values read, decide the actions (job, pending action, firmware,
//!    configuration diff, periodic interval).
//!
//! Both are pure. The CWMP and USP adapters translate [`Action`]s into RPCs/messages.

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::device::{
    DesiredConfig, FileKind, FileRef, PendingAction, ProvisioningMode, Quirk, Quirks,
};
use crate::ids::{CommandKey, JobId, ParameterKey, SoftwareVersion};
use crate::job::{CurrentJob, DeviceEvent, Expectation, JobKind};
use crate::param::{
    DataModelRoot, ObjectPath, ParamType, ParameterPath, ParameterTree, PathRef, TypedValue,
    parse_bool,
};
use crate::schema::Schema;
use crate::window::{ActionClass, Jitter, MIN_PERIODIC_INTERVAL, ServiceWindowPolicy};

/// A full configuration check is forced at least this often, to detect drift made on the
/// device that did not change its ParameterKey.
pub const VERIFY_INTERVAL: Duration = Duration::days(7);

/// What phase 1 asks the device for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "plan", rename_all = "snake_case")]
pub enum ReadPlan {
    /// Fast path: nothing to read.
    Nothing,
    /// Read these values.
    Values { paths: Vec<PathRef> },
    /// Discover the full tree (names + writability), then read all values.
    Discover { root: ObjectPath },
    /// READALL mode: read every value; never write.
    ReadAll { root: ObjectPath },
}

/// Device facts loaded from the device row plus what the device just reported.
#[derive(Debug, Clone, Copy)]
pub struct DeviceFacts<'a> {
    pub root: DataModelRoot,
    pub params: &'a ParameterTree,
    pub mode: ProvisioningMode,
    pub pending_action: Option<PendingAction>,
    pub discover_requested: bool,
    pub events: &'a [DeviceEvent],
    /// ParameterKey reported by the device this session (CWMP Inform). `None` for USP.
    pub reported_key: Option<&'a ParameterKey>,
    /// Key of the last configuration the ACS applied successfully.
    pub applied_key: Option<&'a ParameterKey>,
    /// Current periodic interval, if known.
    pub periodic_interval: Option<u32>,
    pub software_version: Option<&'a SoftwareVersion>,
    /// Desired firmware outside of jobs (profile/device level).
    pub firmware_target: Option<&'a FileRef>,
    pub last_verified_at: Option<OffsetDateTime>,
}

/// Everything the engine needs.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    pub now: OffsetDateTime,
    pub jitter: Jitter,
    pub schema: &'a Schema,
    pub quirks: &'a Quirks,
    pub windows: &'a ServiceWindowPolicy,
    pub desired: &'a DesiredConfig,
    pub device: DeviceFacts<'a>,
}

impl Input<'_> {
    fn effective_key(&self) -> Option<&ParameterKey> {
        if self.quirks.has(Quirk::ParameterKey) {
            self.device.applied_key
        } else {
            self.device.reported_key.or(self.device.applied_key)
        }
    }

    fn bootstrap(&self) -> bool {
        self.device.events.contains(&DeviceEvent::Bootstrap)
    }

    /// Whether the configuration must be checked against the device this session.
    pub fn needs_config_check(&self) -> bool {
        let key_ok = self.effective_key() == Some(&self.desired.hash());
        let verify_due = self
            .device
            .last_verified_at
            .is_none_or(|t| self.now - t >= VERIFY_INTERVAL);
        self.bootstrap() || !key_ok || verify_due
    }
}

/// Phase 1.
fn is_vendor_config_file(path: &ParameterPath) -> bool {
    path.as_str().contains(".DeviceInfo.VendorConfigFile.")
}

pub fn plan_reads(input: &Input<'_>) -> ReadPlan {
    let dev = &input.device;
    let root = ObjectPath::root_of(dev.root);
    if input.quirks.has(Quirk::UnitDiscovery)
        || dev.discover_requested
        || (input.schema.is_empty() && dev.params.is_empty())
        || (input.bootstrap() && dev.params.is_empty())
    {
        return ReadPlan::Discover { root };
    }
    if dev.mode == ProvisioningMode::ReadAll {
        return ReadPlan::ReadAll { root };
    }
    let ignore_vcf = input.quirks.has(Quirk::IgnoreVendorConfigFile);
    let allowed = |p: &ParameterPath| {
        !(ignore_vcf && is_vendor_config_file(p))
            && (dev.params.is_empty() || dev.params.get(p).is_some())
    };
    let mut paths: Vec<PathRef> = input
        .schema
        .always_read()
        .map(|d| d.path.clone())
        .filter(allowed)
        .map(PathRef::Parameter)
        .collect();
    if input.needs_config_check() {
        paths.extend(
            input
                .desired
                .iter()
                .map(|(p, _)| p.clone())
                .filter(allowed)
                .map(PathRef::Parameter),
        );
        for p in [
            dev.root.periodic_inform_interval(),
            dev.root.periodic_inform_enable(),
        ] {
            if allowed(&p) {
                paths.push(PathRef::Parameter(p));
            }
        }
    }
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        ReadPlan::Nothing
    } else {
        ReadPlan::Values { paths }
    }
}

/// A job admitted for this device in this session (selection + atomic admission are done by
/// the caller with [`crate::job::select_jobs`]).
#[derive(Debug, Clone, PartialEq)]
pub struct AdmittedJob {
    pub id: JobId,
    pub kind: JobKind,
    /// Number of previous runs of this job on this device.
    pub previous_runs: u32,
    /// CONFIG job values.
    pub values: Vec<(ParameterPath, TypedValue)>,
    pub file: Option<FileRef>,
}

/// Job-related context for phase 2.
#[derive(Debug, Clone, Default)]
pub struct JobContext {
    pub admitted: Option<AdmittedJob>,
    /// The current task is still waiting for evidence.
    pub task_pending: bool,
    /// The current task completed OK this session.
    pub task_completed_ok: bool,
    /// Seconds until the earliest job due later.
    pub next_due_secs: Option<u32>,
    /// Whether a download slot is available (cluster-wide limit).
    pub downloads_available: bool,
}

/// One protocol-agnostic action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// CWMP SetParameterValues (with ParameterKey) / USP Set.
    Set {
        values: Vec<(ParameterPath, TypedValue)>,
        key: ParameterKey,
    },
    /// CWMP Download / USP Download() operation.
    Download {
        file: FileRef,
        command_key: CommandKey,
    },
    /// CWMP Reboot / USP Device.Reboot().
    Reboot { command_key: CommandKey },
    /// CWMP FactoryReset / USP Device.FactoryReset().
    FactoryReset,
}

/// Why the session ended the way it did (feeds the provisioning report, R-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Nothing needed: configuration matches.
    UpToDate,
    /// Configuration changes were sent.
    Configured,
    /// A job was started.
    JobStarted,
    /// A device-level disruptive action (reboot, reset, firmware) was started.
    ActionStarted,
    /// Work is pending but outside the service window.
    Deferred,
    /// READALL / discovery: values read, nothing written.
    Read,
}

impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpToDate => "up_to_date",
            Self::Configured => "configured",
            Self::JobStarted => "job_started",
            Self::ActionStarted => "action_started",
            Self::Deferred => "deferred",
            Self::Read => "read",
        }
    }
}

/// Result of phase 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Executed in order; a fault stops the remaining actions.
    pub actions: Vec<Action>,
    /// New in-flight task to record on the device.
    pub start_task: Option<CurrentJob>,
    /// Whether `pending_action` is consumed by this decision.
    pub clear_pending_action: bool,
    /// New periodic interval being set, if any.
    pub set_periodic_interval: Option<u32>,
    /// Key the device holds once the `Set` succeeds.
    pub applied_key_on_success: Option<ParameterKey>,
    /// A full configuration check was performed (update `last_verified_at`).
    pub verified: bool,
    pub outcome: Outcome,
    /// Human-readable notes for the device log.
    pub notes: Vec<String>,
}

fn command_key(prefix: &str, id: impl std::fmt::Display) -> CommandKey {
    CommandKey::generated(&format!("{prefix}{id}"))
}

/// Phase 2. `input.device.params` must already contain the values read in phase 1.
#[allow(clippy::too_many_lines)]
pub fn decide(input: &Input<'_>, jobs: &JobContext) -> Decision {
    let dev = &input.device;
    let mut d = Decision {
        actions: Vec::new(),
        start_task: None,
        clear_pending_action: false,
        set_periodic_interval: None,
        applied_key_on_success: None,
        verified: false,
        outcome: Outcome::UpToDate,
        notes: Vec::new(),
    };
    if dev.mode == ProvisioningMode::ReadAll {
        d.outcome = Outcome::Read;
        return d;
    }
    let now = input.now;
    let windows = input.windows;
    let disruptive_ok = windows.allows(ActionClass::Disruptive, now);
    let regular_ok = windows.allows(ActionClass::Regular, now);
    let check_config = input.needs_config_check();
    let desired_key = input.desired.hash();

    // 1. Admitted job (selection already honoured the service window).
    let mut disruptive_pending = false;
    let mut main: Option<Action> = None;
    if let Some(job) = &jobs.admitted {
        let ck = command_key(&format!("j{}r", job.id), job.previous_runs + 1);
        let (action, expect) = match job.kind {
            JobKind::Config => {
                let mut combined = input.desired.clone();
                for (p, v) in &job.values {
                    combined.insert(p.clone(), v.clone());
                }
                let key = combined.hash();
                let expect = if input.quirks.has(Quirk::ParameterKey) {
                    Expectation::Nothing
                } else {
                    Expectation::ParameterKey { key: key.clone() }
                };
                d.applied_key_on_success = Some(key.clone());
                (
                    Some(Action::Set {
                        values: job.values.clone(),
                        key,
                    }),
                    expect,
                )
            }
            JobKind::Software | JobKind::VendorConfig => {
                if let Some(file) = &job.file {
                    let expect = if job.kind == JobKind::Software {
                        Expectation::Firmware {
                            command_key: ck.clone(),
                            version: file.version.clone(),
                        }
                    } else {
                        Expectation::ConfigFile {
                            command_key: ck.clone(),
                        }
                    };
                    (
                        Some(Action::Download {
                            file: file.clone(),
                            command_key: ck,
                        }),
                        expect,
                    )
                } else {
                    d.notes.push(format!("job {} has no file; skipped", job.id));
                    (None, Expectation::Nothing)
                }
            }
            JobKind::Restart => (
                Some(Action::Reboot {
                    command_key: ck.clone(),
                }),
                Expectation::Reboot { command_key: ck },
            ),
            JobKind::Reset => (Some(Action::FactoryReset), Expectation::FactoryReset),
            JobKind::Kick => (None, Expectation::Nothing),
        };
        if let Some(a) = action {
            main = Some(a);
            d.start_task = Some(CurrentJob {
                job_id: Some(job.id),
                kind: job.kind,
                started_at: now,
                expect,
            });
            d.outcome = Outcome::JobStarted;
        }
    }

    // 2. Operator-requested disruptive action.
    if main.is_none()
        && let Some(pa) = dev.pending_action
    {
        if disruptive_ok {
            let ck = command_key("op", now.unix_timestamp());
            let (a, expect, kind) = match pa {
                PendingAction::Reboot => (
                    Action::Reboot {
                        command_key: ck.clone(),
                    },
                    Expectation::Reboot { command_key: ck },
                    JobKind::Restart,
                ),
                PendingAction::FactoryReset => (
                    Action::FactoryReset,
                    Expectation::FactoryReset,
                    JobKind::Reset,
                ),
            };
            main = Some(a);
            d.clear_pending_action = true;
            d.start_task = Some(CurrentJob {
                job_id: None,
                kind,
                started_at: now,
                expect,
            });
            d.outcome = Outcome::ActionStarted;
        } else {
            disruptive_pending = true;
        }
    }

    // 3. Firmware target outside jobs.
    if main.is_none()
        && !jobs.task_pending
        && let Some(fw) = dev.firmware_target.filter(|f| f.kind == FileKind::Firmware)
    {
        let differs = fw.version.is_some() && fw.version.as_ref() != dev.software_version;
        if differs {
            if disruptive_ok && jobs.downloads_available {
                let ck = command_key("fw", fw.id);
                main = Some(Action::Download {
                    file: fw.clone(),
                    command_key: ck.clone(),
                });
                d.start_task = Some(CurrentJob {
                    job_id: None,
                    kind: JobKind::Software,
                    started_at: now,
                    expect: Expectation::Firmware {
                        command_key: ck,
                        version: fw.version.clone(),
                    },
                });
                d.outcome = Outcome::ActionStarted;
            } else {
                disruptive_pending = true;
            }
        }
    }

    // 4. Configuration diff (regular window).
    let mut config_values = Vec::new();
    if main.is_none() && check_config {
        if regular_ok {
            config_values = diff(input);
            d.verified = true;
            if !config_values.is_empty() {
                d.outcome = Outcome::Configured;
            }
        } else if input.effective_key() != Some(&desired_key) {
            d.outcome = Outcome::Deferred;
        }
    }
    if disruptive_pending && d.outcome == Outcome::UpToDate {
        d.outcome = Outcome::Deferred;
    }

    // 5. Periodic inform interval (PIIDecision).
    let short = d.start_task.is_some() || jobs.task_pending || jobs.task_completed_ok;
    let target = decide_pii(input, short, jobs.next_due_secs, disruptive_pending);
    let mut pii_values = Vec::new();
    let pii_path = dev.root.periodic_inform_interval();
    let has_pii = dev.params.is_empty()
        || dev.params.get(&pii_path).is_some()
        || dev
            .params
            .iter()
            .any(|(p, _)| p.name() == "PeriodicNotifInterval");
    if !has_pii {
        // SD-18 (P-10): missing PII is a CPE defect; log it and still provision normally.
        d.notes
            .push("device missing PeriodicInformInterval (SD-18)".into());
    } else if let Some(pii) = pii_to_set(input, target, short) {
        pii_values.push((pii_path, TypedValue::unsigned(pii)));
        d.set_periodic_interval = Some(pii);
    }
    let enable_path = dev.root.periodic_inform_enable();
    if dev
        .params
        .value(&enable_path)
        .and_then(parse_bool)
        .is_some_and(|on| !on)
    {
        // SD-07: periodic informs only happen when enabled.
        pii_values.push((enable_path, TypedValue::boolean(true)));
    }

    // Assemble. Config diff and PII share one Set; a job/action Set gets the PII appended.
    let key_for_set = d
        .applied_key_on_success
        .clone()
        .unwrap_or_else(|| desired_key.clone());
    match main {
        Some(Action::Set { mut values, key }) => {
            values.extend(pii_values);
            d.actions.push(Action::Set { values, key });
        }
        Some(other) => {
            if !pii_values.is_empty() {
                d.actions.push(Action::Set {
                    values: pii_values,
                    key: key_for_set,
                });
            }
            d.actions.push(other);
        }
        None => {
            let had_config = !config_values.is_empty();
            config_values.extend(pii_values);
            if !config_values.is_empty() {
                if had_config || d.verified {
                    d.applied_key_on_success = Some(desired_key.clone());
                }
                let key = if d.verified {
                    desired_key
                } else {
                    input.effective_key().cloned().unwrap_or(desired_key)
                };
                d.actions.push(Action::Set {
                    values: config_values,
                    key,
                });
            } else if d.verified {
                d.applied_key_on_success = Some(desired_key);
            }
        }
    }
    d
}

/// FreeACS `populateToCollections`, protocol-agnostic and with SD-06 applied.
fn diff(input: &Input<'_>) -> Vec<(ParameterPath, TypedValue)> {
    let dev = &input.device;
    let key_changed = input.effective_key() != Some(&input.desired.hash());
    let bootstrap = input.bootstrap();
    let ignore_vcf = input.quirks.has(Quirk::IgnoreVendorConfigFile);
    let mut out = Vec::new();
    for (path, want) in input.desired.iter() {
        if ignore_vcf && is_vendor_config_file(path) {
            continue;
        }
        let def = input.schema.get(path);
        if def.is_some_and(|d| !d.flags.is_writable()) {
            // Read-only: the device wins; never written.
            continue;
        }
        let confidential = def.is_some_and(|d| d.flags.confidential());
        let send = if confidential {
            // Hidden values read back as "" (TR-069 A.3.2.2): compare by key only.
            key_changed || bootstrap
        } else {
            match dev.params.get(path) {
                Some(e) => !want.ty().values_equal(&e.v, want.value()),
                // Not reported by the device: if we know the tree, the device does not
                // support it, and sending it would fault the whole SPV.
                None => dev.params.is_empty(),
            }
        };
        if send {
            out.push((path.clone(), want.clone()));
        }
    }
    out
}

/// Port of FreeACS `PIIDecision.nextPII`.
fn decide_pii(
    input: &Input<'_>,
    short: bool,
    next_due: Option<u32>,
    disruptive_pending: bool,
) -> u32 {
    if short {
        return MIN_PERIODIC_INTERVAL;
    }
    let w = input.windows;
    let disruptive = || w.standard_pii(ActionClass::Disruptive, input.now, input.jitter);
    match next_due {
        Some(due) => {
            let due = due.max(MIN_PERIODIC_INTERVAL);
            if disruptive_pending {
                due.min(disruptive())
            } else {
                due
            }
        }
        None if disruptive_pending => disruptive(),
        None => w.standard_pii(ActionClass::Regular, input.now, input.jitter),
    }
}

/// Decides whether the device's interval must change. FreeACS re-sent a freshly jittered PII
/// every session, which forced an SPV every session; ferroacs keeps the current interval while
/// it is within the spread tolerance of the policy and the window does not need fitting.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn pii_to_set(input: &Input<'_>, target: u32, short: bool) -> Option<u32> {
    let current = input.device.periodic_interval;
    if current == Some(target) {
        return None;
    }
    if short {
        return Some(target);
    }
    let w = input.windows;
    let full_week = !w.enabled || w.window(ActionClass::Regular).weekly_len() == Duration::weeks(1);
    if full_week && let Some(cur) = current {
        let base = w.standard_pii(ActionClass::Regular, input.now, Jitter::MID);
        let tol = f64::from(base) * f64::from(w.spread.get()) / 100.0;
        if (f64::from(cur) - f64::from(base)).abs() <= tol + 1.0 && cur >= MIN_PERIODIC_INTERVAL {
            return None;
        }
    }
    Some(target)
}

/// Builds the value list for a PII-only `Set` (used by adapters when only the interval changes).
pub fn pii_value(root: DataModelRoot, secs: u32) -> (ParameterPath, TypedValue) {
    (root.periodic_inform_interval(), TypedValue::unsigned(secs))
}

/// The ParamType for a PII parameter (for adapters that need explicit types).
pub const PII_TYPE: ParamType = ParamType::UnsignedInt;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::FileId;
    use crate::param::ParamEntry;
    use crate::schema::{ParamDef, ParamFlags};
    use std::collections::BTreeMap;
    use time::macros::datetime;

    fn p(s: &str) -> ParameterPath {
        ParameterPath::try_from(s).unwrap()
    }

    struct Fixture {
        schema: Schema,
        quirks: Quirks,
        windows: ServiceWindowPolicy,
        desired: DesiredConfig,
        params: ParameterTree,
        events: Vec<DeviceEvent>,
    }

    impl Fixture {
        fn new() -> Self {
            let schema = Schema::new([
                ParamDef {
                    path: p("Device.WiFi.SSID.1.SSID"),
                    ty: ParamType::String,
                    flags: ParamFlags::READ_WRITE,
                    constraint: None,
                },
                ParamDef {
                    path: p("Device.WiFi.AccessPoint.1.Security.KeyPassphrase"),
                    ty: ParamType::String,
                    flags: "RWC".parse().unwrap(),
                    constraint: None,
                },
                ParamDef {
                    path: p("Device.DeviceInfo.UpTime"),
                    ty: ParamType::UnsignedInt,
                    flags: "RA".parse().unwrap(),
                    constraint: None,
                },
            ]);
            let mut layer = BTreeMap::new();
            layer.insert(p("Device.WiFi.SSID.1.SSID"), TypedValue::string("ferro"));
            layer.insert(
                p("Device.WiFi.AccessPoint.1.Security.KeyPassphrase"),
                TypedValue::string("secret123"),
            );
            let mut params = ParameterTree::new();
            for (k, v) in [
                ("Device.WiFi.SSID.1.SSID", "old"),
                ("Device.WiFi.AccessPoint.1.Security.KeyPassphrase", ""),
                ("Device.DeviceInfo.UpTime", "100"),
                ("Device.ManagementServer.PeriodicInformInterval", "86400"),
                ("Device.ManagementServer.PeriodicInformEnable", "true"),
            ] {
                params.insert(
                    p(k),
                    ParamEntry {
                        v: v.into(),
                        t: ParamType::String,
                        w: Some(true),
                    },
                );
            }
            Self {
                schema,
                quirks: Quirks::default(),
                windows: ServiceWindowPolicy::default(),
                desired: DesiredConfig::layered([&layer]),
                params,
                events: vec![DeviceEvent::Periodic],
            }
        }

        fn input<'a>(&'a self, reported: Option<&'a ParameterKey>) -> Input<'a> {
            Input {
                now: datetime!(2026-11-30 10:00 UTC),
                jitter: Jitter::MID,
                schema: &self.schema,
                quirks: &self.quirks,
                windows: &self.windows,
                desired: &self.desired,
                device: DeviceFacts {
                    root: DataModelRoot::Device,
                    params: &self.params,
                    mode: ProvisioningMode::Regular,
                    pending_action: None,
                    discover_requested: false,
                    events: &self.events,
                    reported_key: reported,
                    applied_key: None,
                    periodic_interval: Some(86_400),
                    software_version: None,
                    firmware_target: None,
                    last_verified_at: Some(datetime!(2026-11-29 10:00 UTC)),
                },
            }
        }
    }

    #[test]
    fn fast_path_when_key_matches() {
        let mut f = Fixture::new();
        f.schema = Schema::new(
            f.schema
                .iter()
                .filter(|d| !d.flags.always_read())
                .cloned()
                .collect::<Vec<_>>(),
        );
        let key = f.desired.hash();
        let input = f.input(Some(&key));
        assert_eq!(plan_reads(&input), ReadPlan::Nothing);
        let d = decide(&input, &JobContext::default());
        assert!(d.actions.is_empty(), "{d:?}");
        assert_eq!(d.outcome, Outcome::UpToDate);
    }

    #[test]
    fn always_read_params_are_read_even_on_fast_path() {
        let f = Fixture::new();
        let key = f.desired.hash();
        assert_eq!(
            plan_reads(&f.input(Some(&key))),
            ReadPlan::Values {
                paths: vec![PathRef::Parameter(p("Device.DeviceInfo.UpTime"))]
            }
        );
    }

    #[test]
    fn mismatch_reads_and_sets_only_diff_plus_confidential() {
        let f = Fixture::new();
        let old = ParameterKey::try_from("old").unwrap();
        let input = f.input(Some(&old));
        let ReadPlan::Values { paths } = plan_reads(&input) else {
            panic!("expected values")
        };
        assert!(paths.contains(&PathRef::Parameter(p("Device.WiFi.SSID.1.SSID"))));
        let d = decide(&input, &JobContext::default());
        assert_eq!(d.outcome, Outcome::Configured);
        let [Action::Set { values, key }] = d.actions.as_slice() else {
            panic!("{d:?}")
        };
        assert_eq!(key, &f.desired.hash());
        let names: Vec<_> = values.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Device.WiFi.AccessPoint.1.Security.KeyPassphrase",
                "Device.WiFi.SSID.1.SSID"
            ]
        );
        assert!(d.verified);
        assert_eq!(d.applied_key_on_success, Some(f.desired.hash()));
    }

    #[test]
    fn confidential_not_resent_when_key_matches_but_drift_is() {
        let mut f = Fixture::new();
        f.schema = Schema::new(
            f.schema
                .iter()
                .filter(|d| !d.flags.always_read())
                .cloned()
                .collect::<Vec<_>>(),
        );
        let key = f.desired.hash();
        let mut input = f.input(Some(&key));
        input.device.last_verified_at = None; // forces verification
        let d = decide(&input, &JobContext::default());
        let [Action::Set { values, .. }] = d.actions.as_slice() else {
            panic!("{d:?}")
        };
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0.as_str(), "Device.WiFi.SSID.1.SSID");
    }

    #[test]
    fn outside_window_defers() {
        let mut f = Fixture::new();
        f.windows.regular = "sa-su:0000-2400".parse().unwrap(); // Monday now
        f.windows.disruptive = f.windows.regular;
        let old = ParameterKey::try_from("old").unwrap();
        let mut input = f.input(Some(&old));
        input.device.periodic_interval = Some(3600);
        let d = decide(&input, &JobContext::default());
        assert_eq!(d.outcome, Outcome::Deferred);
        let [Action::Set { values, key }] = d.actions.as_slice() else {
            panic!("{d:?}")
        };
        // Only the PII, keeping the device's current key.
        assert_eq!(values.len(), 1);
        assert_eq!(key, &old);
        assert!(d.applied_key_on_success.is_none());
        // Lands on Saturday.
        let pii = d.set_periodic_interval.unwrap();
        let at = datetime!(2026-11-30 10:00 UTC) + Duration::seconds(i64::from(pii));
        assert!(at >= datetime!(2026-12-05 00:00 UTC));
    }

    #[test]
    fn job_takes_priority_and_sets_short_pii() {
        let f = Fixture::new();
        let key = f.desired.hash();
        let input = f.input(Some(&key));
        let file = FileRef {
            id: FileId(1),
            kind: FileKind::Firmware,
            url_path: "files/1/fw.bin".into(),
            size: 10,
            sha256_hex: "00".into(),
            version: Some(SoftwareVersion::try_from("2.0").unwrap()),
            target_name: None,
        };
        let jobs = JobContext {
            admitted: Some(AdmittedJob {
                id: JobId(3),
                kind: JobKind::Software,
                previous_runs: 0,
                values: vec![],
                file: Some(file),
            }),
            downloads_available: true,
            ..JobContext::default()
        };
        let d = decide(&input, &jobs);
        assert_eq!(d.outcome, Outcome::JobStarted);
        assert_eq!(d.set_periodic_interval, Some(MIN_PERIODIC_INTERVAL));
        assert!(
            matches!(d.actions.as_slice(), [Action::Set { .. }, Action::Download { command_key, .. }] if command_key.as_str() == "j3r1")
        );
        assert!(matches!(
            d.start_task.unwrap().expect,
            Expectation::Firmware { .. }
        ));
    }

    #[test]
    fn steady_pii_is_not_rewritten_within_spread() {
        let f = Fixture::new();
        let key = f.desired.hash();
        let mut input = f.input(Some(&key));
        input.device.periodic_interval = Some(80_000);
        assert_eq!(pii_to_set(&input, 90_000, false), None);
        input.device.periodic_interval = Some(31);
        assert_eq!(pii_to_set(&input, 90_000, false), Some(90_000));
    }

    #[test]
    fn readall_and_discovery() {
        let f = Fixture::new();
        let mut input = f.input(None);
        input.device.mode = ProvisioningMode::ReadAll;
        assert!(matches!(plan_reads(&input), ReadPlan::ReadAll { .. }));
        assert_eq!(
            decide(&input, &JobContext::default()).actions,
            Vec::<Action>::new()
        );
        input.device.discover_requested = true;
        assert!(matches!(plan_reads(&input), ReadPlan::Discover { .. }));
    }

    #[test]
    fn pending_reboot_in_window() {
        let f = Fixture::new();
        let key = f.desired.hash();
        let mut input = f.input(Some(&key));
        input.device.pending_action = Some(PendingAction::Reboot);
        let d = decide(&input, &JobContext::default());
        assert!(d.clear_pending_action);
        assert!(matches!(d.actions.last(), Some(Action::Reboot { .. })));
    }

    #[test]
    fn bootstrap_forces_full_check() {
        let mut f = Fixture::new();
        f.events = vec![DeviceEvent::Bootstrap];
        let key = f.desired.hash();
        let input = f.input(Some(&key));
        assert!(input.needs_config_check());
        let d = decide(&input, &JobContext::default());
        let [Action::Set { values, .. }] = d.actions.as_slice() else {
            panic!("{d:?}")
        };
        assert_eq!(values.len(), 2);
    }

    #[test]
    fn ignore_vendor_config_file_quirk_skips_reads_and_writes() {
        let mut f = Fixture::new();
        let vcf = p("Device.DeviceInfo.VendorConfigFile.1.Alias");
        f.schema = Schema::new(f.schema.iter().cloned().chain(std::iter::once(
            crate::schema::ParamDef {
                path: vcf.clone(),
                ty: ParamType::String,
                flags: crate::schema::ParamFlags::READ_WRITE,
                constraint: None,
            },
        )));
        f.params
            .report(vcf.clone(), "old".into(), ParamType::String);
        f.desired.insert(vcf.clone(), TypedValue::string("new"));
        f.quirks.0.insert(Quirk::IgnoreVendorConfigFile);
        let input = f.input(None);
        if let ReadPlan::Values { paths } = plan_reads(&input) {
            assert!(
                !paths.contains(&PathRef::Parameter(vcf.clone())),
                "VendorConfigFile must not be read when quirk is active: {paths:?}"
            );
        }
        let d = decide(&input, &JobContext::default());
        assert!(
            !d.actions.iter().any(|a| matches!(
                a,
                Action::Set { values, .. } if values.iter().any(|(k, _)| *k == vcf)
            )),
            "VendorConfigFile must not be written when quirk is active: {d:?}"
        );
    }

    #[test]
    fn missing_periodic_inform_interval_still_provisions_and_notes_defect() {
        let mut f = Fixture::new();
        // Device tree has parameters, but lacks PeriodicInformInterval (SD-18 / P-10).
        f.params = ParameterTree::new();
        f.params.report(
            p("Device.WiFi.SSID.1.SSID"),
            "old".into(),
            ParamType::String,
        );
        let input = f.input(None);
        let pii = DataModelRoot::Device.periodic_inform_interval();
        if let ReadPlan::Values { paths } = plan_reads(&input) {
            assert!(!paths.contains(&PathRef::Parameter(pii.clone())));
        }
        let d = decide(&input, &JobContext::default());
        assert_eq!(d.outcome, Outcome::Configured);
        assert!(d.notes.iter().any(|n| n.contains("PeriodicInformInterval")));
        let [Action::Set { values, .. }] = d.actions.as_slice() else {
            panic!("{d:?}")
        };
        assert!(
            values
                .iter()
                .any(|(k, _)| k.as_str() == "Device.WiFi.SSID.1.SSID")
        );
        assert!(!values.iter().any(|(k, _)| *k == pii));
    }
}
