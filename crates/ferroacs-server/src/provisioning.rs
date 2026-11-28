//! Protocol-agnostic provisioning glue between storage and the pure decision engine.
//!
//! The CWMP and USP adapters call, in order: [`prepare`] → [`read_plan`] → (read values,
//! [`merge_values`]) → [`decide`] → (execute actions) → [`finalize`]. Each step loads what it
//! needs from Postgres, so the adapter may run consecutive steps on different nodes.

use std::sync::Arc;

use anyhow::Context as _;
use ferroacs_model::device::{DesiredConfig, ProvisioningMode};
use ferroacs_model::ids::{DeviceId, JobId, ParameterKey, SoftwareVersion};
use ferroacs_model::job::{
    self, CanaryBucket, CurrentJob, DeviceEvent, DeviceJobStatus, Evidence, JobCandidate,
    JobHistoryEntry, JobKind, JobStatus, SelectionContext, Verification,
};
use ferroacs_model::param::{DataModelRoot, ParamType, ParameterPath, ParameterTree};
use ferroacs_model::provision::{
    self, AdmittedJob, Decision, DeviceFacts, Input, JobContext, ReadPlan,
};
use ferroacs_model::window::{ActionClass, Jitter};
use ferroacs_storage::devices::{self, Bundle, ParameterTreePatch, Reported, SessionEnd};
use ferroacs_storage::events::{self, ProvisioningEvent};
use ferroacs_storage::jobs;
use ferroacs_storage::sessions::{self, SessionId};
use ferroacs_storage::unit_types::UnitType;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::app::AppState;

/// Bundle + unit type snapshot.
pub struct Prepared {
    pub bundle: Bundle,
    pub unit_type: Arc<UnitType>,
}

impl Prepared {
    pub fn desired(&self) -> DesiredConfig {
        // Rule output is layered between profile and overrides (ADR-0004); see ferroacs-rules.
        let rules = crate::rules::evaluate(self);
        DesiredConfig::layered([&self.bundle.profile_params, &rules, &self.bundle.overrides])
    }

    pub fn quirks(&self, sw: Option<&SoftwareVersion>) -> &ferroacs_model::device::Quirks {
        self.unit_type
            .quirks_for(sw.or(self.bundle.software_version.as_ref()))
    }
}

pub async fn prepare(state: &AppState, id: &DeviceId) -> anyhow::Result<Option<Prepared>> {
    let Some(bundle) = devices::load_bundle(&state.pool, id).await? else {
        return Ok(None);
    };
    let unit_type = state
        .unit_types
        .get(&state.pool, bundle.unit_type_id, bundle.unit_type_version)
        .await?;
    Ok(Some(Prepared { bundle, unit_type }))
}

/// What the device told us at the start of the session, in protocol-neutral form.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFacts {
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub root: DataModelRoot,
    pub events: Vec<DeviceEvent>,
    /// Raw event codes for the provisioning report.
    pub event_codes: Vec<String>,
    pub reported_key: Option<ParameterKey>,
    pub reported: Reported,
}

/// Deterministic per-device, per-day jitter so retries within a day agree.
fn jitter(id: &DeviceId, now: OffsetDateTime) -> Jitter {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(id.as_str().as_bytes());
    h.update(now.date().to_julian_day().to_be_bytes());
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    Jitter::from_u64(u64::from_be_bytes(b))
}

fn input<'a>(
    p: &'a Prepared,
    facts: &'a SessionFacts,
    params: &'a ParameterTree,
    desired: &'a DesiredConfig,
    now: OffsetDateTime,
) -> Input<'a> {
    let b = &p.bundle;
    Input {
        now,
        jitter: jitter(&b.device_id, now),
        schema: &p.unit_type.schema,
        quirks: p.quirks(facts.reported.software_version.as_ref()),
        windows: &b.service_window,
        desired,
        device: DeviceFacts {
            root: facts.root,
            params,
            mode: b.mode,
            pending_action: b.pending_action,
            discover_requested: b.discover_requested,
            events: &facts.events,
            reported_key: facts.reported_key.as_ref(),
            applied_key: b.applied_key.as_ref(),
            periodic_interval: b.periodic_interval,
            software_version: facts
                .reported
                .software_version
                .as_ref()
                .or(b.software_version.as_ref()),
            firmware_target: b.firmware.as_ref(),
            last_verified_at: b.last_verified_at,
        },
    }
}

/// Phase 1. Loads the parameter tree only when the plan depends on it.
pub async fn read_plan(
    state: &AppState,
    p: &Prepared,
    facts: &SessionFacts,
) -> anyhow::Result<ReadPlan> {
    let now = OffsetDateTime::now_utc();
    let desired = p.desired();
    let empty = ParameterTree::new();
    let cheap = input(p, facts, &empty, &desired, now);
    let needs_tree = cheap.needs_config_check()
        || p.unit_type.schema.always_read().next().is_some()
        || p.unit_type.schema.is_empty()
        || facts.events.contains(&DeviceEvent::Bootstrap);
    if !needs_tree {
        return Ok(provision::plan_reads(&cheap));
    }
    let params = devices::load_params(&state.pool, &p.bundle.device_id).await?;
    Ok(provision::plan_reads(&input(
        p, facts, &params, &desired, now,
    )))
}

/// Merges values (and writability) reported by the device into its stored tree.
pub async fn merge_values(
    state: &AppState,
    id: &DeviceId,
    values: impl IntoIterator<Item = (ParameterPath, String, ParamType)>,
    writable: impl IntoIterator<Item = (ParameterPath, bool)>,
) -> anyhow::Result<()> {
    let mut patch = ParameterTreePatch::default();
    for (p, v, t) in values {
        patch.value(p, v, t);
    }
    for (p, w) in writable {
        patch.writable(p, w);
    }
    if !patch.is_empty() {
        devices::merge_params(&state.pool, id, &patch).await?;
    }
    Ok(())
}

/// Result of phase 2.
pub struct Planned {
    pub decision: Decision,
    /// Job started in this session.
    pub job: Option<(JobId, JobKind, ActionClass)>,
    /// The parameter tree the decision was made on.
    pub params: ParameterTree,
}

fn history_entry(
    h: &mut job::JobHistory,
    id: JobId,
    now: OffsetDateTime,
    status: DeviceJobStatus,
    new_run: bool,
) {
    let e = h.entry(id).or_insert(JobHistoryEntry {
        runs: 0,
        last_run: now,
        last_status: status,
    });
    if new_run {
        e.runs += 1;
        e.last_run = now;
    }
    e.last_status = status;
}

/// Verifies the device's current task against this session's evidence and persists the result.
async fn verify_current(
    state: &AppState,
    p: &mut Prepared,
    facts: &SessionFacts,
    now: OffsetDateTime,
) -> anyhow::Result<(bool, bool)> {
    let Some(current) = p.bundle.current_job.clone() else {
        return Ok((false, false));
    };
    let job_status = match current.job_id {
        None => None,
        Some(id) => match p.bundle.active_jobs.iter().find(|j| j.id == id) {
            Some(j) => Some(j.status),
            None => Some(
                jobs::status(&state.pool, id)
                    .await?
                    .unwrap_or(JobStatus::Completed),
            ),
        },
    };
    let sw = facts
        .reported
        .software_version
        .as_ref()
        .or(p.bundle.software_version.as_ref());
    let verdict = job::verify(
        &current,
        job_status,
        Evidence {
            events: &facts.events,
            parameter_key: facts
                .reported_key
                .as_ref()
                .or(p.bundle.applied_key.as_ref()),
            software_version: sw,
        },
    );
    let Verification::Done(status, reason) = verdict else {
        return Ok((true, false));
    };
    let mut tx = state.pool.begin().await?;
    // Re-read under the row lock: a concurrent session may already have handled this task.
    let Some(locked) = devices::lock(&mut tx, &p.bundle.device_id).await? else {
        return Ok((false, false));
    };
    if locked.current_job.as_ref() != Some(&current) {
        p.bundle.current_job = locked.current_job;
        p.bundle.job_history = locked.job_history;
        p.bundle.overrides = locked.overrides;
        return Ok((p.bundle.current_job.is_some(), false));
    }
    p.bundle.job_history = locked.job_history;
    p.bundle.overrides = locked.overrides;
    let mut overrides = None;
    if let Some(id) = current.job_id {
        jobs::finish_device(
            &mut tx,
            id,
            &p.bundle.device_id,
            status,
            reason.as_deref(),
            now,
        )
        .await?;
        history_entry(&mut p.bundle.job_history, id, now, status, false);
        if status == DeviceJobStatus::CompletedOk && current.kind == JobKind::Config {
            // A completed CONFIG job's values become device overrides, so they stay applied.
            if let Some(j) = p.bundle.active_jobs.iter().find(|j| j.id == id) {
                let mut o = p.bundle.overrides.clone();
                o.extend(j.params.clone());
                p.bundle.overrides.clone_from(&o);
                overrides = Some(o);
            }
        }
    }
    if current.kind.is_download() {
        jobs::release_download_slot(&mut tx, &p.bundle.device_id).await?;
    }
    devices::end_session(
        &mut tx,
        &p.bundle.device_id,
        &SessionEnd {
            now: Some(now),
            current_job: Some(None),
            job_history: Some(p.bundle.job_history.clone()),
            overrides,
            ..SessionEnd::default()
        },
    )
    .await?;
    tx.commit().await?;
    tracing::info!(device = %p.bundle.device_id, job = ?current.job_id, ?status, ?reason, "task verified");
    p.bundle.current_job = None;
    Ok((false, status == DeviceJobStatus::CompletedOk))
}

/// Phase 2: verification, job selection + admission, decision.
#[allow(clippy::too_many_lines)]
pub async fn decide(
    state: &AppState,
    p: &mut Prepared,
    facts: &SessionFacts,
) -> anyhow::Result<Planned> {
    let now = OffsetDateTime::now_utc();
    let (task_pending, task_completed_ok) = verify_current(state, p, facts, now).await?;
    let params = devices::load_params(&state.pool, &p.bundle.device_id).await?;
    let desired = p.desired();
    let limit = state.config.provisioning.concurrent_download_limit;

    let mut jobctx = JobContext {
        task_pending,
        task_completed_ok,
        ..JobContext::default()
    };
    let needs_dl_check =
        p.bundle.firmware.is_some() || p.bundle.active_jobs.iter().any(|j| j.kind.is_download());
    jobctx.downloads_available =
        !needs_dl_check || jobs::downloads_available(&state.pool, limit).await?;

    let mut started = None;
    let mut tx = state.pool.begin().await?;
    // Lock order: device row, then job rows (admission). Re-read mutable state under the lock.
    let locked = devices::lock(&mut tx, &p.bundle.device_id).await?;
    let concurrent_task = locked
        .as_ref()
        .is_some_and(|l| l.current_job.is_some() && p.bundle.current_job.is_none());
    if let Some(l) = locked {
        p.bundle.job_history = l.job_history;
        p.bundle.overrides = l.overrides;
    }
    if !task_pending
        && !concurrent_task
        && p.bundle.mode == ProvisioningMode::Regular
        && !p.bundle.active_jobs.is_empty()
    {
        let candidates: Vec<JobCandidate> = p
            .bundle
            .active_jobs
            .iter()
            .map(|j| JobCandidate {
                id: j.id,
                kind: j.kind,
                class: j.class,
                status: j.status,
                depends_on: j.depends_on,
                repeat: j.repeat(),
                group_match: j.filter.matches(&params),
                stage_admits: usize::try_from(j.current_stage)
                    .ok()
                    .and_then(|i| j.stages.get(i))
                    .is_none_or(|s| s.admits(CanaryBucket::of(&p.bundle.device_id, j.id))),
            })
            .collect();
        let selection = job::select_jobs(
            &candidates,
            &p.bundle.job_history,
            SelectionContext {
                now,
                windows: &p.bundle.service_window,
                downloads_available: jobctx.downloads_available,
                in_disruptive_chain: p.bundle.in_disruptive_chain,
            },
        );
        jobctx.next_due_secs = selection.next_due_secs;
        for id in selection.runnable {
            let Some(j) = p.bundle.active_jobs.iter().find(|j| j.id == id) else {
                continue;
            };
            if j.kind.is_download()
                && !jobs::acquire_download_slot(
                    &mut tx,
                    &p.bundle.device_id,
                    limit,
                    Duration::hours(2),
                )
                .await?
            {
                continue;
            }
            if !jobs::admit(&mut tx, id, &p.bundle.device_id, now).await? {
                continue;
            }
            jobctx.admitted = Some(AdmittedJob {
                id,
                kind: j.kind,
                previous_runs: p.bundle.job_history.get(&id).map_or(0, |h| h.runs),
                values: j
                    .params
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                file: j.file.clone(),
            });
            started = Some((id, j.kind, j.class));
            break;
        }
    }

    let decision = provision::decide(&input(p, facts, &params, &desired, now), &jobctx);

    if let (Some((id, kind, class)), Some(task)) = (started, decision.start_task.as_ref()) {
        history_entry(
            &mut p.bundle.job_history,
            id,
            now,
            DeviceJobStatus::Started,
            true,
        );
        devices::end_session(
            &mut tx,
            &p.bundle.device_id,
            &SessionEnd {
                now: Some(now),
                current_job: Some(Some(task.clone())),
                job_history: Some(p.bundle.job_history.clone()),
                in_disruptive_chain: Some(class == ActionClass::Disruptive),
                ..SessionEnd::default()
            },
        )
        .await
        .context("recording admitted job")?;
        p.bundle.current_job = Some(task.clone());
        tracing::info!(device = %p.bundle.device_id, job = %id, ?kind, "job started");
    }
    tx.commit().await?;
    Ok(Planned {
        decision,
        job: started,
        params,
    })
}

/// Everything to persist at the end of a session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Finish {
    pub periodic_interval: Option<u32>,
    pub applied_key: Option<ParameterKey>,
    pub verified: bool,
    /// Device-level task to record (`Some(None)` clears).
    pub device_task: Option<Option<CurrentJob>>,
    pub clear_pending_action: bool,
    pub clear_discover: bool,
    /// Job runs that ended in this session (e.g. SPV fault, parameterkey quirk).
    pub job_results: Vec<(JobId, DeviceJobStatus, Option<String>)>,
    pub outcome: String,
    pub rpcs: u16,
    pub error: Option<String>,
    pub job: Option<JobId>,
    pub samples: Vec<(ParameterPath, f64)>,
    pub no_job_ran: bool,
}

/// Persists the session result in one transaction and deletes the session row.
pub async fn finalize(
    state: &AppState,
    p: &Prepared,
    facts: &SessionFacts,
    session: Option<SessionId>,
    f: Finish,
    protocol: &str,
) -> anyhow::Result<()> {
    let now = OffsetDateTime::now_utc();
    let id = &p.bundle.device_id;
    let mut history = None;
    let mut tx = state.pool.begin().await?;
    if let Some(sid) = session {
        if !sessions::claim_for_finish(&mut tx, sid).await? {
            tracing::info!(device = %id, "session superseded or expired; discarding its results");
            return Ok(());
        }
    }
    let Some(locked) = devices::lock(&mut tx, id).await? else {
        return Ok(());
    };
    let mut clear_task = None;
    if !f.job_results.is_empty() {
        let mut h = locked.job_history.clone();
        for (job, status, reason) in &f.job_results {
            if jobs::finish_device(&mut tx, *job, id, *status, reason.as_deref(), now).await? {
                history_entry(&mut h, *job, now, *status, false);
                if locked.current_job.as_ref().and_then(|c| c.job_id) == Some(*job) {
                    clear_task = Some(None);
                }
            }
        }
        history = Some(h);
    }
    devices::end_session(
        &mut tx,
        id,
        &SessionEnd {
            reported: facts.reported.clone(),
            now: Some(now),
            params: None,
            periodic_interval: f.periodic_interval,
            applied_key: f.applied_key.clone(),
            verified: f.verified,
            current_job: f.device_task.clone().or(clear_task),
            job_history: history,
            overrides: None,
            clear_pending_action: f.clear_pending_action,
            clear_discover: f.clear_discover,
            in_disruptive_chain: f.no_job_ran.then_some(false),
        },
    )
    .await?;
    let duration = (now - facts.started_at).whole_milliseconds();
    events::provisioning(
        &mut *tx,
        &ProvisioningEvent {
            time: now,
            device_id: id,
            unit_type_id: p.bundle.unit_type_id,
            profile_id: p.bundle.profile_id,
            protocol,
            outcome: &f.outcome,
            events: facts.event_codes.clone(),
            duration_ms: i32::try_from(duration).unwrap_or(i32::MAX),
            rpcs: i16::try_from(f.rpcs).unwrap_or(i16::MAX),
            job_id: f.job,
            error: f.error.as_deref(),
        },
    )
    .await?;
    events::param_samples(&mut *tx, now, id, p.bundle.unit_type_id, &f.samples).await?;
    tx.commit().await?;
    Ok(())
}

/// Numeric samples of always-read parameters, for the KPI report.
pub fn always_read_samples(p: &Prepared, params: &ParameterTree) -> Vec<(ParameterPath, f64)> {
    p.unit_type
        .schema
        .always_read()
        .filter_map(|d| {
            let v = params.value(&d.path)?;
            match d.ty {
                ParamType::Int
                | ParamType::UnsignedInt
                | ParamType::Long
                | ParamType::UnsignedLong
                | ParamType::Decimal => v.trim().parse::<f64>().ok().map(|n| (d.path.clone(), n)),
                ParamType::String
                | ParamType::Boolean
                | ParamType::DateTime
                | ParamType::Base64
                | ParamType::HexBinary => None,
            }
        })
        .collect()
}
