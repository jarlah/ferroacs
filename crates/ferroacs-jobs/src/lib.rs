//! The job scheduler. Every node runs [`run`]; a lease makes sure one tick runs at a time
//! cluster-wide, so there is no coordinator (ADR-0001, ADR-0017).

use ferroacs_model::job::{JobKind, StopRules};
use ferroacs_storage::jobs_admin::{self, Job};
use ferroacs_storage::{StorageResult, groups, leases, sessions};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

pub const LEASE: &str = "job-scheduler";

/// What one tick did (for logs and tests).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TickReport {
    pub jobs: usize,
    pub kicks_enqueued: u64,
    pub paused: Vec<(ferroacs_model::ids::JobId, String)>,
    pub stage_advances: usize,
    pub timed_out: usize,
    pub sessions_swept: u64,
}

/// Recomputes the stage limit; advances stages after their soak time (ADR-0008).
async fn stages(pool: &PgPool, job: &Job, now: OffsetDateTime) -> StorageResult<bool> {
    let idx = usize::try_from(job.current_stage).unwrap_or(usize::MAX);
    let Some(stage) = job.stages.get(idx) else {
        // Past the last stage: unlimited (explicitly, so admission does not wait for a limit).
        if !job.stages.is_empty() && job.stage_limit != Some(i64::MAX) {
            jobs_admin::set_stage(pool, job.id, job.current_stage, Some(i64::MAX), None).await?;
        }
        return Ok(false);
    };
    let group_size = u64::try_from(groups::count_devices(pool, job.group_id).await?).unwrap_or(0);
    let limit = i64::try_from(stage.limit(group_size)).unwrap_or(i64::MAX);
    // A stage is filled once every admitted device in it has reported (OK or failed).
    let processed = i64::try_from(job.counters.processed()).unwrap_or(i64::MAX);
    let filled = job.started_count >= limit && processed >= limit.min(job.started_count);
    let filled_at = match (filled, job.stage_filled_at) {
        (true, Some(t)) => Some(t),
        (true, None) => Some(now),
        (false, _) => None,
    };
    if let Some(t) = filled_at
        && now - t >= Duration::seconds(i64::from(stage.soak_secs))
    {
        let next = job.current_stage + 1;
        let next_limit = usize::try_from(next)
            .ok()
            .and_then(|i| job.stages.get(i))
            .map_or(i64::MAX, |s| {
                i64::try_from(s.limit(group_size)).unwrap_or(i64::MAX)
            });
        jobs_admin::set_stage(pool, job.id, next, Some(next_limit), None).await?;
        tracing::info!(job = %job.id, stage = next, limit = ?next_limit, "rollout stage advanced");
        return Ok(true);
    }
    if job.stage_limit != Some(limit) || job.stage_filled_at != filled_at {
        jobs_admin::set_stage(pool, job.id, job.current_stage, Some(limit), filled_at).await?;
    }
    Ok(false)
}

async fn stop_rules(
    pool: &PgPool,
    job: &Job,
    now: OffsetDateTime,
) -> StorageResult<Option<String>> {
    let rules: &StopRules = &job.stop_rules;
    if rules.0.is_empty() {
        return Ok(None);
    }
    let recent = if rules.max_window() > 0 {
        jobs_admin::recent_results(pool, job.id, i64::from(rules.max_window())).await?
    } else {
        Vec::new()
    };
    let Some(rule) = rules.tripped(&job.counters, &recent, now) else {
        return Ok(None);
    };
    let reason = format!("stop rule {rule} tripped");
    if jobs_admin::pause_for_rule(pool, job.id, &reason).await? {
        tracing::warn!(job = %job.id, %rule, "job paused by stop rule");
        return Ok(Some(reason));
    }
    Ok(None)
}

/// One scheduler pass. Callers must hold the lease.
pub async fn tick(pool: &PgPool, now: OffsetDateTime) -> StorageResult<TickReport> {
    let mut report = TickReport::default();
    let jobs = jobs_admin::started(pool).await?;
    report.jobs = jobs.len();
    for job in &jobs {
        if job.kind == JobKind::Kick {
            // KICK jobs push connection requests to every device of the group (J-14, C-07).
            report.kicks_enqueued += ferroacs_storage::cr_queue::enqueue_kick_job(
                pool,
                job.id,
                job.group_id,
                job.repeat_count,
                job.repeat_interval_secs,
                now,
            )
            .await?;
            continue;
        }
        if let Some(reason) = stop_rules(pool, job, now).await? {
            report.paused.push((job.id, reason));
            continue;
        }
        if stages(pool, job, now).await? {
            report.stage_advances += 1;
        }
    }
    for (job, device) in jobs_admin::timed_out(pool, now, 10_000).await? {
        if jobs_admin::expire_run(pool, job, &device, now).await? {
            report.timed_out += 1;
        }
    }
    report.sessions_swept = sessions::sweep_expired(pool, now).await?;
    Ok(report)
}

/// Runs the scheduler forever on this node, ticking whenever it holds the lease.
pub async fn run(pool: PgPool, node_id: String, every: std::time::Duration) {
    let mut interval = tokio::time::interval(every);
    loop {
        interval.tick().await;
        let ttl = Duration::seconds_f64(every.as_secs_f64() * 3.0);
        match leases::acquire(&pool, LEASE, &node_id, ttl).await {
            Ok(true) => match tick(&pool, OffsetDateTime::now_utc()).await {
                Ok(r)
                    if r != TickReport {
                        jobs: r.jobs,
                        ..TickReport::default()
                    } =>
                {
                    tracing::info!(?r, "scheduler tick");
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "scheduler tick failed"),
            },
            Ok(false) => {}
            Err(e) => tracing::error!(error = %e, "scheduler lease failed"),
        }
    }
}
