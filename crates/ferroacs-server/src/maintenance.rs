//! Singleton maintenance worker (one node at a time, via a lease):
//! - hourly device/group count snapshots for the reports (FreeACS unit and group reports);
//! - retention for installs without the TimescaleDB TSL, where no retention policy jobs exist
//!   (`drop_chunks` is in the Apache edition, so the same periods apply everywhere);
//! - deleting expired UI sessions and OIDC login state.

use std::time::Duration;

use ferroacs_storage::{leases, maintenance};

use crate::AppState;

const LEASE: &str = "maintenance";
const TICK: Duration = Duration::from_secs(300);
const SNAPSHOT_EVERY: time::Duration = time::Duration::hours(1);

pub async fn worker(state: AppState) {
    tokio::spawn(session_vacuum(state.clone()));
    let mut t = tokio::time::interval(TICK);
    loop {
        t.tick().await;
        if let Err(e) = run_once(&state).await {
            tracing::warn!(error = %e, "maintenance run failed");
        }
    }
}

/// One maintenance pass; returns what it did (for tests and logs).
pub async fn run_once(state: &AppState) -> anyhow::Result<Report> {
    let mut report = Report::default();
    if !leases::acquire(
        &state.pool,
        LEASE,
        &state.node_id,
        time::Duration::minutes(10),
    )
    .await?
    {
        return Ok(report);
    }
    let due = maintenance::last_snapshot(&state.pool)
        .await?
        .is_none_or(|t| time::OffsetDateTime::now_utc() - t >= SNAPSHOT_EVERY);
    if due {
        let (d, g) = maintenance::snapshot_counts(&state.pool).await?;
        report.snapshot = Some((d, g));
        tracing::debug!(device_rows = d, group_rows = g, "count snapshot taken");
    }
    if !maintenance::tsl_retention_active(&state.pool).await? {
        report.chunks_dropped = maintenance::drop_expired_chunks(&state.pool).await?;
        if report.chunks_dropped > 0 {
            tracing::info!(
                chunks = report.chunks_dropped,
                "retention: dropped expired chunks"
            );
        }
    }
    report.auth_rows_deleted = maintenance::delete_expired_auth_rows(&state.pool).await?;
    if report.auth_rows_deleted > 0 {
        tracing::debug!(
            rows = report.auth_rows_deleted,
            "deleted expired sessions and OIDC state"
        );
    }
    report.jobs_deleted =
        maintenance::delete_old_jobs(&state.pool, state.config.job_retention_days).await?;
    if report.jobs_deleted > 0 {
        tracing::info!(jobs = report.jobs_deleted, "retention: deleted old jobs");
    }
    Ok(report)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub snapshot: Option<(u64, u64)>,
    pub chunks_dropped: i64,
    pub jobs_deleted: u64,
    pub auth_rows_deleted: u64,
}

/// Every node vacuums the session tables every 30 s (cheap; SKIP_LOCKED if another node is).
async fn session_vacuum(state: AppState) {
    let mut t = tokio::time::interval(Duration::from_secs(30));
    loop {
        t.tick().await;
        if let Err(e) = maintenance::vacuum_session_tables(&state.pool).await {
            tracing::debug!(error = %e, "session table vacuum failed");
        }
    }
}
