//! Append-only event rows (hypertables).

use ferroacs_model::ids::{DeviceId, JobId, ProfileId, UnitTypeId};
use ferroacs_model::param::ParameterPath;
use sqlx::{Executor, Postgres};
use time::OffsetDateTime;

use crate::error::StorageResult;

/// One provisioning session (feeds the R-05 report).
#[derive(Debug, Clone)]
pub struct ProvisioningEvent<'a> {
    pub time: OffsetDateTime,
    pub device_id: &'a DeviceId,
    pub unit_type_id: UnitTypeId,
    pub profile_id: ProfileId,
    pub protocol: &'a str,
    pub outcome: &'a str,
    pub events: Vec<String>,
    pub duration_ms: i32,
    pub rpcs: i16,
    pub job_id: Option<JobId>,
    pub error: Option<&'a str>,
}

pub async fn provisioning<'e, E: Executor<'e, Database = Postgres>>(
    ex: E,
    e: &ProvisioningEvent<'_>,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO provisioning_events (time, device_id, unit_type_id, profile_id, protocol, outcome, events, duration_ms, rpcs, job_id, error)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        e.time,
        e.device_id as &DeviceId,
        e.unit_type_id as UnitTypeId,
        e.profile_id as ProfileId,
        e.protocol,
        e.outcome,
        &e.events,
        e.duration_ms,
        e.rpcs,
        e.job_id as Option<JobId>,
        e.error,
    )
    .execute(ex)
    .await?;
    Ok(())
}

/// Raw protocol exchange of a device in debug mode.
pub async fn session_log<'e, E: Executor<'e, Database = Postgres>>(
    ex: E,
    device: &DeviceId,
    incoming: bool,
    body: &str,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO session_log (time, device_id, direction, body) VALUES (now(), $1, $2, $3)",
        device as &DeviceId,
        if incoming { "in" } else { "out" },
        body,
    )
    .execute(ex)
    .await?;
    Ok(())
}

/// Recent raw protocol exchanges captured for a device in debug mode (P-21), newest first.
pub async fn session_logs(
    pool: &sqlx::PgPool,
    device: &DeviceId,
    limit: i64,
) -> StorageResult<Vec<ferroacs_model::api::SessionLogEntry>> {
    Ok(sqlx::query!(
        "SELECT time, direction, body FROM session_log
         WHERE device_id = $1 ORDER BY time DESC LIMIT $2",
        device as &DeviceId,
        limit.clamp(1, 2000),
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| ferroacs_model::api::SessionLogEntry {
        time: r.time,
        direction: r.direction,
        body: r.body,
    })
    .collect())
}

/// Numeric samples of always-read parameters (R-06).
pub async fn param_samples<'e, E: Executor<'e, Database = Postgres>>(
    ex: E,
    time: OffsetDateTime,
    device: &DeviceId,
    unit_type: UnitTypeId,
    samples: &[(ParameterPath, f64)],
) -> StorageResult<()> {
    if samples.is_empty() {
        return Ok(());
    }
    let paths: Vec<String> = samples.iter().map(|(p, _)| p.as_str().to_owned()).collect();
    let values: Vec<f64> = samples.iter().map(|(_, v)| *v).collect();
    sqlx::query!(
        "INSERT INTO param_samples (time, device_id, unit_type_id, path, value)
         SELECT $1, $2, $3, p, v FROM unnest($4::text[], $5::float8[]) AS t(p, v)",
        time,
        device as &DeviceId,
        unit_type as UnitTypeId,
        &paths,
        &values,
    )
    .execute(ex)
    .await?;
    Ok(())
}
