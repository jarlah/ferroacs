//! Report queries (R-01..R-06) over the hypertables. They read raw rows bucketed with
//! `time_bucket`, so they work with and without the TSL continuous aggregates.

use ferroacs_model::api::{Count, DashboardStats, SeriesPoint};
use ferroacs_model::ids::UnitTypeId;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

use crate::error::StorageResult;

pub async fn dashboard(pool: &PgPool, unit_types: Option<&[i64]>) -> StorageResult<DashboardStats> {
    let since = OffsetDateTime::now_utc() - Duration::hours(24);
    let r = sqlx::query!(
        r#"SELECT
             (SELECT count(*) FROM devices WHERE $1::int8[] IS NULL OR unit_type_id = ANY($1)) AS "devices!",
             (SELECT count(*) FROM devices WHERE last_inform_at > $2 AND ($1::int8[] IS NULL OR unit_type_id = ANY($1))) AS "active!",
             (SELECT count(*) FROM unit_types WHERE $1::int8[] IS NULL OR id = ANY($1)) AS "unit_types!",
             (SELECT count(*) FROM jobs WHERE status = 'started' AND ($1::int8[] IS NULL OR unit_type_id = ANY($1))) AS "jobs!",
             (SELECT count(*) FROM provisioning_events WHERE time > $2 AND ($1::int8[] IS NULL OR unit_type_id = ANY($1))) AS "sessions!",
             (SELECT count(*) FROM provisioning_events WHERE time > $2 AND error IS NOT NULL AND ($1::int8[] IS NULL OR unit_type_id = ANY($1))) AS "errors!",
             (SELECT count(*) FROM syslog WHERE time > $2 AND ($1::int8[] IS NULL OR unit_type_id = ANY($1))) AS "syslog!""#,
        unit_types,
        since,
    )
    .fetch_one(pool)
    .await?;
    Ok(DashboardStats {
        devices: r.devices,
        active_24h: r.active,
        unit_types: r.unit_types,
        jobs_running: r.jobs,
        sessions_24h: r.sessions,
        errors_24h: r.errors,
        syslog_24h: r.syslog,
    })
}

/// Provisioning sessions per hour by outcome (R-05).
pub async fn provisioning_hourly(
    pool: &PgPool,
    unit_type: Option<UnitTypeId>,
    hours: i64,
) -> StorageResult<Vec<SeriesPoint>> {
    Ok(sqlx::query_as!(
        SeriesPoint,
        r#"SELECT time_bucket(INTERVAL '1 hour', time) AS "bucket!", outcome AS "key!", count(*) AS "value!"
           FROM provisioning_events WHERE time > now() - make_interval(hours => $2::int)
             AND ($1::int8 IS NULL OR unit_type_id = $1)
           GROUP BY 1, 2 ORDER BY 1, 2"#,
        unit_type.map(UnitTypeId::get),
        i32::try_from(hours).unwrap_or(24),
    )
    .fetch_all(pool)
    .await?)
}

/// Syslog messages per hour by severity (R-04).
pub async fn syslog_hourly(
    pool: &PgPool,
    unit_type: Option<UnitTypeId>,
    hours: i64,
) -> StorageResult<Vec<SeriesPoint>> {
    Ok(sqlx::query_as!(
        SeriesPoint,
        r#"SELECT time_bucket(INTERVAL '1 hour', time) AS "bucket!", severity::text AS "key!", count(*) AS "value!"
           FROM syslog WHERE time > now() - make_interval(hours => $2::int)
             AND ($1::int8 IS NULL OR unit_type_id = $1)
           GROUP BY 1, 2 ORDER BY 1, 2"#,
        unit_type.map(UnitTypeId::get),
        i32::try_from(hours).unwrap_or(24),
    )
    .fetch_all(pool)
    .await?)
}

/// Devices per software version (R-01).
pub async fn software_versions(
    pool: &PgPool,
    unit_type: Option<UnitTypeId>,
) -> StorageResult<Vec<Count>> {
    Ok(sqlx::query_as!(
        Count,
        r#"SELECT COALESCE(software_version, '(unknown)') AS "key!", count(*) AS "value!" FROM devices
           WHERE $1::int8 IS NULL OR unit_type_id = $1 GROUP BY 1 ORDER BY 2 DESC LIMIT 20"#,
        unit_type.map(UnitTypeId::get),
    )
    .fetch_all(pool)
    .await?)
}

/// Job outcomes per hour (R-03).
pub async fn job_hourly(pool: &PgPool, job: i64, hours: i64) -> StorageResult<Vec<SeriesPoint>> {
    Ok(sqlx::query_as!(
        SeriesPoint,
        r#"SELECT time_bucket(INTERVAL '1 hour', time) AS "bucket!", status AS "key!", count(*) AS "value!"
           FROM job_device_events WHERE job_id = $1 AND time > now() - make_interval(hours => $2::int)
           GROUP BY 1, 2 ORDER BY 1, 2"#,
        job,
        i32::try_from(hours).unwrap_or(24),
    )
    .fetch_all(pool)
    .await?)
}

/// Average of a numeric always-read parameter per hour (R-06).
pub async fn param_hourly(
    pool: &PgPool,
    unit_type: UnitTypeId,
    path: &str,
    hours: i64,
) -> StorageResult<Vec<SeriesPoint>> {
    Ok(sqlx::query_as!(
        SeriesPoint,
        r#"SELECT time_bucket(INTERVAL '1 hour', time) AS "bucket!", path AS "key!", avg(value)::int8 AS "value!"
           FROM param_samples WHERE unit_type_id = $1 AND path = $2 AND time > now() - make_interval(hours => $3::int)
           GROUP BY 1, 2 ORDER BY 1"#,
        unit_type as UnitTypeId,
        path,
        i32::try_from(hours).unwrap_or(24),
    )
    .fetch_all(pool)
    .await?)
}

/// Cluster-wide gauges for `/metrics`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FleetGauges {
    pub devices: i64,
    pub active_24h: i64,
    pub cwmp_sessions: i64,
    pub cr_queue: i64,
    pub jobs_running: i64,
}

pub async fn fleet_gauges(pool: &PgPool) -> StorageResult<FleetGauges> {
    let r = sqlx::query!(
        r#"SELECT
             (SELECT count(*) FROM devices) AS "devices!",
             (SELECT count(*) FROM devices WHERE last_inform_at > now() - interval '24 hours') AS "active!",
             (SELECT count(*) FROM cwmp_sessions WHERE expires_at > now()) AS "sessions!",
             (SELECT count(*) FROM cr_queue) AS "cr!",
             (SELECT count(*) FROM jobs WHERE status = 'started') AS "jobs!""#
    )
    .fetch_one(pool)
    .await?;
    Ok(FleetGauges {
        devices: r.devices,
        active_24h: r.active,
        cwmp_sessions: r.sessions,
        cr_queue: r.cr,
        jobs_running: r.jobs,
    })
}
