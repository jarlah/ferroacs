//! Jobs: admission during device sessions, per-device results and counters.
//! Operator CRUD lives in [`crate::jobs_admin`].

use ferroacs_model::ids::{DeviceId, JobId};
use ferroacs_model::job::{DeviceJobStatus, JobStatus};
use sqlx::{PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};

use crate::error::{StorageResult, parse};

/// Atomically admits `device` to `job` if the job is still STARTED and the current stage has
/// room (ADR-0008). Returns whether the device was admitted.
pub async fn admit(
    tx: &mut Transaction<'_, Postgres>,
    job: JobId,
    device: &DeviceId,
    now: OffsetDateTime,
) -> StorageResult<bool> {
    let admitted = sqlx::query_scalar!(
        r#"UPDATE jobs SET started_count = started_count + 1
           WHERE id = $1 AND status = 'started'
             -- A staged job admits nobody until the scheduler has computed its first stage limit.
             AND (CASE WHEN stage_limit IS NULL THEN stages = '[]'::jsonb ELSE started_count < stage_limit END)
           RETURNING id AS "id: JobId""#,
        job as JobId
    )
    .fetch_optional(&mut **tx)
    .await?
    .is_some();
    if !admitted {
        return Ok(false);
    }
    sqlx::query!(
        "INSERT INTO job_devices (job_id, device_id, status, runs, started_at)
         VALUES ($1, $2, 'started', 1, $3)
         ON CONFLICT (job_id, device_id) DO UPDATE
           SET status = 'started', runs = job_devices.runs + 1, started_at = $3, finished_at = NULL, reason = NULL",
        job as JobId,
        device as &DeviceId,
        now,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "INSERT INTO job_device_events (time, job_id, device_id, status) VALUES ($1, $2, $3, 'started')",
        now,
        job as JobId,
        device as &DeviceId,
    )
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

/// Records the final status of a device's run. Only a STARTED run can finish (idempotent).
/// Returns whether a row changed.
pub async fn finish_device(
    tx: &mut Transaction<'_, Postgres>,
    job: JobId,
    device: &DeviceId,
    status: DeviceJobStatus,
    reason: Option<&str>,
    now: OffsetDateTime,
) -> StorageResult<bool> {
    let changed = sqlx::query!(
        "UPDATE job_devices SET status = $3, reason = $4, finished_at = $5
         WHERE job_id = $1 AND device_id = $2 AND status = 'started'",
        job as JobId,
        device as &DeviceId,
        status.as_str(),
        reason,
        now,
    )
    .execute(&mut **tx)
    .await?
    .rows_affected()
        > 0;
    if !changed {
        return Ok(false);
    }
    let (ok, cf, uf) = match status {
        DeviceJobStatus::CompletedOk => (1, 0, 0),
        DeviceJobStatus::ConfirmedFailed => (0, 1, 0),
        DeviceJobStatus::UnconfirmedFailed => (0, 0, 1),
        DeviceJobStatus::Started | DeviceJobStatus::Stopped => (0, 0, 0),
    };
    sqlx::query!(
        "UPDATE jobs SET completed_ok = completed_ok + $2, confirmed_failed = confirmed_failed + $3,
                unconfirmed_failed = unconfirmed_failed + $4 WHERE id = $1",
        job as JobId,
        ok,
        cf,
        uf,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "INSERT INTO job_device_events (time, job_id, device_id, status, reason) VALUES ($1, $2, $3, $4, $5)",
        now,
        job as JobId,
        device as &DeviceId,
        status.as_str(),
        reason,
    )
    .execute(&mut **tx)
    .await?;
    Ok(true)
}

/// Current status of a job (`None` if it was deleted).
pub async fn status(pool: &PgPool, job: JobId) -> StorageResult<Option<JobStatus>> {
    sqlx::query_scalar!("SELECT status FROM jobs WHERE id = $1", job as JobId)
        .fetch_optional(pool)
        .await?
        .map(|s| parse("jobs", &s))
        .transpose()
}

/// Whether a cluster-wide download slot is free (SD-25).
pub async fn downloads_available(pool: &PgPool, limit: i64) -> StorageResult<bool> {
    let used = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM download_slots WHERE expires_at > now()"#
    )
    .fetch_one(pool)
    .await?;
    Ok(used < limit)
}

/// Takes a download slot for `device`, serialised with a transaction-scoped advisory lock so the
/// cluster-wide limit is respected under concurrent admission (SD-25).
pub async fn acquire_download_slot(
    tx: &mut Transaction<'_, Postgres>,
    device: &DeviceId,
    limit: i64,
    ttl: Duration,
) -> StorageResult<bool> {
    sqlx::query!("SELECT pg_advisory_xact_lock(747100001)")
        .execute(&mut **tx)
        .await?;
    Ok(sqlx::query_scalar!(
        r#"INSERT INTO download_slots (device_id, expires_at)
           SELECT $1, now() + make_interval(secs => $3)
           WHERE (SELECT count(*) FROM download_slots WHERE expires_at > now()) < $2
           ON CONFLICT (device_id) DO UPDATE SET expires_at = EXCLUDED.expires_at
           RETURNING device_id"#,
        device as &DeviceId,
        limit,
        ttl.as_seconds_f64(),
    )
    .fetch_optional(&mut **tx)
    .await?
    .is_some())
}

pub async fn release_download_slot(
    tx: &mut Transaction<'_, Postgres>,
    device: &DeviceId,
) -> StorageResult<()> {
    sqlx::query!(
        "DELETE FROM download_slots WHERE device_id = $1",
        device as &DeviceId
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}
