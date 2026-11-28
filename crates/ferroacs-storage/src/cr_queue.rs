//! Connection-request queue, shared by all nodes with `FOR UPDATE SKIP LOCKED`.

use ferroacs_model::ids::{DeviceId, GroupId, JobId};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

use crate::error::StorageResult;

#[derive(Debug, Clone)]
pub struct Item {
    pub id: i64,
    pub device_id: DeviceId,
    pub reason: String,
    pub job_id: Option<JobId>,
    pub attempts: i32,
}

pub async fn enqueue(pool: &PgPool, device: &DeviceId, reason: &str) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO cr_queue (device_id, reason) VALUES ($1, $2)",
        device as &DeviceId,
        reason
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// KICK job: enqueue every device of the group due for a kick (first run, or next repeat once
/// `repeat_interval_secs` has elapsed and `runs < repeat_count`, C-07), and record their runs as
/// started. Returns how many were enqueued.
pub async fn enqueue_kick_job(
    pool: &PgPool,
    job: JobId,
    group: GroupId,
    repeat_count: Option<u32>,
    repeat_interval_secs: Option<u32>,
    now: OffsetDateTime,
) -> StorageResult<u64> {
    let rep_count = repeat_count.and_then(|v| i32::try_from(v).ok());
    let rep_interval = repeat_interval_secs.and_then(|v| i32::try_from(v).ok());
    let mut tx = pool.begin().await?;
    let n = sqlx::query!(
        r#"WITH targets AS (
               SELECT d.device_id
               FROM devices d
               JOIN groups g ON g.unit_type_id = d.unit_type_id
               LEFT JOIN job_devices jd ON jd.job_id = $1 AND jd.device_id = d.device_id
               WHERE g.id = $2 AND d.params @@ g.jsonpath::jsonpath
                 AND (
                     jd.device_id IS NULL
                     OR (
                         $4::int IS NOT NULL AND $5::int IS NOT NULL
                         AND jd.status <> 'started'
                         AND jd.runs < $4
                         AND jd.started_at + make_interval(secs => $5) <= $3
                     )
                 )
               LIMIT 50000),
           runs AS (
               INSERT INTO job_devices (job_id, device_id, status, runs, started_at)
               SELECT $1, device_id, 'started', 1, $3 FROM targets
               ON CONFLICT (job_id, device_id) DO UPDATE
                 SET status = 'started', runs = job_devices.runs + 1,
                     started_at = $3, finished_at = NULL, reason = NULL
               RETURNING device_id)
           INSERT INTO cr_queue (device_id, reason, job_id) SELECT device_id, 'kick job', $1 FROM runs"#,
        job as JobId,
        group as GroupId,
        now,
        rep_count,
        rep_interval,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query!(
        "UPDATE jobs SET started_count = started_count + $2 WHERE id = $1",
        job as JobId,
        i64::try_from(n).unwrap_or(i64::MAX)
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(n)
}

/// Claims up to `limit` due items. Claimed rows are deleted; the caller re-enqueues failures
/// with [`retry`]. If the node dies mid-batch the kicks are lost, which only delays a device
/// until its next periodic inform.
pub async fn claim(pool: &PgPool, limit: i64) -> StorageResult<Vec<Item>> {
    Ok(sqlx::query!(
        r#"DELETE FROM cr_queue WHERE id IN (
               SELECT id FROM cr_queue WHERE not_before <= now() ORDER BY not_before
               FOR UPDATE SKIP LOCKED LIMIT $1)
           RETURNING id, device_id AS "device_id: DeviceId", reason, job_id AS "job_id: JobId", attempts"#,
        limit
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| Item {
        id: r.id,
        device_id: r.device_id,
        reason: r.reason,
        job_id: r.job_id,
        attempts: r.attempts,
    })
    .collect())
}

pub async fn retry(
    pool: &PgPool,
    item: &Item,
    error: &str,
    backoff: Duration,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO cr_queue (device_id, reason, job_id, attempts, last_error, not_before)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
        &item.device_id as &DeviceId,
        item.reason,
        item.job_id as Option<JobId>,
        item.attempts + 1,
        error,
        backoff.as_seconds_f64(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn pending(pool: &PgPool) -> StorageResult<i64> {
    Ok(
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM cr_queue"#)
            .fetch_one(pool)
            .await?,
    )
}
