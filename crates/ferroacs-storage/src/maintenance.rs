//! Periodic maintenance: count snapshots for reports and retention for installs without the
//! TimescaleDB TSL (where `add_retention_policy` is unavailable; `drop_chunks` is Apache).

use sqlx::PgPool;

use crate::error::StorageResult;
use ferroacs_model::ids::GroupId;

/// Hypertables and how long their rows are kept. Must match the policies in migration 0003,
/// which the TSL edition applies by itself.
pub const RETENTION: &[(&str, i32)] = &[
    ("syslog", 90),
    ("provisioning_events", 90),
    ("job_device_events", 365),
    ("param_samples", 90),
    ("session_log", 7),
    ("trigger_events", 90),
    ("device_counts", 730),
    ("group_counts", 730),
];

/// Whether TimescaleDB runs retention policy jobs itself (TSL edition).
pub async fn tsl_retention_active(pool: &PgPool) -> StorageResult<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM timescaledb_information.jobs
                          WHERE proc_name = 'policy_retention') AS "active!""#
    )
    .fetch_one(pool)
    .await?)
}

/// Drops chunks entirely older than each table's retention period. Returns chunks dropped.
pub async fn drop_expired_chunks(pool: &PgPool) -> StorageResult<i64> {
    let mut dropped = 0;
    for (table, days) in RETENTION {
        // Table names come from the constant list above, never from input.
        dropped += sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM drop_chunks($1::text::regclass, older_than => make_interval(days => $2))"#,
            table,
            days
        )
        .fetch_one(pool)
        .await?;
    }
    Ok(dropped)
}

/// When the latest device count snapshot was taken.
pub async fn last_snapshot(pool: &PgPool) -> StorageResult<Option<time::OffsetDateTime>> {
    Ok(sqlx::query_scalar!("SELECT max(time) FROM device_counts")
        .fetch_one(pool)
        .await?)
}

/// Snapshots device counts per unit type, profile and software version, and the size of every
/// group, all stamped with one timestamp. Returns `(device rows, group rows)`.
pub async fn snapshot_counts(pool: &PgPool) -> StorageResult<(u64, u64)> {
    let now = time::OffsetDateTime::now_utc();
    let devices = sqlx::query!(
        "INSERT INTO device_counts (time, unit_type_id, profile_id, software_version, devices, active_24h)
         SELECT $1, unit_type_id, profile_id, coalesce(software_version, ''), count(*),
                count(*) FILTER (WHERE last_inform_at > now() - interval '24 hours')
         FROM devices GROUP BY unit_type_id, profile_id, coalesce(software_version, '')",
        now
    )
    .execute(pool)
    .await?
    .rows_affected();
    let groups = sqlx::query_scalar!("SELECT id FROM groups ORDER BY id")
        .fetch_all(pool)
        .await?;
    let mut rows = 0;
    for id in groups {
        let n = crate::groups::count_devices(pool, GroupId::from(id)).await?;
        sqlx::query!(
            "INSERT INTO group_counts (time, group_id, devices) VALUES ($1, $2, $3)",
            now,
            id,
            n
        )
        .execute(pool)
        .await?;
        rows += 1;
    }
    Ok((devices, rows))
}

/// Deletes completed jobs older than `retention_days` (J-18, FreeACS `DeleteOldJobs`), skipping
/// any job still referenced as a dependency by a non-completed job. Returns rows deleted.
pub async fn delete_old_jobs(pool: &PgPool, retention_days: u32) -> StorageResult<u64> {
    if retention_days == 0 {
        return Ok(0);
    }
    let days = i32::try_from(retention_days).unwrap_or(i32::MAX);
    Ok(sqlx::query!(
        "DELETE FROM jobs j
         WHERE j.status = 'completed'
           AND j.completed_at IS NOT NULL
           AND j.completed_at < now() - make_interval(days => $1)
           AND NOT EXISTS (
               SELECT 1 FROM jobs dep
               WHERE dep.depends_on = j.id AND dep.status <> 'completed'
           )",
        days
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Deletes expired UI sessions and password logins, pending OIDC logins, seen logout token
/// ids and remembered ended sessions. Expired personal API tokens stay listed. Returns rows
/// deleted.
pub async fn delete_expired_auth_rows(pool: &PgPool) -> StorageResult<u64> {
    let sessions = sqlx::query!("DELETE FROM ui_sessions WHERE expires_at <= now()")
        .execute(pool)
        .await?
        .rows_affected();
    let states = sqlx::query!("DELETE FROM oidc_login_states WHERE expires_at <= now()")
        .execute(pool)
        .await?
        .rows_affected();
    let jtis = sqlx::query!("DELETE FROM oidc_seen_jti WHERE expires_at <= now()")
        .execute(pool)
        .await?
        .rows_affected();
    let ended = sqlx::query!("DELETE FROM oidc_ended_sessions WHERE expires_at <= now()")
        .execute(pool)
        .await?
        .rows_affected();
    let logins =
        sqlx::query!("DELETE FROM api_tokens WHERE password_login AND expires_at <= now()")
            .execute(pool)
            .await?
            .rows_affected();
    Ok(sessions + logins + states + jtis + ended)
}

/// Vacuums the high-churn session tables (seconds apart, faster than autovacuum's naptime).
pub async fn vacuum_session_tables(pool: &PgPool) -> StorageResult<()> {
    // VACUUM cannot run inside a transaction block; a plain pooled execute is outside one.
    sqlx::query("VACUUM (SKIP_LOCKED) cwmp_sessions, usp_requests")
        .execute(pool)
        .await?;
    Ok(())
}
