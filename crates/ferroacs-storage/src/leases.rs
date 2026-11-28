//! Leases for singleton background tasks: any node may run a task, at most one at a time.

use sqlx::PgPool;
use time::Duration;

use crate::error::StorageResult;

/// Tries to take (or renew) the lease `name` for `holder` for `ttl`. Returns `true` if held.
pub async fn acquire(
    pool: &PgPool,
    name: &str,
    holder: &str,
    ttl: Duration,
) -> StorageResult<bool> {
    sqlx::query!(
        "INSERT INTO leases (name) VALUES ($1) ON CONFLICT (name) DO NOTHING",
        name
    )
    .execute(pool)
    .await?;
    Ok(sqlx::query!(
        "UPDATE leases SET holder = $2, expires_at = now() + make_interval(secs => $3), last_run_at = now()
         WHERE name = $1 AND (expires_at < now() OR holder = $2)",
        name,
        holder,
        ttl.as_seconds_f64(),
    )
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

pub async fn release(pool: &PgPool, name: &str, holder: &str) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE leases SET expires_at = '-infinity' WHERE name = $1 AND holder = $2",
        name,
        holder
    )
    .execute(pool)
    .await?;
    Ok(())
}
