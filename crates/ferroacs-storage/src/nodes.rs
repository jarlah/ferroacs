//! Cluster membership: each node upserts a heartbeat (ADR-0011).

use ferroacs_model::api::NodeInfo;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::error::StorageResult;

pub async fn heartbeat(
    pool: &PgPool,
    node: &str,
    hostname: &str,
    version: &str,
    started: OffsetDateTime,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO nodes (node_id, hostname, version, started_at, heartbeat_at) VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (node_id) DO UPDATE SET heartbeat_at = now(), hostname = EXCLUDED.hostname, version = EXCLUDED.version",
        node,
        hostname,
        version,
        started,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Nodes seen in the last hour (the UI marks those older than a minute as stale).
pub async fn list(pool: &PgPool) -> StorageResult<Vec<NodeInfo>> {
    Ok(sqlx::query_as!(
        NodeInfo,
        "SELECT node_id, hostname, version, started_at, heartbeat_at FROM nodes
         WHERE heartbeat_at > now() - interval '1 hour' ORDER BY node_id"
    )
    .fetch_all(pool)
    .await?)
}
