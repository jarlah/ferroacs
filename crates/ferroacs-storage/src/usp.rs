//! USP controller state: outstanding rounds (keyed by msg id), agent reply-to, outbox.

use ferroacs_model::ids::DeviceId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::PgPool;
use sqlx::types::Json;
use time::Duration;

use crate::error::{StorageError, StorageResult};

pub const REQUEST_TTL: Duration = Duration::seconds(300);

/// Stores the round awaiting `msg_id`.
pub async fn put_round<T: Serialize + Sync>(
    pool: &PgPool,
    msg_id: &str,
    device: &DeviceId,
    state: &T,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO usp_requests (msg_id, device_id, state, expires_at) VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
        msg_id,
        device as &DeviceId,
        Json(state) as _,
        REQUEST_TTL.as_seconds_f64(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Takes (deletes and returns) the round awaiting `msg_id`. Exactly one node wins.
pub async fn take_round<T: DeserializeOwned>(
    pool: &PgPool,
    msg_id: &str,
) -> StorageResult<Option<T>> {
    let row = sqlx::query_scalar!(
        r#"DELETE FROM usp_requests WHERE msg_id = $1 AND expires_at > now() RETURNING state AS "state: Json<serde_json::Value>""#,
        msg_id
    )
    .fetch_optional(pool)
    .await?;
    row.map(|v| serde_json::from_value(v.0).map_err(|e| StorageError::corrupt("usp_requests", e)))
        .transpose()
}

/// Whether a round is in progress for the device.
pub async fn round_in_progress(pool: &PgPool, device: &DeviceId) -> StorageResult<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM usp_requests WHERE device_id = $1 AND expires_at > now()) AS "e!""#,
        device as &DeviceId
    )
    .fetch_one(pool)
    .await?)
}

pub async fn sweep_rounds(pool: &PgPool) -> StorageResult<u64> {
    Ok(
        sqlx::query!("DELETE FROM usp_requests WHERE expires_at <= now()")
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

pub async fn set_reply_to<T: Serialize + Sync>(
    pool: &PgPool,
    device: &DeviceId,
    reply_to: &T,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE devices SET usp_reply_to = $2 WHERE device_id = $1",
        device as &DeviceId,
        Json(reply_to) as _
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn reply_to<T: DeserializeOwned>(
    pool: &PgPool,
    device: &DeviceId,
) -> StorageResult<Option<T>> {
    let v = sqlx::query_scalar!(
        r#"SELECT usp_reply_to AS "r: Json<serde_json::Value>" FROM devices WHERE device_id = $1"#,
        device as &DeviceId
    )
    .fetch_optional(pool)
    .await?
    .flatten();
    v.map(|v| serde_json::from_value(v.0).map_err(|e| StorageError::corrupt("devices", e)))
        .transpose()
}

/// Queues a record for the node holding the agent's WebSocket and notifies it.
pub async fn outbox_push(
    pool: &PgPool,
    node: &str,
    device: &DeviceId,
    record: &[u8],
) -> StorageResult<()> {
    let id = sqlx::query_scalar!(
        "INSERT INTO usp_outbox (node_id, device_id, record) VALUES ($1, $2, $3) RETURNING id",
        node,
        device as &DeviceId,
        record
    )
    .fetch_one(pool)
    .await?;
    sqlx::query!("SELECT pg_notify('usp_outbox', $1)", format!("{node} {id}"))
        .execute(pool)
        .await?;
    Ok(())
}

/// Takes all queued records for `node`.
pub async fn outbox_take(pool: &PgPool, node: &str) -> StorageResult<Vec<(DeviceId, Vec<u8>)>> {
    Ok(sqlx::query!(
        r#"DELETE FROM usp_outbox WHERE node_id = $1 RETURNING device_id AS "device_id: DeviceId", record"#,
        node
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| (r.device_id, r.record))
    .collect())
}

/// Appends events (and optionally the software version) to the device's in-progress round, so
/// a notification arriving mid-round (Boot! right after WebSocketConnect) still reaches the
/// verification step. Returns whether a round was updated.
pub async fn append_events<E: Serialize + Sync>(
    pool: &PgPool,
    device: &DeviceId,
    events: &[E],
    codes: &[String],
    software_version: Option<&str>,
) -> StorageResult<bool> {
    Ok(sqlx::query!(
        r#"UPDATE usp_requests SET state =
              jsonb_set(
                jsonb_set(
                  jsonb_set(state, '{data,facts,events}', COALESCE(state #> '{data,facts,events}', '[]'::jsonb) || $2::jsonb),
                  '{data,facts,event_codes}', COALESCE(state #> '{data,facts,event_codes}', '[]'::jsonb) || $3::jsonb),
                '{data,facts,reported,software_version}',
                COALESCE(to_jsonb($4::text), state #> '{data,facts,reported,software_version}', 'null'::jsonb))
           WHERE device_id = $1 AND expires_at > now()"#,
        device as &DeviceId,
        Json(events) as _,
        Json(codes) as _,
        software_version,
    )
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}
