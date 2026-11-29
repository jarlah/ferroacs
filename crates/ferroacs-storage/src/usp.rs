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
        r#"SELECT EXISTS (SELECT 1 FROM usp_requests
                          WHERE device_id = $1 AND expires_at > now() AND NOT superseded) AS "e!""#,
        device as &DeviceId
    )
    .fetch_one(pool)
    .await?)
}

/// Takes the device's outstanding rounds out of progress, for when the agent connected again,
/// and returns them. A response to one of them still resumes it.
pub async fn supersede_rounds<T: DeserializeOwned>(
    pool: &PgPool,
    device: &DeviceId,
) -> StorageResult<Vec<T>> {
    let rows = sqlx::query_scalar!(
        r#"UPDATE usp_requests SET superseded = true
           WHERE device_id = $1 AND expires_at > now() AND NOT superseded
           RETURNING state AS "state: Json<serde_json::Value>""#,
        device as &DeviceId
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|v| serde_json::from_value(v.0).map_err(|e| StorageError::corrupt("usp_requests", e)))
        .collect()
}

pub async fn sweep_rounds(pool: &PgPool) -> StorageResult<u64> {
    Ok(
        sqlx::query!("DELETE FROM usp_requests WHERE expires_at <= now()")
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// A number for a new WebSocket connection, higher than that of every earlier one.
pub async fn next_ws_connection(pool: &PgPool) -> StorageResult<i64> {
    Ok(
        sqlx::query_scalar!(r#"SELECT nextval('usp_ws_connections') AS "n!""#)
            .fetch_one(pool)
            .await?,
    )
}

/// Records where to reach the agent, unless a newer WebSocket connection than the one given is
/// recorded.
pub async fn set_reply_to<T: Serialize + Sync>(
    pool: &PgPool,
    device: &DeviceId,
    reply_to: &T,
) -> StorageResult<()> {
    sqlx::query!(
        r#"UPDATE devices SET usp_reply_to = $2
           WHERE device_id = $1
             AND (($2::jsonb ->> 'connection')::bigint < (usp_reply_to ->> 'connection')::bigint)
                 IS NOT TRUE"#,
        device as &DeviceId,
        Json(reply_to) as _
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Forgets the reply route if it is this WebSocket connection, which has closed.
pub async fn release_ws_reply_to(
    pool: &PgPool,
    device: &DeviceId,
    connection: i64,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE devices SET usp_reply_to = NULL
         WHERE device_id = $1 AND (usp_reply_to ->> 'connection')::bigint = $2",
        device as &DeviceId,
        connection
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
           WHERE device_id = $1 AND expires_at > now() AND NOT superseded"#,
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

/// Stored E2E USP `SessionContext` state for one agent (TR-369 §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UspSession {
    pub session_id: u64,
    pub next_seq: u64,
    pub expected_seq: u64,
    pub sar_buf: Vec<u8>,
}

/// Loads the active E2E `SessionContext` for a device, if any.
pub async fn load_session(pool: &PgPool, device: &DeviceId) -> StorageResult<Option<UspSession>> {
    let row = sqlx::query!(
        "SELECT session_id, next_seq, expected_seq, sar_buf FROM usp_sessions WHERE device_id = $1",
        device as &DeviceId
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| UspSession {
        session_id: r.session_id.cast_unsigned(),
        next_seq: r.next_seq.cast_unsigned(),
        expected_seq: r.expected_seq.cast_unsigned(),
        sar_buf: r.sar_buf,
    }))
}

/// Upserts an agent's E2E `SessionContext` state. When `session_id` changes, resets `next_seq` to 1.
pub async fn upsert_session(
    pool: &PgPool,
    device: &DeviceId,
    session_id: u64,
    expected_seq: u64,
    sar_buf: &[u8],
) -> StorageResult<UspSession> {
    let sid = session_id.cast_signed();
    let exp = expected_seq.cast_signed();
    let row = sqlx::query!(
        r#"INSERT INTO usp_sessions (device_id, session_id, next_seq, expected_seq, sar_buf, updated_at)
           VALUES ($1, $2, 1, $3, $4, now())
           ON CONFLICT (device_id) DO UPDATE SET
               next_seq     = CASE WHEN usp_sessions.session_id = EXCLUDED.session_id THEN usp_sessions.next_seq ELSE 1 END,
               session_id   = EXCLUDED.session_id,
               expected_seq = EXCLUDED.expected_seq,
               sar_buf      = EXCLUDED.sar_buf,
               updated_at   = now()
           RETURNING session_id, next_seq, expected_seq, sar_buf"#,
        device as &DeviceId,
        sid,
        exp,
        sar_buf
    )
    .fetch_one(pool)
    .await?;
    Ok(UspSession {
        session_id: row.session_id.cast_unsigned(),
        next_seq: row.next_seq.cast_unsigned(),
        expected_seq: row.expected_seq.cast_unsigned(),
        sar_buf: row.sar_buf,
    })
}

/// Atomically allocates the next outbound `sequence_id` for an active E2E session.
/// Returns `(session_id, allocated_seq, expected_seq)` if an E2E session is active.
pub async fn next_session_seq(
    pool: &PgPool,
    device: &DeviceId,
) -> StorageResult<Option<(u64, u64, u64)>> {
    let row = sqlx::query!(
        r#"UPDATE usp_sessions
           SET next_seq = next_seq + 1, updated_at = now()
           WHERE device_id = $1
           RETURNING session_id, next_seq - 1 AS "seq!", expected_seq"#,
        device as &DeviceId
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| {
        (
            r.session_id.cast_unsigned(),
            r.seq.cast_unsigned(),
            r.expected_seq.cast_unsigned(),
        )
    }))
}

/// Clears any stored E2E session for `device` (e.g. on Disconnect or `NoSessionContext`).
pub async fn clear_session(pool: &PgPool, device: &DeviceId) -> StorageResult<()> {
    sqlx::query!(
        "DELETE FROM usp_sessions WHERE device_id = $1",
        device as &DeviceId
    )
    .execute(pool)
    .await?;
    Ok(())
}
