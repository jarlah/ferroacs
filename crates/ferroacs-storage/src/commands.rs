//! On-demand TR-069 / TR-369 command queue and history.

use ferroacs_model::api::{DeviceCommand, DeviceCommandKind, DeviceCommandStatus};
use ferroacs_model::ids::DeviceId;
use sqlx::PgPool;
use sqlx::types::Json;

use crate::error::{StorageError, StorageResult};

struct Row {
    id: i64,
    device_id: DeviceId,
    kind: String,
    status: String,
    command_key: Option<String>,
    payload: Json<serde_json::Value>,
    result: Option<Json<serde_json::Value>>,
    error: Option<String>,
    created_by: Option<String>,
    created_at: time::OffsetDateTime,
    started_at: Option<time::OffsetDateTime>,
    finished_at: Option<time::OffsetDateTime>,
}

fn into_command(r: Row) -> StorageResult<DeviceCommand> {
    let status = r
        .status
        .parse::<DeviceCommandStatus>()
        .map_err(|e| StorageError::corrupt("device_commands", e))?;
    let payload: DeviceCommandKind = serde_json::from_value(r.payload.0)
        .map_err(|e| StorageError::corrupt("device_commands", e))?;
    Ok(DeviceCommand {
        id: r.id,
        device_id: r.device_id,
        kind: r.kind,
        status,
        command_key: r.command_key,
        payload,
        result: r.result.map(|j| j.0),
        error: r.error,
        created_by: r.created_by,
        created_at: r.created_at,
        started_at: r.started_at,
        finished_at: r.finished_at,
    })
}

/// Enqueues a new command for a device. For `Upload` commands a random upload token is generated.
pub async fn create(
    pool: &PgPool,
    device: &DeviceId,
    payload: &DeviceCommandKind,
    upload_token: Option<&str>,
    created_by: Option<&str>,
) -> StorageResult<DeviceCommand> {
    let kind = payload.kind_name();
    let row = sqlx::query_as!(
        Row,
        r#"INSERT INTO device_commands (device_id, kind, payload, upload_token, created_by)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id, device_id AS "device_id: DeviceId", kind, status, command_key,
                     payload AS "payload: Json<serde_json::Value>",
                     result AS "result: Json<serde_json::Value>",
                     error, created_by, created_at, started_at, finished_at"#,
        device as &DeviceId,
        kind,
        Json(payload) as _,
        upload_token,
        created_by,
    )
    .fetch_one(pool)
    .await?;
    into_command(row)
}

pub async fn get(pool: &PgPool, id: i64) -> StorageResult<Option<DeviceCommand>> {
    let row = sqlx::query_as!(
        Row,
        r#"SELECT id, device_id AS "device_id: DeviceId", kind, status, command_key,
                  payload AS "payload: Json<serde_json::Value>",
                  result AS "result: Json<serde_json::Value>",
                  error, created_by, created_at, started_at, finished_at
           FROM device_commands WHERE id = $1"#,
        id
    )
    .fetch_optional(pool)
    .await?;
    row.map(into_command).transpose()
}

pub async fn list_for_device(
    pool: &PgPool,
    device: &DeviceId,
    limit: i64,
) -> StorageResult<Vec<DeviceCommand>> {
    let rows = sqlx::query_as!(
        Row,
        r#"SELECT id, device_id AS "device_id: DeviceId", kind, status, command_key,
                  payload AS "payload: Json<serde_json::Value>",
                  result AS "result: Json<serde_json::Value>",
                  error, created_by, created_at, started_at, finished_at
           FROM device_commands
           WHERE device_id = $1
           ORDER BY created_at DESC, id DESC
           LIMIT $2"#,
        device as &DeviceId,
        limit
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(into_command).collect()
}

/// Claims the next pending command for `device`, marking it `sent` and assigning a `command_key`.
/// Returns `(command, upload_token)`.
pub async fn claim_next(
    pool: &PgPool,
    device: &DeviceId,
) -> StorageResult<Option<(DeviceCommand, Option<String>)>> {
    struct ClaimRow {
        id: i64,
        device_id: DeviceId,
        kind: String,
        status: String,
        command_key: Option<String>,
        upload_token: Option<String>,
        payload: Json<serde_json::Value>,
        result: Option<Json<serde_json::Value>>,
        error: Option<String>,
        created_by: Option<String>,
        created_at: time::OffsetDateTime,
        started_at: Option<time::OffsetDateTime>,
        finished_at: Option<time::OffsetDateTime>,
    }

    let row = sqlx::query_as!(
        ClaimRow,
        r#"UPDATE device_commands
           SET status = 'sent',
               started_at = now(),
               command_key = COALESCE(command_key, 'cmd-' || id::text)
           WHERE id = (
               SELECT id FROM device_commands
               WHERE device_id = $1 AND status = 'pending'
               ORDER BY created_at ASC, id ASC
               LIMIT 1
               FOR UPDATE SKIP LOCKED
           )
           RETURNING id, device_id AS "device_id: DeviceId", kind, status, command_key,
                     upload_token,
                     payload AS "payload: Json<serde_json::Value>",
                     result AS "result: Json<serde_json::Value>",
                     error, created_by, created_at, started_at, finished_at"#,
        device as &DeviceId
    )
    .fetch_optional(pool)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let token = r.upload_token;
    let cmd = into_command(Row {
        id: r.id,
        device_id: r.device_id,
        kind: r.kind,
        status: r.status,
        command_key: r.command_key,
        payload: r.payload,
        result: r.result,
        error: r.error,
        created_by: r.created_by,
        created_at: r.created_at,
        started_at: r.started_at,
        finished_at: r.finished_at,
    })?;
    Ok(Some((cmd, token)))
}

/// Whether the device has any pending on-demand commands.
pub async fn has_pending(pool: &PgPool, device: &DeviceId) -> StorageResult<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM device_commands WHERE device_id = $1 AND status = 'pending') AS "e!""#,
        device as &DeviceId
    )
    .fetch_one(pool)
    .await?)
}

/// Marks a command completed, merging into any existing JSON object result (e.g. upload bytes).
pub async fn complete(pool: &PgPool, id: i64, result: &serde_json::Value) -> StorageResult<()> {
    sqlx::query!(
        r#"UPDATE device_commands
           SET status = 'completed',
               result = CASE
                   WHEN result IS NOT NULL AND jsonb_typeof(result) = 'object' AND jsonb_typeof($2::jsonb) = 'object'
                   THEN result || $2::jsonb
                   ELSE $2::jsonb
               END,
               finished_at = now()
           WHERE id = $1"#,
        id,
        Json(result) as _,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Marks a command failed with an error string and optional partial result.
pub async fn fail(
    pool: &PgPool,
    id: i64,
    error: &str,
    result: Option<&serde_json::Value>,
) -> StorageResult<()> {
    sqlx::query!(
        r#"UPDATE device_commands
           SET status = 'failed',
               error = $2,
               result = COALESCE($3::jsonb, result),
               finished_at = now()
           WHERE id = $1"#,
        id,
        error,
        result.map(Json) as _,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Completes or fails an in-flight (`sent`) command identified by `(device_id, command_key)`.
/// Returns `true` if a matching command row was updated.
pub async fn finish_by_command_key(
    pool: &PgPool,
    device: &DeviceId,
    command_key: &str,
    result: Option<&serde_json::Value>,
    error: Option<&str>,
) -> StorageResult<bool> {
    let status = if error.is_some() {
        "failed"
    } else {
        "completed"
    };
    let rows = sqlx::query!(
        r#"UPDATE device_commands
           SET status = $3,
               result = CASE
                   WHEN $4::jsonb IS NULL THEN result
                   WHEN result IS NOT NULL AND jsonb_typeof(result) = 'object' AND jsonb_typeof($4::jsonb) = 'object'
                   THEN result || $4::jsonb
                   ELSE $4::jsonb
               END,
               error = COALESCE($5, error),
               finished_at = now()
           WHERE device_id = $1 AND command_key = $2 AND status = 'sent'"#,
        device as &DeviceId,
        command_key,
        status,
        result.map(Json) as _,
        error,
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(rows > 0)
}

/// Records an HTTP upload body delivered by a CPE to `/uploads/{id}/{token}`.
/// Returns `true` if the `(id, token)` pair matched an active upload command.
pub async fn record_upload(
    pool: &PgPool,
    id: i64,
    token: &str,
    upload_meta: &serde_json::Value,
) -> StorageResult<bool> {
    let rows = sqlx::query!(
        r#"UPDATE device_commands
           SET result = CASE
                   WHEN result IS NOT NULL AND jsonb_typeof(result) = 'object'
                   THEN result || $3::jsonb
                   ELSE $3::jsonb
               END
           WHERE id = $1 AND upload_token = $2 AND kind = 'upload' AND status IN ('pending', 'sent', 'completed')"#,
        id,
        token,
        Json(upload_meta) as _,
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(rows > 0)
}
