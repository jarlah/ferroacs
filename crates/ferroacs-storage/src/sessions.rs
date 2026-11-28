//! CWMP session rows (ADR-0009). The state is an opaque serde value owned by the server; it is
//! stored as JSONB so any node can continue the session.

use ferroacs_model::ids::DeviceId;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{StorageError, StorageResult};

/// How long an idle session survives between two POSTs.
pub const SESSION_TTL: Duration = Duration::seconds(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId(pub Uuid);

impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn parse(s: &str) -> Option<Self> {
        Uuid::parse_str(s).ok().map(Self)
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.simple().fmt(f)
    }
}

/// Creates (or replaces) a session.
pub async fn insert<T: Serialize + Sync>(
    pool: &PgPool,
    id: SessionId,
    device: &DeviceId,
    client_ip: Option<&str>,
    state: &T,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO cwmp_sessions (id, device_id, client_ip, state, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))
         ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, expires_at = EXCLUDED.expires_at",
        id.0,
        device as &DeviceId,
        client_ip,
        Json(state) as _,
        SESSION_TTL.as_seconds_f64(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// A loaded session.
#[derive(Debug)]
pub struct Loaded<T> {
    pub id: SessionId,
    pub device_id: DeviceId,
    pub state: T,
}

fn decode<T: DeserializeOwned>(v: serde_json::Value) -> StorageResult<T> {
    serde_json::from_value(v).map_err(|e| StorageError::corrupt("cwmp_sessions", e))
}

pub async fn load<T: DeserializeOwned>(
    pool: &PgPool,
    id: SessionId,
) -> StorageResult<Option<Loaded<T>>> {
    let row = sqlx::query!(
        r#"SELECT id, device_id AS "device_id: DeviceId", state AS "state: Json<serde_json::Value>"
           FROM cwmp_sessions WHERE id = $1 AND expires_at > now()"#,
        id.0
    )
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(Loaded {
            id: SessionId(r.id),
            device_id: r.device_id,
            state: decode(r.state.0)?,
        })
    })
    .transpose()
}

/// Fallback for CPEs that drop the session cookie: the newest open session from this IP.
pub async fn load_by_ip<T: DeserializeOwned>(
    pool: &PgPool,
    client_ip: &str,
) -> StorageResult<Option<Loaded<T>>> {
    let row = sqlx::query!(
        r#"SELECT id, device_id AS "device_id: DeviceId", state AS "state: Json<serde_json::Value>"
           FROM cwmp_sessions WHERE client_ip = $1 AND expires_at > now()
           ORDER BY created_at DESC LIMIT 1"#,
        client_ip
    )
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(Loaded {
            id: SessionId(r.id),
            device_id: r.device_id,
            state: decode(r.state.0)?,
        })
    })
    .transpose()
}

pub async fn update<T: Serialize + Sync>(
    pool: &PgPool,
    id: SessionId,
    state: &T,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE cwmp_sessions SET state = $2, expires_at = now() + make_interval(secs => $3) WHERE id = $1",
        id.0,
        Json(state) as _,
        SESSION_TTL.as_seconds_f64(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn delete(tx: &mut Transaction<'_, Postgres>, id: SessionId) -> StorageResult<()> {
    sqlx::query!("DELETE FROM cwmp_sessions WHERE id = $1", id.0)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Removes expired sessions; returns how many.
pub async fn sweep_expired(pool: &PgPool, now: OffsetDateTime) -> StorageResult<u64> {
    Ok(
        sqlx::query!("DELETE FROM cwmp_sessions WHERE expires_at <= $1", now)
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// Deletes every other open session of `device` (the newest Inform wins).
pub async fn supersede(pool: &PgPool, device: &DeviceId, keep: SessionId) -> StorageResult<u64> {
    Ok(sqlx::query!(
        "DELETE FROM cwmp_sessions WHERE device_id = $1 AND id <> $2",
        device as &DeviceId,
        keep.0
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Deletes the session and reports whether it still existed. Finalization must abort if not:
/// the session was superseded or expired, and its results are stale.
pub async fn claim_for_finish(
    tx: &mut Transaction<'_, Postgres>,
    id: SessionId,
) -> StorageResult<bool> {
    Ok(
        sqlx::query!("DELETE FROM cwmp_sessions WHERE id = $1", id.0)
            .execute(&mut **tx)
            .await?
            .rows_affected()
            > 0,
    )
}
