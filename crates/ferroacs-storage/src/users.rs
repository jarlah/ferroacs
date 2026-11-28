//! Users, permissions, API tokens and UI sessions (U-01..U-05).

use ferroacs_model::ids::{ProfileId, UnitTypeId, UserId, Username};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::error::{StorageError, StorageResult, parse};

/// What a user may do (FreeACS: admin flag + access list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Everything, including users and permissions.
    Admin,
    /// Read and write within the permitted unit types/profiles.
    Operator,
    /// Read within the permitted unit types/profiles.
    ReadOnly,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::ReadOnly => "read_only",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = ferroacs_model::ids::InvalidValue;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "admin" => Ok(Self::Admin),
            "operator" => Ok(Self::Operator),
            "read_only" => Ok(Self::ReadOnly),
            _ => Err(ferroacs_model::ids::InvalidValue::new("role", "unknown", s)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: Username,
    pub full_name: String,
    pub role: Role,
}

/// A permission: a unit type, optionally narrowed to one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub unit_type_id: UnitTypeId,
    pub profile_id: Option<ProfileId>,
}

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub async fn count(pool: &PgPool) -> StorageResult<i64> {
    Ok(sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM users"#)
        .fetch_one(pool)
        .await?)
}

/// `password_hash` is a PHC string (argon2id), produced by the server.
pub async fn create(
    pool: &PgPool,
    username: &Username,
    full_name: &str,
    password_hash: &str,
    role: Role,
) -> StorageResult<UserId> {
    sqlx::query_scalar!(
        r#"INSERT INTO users (username, full_name, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING id AS "id: UserId""#,
        username as &Username,
        full_name,
        password_hash,
        role.as_str(),
    )
    .fetch_one(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "user"))
}

/// The user and their password hash.
pub async fn by_username(pool: &PgPool, username: &str) -> StorageResult<Option<(User, String)>> {
    sqlx::query!(
        r#"SELECT id AS "id: UserId", username AS "username: Username", full_name, role, password_hash FROM users WHERE username = $1"#,
        username
    )
    .fetch_optional(pool)
    .await?
    .map(|r| Ok((User { id: r.id, username: r.username, full_name: r.full_name, role: parse("users", &r.role)? }, r.password_hash)))
    .transpose()
}

pub async fn get(pool: &PgPool, id: UserId) -> StorageResult<User> {
    let r = sqlx::query!(
        r#"SELECT id AS "id: UserId", username AS "username: Username", full_name, role FROM users WHERE id = $1"#,
        id as UserId
    )
    .fetch_optional(pool)
    .await?
    .ok_or(StorageError::NotFound("user"))?;
    Ok(User {
        id: r.id,
        username: r.username,
        full_name: r.full_name,
        role: parse("users", &r.role)?,
    })
}

pub async fn list(pool: &PgPool) -> StorageResult<Vec<User>> {
    sqlx::query!(r#"SELECT id AS "id: UserId", username AS "username: Username", full_name, role FROM users ORDER BY username"#)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|r| Ok(User { id: r.id, username: r.username, full_name: r.full_name, role: parse("users", &r.role)? }))
        .collect()
}

pub async fn update(
    pool: &PgPool,
    id: UserId,
    full_name: &str,
    role: Role,
    password_hash: Option<&str>,
) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE users SET full_name = $2, role = $3, password_hash = COALESCE($4, password_hash) WHERE id = $1",
        id as UserId,
        full_name,
        role.as_str(),
        password_hash,
    )
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("user"));
    }
    Ok(())
}

pub async fn delete(pool: &PgPool, id: UserId) -> StorageResult<()> {
    sqlx::query!("DELETE FROM users WHERE id = $1", id as UserId)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn scopes(pool: &PgPool, user: UserId) -> StorageResult<Vec<(i64, Scope)>> {
    Ok(sqlx::query!(
        r#"SELECT id, unit_type_id AS "u: UnitTypeId", profile_id AS "p: ProfileId" FROM permissions WHERE user_id = $1 ORDER BY id"#,
        user as UserId
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| (r.id, Scope { unit_type_id: r.u, profile_id: r.p }))
    .collect())
}

pub async fn add_scope(pool: &PgPool, user: UserId, s: Scope) -> StorageResult<i64> {
    sqlx::query_scalar!(
        "INSERT INTO permissions (user_id, unit_type_id, profile_id) VALUES ($1, $2, $3) RETURNING id",
        user as UserId,
        s.unit_type_id as UnitTypeId,
        s.profile_id as Option<ProfileId>,
    )
    .fetch_one(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "permission"))
}

pub async fn delete_scope(pool: &PgPool, id: i64) -> StorageResult<()> {
    sqlx::query!("DELETE FROM permissions WHERE id = $1", id)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub id: i64,
    pub user_id: UserId,
    pub name: String,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
}

/// Stores a token (only its SHA-256).
pub async fn create_token(
    pool: &PgPool,
    user: UserId,
    name: &str,
    token: &str,
    expires_at: Option<OffsetDateTime>,
) -> StorageResult<i64> {
    Ok(sqlx::query_scalar!(
        "INSERT INTO api_tokens (user_id, name, token_hash, expires_at) VALUES ($1, $2, $3, $4) RETURNING id",
        user as UserId,
        name,
        sha256_hex(token),
        expires_at,
    )
    .fetch_one(pool)
    .await?)
}

/// Resolves a bearer token (and records its use).
pub async fn user_for_token(pool: &PgPool, token: &str) -> StorageResult<Option<UserId>> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE api_tokens SET last_used_at = now()
           WHERE token_hash = $1 AND (expires_at IS NULL OR expires_at > now())
           RETURNING user_id AS "u: UserId""#,
        sha256_hex(token)
    )
    .fetch_optional(pool)
    .await?)
}

pub async fn tokens(pool: &PgPool, user: UserId) -> StorageResult<Vec<Token>> {
    Ok(sqlx::query_as!(
        Token,
        r#"SELECT id, user_id AS "user_id: UserId", name, created_at, last_used_at, expires_at FROM api_tokens WHERE user_id = $1 ORDER BY id"#,
        user as UserId
    )
    .fetch_all(pool)
    .await?)
}

pub async fn delete_token(pool: &PgPool, user: UserId, id: i64) -> StorageResult<()> {
    sqlx::query!(
        "DELETE FROM api_tokens WHERE id = $1 AND user_id = $2",
        id,
        user as UserId
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// UI session: the cookie value is random; only its hash is stored.
pub async fn create_session(
    pool: &PgPool,
    user: UserId,
    secret: &str,
    ttl: time::Duration,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO ui_sessions (id_hash, user_id, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))",
        sha256_hex(secret),
        user as UserId,
        ttl.as_seconds_f64(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn user_for_session(pool: &PgPool, secret: &str) -> StorageResult<Option<UserId>> {
    Ok(sqlx::query_scalar!(
        r#"SELECT user_id AS "u: UserId" FROM ui_sessions WHERE id_hash = $1 AND expires_at > now()"#,
        sha256_hex(secret)
    )
    .fetch_optional(pool)
    .await?)
}

pub async fn delete_session(pool: &PgPool, secret: &str) -> StorageResult<()> {
    sqlx::query!(
        "DELETE FROM ui_sessions WHERE id_hash = $1",
        sha256_hex(secret)
    )
    .execute(pool)
    .await?;
    Ok(())
}
