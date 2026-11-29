//! Users, permissions, API tokens and UI sessions (U-01..U-05).

use ferroacs_model::ids::{OidcSubject, ProfileId, UnitTypeId, UserId, Username};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::{StorageError, StorageResult, parse};

pub use ferroacs_model::api::Role;

pub use ferroacs_model::api::User;

pub use ferroacs_model::api::Scope;

pub use ferroacs_model::api::OidcIdentity;

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

pub async fn count(pool: &PgPool) -> StorageResult<i64> {
    Ok(sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM users"#)
        .fetch_one(pool)
        .await?)
}

/// A user to be inserted.
#[derive(Debug, Clone, Copy)]
pub struct NewUser<'a> {
    pub username: &'a Username,
    pub full_name: &'a str,
    /// PHC string (argon2id), produced by the server. Without one, password login always fails.
    pub password_hash: Option<&'a str>,
    pub role: Role,
    pub identity: Option<&'a OidcIdentity>,
}

/// Creates a user with a password. `password_hash` is a PHC string (argon2id).
pub async fn create(
    pool: &PgPool,
    username: &Username,
    full_name: &str,
    password_hash: &str,
    role: Role,
) -> StorageResult<UserId> {
    insert(
        pool,
        NewUser {
            username,
            full_name,
            password_hash: Some(password_hash),
            role,
            identity: None,
        },
    )
    .await
}

pub async fn insert(pool: &PgPool, new: NewUser<'_>) -> StorageResult<UserId> {
    sqlx::query_scalar!(
        r#"INSERT INTO users (username, full_name, password_hash, role, oidc_issuer, oidc_subject)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id AS "id: UserId""#,
        new.username as &Username,
        new.full_name,
        new.password_hash,
        new.role.as_str(),
        new.identity.map(|i| i.issuer.as_str()),
        new.identity.map(|i| i.subject.as_str()),
    )
    .fetch_one(pool)
    .await
    .map_err(user_write_error)
}

/// Tells a taken identity apart from a taken username.
fn user_write_error(e: sqlx::Error) -> StorageError {
    match &e {
        sqlx::Error::Database(d) if d.constraint() == Some("users_oidc_identity") => {
            StorageError::Conflict("identity is already linked to another user".into())
        }
        _ => StorageError::from_write(e, "user"),
    }
}

pub use ferroacs_model::api::Revoked;

/// Links or relinks a user to an IdP identity; `None` unlinks.
///
/// Changing or removing an existing link also deletes all the user's UI sessions and API
/// tokens: whoever held the old identity must not keep a way in.
pub async fn set_identity(
    pool: &PgPool,
    id: UserId,
    identity: Option<&OidcIdentity>,
) -> StorageResult<Revoked> {
    let mut tx = pool.begin().await?;
    // The row lock holds back new sessions and tokens of this user until the commit, after
    // which their authority is checked again (see `lock_authority`).
    let old = sqlx::query!(
        "SELECT oidc_issuer, oidc_subject FROM users WHERE id = $1 FOR UPDATE",
        id as UserId
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(StorageError::NotFound("user"))?;
    sqlx::query!(
        "UPDATE users SET oidc_issuer = $2, oidc_subject = $3 WHERE id = $1",
        id as UserId,
        identity.map(|i| i.issuer.as_str()),
        identity.map(|i| i.subject.as_str()),
    )
    .execute(&mut *tx)
    .await
    .map_err(user_write_error)?;
    let replaced = old
        .oidc_issuer
        .zip(old.oidc_subject)
        .is_some_and(|(issuer, subject)| {
            identity.is_none_or(|new| new.issuer != issuer || new.subject.as_str() != subject)
        });
    let mut revoked = Revoked::default();
    if replaced {
        revoked.sessions = sqlx::query!("DELETE FROM ui_sessions WHERE user_id = $1", id as UserId)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        revoked.api_tokens =
            sqlx::query!("DELETE FROM api_tokens WHERE user_id = $1", id as UserId)
                .execute(&mut *tx)
                .await?
                .rows_affected();
    }
    tx.commit().await?;
    Ok(revoked)
}

/// The user and their password hash (`None` for users without a password).
pub async fn by_username(
    pool: &PgPool,
    username: &str,
) -> StorageResult<Option<(User, Option<String>)>> {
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

/// Every user with the IdP identity they are linked to, if any.
pub async fn list_with_identities(
    pool: &PgPool,
) -> StorageResult<Vec<(User, Option<OidcIdentity>)>> {
    sqlx::query!(r#"SELECT id AS "id: UserId", username AS "username: Username", full_name, role, oidc_issuer, oidc_subject AS "oidc_subject: OidcSubject" FROM users ORDER BY username"#)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|r| {
            let identity = r
                .oidc_issuer
                .zip(r.oidc_subject)
                .map(|(issuer, subject)| OidcIdentity { issuer, subject });
            let user = User { id: r.id, username: r.username, full_name: r.full_name, role: parse("users", &r.role)? };
            Ok((user, identity))
        })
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

/// Refuses to change by hand the scopes of a user linked to one of the `managed` issuers,
/// whose IdP decides them. Locks the user until the transaction ends.
async fn lock_local_scopes(
    tx: &mut PgConnection,
    user: UserId,
    managed: &[String],
) -> StorageResult<()> {
    let issuer = sqlx::query_scalar!(
        "SELECT oidc_issuer FROM users WHERE id = $1 FOR SHARE",
        user as UserId
    )
    .fetch_optional(tx)
    .await?
    .ok_or(StorageError::NotFound("user"))?;
    if issuer.is_some_and(|i| managed.contains(&i)) {
        return Err(StorageError::Conflict(
            "scopes of this user are managed by the identity provider".into(),
        ));
    }
    Ok(())
}

/// Grants a scope, unless the user's scopes are managed by one of the `managed` issuers.
pub async fn add_scope(
    pool: &PgPool,
    user: UserId,
    s: Scope,
    managed: &[String],
) -> StorageResult<i64> {
    let mut tx = pool.begin().await?;
    lock_local_scopes(&mut tx, user, managed).await?;
    let id = sqlx::query_scalar!(
        "INSERT INTO permissions (user_id, unit_type_id, profile_id) VALUES ($1, $2, $3) RETURNING id",
        user as UserId,
        s.unit_type_id as UnitTypeId,
        s.profile_id as Option<ProfileId>,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| StorageError::from_write(e, "permission"))?;
    tx.commit().await?;
    Ok(id)
}

/// Takes away the permission `id`, unless its user's scopes are managed by one of the
/// `managed` issuers.
pub async fn delete_scope(pool: &PgPool, id: i64, managed: &[String]) -> StorageResult<()> {
    let mut tx = pool.begin().await?;
    // The owner is looked up here: what a caller says about it does not count.
    let owner = sqlx::query_scalar!(
        r#"SELECT user_id AS "u: UserId" FROM permissions WHERE id = $1"#,
        id
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(owner) = owner {
        lock_local_scopes(&mut tx, owner, managed).await?;
        sqlx::query!("DELETE FROM permissions WHERE id = $1", id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

pub use ferroacs_model::api::Token;

/// What entitles a caller to a new API token or UI session. It is checked again while the
/// credential is created, so that nothing is issued on the strength of access that was revoked
/// after the caller was authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authority {
    /// A password, or direct access to the database. A change of identity revokes neither.
    Standing,
    /// The API token with this hash.
    ApiToken { hash: String },
    /// The UI session with this hash.
    Session { hash: String },
    /// A login at the IdP: the user must still be linked to this identity.
    Identity(OidcIdentity),
}

impl Authority {
    pub fn api_token(secret: &str) -> Self {
        Self::ApiToken {
            hash: sha256_hex(secret),
        }
    }

    pub fn session(secret: &str) -> Self {
        Self::Session {
            hash: sha256_hex(secret),
        }
    }
}

/// Locks the user until the transaction ends and confirms that `authority` still holds.
///
/// [`set_identity`] locks the same row, so it either waits for the new credential and revokes
/// it, or has committed before the check here.
async fn lock_authority(
    tx: &mut PgConnection,
    user: UserId,
    authority: &Authority,
) -> StorageResult<()> {
    sqlx::query_scalar!(
        "SELECT id FROM users WHERE id = $1 FOR SHARE",
        user as UserId
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(StorageError::NotFound("user"))?;
    // A statement of its own: it must see what was committed while waiting for the lock.
    let holds = match authority {
        Authority::Standing => true,
        Authority::ApiToken { hash } => {
            sqlx::query_scalar!(
                r#"SELECT EXISTS(SELECT 1 FROM api_tokens WHERE token_hash = $1 AND user_id = $2
                   AND (expires_at IS NULL OR expires_at > now())) AS "e!""#,
                hash,
                user as UserId
            )
            .fetch_one(&mut *tx)
            .await?
        }
        Authority::Session { hash } => {
            sqlx::query_scalar!(
                r#"SELECT EXISTS(SELECT 1 FROM ui_sessions WHERE id_hash = $1 AND user_id = $2
                   AND expires_at > now()) AS "e!""#,
                hash,
                user as UserId
            )
            .fetch_one(&mut *tx)
            .await?
        }
        Authority::Identity(identity) => {
            sqlx::query_scalar!(
                r#"SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND oidc_issuer = $2
                   AND oidc_subject = $3) AS "e!""#,
                user as UserId,
                identity.issuer.as_str(),
                identity.subject.as_str(),
            )
            .fetch_one(&mut *tx)
            .await?
        }
    };
    if holds {
        Ok(())
    } else {
        Err(StorageError::Revoked)
    }
}

/// Stores a token (only its SHA-256), if `authority` still holds.
pub async fn create_token(
    pool: &PgPool,
    user: UserId,
    name: &str,
    token: &str,
    expires_at: Option<OffsetDateTime>,
    authority: &Authority,
) -> StorageResult<i64> {
    insert_token(pool, user, name, token, expires_at, authority, false).await
}

/// Stores the token of a password login, which the caller has verified.
pub async fn create_login_token(
    pool: &PgPool,
    user: UserId,
    token: &str,
    expires_at: OffsetDateTime,
) -> StorageResult<i64> {
    let authority = Authority::Standing;
    let name = "password login";
    insert_token(pool, user, name, token, Some(expires_at), &authority, true).await
}

async fn insert_token(
    pool: &PgPool,
    user: UserId,
    name: &str,
    token: &str,
    expires_at: Option<OffsetDateTime>,
    authority: &Authority,
    password_login: bool,
) -> StorageResult<i64> {
    let mut tx = pool.begin().await?;
    lock_authority(&mut tx, user, authority).await?;
    let id = sqlx::query_scalar!(
        "INSERT INTO api_tokens (user_id, name, token_hash, expires_at, password_login)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
        user as UserId,
        name,
        sha256_hex(token),
        expires_at,
        password_login,
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// Resolves a bearer token (and records its use). With `idp_only` (OIDC is on), the token of
/// a password login does not count.
pub async fn user_for_token(
    pool: &PgPool,
    token: &str,
    idp_only: bool,
) -> StorageResult<Option<UserId>> {
    Ok(sqlx::query_scalar!(
        r#"UPDATE api_tokens SET last_used_at = now()
           WHERE token_hash = $1 AND (expires_at IS NULL OR expires_at > now())
             AND NOT (password_login AND $2)
           RETURNING user_id AS "u: UserId""#,
        sha256_hex(token),
        idp_only
    )
    .fetch_optional(pool)
    .await?)
}

/// Ends a password login. A personal API token is left alone.
pub async fn delete_login_token(pool: &PgPool, token: &str) -> StorageResult<()> {
    sqlx::query!(
        "DELETE FROM api_tokens WHERE token_hash = $1 AND password_login",
        sha256_hex(token)
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn tokens(pool: &PgPool, user: UserId) -> StorageResult<Vec<Token>> {
    Ok(sqlx::query_as!(
        Token,
        r#"SELECT id, user_id AS "user_id: UserId", name, password_login, created_at, last_used_at, expires_at
           FROM api_tokens WHERE user_id = $1 ORDER BY id"#,
        user as UserId
    )
    .fetch_all(pool)
    .await?)
}

/// Deletes one API token of a user.
pub async fn delete_token(pool: &PgPool, user: UserId, id: i64) -> StorageResult<()> {
    let mut tx = lock_for_revoking(pool, user).await?;
    if delete_tokens(&mut tx, user, Some(id)).await? == 0 {
        return Err(StorageError::NotFound("token"));
    }
    tx.commit().await?;
    Ok(())
}

/// Deletes every API token of a user, the tokens of password logins included, and returns how
/// many there were. UI sessions are left alone.
pub async fn revoke_tokens(pool: &PgPool, user: UserId) -> StorageResult<u64> {
    let mut tx = lock_for_revoking(pool, user).await?;
    let revoked = delete_tokens(&mut tx, user, None).await?;
    tx.commit().await?;
    Ok(revoked)
}

/// Ends every UI session and deletes every API token of a user, in one step: neither can be
/// used to make a new one of the other meanwhile. The user can still sign in again.
pub async fn revoke_access(pool: &PgPool, user: UserId) -> StorageResult<Revoked> {
    let mut tx = lock_for_revoking(pool, user).await?;
    let revoked = Revoked {
        sessions: delete_sessions(&mut tx, user, None).await?,
        api_tokens: delete_tokens(&mut tx, user, None).await?,
    };
    tx.commit().await?;
    Ok(revoked)
}

/// A transaction in which to take credentials from a user. The row lock makes a request that
/// one of them authorises take its turn: it gets its new credential before the others are
/// deleted, or not at all (see `lock_authority`).
async fn lock_for_revoking(
    pool: &PgPool,
    user: UserId,
) -> StorageResult<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query_scalar!(
        "SELECT id FROM users WHERE id = $1 FOR UPDATE",
        user as UserId
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(StorageError::NotFound("user"))?;
    Ok(tx)
}

/// Deletes the user's API tokens, or only the one named.
async fn delete_tokens(
    tx: &mut PgConnection,
    user: UserId,
    only: Option<i64>,
) -> StorageResult<u64> {
    Ok(sqlx::query!(
        "DELETE FROM api_tokens WHERE user_id = $1 AND ($2::bigint IS NULL OR id = $2)",
        user as UserId,
        only
    )
    .execute(tx)
    .await?
    .rows_affected())
}

/// What a UI session remembers about the IdP login that created it.
#[derive(Debug, Clone, Copy)]
pub struct IdpSession<'a> {
    pub issuer: &'a str,
    /// IdP session id (`sid`), for back-channel logout.
    pub sid: Option<&'a str>,
    /// Raw `sub` of the ID token.
    pub subject: &'a str,
    /// Sent back as `id_token_hint` when logging out at the IdP.
    pub id_token: &'a str,
    /// `iat` of the ID token, by the IdP's clock.
    pub issued_at: OffsetDateTime,
}

/// UI session: the cookie value is random; only its hash is stored. Created only if
/// `authority` still holds.
pub async fn create_session(
    pool: &PgPool,
    user: UserId,
    secret: &str,
    ttl: time::Duration,
    authority: &Authority,
) -> StorageResult<()> {
    insert_session(pool, user, secret, ttl, authority, None).await
}

/// A UI session from an IdP login, on the authority of the identity that was verified.
/// Refused ([`StorageError::Revoked`]) if the IdP has ended its session in the meantime.
pub async fn create_idp_session(
    pool: &PgPool,
    user: UserId,
    secret: &str,
    ttl: time::Duration,
    identity: &OidcIdentity,
    idp: IdpSession<'_>,
) -> StorageResult<()> {
    let authority = Authority::Identity(identity.clone());
    insert_session(pool, user, secret, ttl, &authority, Some(idp)).await
}

async fn insert_session(
    pool: &PgPool,
    user: UserId,
    secret: &str,
    ttl: time::Duration,
    authority: &Authority,
    idp: Option<IdpSession<'_>>,
) -> StorageResult<()> {
    let mut tx = pool.begin().await?;
    lock_authority(&mut tx, user, authority).await?;
    if let Some(idp) = &idp {
        crate::oidc::refuse_ended(&mut tx, idp).await?;
    }
    sqlx::query!(
        "INSERT INTO ui_sessions (id_hash, user_id, expires_at, oidc_issuer, oidc_sid, oidc_subject, id_token)
         VALUES ($1, $2, now() + make_interval(secs => $3), $4, $5, $6, $7)",
        sha256_hex(secret),
        user as UserId,
        ttl.as_seconds_f64(),
        idp.map(|i| i.issuer),
        idp.and_then(|i| i.sid),
        idp.map(|i| i.subject),
        idp.map(|i| i.id_token),
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The user of an unexpired UI session (and records its use). With `idp_only` (OIDC is on), a
/// session that did not come from an IdP login does not count: one made with a password must
/// not outlive the switch to OIDC.
pub async fn user_for_session(
    pool: &PgPool,
    secret: &str,
    idp_only: bool,
) -> StorageResult<Option<UserId>> {
    let id_hash = sha256_hex(secret);
    let Some(session) = sqlx::query!(
        r#"SELECT user_id AS "u: UserId",
                  (last_seen_at > now() - interval '5 minutes') IS NOT TRUE AS "unrecorded!"
           FROM ui_sessions
           WHERE id_hash = $1 AND expires_at > now() AND (oidc_issuer IS NOT NULL OR NOT $2)"#,
        id_hash,
        idp_only
    )
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    // Not on every request: a page makes many, and each write costs.
    if session.unrecorded {
        sqlx::query!(
            "UPDATE ui_sessions SET last_seen_at = now() WHERE id_hash = $1",
            id_hash
        )
        .execute(pool)
        .await?;
    }
    Ok(Some(session.u))
}

pub use ferroacs_model::api::UiSession;

/// The unexpired UI sessions of a user, newest first.
pub async fn sessions(pool: &PgPool, user: UserId) -> StorageResult<Vec<UiSession>> {
    Ok(sqlx::query_as!(
        UiSession,
        "SELECT id_hash, created_at, last_seen_at, expires_at, oidc_sid FROM ui_sessions
         WHERE user_id = $1 AND expires_at > now() ORDER BY created_at DESC, id_hash",
        user as UserId
    )
    .fetch_all(pool)
    .await?)
}

/// Ends one UI session of a user.
pub async fn revoke_session(pool: &PgPool, user: UserId, id_hash: &str) -> StorageResult<()> {
    let mut tx = lock_for_revoking(pool, user).await?;
    if delete_sessions(&mut tx, user, Some(id_hash)).await? == 0 {
        return Err(StorageError::NotFound("session"));
    }
    tx.commit().await?;
    Ok(())
}

/// Ends every UI session of a user and returns how many there were. API tokens are left alone.
pub async fn revoke_sessions(pool: &PgPool, user: UserId) -> StorageResult<u64> {
    let mut tx = lock_for_revoking(pool, user).await?;
    let revoked = delete_sessions(&mut tx, user, None).await?;
    tx.commit().await?;
    Ok(revoked)
}

/// Deletes the user's unexpired sessions, or only the one named.
async fn delete_sessions(
    tx: &mut PgConnection,
    user: UserId,
    only: Option<&str>,
) -> StorageResult<u64> {
    Ok(sqlx::query!(
        "DELETE FROM ui_sessions
         WHERE user_id = $1 AND expires_at > now() AND ($2::text IS NULL OR id_hash = $2)",
        user as UserId,
        only
    )
    .execute(tx)
    .await?
    .rows_affected())
}

/// The IdP session behind a UI session that was ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedIdpSession {
    pub issuer: String,
    pub id_token: String,
}

/// Deletes a UI session. Returns what is needed to end the IdP session too, if it came from
/// an IdP login.
pub async fn delete_session(pool: &PgPool, secret: &str) -> StorageResult<Option<EndedIdpSession>> {
    let row = sqlx::query!(
        "DELETE FROM ui_sessions WHERE id_hash = $1 RETURNING oidc_issuer, id_token",
        sha256_hex(secret)
    )
    .fetch_optional(pool)
    .await?;
    Ok(row
        .and_then(|r| r.oidc_issuer.zip(r.id_token))
        .map(|(issuer, id_token)| EndedIdpSession { issuer, id_token }))
}

/// API tokens that never expire.
pub async fn count_unexpiring_tokens(pool: &PgPool) -> StorageResult<i64> {
    Ok(
        sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM api_tokens WHERE expires_at IS NULL"#)
            .fetch_one(pool)
            .await?,
    )
}

/// When the API token with this hash expires; `None` if it never does (or is gone).
pub async fn token_expiry(pool: &PgPool, hash: &str) -> StorageResult<Option<OffsetDateTime>> {
    Ok(sqlx::query_scalar!(
        "SELECT expires_at FROM api_tokens WHERE token_hash = $1",
        hash
    )
    .fetch_optional(pool)
    .await?
    .flatten())
}

/// Role and scopes of a user, for permission checks.
pub async fn principal(pool: &PgPool, user: User) -> StorageResult<ferroacs_model::api::Principal> {
    let scopes = if user.role == Role::Admin {
        None
    } else {
        Some(
            scopes(pool, user.id)
                .await?
                .into_iter()
                .map(|(_, s)| s)
                .collect(),
        )
    };
    Ok(ferroacs_model::api::Principal { user, scopes })
}
