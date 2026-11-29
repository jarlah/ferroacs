//! OIDC login: pending authorization requests, and matching IdP identities to users
//! (design/OIDC.md §3, §4).

use ferroacs_model::ids::{ProviderId, UserId, Username};
use sqlx::PgPool;

use crate::error::{StorageError, StorageResult, parse};
use crate::users::{OidcIdentity, Role, User, sha256_hex};

/// What a login that was sent to the IdP has to come back with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginState {
    /// The provider the login started with.
    pub provider_id: String,
    /// Hash of the `nonce` the ID token must carry.
    pub nonce_hash: String,
    pub pkce_verifier: String,
    /// Relative path to go to after the login.
    pub return_to: String,
}

/// The secrets of a new authorization request.
#[derive(Debug, Clone, Copy)]
pub struct NewLoginState<'a> {
    pub provider_id: &'a ProviderId,
    /// The `state` parameter; only its hash is stored.
    pub state: &'a str,
    /// The browser binding cookie; only its hash is stored.
    pub browser: &'a str,
    /// Only its hash is stored.
    pub nonce: &'a str,
    pub pkce_verifier: &'a str,
    pub return_to: &'a str,
}

pub async fn insert_login_state(
    pool: &PgPool,
    new: NewLoginState<'_>,
    ttl: time::Duration,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO oidc_login_states (state_hash, provider_id, browser_hash, nonce, pkce_verifier, return_to, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))",
        sha256_hex(new.state),
        new.provider_id.as_str(),
        sha256_hex(new.browser),
        sha256_hex(new.nonce),
        new.pkce_verifier,
        new.return_to,
        ttl.as_seconds_f64(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Removes and returns the pending login with this `state`, if it has not expired and was
/// started by this browser. Another browser's attempt leaves it in place.
pub async fn take_login_state(
    pool: &PgPool,
    state: &str,
    browser: &str,
) -> StorageResult<Option<LoginState>> {
    Ok(sqlx::query_as!(
        LoginState,
        r#"DELETE FROM oidc_login_states
           WHERE state_hash = $1 AND browser_hash = $2 AND expires_at > now()
           RETURNING provider_id, nonce AS nonce_hash, pkce_verifier, return_to"#,
        sha256_hex(state),
        sha256_hex(browser),
    )
    .fetch_optional(pool)
    .await?)
}

/// The user linked to `identity`.
pub async fn user_by_identity(
    pool: &PgPool,
    identity: &OidcIdentity,
) -> StorageResult<Option<User>> {
    sqlx::query!(
        r#"SELECT id AS "id: UserId", username AS "username: Username", full_name, role
           FROM users WHERE oidc_issuer = $1 AND oidc_subject = $2"#,
        identity.issuer.as_str(),
        identity.subject.as_str(),
    )
    .fetch_optional(pool)
    .await?
    .map(|r| {
        Ok(User {
            id: r.id,
            username: r.username,
            full_name: r.full_name,
            role: parse("users", &r.role)?,
        })
    })
    .transpose()
}

/// Binds `identity` to the unlinked user called `username`. The bootstrap `admin` is never
/// bound this way. Returns whether a user was bound.
pub async fn link_by_username(
    pool: &PgPool,
    username: &Username,
    identity: &OidcIdentity,
) -> StorageResult<bool> {
    let result = sqlx::query!(
        "UPDATE users SET oidc_issuer = $2, oidc_subject = $3
         WHERE username = $1 AND oidc_subject IS NULL AND username <> 'admin'",
        username as &Username,
        identity.issuer.as_str(),
        identity.subject.as_str(),
    )
    .execute(pool)
    .await;
    match result {
        Ok(r) => Ok(r.rows_affected() > 0),
        // Someone else was given the identity in the meantime.
        Err(sqlx::Error::Database(d)) if d.is_unique_violation() => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Creates a user without a password for `identity`, unless the username or the identity is
/// taken.
pub async fn insert_if_absent(
    pool: &PgPool,
    username: &Username,
    full_name: &str,
    role: Role,
    identity: &OidcIdentity,
) -> StorageResult<Option<UserId>> {
    // No conflict target: concurrent first logins collide on the username as well as on the
    // identity.
    Ok(sqlx::query_scalar!(
        r#"INSERT INTO users (username, full_name, role, oidc_issuer, oidc_subject)
           VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING id AS "id: UserId""#,
        username as &Username,
        full_name,
        role.as_str(),
        identity.issuer.as_str(),
        identity.subject.as_str(),
    )
    .fetch_optional(pool)
    .await?)
}

/// Sets the role of a user who is still linked to `identity`. Writes only on a change, and
/// returns whether there was one.
pub async fn set_role(
    pool: &PgPool,
    user: UserId,
    identity: &OidcIdentity,
    role: Role,
) -> StorageResult<bool> {
    Ok(sqlx::query!(
        "UPDATE users SET role = $4
         WHERE id = $1 AND oidc_issuer = $2 AND oidc_subject = $3 AND role <> $4",
        user as UserId,
        identity.issuer.as_str(),
        identity.subject.as_str(),
        role.as_str(),
    )
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

/// Sets the full name of a user who is still linked to `identity`.
pub async fn set_full_name(
    pool: &PgPool,
    user: UserId,
    identity: &OidcIdentity,
    full_name: &str,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE users SET full_name = $4
         WHERE id = $1 AND oidc_issuer = $2 AND oidc_subject = $3 AND full_name <> $4",
        user as UserId,
        identity.issuer.as_str(),
        identity.subject.as_str(),
        full_name,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Renames a user who is still linked to `identity`. A taken name is a
/// [`StorageError::Conflict`].
pub async fn set_username(
    pool: &PgPool,
    user: UserId,
    identity: &OidcIdentity,
    username: &Username,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE users SET username = $4
         WHERE id = $1 AND oidc_issuer = $2 AND oidc_subject = $3 AND username <> $4",
        user as UserId,
        identity.issuer.as_str(),
        identity.subject.as_str(),
        username as &Username,
    )
    .execute(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "user"))?;
    Ok(())
}
