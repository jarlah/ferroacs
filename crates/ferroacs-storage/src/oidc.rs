//! OIDC login: pending authorization requests, and matching IdP identities to users
//! (design/OIDC.md §3, §4).

use ferroacs_model::ids::{
    ProfileId, ProfileName, ProviderId, UnitTypeId, UnitTypeName, UserId, Username,
};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::error::{StorageError, StorageResult, parse};
use crate::users::{self, IdpSession, OidcIdentity, Role, Scope, User, sha256_hex};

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

/// The UI sessions a back-channel logout ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutTarget<'a> {
    /// Those of one IdP session (`sid`).
    Session(&'a str),
    /// All those of one IdP user (`sub`).
    Subject(&'a str),
}

/// A verified logout token.
#[derive(Debug, Clone, Copy)]
pub struct Logout<'a> {
    pub issuer: &'a str,
    pub jti: &'a str,
    /// Until when the `jti` is remembered.
    pub remember_jti_until: OffsetDateTime,
    /// The token's `iat`: when the provider ended the sessions.
    pub issued_at: OffsetDateTime,
    pub target: LogoutTarget<'a>,
}

/// How long an ended session is remembered. Far longer than a login takes between the
/// provider issuing its ID token and the session being stored.
const REMEMBER_ENDED_MINUTES: i32 = 15;

/// Makes logouts and new IdP sessions of one issuer take turns until the transaction ends: a
/// logout holds the lock alone, logins share it. Without it each could miss what the other
/// has not committed yet.
async fn lock_logouts(tx: &mut PgConnection, issuer: &str, alone: bool) -> StorageResult<()> {
    // The first key keeps these apart from other advisory locks.
    if alone {
        sqlx::query!(
            r#"SELECT pg_advisory_xact_lock(747100002, hashtext($1))::text AS "locked""#,
            issuer,
        )
        .fetch_one(tx)
        .await?;
    } else {
        sqlx::query!(
            r#"SELECT pg_advisory_xact_lock_shared(747100002, hashtext($1))::text AS "locked""#,
            issuer,
        )
        .fetch_one(tx)
        .await?;
    }
    Ok(())
}

/// Ends the sessions the logout names among those from its issuer, unless its token was used
/// before. Returns how many ended, `None` for a replay.
///
/// What it ended is remembered, so that a login being completed cannot create such a session
/// afterwards (see [`refuse_ended`]). All of this happens or none of it: a token whose logout
/// failed can be sent again.
pub async fn backchannel_logout(pool: &PgPool, logout: Logout<'_>) -> StorageResult<Option<u64>> {
    let mut tx = pool.begin().await?;
    lock_logouts(&mut tx, logout.issuer, true).await?;
    let new = sqlx::query!(
        "INSERT INTO oidc_seen_jti (issuer, jti, expires_at) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
        logout.issuer,
        logout.jti,
        logout.remember_jti_until,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if new == 0 {
        return Ok(None);
    }
    let (sid, subject) = match logout.target {
        LogoutTarget::Session(sid) => (Some(sid), None),
        LogoutTarget::Subject(subject) => (None, Some(subject)),
    };
    sqlx::query!(
        "INSERT INTO oidc_ended_sessions (issuer, sid_hash, subject_hash, ended_at, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(mins => $5))",
        logout.issuer,
        sid.map(sha256_hex),
        subject.map(sha256_hex),
        logout.issued_at,
        REMEMBER_ENDED_MINUTES,
    )
    .execute(&mut *tx)
    .await?;
    // A NULL parameter matches nothing.
    let ended = sqlx::query!(
        "DELETE FROM ui_sessions
         WHERE oidc_issuer = $1 AND (oidc_sid = $2 OR oidc_subject = $3)",
        logout.issuer,
        sid,
        subject,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(Some(ended))
}

/// Fails with [`StorageError::Revoked`] if a back-channel logout has ended this IdP session:
/// its `sid`, or all of its subject's sessions at or after the ID token was issued. The
/// caller's transaction then holds off further logouts until the session is stored.
pub(crate) async fn refuse_ended(tx: &mut PgConnection, idp: &IdpSession<'_>) -> StorageResult<()> {
    lock_logouts(tx, idp.issuer, false).await?;
    // A statement of its own: it must see what was committed while waiting for the lock.
    // An ID token issued after a logout of the subject is a new sign-in; an ended `sid`
    // stays ended.
    let ended = sqlx::query_scalar!(
        r#"SELECT EXISTS(SELECT 1 FROM oidc_ended_sessions
             WHERE issuer = $1 AND expires_at > now()
               AND (sid_hash = $2 OR (subject_hash = $3 AND ended_at >= $4))) AS "e!""#,
        idp.issuer,
        idp.sid.map(sha256_hex),
        sha256_hex(idp.subject),
        idp.issued_at,
    )
    .fetch_one(tx)
    .await?;
    if ended {
        Err(StorageError::Revoked)
    } else {
        Ok(())
    }
}

/// The scopes the names of a `scope_map` stand for, in order; `None` where the unit type or
/// the profile does not exist.
pub async fn scope_ids(
    pool: &PgPool,
    names: &[(&UnitTypeName, Option<&ProfileName>)],
) -> StorageResult<Vec<Option<Scope>>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let unit_types: Vec<String> = names.iter().map(|(u, _)| u.to_string()).collect();
    // Profile names are never empty, so an empty one stands for the whole unit type.
    let profiles: Vec<String> = names
        .iter()
        .map(|(_, p)| p.map(ToString::to_string).unwrap_or_default())
        .collect();
    // Subqueries, not outer joins: whether sqlx takes a joined column to be nullable depends
    // on how the database plans the query.
    let rows = sqlx::query!(
        r#"SELECT (SELECT u.id FROM unit_types u WHERE u.name = w.unit_type)
                      AS "unit_type?: UnitTypeId",
                  (SELECT p.id FROM profiles p JOIN unit_types u ON u.id = p.unit_type_id
                    WHERE u.name = w.unit_type AND p.name = w.profile)
                      AS "profile?: ProfileId",
                  w.profile <> '' AS "narrowed!"
           FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS w(unit_type, profile, n)
           ORDER BY w.n"#,
        &unit_types,
        &profiles,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let unit_type_id = r.unit_type?;
            let found = !r.narrowed || r.profile.is_some();
            found.then_some(Scope {
                unit_type_id,
                profile_id: r.profile,
            })
        })
        .collect())
}

/// Makes the permissions of a user who is still linked to `identity` exactly `scopes`, which
/// holds no scope twice. Writes only on a change, and returns whether there was one.
pub async fn set_scopes(
    pool: &PgPool,
    user: UserId,
    identity: &OidcIdentity,
    scopes: &[Scope],
) -> StorageResult<bool> {
    let current = users::scopes(pool, user).await?;
    if current.len() == scopes.len() && current.iter().all(|(_, s)| scopes.contains(s)) {
        return Ok(false);
    }
    let mut tx = pool.begin().await?;
    // The lock also makes concurrent changes of this user's scopes take turns.
    let linked = sqlx::query_scalar!(
        "SELECT id FROM users WHERE id = $1 AND oidc_issuer = $2 AND oidc_subject = $3
         FOR UPDATE",
        user as UserId,
        identity.issuer.as_str(),
        identity.subject.as_str(),
    )
    .fetch_optional(&mut *tx)
    .await?
    .is_some();
    if !linked {
        return Ok(false);
    }
    sqlx::query!("DELETE FROM permissions WHERE user_id = $1", user as UserId)
        .execute(&mut *tx)
        .await?;
    for scope in scopes {
        sqlx::query!(
            "INSERT INTO permissions (user_id, unit_type_id, profile_id) VALUES ($1, $2, $3)",
            user as UserId,
            scope.unit_type_id as UnitTypeId,
            scope.profile_id as Option<ProfileId>,
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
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
