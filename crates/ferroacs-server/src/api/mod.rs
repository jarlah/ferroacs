//! REST/JSON API `/api/v1` (ADR-0010), replacing the FreeACS SOAP web service and used by the
//! CLI. Authentication: bearer API token (personal, or from `POST /api/v1/login/token`), with
//! OIDC an IdP access token, or the UI session cookie. HTTP Basic is not accepted.

pub mod handlers;

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use ferroacs_model::api::Principal;
use ferroacs_model::ids::{ProfileId, ProfileName, UnitTypeId};
use ferroacs_storage::StorageError;
use ferroacs_storage::users::{self, Authority, Role, Scope, User};
use serde_json::json;

use crate::app::AppState;
use crate::oidc::resolve::{ResolveError, named_scopes, resolve_bearer};
use crate::oidc::{Providers, TokenError, looks_like_jwt};

pub const UI_COOKIE: &str = "ferroacs_ui";

/// Errors as JSON `{"error": …}` with a proper status. A 401 asks for a token, never for a
/// password: no request is authenticated by one.
#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

impl ApiError {
    pub fn bad(msg: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, msg.into())
    }
    pub fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "not permitted".into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut r = (self.0, Json(json!({ "error": self.1 }))).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer realm=\"ferroacs\""),
            );
        }
        r
    }
}

impl From<StorageError> for ApiError {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::NotFound(what) => {
                Self(StatusCode::NOT_FOUND, format!("{what} not found"))
            }
            StorageError::Conflict(m) => Self(StatusCode::CONFLICT, m),
            StorageError::Invalid(v) => Self(StatusCode::BAD_REQUEST, v.to_string()),
            e @ StorageError::Revoked => Self(StatusCode::UNAUTHORIZED, e.to_string()),
            other => {
                tracing::error!(error = %other, "api storage error");
                Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
            }
        }
    }
}

impl From<ferroacs_model::ids::InvalidValue> for ApiError {
    fn from(e: ferroacs_model::ids::InvalidValue) -> Self {
        Self::bad(e.to_string())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %format!("{e:#}"), "api error");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

pub type ApiResult<T> = Result<Json<T>, ApiError>;

pub fn hash_password(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>())
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

/// Longest lifetime of an API token that expires, about 100 years.
pub const MAX_TOKEN_DAYS: u32 = 36_500;

/// Shortest password that is accepted.
const MIN_PASSWORD_CHARS: usize = 8;

/// Hashes a password that is being set, refusing one that is too short.
pub fn new_password_hash(password: &str) -> Result<String, ApiError> {
    if password.len() < MIN_PASSWORD_CHARS {
        return Err(ApiError::bad(format!(
            "password of at least {MIN_PASSWORD_CHARS} characters required"
        )));
    }
    hash_password(password)
}

/// A fresh API token: `fa_` and 64 hex characters. Only its hash is stored.
pub fn new_token_secret() -> String {
    format!(
        "fa_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Whether `password` matches the stored hash. A user without one never matches.
pub fn verify_password(password: &str, phc: Option<&str>) -> bool {
    phc.and_then(|phc| PasswordHash::new(phc).ok())
        .is_some_and(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
}

/// The secret of a new UI session; only its hash is stored.
pub fn new_session_secret() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// A `Set-Cookie` value for an `HttpOnly`, `SameSite=Lax` cookie. A `max_age` of 0 removes
/// the cookie.
pub fn set_cookie(name: &str, value: &str, path: &str, max_age: i64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

/// The token of an `Authorization: Bearer` header.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
}

/// The first cookie called `name`.
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            kv.trim()
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
                .map(str::to_owned)
        })
}

/// An authenticated caller (wraps the shared [`Principal`] checks).
#[derive(Debug, Clone)]
pub struct Auth {
    pub user: User,
    pub principal: Principal,
    /// How the caller authenticated; needed to issue further credentials.
    pub authority: Authority,
}

impl Auth {
    pub fn require_admin(&self) -> Result<(), ApiError> {
        if self.principal.is_admin() {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    pub fn can_see(&self, ut: UnitTypeId) -> bool {
        self.principal.can_see(ut)
    }

    pub fn read(&self, ut: UnitTypeId, profile: Option<ProfileId>) -> Result<(), ApiError> {
        if self.principal.can_read(ut, profile) {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    pub fn write(&self, ut: UnitTypeId, profile: Option<ProfileId>) -> Result<(), ApiError> {
        if self.principal.can_write(ut, profile) {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }
}

/// Loads the principal (role + scopes) of a user.
pub async fn principal(pool: &sqlx::PgPool, user: User) -> Result<Principal, StorageError> {
    users::principal(pool, user).await
}

/// Who a request comes from.
struct Caller {
    user: User,
    authority: Authority,
    /// Scopes an access token gives; `None` when the stored ones apply.
    scopes: Option<Vec<Scope>>,
}

/// The user of an access token from an IdP.
async fn idp_user(
    state: &AppState,
    providers: &Providers,
    token: &str,
) -> Result<Caller, ApiError> {
    let invalid = || ApiError(StatusCode::UNAUTHORIZED, "invalid access token".into());
    let verified = providers
        .verify_access_token(token)
        .await
        .map_err(|e| match e {
            TokenError::Unavailable(id) => ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("OIDC provider {id} is unavailable"),
            ),
            // Anyone can send these, so they are not worth more than a debug line.
            TokenError::Invalid(reason) => {
                tracing::debug!(%reason, "access token refused");
                invalid()
            }
        })?;
    let provider = providers.get(&verified.provider).ok_or_else(invalid)?;
    let bearer = resolve_bearer(&state.pool, provider, &verified)
        .await
        .map_err(|e| match e {
            ResolveError::Denied(failure) => {
                tracing::info!(provider = %provider.id, subject = ?verified.subject.as_str(), failure = failure.code(), "access token of someone ferroacs does not let in");
                ApiError(
                    StatusCode::FORBIDDEN,
                    format!("{}: {}", failure.code(), failure.message()),
                )
            }
            ResolveError::Storage(e) => e.into(),
        })?;
    Ok(Caller {
        user: bearer.user,
        authority: Authority::Identity(verified.identity()),
        scopes: bearer.scopes,
    })
}

async fn resolve(state: &AppState, parts: &Parts) -> Result<Option<Caller>, ApiError> {
    let pool = &state.pool;
    let idp_only = state.config.oidc.is_some();
    if let Some(token) = bearer(&parts.headers) {
        // API tokens have no `.`, so the two cannot be confused.
        if let Some(providers) = &state.oidc
            && looks_like_jwt(token)
        {
            return Ok(Some(idp_user(state, providers, token).await?));
        }
        return match users::user_for_token(pool, token, idp_only).await? {
            Some(id) => Ok(Some(Caller {
                user: users::get(pool, id).await?,
                authority: Authority::api_token(token),
                scopes: None,
            })),
            None => Ok(None),
        };
    }
    if let Some(secret) = cookie_value(&parts.headers, UI_COOKIE)
        && let Some(id) = users::user_for_session(pool, &secret, idp_only).await?
    {
        return Ok(Some(Caller {
            user: users::get(pool, id).await?,
            authority: Authority::session(&secret),
            scopes: None,
        }));
    }
    Ok(None)
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Some(Caller {
            user,
            authority,
            scopes,
        }) = resolve(state, parts).await?
        else {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "authentication required".into(),
            ));
        };
        let principal = match scopes {
            // What this request is allowed to do follows its own token.
            Some(scopes) if user.role != Role::Admin => Principal {
                user: user.clone(),
                scopes: Some(scopes),
            },
            _ => principal(&state.pool, user.clone()).await?,
        };
        Ok(Self {
            user,
            principal,
            authority,
        })
    }
}

/// Creates the first admin from `FERROACS_ADMIN_PASSWORD` when there are no users yet.
/// With OIDC there is no password to give them, so it only says how to make one.
pub async fn bootstrap_admin(state: &AppState) -> anyhow::Result<()> {
    if users::count(&state.pool).await? > 0 {
        return Ok(());
    }
    if state.config.oidc.is_some() {
        tracing::warn!(
            "no users exist; create an admin with `ferroacs-server user create --username <name> --role admin --oidc-subject <subject>` (add --provider with several providers)"
        );
        return Ok(());
    }
    match std::env::var("FERROACS_ADMIN_PASSWORD") {
        Ok(pw) if pw.len() >= 8 => {
            let hash = hash_password(&pw).map_err(|e| anyhow::anyhow!(e.1))?;
            users::create(
                &state.pool,
                &ferroacs_model::ids::Username::try_from("admin")?,
                "Administrator",
                &hash,
                Role::Admin,
            )
            .await?;
            tracing::info!("created user 'admin' from FERROACS_ADMIN_PASSWORD");
        }
        _ => tracing::warn!(
            "no users exist; set FERROACS_ADMIN_PASSWORD (>= 8 chars) to create 'admin'"
        ),
    }
    Ok(())
}

/// Reports API tokens from before OIDC that will outlive their owner's removal at the IdP.
pub async fn report_unexpiring_tokens(state: &AppState) -> anyhow::Result<()> {
    if state.config.oidc.is_none() {
        return Ok(());
    }
    let tokens = users::count_unexpiring_tokens(&state.pool).await?;
    if tokens > 0 {
        tracing::warn!(
            tokens,
            "API tokens that never expire exist; they keep working when their owner is removed at the identity provider, so review them"
        );
    }
    Ok(())
}

/// Reports `scope_map` entries that name a unit type or profile that does not exist. They
/// grant nothing until it does.
pub async fn report_unknown_scope_names(state: &AppState) -> anyhow::Result<()> {
    let Some(oidc) = &state.config.oidc else {
        return Ok(());
    };
    for (provider, entry) in oidc.scope_mappings() {
        let (_, unknown) = named_scopes(&state.pool, &[entry]).await?;
        if !unknown.is_empty() {
            tracing::warn!(
                %provider,
                unit_type = %entry.unit_type,
                profile = ?entry.profile.as_ref().map(ProfileName::as_str),
                "scope_map names an unknown unit type or profile"
            );
        }
    }
    Ok(())
}

pub fn router() -> Router<AppState> {
    handlers::routes()
}
