//! REST/JSON API `/api/v1` (ADR-0010), replacing the FreeACS SOAP web service and used by the
//! CLI. Authentication: bearer API token, HTTP Basic, or the UI session cookie.

pub mod handlers;

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use base64::Engine as _;
use ferroacs_model::api::Principal;
use ferroacs_model::ids::{ProfileId, UnitTypeId};
use ferroacs_storage::StorageError;
use ferroacs_storage::users::{self, Authority, Role, User};
use serde_json::json;

use crate::app::AppState;

pub const UI_COOKIE: &str = "ferroacs_ui";

/// Errors as JSON `{"error": …}` with a proper status.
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
                header::HeaderValue::from_static("Basic realm=\"ferroacs\""),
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

async fn resolve(state: &AppState, parts: &Parts) -> Result<Option<(User, Authority)>, ApiError> {
    let pool = &state.pool;
    if let Some(h) = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = h.strip_prefix("Bearer ") {
            let token = token.trim();
            return match users::user_for_token(pool, token).await? {
                Some(id) => Ok(Some((
                    users::get(pool, id).await?,
                    Authority::api_token(token),
                ))),
                None => Ok(None),
            };
        }
        if let Some(b) = h.strip_prefix("Basic ") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()
                .and_then(|d| String::from_utf8(d).ok());
            if let Some((u, p)) = decoded.as_deref().and_then(|d| d.split_once(':'))
                && let Some((user, hash)) = users::by_username(pool, u).await?
                && verify_password(p, hash.as_deref())
            {
                return Ok(Some((user, Authority::Standing)));
            }
            return Ok(None);
        }
    }
    let cookie = parts
        .headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            kv.trim()
                .strip_prefix(&format!("{UI_COOKIE}="))
                .map(str::to_owned)
        });
    if let Some(secret) = cookie
        && let Some(id) = users::user_for_session(pool, &secret).await?
    {
        let authority = Authority::session(&secret);
        return Ok(Some((users::get(pool, id).await?, authority)));
    }
    Ok(None)
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Some((user, authority)) = resolve(state, parts).await? else {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "authentication required".into(),
            ));
        };
        let principal = principal(&state.pool, user.clone()).await?;
        Ok(Self {
            user,
            principal,
            authority,
        })
    }
}

/// Creates the first admin from `FERROACS_ADMIN_PASSWORD` when there are no users yet.
pub async fn bootstrap_admin(state: &AppState) -> anyhow::Result<()> {
    if users::count(&state.pool).await? > 0 {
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

pub fn router() -> Router<AppState> {
    handlers::routes()
}
