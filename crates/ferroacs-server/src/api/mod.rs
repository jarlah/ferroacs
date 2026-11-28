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
use ferroacs_model::ids::{ProfileId, UnitTypeId};
use ferroacs_storage::StorageError;
use ferroacs_storage::users::{self, Role, Scope, User};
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

pub fn verify_password(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// An authenticated caller.
#[derive(Debug, Clone)]
pub struct Auth {
    pub user: User,
    /// `None` for admins (everything).
    scopes: Option<Vec<Scope>>,
}

impl Auth {
    pub fn require_admin(&self) -> Result<(), ApiError> {
        if self.user.role == Role::Admin {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    fn require_write(&self) -> Result<(), ApiError> {
        if self.user.role == Role::ReadOnly {
            Err(ApiError::forbidden())
        } else {
            Ok(())
        }
    }

    /// May see this unit type (at all).
    pub fn can_see(&self, ut: UnitTypeId) -> bool {
        self.scopes
            .as_ref()
            .is_none_or(|s| s.iter().any(|x| x.unit_type_id == ut))
    }

    /// Read access to (unit type, profile).
    pub fn read(&self, ut: UnitTypeId, profile: Option<ProfileId>) -> Result<(), ApiError> {
        let ok = self.scopes.as_ref().is_none_or(|s| {
            s.iter().any(|x| {
                x.unit_type_id == ut
                    && (x.profile_id.is_none() || profile.is_none() || x.profile_id == profile)
            })
        });
        if ok {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// Write access to (unit type, profile). Unit-type-wide changes need a unit-type-wide scope.
    pub fn write(&self, ut: UnitTypeId, profile: Option<ProfileId>) -> Result<(), ApiError> {
        self.require_write()?;
        let ok = self.scopes.as_ref().is_none_or(|s| {
            s.iter().any(|x| {
                x.unit_type_id == ut
                    && (x.profile_id.is_none() || (profile.is_some() && x.profile_id == profile))
            })
        });
        if ok {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }
}

async fn resolve(state: &AppState, parts: &Parts) -> Result<Option<User>, ApiError> {
    let pool = &state.pool;
    if let Some(h) = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = h.strip_prefix("Bearer ") {
            return match users::user_for_token(pool, token.trim()).await? {
                Some(id) => Ok(Some(users::get(pool, id).await?)),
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
                && verify_password(p, &hash)
            {
                return Ok(Some(user));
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
        return Ok(Some(users::get(pool, id).await?));
    }
    Ok(None)
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let Some(user) = resolve(state, parts).await? else {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "authentication required".into(),
            ));
        };
        let scopes = if user.role == Role::Admin {
            None
        } else {
            Some(
                users::scopes(&state.pool, user.id)
                    .await?
                    .into_iter()
                    .map(|(_, s)| s)
                    .collect(),
            )
        };
        Ok(Self { user, scopes })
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
