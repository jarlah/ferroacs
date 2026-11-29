//! UI login with the authorization code flow and PKCE, as a backend-for-frontend
//! (design/OIDC.md §4): the browser only ever gets a ferroacs session cookie.

use anyhow::Context as _;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ferroacs_model::api::LoginFailure;
use ferroacs_model::ids::ProviderId;
use ferroacs_storage::StorageError;
use ferroacs_storage::oidc as storage;
use ferroacs_storage::users::{self, IdpSession, User};
use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::cache::Metadata;
use super::config::UiClient;
use super::resolve::{ResolveError, resolve_login};
use super::token::{Provider, Providers, TokenError};
use crate::api::{self, UI_COOKIE, cookie_value, set_cookie};
use crate::app::AppState;

/// Binds a pending login to the browser that started it.
const BINDING_COOKIE: &str = "ferroacs_oidc";
const BINDING_PATH: &str = "/auth/oidc";
/// How long the person has to sign in at the IdP.
const LOGIN_TTL: time::Duration = time::Duration::minutes(10);
/// Longest `return_to` that is kept.
const MAX_RETURN_TO: usize = 2048;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/{id}/login", get(start))
        .route("/auth/oidc/{id}/callback", get(callback))
}

fn redirect_uri(state: &AppState, provider: &ProviderId) -> String {
    format!(
        "{}/auth/oidc/{provider}/callback",
        state.config.oidc_public_url()
    )
}

/// `return_to` if it is a path on this server, else the front page. Browsers read `//host` and
/// `/\host` as another server, and drop tabs and newlines before looking.
pub fn safe_return_to(return_to: Option<&str>) -> &str {
    return_to
        .filter(|r| {
            r.len() <= MAX_RETURN_TO
                && r.starts_with('/')
                && !r.starts_with("//")
                && r.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
                // Signing in must not end on the sign-in page.
                && r.split(['?', '#']).next() != Some("/login")
        })
        .unwrap_or("/")
}

/// RFC 9207: an `iss` in the authorization response must be the provider's, and a provider
/// that says it sends one must have sent it.
fn response_issuer_ok(iss: Option<&str>, issuer: &str, required: bool) -> bool {
    match iss {
        Some(iss) => iss == issuer,
        None => !required,
    }
}

/// 32 random bytes, usable as `state`, `nonce` or a PKCE verifier.
fn random_value() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

/// The S256 code challenge of a verifier (RFC 7636).
fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A redirect that carries cookies and is never cached.
fn found(location: &str, cookies: &[String]) -> Response {
    let Ok(location) = HeaderValue::from_str(location) else {
        tracing::error!("redirect target is not a header value");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut r = StatusCode::FOUND.into_response();
    let headers = r.headers_mut();
    headers.insert(header::LOCATION, location);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for cookie in cookies {
        if let Ok(v) = HeaderValue::from_str(cookie) {
            headers.append(header::SET_COOKIE, v);
        }
    }
    r
}

/// Back to the sign-in page, which explains.
fn failed(failure: LoginFailure) -> Response {
    found(&format!("/login?error={}", failure.code()), &[])
}

/// The provider `id` names, if it is offered for UI login.
pub(super) fn ui_provider<'a>(
    providers: &'a Providers,
    id: &str,
) -> Option<(&'a Provider, &'a UiClient)> {
    let id: ProviderId = id.parse().ok()?;
    let provider = providers.get(&id)?;
    Some((provider, provider.config.ui.as_ref()?))
}

#[derive(Deserialize)]
struct StartQuery {
    return_to: Option<String>,
}

/// Sends the browser to the IdP.
async fn start(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<StartQuery>,
) -> Response {
    let Some(providers) = &state.oidc else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((provider, ui)) = ui_provider(providers, &id) else {
        return failed(LoginFailure::ProviderUnavailable);
    };
    let Some(Ok(mut url)) = provider
        .cache
        .metadata()
        .await
        .and_then(|m| m.authorization_endpoint)
        .map(|u| Url::parse(&u))
    else {
        return failed(LoginFailure::ProviderUnavailable);
    };
    let (login_state, browser, nonce, verifier) = (
        random_value(),
        random_value(),
        random_value(),
        random_value(),
    );
    let new = storage::NewLoginState {
        provider_id: &provider.id,
        state: &login_state,
        browser: &browser,
        nonce: &nonce,
        pkce_verifier: &verifier,
        return_to: safe_return_to(query.return_to.as_deref()),
    };
    if let Err(e) = storage::insert_login_state(&state.pool, new, LOGIN_TTL).await {
        tracing::error!(error = %e, "cannot store the OIDC login state");
        return failed(LoginFailure::LoginFailed);
    }
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &ui.client_id)
        .append_pair("redirect_uri", &redirect_uri(&state, &provider.id))
        .append_pair("scope", &ui.scopes.join(" "))
        .append_pair("state", &login_state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &code_challenge(&verifier))
        .append_pair("code_challenge_method", "S256");
    let binding = set_cookie(
        BINDING_COOKIE,
        &browser,
        BINDING_PATH,
        LOGIN_TTL.whole_seconds(),
        state.config.secure_cookies(),
    );
    found(url.as_str(), &[binding])
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    /// RFC 9207.
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Where the IdP sends the browser back to.
async fn callback(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(providers) = &state.oidc else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match complete(&state, providers, &id, query, &headers).await {
        Ok(done) => {
            tracing::info!(provider = %id, user = %done.user.username, role = done.user.role.as_str(), "signed in");
            found(&done.return_to, &done.cookies)
        }
        Err(failure) => {
            tracing::warn!(provider = ?id, failure = failure.code(), "OIDC login failed");
            failed(failure)
        }
    }
}

struct Completed {
    user: User,
    return_to: String,
    cookies: [String; 2],
}

/// Logs why, and gives the person signing in no detail.
fn internal(e: impl std::fmt::Display) -> LoginFailure {
    tracing::error!(error = %e, "OIDC login error");
    LoginFailure::LoginFailed
}

async fn complete(
    state: &AppState,
    providers: &Providers,
    id: &str,
    query: CallbackQuery,
    headers: &HeaderMap,
) -> Result<Completed, LoginFailure> {
    let (provider, ui) = ui_provider(providers, id).ok_or(LoginFailure::ProviderUnavailable)?;
    // The state must come back to the browser that started the login.
    let browser = cookie_value(headers, BINDING_COOKIE);
    let (Some(login_state), Some(browser)) = (&query.state, browser) else {
        return Err(LoginFailure::InvalidState);
    };
    let pending = storage::take_login_state(&state.pool, login_state, &browser)
        .await
        .map_err(internal)?
        .ok_or(LoginFailure::InvalidState)?;
    // Mix-up protection: this answer must be from the provider that was asked.
    if pending.provider_id != provider.id.as_str() {
        return Err(LoginFailure::ProviderMismatch);
    }
    let metadata = provider
        .cache
        .metadata()
        .await
        .ok_or(LoginFailure::ProviderUnavailable)?;
    if !response_issuer_ok(
        query.iss.as_deref(),
        &provider.config.issuer,
        metadata.authorization_response_iss_parameter_supported,
    ) {
        return Err(LoginFailure::ProviderMismatch);
    }
    if let Some(error) = &query.error {
        // Debug formatting keeps what a caller made up from forging log lines.
        tracing::warn!(provider = %provider.id, error = ?error, description = ?query.error_description, "the identity provider refused the login");
        return Err(if error == "access_denied" {
            LoginFailure::AccessDenied
        } else {
            LoginFailure::IdpError
        });
    }
    let code = query.code.ok_or(LoginFailure::IdpError)?;
    let id_token = exchange(
        providers,
        &metadata,
        ui,
        &code,
        &redirect_uri(state, &provider.id),
        &pending.pkce_verifier,
    )
    .await
    .map_err(|e| internal(format!("{e:#}")))?;
    let verified = provider
        .verify_id_token(
            &id_token,
            &ui.algorithms,
            &ui.client_id,
            &pending.nonce_hash,
        )
        .await
        .map_err(|e| match e {
            TokenError::Unavailable(_) => LoginFailure::ProviderUnavailable,
            e @ TokenError::Invalid(_) => internal(e),
        })?;
    let user = resolve_login(&state.pool, provider, &verified.identity, &verified.claims)
        .await
        .map_err(|e| match e {
            ResolveError::Denied(failure) => failure,
            ResolveError::Storage(e) => internal(e),
        })?;
    let hours = state.config.oidc.as_ref().map_or(0, |o| o.session_hours);
    let ttl = time::Duration::hours(i64::from(hours));
    let secret = api::new_session_secret();
    users::create_idp_session(
        &state.pool,
        user.id,
        &secret,
        ttl,
        &verified.identity,
        IdpSession {
            issuer: &verified.identity.issuer,
            sid: verified.sid.as_deref(),
            subject: &verified.sub,
            id_token: &id_token,
            issued_at: verified.issued_at,
        },
    )
    .await
    .map_err(|e| match e {
        // Signed out at the IdP, or unlinked, while the login was being completed.
        e @ StorageError::Revoked => {
            tracing::warn!(provider = %provider.id, user = %user.username, error = %e, "no session: access ended while signing in");
            LoginFailure::LoginFailed
        }
        e => internal(e),
    })?;
    let secure = state.config.secure_cookies();
    Ok(Completed {
        user,
        // Checked when it was stored; checked again as what it is used for.
        return_to: safe_return_to(Some(&pending.return_to)).to_owned(),
        cookies: [
            set_cookie(UI_COOKIE, &secret, "/", ttl.whole_seconds(), secure),
            set_cookie(BINDING_COOKIE, "", BINDING_PATH, 0, secure),
        ],
    })
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    error: String,
    error_description: Option<String>,
}

/// `value` as `application/x-www-form-urlencoded`.
fn form_encode(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Exchanges the authorization code at the provider's token endpoint for the ID token.
async fn exchange(
    providers: &Providers,
    metadata: &Metadata,
    ui: &UiClient,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> anyhow::Result<String> {
    let endpoint = metadata
        .token_endpoint
        .as_deref()
        .context("no token endpoint")?;
    let secret = ui
        .client_secret
        .as_ref()
        .context("no client secret")?
        .expose();
    // `client_secret_basic` unless the provider only takes the secret in the body.
    let in_body = metadata
        .token_endpoint_auth_methods_supported
        .as_ref()
        .is_some_and(|m| {
            !m.iter().any(|m| m == "client_secret_basic")
                && m.iter().any(|m| m == "client_secret_post")
        });
    // In a block: the serializer must not live across an await.
    let body = {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_verifier", verifier);
        if in_body {
            form.append_pair("client_id", &ui.client_id)
                .append_pair("client_secret", secret);
        }
        form.finish()
    };
    let mut request = providers
        .token_http()
        .post(endpoint)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(body);
    if !in_body {
        // RFC 6749 §2.3.1: both parts are form-encoded before Basic encodes the pair.
        let pair = format!("{}:{}", form_encode(&ui.client_id), form_encode(secret));
        request = request.header(
            header::AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(pair)),
        );
    }
    let response = request
        .send()
        .await
        .with_context(|| format!("calling {endpoint}"))?;
    let status = response.status();
    if !status.is_success() {
        let reason = response.json::<TokenErrorResponse>().await.map_or_else(
            |_| String::new(),
            |e| format!(": {:?} {:?}", e.error, e.error_description),
        );
        anyhow::bail!("token endpoint answered {status}{reason}");
    }
    let tokens: TokenResponse = response
        .json()
        .await
        .context("the token response has no ID token")?;
    Ok(tokens.id_token)
}

/// Where to send the browser to end the IdP session too (RP-initiated logout), if the
/// provider of `issuer` offers it.
pub async fn logout_url(
    providers: &Providers,
    issuer: &str,
    id_token: &str,
    public_url: &str,
) -> Option<String> {
    let provider = providers.by_issuer(issuer)?;
    let endpoint = provider.cache.metadata().await?.end_session_endpoint?;
    let mut url = Url::parse(&endpoint).ok()?;
    url.query_pairs_mut()
        .append_pair("id_token_hint", id_token)
        .append_pair("post_logout_redirect_uri", &format!("{public_url}/login"));
    Some(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_stays_on_this_server() {
        for ok in ["/", "/devices", "/devices/a%20b?x=1#y", "/login-help"] {
            assert_eq!(safe_return_to(Some(ok)), ok);
        }
        let long = format!("/{}", "a".repeat(MAX_RETURN_TO));
        for bad in [
            "",
            "devices",
            "https://evil.example.com/",
            "//evil.example.com",
            "/\\evil.example.com",
            "\\\\evil.example.com",
            "/\t/evil.example.com",
            "/\n/evil.example.com",
            "/ /evil.example.com",
            "/devices\r\nSet-Cookie: x=y",
            "/æ",
            "/login",
            "/login?error=no_role",
            &long,
        ] {
            assert_eq!(safe_return_to(Some(bad)), "/", "{bad:?}");
        }
        assert_eq!(safe_return_to(None), "/");
    }

    #[test]
    fn response_issuer() {
        let ok = |iss, required| response_issuer_ok(iss, "https://a", required);
        assert!(ok(Some("https://a"), false) && ok(Some("https://a"), true));
        assert!(ok(None, false));
        assert!(!ok(None, true));
        assert!(!ok(Some("https://b"), false) && !ok(Some("https://b"), true));
        assert!(!ok(Some("https://a/"), false), "exact match only");
    }

    /// RFC 7636 appendix B.
    #[test]
    fn pkce_s256() {
        assert_eq!(
            code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(random_value().len(), 43);
        assert_ne!(random_value(), random_value());
    }
}
