//! OpenID Connect Back-Channel Logout 1.0 (design/OIDC.md §6): a provider says, server to
//! server, that a session of its own has ended, and ferroacs ends the UI sessions made from
//! it. Anyone can call the endpoint, so only the signed logout token counts.

use axum::extract::rejection::FormRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Form, Json, Router};
use ferroacs_storage::oidc::{self as storage, LogoutTarget};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use super::config::ProviderConfig;
use super::jws::{self, Alg};
use super::login::ui_provider;
use super::token::{
    LEEWAY_SECS, Provider, Rejection, TokenError, audiences, check_validity_period, numeric_date,
};
use crate::app::AppState;

/// The member of `events` that makes a token a logout token.
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
/// How old a logout token may be.
const MAX_AGE_SECS: i64 = 300;
/// Longest `jti`: it is remembered, in an index.
const MAX_JTI_BYTES: usize = 512;
/// Longest request body.
const MAX_BODY_BYTES: usize = 128 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/{id}/backchannel-logout", post(logout))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

/// A logout token that passed every check but the one for replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLogout {
    jti: String,
    /// The IdP session that ended; without one, every session of `subject` did.
    sid: Option<String>,
    subject: Option<String>,
    /// Until when the `jti` has to be remembered: after this the token is too old anyway.
    remember_until: OffsetDateTime,
    /// `iat`.
    issued_at: OffsetDateTime,
}

impl VerifiedLogout {
    fn target(&self) -> Option<LogoutTarget<'_>> {
        match (&self.sid, &self.subject) {
            (Some(sid), _) => Some(LogoutTarget::Session(sid)),
            (None, Some(subject)) => Some(LogoutTarget::Subject(subject)),
            (None, None) => None,
        }
    }
}

impl Provider {
    /// Validates a logout token: signed by this provider and meant for its UI client.
    pub async fn verify_logout_token(
        &self,
        token: &str,
        algorithms: &[Alg],
        client_id: &str,
    ) -> Result<VerifiedLogout, TokenError> {
        let jwt = jws::parse(token).map_err(Rejection::from)?;
        let claims = self.verify_signature(&jwt, algorithms).await?;
        Ok(check_logout_claims(
            &claims,
            &self.config,
            client_id,
            OffsetDateTime::now_utc(),
        )?)
    }
}

/// Everything but the signature, which the caller has checked (§2.6 of the specification).
fn check_logout_claims(
    claims: &Map<String, Value>,
    provider: &ProviderConfig,
    client_id: &str,
    now: OffsetDateTime,
) -> Result<VerifiedLogout, Rejection> {
    if claims.get("iss").and_then(Value::as_str) != Some(provider.issuer.as_str()) {
        return Err(Rejection::Issuer);
    }
    if !audiences(claims).is_some_and(|a| a.contains(&client_id)) {
        return Err(Rejection::Audience);
    }
    check_validity_period(claims, now)?;
    let issued_at = numeric_date(claims, "iat").ok_or(Rejection::IssuedAt)?;
    let age = now.unix_timestamp() - issued_at.unix_timestamp();
    if !(-LEEWAY_SECS..=MAX_AGE_SECS + LEEWAY_SECS).contains(&age) {
        return Err(Rejection::IssuedAt);
    }
    // An ID token has a nonce, and must not end sessions.
    if claims.contains_key("nonce") {
        return Err(Rejection::NotLogoutToken("it has a nonce"));
    }
    if !claims
        .get("events")
        .and_then(|events| events.get(EVENT))
        .is_some_and(Value::is_object)
    {
        return Err(Rejection::NotLogoutToken("it has no logout event"));
    }
    // A claim that is there must be usable: a bad `sid` must not widen to the whole subject.
    let text = |name: &str| match claims.get(name) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(Rejection::NotLogoutToken("sid or sub is not a string")),
    };
    let (sid, subject) = (text("sid")?, text("sub")?);
    if sid.is_none() && subject.is_none() {
        return Err(Rejection::NotLogoutToken("it names no sid and no sub"));
    }
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|j| !j.is_empty() && j.len() <= MAX_JTI_BYTES)
        .ok_or(Rejection::NotLogoutToken("it has no usable jti"))?
        .to_owned();
    // Twice the leeway: the database's clock decides when the `jti` is forgotten.
    let remember_until = issued_at + time::Duration::seconds(MAX_AGE_SECS + 2 * LEEWAY_SECS);
    Ok(VerifiedLogout {
        jti,
        sid,
        subject,
        remember_until,
        issued_at,
    })
}

#[derive(Deserialize)]
struct LogoutForm {
    logout_token: String,
}

/// The response, never cached. The specification asks for 400 whenever the logout failed.
fn answer(done: bool) -> Response {
    let no_store = [(header::CACHE_CONTROL, "no-store")];
    if done {
        (StatusCode::OK, no_store).into_response()
    } else {
        let body = Json(json!({ "error": "invalid_request" }));
        (StatusCode::BAD_REQUEST, no_store, body).into_response()
    }
}

async fn logout(
    State(state): State<AppState>,
    Path(id): Path<String>,
    form: Result<Form<LogoutForm>, FormRejection>,
) -> Response {
    let Some((provider, ui)) = state
        .oidc
        .as_ref()
        .and_then(|providers| ui_provider(providers, &id))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(Form(form)) = form else {
        return answer(false);
    };
    let verified = provider
        .verify_logout_token(&form.logout_token, &ui.algorithms, &ui.client_id)
        .await;
    let logout = match verified {
        Ok(logout) => logout,
        Err(e) => {
            match &e {
                // Anyone can send these, so they are not worth more than a debug line.
                TokenError::Invalid(Rejection::Jws(_) | Rejection::UnknownKid) => {
                    tracing::debug!(provider = %provider.id, error = %e, "logout token refused");
                }
                // Signed by the provider, or the provider cannot be checked.
                _ => {
                    tracing::warn!(provider = %provider.id, error = %e, "logout token refused");
                }
            }
            return answer(false);
        }
    };
    let Some(target) = logout.target() else {
        return answer(false);
    };
    let ended = storage::backchannel_logout(
        &state.pool,
        storage::Logout {
            issuer: &provider.config.issuer,
            jti: &logout.jti,
            remember_jti_until: logout.remember_until,
            issued_at: logout.issued_at,
            target,
        },
    )
    .await;
    match ended {
        Ok(Some(sessions)) => {
            tracing::info!(provider = %provider.id, sessions, "signed out by the identity provider");
            answer(true)
        }
        Ok(None) => {
            tracing::warn!(provider = %provider.id, "logout token refused: it was used before");
            answer(false)
        }
        Err(e) => {
            tracing::error!(provider = %provider.id, error = %e, "back-channel logout failed");
            answer(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISSUER: &str = "https://idp.example.com";

    fn provider() -> ProviderConfig {
        toml::from_str(&format!("display_name = \"S\"\nissuer = \"{ISSUER}\"")).expect("provider")
    }

    /// Checks a good token with `changes` applied; a `"remove"` change removes the claim.
    fn check(changes: Value) -> Result<VerifiedLogout, Rejection> {
        let now = OffsetDateTime::now_utc();
        let t = now.unix_timestamp();
        let mut claims = json!({
            "iss": ISSUER, "aud": "ui", "iat": t, "exp": t + 120, "jti": "j-1",
            "sid": "s-1", "sub": "user-1", "events": { EVENT: {} },
        });
        let (Value::Object(map), Value::Object(changes)) = (&mut claims, changes) else {
            unreachable!("both are objects");
        };
        for (k, v) in changes {
            if v == "remove" {
                map.remove(&k);
            } else {
                map.insert(k, v);
            }
        }
        check_logout_claims(map, &provider(), "ui", now)
    }

    #[test]
    fn a_logout_token_names_a_session_or_a_subject() {
        let both = check(json!({})).expect("valid");
        assert!(matches!(both.target(), Some(LogoutTarget::Session("s-1"))));
        let sid = check(json!({"sub": "remove"})).expect("sid only");
        assert!(matches!(sid.target(), Some(LogoutTarget::Session("s-1"))));
        let sub = check(json!({"sid": "remove"})).expect("sub only");
        assert!(matches!(
            sub.target(),
            Some(LogoutTarget::Subject("user-1"))
        ));
        for ok in [
            json!({"aud": ["ui", "other"]}),
            json!({"events": { EVENT: {}, "urn:other": {} }}),
            json!({"unknown": "ignored"}),
        ] {
            assert!(check(ok.clone()).is_ok(), "{ok}");
        }
    }

    #[test]
    fn the_jti_is_remembered_longer_than_the_token_is_accepted() {
        let issued_at = OffsetDateTime::now_utc().unix_timestamp() - 200;
        let logout = check(json!({ "iat": issued_at })).expect("valid");
        assert!(logout.remember_until.unix_timestamp() > issued_at + MAX_AGE_SECS + LEEWAY_SECS);
    }

    #[test]
    fn rejects_what_is_not_a_logout_token() {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let not = Rejection::NotLogoutToken;
        let string = not("sid or sub is not a string");
        let event = not("it has no logout event");
        let jti = not("it has no usable jti");
        for (changes, expected) in [
            (
                json!({"iss": "https://other.example.com"}),
                Rejection::Issuer,
            ),
            (json!({"iss": "remove"}), Rejection::Issuer),
            (json!({"aud": "other"}), Rejection::Audience),
            (json!({"aud": "remove"}), Rejection::Audience),
            (json!({"exp": now - 120}), Rejection::Expired),
            (json!({"exp": "remove"}), Rejection::Expiry),
            (json!({"iat": "remove"}), Rejection::IssuedAt),
            (json!({"iat": "now"}), Rejection::IssuedAt),
            (json!({"iat": now - 400}), Rejection::IssuedAt),
            (json!({"iat": now + 120}), Rejection::IssuedAt),
            (json!({"iat": -1e300}), Rejection::IssuedAt),
            (json!({"nonce": "n"}), not("it has a nonce")),
            (json!({"nonce": null}), not("it has a nonce")),
            (json!({"events": "remove"}), event.clone()),
            (json!({"events": {}}), event.clone()),
            (json!({"events": [EVENT]}), event.clone()),
            (json!({"events": { EVENT: true }}), event),
            (
                json!({"sid": "remove", "sub": "remove"}),
                not("it names no sid and no sub"),
            ),
            (json!({"sid": 7}), string.clone()),
            (json!({"sid": ""}), string.clone()),
            (json!({"sid": null}), string.clone()),
            (json!({"sub": ["a"]}), string),
            (json!({"jti": "remove"}), jti.clone()),
            (json!({"jti": ""}), jti.clone()),
            (json!({"jti": "j".repeat(MAX_JTI_BYTES + 1)}), jti),
        ] {
            let result = check(changes.clone()).map(drop);
            assert_eq!(result, Err(expected), "{changes}");
        }
    }
}
