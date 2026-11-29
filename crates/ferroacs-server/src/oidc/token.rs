//! The configured providers, and bearer access tokens: routing to a provider and validation
//! (design/OIDC.md §2.1, §6).

use std::sync::Arc;
use std::time::Duration;

use ferroacs_model::api::OidcIdentity;
use ferroacs_model::ids::{OidcSubject, ProviderId};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::cache::{CachePolicy, DiscoveryCache, KeyError, Status, http_client, token_client};
use super::config::{ApiResource, OidcConfig, ProviderConfig};
use super::jws::{self, JwsError};

/// Clock skew tolerated for `exp` and `nbf`.
pub(super) const LEEWAY_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    #[error(transparent)]
    Jws(#[from] JwsError),
    #[error("no iss claim")]
    NoIssuer,
    #[error("unknown issuer")]
    UnknownIssuer,
    #[error("this provider does not accept bearer tokens")]
    NoApi,
    #[error("no kid, or a kid that is not in the JWKS")]
    UnknownKid,
    #[error("wrong audience")]
    Audience,
    #[error("missing or invalid exp")]
    Expiry,
    #[error("token has expired")]
    Expired,
    #[error("token is not valid yet")]
    NotYetValid,
    #[error("not an access token: {0}")]
    NotAccessToken(&'static str),
    #[error("not a logout token: {0}")]
    NotLogoutToken(&'static str),
    #[error("missing or invalid subject claim")]
    Subject,
    #[error("wrong issuer")]
    Issuer,
    #[error("missing or invalid iat")]
    IssuedAt,
    #[error("wrong nonce")]
    Nonce,
    #[error("wrong or missing authorized party (azp)")]
    AuthorizedParty,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Answer 401 to a bearer token.
    #[error("invalid token: {0}")]
    Invalid(#[from] Rejection),
    /// Answer 503 to a bearer token.
    #[error("OIDC provider {0} is unavailable")]
    Unavailable(ProviderId),
}

/// A token that passed every check of its provider.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    pub provider: ProviderId,
    pub issuer: String,
    /// Value of the provider's `claims.subject`.
    pub subject: OidcSubject,
    pub claims: Map<String, Value>,
}

impl VerifiedToken {
    /// Who the token is for, as users are linked.
    pub fn identity(&self) -> OidcIdentity {
        OidcIdentity {
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
        }
    }
}

/// Cheap test that tells JWTs apart from ferroacs API tokens (which contain no `.`).
pub fn looks_like_jwt(token: &str) -> bool {
    let mut parts = 0;
    token.split('.').all(|p| {
        parts += 1;
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) && parts == 3
}

#[derive(Debug)]
pub struct Provider {
    pub id: ProviderId,
    pub config: ProviderConfig,
    pub cache: DiscoveryCache,
}

impl Provider {
    /// The signature check shared by access and ID tokens: an allowed algorithm and a key of
    /// this provider.
    pub(super) async fn verify_signature(
        &self,
        jwt: &jws::Unverified<'_>,
        algorithms: &[jws::Alg],
    ) -> Result<Map<String, Value>, TokenError> {
        let alg = jwt
            .alg
            .filter(|a| algorithms.contains(a))
            .ok_or(Rejection::Jws(JwsError::Algorithm))?;
        let kid = jwt.kid.as_deref().ok_or(Rejection::UnknownKid)?;
        let key = self.cache.key(kid).await.map_err(|e| match e {
            KeyError::Unavailable => TokenError::Unavailable(self.id.clone()),
            KeyError::UnknownKid => Rejection::UnknownKid.into(),
        })?;
        Ok(jwt.verify(alg, &key).map_err(Rejection::from)?)
    }
}

/// Every configured provider with its key cache.
#[derive(Debug)]
pub struct Providers {
    all: IndexMap<ProviderId, Arc<Provider>>,
    policy: CachePolicy,
    /// For token endpoints.
    token_http: reqwest::Client,
}

impl Providers {
    /// Does no network traffic: that starts with [`Providers::spawn_refresh`] or the first
    /// request that needs a provider.
    pub fn new(config: &OidcConfig, policy: CachePolicy) -> reqwest::Result<Self> {
        let http = http_client()?;
        let all = config
            .providers
            .iter()
            .map(|(id, p)| {
                let provider = Provider {
                    id: id.clone(),
                    config: p.clone(),
                    cache: DiscoveryCache::new(id.clone(), p, http.clone(), policy),
                };
                (id.clone(), Arc::new(provider))
            })
            .collect();
        Ok(Self {
            all,
            policy,
            token_http: token_client()?,
        })
    }

    /// Discovers every provider now and keeps it fresh, each in a task of its own so that a
    /// slow one delays no other. The tasks end when the last handle to the providers is gone.
    pub fn spawn_refresh(self: &Arc<Self>) {
        // How often to look; the cache decides whether anything is fetched.
        let tick = self.policy.backoff_min.max(Duration::from_millis(100));
        for provider in self.all.values() {
            let provider = Arc::clone(provider);
            let alive = Arc::downgrade(self);
            tokio::spawn(async move {
                while alive.strong_count() > 0 {
                    provider.cache.maintain().await;
                    tokio::time::sleep(tick).await;
                }
            });
        }
    }

    pub fn get(&self, id: &ProviderId) -> Option<&Arc<Provider>> {
        self.all.get(id)
    }

    /// The one provider whose issuer is exactly `issuer`.
    pub fn by_issuer(&self, issuer: &str) -> Option<&Arc<Provider>> {
        self.all.values().find(|p| p.config.issuer == issuer)
    }

    /// The HTTP client for token requests.
    pub(super) fn token_http(&self) -> &reqwest::Client {
        &self.token_http
    }

    /// In file order.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Provider>> {
        self.all.values()
    }

    /// In file order.
    pub fn status(&self) -> impl Iterator<Item = (&ProviderId, Status)> {
        self.all.iter().map(|(id, p)| (id, p.cache.status()))
    }

    /// Validates a bearer access token. The unverified `iss` picks exactly one provider;
    /// providers are never tried in turn.
    pub async fn verify_access_token(&self, token: &str) -> Result<VerifiedToken, TokenError> {
        let jwt = jws::parse(token).map_err(Rejection::from)?;
        let issuer = jwt
            .claims
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(Rejection::NoIssuer)?;
        let provider = self.by_issuer(issuer).ok_or(Rejection::UnknownIssuer)?;
        let api = provider.config.api.as_ref().ok_or(Rejection::NoApi)?;
        let claims = provider.verify_signature(&jwt, &api.algorithms).await?;
        let subject = check_access_claims(
            jwt.typ.as_deref(),
            &claims,
            &provider.config,
            api,
            OffsetDateTime::now_utc(),
        )?;
        Ok(VerifiedToken {
            provider: provider.id.clone(),
            issuer: provider.config.issuer.clone(),
            subject,
            claims,
        })
    }
}

/// `aud` as a list; `None` unless it is a string or an array of strings.
pub(super) fn audiences(claims: &Map<String, Value>) -> Option<Vec<&str>> {
    match claims.get("aud")? {
        Value::String(s) => Some(vec![s]),
        Value::Array(a) => a.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// A NumericDate claim. Present with any other type is an error, never "absent".
fn timestamp(claims: &Map<String, Value>, name: &str) -> Result<Option<f64>, ()> {
    match claims.get(name) {
        None => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or(()),
    }
}

/// A NumericDate claim as a time, to the second; `None` if it is not there or is no date.
pub(super) fn numeric_date(claims: &Map<String, Value>, name: &str) -> Option<OffsetDateTime> {
    #[allow(clippy::cast_possible_truncation)] // out of range saturates, and is no date
    let seconds = claims.get(name)?.as_f64()?.floor() as i64;
    OffsetDateTime::from_unix_timestamp(seconds).ok()
}

/// A required `exp` and an optional `nbf`, with leeway for clock skew.
pub(super) fn check_validity_period(
    claims: &Map<String, Value>,
    now: OffsetDateTime,
) -> Result<(), Rejection> {
    #[allow(clippy::cast_precision_loss)] // exact until the year 285 million
    let (now, leeway) = (now.unix_timestamp() as f64, LEEWAY_SECS as f64);
    let exp = timestamp(claims, "exp")
        .ok()
        .flatten()
        .ok_or(Rejection::Expiry)?;
    if now >= exp + leeway {
        return Err(Rejection::Expired);
    }
    let nbf = timestamp(claims, "nbf").map_err(|()| Rejection::NotYetValid)?;
    if nbf.is_some_and(|nbf| now + leeway < nbf) {
        return Err(Rejection::NotYetValid);
    }
    Ok(())
}

/// Everything but the signature, which the caller has checked.
fn check_access_claims(
    typ: Option<&str>,
    claims: &Map<String, Value>,
    provider: &ProviderConfig,
    api: &ApiResource,
    now: OffsetDateTime,
) -> Result<OidcSubject, Rejection> {
    let audience = audiences(claims).ok_or(Rejection::Audience)?;
    if !audience.contains(&api.audience.as_str()) {
        return Err(Rejection::Audience);
    }

    check_validity_period(claims, now)?;

    // An ID token comes from the same issuer and keys but is less protected: reject anything
    // that could be one.
    if claims.contains_key("nonce") {
        return Err(Rejection::NotAccessToken("it has a nonce"));
    }
    if provider
        .ui
        .as_ref()
        .is_some_and(|ui| audience.contains(&ui.client_id.as_str()))
    {
        return Err(Rejection::NotAccessToken("it is meant for the UI client"));
    }
    if !["scope", "scp"]
        .iter()
        .any(|c| claims.get(*c).is_some_and(|v| !v.is_null()))
    {
        return Err(Rejection::NotAccessToken("it has no scope or scp claim"));
    }
    // RFC 9068 §4 names the first two; many IdPs still send plain `JWT`.
    if typ.is_some_and(|t| {
        !["at+jwt", "application/at+jwt", "JWT"]
            .iter()
            .any(|ok| t.eq_ignore_ascii_case(ok))
    }) {
        return Err(Rejection::NotAccessToken("unexpected typ header"));
    }

    claims
        .get(&provider.claims.subject)
        .and_then(Value::as_str)
        .and_then(|s| OidcSubject::try_from(s).ok())
        .ok_or(Rejection::Subject)
}

#[cfg(test)]
mod tests;
