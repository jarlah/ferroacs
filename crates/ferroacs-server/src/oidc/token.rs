//! Bearer access tokens: routing to a provider and validation (design/OIDC.md §2.1, §6).

use std::sync::Arc;

use ferroacs_model::ids::{OidcSubject, ProviderId};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::cache::{CachePolicy, DiscoveryCache, KeyError, Status, http_client};
use super::config::{ApiResource, OidcConfig, ProviderConfig};
use super::jws::{self, JwsError};

/// Clock skew tolerated for `exp` and `nbf`.
const LEEWAY_SECS: i64 = 60;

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
    #[error("missing or invalid subject claim")]
    Subject,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BearerError {
    /// Answer 401.
    #[error("invalid token: {0}")]
    Invalid(#[from] Rejection),
    /// Answer 503.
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

/// Every configured provider with its key cache.
#[derive(Debug)]
pub struct Providers(IndexMap<ProviderId, Arc<Provider>>);

impl Providers {
    /// Does no network traffic: each provider is discovered when first needed.
    pub fn new(config: &OidcConfig, policy: CachePolicy) -> reqwest::Result<Self> {
        let http = http_client()?;
        Ok(Self(
            config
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
                .collect(),
        ))
    }

    pub fn get(&self, id: &ProviderId) -> Option<&Arc<Provider>> {
        self.0.get(id)
    }

    /// The one provider whose issuer is exactly `issuer`.
    pub fn by_issuer(&self, issuer: &str) -> Option<&Arc<Provider>> {
        self.0.values().find(|p| p.config.issuer == issuer)
    }

    /// In file order.
    pub fn status(&self) -> impl Iterator<Item = (&ProviderId, Status)> {
        self.0.iter().map(|(id, p)| (id, p.cache.status()))
    }

    /// Validates a bearer access token. The unverified `iss` picks exactly one provider;
    /// providers are never tried in turn.
    pub async fn verify_access_token(&self, token: &str) -> Result<VerifiedToken, BearerError> {
        let jwt = jws::parse(token).map_err(Rejection::from)?;
        let issuer = jwt
            .claims
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(Rejection::NoIssuer)?;
        let provider = self.by_issuer(issuer).ok_or(Rejection::UnknownIssuer)?;
        let api = provider.config.api.as_ref().ok_or(Rejection::NoApi)?;
        let alg = jwt
            .alg
            .filter(|a| api.algorithms.contains(a))
            .ok_or(Rejection::Jws(JwsError::Algorithm))?;
        let kid = jwt.kid.as_deref().ok_or(Rejection::UnknownKid)?;
        let key = provider.cache.key(kid).await.map_err(|e| match e {
            KeyError::Unavailable => BearerError::Unavailable(provider.id.clone()),
            KeyError::UnknownKid => Rejection::UnknownKid.into(),
        })?;
        let claims = jwt.verify(alg, &key).map_err(Rejection::from)?;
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
fn audiences(claims: &Map<String, Value>) -> Option<Vec<&str>> {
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
