//! One provider's discovery document and JWKS (design/OIDC.md §2).
//!
//! A background task fetches both at startup, again hourly and, with backoff, after a
//! failure; requests do the same when they need to. An unknown `kid` waits for a fetch, at
//! most once per 30 s. While an IdP is down the last good keys stay in use, and a provider
//! that was never reached is unavailable. Every node keeps its own cache.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use anyhow::Context as _;
use ferroacs_model::ids::ProviderId;
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::OwnedMutexGuard;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::config::{ProviderConfig, is_secure_transport};
use super::jws::{Key, KeySet};

#[derive(Debug, Clone, Copy)]
pub struct CachePolicy {
    /// Age after which discovery and keys are fetched again.
    pub max_age: Duration,
    /// Minimum gap between fetches triggered by an unknown `kid`.
    pub unknown_kid_interval: Duration,
    /// First retry delay after a failed fetch; doubles per failure.
    pub backoff_min: Duration,
    pub backoff_max: Duration,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(3600),
            unknown_kid_interval: Duration::from_secs(30),
            backoff_min: Duration::from_secs(5),
            backoff_max: Duration::from_secs(300),
        }
    }
}

impl CachePolicy {
    fn backoff(&self, failures: u32) -> Duration {
        let factor = 1u32 << failures.saturating_sub(1).min(16);
        self.backoff_min
            .saturating_mul(factor)
            .min(self.backoff_max)
    }
}

/// The parts of the discovery document (OpenID Connect Discovery 1.0) that ferroacs uses.
#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub jwks_uri: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    /// RFC 9207.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
    /// How clients may authenticate at the token endpoint; `client_secret_basic` when absent.
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Keys are available, possibly from before the latest (failed) refresh.
    pub up: bool,
    pub last_error: Option<String>,
    pub last_jwks_refresh: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// The provider has never been reached.
    Unavailable,
    UnknownKid,
}

#[derive(Debug)]
struct Fetched {
    metadata: Metadata,
    keys: KeySet,
    at: Instant,
    wall: OffsetDateTime,
}

#[derive(Debug, Default)]
struct State {
    fetched: Option<Arc<Fetched>>,
    last_attempt: Option<Instant>,
    failures: u32,
    last_error: Option<String>,
}

#[derive(Debug)]
struct Inner {
    id: ProviderId,
    issuer: String,
    discovery: String,
    /// Set when `discovery_url` is plain HTTP: its origin may serve the keys and endpoints
    /// too (dev only).
    insecure_origin: Option<Url>,
    /// UI login needs the authorization and token endpoints.
    login: bool,
    http: reqwest::Client,
    policy: CachePolicy,
    state: RwLock<State>,
}

#[derive(Debug)]
pub struct DiscoveryCache {
    inner: Arc<Inner>,
    /// Held while fetching, so concurrent requests cause one fetch.
    gate: Arc<tokio::sync::Mutex<()>>,
}

/// An HTTP client for discovery: bounded in time, and redirects may not leave HTTPS.
pub fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() < 5 && is_secure_transport(a.url()) {
                a.follow()
            } else {
                a.stop()
            }
        }))
        .build()
}

/// An HTTP client for token requests, which carry secrets: no redirect is followed.
pub fn token_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

impl DiscoveryCache {
    pub fn new(
        id: ProviderId,
        config: &ProviderConfig,
        http: reqwest::Client,
        policy: CachePolicy,
    ) -> Self {
        let insecure_origin = config
            .discovery_url
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .filter(|u| u.scheme() == "http");
        Self {
            inner: Arc::new(Inner {
                id,
                issuer: config.issuer.clone(),
                discovery: config.discovery_endpoint(),
                insecure_origin,
                login: config.ui.is_some(),
                http,
                policy,
                state: RwLock::default(),
            }),
            gate: Arc::default(),
        }
    }

    pub fn status(&self) -> Status {
        let s = self.inner.read();
        Status {
            up: s.fetched.is_some(),
            last_error: s.last_error.clone(),
            last_jwks_refresh: s.fetched.as_ref().map(|f| f.wall),
        }
    }

    /// Fetches if that is due: never reached, out of date, or the last attempt failed. The
    /// rate limits of [`CachePolicy`] still apply.
    pub async fn maintain(&self) {
        let due = {
            let s = self.inner.read();
            s.failures > 0
                || s.fetched
                    .as_ref()
                    .is_none_or(|f| f.at.elapsed() >= self.inner.policy.max_age)
        };
        // Taken: someone else is already fetching.
        if due
            && let Ok(guard) = Arc::clone(&self.gate).try_lock_owned()
            && let Some(task) = self.start_refresh(guard)
        {
            self.inner.join(task).await;
        }
    }

    /// The discovery document; `None` while the provider has never been reached.
    pub async fn metadata(&self) -> Option<Metadata> {
        self.current(None).await.map(|f| f.metadata.clone())
    }

    /// The signing key `kid`.
    pub async fn key(&self, kid: &str) -> Result<Key, KeyError> {
        let fetched = self.current(Some(kid)).await.ok_or(KeyError::Unavailable)?;
        fetched.keys.get(kid).cloned().ok_or(KeyError::UnknownKid)
    }

    /// The cached data, fetched first if it is missing or lacks `kid`. Data that is merely old
    /// is returned at once and refreshed in the background, so a slow IdP delays nobody.
    async fn current(&self, kid: Option<&str>) -> Option<Arc<Fetched>> {
        let cached = self.inner.read().fetched.clone();
        if let Some(f) = &cached
            && kid.is_none_or(|k| f.keys.get(k).is_some())
        {
            if f.at.elapsed() >= self.inner.policy.max_age
                // Taken: someone else is already refreshing.
                && let Ok(guard) = Arc::clone(&self.gate).try_lock_owned()
            {
                self.start_refresh(guard);
            }
            return cached;
        }
        let guard = Arc::clone(&self.gate).lock_owned().await;
        if let Some(task) = self.start_refresh(guard) {
            self.inner.join(task).await;
        }
        self.inner.read().fetched.clone()
    }

    /// Fetches in a task of its own, if the rate limits allow it: a client hanging up must not
    /// abort a fetch that has already used up the rate limit. The gate is held until it ends.
    fn start_refresh(&self, guard: OwnedMutexGuard<()>) -> Option<JoinHandle<()>> {
        self.inner.may_fetch().then(|| {
            let inner = Arc::clone(&self.inner);
            tokio::spawn(async move {
                inner.refresh().await;
                drop(guard);
            })
        })
    }
}

impl Inner {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    async fn join(&self, task: JoinHandle<()>) {
        if let Err(e) = task.await {
            tracing::error!(provider = %self.id, error = %e, "OIDC discovery task failed");
        }
    }

    /// Rate limits. Only meaningful while holding the gate.
    fn may_fetch(&self) -> bool {
        let s = self.read();
        let Some(since) = s.last_attempt.map(|t| t.elapsed()) else {
            return true;
        };
        if s.failures > 0 && since < self.policy.backoff(s.failures) {
            return false;
        }
        // With fresh data, the only reason to be here is an unknown `kid`.
        let fresh = s
            .fetched
            .as_ref()
            .is_some_and(|f| f.at.elapsed() < self.policy.max_age);
        !fresh || since >= self.policy.unknown_kid_interval
    }

    async fn refresh(&self) {
        self.write().last_attempt = Some(Instant::now());
        let result = self.fetch().await;
        let mut s = self.write();
        match result {
            Ok((metadata, keys)) => {
                if s.failures > 0 {
                    tracing::info!(provider = %self.id, "OIDC provider is reachable again");
                }
                s.fetched = Some(Arc::new(Fetched {
                    metadata,
                    keys,
                    at: Instant::now(),
                    wall: OffsetDateTime::now_utc(),
                }));
                s.failures = 0;
                s.last_error = None;
            }
            Err(e) => {
                let error = format!("{e:#}");
                tracing::error!(provider = %self.id, error = %error, "OIDC discovery failed");
                s.failures = s.failures.saturating_add(1);
                s.last_error = Some(error);
            }
        }
    }

    async fn fetch(&self) -> anyhow::Result<(Metadata, KeySet)> {
        let metadata: Metadata = serde_json::from_value(self.get_json(&self.discovery).await?)
            .context("invalid discovery document")?;
        anyhow::ensure!(
            metadata.issuer == self.issuer,
            "discovery document is for issuer {:?}, expected {:?}",
            metadata.issuer,
            self.issuer
        );
        self.check_transport("jwks_uri", &metadata.jwks_uri)?;
        if self.login {
            for (name, url) in [
                ("authorization_endpoint", &metadata.authorization_endpoint),
                ("token_endpoint", &metadata.token_endpoint),
            ] {
                let url = url
                    .as_deref()
                    .with_context(|| format!("discovery document has no {name}"))?;
                self.check_transport(name, url)?;
            }
            if let Some(url) = &metadata.end_session_endpoint {
                self.check_transport("end_session_endpoint", url)?;
            }
        }
        let keys =
            KeySet::from_json(&self.get_json(&metadata.jwks_uri).await?).context("invalid JWKS")?;
        anyhow::ensure!(!keys.is_empty(), "JWKS has no usable signing keys");
        Ok((metadata, keys))
    }

    fn check_transport(&self, name: &str, url: &str) -> anyhow::Result<()> {
        let parsed = Url::parse(url).with_context(|| format!("invalid {name} {url:?}"))?;
        let dev = self
            .insecure_origin
            .as_ref()
            .is_some_and(|o| o.origin() == parsed.origin());
        anyhow::ensure!(
            is_secure_transport(&parsed) || dev,
            "{name} {url} does not use https"
        );
        Ok(())
    }

    async fn get_json(&self, url: &str) -> anyhow::Result<Value> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .with_context(|| format!("fetching {url}"))?;
        anyhow::ensure!(
            response.status().is_success(),
            "fetching {url}: unexpected status {}",
            response.status()
        );
        response
            .json()
            .await
            .with_context(|| format!("reading {url}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_the_maximum() {
        let p = CachePolicy::default();
        let secs: Vec<u64> = [1, 2, 3, 7, 8, u32::MAX]
            .map(|n| p.backoff(n).as_secs())
            .to_vec();
        assert_eq!(secs, [5, 10, 20, 300, 300, 300]);
    }
}
