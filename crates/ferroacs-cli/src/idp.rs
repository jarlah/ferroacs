//! The CLI as a public OAuth client of an identity provider: discovery, the token endpoint,
//! the device authorization grant (RFC 8628) and revocation (RFC 7009).

use std::time::Duration;

use anyhow::{Context as _, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferroacs_model::api::CliProvider;
use reqwest::{StatusCode, Url, header};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Lifetime assumed for an access token that comes without `expires_in`.
const DEFAULT_LIFETIME_SECS: u64 = 300;
/// Polling interval of the device grant when the provider names none (RFC 8628 §3.2).
const DEFAULT_INTERVAL_SECS: u64 = 5;
/// Longest wait between two polls after errors.
const MAX_INTERVAL: Duration = Duration::from_secs(60);

/// The parts of the discovery document the CLI uses.
#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: String,
    pub device_authorization_endpoint: Option<String>,
    pub revocation_endpoint: Option<String>,
    /// RFC 9207.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
}

/// What the token endpoint gives. No `Debug`: it holds secrets.
#[derive(Deserialize)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Seconds; some providers send a string.
    #[serde(default)]
    expires_in: Option<Value>,
}

impl Tokens {
    /// How long the access token lasts.
    pub fn lifetime(&self) -> Duration {
        let seconds = self.expires_in.as_ref().and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        });
        // Bounded so that adding it to the time of day cannot overflow.
        Duration::from_secs(seconds.unwrap_or(DEFAULT_LIFETIME_SECS).min(31_536_000))
    }
}

/// An OAuth error response (RFC 6749 §5.2).
#[derive(Debug, Deserialize)]
struct OAuthError {
    error: String,
    error_description: Option<String>,
}

/// What a request to the provider failed with.
#[derive(Debug, thiserror::Error)]
enum RequestError {
    /// No answer; worth trying again.
    #[error("calling {url}: {source}")]
    Transport { url: String, source: reqwest::Error },
    #[error("{}{}", .error.error, .error.error_description.as_deref().map(|d| format!(" ({d})")).unwrap_or_default())]
    Refused { error: OAuthError },
    #[error("{url} answered {status}")]
    Status { url: String, status: StatusCode },
}

/// A fresh random value, usable as `state` or a PKCE verifier.
pub fn random_value() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

/// The S256 code challenge of a verifier (RFC 7636).
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Text from a server, made safe to print on a terminal.
pub fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// HTTPS, or plain HTTP to this machine (development).
fn secure_url(what: &str, value: &str) -> anyhow::Result<Url> {
    let url = Url::parse(value).with_context(|| format!("invalid {what} {value:?}"))?;
    let loopback = url.host_str().is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        bail!("{what} {} does not use https", printable(value));
    }
    Ok(url)
}

/// An HTTP client for the provider. Requests carry secrets, so redirects are not followed.
pub fn client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

async fn post<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    form: &[(&str, &str)],
) -> Result<T, RequestError> {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let transport = |source| RequestError::Transport {
        url: url.to_owned(),
        source,
    };
    let response = http
        .post(url)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(body)
        .send()
        .await
        .map_err(transport)?;
    let status = response.status();
    if status.is_success() {
        return response.json().await.map_err(transport);
    }
    Err(match response.json::<OAuthError>().await {
        Ok(error) => RequestError::Refused { error },
        Err(_) => RequestError::Status {
            url: url.to_owned(),
            status,
        },
    })
}

/// The discovery document of `provider`, with every endpoint checked.
pub async fn discover(http: &reqwest::Client, provider: &CliProvider) -> anyhow::Result<Metadata> {
    secure_url("issuer", &provider.issuer)?;
    let url = format!(
        "{}/.well-known/openid-configuration",
        provider.issuer.trim_end_matches('/')
    );
    let metadata: Metadata = http
        .get(&url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .with_context(|| format!("fetching {url}"))?
        .json()
        .await
        .with_context(|| format!("{url} is not a discovery document"))?;
    if metadata.issuer != provider.issuer {
        bail!(
            "{url} is for issuer {:?}, expected {:?}",
            metadata.issuer,
            provider.issuer
        );
    }
    secure_url("token_endpoint", &metadata.token_endpoint)?;
    for (name, endpoint) in [
        ("authorization_endpoint", &metadata.authorization_endpoint),
        (
            "device_authorization_endpoint",
            &metadata.device_authorization_endpoint,
        ),
        ("revocation_endpoint", &metadata.revocation_endpoint),
    ] {
        if let Some(endpoint) = endpoint {
            secure_url(name, endpoint)?;
        }
    }
    Ok(metadata)
}

/// The parameters of every request that starts a login.
fn login_parameters(provider: &CliProvider) -> Vec<(&'static str, String)> {
    let mut parameters = vec![
        ("client_id", provider.cli.client_id.clone()),
        ("scope", provider.cli.scopes.join(" ")),
    ];
    // Auth0 only issues a token for an API that is named.
    if let Some(audience) = &provider.audience {
        parameters.push(("audience", audience.clone()));
    }
    parameters
}

/// The URL to sign in at, for the authorization code flow with PKCE.
pub fn authorization_url(
    metadata: &Metadata,
    provider: &CliProvider,
    redirect_uri: &str,
    state: &str,
    verifier: &str,
) -> anyhow::Result<String> {
    let endpoint = metadata
        .authorization_endpoint
        .as_deref()
        .context("the provider has no authorization endpoint; try --device")?;
    let mut url = secure_url("authorization_endpoint", endpoint)?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .extend_pairs(login_parameters(provider))
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("state", state)
        .append_pair("code_challenge", &code_challenge(verifier))
        .append_pair("code_challenge_method", "S256");
    Ok(url.into())
}

pub async fn exchange_code(
    http: &reqwest::Client,
    metadata: &Metadata,
    provider: &CliProvider,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> anyhow::Result<Tokens> {
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", &provider.cli.client_id),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ];
    post(http, &metadata.token_endpoint, &form)
        .await
        .context("the provider did not accept the sign-in")
}

/// A pending device authorization.
#[derive(Deserialize)]
pub struct Device {
    #[serde(rename = "device_code")]
    code: String,
    pub user_code: String,
    #[serde(alias = "verification_url")]
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
    #[serde(skip)]
    verifier: String,
}

pub async fn start_device(
    http: &reqwest::Client,
    metadata: &Metadata,
    provider: &CliProvider,
) -> anyhow::Result<Device> {
    let endpoint = metadata
        .device_authorization_endpoint
        .as_deref()
        .context("the provider does not offer device login; use --no-browser")?;
    let verifier = random_value();
    let challenge = code_challenge(&verifier);
    let mut parameters = login_parameters(provider);
    // RFC 8628 does not ask for PKCE; providers that require it of a client do so here too.
    parameters.push(("code_challenge", challenge));
    parameters.push(("code_challenge_method", "S256".into()));
    let form: Vec<(&str, &str)> = parameters.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut device: Device = post(http, endpoint, &form)
        .await
        .context("the provider refused to start a device login")?;
    device.verifier = verifier;
    Ok(device)
}

/// What to do after a poll that gave no tokens.
#[derive(Debug, PartialEq, Eq)]
enum Poll {
    /// Wait this long and ask again.
    Again(Duration),
    Stop,
}

/// RFC 8628 §3.5. `error` is `None` when there was no answer at all.
fn after_poll(error: Option<&str>, interval: Duration) -> Poll {
    match error {
        Some("authorization_pending") => Poll::Again(interval),
        Some("slow_down") => Poll::Again(interval + Duration::from_secs(5)),
        Some(_) => Poll::Stop,
        None => Poll::Again((interval * 2).min(MAX_INTERVAL.max(interval))),
    }
}

/// Polls until the person has approved the login, or it is over.
pub async fn poll_device(
    http: &reqwest::Client,
    metadata: &Metadata,
    provider: &CliProvider,
    device: &Device,
) -> anyhow::Result<Tokens> {
    let form = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("client_id", &provider.cli.client_id),
        ("device_code", &device.code),
        ("code_verifier", &device.verifier),
    ];
    let mut interval = Duration::from_secs(device.interval.unwrap_or(DEFAULT_INTERVAL_SECS).max(1));
    let expired = || anyhow::anyhow!("the code expired before the login was approved");
    let poll = async {
        loop {
            tokio::time::sleep(interval).await;
            let failure = match post(http, &metadata.token_endpoint, &form).await {
                Ok(tokens) => return Ok(tokens),
                Err(failure) => failure,
            };
            let code = match &failure {
                RequestError::Refused { error } => Some(error.error.as_str()),
                RequestError::Transport { .. } => None,
                RequestError::Status { status, .. } if status.is_server_error() => None,
                RequestError::Status { .. } => Some("unexpected status"),
            };
            match after_poll(code, interval) {
                Poll::Again(next) => interval = next,
                Poll::Stop if code == Some("expired_token") => return Err(expired()),
                Poll::Stop => return Err(anyhow::Error::new(failure).context("login failed")),
            }
        }
    };
    let ttl = Duration::from_secs(device.expires_in.min(3600));
    tokio::time::timeout(ttl, poll)
        .await
        .map_err(|_| expired())?
}

pub async fn refresh(
    http: &reqwest::Client,
    token_endpoint: &str,
    client_id: &str,
    refresh_token: &str,
) -> anyhow::Result<Tokens> {
    secure_url("token_endpoint", token_endpoint)?;
    let form = [
        ("grant_type", "refresh_token"),
        ("client_id", client_id),
        ("refresh_token", refresh_token),
    ];
    Ok(post(http, token_endpoint, &form).await?)
}

/// Ends a refresh token at the provider.
pub async fn revoke(
    http: &reqwest::Client,
    revocation_endpoint: &str,
    client_id: &str,
    refresh_token: &str,
) -> anyhow::Result<()> {
    secure_url("revocation_endpoint", revocation_endpoint)?;
    let form = [
        ("token", refresh_token),
        ("token_type_hint", "refresh_token"),
        ("client_id", client_id),
    ];
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    // A successful answer has no body to read.
    let response = http
        .post(revocation_endpoint)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .with_context(|| format!("calling {revocation_endpoint}"))?;
    if !response.status().is_success() {
        bail!("{revocation_endpoint} answered {}", response.status());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn endpoints_need_https_or_this_machine() {
        for ok in [
            "https://idp.example.com/token",
            "http://localhost:8180/token",
            "http://127.0.0.1/token",
            "http://[::1]/token",
        ] {
            assert!(secure_url("t", ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://idp.example.com/token",
            "http://127.0.0.1.example.com/",
            "file:///etc/passwd",
            "idp.example.com",
        ] {
            assert!(secure_url("t", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_lifetime_is_read_or_assumed() {
        let lifetime = |v: Value| {
            serde_json::from_value::<Tokens>(v)
                .expect("tokens")
                .lifetime()
                .as_secs()
        };
        assert_eq!(
            lifetime(json!({"access_token": "a", "expires_in": 900})),
            900
        );
        assert_eq!(
            lifetime(json!({"access_token": "a", "expires_in": "600"})),
            600
        );
        assert_eq!(lifetime(json!({"access_token": "a"})), 300);
        assert_eq!(
            lifetime(json!({"access_token": "a", "expires_in": u64::MAX})),
            31_536_000
        );
    }

    #[test]
    fn polling_follows_rfc_8628() {
        let five = Duration::from_secs(5);
        let again = |s| Poll::Again(Duration::from_secs(s));
        assert_eq!(after_poll(Some("authorization_pending"), five), again(5));
        assert_eq!(after_poll(Some("slow_down"), five), again(10));
        assert_eq!(after_poll(None, five), again(10));
        assert_eq!(after_poll(None, Duration::from_secs(45)), again(60));
        // A long interval the provider asked for is never shortened.
        assert_eq!(after_poll(None, Duration::from_secs(90)), again(90));
        for end in ["access_denied", "expired_token", "invalid_grant"] {
            assert_eq!(after_poll(Some(end), five), Poll::Stop, "{end}");
        }
    }

    #[test]
    fn control_characters_are_not_printed() {
        assert_eq!(printable("AB\u{1b}[2J-CD\r\n"), "AB[2J-CD");
    }

    /// RFC 7636 appendix B.
    #[test]
    fn pkce_s256() {
        assert_eq!(
            code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(random_value().len(), 43);
    }
}
