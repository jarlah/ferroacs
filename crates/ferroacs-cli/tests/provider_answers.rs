//! `ferroacs login --device` and `logout` against scripted answers, for what a well-behaved
//! provider rarely does (design/OIDC.md §5). One WireMock server plays both ferroacs and the
//! provider. The ordinary flows run against a stateful IdP in `ferroacs-server`'s tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::Parser as _;
use ferroacs_cli::{Cli, Terminal};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Nobody to ask, and no browser.
struct Unattended;

impl Terminal for Unattended {
    fn show(&self, _: &str) {}
    fn ask(&self, _: &str) -> std::io::Result<Option<String>> {
        Ok(None)
    }
    fn ask_secret(&self, _: &str) -> std::io::Result<Option<String>> {
        Ok(None)
    }
    fn piped_input(&self) -> std::io::Result<Option<String>> {
        Ok(None)
    }
    fn open_browser(&self, _: &str) -> bool {
        false
    }
}

struct Scripted {
    server: MockServer,
    credentials: PathBuf,
}

/// What the provider offers.
#[derive(Clone, Copy)]
struct Offers {
    revocation: bool,
    /// Lifetime of a device code in seconds.
    code_lifetime: u64,
}

const USUAL: Offers = Offers {
    revocation: true,
    code_lifetime: 60,
};

async fn answer(server: &MockServer, verb: &str, at: &str, body: Value) {
    Mock::given(method(verb))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

fn tokens() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": "access", "refresh_token": "refresh", "expires_in": 300,
    }))
}

/// An OAuth error response.
fn error(code: &str) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({ "error": code }))
}

impl Scripted {
    async fn start(offers: Offers) -> Self {
        let server = MockServer::start().await;
        let issuer = format!("{}/idp", server.uri());
        answer(
            &server,
            "GET",
            "/api/v1/auth/config",
            json!({"oidc": true, "providers": [{
                "id": "idp", "display_name": "Scripted", "issuer": issuer,
                "cli": {"client_id": "cli", "scopes": ["openid"]}, "audience": null,
            }]}),
        )
        .await;
        let mut discovery = json!({
            "issuer": issuer,
            "token_endpoint": format!("{issuer}/token"),
            "device_authorization_endpoint": format!("{issuer}/device"),
        });
        if offers.revocation {
            discovery["revocation_endpoint"] = json!(format!("{issuer}/revoke"));
        }
        let at = "/idp/.well-known/openid-configuration";
        answer(&server, "GET", at, discovery).await;
        answer(
            &server,
            "POST",
            "/idp/device",
            json!({
                "device_code": "device", "user_code": "ABCD-EFGH",
                "verification_uri": format!("{issuer}/activate"),
                "expires_in": offers.code_lifetime, "interval": 1,
            }),
        )
        .await;
        let who = json!({"username": "alice"});
        answer(&server, "GET", "/api/v1/whoami", who).await;
        let unique = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
        let credentials = std::env::temp_dir()
            .join(format!("ferroacs-scripted-{}-{unique}", std::process::id()))
            .join("credentials.json");
        Self {
            server,
            credentials,
        }
    }

    /// The token endpoint's next answer; answers are given in the order they are added.
    async fn token_answers(&self, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/idp/token"))
            .respond_with(response)
            .up_to_n_times(1)
            .mount(&self.server)
            .await;
    }

    async fn run(&self, args: &[&str]) -> anyhow::Result<String> {
        let url = self.server.uri();
        let mut v = vec!["ferroacs", "--url", &url, "--token", ""];
        v.extend_from_slice(&["--credentials", self.credentials.to_str().unwrap()]);
        v.extend_from_slice(args);
        ferroacs_cli::run_with(Cli::try_parse_from(v)?, &Unattended).await
    }

    async fn log_in(&self) -> anyhow::Result<String> {
        self.run(&["login", "--device"]).await
    }

    /// How many requests arrived at `at`.
    async fn requests(&self, at: &str) -> usize {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == at)
            .count()
    }

    fn stored(&self) -> Value {
        std::fs::read_to_string(&self.credentials).map_or(Value::Null, |text| {
            serde_json::from_str::<Value>(&text).unwrap()[self.server.uri()].clone()
        })
    }
}

/// As with Entra: the login is removed here, and said to live on at the provider.
#[tokio::test]
async fn logging_out_says_when_nothing_can_be_revoked() {
    let scripted = Scripted::start(Offers {
        revocation: false,
        ..USUAL
    })
    .await;
    scripted.token_answers(tokens()).await;
    scripted.log_in().await.unwrap();
    assert_eq!(scripted.stored()["refresh_token"], "refresh");
    let before = scripted.server.received_requests().await.unwrap().len();

    let out = scripted.run(&["logout"]).await.unwrap();
    assert!(out.contains("offers no way to revoke it"), "{out}");
    assert!(scripted.stored().is_null());
    // Nothing is sent anywhere: ferroacs has no business with the provider's tokens.
    let after = scripted.server.received_requests().await.unwrap().len();
    assert_eq!(after, before);
}

#[tokio::test]
async fn polling_waits_longer_when_told_to_slow_down() {
    let scripted = Scripted::start(USUAL).await;
    scripted.token_answers(error("authorization_pending")).await;
    scripted.token_answers(error("slow_down")).await;
    scripted.token_answers(tokens()).await;
    let started = Instant::now();
    scripted.log_in().await.unwrap();
    // One second, one second, then five more than that.
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(8), "{waited:?}");
    assert_eq!(scripted.requests("/idp/token").await, 3);
}

#[tokio::test]
async fn polling_backs_off_while_the_provider_fails() {
    let scripted = Scripted::start(USUAL).await;
    scripted.token_answers(ResponseTemplate::new(503)).await;
    // A server error is passed over, whatever its body.
    scripted
        .token_answers(ResponseTemplate::new(500).set_body_string("oops"))
        .await;
    scripted.token_answers(tokens()).await;
    let started = Instant::now();
    scripted.log_in().await.unwrap();
    // One second, then two, then four.
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(7), "{waited:?}");
    assert_eq!(scripted.requests("/idp/token").await, 3);
}

#[tokio::test]
async fn polling_gives_up_on_an_answer_that_will_not_change() {
    for (response, expected) in [
        (error("expired_token"), "the code expired"),
        (error("invalid_grant"), "invalid_grant"),
        (ResponseTemplate::new(404), "404"),
    ] {
        let scripted = Scripted::start(USUAL).await;
        scripted.token_answers(response).await;
        let failure = format!("{:#}", scripted.log_in().await.unwrap_err());
        assert!(failure.contains(expected), "{failure}");
        assert_eq!(scripted.requests("/idp/token").await, 1);
        assert!(scripted.stored().is_null());
    }
}

#[tokio::test]
async fn polling_stops_when_the_code_runs_out() {
    let scripted = Scripted::start(Offers {
        code_lifetime: 2,
        ..USUAL
    })
    .await;
    Mock::given(method("POST"))
        .and(path("/idp/token"))
        .respond_with(error("authorization_pending"))
        .mount(&scripted.server)
        .await;
    let failure = format!("{:#}", scripted.log_in().await.unwrap_err());
    assert!(failure.contains("the code expired"), "{failure}");
    assert!(scripted.stored().is_null());
}
