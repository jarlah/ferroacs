//! Shared helpers for end-to-end tests: an in-process server on a fresh database.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use ferroacs_server::Config;
use ferroacs_server::config::{AuthMode, Registration};
use sqlx::PgPool;

pub struct TestServer {
    pub base: String,
    pub pool: PgPool,
    pub state: ferroacs_server::AppState,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl TestServer {
    pub fn cwmp_url(&self) -> String {
        format!("{}/cwmp", self.base)
    }
}

pub fn config() -> Config {
    let mut c = Config::default();
    c.secret_key = "test-secret-key-0123456789".into();
    c.cwmp.auth = AuthMode::Digest;
    c.cwmp.username = Some("acs".into());
    c.cwmp.password = Some("acs-pass".into());
    c.provisioning.registration = Registration::Discovery;
    c.workers = false;
    c.stun.listen = "127.0.0.1:0".parse().unwrap();
    c.syslog.listen = "127.0.0.1:0".parse().unwrap();
    c.spool_dir = std::env::temp_dir().join(format!("ferroacs-spool-{}", uuid_like()));
    c
}

pub async fn start(pool: PgPool, mut cfg: Config) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    cfg.public_url.clone_from(&base);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let state = ferroacs_server::AppState::new(pool.clone(), cfg, "test-node".into());
    ferroacs_server::start_udp_services(&state).await.unwrap();
    let s2 = state.clone();
    tokio::spawn(async move {
        ferroacs_server::serve_state(s2, listener, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    TestServer {
        base,
        pool,
        state,
        _shutdown: tx,
    }
}

pub fn cpe(server: &TestServer, serial: &str) -> ferroacs_sim::cwmp::Cpe {
    let mut c = ferroacs_sim::cwmp::CpeConfig::new(server.cwmp_url(), serial).unwrap();
    c.username = Some("acs".into());
    c.password = Some("acs-pass".into());
    ferroacs_sim::cwmp::Cpe::new(c, reqwest::Client::new()).unwrap()
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}
