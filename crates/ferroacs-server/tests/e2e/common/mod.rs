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

/// A throwaway PKI made with `openssl`: a CA, a server cert (SAN localhost/127.0.0.1)
/// and a client cert, all signed by the CA.
pub struct TestPki {
    pub dir: std::path::PathBuf,
    pub ca_crt: std::path::PathBuf,
    pub srv_crt: std::path::PathBuf,
    pub srv_key: std::path::PathBuf,
    pub cli_crt: std::path::PathBuf,
    pub cli_key: std::path::PathBuf,
}

pub fn test_pki(name: &str) -> TestPki {
    let dir = std::env::temp_dir().join(format!("ferroacs-pki-{name}-{}", uuid_like()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl from nix shell");
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let p = |f: &str| dir.join(f);
    let s = |f: &str| dir.join(f).to_str().unwrap().to_owned();
    std::fs::write(p("ext.cnf"), "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
    let ec = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
    ];
    let mut ca = vec!["req", "-x509"];
    ca.extend(ec);
    let (ca_key, ca_crt) = (s("ca.key"), s("ca.crt"));
    ca.extend([
        "-keyout",
        &ca_key,
        "-out",
        &ca_crt,
        "-days",
        "1",
        "-subj",
        "/CN=ferroacs-test-ca",
    ]);
    run(&ca);
    for (who, cn, ext) in [
        ("srv", "/CN=localhost", true),
        ("cli", "/CN=ferroacs-client", false),
    ] {
        let (key, csr, crt) = (
            s(&format!("{who}.key")),
            s(&format!("{who}.csr")),
            s(&format!("{who}.crt")),
        );
        let mut req = vec!["req"];
        req.extend(ec);
        req.extend(["-keyout", &key, "-out", &csr, "-subj", cn]);
        run(&req);
        let ext_path = s("ext.cnf");
        let mut sign = vec![
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &ca_crt,
            "-CAkey",
            &ca_key,
            "-CAcreateserial",
            "-out",
            &crt,
            "-days",
            "1",
        ];
        if ext {
            sign.extend(["-extfile", &ext_path]);
        }
        run(&sign);
    }
    TestPki {
        ca_crt: p("ca.crt"),
        srv_crt: p("srv.crt"),
        srv_key: p("srv.key"),
        cli_crt: p("cli.crt"),
        cli_key: p("cli.key"),
        dir,
    }
}

/// Like [`start`], but serving HTTPS with `tls`; `base` is an `https://localhost:<port>` URL.
pub async fn start_tls(
    pool: PgPool,
    mut cfg: Config,
    tls: ferroacs_server::config::ServerTlsConfig,
) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("https://localhost:{port}");
    cfg.public_url.clone_from(&base);
    cfg.tls = Some(tls);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let state = ferroacs_server::AppState::new(pool.clone(), cfg, "test-node".into());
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
