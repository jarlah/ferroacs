//! Native TLS on the main listener: HTTPS for the API and CWMP, and mutual TLS.
use crate::common;

use ferroacs_server::config::ServerTlsConfig;
use sqlx::PgPool;

fn client(pki: &common::TestPki, identity: bool) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(&std::fs::read(&pki.ca_crt).unwrap()).unwrap();
    let mut b = reqwest::Client::builder()
        .tls_certs_only([ca])
        .https_only(true);
    if identity {
        let mut pem = std::fs::read(&pki.cli_crt).unwrap();
        pem.extend(std::fs::read(&pki.cli_key).unwrap());
        b = b.identity(reqwest::Identity::from_pem(&pem).unwrap());
    }
    b.build().unwrap()
}

fn tls(pki: &common::TestPki) -> ServerTlsConfig {
    ServerTlsConfig {
        cert: pki.srv_crt.clone(),
        key: pki.srv_key.clone(),
        client_ca: None,
        require_client_cert: false,
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn https_serves_api_and_cwmp(pool: PgPool) {
    let pki = common::test_pki("https");
    let server = common::start_tls(pool, common::config(), tls(&pki)).await;
    let http = client(&pki, false);

    let r = http
        .get(format!("{}/healthz", server.base))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{r:?}");
    // The API answers over TLS (401: no credentials).
    let r = http
        .get(format!("{}/api/v1/whoami", server.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);

    // A full CWMP session (digest auth, discovery) over HTTPS.
    let mut c = ferroacs_sim::cwmp::CpeConfig::new(server.cwmp_url(), "TLS0001").unwrap();
    c.username = Some("acs".into());
    c.password = Some("acs-pass".into());
    let mut cpe = ferroacs_sim::cwmp::Cpe::new(c, http.clone()).unwrap();
    let s = cpe.session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"GetParameterNames"), "{s:?}");

    // Plain HTTP on the TLS port gets no HTTP response.
    let plain = server.base.replace("https://", "http://");
    assert!(
        reqwest::Client::new()
            .get(format!("{plain}/healthz"))
            .send()
            .await
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&pki.dir);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn mtls_requires_client_certificate(pool: PgPool) {
    let pki = common::test_pki("mtls");
    let mut t = tls(&pki);
    t.client_ca = Some(pki.ca_crt.clone());
    t.require_client_cert = true;
    let server = common::start_tls(pool, common::config(), t).await;
    let url = format!("{}/healthz", server.base);

    let r = client(&pki, true).get(&url).send().await.unwrap();
    assert!(r.status().is_success(), "{r:?}");
    assert!(
        client(&pki, false).get(&url).send().await.is_err(),
        "a client without a certificate must be rejected"
    );
    let _ = std::fs::remove_dir_all(&pki.dir);
}

#[test]
fn bad_tls_config_fails_at_startup() {
    let missing = ServerTlsConfig {
        cert: "/nonexistent/cert.pem".into(),
        key: "/nonexistent/key.pem".into(),
        client_ca: None,
        require_client_cert: false,
    };
    let err = ferroacs_server::tls::build_server_config(&missing).unwrap_err();
    assert!(format!("{err:#}").contains("cert.pem"), "{err:#}");
}
