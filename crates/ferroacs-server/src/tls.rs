//! Native HTTPS for the main listener (CWMP, USP WebSocket, API and UI) via rustls 0.23.
//!
//! TLS handshakes run in their own tasks, so a slow or stalled client cannot hold up
//! other connections; finished streams are handed to axum through [`TlsListener`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::config::{Config, ServerTlsConfig};

/// A client that has not finished the TLS handshake by then is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Builds the rustls [`rustls::ServerConfig`] from [`ServerTlsConfig`] (`ring` provider).
pub fn build_server_config(tls: &ServerTlsConfig) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&tls.cert)
        .with_context(|| format!("reading TLS certificate {}", tls.cert.display()))?
        .collect::<Result<_, _>>()
        .with_context(|| format!("parsing TLS certificate {}", tls.cert.display()))?;
    if certs.is_empty() {
        bail!("no certificates found in {}", tls.cert.display());
    }
    let key = PrivateKeyDer::from_pem_file(&tls.key)
        .with_context(|| format!("reading TLS private key {}", tls.key.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?;
    let builder = match &tls.client_ca {
        Some(ca_path) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_file_iter(ca_path)
                .with_context(|| format!("reading TLS client CA {}", ca_path.display()))?
            {
                let cert =
                    cert.with_context(|| format!("parsing PEM cert {}", ca_path.display()))?;
                roots
                    .add(cert)
                    .with_context(|| format!("invalid CA cert in {}", ca_path.display()))?;
            }
            if roots.is_empty() {
                bail!("no certificates found in {}", ca_path.display());
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            let verifier = if tls.require_client_cert {
                verifier
            } else {
                verifier.allow_unauthenticated()
            };
            builder.with_client_cert_verifier(verifier.build().context("TLS client verifier")?)
        }
        None if tls.require_client_cert => {
            bail!("tls.require_client_cert needs tls.client_ca")
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(certs, key)
        .context("TLS certificate does not match its private key")?;
    // HTTP/1.1 only: CPEs and USP WebSocket agents speak HTTP/1.1, and WebSockets over
    // HTTP/2 need extended CONNECT, which not every client supports.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// An [`axum::serve::Listener`] yielding TLS streams that completed their handshake.
pub struct TlsListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, config: Arc<rustls::ServerConfig>) -> std::io::Result<Self> {
        let local = tcp.local_addr()?;
        let (tx, rx) = mpsc::channel(256);
        let acceptor = TlsAcceptor::from(config);
        tokio::spawn(async move {
            loop {
                let (sock, peer) = match tcp.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        // Same policy as axum's TcpListener: back off on e.g. EMFILE.
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                if tx.is_closed() {
                    break;
                }
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(sock)).await {
                        Ok(Ok(stream)) => {
                            let _ = tx.send((stream, peer)).await;
                        }
                        Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                        Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
                    }
                });
            }
        });
        Ok(Self { rx, local })
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(conn) => conn,
            // The accept task only ends once we are dropped; never resolve.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

/// Logs how the main listener is protected, warning loudly when it is plain HTTP.
pub fn log_transport_security(config: &Config) {
    let https_url = config.public_url.starts_with("https://");
    match (&config.tls, config.behind_tls_proxy) {
        (Some(tls), _) => {
            tracing::info!(
                mtls = tls.client_ca.is_some(),
                require_client_cert = tls.require_client_cert,
                "TLS enabled on the main listener (CWMP, USP WebSocket, API, UI)"
            );
            if config.behind_tls_proxy {
                tracing::warn!("both `tls` and `behind_tls_proxy` are set; `tls` is used");
            }
            if !https_url {
                tracing::warn!(
                    public_url = %config.public_url,
                    "TLS is enabled but public_url is not https://; devices will be given plain-HTTP URLs"
                );
            }
        }
        (None, true) => {
            tracing::info!(
                "serving plain HTTP; `behind_tls_proxy` says a reverse proxy terminates TLS. \
                 Do not expose this listener directly."
            );
            if !https_url {
                tracing::warn!(
                    public_url = %config.public_url,
                    "`behind_tls_proxy` is set but public_url is not https://"
                );
            }
        }
        (None, false) => {
            tracing::warn!(
                "==================================================================================="
            );
            tracing::warn!(
                "INSECURE: TLS is not configured and `behind_tls_proxy` is not set. CWMP, USP \
                 WebSocket, the REST API and the UI are served over plain HTTP."
            );
            tracing::warn!(
                "Passwords, API tokens, session cookies, CPE credentials and device \
                 configuration travel unencrypted and can be read or altered on the network."
            );
            if config.cwmp.auth == crate::config::AuthMode::Basic {
                tracing::warn!(
                    "cwmp.auth = \"basic\" sends CPE passwords in cleartext on every session."
                );
            }
            tracing::warn!(
                "Configure [tls] (cert + key), or put a TLS reverse proxy in front and set \
                 behind_tls_proxy = true. Running like this is AT YOUR OWN RISK."
            );
            tracing::warn!(
                "==================================================================================="
            );
        }
    }
}
