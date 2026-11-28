//! MQTT MTP (TR-369 §11.5) over an external broker, MQTT 5. All nodes share the controller
//! topic through `$share/ferroacs/<topic>`, so each record is processed by one node.
//!
//! TLS uses our own `rustls` 0.23 + `tokio-rustls` tunnel instead of `rumqttc`'s built-in TLS
//! feature, which still depends on older `rustls-webpki` / `rustls-pemfile` crates.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use ferroacs_usp::mtp::{Mtp, MtpError};
use rumqttc::v5::mqttbytes::QoS;
use rumqttc::v5::mqttbytes::v5::{Packet, PublishProperties};
use rumqttc::v5::{AsyncClient, Event, MqttOptions};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use crate::app::AppState;
use crate::config::{MqttConfig, MqttTlsConfig};

pub struct MqttMtp {
    client: AsyncClient,
    /// Our topic, set as Response Topic on everything we publish.
    topic: String,
}

impl Mtp for MqttMtp {
    type Address = String;
    async fn send(&self, topic: &String, record: Vec<u8>) -> Result<(), MtpError> {
        let props = PublishProperties {
            response_topic: Some(self.topic.clone()),
            content_type: Some("usp.msg".into()),
            ..PublishProperties::default()
        };
        self.client
            .publish_with_properties(topic.clone(), QoS::AtLeastOnce, false, record, props)
            .await
            .map_err(|e| MtpError::Transport(e.to_string()))
    }
}

/// Builds a rustls [`ClientConfig`] from [`MqttTlsConfig`] using the `ring` provider.
pub fn build_tls_config(tls: &MqttTlsConfig) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_path) = &tls.ca_cert {
        let mut added = 0usize;
        for cert in CertificateDer::pem_file_iter(ca_path)
            .with_context(|| format!("reading MQTT CA cert {}", ca_path.display()))?
        {
            let cert = cert.with_context(|| format!("parsing PEM cert {}", ca_path.display()))?;
            roots
                .add(cert)
                .with_context(|| format!("invalid CA cert in {}", ca_path.display()))?;
            added += 1;
        }
        if added == 0 {
            bail!("no certificates found in {}", ca_path.display());
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?
        .with_root_certificates(roots);
    let config = match (&tls.client_cert, &tls.client_key) {
        (Some(cert_path), Some(key_path)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
                .with_context(|| format!("reading MQTT client cert {}", cert_path.display()))?
                .collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("parsing MQTT client cert {}", cert_path.display()))?;
            if certs.is_empty() {
                bail!("no certificates found in {}", cert_path.display());
            }
            let key = PrivateKeyDer::from_pem_file(key_path)
                .with_context(|| format!("reading MQTT client key {}", key_path.display()))?;
            builder
                .with_client_auth_cert(certs, key)
                .context("configuring MQTT client auth")?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => bail!("both mqtt.tls.client_cert and mqtt.tls.client_key must be set together"),
    };
    Ok(Arc::new(config))
}

/// Spawns a loopback TLS bridge to `(host, port)` and returns the local port `rumqttc` connects to.
async fn spawn_tls_bridge(host: String, port: u16, tls: &MqttTlsConfig) -> anyhow::Result<u16> {
    let client_cfg = build_tls_config(tls)?;
    let sni = tls.server_name.clone().unwrap_or_else(|| host.clone());
    let server_name = ServerName::try_from(sni.clone())
        .map_err(|e| anyhow::anyhow!("invalid MQTT TLS server_name {sni:?}: {e}"))?;
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let local_port = listener.local_addr()?.port();
    let connector = TlsConnector::from(client_cfg);
    tokio::spawn(async move {
        loop {
            let Ok((mut local, peer)) = listener.accept().await else {
                break;
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            let connector = connector.clone();
            let host = host.clone();
            let server_name = server_name.clone();
            tokio::spawn(async move {
                let tcp = match TcpStream::connect((host.as_str(), port)).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(host = %host, port, error = %e, "MQTT TLS upstream connect failed");
                        return;
                    }
                };
                let mut upstream = match connector.connect(server_name, tcp).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(host = %host, port, error = %e, "MQTT TLS handshake failed");
                        return;
                    }
                };
                let _ = tokio::io::copy_bidirectional(&mut local, &mut upstream).await;
            });
        }
    });
    Ok(local_port)
}

/// Connects to the broker and processes incoming records until the process exits.
pub async fn start(state: AppState, cfg: MqttConfig) {
    let (connect_host, connect_port) = match &cfg.tls {
        Some(tls) => match spawn_tls_bridge(cfg.host.clone(), cfg.port, tls).await {
            Ok(port) => ("127.0.0.1".to_owned(), port),
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "MQTT TLS setup failed; MQTT MTP disabled");
                return;
            }
        },
        None => (cfg.host.clone(), cfg.port),
    };
    let mut opts = MqttOptions::new(
        format!("ferroacs-{}", state.node_id),
        connect_host,
        connect_port,
    );
    opts.set_keep_alive(Duration::from_secs(30));
    if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
        opts.set_credentials(u.clone(), p.clone());
    }
    let (client, mut eventloop) = AsyncClient::new(opts, 1024);
    let _ = state.usp.mqtt.set(MqttMtp {
        client: client.clone(),
        topic: cfg.topic.clone(),
    });
    let shared = format!("$share/ferroacs/{}", cfg.topic);
    loop {
        match eventloop.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                tracing::info!(
                    host = %cfg.host,
                    port = cfg.port,
                    tls = cfg.tls.is_some(),
                    topic = %cfg.topic,
                    "MQTT MTP connected"
                );
                if let Err(e) = client.subscribe(shared.clone(), QoS::AtLeastOnce).await {
                    tracing::error!(error = %e, "MQTT subscribe failed");
                }
            }
            Ok(Event::Incoming(Packet::Publish(p))) => {
                let response_topic = p
                    .properties
                    .as_ref()
                    .and_then(|pr| pr.response_topic.clone());
                let st = state.clone();
                tokio::spawn(async move {
                    let fut = Box::pin(super::handle_record(
                        &st,
                        &p.payload,
                        super::Via::Mqtt { response_topic },
                    ));
                    if let Err(e) = fut.await {
                        tracing::warn!(error = %format!("{e:#}"), "USP/MQTT record handling failed");
                    }
                });
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "MQTT connection error; retrying");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tls_config_uses_webpki_roots() {
        assert!(build_tls_config(&MqttTlsConfig::default()).is_ok());
    }

    #[test]
    fn rejects_half_configured_mtls() {
        let cfg = MqttTlsConfig {
            client_cert: Some("client.pem".into()),
            ..MqttTlsConfig::default()
        };
        assert!(build_tls_config(&cfg).is_err());
    }
}
