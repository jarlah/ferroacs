//! Server configuration (TOML file + environment overrides).

use std::net::SocketAddr;
use std::path::Path;

use serde::Deserialize;

use crate::oidc::OidcConfig;

/// How CPEs authenticate to the ACS (P-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    None,
    Basic,
    #[default]
    Digest,
}

/// What happens when an unknown device informs (P-05, P-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Registration {
    /// Unknown devices get an InformResponse and nothing else (FreeACS default).
    #[default]
    Off,
    /// Register devices whose ProductClass names an existing unit type (default profile).
    KnownUnitTypes,
    /// FreeACS discovery mode: also create the unit type and default profile.
    Discovery,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CwmpConfig {
    pub auth: AuthMode,
    pub realm: String,
    /// Shared ACS credentials accepted from every CPE; per-device credentials take precedence.
    pub username: Option<String>,
    pub password: Option<String>,
    /// Require the same credentials for file downloads (FreeACS `file.auth.used`).
    pub file_auth: bool,
    /// Maximum accepted request body.
    pub max_body_bytes: usize,
}

impl Default for CwmpConfig {
    fn default() -> Self {
        Self {
            auth: AuthMode::Digest,
            realm: "ferroacs".into(),
            username: None,
            password: None,
            file_auth: false,
            max_body_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProvisioningConfig {
    pub registration: Registration,
    /// Append the hardware version to discovered unit type names.
    pub append_hw_version: bool,
    /// Devices whose id contains one of these strings are never auto-registered.
    pub discovery_blocklist: Vec<String>,
    /// Cluster-wide concurrent download limit.
    pub concurrent_download_limit: i64,
}

impl Default for ProvisioningConfig {
    fn default() -> Self {
        Self {
            registration: Registration::Off,
            append_hw_version: false,
            discovery_blocklist: Vec::new(),
            concurrent_download_limit: 1_000_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpServiceConfig {
    pub enabled: bool,
    pub listen: SocketAddr,
}

/// USP controller settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UspConfig {
    /// This controller's endpoint id (TR-369 §3.3).
    pub endpoint_id: String,
    /// Serve the WebSocket MTP at `/usp`.
    pub websocket: bool,
    pub mqtt: Option<MqttConfig>,
}

impl Default for UspConfig {
    fn default() -> Self {
        Self {
            endpoint_id: "proto::ferroacs".into(),
            websocket: true,
            mqtt: None,
        }
    }
}

/// MQTT MTP: an external broker (mosquitto is the documented default).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MqttConfig {
    pub host: String,
    #[serde(default = "default_mqtt_port")]
    pub port: u16,
    /// Topic agents publish to; nodes share it via `$share/ferroacs/<topic>`.
    #[serde(default = "default_mqtt_topic")]
    pub topic: String,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Connect over TLS (rustls 0.23). When set, `port` is typically 8883.
    #[serde(default)]
    pub tls: Option<MqttTlsConfig>,
}

/// TLS settings for the MQTT broker connection.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MqttTlsConfig {
    /// PEM CA bundle; defaults to Mozilla roots (webpki-roots) when unset.
    pub ca_cert: Option<std::path::PathBuf>,
    /// PEM client certificate chain for mutual TLS.
    pub client_cert: Option<std::path::PathBuf>,
    /// PEM client private key for mutual TLS (required when `client_cert` is set).
    pub client_key: Option<std::path::PathBuf>,
    /// Override the TLS SNI / verification server name (defaults to `mqtt.host`).
    pub server_name: Option<String>,
}

/// Native TLS on the main listener (CWMP, USP WebSocket, API, UI).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTlsConfig {
    /// PEM certificate chain (leaf first, e.g. `fullchain.pem`).
    pub cert: std::path::PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key: std::path::PathBuf,
    /// PEM CA bundle for client certificates (mutual TLS). When set, clients are asked for a
    /// certificate and any certificate they present must chain to this CA.
    #[serde(default)]
    pub client_ca: Option<std::path::PathBuf>,
    /// Reject clients without a valid certificate (requires `client_ca`).
    #[serde(default)]
    pub require_client_cert: bool,
}

fn default_mqtt_port() -> u16 {
    1883
}

fn default_mqtt_topic() -> String {
    "usp/controller/ferroacs".into()
}

/// Outgoing e-mail for trigger notifications.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    pub from: String,
    pub username: Option<String>,
    pub password: Option<String>,
    /// `starttls` (default), `tls` or `none` (local relays only).
    #[serde(default = "default_smtp_security")]
    pub security: String,
}

fn default_smtp_port() -> u16 {
    587
}

fn default_smtp_security() -> String {
    "starttls".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    /// Serve HTTPS on `listen`. Without it the listener is plain HTTP.
    pub tls: Option<ServerTlsConfig>,
    /// Plain HTTP on `listen` is intentional: a reverse proxy in front terminates TLS.
    /// Only silences the startup warning; it changes nothing else.
    pub behind_tls_proxy: bool,
    /// Base URL devices use to reach this ACS (file downloads, USP).
    pub public_url: String,
    pub database_url: String,
    pub db_max_connections: u32,
    /// Secret for digest nonces and UI sessions; must be identical on all nodes.
    pub secret_key: String,
    pub node_id: Option<String>,
    pub cwmp: CwmpConfig,
    pub provisioning: ProvisioningConfig,
    pub stun: UdpServiceConfig,
    pub syslog: UdpServiceConfig,
    /// Run background workers (job rules, kicks, triggers, retention) on this node.
    pub workers: bool,
    pub smtp: Option<SmtpConfig>,
    pub usp: UspConfig,
    /// Directory with the compiled UI (`cargo leptos build` output).
    pub ui_site_root: String,
    /// Where syslog messages are spooled while the database is unavailable (S-03).
    pub spool_dir: std::path::PathBuf,
    /// Bearer token required for `GET /metrics` (open when unset).
    pub metrics_token: Option<String>,
    /// Delete completed jobs older than this many days (J-18, 0 disables cleanup).
    pub job_retention_days: u32,
    /// OpenID Connect providers (design/OIDC.md). When set, people sign in through them and
    /// password login is off.
    pub oidc: Option<OidcConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            tls: None,
            behind_tls_proxy: false,
            public_url: "http://localhost:8080".into(),
            database_url: "postgres://ferroacs:ferroacs@localhost:5433/ferroacs".into(),
            db_max_connections: 32,
            secret_key: String::new(),
            node_id: None,
            cwmp: CwmpConfig::default(),
            provisioning: ProvisioningConfig::default(),
            stun: UdpServiceConfig {
                enabled: true,
                listen: SocketAddr::from(([0, 0, 0, 0], 3478)),
            },
            syslog: UdpServiceConfig {
                enabled: true,
                listen: SocketAddr::from(([0, 0, 0, 0], 5514)),
            },
            workers: true,
            smtp: None,
            usp: UspConfig::default(),
            ui_site_root: "target/site".into(),
            spool_dir: std::path::PathBuf::from("spool"),
            metrics_token: None,
            job_retention_days: 90,
            oidc: None,
        }
    }
}

impl Config {
    /// Browsers reach this server over HTTPS, so cookies get the `Secure` attribute.
    pub fn secure_cookies(&self) -> bool {
        self.tls.is_some() || self.behind_tls_proxy
    }

    /// The browser-facing base URL that OIDC redirect URIs are built on, without a
    /// trailing slash.
    pub fn oidc_public_url(&self) -> &str {
        self.oidc
            .as_ref()
            .and_then(|o| o.public_url.as_deref())
            .unwrap_or(&self.public_url)
            .trim_end_matches('/')
    }

    /// Loads the configuration the server runs with.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut cfg = Self::load_for_admin(path)?;
        cfg.apply_serve_settings()?;
        Ok(cfg)
    }

    /// Loads what the admin subcommands need: the file, the environment overrides and `[oidc]`.
    /// The checks that only matter when serving (secrets, TLS, listeners) are skipped.
    pub fn load_for_admin(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut cfg: Self = match path {
            Some(p) => toml::from_str(&std::fs::read_to_string(p)?)?,
            None => Self::default(),
        };
        // FERROACS_DATABASE_URL always wins; the generic DATABASE_URL (exported by the dev shell
        // for sqlx) is only a fallback when no config file was given.
        if let Ok(url) = std::env::var("FERROACS_DATABASE_URL") {
            cfg.database_url = url;
        } else if let (None, Ok(url)) = (path, std::env::var("DATABASE_URL")) {
            cfg.database_url = url;
        }
        if let Some(oidc) = &mut cfg.oidc {
            oidc.validate()?;
            oidc.load_secrets(|name| std::env::var(name).ok());
        }
        Ok(cfg)
    }

    fn apply_serve_settings(&mut self) -> anyhow::Result<()> {
        let cfg = self;
        if let Ok(k) = std::env::var("FERROACS_SECRET_KEY") {
            cfg.secret_key = k;
        }
        match (
            std::env::var_os("FERROACS_TLS_CERT"),
            std::env::var_os("FERROACS_TLS_KEY"),
        ) {
            (Some(cert), Some(key)) => {
                let prev = cfg.tls.take();
                cfg.tls = Some(ServerTlsConfig {
                    cert: cert.into(),
                    key: key.into(),
                    client_ca: prev.as_ref().and_then(|t| t.client_ca.clone()),
                    require_client_cert: prev.is_some_and(|t| t.require_client_cert),
                });
            }
            (None, None) => {}
            _ => anyhow::bail!("FERROACS_TLS_CERT and FERROACS_TLS_KEY must be set together"),
        }
        if let Ok(v) = std::env::var("FERROACS_BEHIND_TLS_PROXY") {
            cfg.behind_tls_proxy = matches!(v.as_str(), "1" | "true" | "yes");
        }
        if let Some(tls) = &cfg.tls
            && tls.require_client_cert
            && tls.client_ca.is_none()
        {
            anyhow::bail!("tls.require_client_cert needs tls.client_ca");
        }
        if let Err(e) = ferroacs_model::ids::EndpointId::try_from(cfg.usp.endpoint_id.as_str()) {
            anyhow::bail!("usp.endpoint_id: {e}");
        }
        if cfg.secret_key.len() < 16 {
            anyhow::bail!(
                "secret_key must be set (>= 16 chars) in the config or FERROACS_SECRET_KEY"
            );
        }
        if let Some(oidc) = &cfg.oidc {
            oidc.require_secrets()?;
            let url = cfg.oidc_public_url();
            if !reqwest::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) {
                anyhow::bail!(
                    "oidc.public_url (or public_url) must be an http(s) URL browsers can reach, not {url:?}"
                );
            }
        }
        if cfg.cwmp.auth != AuthMode::None && cfg.cwmp.username.is_none() {
            tracing::warn!(
                "cwmp.auth is enabled but no shared credentials are configured; only devices with per-device credentials can connect"
            );
        }
        Ok(())
    }
}
