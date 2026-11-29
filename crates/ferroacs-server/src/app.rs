//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::config::Config;
use crate::memo::UnitTypeMemo;
use crate::oidc::Providers;
use crate::oidc::cache::CachePolicy;

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub pool: PgPool,
    pub config: Config,
    pub node_id: String,
    pub unit_types: UnitTypeMemo,
    pub rules: crate::rules::RulesMemo,
    /// Outgoing HTTP (connection requests, webhooks).
    pub http: reqwest::Client,
    /// The STUN socket, once bound; UDP connection requests are sent from it (cr.rs).
    pub stun_socket: std::sync::OnceLock<Arc<tokio::net::UdpSocket>>,
    /// The configured OIDC providers; `None` without `[oidc]`.
    pub oidc: Option<Arc<crate::oidc::Providers>>,
    /// Leptos options for the UI.
    #[cfg(feature = "ui")]
    pub leptos: leptos::config::LeptosOptions,
    /// USP MTP hub (node-local WebSockets, MQTT client).
    pub usp: crate::usp::Hub,
    /// Bound syslog address (tests use port 0).
    pub syslog_addr: std::sync::OnceLock<std::net::SocketAddr>,
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub fn new(pool: PgPool, config: Config, node_id: String) -> anyhow::Result<Self> {
        // TLS for outgoing HTTPS (webhooks, https connection-request URLs); idempotent.
        let _ = rustls::crypto::ring::default_provider().install_default();
        // Metrics recorder before anything records (idempotent, process-wide).
        crate::metrics::install();
        let oidc = config
            .oidc
            .as_ref()
            .map(|c| Providers::new(c, CachePolicy::default()).map(Arc::new))
            .transpose()?;
        Ok(Self(Arc::new(Inner {
            pool,
            node_id,
            oidc,
            unit_types: UnitTypeMemo::default(),
            rules: crate::rules::RulesMemo::default(),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap_or_default(),
            stun_socket: std::sync::OnceLock::new(),
            syslog_addr: std::sync::OnceLock::new(),
            usp: crate::usp::Hub::new(&config.usp.endpoint_id),
            #[cfg(feature = "ui")]
            leptos: leptos::config::LeptosOptions::builder()
                .output_name("ferroacs")
                .site_root(config.ui_site_root.clone())
                .site_pkg_dir("pkg")
                .build(),
            config,
        })))
    }
}

#[cfg(feature = "ui")]
impl axum::extract::FromRef<AppState> for leptos::config::LeptosOptions {
    fn from_ref(s: &AppState) -> Self {
        s.leptos.clone()
    }
}
