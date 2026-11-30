#![recursion_limit = "256"]
//! ferroacs server library (the binary is a thin wrapper, so integration tests can start the
//! server in-process).

use axum::serve::ListenerExt as _;

pub mod admin;
pub mod api;
pub mod app;
pub mod config;
pub mod cr;
pub mod cwmp;
pub mod files;
pub mod health;
pub mod mail;
pub mod maintenance;
pub mod memo;
pub mod metrics;
pub mod oidc;
pub mod provisioning;
pub mod rules;
pub mod stun;
pub mod syslog;
pub mod tls;
pub mod triggers;
#[cfg(feature = "ui")]
pub mod ui;
pub mod uploads;
pub mod usp;

use std::net::SocketAddr;

use axum::Router;
use axum::routing::{get, post, put};

pub use app::AppState;
pub use config::Config;

/// Stack for each runtime thread. The UI renders deeply nested view types, and in unoptimized
/// builds a signed-in page overflows tokio's default of 2 MiB. Only the pages a thread
/// touches take memory.
const THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

/// The runtime the server runs on.
pub fn runtime() -> tokio::runtime::Builder {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.thread_stack_size(THREAD_STACK_BYTES).enable_all();
    runtime
}

/// Builds the HTTP router.
pub fn router(state: AppState) -> Router {
    let limit = state.config.cwmp.max_body_bytes;
    let r: Router<AppState> = Router::new()
        .nest("/api/v1", api::router())
        .route("/cwmp", post(cwmp::handle))
        .route("/tr069", post(cwmp::handle))
        .route("/files/{id}/{name}", get(files::download))
        .route(
            "/uploads/{id}/{token}",
            put(uploads::receive).post(uploads::receive),
        )
        .route("/usp", get(usp::ws::handler))
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .route("/metrics", get(metrics::handler))
        .layer(axum::middleware::from_fn(metrics::track))
        .layer(axum::extract::DefaultBodyLimit::max(limit));
    // Outside the layers above: they only cover routes added before them.
    let r = if state.oidc.is_some() {
        let oidc = oidc::login::routes().merge(oidc::backchannel::routes());
        r.merge(oidc.layer(axum::middleware::from_fn(metrics::track)))
    } else {
        r
    };
    #[cfg(feature = "ui")]
    let r = ui::mount(r, &state);
    r.with_state(state)
}

/// Serves a prepared state (integration tests keep a handle to it).
pub async fn serve_state(
    state: AppState,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let tls = tls_config(&state.config)?;
    run_http(state, listener, tls, shutdown).await
}

/// Builds the rustls config when `[tls]` is set, so bad certificates fail at startup.
fn tls_config(config: &Config) -> anyhow::Result<Option<std::sync::Arc<rustls::ServerConfig>>> {
    config
        .tls
        .as_ref()
        .map(tls::build_server_config)
        .transpose()
}

/// Runs the HTTP(S) server on `listener` until `shutdown` resolves.
async fn run_http(
    state: AppState,
    listener: tokio::net::TcpListener,
    tls: Option<std::sync::Arc<rustls::ServerConfig>>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    if let Some(providers) = &state.oidc {
        providers.spawn_refresh();
    }
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    match tls {
        Some(cfg) => {
            // `tap_io` gives the listener axum's generic `ConnectInfo<SocketAddr>` support.
            let listener = tls::TlsListener::new(listener, cfg)?.tap_io(|_| {});
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown)
                .await?;
        }
        None => {
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown)
                .await?;
        }
    }
    Ok(())
}

/// Serves on an existing pool (used by integration tests).
pub async fn serve_with_pool(
    pool: sqlx::PgPool,
    config: Config,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let node_id = config
        .node_id
        .clone()
        .unwrap_or_else(|| format!("node-{}", uuid::Uuid::new_v4().simple()));
    let tls = tls_config(&config)?;
    tls::log_transport_security(&config);
    if let Some(oidc) = &config.oidc {
        oidc.log_warnings();
    }
    let state = AppState::new(pool, config, node_id)?;
    api::bootstrap_admin(&state).await?;
    api::report_unexpiring_tokens(&state).await?;
    api::report_unknown_scope_names(&state).await?;
    start_udp_services(&state).await?;
    // Node heartbeat for the cluster view.
    let hb = state.clone();
    tokio::spawn(async move {
        let started = time::OffsetDateTime::now_utc();
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into());
        let mut t = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            t.tick().await;
            if let Err(e) = ferroacs_storage::nodes::heartbeat(
                &hb.pool,
                &hb.node_id,
                &host,
                env!("CARGO_PKG_VERSION"),
                started,
            )
            .await
            {
                tracing::warn!(error = %e, "node heartbeat failed");
            }
        }
    });
    // Cross-node WebSocket delivery (holds one LISTEN connection).
    tokio::spawn(usp::outbox_listener(state.clone()));
    spawn_workers(&state);
    run_http(state, listener, tls, shutdown).await
}

/// Binds the STUN server (TR-111) if enabled.
pub async fn start_udp_services(state: &AppState) -> anyhow::Result<()> {
    if state.config.stun.enabled {
        let socket =
            std::sync::Arc::new(tokio::net::UdpSocket::bind(state.config.stun.listen).await?);
        tracing::info!(listen = %cr::describe(socket.local_addr().ok()), "STUN server listening");
        let _ = state.stun_socket.set(std::sync::Arc::clone(&socket));
        tokio::spawn(stun::run(state.clone(), socket));
    }
    if state.config.syslog.enabled {
        let socket =
            std::sync::Arc::new(tokio::net::UdpSocket::bind(state.config.syslog.listen).await?);
        tracing::info!(listen = %cr::describe(socket.local_addr().ok()), "syslog server listening");
        let _ = state.syslog_addr.set(socket.local_addr()?);
        tokio::spawn(syslog::run(state.clone(), socket));
    }
    // USP: the MQTT MTP.
    if let Some(m) = state.config.usp.mqtt.clone() {
        tokio::spawn(usp::mqtt::start(state.clone(), m));
    }
    Ok(())
}

/// Starts background workers on this node (all nodes may run them; leases pick one).
pub fn spawn_workers(state: &AppState) {
    if !state.config.workers {
        return;
    }
    tokio::spawn(cr::worker(state.clone()));
    tokio::spawn(triggers::worker(state.clone()));
    tokio::spawn(maintenance::worker(state.clone()));
    tokio::spawn(ferroacs_jobs::run(
        state.pool.clone(),
        state.node_id.clone(),
        std::time::Duration::from_secs(10),
    ));
}

/// Connects to the database, migrates, and serves until `shutdown` resolves.
pub async fn serve(
    config: Config,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let pool = ferroacs_storage::connect(&config.database_url, config.db_max_connections).await?;
    let node_id = config
        .node_id
        .clone()
        .unwrap_or_else(|| format!("node-{}", uuid::Uuid::new_v4().simple()));
    serve_with_pool(
        pool,
        Config {
            node_id: Some(node_id),
            ..config
        },
        listener,
        shutdown,
    )
    .await
}
