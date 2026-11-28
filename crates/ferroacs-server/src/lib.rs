//! ferroacs server library (the binary is a thin wrapper, so integration tests can start the
//! server in-process).

pub mod app;
pub mod config;
pub mod cwmp;
pub mod health;
pub mod memo;
pub mod provisioning;
pub mod rules;

use std::net::SocketAddr;

use axum::Router;
use axum::routing::{get, post};

pub use app::AppState;
pub use config::Config;

/// Builds the HTTP router.
pub fn router(state: AppState) -> Router {
    let limit = state.config.cwmp.max_body_bytes;
    Router::new()
        .route("/cwmp", post(cwmp::handle))
        .route("/tr069", post(cwmp::handle))
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .layer(axum::extract::DefaultBodyLimit::max(limit))
        .with_state(state)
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
    let state = AppState::new(pool, config, node_id);
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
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
    let state = AppState::new(pool, config, node_id);
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}
