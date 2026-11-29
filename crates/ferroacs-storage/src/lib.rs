//! PostgreSQL/TimescaleDB storage. Every query is a compile-time checked `sqlx::query!` /
//! `query_as!`; the offline metadata lives in `.sqlx/` at the workspace root.
//!
//! Values cross this boundary as model newtypes: raw strings from the database are parsed
//! (and rejected as [`StorageError::Corrupt`]) here, never further in.

pub mod commands;
pub mod cr_queue;
pub mod devices;
pub mod error;
pub mod events;
pub mod files;
pub mod groups;
pub mod jobs;
pub mod jobs_admin;
pub mod leases;
pub mod maintenance;
pub mod nodes;
pub mod oidc;
pub mod profiles;
pub mod reports;
pub mod sessions;
pub mod syslog;
pub mod unit_types;
pub mod users;
pub mod usp;

pub use error::{StorageError, StorageResult};

use sqlx::postgres::{PgPool, PgPoolOptions};

/// Embedded migrations (`crates/ferroacs-storage/migrations`).
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Connects and applies pending migrations.
pub async fn connect(url: &str, max_connections: u32) -> StorageResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(url)
        .await?;
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// `/readyz` check.
pub async fn ping(pool: &PgPool) -> StorageResult<()> {
    sqlx::query!("SELECT 1 AS one").fetch_one(pool).await?;
    Ok(())
}
