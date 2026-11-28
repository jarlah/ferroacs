//! Shared application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::config::Config;
use crate::memo::UnitTypeMemo;

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

pub struct Inner {
    pub pool: PgPool,
    pub config: Config,
    pub node_id: String,
    pub unit_types: UnitTypeMemo,
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub fn new(pool: PgPool, config: Config, node_id: String) -> Self {
        Self(Arc::new(Inner {
            pool,
            config,
            node_id,
            unit_types: UnitTypeMemo::default(),
        }))
    }
}
