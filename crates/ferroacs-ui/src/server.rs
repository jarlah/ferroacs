//! Server-side context for server functions.

#[cfg(feature = "ssr")]
#[derive(Clone)]
pub struct Ctx {
    pub pool: sqlx::PgPool,
}
