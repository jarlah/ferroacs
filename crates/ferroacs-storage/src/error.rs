use ferroacs_model::ids::InvalidValue;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("{0} not found")]
    NotFound(&'static str),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("the credential or identity behind this request has been revoked")]
    Revoked,
    #[error(transparent)]
    Invalid(#[from] InvalidValue),
    #[error("corrupt row in {table}: {reason}")]
    Corrupt { table: &'static str, reason: String },
}

impl StorageError {
    pub fn corrupt(table: &'static str, reason: impl std::fmt::Display) -> Self {
        Self::Corrupt {
            table,
            reason: reason.to_string(),
        }
    }

    /// Maps unique-violation errors to [`StorageError::Conflict`].
    pub fn from_write(e: sqlx::Error, what: &str) -> Self {
        match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                Self::Conflict(format!("{what} already exists"))
            }
            sqlx::Error::Database(d) if d.is_foreign_key_violation() => Self::Conflict(format!(
                "{what} is referenced by or references a missing row"
            )),
            _ => Self::Db(e),
        }
    }
}

pub type StorageResult<T> = Result<T, StorageError>;

pub(crate) fn parse<T: std::str::FromStr<Err = InvalidValue>>(
    table: &'static str,
    s: &str,
) -> StorageResult<T> {
    s.parse()
        .map_err(|e: InvalidValue| StorageError::corrupt(table, e))
}
