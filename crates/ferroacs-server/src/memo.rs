//! Version-keyed memo of unit type snapshots (ADR-0016).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use ferroacs_model::ids::UnitTypeId;
use ferroacs_storage::StorageResult;
use ferroacs_storage::unit_types::{self, UnitType};
use sqlx::PgPool;
use time::OffsetDateTime;

const MAX_ENTRIES: usize = 1024;

#[derive(Default)]
pub struct UnitTypeMemo {
    inner: Mutex<HashMap<UnitTypeId, (OffsetDateTime, Arc<UnitType>)>>,
}

impl UnitTypeMemo {
    /// Returns the snapshot of `id` at `version`, fetching it if the memo holds another version.
    pub async fn get(
        &self,
        pool: &PgPool,
        id: UnitTypeId,
        version: OffsetDateTime,
    ) -> StorageResult<Arc<UnitType>> {
        {
            let map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((v, ut)) = map.get(&id) {
                if *v == version {
                    return Ok(Arc::clone(ut));
                }
            }
        }
        let ut = Arc::new(unit_types::get(pool, id).await?);
        let mut map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_ENTRIES {
            map.clear();
        }
        map.insert(id, (version, Arc::clone(&ut)));
        Ok(ut)
    }
}
