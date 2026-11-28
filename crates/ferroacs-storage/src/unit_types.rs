//! Unit types and their parameter schemas.

use std::collections::BTreeMap;

use ferroacs_model::device::{Protocol, Quirk, Quirks};
use ferroacs_model::ids::{SoftwareVersion, UnitTypeId, UnitTypeName};
use ferroacs_model::param::ParameterPath;
use ferroacs_model::schema::{ParamDef, Schema};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sqlx::types::Json;

use crate::error::{StorageError, StorageResult, parse};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitType {
    pub id: UnitTypeId,
    pub name: UnitTypeName,
    pub vendor: String,
    pub description: String,
    pub protocol: Protocol,
    pub schema: Schema,
    pub quirks: Quirks,
    pub version_quirks: BTreeMap<String, Quirks>,
}

impl UnitType {
    /// Quirks for a software version: a version-specific entry replaces the unit type's
    /// (FreeACS `quirks.<unittype>.<version>` semantics).
    pub fn quirks_for(&self, version: Option<&SoftwareVersion>) -> &Quirks {
        version
            .and_then(|v| self.version_quirks.get(v.as_str()))
            .unwrap_or(&self.quirks)
    }
}

/// New unit type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewUnitType {
    pub name: UnitTypeName,
    pub vendor: String,
    pub description: String,
    pub protocol: Protocol,
}

struct Row {
    id: UnitTypeId,
    name: UnitTypeName,
    vendor: String,
    description: String,
    protocol: String,
    params: Json<BTreeMap<ParameterPath, ParamDef>>,
    quirks: Json<Vec<Quirk>>,
    version_quirks: Json<BTreeMap<String, Vec<Quirk>>>,
}

impl TryFrom<Row> for UnitType {
    type Error = StorageError;
    fn try_from(r: Row) -> StorageResult<Self> {
        Ok(Self {
            id: r.id,
            name: r.name,
            vendor: r.vendor,
            description: r.description,
            protocol: parse("unit_types", &r.protocol)?,
            schema: Schema::new(r.params.0.into_values()),
            quirks: Quirks(r.quirks.0.into_iter().collect()),
            version_quirks: r
                .version_quirks
                .0
                .into_iter()
                .map(|(k, v)| (k, Quirks(v.into_iter().collect())))
                .collect(),
        })
    }
}

pub async fn get(pool: &PgPool, id: UnitTypeId) -> StorageResult<UnitType> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: UnitTypeId", name AS "name: UnitTypeName", vendor, description, protocol,
                  params AS "params: Json<BTreeMap<ParameterPath, ParamDef>>",
                  quirks AS "quirks: Json<Vec<Quirk>>",
                  version_quirks AS "version_quirks: Json<BTreeMap<String, Vec<Quirk>>>"
           FROM unit_types WHERE id = $1"#,
        id as UnitTypeId,
    )
    .fetch_optional(pool)
    .await?
    .ok_or(StorageError::NotFound("unit type"))?
    .try_into()
}

pub async fn by_name(pool: &PgPool, name: &UnitTypeName) -> StorageResult<Option<UnitType>> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: UnitTypeId", name AS "name: UnitTypeName", vendor, description, protocol,
                  params AS "params: Json<BTreeMap<ParameterPath, ParamDef>>",
                  quirks AS "quirks: Json<Vec<Quirk>>",
                  version_quirks AS "version_quirks: Json<BTreeMap<String, Vec<Quirk>>>"
           FROM unit_types WHERE name = $1"#,
        name as &UnitTypeName,
    )
    .fetch_optional(pool)
    .await?
    .map(TryInto::try_into)
    .transpose()
}

pub async fn list(pool: &PgPool) -> StorageResult<Vec<UnitType>> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: UnitTypeId", name AS "name: UnitTypeName", vendor, description, protocol,
                  params AS "params: Json<BTreeMap<ParameterPath, ParamDef>>",
                  quirks AS "quirks: Json<Vec<Quirk>>",
                  version_quirks AS "version_quirks: Json<BTreeMap<String, Vec<Quirk>>>"
           FROM unit_types ORDER BY name"#,
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}

pub async fn create(pool: &PgPool, new: &NewUnitType) -> StorageResult<UnitTypeId> {
    sqlx::query_scalar!(
        r#"INSERT INTO unit_types (name, vendor, description, protocol) VALUES ($1, $2, $3, $4)
           RETURNING id AS "id: UnitTypeId""#,
        &new.name as &UnitTypeName,
        new.vendor,
        new.description,
        new.protocol.as_str(),
    )
    .fetch_one(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "unit type"))
}

/// Updates name/vendor/description.
pub async fn update(pool: &PgPool, id: UnitTypeId, new: &NewUnitType) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE unit_types SET name = $2, vendor = $3, description = $4, updated_at = now() WHERE id = $1",
        id as UnitTypeId,
        &new.name as &UnitTypeName,
        new.vendor,
        new.description,
    )
    .execute(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "unit type"))?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("unit type"));
    }
    Ok(())
}

/// Deletes a unit type. With `cascade = false` it fails if devices exist.
pub async fn delete(pool: &PgPool, id: UnitTypeId, cascade: bool) -> StorageResult<()> {
    let mut tx = pool.begin().await?;
    let devices = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM devices WHERE unit_type_id = $1"#,
        id as UnitTypeId
    )
    .fetch_one(&mut *tx)
    .await?;
    if devices > 0 && !cascade {
        return Err(StorageError::Conflict(format!(
            "unit type has {devices} devices; delete them first or cascade"
        )));
    }
    sqlx::query!(
        "DELETE FROM devices WHERE unit_type_id = $1",
        id as UnitTypeId
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!("DELETE FROM jobs WHERE unit_type_id = $1", id as UnitTypeId)
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "UPDATE groups SET parent_id = NULL WHERE unit_type_id = $1",
        id as UnitTypeId
    )
    .execute(&mut *tx)
    .await?;
    let n = sqlx::query!("DELETE FROM unit_types WHERE id = $1", id as UnitTypeId)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("unit type"));
    }
    tx.commit().await?;
    Ok(())
}

/// Inserts or replaces parameter definitions.
pub async fn upsert_params(pool: &PgPool, id: UnitTypeId, defs: &[ParamDef]) -> StorageResult<()> {
    let map: BTreeMap<&ParameterPath, &ParamDef> = defs.iter().map(|d| (&d.path, d)).collect();
    let n = sqlx::query!(
        "UPDATE unit_types SET params = params || $2, updated_at = now() WHERE id = $1",
        id as UnitTypeId,
        Json(&map) as _,
    )
    .execute(pool)
    .await?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("unit type"));
    }
    Ok(())
}

pub async fn delete_param(
    pool: &PgPool,
    id: UnitTypeId,
    path: &ParameterPath,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE unit_types SET params = params - $2::text, updated_at = now() WHERE id = $1",
        id as UnitTypeId,
        path.as_str(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn set_quirks(
    pool: &PgPool,
    id: UnitTypeId,
    quirks: &Quirks,
    version_quirks: &BTreeMap<String, Quirks>,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE unit_types SET quirks = $2, version_quirks = $3, updated_at = now() WHERE id = $1",
        id as UnitTypeId,
        Json(quirks) as _,
        Json(version_quirks) as _,
    )
    .execute(pool)
    .await?;
    Ok(())
}
