//! Profiles: desired values, service window, firmware target and rules per unit type.

use std::collections::BTreeMap;

use ferroacs_model::ids::{FileId, ProfileId, ProfileName, UnitTypeId};
use ferroacs_model::param::{ParameterPath, TypedValue};
use ferroacs_model::window::ServiceWindowPolicy;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sqlx::types::Json;

use crate::error::{StorageError, StorageResult};

pub type Values = BTreeMap<ParameterPath, TypedValue>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub id: ProfileId,
    pub unit_type_id: UnitTypeId,
    pub name: ProfileName,
    pub params: Values,
    pub service_window: ServiceWindowPolicy,
    pub firmware_file_id: Option<FileId>,
    pub rules: String,
}

struct Row {
    id: ProfileId,
    unit_type_id: UnitTypeId,
    name: ProfileName,
    params: Json<Values>,
    service_window: Json<ServiceWindowPolicy>,
    firmware_file_id: Option<FileId>,
    rules: String,
}

impl From<Row> for Profile {
    fn from(r: Row) -> Self {
        Self {
            id: r.id,
            unit_type_id: r.unit_type_id,
            name: r.name,
            params: r.params.0,
            service_window: r.service_window.0,
            firmware_file_id: r.firmware_file_id,
            rules: r.rules,
        }
    }
}

pub async fn get(pool: &PgPool, id: ProfileId) -> StorageResult<Profile> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: ProfileId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: ProfileName",
                  params AS "params: Json<Values>", service_window AS "service_window: Json<ServiceWindowPolicy>",
                  firmware_file_id AS "firmware_file_id: FileId", rules
           FROM profiles WHERE id = $1"#,
        id as ProfileId
    )
    .fetch_optional(pool)
    .await?
    .map(Profile::from)
    .ok_or(StorageError::NotFound("profile"))
}

pub async fn list(pool: &PgPool, unit_type: UnitTypeId) -> StorageResult<Vec<Profile>> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: ProfileId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: ProfileName",
                  params AS "params: Json<Values>", service_window AS "service_window: Json<ServiceWindowPolicy>",
                  firmware_file_id AS "firmware_file_id: FileId", rules
           FROM profiles WHERE unit_type_id = $1 ORDER BY name"#,
        unit_type as UnitTypeId
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(Profile::from)
    .collect())
}

pub async fn by_name(
    pool: &PgPool,
    unit_type: UnitTypeId,
    name: &ProfileName,
) -> StorageResult<Option<Profile>> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: ProfileId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: ProfileName",
                  params AS "params: Json<Values>", service_window AS "service_window: Json<ServiceWindowPolicy>",
                  firmware_file_id AS "firmware_file_id: FileId", rules
           FROM profiles WHERE unit_type_id = $1 AND name = $2"#,
        unit_type as UnitTypeId,
        name as &ProfileName,
    )
    .fetch_optional(pool)
    .await?
    .map(Profile::from))
}

pub async fn create(
    pool: &PgPool,
    unit_type: UnitTypeId,
    name: &ProfileName,
) -> StorageResult<ProfileId> {
    sqlx::query_scalar!(
        r#"INSERT INTO profiles (unit_type_id, name) VALUES ($1, $2) RETURNING id AS "id: ProfileId""#,
        unit_type as UnitTypeId,
        name as &ProfileName,
    )
    .fetch_one(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "profile"))
}

/// Replaces the profile's settings. `rules` must already be validated by `ferroacs-rules`.
pub async fn update(pool: &PgPool, p: &Profile) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE profiles SET name = $2, params = $3, service_window = $4, firmware_file_id = $5, rules = $6, updated_at = now()
         WHERE id = $1",
        p.id as ProfileId,
        &p.name as &ProfileName,
        Json(&p.params) as _,
        Json(&p.service_window) as _,
        p.firmware_file_id as Option<FileId>,
        p.rules,
    )
    .execute(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "profile"))?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("profile"));
    }
    Ok(())
}

pub async fn set_param(
    pool: &PgPool,
    id: ProfileId,
    path: &ParameterPath,
    value: &TypedValue,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE profiles SET params = params || jsonb_build_object($2::text, $3::jsonb), updated_at = now() WHERE id = $1",
        id as ProfileId,
        path.as_str(),
        Json(value) as _,
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn delete_param(pool: &PgPool, id: ProfileId, path: &ParameterPath) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE profiles SET params = params - $2::text, updated_at = now() WHERE id = $1",
        id as ProfileId,
        path.as_str(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn delete(pool: &PgPool, id: ProfileId) -> StorageResult<()> {
    let n = sqlx::query!("DELETE FROM profiles WHERE id = $1", id as ProfileId)
        .execute(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_foreign_key_violation() => {
                StorageError::Conflict("profile still has devices".into())
            }
            e => StorageError::Db(e),
        })?
        .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("profile"));
    }
    Ok(())
}
