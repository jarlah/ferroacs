//! Groups. The effective filter (own ⊕ ancestors) and its jsonpath rendering are stored on the
//! row and recomputed for the whole subtree on every change, so job selection and device
//! queries never walk the hierarchy.

use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{GroupId, GroupName, ProfileId, UnitTypeId};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};

use crate::error::{StorageError, StorageResult};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    pub unit_type_id: UnitTypeId,
    pub name: GroupName,
    pub description: String,
    pub parent_id: Option<GroupId>,
    pub profile_id: Option<ProfileId>,
    pub filter: GroupFilter,
    pub effective_filter: GroupFilter,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupInput {
    pub name: GroupName,
    pub description: String,
    pub parent_id: Option<GroupId>,
    pub profile_id: Option<ProfileId>,
    pub filter: GroupFilter,
}

struct Row {
    id: GroupId,
    unit_type_id: UnitTypeId,
    name: GroupName,
    description: String,
    parent_id: Option<GroupId>,
    profile_id: Option<ProfileId>,
    filter: Json<GroupFilter>,
    effective_filter: Json<GroupFilter>,
}

impl From<Row> for Group {
    fn from(r: Row) -> Self {
        Self {
            id: r.id,
            unit_type_id: r.unit_type_id,
            name: r.name,
            description: r.description,
            parent_id: r.parent_id,
            profile_id: r.profile_id,
            filter: r.filter.0,
            effective_filter: r.effective_filter.0,
        }
    }
}

pub async fn get(pool: &PgPool, id: GroupId) -> StorageResult<Group> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: GroupId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: GroupName",
                  description, parent_id AS "parent_id: GroupId", profile_id AS "profile_id: ProfileId",
                  filter AS "filter: Json<GroupFilter>", effective_filter AS "effective_filter: Json<GroupFilter>"
           FROM groups WHERE id = $1"#,
        id as GroupId
    )
    .fetch_optional(pool)
    .await?
    .map(Group::from)
    .ok_or(StorageError::NotFound("group"))
}

pub async fn list(pool: &PgPool, unit_type: UnitTypeId) -> StorageResult<Vec<Group>> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: GroupId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: GroupName",
                  description, parent_id AS "parent_id: GroupId", profile_id AS "profile_id: ProfileId",
                  filter AS "filter: Json<GroupFilter>", effective_filter AS "effective_filter: Json<GroupFilter>"
           FROM groups WHERE unit_type_id = $1 ORDER BY name"#,
        unit_type as UnitTypeId
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(Group::from)
    .collect())
}

async fn parent_effective(
    tx: &mut Transaction<'_, Postgres>,
    unit_type: UnitTypeId,
    parent: Option<GroupId>,
) -> StorageResult<GroupFilter> {
    let Some(parent) = parent else {
        return Ok(GroupFilter::all());
    };
    let row = sqlx::query_scalar!(
        r#"SELECT effective_filter AS "f: Json<GroupFilter>" FROM groups WHERE id = $1 AND unit_type_id = $2"#,
        parent as GroupId,
        unit_type as UnitTypeId,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(StorageError::NotFound("parent group"))?;
    Ok(row.0)
}

/// Recomputes effective filters of all descendants of `root` (breadth first).
async fn refresh_descendants(
    tx: &mut Transaction<'_, Postgres>,
    root: GroupId,
) -> StorageResult<()> {
    let mut frontier = vec![root];
    let mut guard = 0;
    while let Some(parent) = frontier.pop() {
        guard += 1;
        if guard > 10_000 {
            return Err(StorageError::Conflict(
                "group hierarchy too deep or cyclic".into(),
            ));
        }
        let parent_filter = sqlx::query_scalar!(
            r#"SELECT effective_filter AS "f: Json<GroupFilter>" FROM groups WHERE id = $1"#,
            parent as GroupId
        )
        .fetch_one(&mut **tx)
        .await?
        .0;
        let children = sqlx::query!(
            r#"SELECT id AS "id: GroupId", filter AS "filter: Json<GroupFilter>" FROM groups WHERE parent_id = $1"#,
            parent as GroupId
        )
        .fetch_all(&mut **tx)
        .await?;
        for c in children {
            let eff = c.filter.0.and(&parent_filter);
            sqlx::query!(
                "UPDATE groups SET effective_filter = $2, jsonpath = $3 WHERE id = $1",
                c.id as GroupId,
                Json(&eff) as _,
                eff.to_jsonpath(),
            )
            .execute(&mut **tx)
            .await?;
            frontier.push(c.id);
        }
    }
    Ok(())
}

/// Serialises hierarchy changes within a unit type (cycle checks and subtree refreshes).
async fn lock_hierarchy(
    tx: &mut Transaction<'_, Postgres>,
    unit_type: UnitTypeId,
) -> StorageResult<()> {
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended('groups', $1))",
        unit_type as UnitTypeId
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(())
}

pub async fn create(
    pool: &PgPool,
    unit_type: UnitTypeId,
    g: &GroupInput,
) -> StorageResult<GroupId> {
    let mut tx = pool.begin().await?;
    lock_hierarchy(&mut tx, unit_type).await?;
    let eff = g
        .filter
        .and(&parent_effective(&mut tx, unit_type, g.parent_id).await?);
    let id = sqlx::query_scalar!(
        r#"INSERT INTO groups (unit_type_id, name, description, parent_id, profile_id, filter, effective_filter, jsonpath)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id AS "id: GroupId""#,
        unit_type as UnitTypeId,
        &g.name as &GroupName,
        g.description,
        g.parent_id as Option<GroupId>,
        g.profile_id as Option<ProfileId>,
        Json(&g.filter) as _,
        Json(&eff) as _,
        eff.to_jsonpath(),
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| StorageError::from_write(e, "group"))?;
    tx.commit().await?;
    Ok(id)
}

pub async fn update(pool: &PgPool, id: GroupId, g: &GroupInput) -> StorageResult<()> {
    let mut tx = pool.begin().await?;
    let unit_type = sqlx::query_scalar!(
        r#"SELECT unit_type_id AS "u: UnitTypeId" FROM groups WHERE id = $1 FOR UPDATE"#,
        id as GroupId
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(StorageError::NotFound("group"))?;
    lock_hierarchy(&mut tx, unit_type).await?;
    // Reject cycles: the new parent must not be this group or one of its descendants.
    if let Some(parent) = g.parent_id {
        let cyclic = sqlx::query_scalar!(
            r#"WITH RECURSIVE sub AS (
                   SELECT id FROM groups WHERE id = $1
                   UNION SELECT g.id FROM groups g JOIN sub ON g.parent_id = sub.id)
               SELECT EXISTS (SELECT 1 FROM sub WHERE id = $2) AS "c!""#,
            id as GroupId,
            parent as GroupId,
        )
        .fetch_one(&mut *tx)
        .await?;
        if cyclic {
            return Err(StorageError::Conflict(
                "a group cannot be its own ancestor".into(),
            ));
        }
    }
    let eff = g
        .filter
        .and(&parent_effective(&mut tx, unit_type, g.parent_id).await?);
    sqlx::query!(
        "UPDATE groups SET name = $2, description = $3, parent_id = $4, profile_id = $5, filter = $6,
                effective_filter = $7, jsonpath = $8 WHERE id = $1",
        id as GroupId,
        &g.name as &GroupName,
        g.description,
        g.parent_id as Option<GroupId>,
        g.profile_id as Option<ProfileId>,
        Json(&g.filter) as _,
        Json(&eff) as _,
        eff.to_jsonpath(),
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| StorageError::from_write(e, "group"))?;
    refresh_descendants(&mut tx, id).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn delete(pool: &PgPool, id: GroupId) -> StorageResult<()> {
    let n = sqlx::query!("DELETE FROM groups WHERE id = $1", id as GroupId)
        .execute(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_foreign_key_violation() => {
                StorageError::Conflict("group has child groups or jobs".into())
            }
            e => StorageError::Db(e),
        })?
        .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("group"));
    }
    Ok(())
}

/// Number of devices currently in the group.
pub async fn count_devices(pool: &PgPool, id: GroupId) -> StorageResult<i64> {
    Ok(sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM devices d JOIN groups g ON g.unit_type_id = d.unit_type_id
           WHERE g.id = $1 AND d.params @@ g.jsonpath::jsonpath"#,
        id as GroupId
    )
    .fetch_one(pool)
    .await?)
}
