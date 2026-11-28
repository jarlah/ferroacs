//! File store (firmware images, vendor configuration files, misc).

use ferroacs_model::device::FileKind;
use ferroacs_model::ids::{FileId, FileName, SoftwareVersion, UnitTypeId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::error::{StorageError, StorageResult, parse};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub id: FileId,
    pub unit_type_id: UnitTypeId,
    pub name: FileName,
    pub kind: FileKind,
    pub version: Option<SoftwareVersion>,
    pub description: String,
    pub target_name: Option<String>,
    pub size: i64,
    pub sha256: String,
    pub owner: Option<String>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewFile {
    pub name: FileName,
    pub kind: FileKind,
    pub version: Option<SoftwareVersion>,
    pub description: String,
    pub target_name: Option<String>,
    pub owner: Option<String>,
}

pub async fn create(
    pool: &PgPool,
    unit_type: UnitTypeId,
    f: &NewFile,
    content: &[u8],
) -> StorageResult<FileId> {
    if f.kind == FileKind::Firmware && f.version.is_none() {
        return Err(StorageError::Conflict(
            "firmware files need a version".into(),
        ));
    }
    let sha = hex::encode(Sha256::digest(content));
    sqlx::query_scalar!(
        r#"INSERT INTO files (unit_type_id, name, kind, version, description, target_name, content, size, sha256, owner)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id AS "id: FileId""#,
        unit_type as UnitTypeId,
        &f.name as &FileName,
        f.kind.as_str(),
        f.version.as_ref().map(SoftwareVersion::as_str),
        f.description,
        f.target_name.as_deref(),
        content,
        i64::try_from(content.len()).unwrap_or(i64::MAX),
        sha,
        f.owner.as_deref(),
    )
    .fetch_one(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "file"))
}

struct Row {
    id: FileId,
    unit_type_id: UnitTypeId,
    name: FileName,
    kind: String,
    version: Option<String>,
    description: String,
    target_name: Option<String>,
    size: i64,
    sha256: String,
    owner: Option<String>,
    created_at: OffsetDateTime,
}

impl TryFrom<Row> for FileMeta {
    type Error = StorageError;
    fn try_from(r: Row) -> StorageResult<Self> {
        Ok(Self {
            id: r.id,
            unit_type_id: r.unit_type_id,
            name: r.name,
            kind: parse("files", &r.kind)?,
            version: r
                .version
                .as_deref()
                .map(|v| parse("files", v))
                .transpose()?,
            description: r.description,
            target_name: r.target_name,
            size: r.size,
            sha256: r.sha256,
            owner: r.owner,
            created_at: r.created_at,
        })
    }
}

pub async fn get(pool: &PgPool, id: FileId) -> StorageResult<FileMeta> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: FileId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: FileName", kind,
                  version, description, target_name, size, sha256, owner, created_at
           FROM files WHERE id = $1"#,
        id as FileId
    )
    .fetch_optional(pool)
    .await?
    .ok_or(StorageError::NotFound("file"))?
    .try_into()
}

pub async fn list(pool: &PgPool, unit_type: UnitTypeId) -> StorageResult<Vec<FileMeta>> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id: FileId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: FileName", kind,
                  version, description, target_name, size, sha256, owner, created_at
           FROM files WHERE unit_type_id = $1 ORDER BY name"#,
        unit_type as UnitTypeId
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}

/// Content by id and name (both must match, so URLs are not guessable by id alone).
pub async fn content(pool: &PgPool, id: FileId, name: &str) -> StorageResult<Option<Vec<u8>>> {
    Ok(sqlx::query_scalar!(
        "SELECT content FROM files WHERE id = $1 AND name = $2",
        id as FileId,
        name
    )
    .fetch_optional(pool)
    .await?)
}

pub async fn delete(pool: &PgPool, id: FileId) -> StorageResult<()> {
    let n = sqlx::query!("DELETE FROM files WHERE id = $1", id as FileId)
        .execute(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_foreign_key_violation() => {
                StorageError::Conflict("file is used by a job".into())
            }
            e => StorageError::Db(e),
        })?
        .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("file"));
    }
    Ok(())
}
