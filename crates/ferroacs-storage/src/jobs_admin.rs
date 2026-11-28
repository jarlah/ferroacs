//! Job administration (API/CLI/UI) and the queries used by the job scheduler.

use std::collections::BTreeMap;

use ferroacs_model::ids::{DeviceId, FileId, GroupId, JobId, JobName, UnitTypeId};
use ferroacs_model::job::{DeviceJobStatus, JobCounters, JobKind, JobStatus, Stage, StopRules};
use ferroacs_model::param::{ParameterPath, TypedValue};
use ferroacs_model::window::ActionClass;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use crate::error::{StorageError, StorageResult, parse};

pub type Values = BTreeMap<ParameterPath, TypedValue>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Job {
    pub id: JobId,
    pub unit_type_id: UnitTypeId,
    pub group_id: GroupId,
    pub name: JobName,
    pub description: String,
    pub kind: JobKind,
    pub class: ActionClass,
    pub status: JobStatus,
    pub file_id: Option<FileId>,
    pub params: Values,
    pub stop_rules: StopRules,
    pub unconfirmed_timeout_secs: u32,
    pub depends_on: Option<JobId>,
    pub repeat_count: Option<u32>,
    pub repeat_interval_secs: Option<u32>,
    pub stages: Vec<Stage>,
    pub current_stage: u32,
    pub stage_filled_at: Option<OffsetDateTime>,
    pub stage_limit: Option<i64>,
    pub started_count: i64,
    pub counters: JobCounters,
    pub paused_reason: Option<String>,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub completed_at: Option<OffsetDateTime>,
}

/// Operator input for creating or editing a job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobInput {
    pub name: JobName,
    pub description: String,
    pub group_id: GroupId,
    pub kind: JobKind,
    /// Defaults to the kind's class.
    pub class: Option<ActionClass>,
    pub file_id: Option<FileId>,
    pub params: Values,
    pub stop_rules: StopRules,
    pub unconfirmed_timeout_secs: u32,
    pub depends_on: Option<JobId>,
    pub repeat_count: Option<u32>,
    pub repeat_interval_secs: Option<u32>,
    pub stages: Vec<Stage>,
}

impl JobInput {
    /// Cross-field validation that types alone cannot express.
    pub fn validate(&self) -> Result<(), String> {
        if self.kind.requires_file() && self.file_id.is_none() {
            return Err(format!("{} jobs need a file", self.kind.as_str()));
        }
        if self.kind != JobKind::Config && !self.params.is_empty() {
            return Err("only config jobs take parameters".into());
        }
        if self.kind == JobKind::Config && self.params.is_empty() {
            return Err("config jobs need at least one parameter".into());
        }
        if self.repeat_count.is_some() != self.repeat_interval_secs.is_some() {
            return Err("repeat count and interval go together".into());
        }
        if self.unconfirmed_timeout_secs < 60 {
            return Err("unconfirmed timeout must be at least 60 seconds".into());
        }
        Ok(())
    }
}

struct Row {
    id: JobId,
    unit_type_id: UnitTypeId,
    group_id: GroupId,
    name: JobName,
    description: String,
    kind: String,
    action_class: String,
    status: String,
    file_id: Option<FileId>,
    params: Json<Values>,
    stop_rules: String,
    unconfirmed_timeout_secs: i32,
    depends_on: Option<JobId>,
    repeat_count: Option<i32>,
    repeat_interval_secs: Option<i32>,
    stages: Json<Vec<Stage>>,
    current_stage: i32,
    stage_filled_at: Option<OffsetDateTime>,
    stage_limit: Option<i64>,
    started_count: i64,
    completed_ok: i64,
    confirmed_failed: i64,
    unconfirmed_failed: i64,
    paused_reason: Option<String>,
    created_at: OffsetDateTime,
    started_at: Option<OffsetDateTime>,
    completed_at: Option<OffsetDateTime>,
}

fn class(s: &str) -> StorageResult<ActionClass> {
    match s {
        "regular" => Ok(ActionClass::Regular),
        "disruptive" => Ok(ActionClass::Disruptive),
        other => Err(StorageError::corrupt(
            "jobs",
            format!("action class {other}"),
        )),
    }
}

fn class_str(c: ActionClass) -> &'static str {
    match c {
        ActionClass::Regular => "regular",
        ActionClass::Disruptive => "disruptive",
    }
}

fn u(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

impl TryFrom<Row> for Job {
    type Error = StorageError;
    fn try_from(r: Row) -> StorageResult<Self> {
        Ok(Self {
            id: r.id,
            unit_type_id: r.unit_type_id,
            group_id: r.group_id,
            name: r.name,
            description: r.description,
            kind: parse("jobs", &r.kind)?,
            class: class(&r.action_class)?,
            status: parse("jobs", &r.status)?,
            file_id: r.file_id,
            params: r.params.0,
            stop_rules: parse("jobs", &r.stop_rules)?,
            unconfirmed_timeout_secs: u32::try_from(r.unconfirmed_timeout_secs).unwrap_or(3600),
            depends_on: r.depends_on,
            repeat_count: r.repeat_count.and_then(|v| u32::try_from(v).ok()),
            repeat_interval_secs: r.repeat_interval_secs.and_then(|v| u32::try_from(v).ok()),
            stages: r.stages.0,
            current_stage: u32::try_from(r.current_stage).unwrap_or(0),
            stage_filled_at: r.stage_filled_at,
            stage_limit: r.stage_limit,
            started_count: r.started_count,
            counters: JobCounters {
                completed_ok: u(r.completed_ok),
                confirmed_failed: u(r.confirmed_failed),
                unconfirmed_failed: u(r.unconfirmed_failed),
            },
            paused_reason: r.paused_reason,
            created_at: r.created_at,
            started_at: r.started_at,
            completed_at: r.completed_at,
        })
    }
}

macro_rules! select_jobs {
    ($where:literal, $($arg:expr),*) => {
        sqlx::query_as!(
            Row,
            r#"SELECT id AS "id: JobId", unit_type_id AS "unit_type_id: UnitTypeId", group_id AS "group_id: GroupId",
                      name AS "name: JobName", description, kind, action_class, status, file_id AS "file_id: FileId",
                      params AS "params: Json<Values>", stop_rules, unconfirmed_timeout_secs,
                      depends_on AS "depends_on: JobId", repeat_count, repeat_interval_secs,
                      stages AS "stages: Json<Vec<Stage>>", current_stage, stage_filled_at, stage_limit,
                      started_count, completed_ok, confirmed_failed, unconfirmed_failed, paused_reason,
                      created_at, started_at, completed_at
               FROM jobs "# + $where,
            $($arg),*
        )
    };
}

pub async fn get(pool: &PgPool, id: JobId) -> StorageResult<Job> {
    select_jobs!("WHERE id = $1", id as JobId)
        .fetch_optional(pool)
        .await?
        .ok_or(StorageError::NotFound("job"))?
        .try_into()
}

pub async fn list(pool: &PgPool, unit_type: UnitTypeId) -> StorageResult<Vec<Job>> {
    select_jobs!(
        "WHERE unit_type_id = $1 ORDER BY id DESC",
        unit_type as UnitTypeId
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(TryInto::try_into)
    .collect()
}

/// Jobs the scheduler watches.
pub async fn started(pool: &PgPool) -> StorageResult<Vec<Job>> {
    select_jobs!("WHERE status = 'started' ORDER BY id",)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
}

pub async fn create(pool: &PgPool, unit_type: UnitTypeId, j: &JobInput) -> StorageResult<JobId> {
    j.validate().map_err(StorageError::Conflict)?;
    sqlx::query_scalar!(
        r#"INSERT INTO jobs (unit_type_id, group_id, name, description, kind, action_class, file_id, params,
                             stop_rules, unconfirmed_timeout_secs, depends_on, repeat_count, repeat_interval_secs, stages)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
           RETURNING id AS "id: JobId""#,
        unit_type as UnitTypeId,
        j.group_id as GroupId,
        &j.name as &JobName,
        j.description,
        j.kind.as_str(),
        class_str(j.class.unwrap_or(j.kind.default_class())),
        j.file_id as Option<FileId>,
        Json(&j.params) as _,
        j.stop_rules.to_string(),
        i32::try_from(j.unconfirmed_timeout_secs).unwrap_or(i32::MAX),
        j.depends_on as Option<JobId>,
        j.repeat_count.and_then(|v| i32::try_from(v).ok()),
        j.repeat_interval_secs.and_then(|v| i32::try_from(v).ok()),
        Json(&j.stages) as _,
    )
    .fetch_one(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "job"))
}

/// Edits a job that is READY or PAUSED.
pub async fn update(pool: &PgPool, id: JobId, j: &JobInput) -> StorageResult<()> {
    j.validate().map_err(StorageError::Conflict)?;
    let n = sqlx::query!(
        "UPDATE jobs SET group_id = $2, name = $3, description = $4, kind = $5, action_class = $6, file_id = $7,
                params = $8, stop_rules = $9, unconfirmed_timeout_secs = $10, depends_on = $11,
                repeat_count = $12, repeat_interval_secs = $13, stages = $14
         WHERE id = $1 AND status IN ('ready', 'paused')",
        id as JobId,
        j.group_id as GroupId,
        &j.name as &JobName,
        j.description,
        j.kind.as_str(),
        class_str(j.class.unwrap_or(j.kind.default_class())),
        j.file_id as Option<FileId>,
        Json(&j.params) as _,
        j.stop_rules.to_string(),
        i32::try_from(j.unconfirmed_timeout_secs).unwrap_or(i32::MAX),
        j.depends_on as Option<JobId>,
        j.repeat_count.and_then(|v| i32::try_from(v).ok()),
        j.repeat_interval_secs.and_then(|v| i32::try_from(v).ok()),
        Json(&j.stages) as _,
    )
    .execute(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "job"))?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::Conflict(
            "job not found or not editable (stop it first)".into(),
        ));
    }
    Ok(())
}

/// Operator status change, validated by [`JobStatus::can_transition_to`].
pub async fn set_status(
    pool: &PgPool,
    id: JobId,
    next: JobStatus,
    reason: Option<&str>,
) -> StorageResult<()> {
    let mut tx = pool.begin().await?;
    let cur: String = sqlx::query_scalar!(
        "SELECT status FROM jobs WHERE id = $1 FOR UPDATE",
        id as JobId
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(StorageError::NotFound("job"))?;
    let cur: JobStatus = parse("jobs", &cur)?;
    if cur == next {
        return Ok(());
    }
    if !cur.can_transition_to(next) {
        return Err(StorageError::Conflict(format!(
            "cannot change job from {} to {}",
            cur.as_str(),
            next.as_str()
        )));
    }
    sqlx::query!(
        "UPDATE jobs SET status = $2, paused_reason = $3,
                started_at = CASE WHEN $2 = 'started' THEN COALESCE(started_at, now()) ELSE started_at END,
                completed_at = CASE WHEN $2 = 'completed' THEN now() ELSE completed_at END
         WHERE id = $1",
        id as JobId,
        next.as_str(),
        reason,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn delete(pool: &PgPool, id: JobId) -> StorageResult<()> {
    let n = sqlx::query!(
        "DELETE FROM jobs WHERE id = $1 AND status <> 'started'",
        id as JobId
    )
    .execute(pool)
    .await
    .map_err(|e| StorageError::from_write(e, "job"))?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::Conflict(
            "job not found or still started".into(),
        ));
    }
    Ok(())
}

/// A device's run of a job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobDevice {
    pub device_id: DeviceId,
    pub status: DeviceJobStatus,
    pub runs: i32,
    pub reason: Option<String>,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
}

pub async fn devices(
    pool: &PgPool,
    job: JobId,
    status: Option<DeviceJobStatus>,
    limit: i64,
) -> StorageResult<Vec<JobDevice>> {
    sqlx::query!(
        r#"SELECT device_id AS "device_id: DeviceId", status, runs, reason, started_at, finished_at
           FROM job_devices WHERE job_id = $1 AND ($2::text IS NULL OR status = $2)
           ORDER BY started_at DESC LIMIT $3"#,
        job as JobId,
        status.map(DeviceJobStatus::as_str),
        limit.clamp(1, 100_000),
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| {
        Ok(JobDevice {
            device_id: r.device_id,
            status: parse("job_devices", &r.status)?,
            runs: r.runs,
            reason: r.reason,
            started_at: r.started_at,
            finished_at: r.finished_at,
        })
    })
    .collect()
}

/// Lets failed devices run the job again (FreeACS `delfailedunits`): removes their runs and
/// their history entry, and recomputes the counters from what remains.
pub async fn retry_failed(pool: &PgPool, job: JobId) -> StorageResult<u64> {
    let mut tx = pool.begin().await?;
    let failed = sqlx::query_scalar!(
        r#"DELETE FROM job_devices WHERE job_id = $1 AND status IN ('confirmed_failed', 'unconfirmed_failed')
           RETURNING device_id AS "d: DeviceId""#,
        job as JobId
    )
    .fetch_all(&mut *tx)
    .await?;
    let ids: Vec<String> = failed.iter().map(|d| d.as_str().to_owned()).collect();
    sqlx::query!(
        "UPDATE devices SET job_history = job_history - $2::text WHERE device_id = ANY($1)",
        &ids,
        job.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    recompute_counters(&mut tx, job).await?;
    tx.commit().await?;
    Ok(failed.len() as u64)
}

async fn recompute_counters(tx: &mut Transaction<'_, Postgres>, job: JobId) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE jobs j SET
            started_count = c.total, completed_ok = c.ok, confirmed_failed = c.cf, unconfirmed_failed = c.uf
         FROM (SELECT count(*) AS total,
                      count(*) FILTER (WHERE status = 'completed_ok') AS ok,
                      count(*) FILTER (WHERE status = 'confirmed_failed') AS cf,
                      count(*) FILTER (WHERE status = 'unconfirmed_failed') AS uf
               FROM job_devices WHERE job_id = $1) c
         WHERE j.id = $1",
        job as JobId
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

// ---- scheduler queries ---------------------------------------------------------------------

/// Finished results, newest first (for fraction stop rules).
pub async fn recent_results(
    pool: &PgPool,
    job: JobId,
    limit: i64,
) -> StorageResult<Vec<DeviceJobStatus>> {
    sqlx::query_scalar!(
        "SELECT status FROM job_devices WHERE job_id = $1 AND finished_at IS NOT NULL
         ORDER BY finished_at DESC LIMIT $2",
        job as JobId,
        limit
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|s| parse("job_devices", s))
    .collect()
}

/// Sets the rollout stage state computed by the scheduler.
pub async fn set_stage(
    pool: &PgPool,
    job: JobId,
    stage: u32,
    limit: Option<i64>,
    filled_at: Option<OffsetDateTime>,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE jobs SET current_stage = $2, stage_limit = $3, stage_filled_at = $4 WHERE id = $1",
        job as JobId,
        i32::try_from(stage).unwrap_or(i32::MAX),
        limit,
        filled_at,
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Pauses a STARTED job because a stop rule tripped.
pub async fn pause_for_rule(pool: &PgPool, job: JobId, reason: &str) -> StorageResult<bool> {
    Ok(sqlx::query!(
        "UPDATE jobs SET status = 'paused', paused_reason = $2 WHERE id = $1 AND status = 'started'",
        job as JobId,
        reason
    )
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

/// Device runs that exceeded their job's unconfirmed timeout.
pub async fn timed_out(
    pool: &PgPool,
    now: OffsetDateTime,
    limit: i64,
) -> StorageResult<Vec<(JobId, DeviceId)>> {
    Ok(sqlx::query!(
        r#"SELECT jd.job_id AS "job_id: JobId", jd.device_id AS "device_id: DeviceId"
           FROM job_devices jd JOIN jobs j ON j.id = jd.job_id
           WHERE jd.status = 'started' AND jd.started_at + make_interval(secs => j.unconfirmed_timeout_secs) < $1
           LIMIT $2"#,
        now,
        limit
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| (r.job_id, r.device_id))
    .collect())
}

/// Marks a timed-out run UNCONFIRMED_FAILED and clears the device's current job (lock order:
/// device, then job — ADR-0017).
pub async fn expire_run(
    pool: &PgPool,
    job: JobId,
    device: &DeviceId,
    now: OffsetDateTime,
) -> StorageResult<bool> {
    let mut tx = pool.begin().await?;
    let Some(locked) = crate::devices::lock(&mut tx, device).await? else {
        // Device deleted: just close the run.
        let changed = crate::jobs::finish_device(
            &mut tx,
            job,
            device,
            DeviceJobStatus::UnconfirmedFailed,
            Some("device deleted"),
            now,
        )
        .await?;
        tx.commit().await?;
        return Ok(changed);
    };
    let changed = crate::jobs::finish_device(
        &mut tx,
        job,
        device,
        DeviceJobStatus::UnconfirmedFailed,
        Some("unconfirmed timeout"),
        now,
    )
    .await?;
    if changed {
        let mut history = locked.job_history;
        if let Some(e) = history.get_mut(&job) {
            e.last_status = DeviceJobStatus::UnconfirmedFailed;
        }
        let clear = locked.current_job.as_ref().and_then(|c| c.job_id) == Some(job);
        sqlx::query!(
            "UPDATE devices SET job_history = $2, current_job = CASE WHEN $3 THEN NULL ELSE current_job END
             WHERE device_id = $1",
            device as &DeviceId,
            Json(&history) as _,
            clear,
        )
        .execute(&mut *tx)
        .await?;
        crate::jobs::release_download_slot(&mut tx, device).await?;
    }
    tx.commit().await?;
    Ok(changed)
}
