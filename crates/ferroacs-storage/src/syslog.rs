//! Syslog messages, syslog event definitions, heartbeats and triggers.

use ferroacs_model::ids::{
    DeviceId, GroupId, HeartbeatId, Name, SyslogEventId, TriggerId, UnitTypeId,
};
use ferroacs_model::syslog_expr::SyslogExpr;
use ferroacs_model::trigger::{NotifyType, StorePolicy, Thresholds, TriggerAction, TriggerKind};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use sqlx::types::Json;
use time::OffsetDateTime;

use crate::error::{StorageError, StorageResult, parse};

// ---- messages ----------------------------------------------------------------------------

/// A received message ready to store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub device_id: Option<DeviceId>,
    pub unit_type_id: Option<UnitTypeId>,
    pub ip: String,
    pub facility: i16,
    pub severity: i16,
    pub hostname: String,
    pub tag: String,
    pub message: String,
    pub event_no: Option<i32>,
}

/// Bulk insert (one statement).
pub async fn insert_batch(pool: &PgPool, msgs: &[Message]) -> StorageResult<u64> {
    if msgs.is_empty() {
        return Ok(0);
    }
    let times: Vec<OffsetDateTime> = msgs.iter().map(|m| m.time).collect();
    let devs: Vec<Option<String>> = msgs
        .iter()
        .map(|m| m.device_id.as_ref().map(|d| d.as_str().to_owned()))
        .collect();
    let uts: Vec<Option<i64>> = msgs
        .iter()
        .map(|m| m.unit_type_id.map(UnitTypeId::get))
        .collect();
    let ips: Vec<String> = msgs.iter().map(|m| m.ip.clone()).collect();
    let fac: Vec<i16> = msgs.iter().map(|m| m.facility).collect();
    let sev: Vec<i16> = msgs.iter().map(|m| m.severity).collect();
    let hosts: Vec<String> = msgs.iter().map(|m| m.hostname.clone()).collect();
    let tags: Vec<String> = msgs.iter().map(|m| m.tag.clone()).collect();
    let texts: Vec<String> = msgs.iter().map(|m| m.message.clone()).collect();
    let evs: Vec<Option<i32>> = msgs.iter().map(|m| m.event_no).collect();
    Ok(sqlx::query!(
        "INSERT INTO syslog (time, device_id, unit_type_id, ip, facility, severity, hostname, tag, message, event_no)
         SELECT * FROM unnest($1::timestamptz[], $2::text[], $3::int8[], $4::text[], $5::int2[], $6::int2[],
                              $7::text[], $8::text[], $9::text[], $10::int4[])",
        &times,
        &devs as &[Option<String>],
        &uts as &[Option<i64>],
        &ips,
        &fac,
        &sev,
        &hosts,
        &tags,
        &texts,
        &evs as &[Option<i32>],
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Whether the device sent the same message within the duplicate window.
pub async fn is_duplicate(
    pool: &PgPool,
    device: &DeviceId,
    message: &str,
    since: OffsetDateTime,
) -> StorageResult<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM syslog WHERE device_id = $1 AND time > $2 AND message = $3) AS "e!""#,
        device as &DeviceId,
        since,
        message
    )
    .fetch_one(pool)
    .await?)
}

/// A device that may have sent a message.
#[derive(Debug, Clone)]
pub struct Sender {
    pub device_id: DeviceId,
    pub unit_type_id: UnitTypeId,
    pub serial: Option<String>,
    pub ip: Option<String>,
}

/// Resolves senders by explicit id (`UNITID` tag), serial (hostname) or source IP.
pub async fn resolve_senders(
    pool: &PgPool,
    ids: &[String],
    serials: &[String],
    ips: &[String],
) -> StorageResult<Vec<Sender>> {
    Ok(sqlx::query!(
        r#"SELECT device_id AS "device_id: DeviceId", unit_type_id AS "unit_type_id: UnitTypeId", serial, ip
           FROM devices WHERE device_id = ANY($1) OR serial = ANY($2) OR ip = ANY($3)"#,
        ids,
        serials,
        ips
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| Sender {
        device_id: r.device_id,
        unit_type_id: r.unit_type_id,
        serial: r.serial,
        ip: r.ip,
    })
    .collect())
}

/// Devices of `candidates` that are members of `group`.
pub async fn group_members(
    pool: &PgPool,
    group: GroupId,
    candidates: &[String],
) -> StorageResult<Vec<DeviceId>> {
    Ok(sqlx::query_scalar!(
        r#"SELECT d.device_id AS "d: DeviceId" FROM devices d JOIN groups g ON g.unit_type_id = d.unit_type_id
           WHERE g.id = $1 AND d.device_id = ANY($2) AND d.params @@ g.jsonpath::jsonpath"#,
        group as GroupId,
        candidates
    )
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchFilter {
    pub device_id: Option<DeviceId>,
    pub unit_type_id: Option<UnitTypeId>,
    pub from: Option<OffsetDateTime>,
    pub to: Option<OffsetDateTime>,
    /// Maximum severity (0 = emergency … 7 = debug).
    pub max_severity: Option<i16>,
    pub facility: Option<i16>,
    pub event_no: Option<i32>,
    /// Substring of the message (case-insensitive).
    pub contains: Option<String>,
    pub limit: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub time: OffsetDateTime,
    pub device_id: Option<String>,
    pub ip: String,
    pub facility: i16,
    pub severity: i16,
    pub hostname: String,
    pub tag: String,
    pub message: String,
    pub event_no: Option<i32>,
}

pub async fn search(pool: &PgPool, f: &SearchFilter) -> StorageResult<Vec<Row>> {
    let contains = f.contains.as_ref().map(|c| {
        format!(
            "%{}%",
            c.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    });
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT time, device_id, ip, facility, severity, hostname, tag, message, event_no FROM syslog
           WHERE ($1::text IS NULL OR device_id = $1)
             AND ($2::int8 IS NULL OR unit_type_id = $2)
             AND time >= COALESCE($3, '-infinity'::timestamptz) AND time <= COALESCE($4, 'infinity'::timestamptz)
             AND ($5::int2 IS NULL OR severity <= $5)
             AND ($6::int2 IS NULL OR facility = $6)
             AND ($7::int4 IS NULL OR event_no = $7)
             AND ($8::text IS NULL OR message ILIKE $8)
           ORDER BY time DESC LIMIT $9"#,
        f.device_id.as_ref().map(DeviceId::as_str),
        f.unit_type_id.map(UnitTypeId::get),
        f.from,
        f.to,
        f.max_severity,
        f.facility,
        f.event_no,
        contains,
        f.limit.clamp(1, 10_000),
    )
    .fetch_all(pool)
    .await?)
}

/// Per-event retention (`delete_limit` days, FreeACS DeleteOldSyslog).
pub async fn delete_old_for_events(pool: &PgPool, now: OffsetDateTime) -> StorageResult<u64> {
    Ok(sqlx::query!(
        "DELETE FROM syslog s USING syslog_events e
         WHERE s.unit_type_id = e.unit_type_id AND s.event_no = e.event_no AND e.delete_limit > 0
           AND s.time < $1::timestamptz - make_interval(days => e.delete_limit)",
        now
    )
    .execute(pool)
    .await?
    .rows_affected())
}

// ---- syslog event definitions -----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyslogEvent {
    pub id: SyslogEventId,
    pub unit_type_id: UnitTypeId,
    pub event_no: i32,
    pub name: Name,
    pub description: String,
    pub group_id: Option<GroupId>,
    pub expression: SyslogExpr,
    pub store_policy: StorePolicy,
    pub delete_limit: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyslogEventInput {
    pub event_no: i32,
    pub name: Name,
    pub description: String,
    pub group_id: Option<GroupId>,
    pub expression: SyslogExpr,
    pub store_policy: StorePolicy,
    pub delete_limit: Option<i32>,
}

pub async fn events(pool: &PgPool, unit_types: &[i64]) -> StorageResult<Vec<SyslogEvent>> {
    sqlx::query!(
        r#"SELECT id AS "id: SyslogEventId", unit_type_id AS "unit_type_id: UnitTypeId", event_no, name AS "name: Name",
                  description, group_id AS "group_id: GroupId", expression, store_policy, delete_limit
           FROM syslog_events WHERE unit_type_id = ANY($1) ORDER BY unit_type_id, event_no"#,
        unit_types
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| {
        Ok(SyslogEvent {
            id: r.id,
            unit_type_id: r.unit_type_id,
            event_no: r.event_no,
            name: r.name,
            description: r.description,
            group_id: r.group_id,
            expression: r.expression.parse().map_err(|e| StorageError::corrupt("syslog_events", e))?,
            store_policy: parse("syslog_events", &r.store_policy)?,
            delete_limit: r.delete_limit,
        })
    })
    .collect()
}

pub async fn create_event(
    pool: &PgPool,
    unit_type: UnitTypeId,
    e: &SyslogEventInput,
) -> StorageResult<SyslogEventId> {
    sqlx::query_scalar!(
        r#"INSERT INTO syslog_events (unit_type_id, event_no, name, description, group_id, expression, store_policy, delete_limit)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id AS "id: SyslogEventId""#,
        unit_type as UnitTypeId,
        e.event_no,
        &e.name as &Name,
        e.description,
        e.group_id as Option<GroupId>,
        e.expression.as_str(),
        e.store_policy.as_str(),
        e.delete_limit,
    )
    .fetch_one(pool)
    .await
    .map_err(|x| StorageError::from_write(x, "syslog event"))
}

pub async fn update_event(
    pool: &PgPool,
    id: SyslogEventId,
    e: &SyslogEventInput,
) -> StorageResult<()> {
    let n = sqlx::query!(
        "UPDATE syslog_events SET event_no = $2, name = $3, description = $4, group_id = $5, expression = $6,
                store_policy = $7, delete_limit = $8 WHERE id = $1",
        id as SyslogEventId,
        e.event_no,
        &e.name as &Name,
        e.description,
        e.group_id as Option<GroupId>,
        e.expression.as_str(),
        e.store_policy.as_str(),
        e.delete_limit,
    )
    .execute(pool)
    .await
    .map_err(|x| StorageError::from_write(x, "syslog event"))?
    .rows_affected();
    if n == 0 {
        return Err(StorageError::NotFound("syslog event"));
    }
    Ok(())
}

pub async fn delete_event(pool: &PgPool, id: SyslogEventId) -> StorageResult<()> {
    sqlx::query!(
        "DELETE FROM syslog_events WHERE id = $1",
        id as SyslogEventId
    )
    .execute(pool)
    .await?;
    Ok(())
}

// ---- heartbeats ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub id: HeartbeatId,
    pub unit_type_id: UnitTypeId,
    pub name: Name,
    pub group_id: GroupId,
    pub expression: SyslogExpr,
    pub timeout_hours: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatInput {
    pub name: Name,
    pub group_id: GroupId,
    pub expression: SyslogExpr,
    pub timeout_hours: i32,
}

pub async fn heartbeats(
    pool: &PgPool,
    unit_type: Option<UnitTypeId>,
) -> StorageResult<Vec<Heartbeat>> {
    sqlx::query!(
        r#"SELECT id AS "id: HeartbeatId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: Name",
                  group_id AS "group_id: GroupId", expression, timeout_hours
           FROM heartbeats WHERE ($1::int8 IS NULL OR unit_type_id = $1) ORDER BY name"#,
        unit_type.map(UnitTypeId::get)
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| {
        Ok(Heartbeat {
            id: r.id,
            unit_type_id: r.unit_type_id,
            name: r.name,
            group_id: r.group_id,
            expression: r.expression.parse().map_err(|e| StorageError::corrupt("heartbeats", e))?,
            timeout_hours: r.timeout_hours,
        })
    })
    .collect()
}

pub async fn create_heartbeat(
    pool: &PgPool,
    unit_type: UnitTypeId,
    h: &HeartbeatInput,
) -> StorageResult<HeartbeatId> {
    sqlx::query_scalar!(
        r#"INSERT INTO heartbeats (unit_type_id, name, group_id, expression, timeout_hours)
           VALUES ($1, $2, $3, $4, $5) RETURNING id AS "id: HeartbeatId""#,
        unit_type as UnitTypeId,
        &h.name as &Name,
        h.group_id as GroupId,
        h.expression.as_str(),
        h.timeout_hours,
    )
    .fetch_one(pool)
    .await
    .map_err(|x| StorageError::from_write(x, "heartbeat"))
}

pub async fn delete_heartbeat(pool: &PgPool, id: HeartbeatId) -> StorageResult<()> {
    sqlx::query!("DELETE FROM heartbeats WHERE id = $1", id as HeartbeatId)
        .execute(pool)
        .await?;
    Ok(())
}

/// The message ferroacs emits for a missing heartbeat.
pub fn missing_heartbeat_message(name: &Name) -> String {
    format!("Heartbeat missing: {name}")
}

/// Active devices of the heartbeat's group (informed within twice the timeout) with no matching
/// syslog message within the timeout and no "missing" message already emitted in that window.
pub async fn missing_heartbeats(
    pool: &PgPool,
    hb: &Heartbeat,
    now: OffsetDateTime,
    limit: i64,
) -> StorageResult<Vec<(DeviceId, Option<String>)>> {
    let since = now - time::Duration::hours(i64::from(hb.timeout_hours));
    let active_since = now - time::Duration::hours(2 * i64::from(hb.timeout_hours));
    Ok(sqlx::query!(
        r#"SELECT d.device_id AS "device_id: DeviceId", d.ip FROM devices d JOIN groups g ON g.unit_type_id = d.unit_type_id
           WHERE g.id = $1 AND d.params @@ g.jsonpath::jsonpath AND d.last_inform_at > $3
             AND NOT EXISTS (SELECT 1 FROM syslog s WHERE s.device_id = d.device_id AND s.time > $2
                             AND ((s.message ~ $4) <> $5))
             AND NOT EXISTS (SELECT 1 FROM syslog s WHERE s.device_id = d.device_id AND s.time > $2 AND s.message = $6)
           LIMIT $7"#,
        hb.group_id as GroupId,
        since,
        active_since,
        hb.expression.to_sql_regex(),
        hb.expression.negated(),
        missing_heartbeat_message(&hb.name),
        limit,
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| (r.device_id, r.ip))
    .collect())
}

// ---- triggers -----------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trigger {
    pub id: TriggerId,
    pub unit_type_id: UnitTypeId,
    pub name: Name,
    pub description: String,
    pub kind: TriggerKind,
    pub notify: NotifyType,
    pub active: bool,
    pub group_id: Option<GroupId>,
    pub parent_id: Option<TriggerId>,
    pub syslog_event_id: Option<SyslogEventId>,
    pub eval_period_minutes: i32,
    pub notify_interval_hours: Option<i32>,
    pub thresholds: Thresholds,
    pub actions: Vec<TriggerAction>,
    pub last_notified_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerInput {
    pub name: Name,
    pub description: String,
    pub kind: TriggerKind,
    pub notify: NotifyType,
    pub active: bool,
    pub group_id: Option<GroupId>,
    pub parent_id: Option<TriggerId>,
    pub syslog_event_id: Option<SyslogEventId>,
    pub eval_period_minutes: i32,
    pub notify_interval_hours: Option<i32>,
    pub thresholds: Thresholds,
    pub actions: Vec<TriggerAction>,
}

fn opt_u32(v: Option<u32>) -> Option<i32> {
    v.and_then(|v| i32::try_from(v).ok())
}

pub async fn triggers(pool: &PgPool, unit_type: Option<UnitTypeId>) -> StorageResult<Vec<Trigger>> {
    sqlx::query!(
        r#"SELECT id AS "id: TriggerId", unit_type_id AS "unit_type_id: UnitTypeId", name AS "name: Name", description,
                  kind, notify, active, group_id AS "group_id: GroupId", parent_id AS "parent_id: TriggerId",
                  syslog_event_id AS "syslog_event_id: SyslogEventId", eval_period_minutes, notify_interval_hours,
                  no_events, no_events_per_device, no_devices, actions AS "actions: Json<Vec<TriggerAction>>",
                  last_notified_at
           FROM triggers WHERE ($1::int8 IS NULL OR unit_type_id = $1) ORDER BY id"#,
        unit_type.map(UnitTypeId::get)
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| {
        Ok(Trigger {
            id: r.id,
            unit_type_id: r.unit_type_id,
            name: r.name,
            description: r.description,
            kind: parse("triggers", &r.kind)?,
            notify: parse("triggers", &r.notify)?,
            active: r.active,
            group_id: r.group_id,
            parent_id: r.parent_id,
            syslog_event_id: r.syslog_event_id,
            eval_period_minutes: r.eval_period_minutes,
            notify_interval_hours: r.notify_interval_hours,
            thresholds: Thresholds {
                no_events: r.no_events.and_then(|v| u32::try_from(v).ok()),
                no_events_per_device: r.no_events_per_device.and_then(|v| u32::try_from(v).ok()),
                no_devices: r.no_devices.and_then(|v| u32::try_from(v).ok()),
            },
            actions: r.actions.0,
            last_notified_at: r.last_notified_at,
        })
    })
    .collect()
}

pub async fn create_trigger(
    pool: &PgPool,
    unit_type: UnitTypeId,
    t: &TriggerInput,
) -> StorageResult<TriggerId> {
    sqlx::query_scalar!(
        r#"INSERT INTO triggers (unit_type_id, name, description, kind, notify, active, group_id, parent_id, syslog_event_id,
                                 eval_period_minutes, notify_interval_hours, no_events, no_events_per_device, no_devices, actions)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id AS "id: TriggerId""#,
        unit_type as UnitTypeId,
        &t.name as &Name,
        t.description,
        t.kind.as_str(),
        t.notify.as_str(),
        t.active,
        t.group_id as Option<GroupId>,
        t.parent_id as Option<TriggerId>,
        t.syslog_event_id as Option<SyslogEventId>,
        t.eval_period_minutes,
        t.notify_interval_hours,
        opt_u32(t.thresholds.no_events),
        opt_u32(t.thresholds.no_events_per_device),
        opt_u32(t.thresholds.no_devices),
        Json(&t.actions) as _,
    )
    .fetch_one(pool)
    .await
    .map_err(|x| StorageError::from_write(x, "trigger"))
}

pub async fn delete_trigger(pool: &PgPool, id: TriggerId) -> StorageResult<()> {
    sqlx::query!("DELETE FROM triggers WHERE id = $1", id as TriggerId)
        .execute(pool)
        .await?;
    Ok(())
}

/// Active basic triggers watching (unit type, event number).
pub async fn triggers_for_event(
    pool: &PgPool,
    unit_type: UnitTypeId,
    event_no: i32,
) -> StorageResult<Vec<(TriggerId, Option<GroupId>)>> {
    Ok(sqlx::query!(
        r#"SELECT t.id AS "id: TriggerId", t.group_id AS "group_id: GroupId" FROM triggers t
           JOIN syslog_events e ON e.id = t.syslog_event_id
           WHERE t.active AND t.kind = 'basic' AND e.unit_type_id = $1 AND e.event_no = $2"#,
        unit_type as UnitTypeId,
        event_no
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| (r.id, r.group_id))
    .collect())
}

pub async fn add_trigger_events(
    pool: &PgPool,
    trigger: TriggerId,
    devices: &[String],
    time: OffsetDateTime,
) -> StorageResult<()> {
    sqlx::query!(
        "INSERT INTO trigger_events (time, trigger_id, device_id) SELECT $1, $2, d FROM unnest($3::text[]) AS d",
        time,
        trigger as TriggerId,
        devices
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Events per device for a trigger within `[from, to]`, plus the first event time.
pub async fn count_trigger_events(
    pool: &PgPool,
    trigger: TriggerId,
    from: OffsetDateTime,
    to: OffsetDateTime,
) -> StorageResult<(Vec<(String, i64)>, Option<OffsetDateTime>)> {
    let rows = sqlx::query!(
        r#"SELECT device_id, count(*) AS "n!", min(time) AS first FROM trigger_events
           WHERE trigger_id = $1 AND time >= $2 AND time <= $3 GROUP BY device_id"#,
        trigger as TriggerId,
        from,
        to
    )
    .fetch_all(pool)
    .await?;
    let first = rows.iter().filter_map(|r| r.first).min();
    Ok((
        rows.into_iter().map(|r| (r.device_id, r.n)).collect(),
        first,
    ))
}

/// Deletes the events a release consumed (FreeACS: avoid releasing twice on the same events).
pub async fn consume_trigger_events(
    pool: &PgPool,
    trigger: TriggerId,
    to: OffsetDateTime,
) -> StorageResult<u64> {
    Ok(sqlx::query!(
        "DELETE FROM trigger_events WHERE trigger_id = $1 AND time <= $2",
        trigger as TriggerId,
        to
    )
    .execute(pool)
    .await?
    .rows_affected())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Release {
    pub id: i64,
    pub trigger_id: TriggerId,
    pub no_events: i32,
    pub no_events_per_device: i32,
    pub no_devices: i32,
    pub first_event_at: OffsetDateTime,
    pub released_at: OffsetDateTime,
    pub notified_at: Option<OffsetDateTime>,
    pub action_results: serde_json::Value,
}

pub async fn insert_release(
    pool: &PgPool,
    trigger: TriggerId,
    events: i32,
    per_dev: i32,
    devices: i32,
    first: OffsetDateTime,
    now: OffsetDateTime,
) -> StorageResult<i64> {
    Ok(sqlx::query_scalar!(
        "INSERT INTO trigger_releases (trigger_id, no_events, no_events_per_device, no_devices, first_event_at, released_at)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        trigger as TriggerId,
        events,
        per_dev,
        devices,
        first,
        now
    )
    .fetch_one(pool)
    .await?)
}

pub async fn latest_release_since(
    pool: &PgPool,
    trigger: TriggerId,
    since: OffsetDateTime,
) -> StorageResult<Option<OffsetDateTime>> {
    Ok(sqlx::query_scalar!(
        r#"SELECT min(first_event_at) AS "f" FROM trigger_releases WHERE trigger_id = $1 AND released_at >= $2"#,
        trigger as TriggerId,
        since
    )
    .fetch_one(pool)
    .await?)
}

pub async fn mark_notified(
    pool: &PgPool,
    trigger: TriggerId,
    release: i64,
    results: &serde_json::Value,
    now: OffsetDateTime,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE trigger_releases SET notified_at = $3, action_results = $4 WHERE id = $2 AND trigger_id = $1",
        trigger as TriggerId,
        release,
        now,
        results
    )
    .execute(pool)
    .await?;
    sqlx::query!(
        "UPDATE triggers SET last_notified_at = $2 WHERE id = $1",
        trigger as TriggerId,
        now
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn releases(
    pool: &PgPool,
    trigger: TriggerId,
    limit: i64,
) -> StorageResult<Vec<Release>> {
    Ok(sqlx::query_as!(
        Release,
        r#"SELECT id, trigger_id AS "trigger_id: TriggerId", no_events, no_events_per_device, no_devices, first_event_at,
                  released_at, notified_at, action_results FROM trigger_releases WHERE trigger_id = $1
           ORDER BY released_at DESC LIMIT $2"#,
        trigger as TriggerId,
        limit
    )
    .fetch_all(pool)
    .await?)
}

pub async fn set_trigger_evaluated(
    pool: &PgPool,
    trigger: TriggerId,
    now: OffsetDateTime,
) -> StorageResult<()> {
    sqlx::query!(
        "UPDATE triggers SET last_evaluated_at = $2 WHERE id = $1",
        trigger as TriggerId,
        now
    )
    .execute(pool)
    .await?;
    Ok(())
}
