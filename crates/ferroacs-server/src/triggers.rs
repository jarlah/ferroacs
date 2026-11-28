//! Trigger evaluation and actions, heartbeat detection (T-01..T-05, H-01).

use ferroacs_model::job::JobStatus;
use ferroacs_model::trigger::{TriggerAction, TriggerKind};
use ferroacs_storage::syslog::{self, Trigger};
use ferroacs_storage::{jobs_admin, leases};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::app::AppState;

/// What one evaluation pass released.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub released: Vec<i64>,
    pub notified: Vec<i64>,
    pub heartbeats_missing: usize,
}

async fn run_actions(
    state: &AppState,
    t: &Trigger,
    summary: &serde_json::Value,
) -> serde_json::Value {
    let mut results = Vec::new();
    for a in &t.actions {
        let r = match a {
            TriggerAction::Email { to } => match crate::mail::send(
                state,
                to,
                &format!("ferroacs trigger released: {}", t.name),
                &serde_json::to_string_pretty(summary).unwrap_or_default(),
            )
            .await
            {
                Ok(()) => json!({"email": "sent"}),
                Err(e) => json!({"email": format!("failed: {e}")}),
            },
            TriggerAction::Webhook { url } => match state.http.post(url).json(summary).send().await
            {
                Ok(r) => json!({"webhook": r.status().as_u16()}),
                Err(e) => json!({"webhook": format!("failed: {e}")}),
            },
            TriggerAction::StartJob { job_id } => {
                match jobs_admin::set_status(&state.pool, *job_id, JobStatus::Started, None).await {
                    Ok(()) => json!({"start_job": job_id.get()}),
                    Err(e) => json!({"start_job": format!("failed: {e}")}),
                }
            }
        };
        results.push(r);
    }
    serde_json::Value::Array(results)
}

fn within_notify_interval(t: &Trigger, now: OffsetDateTime) -> bool {
    match (t.notify_interval_hours, t.last_notified_at) {
        (Some(h), Some(last)) => now - last < Duration::hours(i64::from(h)),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn release(
    state: &AppState,
    t: &Trigger,
    events: i64,
    per_dev: i64,
    devices: i64,
    first: OffsetDateTime,
    now: OffsetDateTime,
    report: &mut Report,
) -> anyhow::Result<()> {
    let to32 = |v: i64| i32::try_from(v).unwrap_or(i32::MAX);
    let id = syslog::insert_release(
        &state.pool,
        t.id,
        to32(events),
        to32(per_dev),
        to32(devices),
        first,
        now,
    )
    .await?;
    report.released.push(id);
    tracing::info!(trigger = %t.name, events, devices, "trigger released");
    if t.notify.notifies() && !within_notify_interval(t, now) {
        let summary = json!({
            "trigger": t.name, "trigger_id": t.id.get(), "release_id": id,
            "events": events, "devices": devices, "first_event_at": first.to_string(), "released_at": now.to_string(),
        });
        let results = run_actions(state, t, &summary).await;
        syslog::mark_notified(&state.pool, t.id, id, &results, now).await?;
        report.notified.push(id);
    }
    Ok(())
}

/// Evaluates every active trigger whose evaluation period has elapsed.
pub async fn evaluate(state: &AppState, now: OffsetDateTime) -> anyhow::Result<Report> {
    let mut report = Report::default();
    let all = syslog::triggers(&state.pool, None).await?;
    for t in all.iter().filter(|t| t.active) {
        let period = Duration::minutes(i64::from(t.eval_period_minutes));
        let from = now - period;
        match t.kind {
            TriggerKind::Basic => {
                let (per_device, first) =
                    syslog::count_trigger_events(&state.pool, t.id, from, now).await?;
                let eval = t.thresholds.evaluate(
                    per_device
                        .iter()
                        .map(|(_, n)| u64::try_from(*n).unwrap_or(0)),
                );
                if eval.released {
                    let first = first.unwrap_or(from);
                    syslog::consume_trigger_events(&state.pool, t.id, now).await?;
                    release(
                        state,
                        t,
                        i64::try_from(eval.events).unwrap_or(i64::MAX),
                        i64::from(t.thresholds.no_events_per_device.unwrap_or(0)),
                        i64::try_from(eval.devices_over_threshold).unwrap_or(i64::MAX),
                        first,
                        now,
                        &mut report,
                    )
                    .await?;
                }
            }
            TriggerKind::Composite => {
                let children: Vec<&Trigger> = all
                    .iter()
                    .filter(|c| c.parent_id == Some(t.id) && c.active)
                    .collect();
                if children.is_empty() {
                    continue;
                }
                let mut first = now;
                let mut all_released = true;
                for c in &children {
                    if let Some(f) = syslog::latest_release_since(&state.pool, c.id, from).await? {
                        first = first.min(f);
                    } else {
                        all_released = false;
                        break;
                    }
                }
                // Do not release a composite twice for the same child releases.
                let already = syslog::latest_release_since(&state.pool, t.id, from)
                    .await?
                    .is_some();
                if all_released && !already {
                    release(state, t, 0, 0, 0, first, now, &mut report).await?;
                }
            }
        }
        syslog::set_trigger_evaluated(&state.pool, t.id, now).await?;
    }
    report.heartbeats_missing = heartbeats(state, now).await?;
    Ok(report)
}

/// Emits "Heartbeat missing" syslog messages, which syslog events and triggers can act on.
pub async fn heartbeats(state: &AppState, now: OffsetDateTime) -> anyhow::Result<usize> {
    let mut batch = Vec::new();
    for hb in syslog::heartbeats(&state.pool, None).await? {
        for (device, ip) in syslog::missing_heartbeats(&state.pool, &hb, now, 10_000).await? {
            let from = ip
                .as_deref()
                .and_then(|i| i.parse::<std::net::IpAddr>().ok())
                .map_or_else(
                    || std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                    |i| std::net::SocketAddr::new(i, 0),
                );
            batch.push((
                now,
                from,
                crate::syslog::Parsed {
                    facility: 16,
                    severity: 4,
                    hostname: String::new(),
                    tag: "UNITID".into(),
                    message: syslog::missing_heartbeat_message(&hb.name),
                    unit_id: Some(device.into_inner()),
                },
            ));
        }
    }
    let n = batch.len();
    if n > 0 {
        crate::syslog::process_batch(state, batch).await?;
    }
    Ok(n)
}

/// Periodic worker (one node at a time via lease).
pub async fn worker(state: AppState) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    loop {
        tick.tick().await;
        match leases::acquire(
            &state.pool,
            "triggers",
            &state.node_id,
            Duration::minutes(3),
        )
        .await
        {
            Ok(true) => {
                let now = OffsetDateTime::now_utc();
                if let Err(e) = evaluate(&state, now).await {
                    tracing::error!(error = %format!("{e:#}"), "trigger evaluation failed");
                }
                if let Err(e) = syslog::delete_old_for_events(&state.pool, now).await {
                    tracing::error!(error = %e, "syslog retention failed");
                }
            }
            Ok(false) => {}
            Err(e) => tracing::error!(error = %e, "trigger lease failed"),
        }
    }
}
