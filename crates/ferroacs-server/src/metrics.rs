//! Prometheus metrics at `GET /metrics` (text exposition format).
//!
//! Counters and histograms are recorded where things happen (HTTP middleware, session
//! finalisation, connection requests); fleet gauges are read from the database at scrape time,
//! so every node reports the same cluster-wide values.

use std::sync::OnceLock;
use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};

use crate::AppState;

static HANDLE: OnceLock<Option<PrometheusHandle>> = OnceLock::new();

/// Installs the global recorder once per process (tests start many servers in one process).
pub fn install() -> Option<&'static PrometheusHandle> {
    HANDLE
        .get_or_init(|| {
            let buckets = [
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
            ];
            let recorder = PrometheusBuilder::new()
                .set_buckets_for_metric(Matcher::Suffix("_seconds".into()), &buckets)
                .ok()?
                .build_recorder();
            let handle = recorder.handle();
            metrics::set_global_recorder(recorder).ok()?;
            describe();
            Some(handle)
        })
        .as_ref()
}

fn describe() {
    metrics::describe_counter!(
        "ferroacs_http_requests_total",
        "HTTP requests by route and status"
    );
    metrics::describe_histogram!(
        "ferroacs_http_request_duration_seconds",
        "HTTP request latency by route"
    );
    metrics::describe_counter!(
        "ferroacs_provisioning_sessions_total",
        "Finished provisioning sessions by protocol and outcome"
    );
    metrics::describe_histogram!(
        "ferroacs_provisioning_session_duration_seconds",
        "Provisioning session duration (first message to final response)"
    );
    metrics::describe_counter!(
        "ferroacs_provisioning_rpcs_total",
        "RPCs/USP requests sent in sessions"
    );
    metrics::describe_counter!(
        "ferroacs_connection_requests_total",
        "Connection requests by result"
    );
}

/// Records one finished provisioning session.
pub fn session(protocol: &str, outcome: &str, duration_ms: i128, rpcs: u32) {
    let labels = [
        ("protocol", protocol.to_owned()),
        ("outcome", outcome.to_owned()),
    ];
    metrics::counter!("ferroacs_provisioning_sessions_total", &labels).increment(1);
    #[allow(clippy::cast_precision_loss)]
    metrics::histogram!("ferroacs_provisioning_session_duration_seconds", "protocol" => protocol.to_owned())
        .record(duration_ms as f64 / 1000.0);
    metrics::counter!("ferroacs_provisioning_rpcs_total", "protocol" => protocol.to_owned())
        .increment(u64::from(rpcs));
}

/// Records one connection request attempt.
pub fn connection_request(ok: bool) {
    metrics::counter!("ferroacs_connection_requests_total", "result" => if ok { "ok" } else { "failed" })
        .increment(1);
}

/// HTTP middleware: requests and latency per matched route (bounded label cardinality).
pub async fn track(req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let method = req.method().as_str().to_owned();
    let start = Instant::now();
    let resp = next.run(req).await;
    let status = resp.status().as_u16().to_string();
    metrics::counter!("ferroacs_http_requests_total", "route" => route.clone(), "method" => method, "status" => status)
        .increment(1);
    metrics::histogram!("ferroacs_http_request_duration_seconds", "route" => route)
        .record(start.elapsed().as_secs_f64());
    resp
}

/// `GET /metrics`. Protected by `metrics_token` (bearer) when configured.
pub async fn handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = &state.config.metrics_token {
        let ok = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| constant_time_eq(t.as_bytes(), token.as_bytes()));
        if !ok {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    let Some(handle) = install() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "metrics recorder unavailable",
        )
            .into_response();
    };
    let mut body = handle.render();
    body.push_str(&provider_gauges(&state));
    match fleet_gauges(&state).await {
        Ok(g) => body.push_str(&g),
        Err(e) => tracing::warn!(error = %e, "metrics: fleet gauges unavailable"),
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

/// Whether this node can use each OIDC provider.
fn provider_gauges(state: &AppState) -> String {
    use std::fmt::Write;
    let Some(providers) = &state.oidc else {
        return String::new();
    };
    let name = "ferroacs_oidc_provider_up";
    let mut s = format!(
        "# HELP {name} Whether discovery and keys of an OIDC provider are available\n# TYPE {name} gauge\n"
    );
    for (id, status) in providers.status() {
        let _ = writeln!(s, "{name}{{provider=\"{id}\"}} {}", u8::from(status.up));
    }
    s
}

async fn fleet_gauges(state: &AppState) -> anyhow::Result<String> {
    use std::fmt::Write;
    let g = ferroacs_storage::reports::fleet_gauges(&state.pool).await?;
    let mut s = String::new();
    let mut gauge = |name: &str, help: &str, v: i64| {
        let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}");
    };
    gauge("ferroacs_devices", "Registered devices", g.devices);
    gauge(
        "ferroacs_devices_active_24h",
        "Devices that contacted the ACS in the last 24 h",
        g.active_24h,
    );
    gauge(
        "ferroacs_cwmp_sessions_open",
        "Open CWMP sessions",
        g.cwmp_sessions,
    );
    gauge(
        "ferroacs_connection_request_queue",
        "Queued connection requests",
        g.cr_queue,
    );
    gauge(
        "ferroacs_jobs_running",
        "Jobs in status started",
        g.jobs_running,
    );
    gauge(
        "ferroacs_db_pool_connections",
        "Database pool connections (this node)",
        i64::from(state.pool.size()),
    );
    gauge(
        "ferroacs_db_pool_idle",
        "Idle database pool connections (this node)",
        i64::try_from(state.pool.num_idle()).unwrap_or(i64::MAX),
    );
    Ok(s)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
