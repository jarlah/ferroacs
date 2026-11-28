//! Load generator: drives sustained and burst CWMP sessions from many simulated devices.
//!
//! Devices are visited round-robin and keep their state (ParameterKey, firmware, booted) in
//! memory, so a run models a fleet over time. `warmup` gives every device one unmeasured
//! session first, so the measured phases see the steady state (devices already provisioned)
//! instead of first contact. Several phases (e.g. sustained, then a 10x burst) share that state.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use serde::Serialize;
use tokio::sync::{Mutex, Semaphore};

use crate::cwmp::{Cpe, CpeConfig, SessionStats};

#[derive(Debug, Clone)]
pub struct LoadConfig {
    pub acs_url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub devices: u64,
    /// Device serial offset (lets several generators share one database).
    pub first_serial: u64,
    /// One unmeasured session per device before the measured phases.
    pub warmup: bool,
    /// Measured phases: `(sessions per second, duration)`, run back to back.
    pub phases: Vec<(f64, Duration)>,
    pub max_in_flight: usize,
}

/// Compact per-device state so a million devices fit in memory.
#[derive(Debug, Clone, Default)]
struct DeviceState {
    parameter_key: String,
    software_version: Option<String>,
    booted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub sessions_ok: u64,
    pub sessions_failed: u64,
    pub elapsed_secs: f64,
    pub achieved_rate: f64,
    pub target_rate: f64,
    pub session_ms_p50: f64,
    pub session_ms_p99: f64,
    pub session_ms_max: f64,
    pub request_ms_p50: f64,
    pub request_ms_p99: f64,
    pub http_requests: u64,
    pub rpcs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Warmup {
    pub sessions_ok: u64,
    pub sessions_failed: u64,
    pub elapsed_secs: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    pub devices: u64,
    pub warmup: Option<Warmup>,
    pub phases: Vec<Report>,
}

fn serial(i: u64) -> String {
    format!("SIM{i:010}")
}

struct Shared {
    cfg: LoadConfig,
    http: reqwest::Client,
    states: Vec<Mutex<DeviceState>>,
    /// Round-robin position, shared by phases so they continue where the last one stopped.
    next: AtomicU64,
}

/// One session for device `idx`, updating its remembered state.
async fn one_session(sh: &Shared, idx: u64) -> anyhow::Result<SessionStats> {
    let slot = usize::try_from(idx)
        .ok()
        .and_then(|i| sh.states.get(i))
        .ok_or_else(|| anyhow::anyhow!("device index {idx} out of range"))?;
    let mut st = slot.lock().await;
    let mut c = CpeConfig::new(&sh.cfg.acs_url, &serial(sh.cfg.first_serial + idx))?;
    c.username.clone_from(&sh.cfg.username);
    c.password.clone_from(&sh.cfg.password);
    if let Some(v) = &st.software_version {
        c.software_version.clone_from(v);
    }
    let mut cpe = Cpe::new(c, sh.http.clone())?;
    cpe.restore(&st.parameter_key, st.booted);
    let stats = cpe.session(&[]).await?;
    cpe.parameter_key().clone_into(&mut st.parameter_key);
    st.software_version = cpe
        .value("Device.DeviceInfo.SoftwareVersion")
        .map(str::to_owned);
    st.booted = true;
    Ok(stats)
}

pub async fn run(cfg: LoadConfig) -> anyhow::Result<RunReport> {
    let http = reqwest::Client::builder()
        .pool_max_idle_per_host(cfg.max_in_flight)
        .timeout(Duration::from_secs(30))
        .build()?;
    let states = (0..cfg.devices)
        .map(|_| Mutex::new(DeviceState::default()))
        .collect();
    let sh = Arc::new(Shared {
        cfg: cfg.clone(),
        http,
        states,
        next: AtomicU64::new(0),
    });
    let warmup = if cfg.warmup {
        Some(warm(&sh).await)
    } else {
        None
    };
    let mut phases = Vec::new();
    for (rate, duration) in &cfg.phases {
        phases.push(phase(&sh, *rate, *duration).await?);
    }
    Ok(RunReport {
        devices: cfg.devices,
        warmup,
        phases,
    })
}

async fn warm(sh: &Arc<Shared>) -> Warmup {
    let start = Instant::now();
    let sem = Arc::new(Semaphore::new(sh.cfg.max_in_flight));
    let ok = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for idx in 0..sh.cfg.devices {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let (sh, ok, failed) = (Arc::clone(sh), Arc::clone(&ok), Arc::clone(&failed));
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            match one_session(&sh, idx).await {
                Ok(_) => ok.fetch_add(1, Ordering::Relaxed),
                Err(_) => failed.fetch_add(1, Ordering::Relaxed),
            };
        }));
        handles.retain(|h| !h.is_finished());
    }
    for h in handles {
        let _ = h.await;
    }
    Warmup {
        sessions_ok: ok.load(Ordering::Relaxed),
        sessions_failed: failed.load(Ordering::Relaxed),
        elapsed_secs: start.elapsed().as_secs_f64(),
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
async fn phase(sh: &Arc<Shared>, rate: f64, duration: Duration) -> anyhow::Result<Report> {
    let hist = || Histogram::<u64>::new_with_bounds(1, 600_000_000, 3);
    let sessions = Arc::new(Mutex::new(hist()?));
    let requests = Arc::new(Mutex::new(hist()?));
    let ok = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let http_reqs = Arc::new(AtomicU64::new(0));
    let rpcs = Arc::new(AtomicU64::new(0));
    let sem = Arc::new(Semaphore::new(sh.cfg.max_in_flight));
    let start = Instant::now();
    let mut ticker = tokio::time::interval(Duration::from_secs_f64(1.0 / rate.max(0.001)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let mut handles = Vec::new();
    while start.elapsed() < duration {
        ticker.tick().await;
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let idx = sh.next.fetch_add(1, Ordering::Relaxed) % sh.cfg.devices.max(1);
        let (sh, sessions, requests, ok, failed, http_reqs, rpcs) = (
            Arc::clone(sh),
            Arc::clone(&sessions),
            Arc::clone(&requests),
            Arc::clone(&ok),
            Arc::clone(&failed),
            Arc::clone(&http_reqs),
            Arc::clone(&rpcs),
        );
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            match one_session(&sh, idx).await {
                Ok(stats) => {
                    ok.fetch_add(1, Ordering::Relaxed);
                    http_reqs.fetch_add(u64::from(stats.http_requests), Ordering::Relaxed);
                    rpcs.fetch_add(stats.rpcs.len() as u64, Ordering::Relaxed);
                    let _ = sessions
                        .lock()
                        .await
                        .record(stats.duration.as_micros() as u64);
                    let mut r = requests.lock().await;
                    for l in stats.latencies {
                        let _ = r.record(l.as_micros() as u64);
                    }
                }
                Err(e) => {
                    if failed.fetch_add(1, Ordering::Relaxed) < 5 {
                        tracing::warn!(error = %format!("{e:#}"), "session failed");
                    }
                }
            }
        }));
        handles.retain(|h| !h.is_finished());
    }
    for h in handles {
        let _ = h.await;
    }
    let elapsed = start.elapsed().as_secs_f64();
    let s = sessions.lock().await;
    let r = requests.lock().await;
    let ms = |h: &Histogram<u64>, q: f64| h.value_at_quantile(q) as f64 / 1000.0;
    let total_ok = ok.load(Ordering::Relaxed);
    Ok(Report {
        sessions_ok: total_ok,
        sessions_failed: failed.load(Ordering::Relaxed),
        elapsed_secs: elapsed,
        achieved_rate: total_ok as f64 / elapsed,
        target_rate: rate,
        session_ms_p50: ms(&s, 0.5),
        session_ms_p99: ms(&s, 0.99),
        session_ms_max: s.max() as f64 / 1000.0,
        request_ms_p50: ms(&r, 0.5),
        request_ms_p99: ms(&r, 0.99),
        http_requests: http_reqs.load(Ordering::Relaxed),
        rpcs: rpcs.load(Ordering::Relaxed),
    })
}
