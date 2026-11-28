//! Connection requests (C-01..C-04, SD-13, SD-14, SD-28).
//!
//! Order of attempts for CWMP devices (FreeACS `Kick.java`):
//! 1. HTTP GET to `ConnectionRequestURL`, following the CPE's digest/basic challenge;
//!    200/204 = success;
//! 2. the same URL with the host replaced by the device's public IP (port forwarding);
//! 3. a TR-111 UDP connection request to `UDPConnectionRequestAddress`, sent from the STUN
//!    socket (the NAT binding only admits packets from the address it was created towards).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ferroacs_model::device::Protocol;
use ferroacs_model::ids::DeviceId;
use ferroacs_model::job::DeviceJobStatus;
use ferroacs_storage::cr_queue;
use ferroacs_storage::devices::{self, CrInfo};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha1::Sha1;
use tokio::net::UdpSocket;

use crate::app::AppState;
use crate::cwmp::auth;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KickResult {
    pub ok: bool,
    pub method: &'static str,
    pub detail: String,
}

impl KickResult {
    fn ok(method: &'static str, detail: impl Into<String>) -> Self {
        Self {
            ok: true,
            method,
            detail: detail.into(),
        }
    }
    fn fail(method: &'static str, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            method,
            detail: detail.into(),
        }
    }
}

/// HTTP connection request with challenge handling.
async fn http_cr(state: &AppState, url: &str, user: &str, pass: &str) -> KickResult {
    let client = &state.http;
    let first = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => return KickResult::fail("http", format!("{url}: {e}")),
    };
    let status = first.status();
    if status.is_success() {
        return KickResult::ok("http", format!("{url}: {status}"));
    }
    if status != reqwest::StatusCode::UNAUTHORIZED {
        return KickResult::fail("http", format!("{url}: {status}"));
    }
    let Some(challenge) = first
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return KickResult::fail("http", format!("{url}: 401 without challenge"));
    };
    let uri = reqwest::Url::parse(url).map_or_else(
        |_| "/".to_owned(),
        |u| match u.query() {
            Some(q) => format!("{}?{q}", u.path()),
            None => u.path().to_owned(),
        },
    );
    let req = if challenge
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("basic")
    {
        client.get(url).basic_auth(user, Some(pass))
    } else {
        let cnonce = format!("{:016x}", rand::random::<u64>());
        match auth::client_digest(&challenge, user, pass, "GET", &uri, &cnonce, 1) {
            Some(h) => client.get(url).header(reqwest::header::AUTHORIZATION, h),
            None => return KickResult::fail("http", format!("{url}: unparseable challenge")),
        }
    };
    match req.send().await {
        Ok(r) if r.status().is_success() => {
            KickResult::ok("http", format!("{url}: {}", r.status()))
        }
        Ok(r) => KickResult::fail(
            "http",
            format!("{url}: {} after authentication", r.status()),
        ),
        Err(e) => KickResult::fail("http", format!("{url}: {e}")),
    }
}

fn is_private(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok_and(|ip| match ip {
        std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    })
}

/// TR-069 Annex G message: `GET http://<addr>?ts=&id=&un=&cn=&sig= HTTP/1.1` + `Host`.
pub fn tr111_message(addr: &str, user: &str, pass: &str, ts: u64, id: u64, cn: &str) -> String {
    let text = format!("{ts}{id}{user}{cn}");
    let sig = <Hmac<Sha1> as KeyInit>::new_from_slice(pass.as_bytes())
        .map(|mut m| {
            m.update(text.as_bytes());
            hex::encode_upper(m.finalize().into_bytes())
        })
        .unwrap_or_default();
    format!(
        "GET http://{addr}?ts={ts}&id={id}&un={user}&cn={cn}&sig={sig} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
    )
}

async fn udp_cr(state: &AppState, addr: &str, user: &str, pass: &str) -> KickResult {
    let Ok(target) = tokio::net::lookup_host(addr).await.map(|mut a| a.next()) else {
        return KickResult::fail("udp", format!("cannot resolve {addr}"));
    };
    let Some(target) = target else {
        return KickResult::fail("udp", format!("cannot resolve {addr}"));
    };
    let ts = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0);
    let id: u64 = rand::random::<u32>().into();
    let cn = format!("{:016X}", rand::random::<u64>());
    let msg = tr111_message(addr, user, pass, ts, id, &cn);
    let socket = match state.stun_socket.get() {
        Some(s) => Arc::clone(s),
        None => match UdpSocket::bind("0.0.0.0:0").await {
            Ok(s) => Arc::new(s),
            Err(e) => return KickResult::fail("udp", e.to_string()),
        },
    };
    for i in 0..3u64 {
        if let Err(e) = socket.send_to(msg.as_bytes(), target).await {
            return KickResult::fail("udp", format!("{target}: {e}"));
        }
        if i < 2 {
            tokio::time::sleep(Duration::from_millis(200 * (i + 1))).await;
        }
    }
    KickResult::ok("udp", format!("sent to {target}"))
}

/// Kicks one device (inline; also used by the queue worker).
pub async fn kick_info(state: &AppState, info: &CrInfo) -> KickResult {
    match info.protocol {
        Protocol::Usp => return crate::usp::kick(state, &info.device_id).await,
        Protocol::Cwmp => {}
    }
    let user = info.cr_username.clone().unwrap_or_default();
    // FreeACS fallback: password defaults to the username.
    let pass = info.cr_password.clone().unwrap_or_else(|| user.clone());
    let mut tried = Vec::new();
    if let Some(url) = info
        .connection_request_url
        .as_deref()
        .filter(|u| !u.is_empty())
    {
        let r = http_cr(state, url, &user, &pass).await;
        if r.ok {
            return r;
        }
        tried.push(r.detail);
        // Port forwarding: the URL names a private address, but we know the public one.
        if let (Ok(mut u), Some(ip)) = (reqwest::Url::parse(url), info.ip.as_deref())
            && u.host_str().is_some_and(is_private)
            && u.host_str() != Some(ip)
            && u.set_host(Some(ip)).is_ok()
        {
            let r = http_cr(state, u.as_str(), &user, &pass).await;
            if r.ok {
                return r;
            }
            tried.push(r.detail);
        }
    }
    if let Some(addr) = info
        .udp_connection_request_address
        .as_deref()
        .filter(|a| !a.is_empty())
    {
        let r = udp_cr(state, addr, &user, &pass).await;
        if r.ok {
            return r;
        }
        tried.push(r.detail);
    }
    if tried.is_empty() {
        return KickResult::fail("none", "device has no connection request address");
    }
    KickResult::fail("all", tried.join("; "))
}

pub async fn kick(state: &AppState, id: &DeviceId) -> anyhow::Result<KickResult> {
    match devices::cr_info(&state.pool, id).await? {
        Some(info) => Ok(kick_info(state, &info).await),
        None => Ok(KickResult::fail("none", "unknown device")),
    }
}

const MAX_ATTEMPTS: i32 = 3;

/// Processes the connection-request queue (KICK jobs, scheduled kicks) on every node.
pub async fn worker(state: AppState) {
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tick.tick().await;
        let items = match cr_queue::claim(&state.pool, 256).await {
            Ok(i) => i,
            Err(e) => {
                tracing::error!(error = %e, "cr queue claim failed");
                continue;
            }
        };
        for item in items {
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                return;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = process(&state, &item).await {
                    tracing::error!(device = %item.device_id, error = %e, "cr processing failed");
                }
            });
        }
    }
}

/// Processes everything currently due in the queue once (tests, CLI).
pub async fn drain_queue(state: &AppState) -> anyhow::Result<usize> {
    let mut n = 0;
    loop {
        let items = cr_queue::claim(&state.pool, 256).await?;
        if items.is_empty() {
            return Ok(n);
        }
        for item in &items {
            process(state, item).await?;
            n += 1;
        }
    }
}

async fn process(state: &AppState, item: &cr_queue::Item) -> anyhow::Result<()> {
    let r = kick(state, &item.device_id).await?;
    crate::metrics::connection_request(r.ok);
    let now = time::OffsetDateTime::now_utc();
    let finish = |status, reason: Option<String>| async move {
        if let Some(job) = item.job_id {
            let mut tx = state.pool.begin().await?;
            ferroacs_storage::jobs::finish_device(
                &mut tx,
                job,
                &item.device_id,
                status,
                reason.as_deref(),
                now,
            )
            .await?;
            tx.commit().await?;
        }
        anyhow::Ok(())
    };
    if r.ok {
        finish(DeviceJobStatus::CompletedOk, None).await?;
    } else if item.attempts + 1 < MAX_ATTEMPTS {
        let backoff = time::Duration::seconds(30 * (1 << item.attempts.clamp(0, 6)));
        cr_queue::retry(&state.pool, item, &r.detail, backoff).await?;
    } else {
        finish(DeviceJobStatus::ConfirmedFailed, Some(r.detail)).await?;
    }
    Ok(())
}

/// Binds the STUN socket address for logging.
pub fn describe(addr: Option<SocketAddr>) -> String {
    addr.map_or_else(|| "ephemeral".to_owned(), |a| a.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn annex_g_message() {
        // Vector built from TR-069 Annex G's parameters (ts in seconds, uppercase hex sig).
        let m = tr111_message(
            "10.1.1.1:8080",
            "CPE57689",
            "pw",
            1_120_673_700,
            1234,
            "XTGRWIPC6D3IPXS3",
        );
        assert!(m.starts_with(
            "GET http://10.1.1.1:8080?ts=1120673700&id=1234&un=CPE57689&cn=XTGRWIPC6D3IPXS3&sig="
        ));
        assert!(m.ends_with(" HTTP/1.1\r\nHost: 10.1.1.1:8080\r\n\r\n"));
        let sig = m.split("sig=").nth(1).unwrap().split(' ').next().unwrap();
        assert_eq!(sig.len(), 40);
        assert_eq!(sig, sig.to_ascii_uppercase());
        // Independent HMAC-SHA1 check (RFC 2202 test case 2).
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac.finalize().into_bytes()),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn private_hosts() {
        assert!(is_private("192.168.1.1"));
        assert!(is_private("10.0.0.1"));
        assert!(!is_private("8.8.8.8"));
        assert!(!is_private("cpe.example.com"));
    }
}
