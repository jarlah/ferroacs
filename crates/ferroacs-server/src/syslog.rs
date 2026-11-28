//! UDP syslog receiver (S-01..S-06). Messages are parsed (RFC 3164 / 5424), attributed to a
//! device, matched against the unit type's syslog events, stored in batches and fed to
//! triggers. While the database is unavailable, batches are spooled to disk and replayed.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ferroacs_model::ids::{DeviceId, UnitTypeId};
use ferroacs_model::trigger::{DUPLICATE_WINDOW_SECS, StorePolicy};
use ferroacs_storage::syslog::{self, Message};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::app::AppState;

const MAX_SPOOL_BYTES: u64 = 512 * 1024 * 1024;

/// A parsed datagram before attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub facility: i16,
    pub severity: i16,
    pub hostname: String,
    pub tag: String,
    pub message: String,
    /// FreeACS convention: tag `UNITID` and content `[<unit id>]: <message>`.
    pub unit_id: Option<String>,
}

fn take_word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    s.split_once(' ').unwrap_or((s, ""))
}

fn bsd_timestamp(s: &str) -> Option<&str> {
    // "Mmm dd hh:mm:ss " (dd may be space-padded).
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let b = s.as_bytes();
    if s.len() >= 16
        && MONTHS.contains(&s.get(..3)?)
        && b[3] == b' '
        && b[6] == b' '
        && b[9] == b':'
        && b[12] == b':'
        && b[15] == b' '
    {
        Some(&s[16..])
    } else {
        None
    }
}

pub fn parse(raw: &str) -> Parsed {
    let raw = raw.trim_end_matches(['\n', '\r', '\0']);
    let (mut facility, mut severity, mut rest) = (1i16, 5i16, raw);
    if let Some(r) = raw.strip_prefix('<')
        && let Some((pri, after)) = r.split_once('>')
        && let Ok(p) = pri.parse::<i16>()
        && (0..=191).contains(&p)
    {
        facility = p / 8;
        severity = p % 8;
        rest = after;
    }
    let (hostname, tag, message);
    if let Some(r5424) = rest.strip_prefix("1 ") {
        // VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
        let (_ts, r) = take_word(r5424);
        let (host, r) = take_word(r);
        let (app, r) = take_word(r);
        let (_proc, r) = take_word(r);
        let (_msgid, r) = take_word(r);
        let r = r.trim_start();
        let msg = if let Some(m) = r.strip_prefix('-') {
            m.trim_start()
        } else if r.starts_with('[') {
            r.find("] ").map_or("", |i| &r[i + 2..])
        } else {
            r
        };
        hostname = if host == "-" {
            String::new()
        } else {
            host.to_owned()
        };
        tag = if app == "-" {
            String::new()
        } else {
            app.to_owned()
        };
        message = msg.trim_start_matches('\u{feff}').to_owned();
    } else {
        let body = bsd_timestamp(rest).unwrap_or(rest);
        // HOSTNAME TAG: MSG (hostname optional when no timestamp).
        let (first, after) = take_word(body);
        let (host, tagged) = if bsd_timestamp(rest).is_some() && !first.ends_with(':') {
            (first, after)
        } else {
            ("", body)
        };
        let (t, m) = match tagged.split_once(':') {
            Some((t, m)) if !t.contains(' ') || t.starts_with("UNITID") => {
                (t.trim(), m.trim_start())
            }
            _ => ("", tagged.trim()),
        };
        hostname = host.to_owned();
        tag = t.split('[').next().unwrap_or(t).to_owned();
        message = m.to_owned();
    }
    let mut p = Parsed {
        facility,
        severity,
        hostname,
        tag,
        message,
        unit_id: None,
    };
    if p.tag == "UNITID"
        && let Some(r) = p.message.strip_prefix('[')
        && let Some((id, msg)) = r.split_once("]:")
    {
        p.unit_id = Some(id.to_owned());
        p.message = msg.trim_start().to_owned();
    }
    p
}

pub type Received = (OffsetDateTime, SocketAddr, Parsed);

/// Attributes, classifies, stores and triggers one batch.
pub async fn process_batch(state: &AppState, batch: Vec<Received>) -> anyhow::Result<usize> {
    let pool = &state.pool;
    let ids: Vec<String> = batch
        .iter()
        .filter_map(|(_, _, p)| p.unit_id.clone())
        .collect();
    let hosts: Vec<String> = batch
        .iter()
        .map(|(_, _, p)| p.hostname.clone())
        .filter(|h| !h.is_empty())
        .collect();
    let ips: Vec<String> = batch.iter().map(|(_, a, _)| a.ip().to_string()).collect();
    let senders = syslog::resolve_senders(pool, &ids, &hosts, &ips).await?;
    let by_id: HashMap<&str, &syslog::Sender> =
        senders.iter().map(|s| (s.device_id.as_str(), s)).collect();
    let by_serial: HashMap<&str, &syslog::Sender> = senders
        .iter()
        .filter_map(|s| s.serial.as_deref().map(|k| (k, s)))
        .collect();
    let by_ip: HashMap<&str, &syslog::Sender> = senders
        .iter()
        .filter_map(|s| s.ip.as_deref().map(|k| (k, s)))
        .collect();
    let unit_types: Vec<i64> = {
        let mut v: Vec<i64> = senders.iter().map(|s| s.unit_type_id.get()).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let events = syslog::events(pool, &unit_types).await?;
    // Group membership for group-scoped events.
    let candidates: Vec<String> = senders
        .iter()
        .map(|s| s.device_id.as_str().to_owned())
        .collect();
    let mut members: HashMap<i64, Vec<DeviceId>> = HashMap::new();
    for e in &events {
        if let Some(g) = e.group_id
            && let std::collections::hash_map::Entry::Vacant(v) = members.entry(g.get())
        {
            v.insert(syslog::group_members(pool, g, &candidates).await?);
        }
    }
    let mut out = Vec::with_capacity(batch.len());
    // Duplicates within this batch are not in the database yet.
    let mut seen_in_batch: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    for (time, from, p) in batch {
        let ip = from.ip().to_string();
        let sender = p
            .unit_id
            .as_deref()
            .and_then(|i| by_id.get(i))
            .or_else(|| by_serial.get(p.hostname.as_str()))
            .or_else(|| by_ip.get(ip.as_str()))
            .copied();
        let mut event_no = None;
        let mut policy = StorePolicy::Store;
        if let Some(s) = sender
            && let Some(e) = events.iter().find(|e| {
                e.unit_type_id == s.unit_type_id
                    && e.group_id.is_none_or(|g| {
                        members
                            .get(&g.get())
                            .is_some_and(|m| m.contains(&s.device_id))
                    })
                    && e.expression.matches(&p.message)
            })
        {
            event_no = Some(e.event_no);
            policy = e.store_policy;
        }
        match policy {
            StorePolicy::Discard => continue,
            StorePolicy::Duplicate => {
                if let Some(s) = sender {
                    let key = (s.device_id.as_str().to_owned(), p.message.clone());
                    let since = time - time::Duration::seconds(DUPLICATE_WINDOW_SECS);
                    if seen_in_batch.contains(&key)
                        || syslog::is_duplicate(pool, &s.device_id, &p.message, since).await?
                    {
                        continue;
                    }
                    seen_in_batch.insert(key);
                }
            }
            StorePolicy::Store => {}
        }
        out.push(Message {
            time,
            device_id: sender.map(|s| s.device_id.clone()),
            unit_type_id: sender.map(|s| s.unit_type_id),
            ip,
            facility: p.facility,
            severity: p.severity,
            hostname: p.hostname,
            tag: p.tag,
            message: p.message,
            event_no,
        });
    }
    store(state, &out).await?;
    feed_triggers(state, &out).await?;
    Ok(out.len())
}

/// Stores a batch, spooling to disk if the database is down and replaying the spool after.
async fn store(state: &AppState, msgs: &[Message]) -> anyhow::Result<()> {
    match syslog::insert_batch(&state.pool, msgs).await {
        Ok(_) => {
            replay_spool(state).await;
            Ok(())
        }
        Err(e) => {
            tracing::warn!(error = %e, n = msgs.len(), "syslog insert failed; spooling");
            spool(&state.config.spool_dir, msgs).await
        }
    }
}

fn spool_file(dir: &Path) -> PathBuf {
    dir.join("syslog.jsonl")
}

pub async fn spool(dir: &Path, msgs: &[Message]) -> anyhow::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    let path = spool_file(dir);
    if tokio::fs::metadata(&path)
        .await
        .is_ok_and(|m| m.len() > MAX_SPOOL_BYTES)
    {
        tracing::error!(path = %path.display(), "syslog spool full; dropping messages");
        return Ok(());
    }
    let mut f = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .await?;
    let mut buf = String::new();
    for m in msgs {
        buf.push_str(&serde_json::to_string(m)?);
        buf.push('\n');
    }
    f.write_all(buf.as_bytes()).await?;
    Ok(())
}

async fn replay_spool(state: &AppState) {
    let path = spool_file(&state.config.spool_dir);
    let Ok(text) = tokio::fs::read_to_string(&path).await else {
        return;
    };
    let msgs: Vec<Message> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    for chunk in msgs.chunks(5000) {
        if let Err(e) = syslog::insert_batch(&state.pool, chunk).await {
            tracing::warn!(error = %e, "spool replay failed; will retry");
            return;
        }
    }
    let _ = tokio::fs::remove_file(&path).await;
    tracing::info!(n = msgs.len(), "syslog spool replayed");
}

async fn feed_triggers(state: &AppState, msgs: &[Message]) -> anyhow::Result<()> {
    let mut by_event: BTreeMap<(i64, i32), Vec<String>> = BTreeMap::new();
    for m in msgs {
        if let (Some(ev), Some(ut), Some(dev)) = (m.event_no, m.unit_type_id, &m.device_id) {
            by_event
                .entry((ut.get(), ev))
                .or_default()
                .push(dev.as_str().to_owned());
        }
    }
    let now = OffsetDateTime::now_utc();
    for ((ut, ev), devices) in by_event {
        for (trigger, group) in syslog::triggers_for_event(&state.pool, UnitTypeId(ut), ev).await? {
            let devs = match group {
                Some(g) => syslog::group_members(&state.pool, g, &devices)
                    .await?
                    .into_iter()
                    .map(DeviceId::into_inner)
                    .collect(),
                None => devices.clone(),
            };
            if !devs.is_empty() {
                syslog::add_trigger_events(&state.pool, trigger, &devs, now).await?;
            }
        }
    }
    Ok(())
}

/// Receives datagrams and hands them to the batcher.
pub async fn run(state: AppState, socket: Arc<UdpSocket>) {
    let (tx, mut rx) = mpsc::channel::<Received>(100_000);
    let st = state.clone();
    tokio::spawn(async move {
        let mut batch = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                m = rx.recv() => match m {
                    Some(m) => {
                        batch.push(m);
                        if batch.len() < 2000 { continue; }
                    }
                    None => return,
                },
                _ = tick.tick() => {}
            }
            if batch.is_empty() {
                continue;
            }
            let b = std::mem::take(&mut batch);
            if let Err(e) = process_batch(&st, b).await {
                tracing::error!(error = %format!("{e:#}"), "syslog batch failed");
            }
        }
    });
    let mut buf = vec![0u8; 8192];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, from)) => {
                let p = parse(&String::from_utf8_lossy(&buf[..n]));
                if tx.try_send((OffsetDateTime::now_utc(), from, p)).is_err() {
                    tracing::warn!("syslog queue full; dropping message");
                }
            }
            Err(e) => tracing::warn!(error = %e, "syslog recv failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bsd_5424_and_unitid() {
        let p = parse("<134>Nov 28 10:00:00 SN123 dhcpd[42]: lease renewed for 10.0.0.5");
        assert_eq!((p.facility, p.severity), (16, 6));
        assert_eq!(p.hostname, "SN123");
        assert_eq!(p.tag, "dhcpd");
        assert_eq!(p.message, "lease renewed for 10.0.0.5");

        let p = parse(
            "<165>1 2026-11-28T10:00:00Z gw01 voipd 77 ID47 [x@1 a=\"b\"] SIP register failed",
        );
        assert_eq!((p.facility, p.severity), (20, 5));
        assert_eq!(p.hostname, "gw01");
        assert_eq!(p.tag, "voipd");
        assert_eq!(p.message, "SIP register failed");

        let p = parse("<13>UNITID: [00D09E-SimGW-SN1]: link down");
        assert_eq!(p.unit_id.as_deref(), Some("00D09E-SimGW-SN1"));
        assert_eq!(p.message, "link down");

        let p = parse("plain text without header");
        assert_eq!(p.message, "plain text without header");
        assert_eq!((p.facility, p.severity), (1, 5));
    }
}
