//! USP controller (TR-369): MTP hub, record handling, provisioning rounds.

pub mod flow;
pub mod mqtt;
pub mod ws;

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use ferroacs_model::ids::{DeviceId, EndpointId};
use ferroacs_usp::mtp::{Mtp, MtpError, ReplyTo};
use ferroacs_usp::record::{self, Inbound, SarState, SessionContextMeta};
use ferroacs_usp::{message, pb, record::negotiate};
use prost::Message as _;
use tokio::sync::mpsc;

use crate::app::AppState;
use crate::cr::KickResult;

/// A WebSocket held by this node.
struct WsConnection {
    /// Order in which the connections opened: a higher number is a newer one.
    number: i64,
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

/// Node-local MTP state.
pub struct Hub {
    pub endpoint: EndpointId,
    /// WebSockets held by this node.
    ws: Mutex<HashMap<DeviceId, WsConnection>>,
    pub mqtt: OnceLock<mqtt::MqttMtp>,
}

impl Hub {
    pub fn new(endpoint: &str) -> Self {
        Self {
            // Validated by Config::load; tests may pass anything.
            endpoint: EndpointId::try_from(endpoint)
                .unwrap_or_else(|_| EndpointId::default_controller()),
            ws: Mutex::default(),
            mqtt: OnceLock::new(),
        }
    }

    /// Makes a connection the device's, unless a newer one is open.
    fn ws_register(&self, device: &DeviceId, number: i64, tx: &mpsc::UnboundedSender<Vec<u8>>) {
        let mut m = self.ws.lock().unwrap_or_else(PoisonError::into_inner);
        if !m
            .get(device)
            .is_some_and(|c| c.number > number && !c.tx.is_closed())
        {
            let tx = tx.clone();
            m.insert(device.clone(), WsConnection { number, tx });
        }
    }

    pub fn ws_unregister(&self, device: &DeviceId, tx: &mpsc::UnboundedSender<Vec<u8>>) {
        let mut m = self.ws.lock().unwrap_or_else(PoisonError::into_inner);
        if m.get(device).is_some_and(|c| c.tx.same_channel(tx)) {
            m.remove(device);
        }
    }

    pub fn ws_sender(&self, device: &DeviceId) -> Option<mpsc::UnboundedSender<Vec<u8>>> {
        self.ws
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(device)
            .map(|c| c.tx.clone())
    }
}

/// WebSocket MTP of this node: local socket, or the Postgres outbox for another node's socket.
pub struct WsMtp<'a>(pub &'a AppState);

impl Mtp for WsMtp<'_> {
    type Address = (String, DeviceId);
    async fn send(&self, (node, device): &Self::Address, record: Vec<u8>) -> Result<(), MtpError> {
        let state = self.0;
        if *node == state.node_id {
            return state
                .usp
                .ws_sender(device)
                .ok_or(MtpError::NotConnected)?
                .send(record)
                .map_err(|_| MtpError::NotConnected);
        }
        ferroacs_storage::usp::outbox_push(&state.pool, node, device, &record)
            .await
            .map_err(|e| MtpError::Transport(e.to_string()))
    }
}

async fn log_usp(state: &AppState, device: &DeviceId, incoming: bool, summary: String) {
    if ferroacs_storage::devices::is_debug(&state.pool, device)
        .await
        .unwrap_or(false)
        && let Err(e) =
            ferroacs_storage::events::session_log(&state.pool, device, incoming, &summary).await
    {
        tracing::warn!(%device, error = %e, "USP session_log insert failed");
    }
}

async fn send_record(state: &AppState, device: &DeviceId, rec: Vec<u8>) -> Result<(), MtpError> {
    let reply: Option<ReplyTo> = ferroacs_storage::usp::reply_to(&state.pool, device)
        .await
        .map_err(|e| MtpError::Transport(e.to_string()))?;
    match reply {
        Some(ReplyTo::WebSocket { node_id, .. }) => {
            WsMtp(state).send(&(node_id, device.clone()), rec).await
        }
        Some(ReplyTo::Mqtt { topic }) => match state.usp.mqtt.get() {
            Some(m) => m.send(&topic, rec).await,
            None => Err(MtpError::Transport(
                "MQTT not configured on this node".into(),
            )),
        },
        None => Err(MtpError::NotConnected),
    }
}

/// Sends a Msg to an agent over whatever MTP it last used, wrapping in E2E `SessionContext`
/// when an active E2E session exists for the device.
pub async fn send_msg(
    state: &AppState,
    device: &DeviceId,
    version: &str,
    payload: Vec<u8>,
) -> Result<(), MtpError> {
    let to =
        EndpointId::try_from(device.as_str()).map_err(|e| MtpError::Transport(e.to_string()))?;
    if ferroacs_storage::devices::is_debug(&state.pool, device)
        .await
        .unwrap_or(false)
    {
        let summary = match pb::Msg::decode(payload.as_slice()) {
            Ok(msg) => format!("USP v{version} {msg:?}"),
            Err(_) => format!("USP v{version} ({} bytes)", payload.len()),
        };
        if let Err(e) =
            ferroacs_storage::events::session_log(&state.pool, device, false, &summary).await
        {
            tracing::warn!(%device, error = %e, "USP session_log insert failed");
        }
    }
    let rec = match ferroacs_storage::usp::next_session_seq(&state.pool, device)
        .await
        .map_err(|e| MtpError::Transport(e.to_string()))?
    {
        Some((session_id, sequence_id, expected_id)) => record::encode_session_msg(
            &state.usp.endpoint,
            &to,
            version,
            SessionContextMeta {
                session_id,
                sequence_id,
                expected_id,
                retransmit_id: 0,
                payload_sar_state: SarState::None,
                payloadrec_sar_state: SarState::None,
            },
            vec![payload],
        ),
        None => record::encode_msg(&state.usp.endpoint, &to, version, payload),
    };
    send_record(state, device, rec).await
}

/// How a record arrived.
pub enum Via<'a> {
    WebSocket {
        connection: i64,
        tx: &'a mpsc::UnboundedSender<Vec<u8>>,
    },
    Mqtt {
        response_topic: Option<String>,
    },
}

async fn handle_payload(
    state: &AppState,
    device: &DeviceId,
    version: &str,
    payload: Vec<u8>,
    reply: Option<ReplyTo>,
) -> anyhow::Result<()> {
    if ferroacs_storage::devices::is_debug(&state.pool, device)
        .await
        .unwrap_or(false)
    {
        let summary = match pb::Msg::decode(payload.as_slice()) {
            Ok(msg) => format!("USP v{version} {msg:?}"),
            Err(_) => format!("USP v{version} ({} bytes)", payload.len()),
        };
        if let Err(e) =
            ferroacs_storage::events::session_log(&state.pool, device, true, &summary).await
        {
            tracing::warn!(%device, error = %e, "USP session_log insert failed");
        }
    }
    match message::decode(&payload) {
        Ok(message::Inbound::Notify {
            msg_id,
            subscription_id,
            send_resp,
            notification,
        }) => {
            if send_resp {
                let resp = message::encode_notify_resp(&msg_id, &subscription_id);
                if let Err(e) = send_msg(state, device, version, resp).await {
                    tracing::warn!(%device, error = %e, "NotifyResp not sent");
                }
            }
            flow::start(
                state,
                device,
                version,
                flow::Trigger::Notify(notification),
                reply,
            )
            .await?;
        }
        Ok(m @ (message::Inbound::Response { .. } | message::Inbound::Error { .. })) => {
            Box::pin(flow::resume(state, device, m)).await?;
        }
        Err(e) => tracing::warn!(%device, error = %e, "undecodable USP msg"),
    }
    Ok(())
}

/// Entry point for every received record.
pub async fn handle_record(
    state: &AppState,
    bytes: &[u8],
    via: Via<'_>,
) -> anyhow::Result<Option<DeviceId>> {
    let inbound = match record::decode(bytes, &state.usp.endpoint) {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(error = %e, "USP record discarded");
            return Ok(None);
        }
    };
    let (from, version) = match &inbound {
        Inbound::Msg { from, version, .. }
        | Inbound::SessionContext { from, version, .. }
        | Inbound::Connect { from, version, .. } => (from.clone(), negotiate(version)),
        Inbound::Disconnect { from, .. } => (from.clone(), String::new()),
    };
    let device = DeviceId::try_from(from.as_str())?;
    // Remember the reply path.
    let reply = match (&via, &inbound) {
        (Via::WebSocket { connection, tx }, _) => {
            state.usp.ws_register(&device, *connection, tx);
            Some(ReplyTo::WebSocket {
                node_id: state.node_id.clone(),
                connection: *connection,
            })
        }
        (
            Via::Mqtt {
                response_topic: Some(t),
            },
            _,
        )
        | (
            Via::Mqtt {
                response_topic: None,
            },
            Inbound::Connect {
                mqtt_topic: Some(t),
                ..
            },
        ) => Some(ReplyTo::Mqtt { topic: t.clone() }),
        (Via::Mqtt { .. }, _) => None,
    };
    if let Some(r) = &reply {
        ferroacs_storage::usp::set_reply_to(&state.pool, &device, r).await?;
    }
    match inbound {
        Inbound::Connect { .. } => {
            ferroacs_storage::usp::clear_session(&state.pool, &device).await?;
            log_usp(state, &device, true, format!("USP v{version} Connect")).await;
            flow::start(state, &device, &version, flow::Trigger::Connect, reply).await?;
        }
        Inbound::Disconnect { reason, .. } => {
            ferroacs_storage::usp::clear_session(&state.pool, &device).await?;
            log_usp(state, &device, true, format!("USP Disconnect ({reason})")).await;
            tracing::info!(device = %device, reason, "USP agent disconnected");
        }
        Inbound::Msg { payload, .. } => {
            ferroacs_storage::usp::clear_session(&state.pool, &device).await?;
            handle_payload(state, &device, &version, payload, reply).await?;
        }
        Inbound::SessionContext { ctx, payloads, .. } => {
            let existing = ferroacs_storage::usp::load_session(&state.pool, &device).await?;
            let mut sar_buf = match existing {
                Some(s) if s.session_id == ctx.session_id => s.sar_buf,
                _ => Vec::new(),
            };
            let expected_seq = ctx.sequence_id.saturating_add(1);
            match ctx.payload_sar_state {
                SarState::None => {
                    ferroacs_storage::usp::upsert_session(
                        &state.pool,
                        &device,
                        ctx.session_id,
                        expected_seq,
                        &[],
                    )
                    .await?;
                    for payload in payloads {
                        if !payload.is_empty() {
                            handle_payload(state, &device, &version, payload, reply.clone())
                                .await?;
                        }
                    }
                }
                SarState::Begin => {
                    sar_buf.clear();
                    for chunk in payloads {
                        sar_buf.extend_from_slice(&chunk);
                    }
                    ferroacs_storage::usp::upsert_session(
                        &state.pool,
                        &device,
                        ctx.session_id,
                        expected_seq,
                        &sar_buf,
                    )
                    .await?;
                    if let Some((sid, seq, exp)) =
                        ferroacs_storage::usp::next_session_seq(&state.pool, &device).await?
                    {
                        let ack = record::encode_session_ack(
                            &state.usp.endpoint,
                            &from,
                            &version,
                            sid,
                            seq,
                            exp,
                        );
                        let _ = send_record(state, &device, ack).await;
                    }
                }
                SarState::Inprocess => {
                    for chunk in payloads {
                        sar_buf.extend_from_slice(&chunk);
                    }
                    ferroacs_storage::usp::upsert_session(
                        &state.pool,
                        &device,
                        ctx.session_id,
                        expected_seq,
                        &sar_buf,
                    )
                    .await?;
                    if let Some((sid, seq, exp)) =
                        ferroacs_storage::usp::next_session_seq(&state.pool, &device).await?
                    {
                        let ack = record::encode_session_ack(
                            &state.usp.endpoint,
                            &from,
                            &version,
                            sid,
                            seq,
                            exp,
                        );
                        let _ = send_record(state, &device, ack).await;
                    }
                }
                SarState::Complete => {
                    for chunk in payloads {
                        sar_buf.extend_from_slice(&chunk);
                    }
                    ferroacs_storage::usp::upsert_session(
                        &state.pool,
                        &device,
                        ctx.session_id,
                        expected_seq,
                        &[],
                    )
                    .await?;
                    if !sar_buf.is_empty() {
                        handle_payload(state, &device, &version, sar_buf, reply).await?;
                    }
                }
            }
        }
    }
    Ok(Some(device))
}

/// "Kick" a USP agent: start a provisioning round over its MTP (C-06).
pub async fn kick(state: &AppState, id: &DeviceId) -> KickResult {
    match flow::start(
        state,
        id,
        ferroacs_usp::record::USP_VERSION,
        flow::Trigger::Kick,
        None,
    )
    .await
    {
        Ok(true) => KickResult {
            ok: true,
            method: "usp",
            detail: "provisioning round started".into(),
        },
        Ok(false) => KickResult {
            ok: false,
            method: "usp",
            detail: format!("{id}: round in progress or agent unreachable"),
        },
        Err(e) => KickResult {
            ok: false,
            method: "usp",
            detail: e.to_string(),
        },
    }
}

/// Forwards outbox records to this node's WebSockets (PostgreSQL LISTEN usp_outbox).
pub async fn outbox_listener(state: AppState) {
    let mut listener = match sqlx::postgres::PgListener::connect_with(&state.pool).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "usp outbox listener failed");
            return;
        }
    };
    if let Err(e) = listener.listen("usp_outbox").await {
        tracing::error!(error = %e, "LISTEN usp_outbox failed");
        return;
    }
    loop {
        match listener.recv().await {
            Ok(n) if n.payload().split(' ').next() == Some(state.node_id.as_str()) => {
                match ferroacs_storage::usp::outbox_take(&state.pool, &state.node_id).await {
                    Ok(items) => {
                        for (device, rec) in items {
                            if let Some(tx) = state.usp.ws_sender(&device) {
                                let _ = tx.send(rec);
                            }
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "outbox take failed"),
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "usp outbox listener error");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
    }
}
