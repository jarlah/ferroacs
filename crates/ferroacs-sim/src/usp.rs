//! Simulated USP agent over WebSocket or MQTT.
//!
//! Implements the controller-facing behaviour ferroacs relies on: Get, GetSupportedDM, Set
//! (atomic), Add (subscriptions), Operate (Reboot, FactoryReset, FirmwareImage Download),
//! notifications only for subscribed events, Boot! with ParameterMap after every (re)connect.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ferroacs_model::ids::EndpointId;
use ferroacs_usp::message;
use ferroacs_usp::pb::{self, header::MsgType, request::ReqType, response::RespType};
use ferroacs_usp::record::{self, SarState, SessionContextMeta};
use futures_util::{SinkExt, StreamExt};
use prost::Message as _;
use rumqttc::v5::mqttbytes::QoS;
use rumqttc::v5::mqttbytes::v5::{Packet, PublishProperties};
use rumqttc::v5::{AsyncClient, Event, MqttOptions};
use sha2_lite::sha256_hex;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

#[derive(Debug, Clone)]
pub enum Mtp {
    WebSocket {
        url: String,
    },
    Mqtt {
        host: String,
        port: u16,
        controller_topic: String,
    },
}

#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub endpoint: EndpointId,
    pub controller: EndpointId,
    pub product_class: String,
    pub software_version: String,
    pub mtp: Mtp,
    /// Fail firmware downloads with this code (0 = succeed).
    pub download_fault: u32,
}

impl AgentConfig {
    pub fn new(serial: &str, mtp: Mtp) -> anyhow::Result<Self> {
        Ok(Self {
            endpoint: EndpointId::try_from(format!("os::00D09E-{serial}"))?,
            controller: EndpointId::try_from("proto::ferroacs")?,
            product_class: "SimUSP".into(),
            software_version: "1.0.0".into(),
            mtp,
            download_fault: 0,
        })
    }
}

#[derive(Debug, Clone)]
struct Param {
    value: String,
    writable: bool,
}

#[derive(Debug, Default)]
struct State {
    params: BTreeMap<String, Param>,
    initial: BTreeMap<String, Param>,
    next_msg: u64,
    /// Requests received, by type name.
    pub received: Vec<String>,
    /// Boot to announce after the next (re)connect: (cause, command key).
    pending_boot: Option<(String, String)>,
    reconnect: bool,
    /// Optional E2E SessionContext mode `(session_id, next_seq, expected_seq, sar_chunk_size)`.
    session_ctx: Option<(u64, u64, u64, usize)>,
    /// Number of inbound SessionContext records received from controller.
    session_records_received: u32,
}

impl State {
    fn subscribed(&self, notif_type: &str, reference: &str) -> Option<String> {
        let mut bases: BTreeSet<&str> = BTreeSet::new();
        for k in self.params.keys() {
            if let Some(rest) = k.strip_prefix("Device.LocalAgent.Subscription.")
                && let Some((idx, _)) = rest.split_once('.')
            {
                let end = "Device.LocalAgent.Subscription.".len() + idx.len() + 1;
                if let Some(base) = k.get(..end) {
                    bases.insert(base);
                }
            }
        }
        for base in bases {
            let Some(id) = self.params.get(&format!("{base}ID")) else {
                continue;
            };
            let ty = self
                .params
                .get(&format!("{base}NotifType"))
                .map(|p| p.value.as_str());
            let refl = self
                .params
                .get(&format!("{base}ReferenceList"))
                .map_or("", |p| p.value.as_str());
            if ty == Some(notif_type) && refl.split(',').any(|r| reference.starts_with(r.trim())) {
                return Some(id.value.clone());
            }
        }
        None
    }

    fn msg_id(&mut self) -> String {
        self.next_msg += 1;
        format!("agent-{}", self.next_msg)
    }

    fn wrap_outbound(&mut self, cfg: &AgentConfig, payload: Vec<u8>) -> Vec<Vec<u8>> {
        let Some((sid, next_seq, expected_seq, chunk_size)) = self.session_ctx.as_mut() else {
            return vec![record::encode_msg(
                &cfg.endpoint,
                &cfg.controller,
                record::USP_VERSION,
                payload,
            )];
        };
        if *chunk_size == 0 || payload.len() <= *chunk_size {
            let seq = *next_seq;
            *next_seq += 1;
            return vec![record::encode_session_msg(
                &cfg.endpoint,
                &cfg.controller,
                record::USP_VERSION,
                SessionContextMeta {
                    session_id: *sid,
                    sequence_id: seq,
                    expected_id: *expected_seq,
                    retransmit_id: 0,
                    payload_sar_state: SarState::None,
                    payloadrec_sar_state: SarState::None,
                },
                vec![payload],
            )];
        }
        let chunks: Vec<&[u8]> = payload.chunks(*chunk_size).collect();
        let last = chunks.len().saturating_sub(1);
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, chunk)| {
                let seq = *next_seq;
                *next_seq += 1;
                let sar = if i == 0 {
                    SarState::Begin
                } else if i == last {
                    SarState::Complete
                } else {
                    SarState::Inprocess
                };
                record::encode_session_msg(
                    &cfg.endpoint,
                    &cfg.controller,
                    record::USP_VERSION,
                    SessionContextMeta {
                        session_id: *sid,
                        sequence_id: seq,
                        expected_id: *expected_seq,
                        retransmit_id: 0,
                        payload_sar_state: sar,
                        payloadrec_sar_state: SarState::None,
                    },
                    vec![chunk.to_vec()],
                )
            })
            .collect()
    }
}

fn model(cfg: &AgentConfig) -> BTreeMap<String, Param> {
    let mut m = BTreeMap::new();
    let mut put = |k: &str, v: &str, w: bool| {
        m.insert(
            k.to_owned(),
            Param {
                value: v.to_owned(),
                writable: w,
            },
        );
    };
    let serial = cfg
        .endpoint
        .as_str()
        .rsplit('-')
        .next()
        .unwrap_or("0")
        .to_owned();
    put("Device.DeviceInfo.Manufacturer", "ferroacs-sim", false);
    put("Device.DeviceInfo.ManufacturerOUI", "00D09E", false);
    put("Device.DeviceInfo.ProductClass", &cfg.product_class, false);
    put("Device.DeviceInfo.SerialNumber", &serial, false);
    put(
        "Device.DeviceInfo.SoftwareVersion",
        &cfg.software_version,
        false,
    );
    put("Device.DeviceInfo.FirmwareImage.1.Status", "Active", false);
    put(
        "Device.DeviceInfo.FirmwareImage.2.Status",
        "Available",
        false,
    );
    put("Device.DeviceInfo.UpTime", "10", false);
    put("Device.LocalAgent.EndpointID", cfg.endpoint.as_str(), false);
    put(
        "Device.LocalAgent.Controller.1.EndpointID",
        cfg.controller.as_str(),
        false,
    );
    put(
        "Device.LocalAgent.Controller.1.PeriodicNotifInterval",
        "86400",
        true,
    );
    put("Device.WiFi.SSID.1.SSID", "factory", true);
    put("Device.WiFi.SSID.1.Enable", "true", true);
    put(
        "Device.WiFi.AccessPoint.1.Security.KeyPassphrase",
        "factory-key",
        true,
    );
    put("Device.Time.NTPServer1", "pool.ntp.org", true);
    m
}

/// A running agent.
pub struct Agent {
    pub cfg: AgentConfig,
    state: Arc<Mutex<State>>,
    out: mpsc::UnboundedSender<Vec<u8>>,
    http: reqwest::Client,
    _task: tokio::task::JoinHandle<()>,
}

impl Agent {
    /// Connects, sends the connect record, then Boot! (if subscribed).
    pub async fn start(cfg: AgentConfig) -> anyhow::Result<Self> {
        let state = Arc::new(Mutex::new(State {
            params: model(&cfg),
            initial: model(&cfg),
            pending_boot: Some(("LocalReboot".into(), String::new())),
            ..State::default()
        }));
        let (out, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (in_tx, in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let task = match cfg.mtp.clone() {
            Mtp::WebSocket { url } => {
                tokio::spawn(ws_loop(url, cfg.clone(), Arc::clone(&state), out_rx, in_tx))
            }
            Mtp::Mqtt {
                host,
                port,
                controller_topic,
            } => tokio::spawn(mqtt_loop(
                host,
                port,
                controller_topic,
                cfg.clone(),
                Arc::clone(&state),
                out_rx,
                in_tx,
            )),
        };
        let agent = Self {
            cfg,
            state,
            out,
            http: reqwest::Client::new(),
            _task: task,
        };
        agent.spawn_handler(in_rx);
        // Let the connection task start before the caller drives the agent.
        tokio::task::yield_now().await;
        Ok(agent)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn value(&self, path: &str) -> Option<String> {
        self.lock().params.get(path).map(|p| p.value.clone())
    }

    pub fn received(&self) -> Vec<String> {
        self.lock().received.clone()
    }

    pub fn subscription_ids(&self) -> Vec<String> {
        self.lock()
            .params
            .iter()
            .filter(|(k, _)| k.starts_with("Device.LocalAgent.Subscription.") && k.ends_with(".ID"))
            .map(|(_, v)| v.value.clone())
            .collect()
    }

    fn send_msg(&self, payload: Vec<u8>) {
        let recs = self.lock().wrap_outbound(&self.cfg, payload);
        for rec in recs {
            let _ = self.out.send(rec);
        }
    }

    /// Enables or disables E2E `SessionContext` mode (with optional SAR `chunk_size` in bytes).
    pub fn set_session_context(&self, session_id: Option<u64>, chunk_size: usize) {
        self.lock().session_ctx = session_id.map(|id| (id, 1, 1, chunk_size));
    }

    /// Count of `SessionContext` records received from the controller.
    pub fn session_records_received(&self) -> u32 {
        self.lock().session_records_received
    }

    /// Mutates a parameter and emits a `ValueChange` notification if subscribed.
    pub fn value_change(&self, path: &str, value: &str) -> bool {
        let (sub, msg_id) = {
            let mut s = self.lock();
            if let Some(p) = s.params.get_mut(path) {
                value.clone_into(&mut p.value);
            } else {
                s.params.insert(
                    path.to_owned(),
                    Param {
                        value: value.to_owned(),
                        writable: true,
                    },
                );
            }
            let Some(sub) = s.subscribed("ValueChange", path) else {
                return false;
            };
            (sub, s.msg_id())
        };
        self.send_msg(message::encode_notify(
            &msg_id,
            &sub,
            pb::notify::Notification::ValueChange(pb::notify::ValueChange {
                param_path: path.to_owned(),
                param_value: value.to_owned(),
            }),
        ));
        true
    }

    /// Sends Periodic! if subscribed.
    pub fn periodic(&self) -> bool {
        let (id, msg_id) = {
            let mut s = self.lock();
            let Some(id) = s.subscribed("Event", "Device.LocalAgent.Controller.1.Periodic!") else {
                return false;
            };
            (id, s.msg_id())
        };
        self.send_msg(message::encode_event(
            &msg_id,
            &id,
            "Device.LocalAgent.Controller.1.",
            "Periodic!",
            &BTreeMap::new(),
        ));
        true
    }

    /// Sends OnBoardRequest (no subscription needed).
    pub fn onboard(&self) {
        let msg_id = self.lock().msg_id();
        let serial = self
            .cfg
            .endpoint
            .as_str()
            .rsplit('-')
            .next()
            .unwrap_or("0")
            .to_owned();
        self.send_msg(message::encode_notify(
            &msg_id,
            "",
            pb::notify::Notification::OnBoardReq(pb::notify::OnBoardRequest {
                oui: "00D09E".into(),
                product_class: self.cfg.product_class.clone(),
                serial_number: serial,
                agent_supported_protocol_versions: "1.3,1.4,1.5".into(),
            }),
        ));
    }

    /// Waits until no request arrived for `quiet`, up to `max`.
    pub async fn settle(&self, quiet: Duration, max: Duration) {
        let start = std::time::Instant::now();
        let mut last = self.lock().received.len();
        let mut since = std::time::Instant::now();
        while start.elapsed() < max {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let n = self.lock().received.len();
            if n != last {
                last = n;
                since = std::time::Instant::now();
            } else if since.elapsed() >= quiet {
                return;
            }
        }
    }

    fn spawn_handler(&self, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
        let state = Arc::clone(&self.state);
        let out = self.out.clone();
        let cfg = self.cfg.clone();
        let http = self.http.clone();
        tokio::spawn(async move {
            while let Some(bytes) = rx.recv().await {
                let Ok(rec) = ferroacs_usp::pbr::Record::decode(bytes.as_slice()) else {
                    continue;
                };
                let payloads: Vec<Vec<u8>> = match rec.record_type {
                    Some(ferroacs_usp::pbr::record::RecordType::NoSessionContext(n)) => {
                        vec![n.payload]
                    }
                    Some(ferroacs_usp::pbr::record::RecordType::SessionContext(sc)) => {
                        let mut s = state.lock().unwrap_or_else(PoisonError::into_inner);
                        s.session_records_received += 1;
                        if let Some((sid, _, exp, _)) = s.session_ctx.as_mut()
                            && *sid == sc.session_id
                        {
                            *exp = sc.sequence_id.saturating_add(1);
                        }
                        sc.payload
                    }
                    _ => continue,
                };
                for raw in payloads {
                    if raw.is_empty() {
                        continue;
                    }
                    let Ok(msg) = pb::Msg::decode(raw.as_slice()) else {
                        continue;
                    };
                    let msg_id = msg.header.map(|h| h.msg_id).unwrap_or_default();
                    let Some(pb::body::MsgBody::Request(r)) = msg.body.and_then(|b| b.msg_body)
                    else {
                        continue;
                    };
                    let Some(req) = r.req_type else { continue };
                    let responses = handle(&state, &cfg, &http, &msg_id, req).await;
                    for payload in responses {
                        let recs = state
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .wrap_outbound(&cfg, payload);
                        for r in recs {
                            let _ = out.send(r);
                        }
                    }
                }
            }
        });
    }
}

fn get_values(s: &State, paths: &[String]) -> Vec<pb::get_resp::RequestedPathResult> {
    paths
        .iter()
        .map(|path| {
            let hits: Vec<(&String, &Param)> = s
                .params
                .iter()
                .filter(|(k, _)| {
                    if path.ends_with('.') {
                        k.starts_with(path.as_str())
                    } else {
                        *k == path
                    }
                })
                .collect();
            let (err_code, err_msg) = if hits.is_empty() && !path.ends_with('.') {
                (7026, format!("invalid path {path}"))
            } else {
                (0, String::new())
            };
            pb::get_resp::RequestedPathResult {
                requested_path: path.clone(),
                err_code,
                err_msg,
                resolved_path_results: hits
                    .into_iter()
                    .map(|(k, v)| {
                        let (obj, name) =
                            k.rsplit_once('.').map_or((k.as_str(), ""), |(o, n)| (o, n));
                        pb::get_resp::ResolvedPathResult {
                            resolved_path: format!("{obj}."),
                            result_params: [(
                                name.to_owned(),
                                if name.contains("Passphrase") {
                                    String::new()
                                } else {
                                    v.value.clone()
                                },
                            )]
                            .into_iter()
                            .collect(),
                        }
                    })
                    .collect(),
            }
        })
        .collect()
}

fn template(path: &str) -> String {
    path.split('.')
        .map(|s| {
            if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                "{i}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[allow(clippy::too_many_lines)]
async fn handle(
    state: &Arc<Mutex<State>>,
    cfg: &AgentConfig,
    http: &reqwest::Client,
    msg_id: &str,
    req: ReqType,
) -> Vec<Vec<u8>> {
    use pb::set_resp::updated_object_result::{
        OperationStatus as SetStatus, operation_status as sos,
    };
    let lock = || state.lock().unwrap_or_else(PoisonError::into_inner);
    match req {
        ReqType::Get(g) => {
            let mut s = lock();
            s.received.push("Get".into());
            let r = get_values(&s, &g.param_paths);
            vec![message::encode_response(
                msg_id,
                MsgType::GetResp,
                RespType::GetResp(pb::GetResp {
                    req_path_results: r,
                }),
            )]
        }
        ReqType::GetSupportedDm(_) => {
            let mut s = lock();
            s.received.push("GetSupportedDM".into());
            let mut by_obj: BTreeMap<String, Vec<pb::get_supported_dm_resp::SupportedParamResult>> =
                BTreeMap::new();
            for (k, v) in &s.params {
                let t = template(k);
                let (obj, name) = t.rsplit_once('.').unwrap_or((t.as_str(), ""));
                let entry = by_obj.entry(format!("{obj}.")).or_default();
                if entry.iter().any(|p| p.param_name == name) {
                    continue;
                }
                use pb::get_supported_dm_resp::ParamAccessType as A;
                entry.push(pb::get_supported_dm_resp::SupportedParamResult {
                    param_name: name.to_owned(),
                    access: if v.writable {
                        A::ParamReadWrite as i32
                    } else {
                        A::ParamReadOnly as i32
                    },
                    ..Default::default()
                });
            }
            let supported_objs = by_obj
                .into_iter()
                .map(|(o, ps)| pb::get_supported_dm_resp::SupportedObjectResult {
                    supported_obj_path: o,
                    supported_params: ps,
                    ..Default::default()
                })
                .collect();
            vec![message::encode_response(
                msg_id,
                MsgType::GetSupportedDmResp,
                RespType::GetSupportedDmResp(pb::GetSupportedDmResp {
                    req_obj_results: vec![pb::get_supported_dm_resp::RequestedObjectResult {
                        req_obj_path: "Device.".into(),
                        supported_objs,
                        ..Default::default()
                    }],
                }),
            )]
        }
        ReqType::Set(set) => {
            let mut s = lock();
            s.received.push("Set".into());
            let mut errs = Vec::new();
            for o in &set.update_objs {
                for p in &o.param_settings {
                    let path = format!("{}{}", o.obj_path, p.param);
                    match s.params.get(&path) {
                        Some(x) if x.writable => {}
                        Some(_) => errs.push((path, 7200u32, "not writable".to_owned())),
                        None => errs.push((path, 7026, "invalid path".to_owned())),
                    }
                }
            }
            if !errs.is_empty() {
                // allow_partial = false: atomic, report an Error (TR-369 §7.?).
                return vec![message::encode_error(msg_id, 7004, &format!("{errs:?}"))];
            }
            let mut results = Vec::new();
            for o in set.update_objs {
                for p in &o.param_settings {
                    if let Some(x) = s.params.get_mut(&format!("{}{}", o.obj_path, p.param)) {
                        x.value.clone_from(&p.value);
                    }
                }
                results.push(pb::set_resp::UpdatedObjectResult {
                    requested_path: o.obj_path.clone(),
                    oper_status: Some(SetStatus {
                        oper_status: Some(sos::OperStatus::OperSuccess(sos::OperationSuccess {
                            updated_inst_results: vec![],
                        })),
                    }),
                });
            }
            vec![message::encode_response(
                msg_id,
                MsgType::SetResp,
                RespType::SetResp(pb::SetResp {
                    updated_obj_results: results,
                }),
            )]
        }
        ReqType::Add(add) => {
            use pb::add_resp::created_object_result::{OperationStatus, operation_status};
            let mut s = lock();
            s.received.push("Add".into());
            let mut created = Vec::new();
            for o in add.create_objs {
                let n = (1..10_000)
                    .find(|i| {
                        let prefix = format!("{}{i}.", o.obj_path);
                        !s.params.keys().any(|k| k.starts_with(&prefix))
                    })
                    .unwrap_or(10_000);
                let base = format!("{}{n}.", o.obj_path);
                if o.param_settings.is_empty() {
                    s.params.insert(
                        format!("{base}Enable"),
                        Param {
                            value: "true".into(),
                            writable: true,
                        },
                    );
                }
                for p in &o.param_settings {
                    s.params.insert(
                        format!("{base}{}", p.param),
                        Param {
                            value: p.value.clone(),
                            writable: true,
                        },
                    );
                }
                created.push(pb::add_resp::CreatedObjectResult {
                    requested_path: o.obj_path.clone(),
                    oper_status: Some(OperationStatus {
                        oper_status: Some(operation_status::OperStatus::OperSuccess(
                            operation_status::OperationSuccess {
                                instantiated_path: base,
                                ..Default::default()
                            },
                        )),
                    }),
                });
            }
            vec![message::encode_response(
                msg_id,
                MsgType::AddResp,
                RespType::AddResp(pb::AddResp {
                    created_obj_results: created,
                }),
            )]
        }
        ReqType::GetInstances(gi) => {
            let mut s = lock();
            s.received.push("GetInstances".into());
            let mut results = Vec::new();
            for req_path in gi.obj_paths {
                let mut found: BTreeSet<String> = BTreeSet::new();
                for k in s.params.keys() {
                    if let Some(rest) = k.strip_prefix(&req_path) {
                        let parts: Vec<&str> = rest.split('.').collect();
                        let mut acc = req_path.clone();
                        for (idx, seg) in parts.iter().enumerate() {
                            if idx + 1 == parts.len() {
                                break;
                            }
                            acc.push_str(seg);
                            acc.push('.');
                            if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                                found.insert(acc.clone());
                                if gi.first_level_only {
                                    break;
                                }
                            }
                        }
                    }
                }
                let curr_insts = found
                    .into_iter()
                    .map(|inst| {
                        let mut unique_keys = BTreeMap::new();
                        for k in ["Alias", "ID", "EndpointID", "Name"] {
                            if let Some(p) = s.params.get(&format!("{inst}{k}")) {
                                unique_keys.insert(k.to_owned(), p.value.clone());
                            }
                        }
                        pb::get_instances_resp::CurrInstance {
                            instantiated_obj_path: inst,
                            unique_keys,
                        }
                    })
                    .collect();
                results.push(pb::get_instances_resp::RequestedPathResult {
                    requested_path: req_path,
                    err_code: 0,
                    err_msg: String::new(),
                    curr_insts,
                });
            }
            vec![message::encode_response(
                msg_id,
                MsgType::GetInstancesResp,
                RespType::GetInstancesResp(pb::GetInstancesResp {
                    req_path_results: results,
                }),
            )]
        }
        ReqType::GetSupportedProtocol(_) => {
            lock().received.push("GetSupportedProtocol".into());
            vec![message::encode_response(
                msg_id,
                MsgType::GetSupportedProtoResp,
                RespType::GetSupportedProtocolResp(pb::GetSupportedProtocolResp {
                    agent_supported_protocol_versions: "1.0,1.1,1.2,1.3,1.4,1.5".into(),
                }),
            )]
        }
        ReqType::Operate(op) => operate(state, cfg, http, msg_id, op).await,
        ReqType::Delete(del) => {
            use pb::delete_resp::deleted_object_result::{OperationStatus, operation_status};
            let mut s = lock();
            s.received.push("Delete".into());
            let mut deleted_obj_results = Vec::new();
            for path in del.obj_paths {
                s.params.retain(|k, _| !k.starts_with(&path));
                deleted_obj_results.push(pb::delete_resp::DeletedObjectResult {
                    requested_path: path.clone(),
                    oper_status: Some(OperationStatus {
                        oper_status: Some(operation_status::OperStatus::OperSuccess(
                            operation_status::OperationSuccess {
                                affected_paths: vec![path],
                                unaffected_path_errs: vec![],
                            },
                        )),
                    }),
                });
            }
            vec![message::encode_response(
                msg_id,
                MsgType::DeleteResp,
                RespType::DeleteResp(pb::DeleteResp {
                    deleted_obj_results,
                }),
            )]
        }
        _ => vec![message::encode_error(msg_id, 7000, "unsupported")],
    }
}

async fn operate(
    state: &Arc<Mutex<State>>,
    cfg: &AgentConfig,
    http: &reqwest::Client,
    msg_id: &str,
    op: pb::Operate,
) -> Vec<Vec<u8>> {
    use pb::operate_resp::{OperationResult, operation_result::OperationResp as R};
    let lock = || state.lock().unwrap_or_else(PoisonError::into_inner);
    let ok = |path: &str| {
        message::encode_response(
            msg_id,
            MsgType::OperateResp,
            RespType::OperateResp(pb::OperateResp {
                operation_results: vec![OperationResult {
                    executed_command: path.to_owned(),
                    operation_resp: Some(R::ReqObjPath("Device.LocalAgent.Request.1.".into())),
                }],
            }),
        )
    };
    lock().received.push(format!("Operate {}", op.command));
    if op.command == "Device.Reboot()" {
        let mut s = lock();
        s.pending_boot = Some(("RemoteReboot".into(), op.command_key.clone()));
        s.reconnect = true;
        return vec![ok(&op.command)];
    }
    if op.command == "Device.FactoryReset()" {
        let mut s = lock();
        let sw = s.params.get("Device.DeviceInfo.SoftwareVersion").cloned();
        s.params = s.initial.clone();
        if let Some(sw) = sw {
            s.params
                .insert("Device.DeviceInfo.SoftwareVersion".into(), sw);
        }
        s.pending_boot = Some(("RemoteFactoryReset".into(), String::new()));
        s.reconnect = true;
        return vec![ok(&op.command)];
    }
    if op.command.ends_with(".Download()") {
        let url = op.input_args.get("URL").cloned().unwrap_or_default();
        let sha = op.input_args.get("CheckSum").cloned().unwrap_or_default();
        let fault = match http.get(&url).send().await {
            Ok(r) if r.status().is_success() => match r.bytes().await {
                Ok(b) if sha256_hex(&b).eq_ignore_ascii_case(&sha) && cfg.download_fault == 0 => {
                    let text = String::from_utf8_lossy(&b[..b.len().min(128)]).into_owned();
                    if let Some(v) = text
                        .lines()
                        .next()
                        .and_then(|l| l.strip_prefix("FERROACS-SIM-FW:"))
                    {
                        let mut s = lock();
                        if let Some(p) = s.params.get_mut("Device.DeviceInfo.SoftwareVersion") {
                            v.trim().clone_into(&mut p.value);
                        }
                    }
                    None
                }
                Ok(_) if cfg.download_fault != 0 => {
                    Some((cfg.download_fault, "download failed".to_owned()))
                }
                Ok(_) => Some((7303, "checksum mismatch".to_owned())),
                Err(e) => Some((7302, e.to_string())),
            },
            Ok(r) => Some((7302, format!("HTTP {}", r.status()))),
            Err(e) => Some((7302, e.to_string())),
        };
        let mut out = vec![ok(&op.command)];
        let (sub, nid) = {
            let mut s = lock();
            (s.subscribed("OperationComplete", &op.command), s.msg_id())
        };
        if let Some(sub) = sub {
            use pb::notify::operation_complete::{CommandFailure, OperationResp as OR, OutputArgs};
            let (obj, cmd) = op
                .command
                .rsplit_once('.')
                .map_or((op.command.as_str(), ""), |(o, c)| (o, c));
            out.push(message::encode_notify(
                &nid,
                &sub,
                pb::notify::Notification::OperComplete(pb::notify::OperationComplete {
                    obj_path: format!("{obj}."),
                    command_name: cmd.to_owned(),
                    command_key: op.command_key.clone(),
                    operation_resp: Some(match &fault {
                        None => OR::ReqOutputArgs(OutputArgs::default()),
                        Some((c, m)) => OR::CmdFailure(CommandFailure {
                            err_code: *c,
                            err_msg: m.clone(),
                        }),
                    }),
                }),
            ));
        }
        if fault.is_none() {
            // AutoActivate: reboot into the new image.
            let mut s = lock();
            s.pending_boot = Some(("RemoteReboot".into(), op.command_key.clone()));
            s.reconnect = true;
        }
        return out;
    }
    if op.command == "Device.SelfTestDiagnostics()" {
        let mut output_args = BTreeMap::new();
        output_args.insert("Status".into(), "Complete".into());
        output_args.insert("Results".into(), "PASS".into());
        return vec![message::encode_response(
            msg_id,
            MsgType::OperateResp,
            RespType::OperateResp(pb::OperateResp {
                operation_results: vec![OperationResult {
                    executed_command: op.command,
                    operation_resp: Some(R::ReqOutputArgs(
                        pb::operate_resp::operation_result::OutputArgs { output_args },
                    )),
                }],
            }),
        )];
    }
    if op.command == "Device.IP.Diagnostics.IPPing()" {
        let mut out = vec![ok(&op.command)];
        let (sub, nid) = {
            let mut s = lock();
            (s.subscribed("OperationComplete", &op.command), s.msg_id())
        };
        if let Some(sub) = sub {
            use pb::notify::operation_complete::{OperationResp as OR, OutputArgs};
            let mut output_args = BTreeMap::new();
            output_args.insert("DiagnosticsState".into(), "Complete".into());
            output_args.insert("SuccessCount".into(), "4".into());
            if let Some(host) = op.input_args.get("Host") {
                output_args.insert("Host".into(), host.clone());
            }
            out.push(message::encode_notify(
                &nid,
                &sub,
                pb::notify::Notification::OperComplete(pb::notify::OperationComplete {
                    obj_path: "Device.IP.Diagnostics.".into(),
                    command_name: "IPPing()".into(),
                    command_key: op.command_key,
                    operation_resp: Some(OR::ReqOutputArgs(OutputArgs { output_args })),
                }),
            ));
        }
        return out;
    }
    vec![message::encode_error(msg_id, 7022, "unknown command")]
}

/// Boot! after (re)connect, if subscribed.
fn boot_msg(state: &Arc<Mutex<State>>) -> Option<Vec<u8>> {
    let mut s = state.lock().unwrap_or_else(PoisonError::into_inner);
    let (cause, ck) = s.pending_boot.take()?;
    let sub = s.subscribed("Event", "Device.Boot!")?;
    let mut params = BTreeMap::new();
    params.insert("Cause".to_owned(), cause);
    params.insert("CommandKey".to_owned(), ck);
    params.insert("FirmwareUpdated".to_owned(), "false".to_owned());
    let sw = s
        .params
        .get("Device.DeviceInfo.SoftwareVersion")
        .map(|p| p.value.clone())
        .unwrap_or_default();
    let pc = s
        .params
        .get("Device.DeviceInfo.ProductClass")
        .map(|p| p.value.clone())
        .unwrap_or_default();
    params.insert(
        "ParameterMap".to_owned(),
        format!(r#"{{"Device.DeviceInfo.SoftwareVersion":"{sw}","Device.DeviceInfo.ProductClass":"{pc}"}}"#),
    );
    let id = s.msg_id();
    Some(message::encode_event(
        &id, &sub, "Device.", "Boot!", &params,
    ))
}

async fn ws_loop(
    url: String,
    cfg: AgentConfig,
    state: Arc<Mutex<State>>,
    mut out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    in_tx: mpsc::UnboundedSender<Vec<u8>>,
) {
    loop {
        let Ok(mut req) = url.as_str().into_client_request() else {
            return;
        };
        req.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            "v1.usp".parse().unwrap_or_else(|_| http_val()),
        );
        let Ok((ws, _)) = tokio_tungstenite::connect_async(req).await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        let (mut sink, mut stream) = ws.split();
        let _ = sink
            .send(WsMessage::Binary(
                record::encode_ws_connect(&cfg.endpoint, &cfg.controller).into(),
            ))
            .await;
        if let Some(b) = boot_msg(&state) {
            let rec = record::encode_msg(&cfg.endpoint, &cfg.controller, record::USP_VERSION, b);
            let _ = sink.send(WsMessage::Binary(rec.into())).await;
        }
        loop {
            tokio::select! {
                m = stream.next() => match m {
                    Some(Ok(WsMessage::Binary(b))) => { let _ = in_tx.send(b.to_vec()); }
                    Some(Ok(_)) => {}
                    _ => break,
                },
                o = out_rx.recv() => match o {
                    Some(rec) => {
                        if sink.send(WsMessage::Binary(rec.into())).await.is_err() { break; }
                        let reconnect = std::mem::take(&mut state.lock().unwrap_or_else(PoisonError::into_inner).reconnect);
                        if reconnect {
                            // Simulated reboot: drop the connection and come back.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            while let Ok(rec) = out_rx.try_recv() {
                                let _ = sink.send(WsMessage::Binary(rec.into())).await;
                            }
                            let _ = sink.close().await;
                            break;
                        }
                    }
                    None => return,
                },
            }
        }
    }
}

fn http_val() -> tokio_tungstenite::tungstenite::http::HeaderValue {
    tokio_tungstenite::tungstenite::http::HeaderValue::from_static("v1.usp")
}

async fn mqtt_loop(
    host: String,
    port: u16,
    controller_topic: String,
    cfg: AgentConfig,
    state: Arc<Mutex<State>>,
    mut out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    in_tx: mpsc::UnboundedSender<Vec<u8>>,
) {
    let my_topic = format!("usp/agent/{}", cfg.endpoint.as_str().replace("::", "-"));
    let mut opts = MqttOptions::new(cfg.endpoint.as_str().replace("::", "-"), host, port);
    opts.set_keep_alive(Duration::from_secs(30));
    let (client, mut el) = AsyncClient::new(opts, 256);
    let publish = |client: AsyncClient, topic: String, mine: String, rec: Vec<u8>| async move {
        let props = PublishProperties {
            response_topic: Some(mine),
            ..PublishProperties::default()
        };
        let _ = client
            .publish_with_properties(topic, QoS::AtLeastOnce, false, rec, props)
            .await;
    };
    loop {
        tokio::select! {
            ev = el.poll() => match ev {
                Ok(Event::Incoming(Packet::ConnAck(_))) => {
                    let _ = client.subscribe(my_topic.clone(), QoS::AtLeastOnce).await;
                    publish(client.clone(), controller_topic.clone(), my_topic.clone(), record::encode_mqtt_connect(&cfg.endpoint, &cfg.controller, &my_topic)).await;
                    if let Some(b) = boot_msg(&state) {
                        let rec = record::encode_msg(&cfg.endpoint, &cfg.controller, record::USP_VERSION, b);
                        publish(client.clone(), controller_topic.clone(), my_topic.clone(), rec).await;
                    }
                }
                Ok(Event::Incoming(Packet::Publish(p))) => { let _ = in_tx.send(p.payload.to_vec()); }
                Ok(_) => {}
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            },
            o = out_rx.recv() => match o {
                Some(rec) => {
                    publish(client.clone(), controller_topic.clone(), my_topic.clone(), rec).await;
                    let reconnect = std::mem::take(&mut state.lock().unwrap_or_else(PoisonError::into_inner).reconnect);
                    if reconnect {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        while let Ok(rec) = out_rx.try_recv() {
                            publish(client.clone(), controller_topic.clone(), my_topic.clone(), rec).await;
                        }
                        // Simulated reboot: announce the connection again, then Boot!.
                        publish(client.clone(), controller_topic.clone(), my_topic.clone(), record::encode_mqtt_connect(&cfg.endpoint, &cfg.controller, &my_topic)).await;
                        if let Some(b) = boot_msg(&state) {
                            let rec = record::encode_msg(&cfg.endpoint, &cfg.controller, record::USP_VERSION, b);
                            publish(client.clone(), controller_topic.clone(), my_topic.clone(), rec).await;
                        }
                    }
                }
                None => return,
            },
        }
    }
}

mod sha2_lite {
    use sha2::{Digest, Sha256};
    pub fn sha256_hex(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }
}
