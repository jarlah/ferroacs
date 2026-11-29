//! USP provisioning rounds: the same protocol-agnostic steps as CWMP (prepare → read plan →
//! decide → actions → finalize), carried by USP messages. A round waits in `usp_requests`
//! between messages and resumes on whichever node receives the response.

use std::collections::{BTreeMap, VecDeque};

use anyhow::Context as _;
use ferroacs_model::api::DeviceCommandKind;
use ferroacs_model::device::{FileKind, Protocol};
use ferroacs_model::ids::{
    DeviceId, JobId, Oui, ParameterKey, ProductClass, SerialNumber, SoftwareVersion,
};
use ferroacs_model::job::{DeviceEvent, DeviceJobStatus, Expectation, JobKind};
use ferroacs_model::param::{DataModelRoot, ParamType, ParameterPath, ParameterTree, TypedValue};
use ferroacs_model::provision::{Action, ReadPlan};
use ferroacs_storage::commands;
use ferroacs_storage::devices::{self, Reported};
use ferroacs_storage::usp as store;
use ferroacs_usp::message::{Inbound, Notification, Request, Resp};
use ferroacs_usp::mtp::ReplyTo;
use ferroacs_usp::round::{self, Idle, Outcome, Round, Stored};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;

use crate::app::AppState;
use crate::provisioning::{self, Finish, Prepared, Registrant, SessionFacts};

/// Why a round starts.
pub enum Trigger {
    Connect,
    Notify(Notification),
    Kick,
}

const SUB_BOOT: &str = "ferroacs-boot";
const SUB_PERIODIC: &str = "ferroacs-periodic";
const SUB_OPCOMPLETE: &str = "ferroacs-opcomplete";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Phase {
    /// Check the agent's subscriptions (after connect / onboarding).
    CheckSubs,
    AddSubs {
        remaining: Vec<BTreeMap<String, String>>,
    },
    Plan,
    Reading {
        read_all: bool,
    },
    DiscoverNames,
    DiscoverValues {
        templates: Vec<(String, bool)>,
    },
    Executing {
        action: Action,
    },
    Command {
        command_id: i64,
        kind: Box<DeviceCommandKind>,
        deleted_path: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Data {
    pub device_id: DeviceId,
    pub version: String,
    pub facts: SessionFacts,
    pub phase: Phase,
    pub queue: VecDeque<Action>,
    pub finish: Finish,
    pub pending_pii: Option<u32>,
    pub pending_key: Option<ParameterKey>,
    pub pending_verified: bool,
    pub job: Option<(JobId, JobKind)>,
    pub job_ok_on_success: bool,
    #[serde(default)]
    pub rebooting: bool,
}

fn identity(endpoint: &DeviceId, n: Option<&Notification>) -> Registrant {
    // `os::<OUI>-<Serial>` (TR-369 §3.3.2) carries OUI and serial.
    let (mut oui, mut serial) = (None, None);
    if let Some(rest) = endpoint.as_str().strip_prefix("os::")
        && let Some((o, s)) = rest.split_once('-')
    {
        oui = Oui::parse_lenient(o).ok();
        serial = SerialNumber::try_from(s).ok();
    }
    let mut product_class = None;
    match n {
        Some(Notification::OnBoard {
            oui: o,
            product_class: pc,
            serial: s,
        }) => {
            oui = Oui::parse_lenient(o).ok().or(oui);
            serial = SerialNumber::try_from(s.as_str()).ok().or(serial);
            product_class = ProductClass::try_from(pc.as_str()).ok();
        }
        Some(Notification::Boot { params, .. }) => {
            product_class = params
                .get("Device.DeviceInfo.ProductClass")
                .and_then(|p| ProductClass::try_from(p.as_str()).ok());
        }
        _ => {}
    }
    Registrant {
        device_id: endpoint.clone(),
        protocol: Protocol::Usp,
        manufacturer: String::new(),
        oui,
        product_class,
        serial,
        hardware_version: None,
    }
}

fn facts(n: Option<&Notification>) -> SessionFacts {
    let (events, codes) = match n {
        Some(n) => {
            let ev = n.events();
            let codes = ev
                .iter()
                .map(|e| format!("{e:?}").chars().take(40).collect())
                .collect();
            (ev, codes)
        }
        None => (Vec::new(), Vec::new()),
    };
    let sw = match n {
        Some(Notification::Boot { params, .. }) => params
            .get("Device.DeviceInfo.SoftwareVersion")
            .and_then(|v| SoftwareVersion::try_from(v.as_str()).ok()),
        _ => None,
    };
    SessionFacts {
        started_at: OffsetDateTime::now_utc(),
        root: DataModelRoot::Device,
        events,
        event_codes: codes,
        reported_key: None,
        reported: Reported {
            software_version: sw,
            ..Reported::default()
        },
    }
}

/// Starts a round unless one is running (then the notification's events are merged into it).
pub async fn start(
    state: &AppState,
    device: &DeviceId,
    version: &str,
    trigger: Trigger,
    reply: Option<ReplyTo>,
) -> anyhow::Result<bool> {
    let notification = match &trigger {
        Trigger::Notify(n) => Some(n),
        Trigger::Connect | Trigger::Kick => None,
    };
    // Process side-effects of incoming notifications immediately, even if another round is active.
    match notification {
        Some(Notification::ValueChange { path, value }) => {
            if let Ok(pp) = ParameterPath::try_from(path.as_str()) {
                provisioning::merge_values(
                    state,
                    device,
                    [(pp, value.clone(), ParamType::String)],
                    [],
                )
                .await?;
            }
        }
        Some(Notification::OperationComplete {
            obj_path,
            command,
            command_key,
            result,
        }) if !command_key.is_empty() => {
            let (meta, err) = match result {
                Ok(out) => (
                    Some(json!({
                        "obj_path": obj_path,
                        "command": command,
                        "output_args": out,
                    })),
                    None,
                ),
                Err((code, msg)) => (
                    Some(json!({
                        "obj_path": obj_path,
                        "command": command,
                        "err_code": code,
                        "err_msg": msg,
                    })),
                    Some(format!("OperationComplete fault {code}: {msg}")),
                ),
            };
            commands::finish_by_command_key(
                &state.pool,
                device,
                command_key,
                meta.as_ref(),
                err.as_deref(),
            )
            .await?;
        }
        _ => {}
    }
    // A request sent before the agent connected again may never be answered, so it must not
    // hold back a new round.
    let unanswered = if matches!(trigger, Trigger::Connect) {
        store::supersede_rounds::<Stored<Data>>(&state.pool, device).await?
    } else {
        Vec::new()
    };
    if store::round_in_progress(&state.pool, device).await? {
        if let Some(n) = notification {
            let f = facts(Some(n));
            store::append_events(
                &state.pool,
                device,
                &f.events,
                &f.event_codes,
                f.reported
                    .software_version
                    .as_ref()
                    .map(SoftwareVersion::as_str),
            )
            .await?;
        }
        return Ok(false);
    }
    let mut p = provisioning::prepare(state, device).await?;
    if p.is_none() && provisioning::register(state, &identity(device, notification)).await? {
        if let Some(r) = &reply {
            store::set_reply_to(&state.pool, device, r).await?;
        }
        p = provisioning::prepare(state, device).await?;
    }
    let Some(p) = p else {
        tracing::info!(device = %device, "unknown USP agent ignored (registration off)");
        return Ok(false);
    };
    let check_subs = matches!(
        trigger,
        Trigger::Connect | Trigger::Notify(Notification::OnBoard { .. })
    );
    let mut facts = facts(notification);
    carry_transfers(&mut facts, unanswered.into_iter().map(|r| r.data.facts));
    let data = Data {
        device_id: device.clone(),
        version: version.to_owned(),
        facts,
        phase: if check_subs {
            Phase::CheckSubs
        } else {
            Phase::Plan
        },
        queue: VecDeque::new(),
        finish: Finish::default(),
        pending_pii: None,
        pending_key: None,
        pending_verified: false,
        job: None,
        job_ok_on_success: false,
        rebooting: false,
    };
    let prefix = format!("fa{:08x}", rand::random::<u32>());
    Box::pin(advance(state, round::begin(prefix, data), p, None)).await?;
    Ok(true)
}

/// Copies the transfer results of unanswered rounds into a new one. An agent reports a result
/// once, whereas it says again after connecting that it has booted and what it runs.
fn carry_transfers(into: &mut SessionFacts, from: impl Iterator<Item = SessionFacts>) {
    for event in from.flat_map(|f| f.events) {
        if matches!(event, DeviceEvent::TransferComplete { .. }) {
            into.event_codes
                .push(format!("{event:?}").chars().take(40).collect());
            into.events.push(event);
        }
    }
}

/// Continues the round a response belongs to.
pub async fn resume(state: &AppState, device: &DeviceId, inbound: Inbound) -> anyhow::Result<()> {
    let msg_id = match &inbound {
        Inbound::Response { msg_id, .. }
        | Inbound::Error { msg_id, .. }
        | Inbound::Notify { msg_id, .. } => msg_id.clone(),
    };
    let Some(stored) = store::take_round::<Stored<Data>>(&state.pool, &msg_id).await? else {
        tracing::debug!(device = %device, msg_id, "response for unknown or expired round");
        return Ok(());
    };
    match stored.lift().on_inbound(inbound) {
        Ok((idle, outcome)) => {
            let Some(p) = provisioning::prepare(state, device).await? else {
                return Ok(());
            };
            Box::pin(advance(state, idle, p, Some(outcome))).await
        }
        Err((data, e)) => {
            tracing::warn!(device = %device, error = %e, "USP protocol error; round ended");
            if let Some(p) = provisioning::prepare(state, device).await? {
                let mut f = data.finish;
                f.error = Some(e.to_string());
                f.outcome = "error".into();
                provisioning::finalize(state, &p, &data.facts, None, f, "usp").await?;
            }
            Ok(())
        }
    }
}

async fn send(state: &AppState, r: Round<Idle, Data>, req: &Request) -> anyhow::Result<()> {
    let (mut r, msg_id, bytes) = r.send(req);
    r.data.finish.rpcs += 1;
    let device = r.data.device_id.clone();
    let version = r.data.version.clone();
    store::put_round(&state.pool, &msg_id, &device, &r.store()).await?;
    if let Err(e) = super::send_msg(state, &device, &version, bytes).await {
        // Undeliverable: drop the round; the agent will start a new one when it reconnects.
        let _ = store::take_round::<serde_json::Value>(&state.pool, &msg_id).await;
        anyhow::bail!("send to {device}: {e}");
    }
    Ok(())
}

async fn finish(state: &AppState, r: Round<Idle, Data>, p: &Prepared) -> anyhow::Result<()> {
    let data = r.finish();
    let mut f = data.finish;
    if f.outcome.is_empty() {
        f.outcome = "up_to_date".into();
    }
    provisioning::finalize(state, p, &data.facts, None, f, "usp").await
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

async fn merge_fresh(
    state: &AppState,
    device: &DeviceId,
    objects: &[&str],
    values: &[(String, String)],
    templates: &[(String, bool)],
) -> anyhow::Result<()> {
    let objs: Vec<String> = objects.iter().map(|o| (*o).to_owned()).collect();
    devices::prune_objects(&state.pool, device, &objs).await?;
    merge(state, device, values, templates).await
}

async fn merge(
    state: &AppState,
    device: &DeviceId,
    values: &[(String, String)],
    templates: &[(String, bool)],
) -> anyhow::Result<()> {
    let writable: BTreeMap<&str, bool> = templates.iter().map(|(t, w)| (t.as_str(), *w)).collect();
    let mut vals = Vec::new();
    let mut ws = Vec::new();
    for (path, v) in values {
        let Ok(p) = ParameterPath::try_from(path.as_str()) else {
            continue;
        };
        if let Some(w) = writable.get(template(path).as_str()) {
            ws.push((p.clone(), *w));
        }
        vals.push((p, v.clone(), ParamType::String));
    }
    provisioning::merge_values(state, device, vals, ws).await
}

/// `Device.LocalAgent.Controller.{n}.` of this controller, from the stored tree.
fn controller_instance(state: &AppState, tree: &ParameterTree) -> Option<String> {
    controller_in(state, tree.iter().map(|(p, e)| (p.as_str(), e.v.as_str())))
}

fn controller_in<'a>(
    state: &AppState,
    mut values: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<String> {
    values.find_map(|(s, v)| {
        (s.starts_with("Device.LocalAgent.Controller.")
            && s.ends_with(".EndpointID")
            && v == state.usp.endpoint.as_str())
        .then(|| s.trim_end_matches("EndpointID").to_owned())
    })
}

fn our_sub_ids<'a>(values: impl Iterator<Item = (&'a str, &'a str)>) -> Vec<String> {
    values
        .filter(|(p, _)| p.starts_with("Device.LocalAgent.Subscription.") && p.ends_with(".ID"))
        .map(|(_, v)| v.to_owned())
        .collect()
}

/// Subscriptions ferroacs needs that the agent does not have, computed from the agent's
/// *current* answer (the stored tree is never pruned and may hold stale entries).
fn missing_subscriptions(
    state: &AppState,
    values: &[(String, String)],
) -> Vec<BTreeMap<String, String>> {
    let have = our_sub_ids(values.iter().map(|(p, v)| (p.as_str(), v.as_str())));
    let mut out = Vec::new();
    let mut want = vec![
        (SUB_BOOT, "Event", "Device.Boot!".to_owned()),
        (SUB_OPCOMPLETE, "OperationComplete", "Device.".to_owned()),
    ];
    if let Some(ctrl) = controller_in(state, values.iter().map(|(p, v)| (p.as_str(), v.as_str()))) {
        want.push((SUB_PERIODIC, "Event", format!("{ctrl}Periodic!")));
    }
    for (id, ty, refl) in want {
        if !have.iter().any(|h| h == id) {
            let mut m = BTreeMap::new();
            m.insert("Enable".into(), "true".into());
            m.insert("ID".into(), id.into());
            m.insert("NotifType".into(), ty.into());
            m.insert("ReferenceList".into(), refl);
            m.insert("Persistent".into(), "true".into());
            out.push(m);
        }
    }
    out
}

fn add_sub(params: BTreeMap<String, String>) -> Request {
    Request::Add {
        obj_path: "Device.LocalAgent.Subscription.".into(),
        params,
    }
}

/// Maps a protocol-neutral action to a USP request, `None` if nothing needs sending.
fn request_for(state: &AppState, action: &Action, tree: &ParameterTree) -> Option<Request> {
    let pii = DataModelRoot::Device.periodic_inform_interval();
    match action {
        Action::Set { values, .. } => {
            let ctrl = controller_instance(state, tree);
            let mapped: Vec<(ParameterPath, TypedValue)> = values
                .iter()
                .filter_map(|(p, v)| {
                    if *p == pii {
                        // CWMP PeriodicInformInterval ↔ USP Controller.{i}.PeriodicNotifInterval.
                        let path = ParameterPath::try_from(format!(
                            "{}PeriodicNotifInterval",
                            ctrl.as_deref()?
                        ))
                        .ok()?;
                        Some((path, v.clone()))
                    } else if p.as_str().starts_with("Device.ManagementServer.") {
                        None // CWMP-only object
                    } else {
                        Some((p.clone(), v.clone()))
                    }
                })
                .collect();
            (!mapped.is_empty()).then_some(Request::Set { values: mapped })
        }
        Action::Download { file, command_key } => {
            let base = state.config.public_url.trim_end_matches('/');
            let mut args = BTreeMap::new();
            args.insert("URL".into(), format!("{base}/{}", file.url_path));
            args.insert("FileSize".into(), file.size.to_string());
            args.insert("CheckSumAlgorithm".into(), "SHA-256".into());
            args.insert("CheckSum".into(), file.sha256_hex.clone());
            if state.config.cwmp.file_auth {
                args.insert(
                    "Username".into(),
                    state.config.cwmp.username.clone().unwrap_or_default(),
                );
                args.insert(
                    "Password".into(),
                    state.config.cwmp.password.clone().unwrap_or_default(),
                );
            }
            let command = match file.kind {
                FileKind::Firmware | FileKind::Misc => {
                    args.insert("AutoActivate".into(), "true".into());
                    // ADR-0007: download into the inactive image.
                    let slot = tree
                        .iter()
                        .filter(|(p, _)| {
                            p.as_str().starts_with("Device.DeviceInfo.FirmwareImage.")
                                && p.name() == "Status"
                        })
                        .find(|(_, e)| e.v != "Active")
                        .and_then(|(p, _)| p.as_str().split('.').nth(3).map(str::to_owned))
                        .unwrap_or_else(|| "2".into());
                    format!("Device.DeviceInfo.FirmwareImage.{slot}.Download()")
                }
                FileKind::VendorConfig => "Device.DeviceInfo.VendorConfigFile.1.Restore()".into(),
            };
            Some(Request::Operate {
                command,
                command_key: command_key.as_str().to_owned(),
                args,
            })
        }
        Action::Reboot { command_key } => Some(Request::Operate {
            command: "Device.Reboot()".into(),
            command_key: command_key.as_str().to_owned(),
            args: BTreeMap::new(),
        }),
        Action::FactoryReset => Some(Request::Operate {
            command: "Device.FactoryReset()".into(),
            command_key: String::new(),
            args: BTreeMap::new(),
        }),
    }
}

fn fail(data: &mut Data, msg: String) {
    tracing::warn!(device = %data.device_id, %msg, "USP action failed");
    if let Some((id, _)) = data.job {
        data.finish
            .job_results
            .push((id, DeviceJobStatus::ConfirmedFailed, Some(msg.clone())));
    }
    if data.finish.device_task.is_some() {
        data.finish.device_task = Some(None);
    }
    data.finish.error = Some(msg);
    data.queue.clear();
}

fn set_succeeded(data: &mut Data, values: &[(ParameterPath, TypedValue)]) {
    data.finish.applied_values.extend(values.iter().cloned());
    if let Some(pii) = data.pending_pii.take() {
        data.finish.periodic_interval = Some(pii);
    }
    if let Some(k) = data.pending_key.take() {
        data.finish.applied_key = Some(k);
    }
    data.finish.verified |= data.pending_verified;
    if let Some((id, JobKind::Config)) = data.job
        && data.job_ok_on_success
    {
        data.finish
            .job_results
            .push((id, DeviceJobStatus::CompletedOk, None));
    }
}

/// Drives the round until it sends a request or finishes.
#[allow(clippy::too_many_lines)]
async fn advance(
    state: &AppState,
    mut r: Round<Idle, Data>,
    mut p: Prepared,
    mut outcome: Option<Outcome>,
) -> anyhow::Result<()> {
    loop {
        let device = r.data.device_id.clone();
        let phase = std::mem::replace(&mut r.data.phase, Phase::Plan);
        match (phase, outcome.take()) {
            (Phase::CheckSubs, None) => {
                r.data.phase = Phase::CheckSubs;
                let req = Request::Get {
                    paths: vec![
                        "Device.LocalAgent.Subscription.".into(),
                        "Device.LocalAgent.Controller.".into(),
                        "Device.DeviceInfo.SoftwareVersion".into(),
                    ],
                };
                return send(state, r, &req).await;
            }
            (Phase::CheckSubs, Some(o)) => {
                let values = match o {
                    Outcome::Ok(Resp::Get { values, .. }) => values,
                    _ => Vec::new(),
                };
                if let Some((_, sw)) = values
                    .iter()
                    .find(|(p, v)| p == "Device.DeviceInfo.SoftwareVersion" && !v.is_empty())
                    && let Ok(ver) = SoftwareVersion::try_from(sw.as_str())
                {
                    r.data.facts.reported.software_version = Some(ver);
                }
                // Our subscriptions existed before and are gone now: the agent was factory reset
                // (its own Boot! had no subscriber to reach). That is TR-069 BOOTSTRAP evidence.
                let before = devices::load_params(&state.pool, &device).await?;
                let had = our_sub_ids(before.iter().map(|(p, e)| (p.as_str(), e.v.as_str())));
                let now = our_sub_ids(values.iter().map(|(p, v)| (p.as_str(), v.as_str())));
                if had.iter().any(|h| h == SUB_BOOT) && !now.iter().any(|h| h == SUB_BOOT) {
                    r.data.facts.events.push(DeviceEvent::Bootstrap);
                    r.data
                        .facts
                        .event_codes
                        .push("subscriptions lost (factory reset)".into());
                }
                merge_fresh(
                    state,
                    &device,
                    &[
                        "Device.LocalAgent.Subscription.",
                        "Device.LocalAgent.Controller.",
                    ],
                    &values,
                    &[],
                )
                .await?;
                let mut remaining = missing_subscriptions(state, &values);
                if let Some(first) = remaining.pop() {
                    r.data.phase = Phase::AddSubs { remaining };
                    return send(state, r, &add_sub(first)).await;
                }
            }
            (Phase::AddSubs { mut remaining }, Some(o)) => {
                if let Outcome::Ok(Resp::Add { failures, .. }) = &o {
                    for f in failures {
                        tracing::warn!(device = %device, ?f, "subscription not created");
                    }
                }
                if let Outcome::Error { code, message, .. } = &o {
                    tracing::warn!(device = %device, code, message, "subscription Add failed");
                }
                if let Some(next) = remaining.pop() {
                    r.data.phase = Phase::AddSubs { remaining };
                    return send(state, r, &add_sub(next)).await;
                }
            }
            (Phase::Plan, _) => {
                // Agents whose Boot! ParameterMap is empty (OB-USP-Agent default) do not push
                // SoftwareVersion in Boot!, so read it live before verifying a firmware upgrade.
                let need_sw = r.data.facts.reported.software_version.is_none()
                    && (r
                        .data
                        .facts
                        .events
                        .iter()
                        .any(|e| matches!(e, DeviceEvent::Boot | DeviceEvent::Bootstrap))
                        || p.bundle
                            .current_job
                            .as_ref()
                            .is_some_and(|j| j.kind == JobKind::Software));
                match provisioning::read_plan(state, &p, &r.data.facts).await? {
                    ReadPlan::Nothing if need_sw => {
                        r.data.phase = Phase::Reading { read_all: false };
                        return send(
                            state,
                            r,
                            &Request::Get {
                                paths: vec!["Device.DeviceInfo.SoftwareVersion".into()],
                            },
                        )
                        .await;
                    }
                    ReadPlan::Nothing => return decide(state, r, p).await,
                    ReadPlan::Values { paths } => {
                        r.data.phase = Phase::Reading { read_all: false };
                        let mut paths: Vec<String> =
                            paths.iter().map(|x| x.as_str().to_owned()).collect();
                        let sw = "Device.DeviceInfo.SoftwareVersion";
                        if need_sw && !paths.iter().any(|x| x == sw) {
                            paths.push(sw.into());
                        }
                        return send(state, r, &Request::Get { paths }).await;
                    }
                    ReadPlan::ReadAll { .. } => {
                        r.data.phase = Phase::Reading { read_all: true };
                        return send(
                            state,
                            r,
                            &Request::Get {
                                paths: vec!["Device.".into()],
                            },
                        )
                        .await;
                    }
                    ReadPlan::Discover { .. } => {
                        r.data.phase = Phase::DiscoverNames;
                        return send(
                            state,
                            r,
                            &Request::GetSupportedDm {
                                paths: vec!["Device.".into()],
                            },
                        )
                        .await;
                    }
                }
            }
            (Phase::Reading { read_all }, Some(o)) => {
                match o {
                    Outcome::Ok(Resp::Get { values, errors }) => {
                        if let Some((_, sw)) = values.iter().find(|(p, v)| {
                            p == "Device.DeviceInfo.SoftwareVersion" && !v.is_empty()
                        }) && let Ok(ver) = SoftwareVersion::try_from(sw.as_str())
                        {
                            r.data.facts.reported.software_version = Some(ver);
                        }
                        if read_all {
                            merge_fresh(state, &device, &["Device."], &values, &[]).await?;
                        } else {
                            merge(state, &device, &values, &[]).await?;
                        }
                        if !errors.is_empty() {
                            r.data.finish.error = Some(format!("Get errors: {errors:?}"));
                        }
                    }
                    Outcome::Error { code, message, .. } => {
                        r.data.finish.error = Some(format!("Get error {code}: {message}"));
                    }
                    Outcome::Ok(_) => {}
                }
                if read_all {
                    r.data.finish.outcome = "read".into();
                    return finish(state, r, &p).await;
                }
                return decide(state, r, p).await;
            }
            (Phase::DiscoverNames, Some(o)) => {
                let templates = match o {
                    Outcome::Ok(Resp::GetSupportedDm { params }) => params,
                    _ => Vec::new(),
                };
                r.data.phase = Phase::DiscoverValues { templates };
                return send(
                    state,
                    r,
                    &Request::Get {
                        paths: vec!["Device.".into()],
                    },
                )
                .await;
            }
            (Phase::DiscoverValues { templates }, Some(o)) => {
                if let Outcome::Ok(Resp::Get { values, .. }) = o {
                    merge_fresh(state, &device, &["Device."], &values, &templates).await?;
                }
                r.data.finish.clear_discover = true;
                provisioning::populate_schema(state, &p).await?;
                p = provisioning::prepare(state, &device)
                    .await?
                    .context("device vanished")?;
                return decide(state, r, p).await;
            }
            (Phase::Executing { action }, Some(o)) => {
                match (&action, o) {
                    (Action::Set { values, .. }, Outcome::Ok(Resp::Set { failures }))
                        if failures.is_empty() =>
                    {
                        set_succeeded(&mut r.data, values);
                    }
                    (Action::Set { .. }, Outcome::Ok(Resp::Set { failures })) => {
                        fail(&mut r.data, format!("Set failed: {failures:?}"));
                    }
                    (_, Outcome::Ok(Resp::Operate { result: Ok(_) })) => {}
                    (
                        _,
                        Outcome::Ok(Resp::Operate {
                            result: Err((c, m)),
                        }),
                    ) => fail(&mut r.data, format!("Operate failed {c}: {m}")),
                    (
                        _,
                        Outcome::Error {
                            code,
                            message,
                            param_errs,
                        },
                    ) => {
                        let detail: Vec<String> = param_errs
                            .iter()
                            .map(|(p, c, m)| format!("{p}: {c} {m}"))
                            .collect();
                        let detail = if detail.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", detail.join("; "))
                        };
                        fail(&mut r.data, format!("USP error {code}: {message}{detail}"));
                    }
                    (a, Outcome::Ok(other)) => {
                        fail(&mut r.data, format!("unexpected {other:?} for {a:?}"));
                    }
                }
                return next_action(state, r, &p).await;
            }
            (
                Phase::Command {
                    command_id,
                    kind,
                    deleted_path,
                },
                Some(o),
            ) => {
                on_command_result(
                    state,
                    &device,
                    command_id,
                    &kind,
                    deleted_path.as_deref(),
                    o,
                )
                .await?;
                return next_command(state, r, &p).await;
            }
            (phase, o) => {
                r.data.finish.error = Some(format!("unexpected {o:?} in {phase:?}"));
                return finish(state, r, &p).await;
            }
        }
        // Fall through to planning after subscription handling.
        r.data.phase = Phase::Plan;
    }
}

async fn decide(state: &AppState, mut r: Round<Idle, Data>, mut p: Prepared) -> anyhow::Result<()> {
    if r.data.facts.reported.software_version.is_none() {
        let tree = devices::load_params(&state.pool, &r.data.device_id).await?;
        r.data.facts.reported.software_version = tree
            .value(&DataModelRoot::Device.software_version())
            .and_then(|v| SoftwareVersion::try_from(v).ok());
    }
    let planned = provisioning::decide(state, &mut p, &r.data.facts).await?;
    let d = planned.decision;
    let data = &mut r.data;
    d.outcome.as_str().clone_into(&mut data.finish.outcome);
    data.finish.clear_pending_action |= d.clear_pending_action;
    data.finish.samples = provisioning::always_read_samples(&p, &planned.params);
    data.finish.no_job_ran = planned.job.is_none();
    if let Some(task) = &d.start_task {
        if task.job_id.is_none() {
            data.finish.device_task = Some(Some(task.clone()));
        }
        // USP has no ParameterKey: a successful Set completes a CONFIG job.
        data.job_ok_on_success = task.job_id.is_some()
            && matches!(
                task.expect,
                Expectation::Nothing | Expectation::ParameterKey { .. }
            );
    }
    data.job = planned.job.map(|(id, kind, _)| (id, kind));
    data.finish.job = data.job.map(|(id, _)| id);
    data.pending_pii = d.set_periodic_interval;
    data.pending_key = d.applied_key_on_success;
    data.pending_verified = d.verified;
    if d.actions.is_empty() {
        data.finish.verified = d.verified;
        data.finish.applied_key = data.pending_key.take();
    }
    data.queue = d.actions.into();
    next_action(state, r, &p).await
}

async fn next_action(
    state: &AppState,
    mut r: Round<Idle, Data>,
    p: &Prepared,
) -> anyhow::Result<()> {
    let tree = devices::load_params(&state.pool, &r.data.device_id).await?;
    while let Some(action) = r.data.queue.pop_front() {
        let req = request_for(state, &action, &tree);
        // The interval could not be mapped (controller instance unknown): do not record it.
        if let (Action::Set { values, .. }, Some(Request::Set { values: sent })) = (&action, &req) {
            let pii = DataModelRoot::Device.periodic_inform_interval();
            if values.iter().any(|(p, _)| *p == pii)
                && !sent
                    .iter()
                    .any(|(p, _)| p.name() == "PeriodicNotifInterval")
            {
                r.data.pending_pii = None;
            }
        }
        match req {
            Some(req) => {
                if matches!(action, Action::Reboot { .. } | Action::FactoryReset) {
                    r.data.rebooting = true;
                }
                r.data.phase = Phase::Executing { action };
                return send(state, r, &req).await;
            }
            None => {
                // Nothing USP-relevant (e.g. only CWMP ManagementServer values): treat as applied.
                if matches!(action, Action::Set { .. }) {
                    set_succeeded(&mut r.data, &[]);
                }
            }
        }
    }
    if r.data.rebooting {
        return finish(state, r, p).await;
    }
    next_command(state, r, p).await
}

fn format_usp_error(code: u32, message: &str, param_errs: &[(String, u32, String)]) -> String {
    let detail: Vec<String> = param_errs
        .iter()
        .map(|(p, c, m)| format!("{p}: {c} {m}"))
        .collect();
    if detail.is_empty() {
        format!("USP error {code}: {message}")
    } else {
        format!("USP error {code}: {message} ({})", detail.join("; "))
    }
}

fn find_subscription_path(tree: &ParameterTree, sub_id: &str) -> Option<String> {
    tree.iter().find_map(|(p, e)| {
        let s = p.as_str();
        (s.starts_with("Device.LocalAgent.Subscription.") && s.ends_with(".ID") && e.v == sub_id)
            .then(|| s.trim_end_matches("ID").to_owned())
    })
}

fn build_usp_command(
    kind: &DeviceCommandKind,
    command_key: &str,
    tree: &ParameterTree,
) -> Result<(Request, Option<String>), String> {
    match kind {
        DeviceCommandKind::AddObject { object, params } => Ok((
            Request::Add {
                obj_path: object.clone(),
                params: params.clone(),
            },
            None,
        )),
        DeviceCommandKind::DeleteObject { object } => Ok((
            Request::Delete {
                paths: vec![object.clone()],
            },
            Some(object.clone()),
        )),
        DeviceCommandKind::Operate { command, args } => Ok((
            Request::Operate {
                command: command.clone(),
                command_key: command_key.to_owned(),
                args: args.clone(),
            },
            None,
        )),
        DeviceCommandKind::GetInstances {
            paths,
            first_level_only,
        } => Ok((
            Request::GetInstances {
                paths: paths.clone(),
                first_level_only: *first_level_only,
            },
            None,
        )),
        DeviceCommandKind::GetSupportedProtocol => Ok((
            Request::GetSupportedProtocol {
                versions: "1.0,1.1,1.2,1.3,1.4,1.5".into(),
            },
            None,
        )),
        DeviceCommandKind::Subscribe {
            id,
            notif_type,
            reference_list,
            persistent,
        } => {
            let mut params = BTreeMap::new();
            params.insert("Enable".into(), "true".into());
            params.insert("ID".into(), id.clone());
            params.insert("NotifType".into(), notif_type.clone());
            params.insert("ReferenceList".into(), reference_list.clone());
            params.insert("Persistent".into(), persistent.to_string());
            Ok((
                Request::Add {
                    obj_path: "Device.LocalAgent.Subscription.".into(),
                    params,
                },
                None,
            ))
        }
        DeviceCommandKind::Unsubscribe { id } => {
            let path = find_subscription_path(tree, id)
                .ok_or_else(|| format!("subscription '{id}' not found on device"))?;
            Ok((
                Request::Delete {
                    paths: vec![path.clone()],
                },
                Some(path),
            ))
        }
        DeviceCommandKind::GetAttributes { .. }
        | DeviceCommandKind::SetAttributes { .. }
        | DeviceCommandKind::Upload { .. }
        | DeviceCommandKind::ScheduleInform { .. }
        | DeviceCommandKind::ChangeDuState { .. } => {
            Err("command requires CWMP (TR-069), not USP".into())
        }
    }
}

async fn next_command(
    state: &AppState,
    mut r: Round<Idle, Data>,
    p: &Prepared,
) -> anyhow::Result<()> {
    let tree = devices::load_params(&state.pool, &r.data.device_id).await?;
    loop {
        let Some((cmd, _)) = commands::claim_next(&state.pool, &r.data.device_id).await? else {
            return finish(state, r, p).await;
        };
        let ck = cmd
            .command_key
            .clone()
            .unwrap_or_else(|| format!("cmd-{}", cmd.id));
        match build_usp_command(&cmd.payload, &ck, &tree) {
            Ok((req, deleted_path)) => {
                r.data.phase = Phase::Command {
                    command_id: cmd.id,
                    kind: Box::new(cmd.payload),
                    deleted_path,
                };
                return send(state, r, &req).await;
            }
            Err(err) => {
                commands::fail(&state.pool, cmd.id, &err, None).await?;
            }
        }
    }
}

async fn on_command_result(
    state: &AppState,
    device: &DeviceId,
    command_id: i64,
    kind: &DeviceCommandKind,
    deleted_path: Option<&str>,
    outcome: Outcome,
) -> anyhow::Result<()> {
    match (kind, outcome) {
        (
            _,
            Outcome::Error {
                code,
                message,
                param_errs,
            },
        ) => {
            let msg = format_usp_error(code, &message, &param_errs);
            commands::fail(&state.pool, command_id, &msg, None).await?;
        }
        (DeviceCommandKind::AddObject { .. }, Outcome::Ok(Resp::Add { created, failures })) => {
            if failures.is_empty() {
                commands::complete(&state.pool, command_id, &json!({ "created": created })).await?;
            } else {
                commands::fail(
                    &state.pool,
                    command_id,
                    &format!("Add failed: {failures:?}"),
                    Some(&json!({ "created": created, "failures": failures })),
                )
                .await?;
            }
        }
        (
            DeviceCommandKind::Subscribe {
                id,
                notif_type,
                reference_list,
                ..
            },
            Outcome::Ok(Resp::Add { created, failures }),
        ) => {
            if failures.is_empty() {
                if let Some(inst) = created.first() {
                    let mut kvs = Vec::new();
                    for (k, v) in [
                        ("ID", id.as_str()),
                        ("NotifType", notif_type.as_str()),
                        ("ReferenceList", reference_list.as_str()),
                        ("Enable", "true"),
                    ] {
                        if let Ok(pp) = ParameterPath::try_from(format!("{inst}{k}").as_str()) {
                            kvs.push((pp, v.to_owned(), ParamType::String));
                        }
                    }
                    provisioning::merge_values(state, device, kvs, []).await?;
                }
                commands::complete(&state.pool, command_id, &json!({ "created": created })).await?;
            } else {
                commands::fail(
                    &state.pool,
                    command_id,
                    &format!("Subscribe failed: {failures:?}"),
                    Some(&json!({ "created": created, "failures": failures })),
                )
                .await?;
            }
        }
        (
            DeviceCommandKind::DeleteObject { .. } | DeviceCommandKind::Unsubscribe { .. },
            Outcome::Ok(Resp::Delete { failures }),
        ) => {
            if failures.is_empty() {
                if let Some(path) = deleted_path {
                    devices::prune_objects(&state.pool, device, &[path.to_owned()]).await?;
                }
                commands::complete(&state.pool, command_id, &json!({ "ok": true })).await?;
            } else {
                commands::fail(
                    &state.pool,
                    command_id,
                    &format!("Delete failed: {failures:?}"),
                    Some(&json!({ "failures": failures })),
                )
                .await?;
            }
        }
        (DeviceCommandKind::Operate { .. }, Outcome::Ok(Resp::Operate { result })) => {
            match result {
                Ok(Some(output_args)) => {
                    commands::complete(
                        &state.pool,
                        command_id,
                        &json!({ "output_args": output_args }),
                    )
                    .await?;
                }
                Ok(None) => {
                    // Async command: OperationComplete notification will finish it.
                }
                Err((code, msg)) => {
                    commands::fail(
                        &state.pool,
                        command_id,
                        &format!("Operate failed {code}: {msg}"),
                        None,
                    )
                    .await?;
                }
            }
        }
        (
            DeviceCommandKind::GetInstances { .. },
            Outcome::Ok(Resp::GetInstances { instances, errors }),
        ) => {
            let list: Vec<serde_json::Value> = instances
                .into_iter()
                .map(|(path, unique_keys)| json!({ "path": path, "unique_keys": unique_keys }))
                .collect();
            let val = json!({ "instances": list, "errors": errors });
            if list.is_empty() && !errors.is_empty() {
                commands::fail(
                    &state.pool,
                    command_id,
                    &format!("GetInstances errors: {errors:?}"),
                    Some(&val),
                )
                .await?;
            } else {
                commands::complete(&state.pool, command_id, &val).await?;
            }
        }
        (
            DeviceCommandKind::GetSupportedProtocol,
            Outcome::Ok(Resp::GetSupportedProtocol { versions }),
        ) => {
            commands::complete(&state.pool, command_id, &json!({ "versions": versions })).await?;
        }
        (kind, Outcome::Ok(other)) => {
            commands::fail(
                &state.pool,
                command_id,
                &format!("unexpected response {other:?} for {}", kind.kind_name()),
                None,
            )
            .await?;
        }
    }
    Ok(())
}
