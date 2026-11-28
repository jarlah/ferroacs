//! CWMP (TR-069) HTTP endpoint.

pub mod auth;
pub mod flow;

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ferroacs_cwmp::message::{self, Body, CwmpFault, Envelope, EventCode, Inform, WriteOptions};
use ferroacs_cwmp::session::{self, Incoming, Lifted, Stored};
use ferroacs_model::device::{Protocol, Quirk};
use ferroacs_model::ids::{CommandKey, DeviceId, ParameterKey, SoftwareVersion};
use ferroacs_model::job::{DeviceEvent, DeviceFault};
use ferroacs_model::param::DataModelRoot;
use ferroacs_storage::devices::{self, Reported};
use ferroacs_storage::events;
use ferroacs_storage::sessions::{self, SessionId};
use time::OffsetDateTime;

use crate::app::AppState;
use crate::config::AuthMode;
use crate::provisioning::{Finish, SessionFacts};
use flow::{Data, Next, Phase};

const COOKIE: &str = "ferroacs_sid";

fn xml_response_body(
    env: &Envelope,
    sid: Option<SessionId>,
    opts: WriteOptions,
) -> (Response, String) {
    let body = message::write_with(env, opts);
    let mut resp = (StatusCode::OK, body.clone()).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    if let Some(sid) = sid
        && let Ok(v) = HeaderValue::from_str(&format!("{COOKIE}={sid}; Path=/; HttpOnly"))
    {
        h.insert(header::SET_COOKIE, v);
    }
    (resp, body)
}

fn xml_response(env: &Envelope, sid: Option<SessionId>) -> Response {
    xml_response_body(env, sid, WriteOptions::default()).0
}

async fn log_exchange(
    state: &AppState,
    device: &DeviceId,
    debug: bool,
    incoming: bool,
    body: &str,
) {
    if !debug {
        return;
    }
    if let Err(e) = events::session_log(&state.pool, device, incoming, body).await {
        tracing::warn!(%device, error = %e, "session_log insert failed");
    }
}

fn has_invalid_xml_char(s: &str) -> bool {
    s.chars().any(|c| {
        !(matches!(c, '\t' | '\n' | '\r')
            || ('\u{20}'..='\u{D7FF}').contains(&c)
            || ('\u{E000}'..='\u{FFFD}').contains(&c)
            || ('\u{10000}'..='\u{10FFFF}').contains(&c))
    })
}

fn no_content() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

fn session_cookie(headers: &HeaderMap) -> Option<SessionId> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == COOKIE).then(|| SessionId::parse(v)).flatten()
        })
}

fn internal(e: &anyhow::Error) -> Response {
    tracing::error!(error = %format!("{e:#}"), "cwmp request failed");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// `POST /cwmp`
pub async fn handle(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match Box::pin(handle_inner(&state, peer, &headers, &body)).await {
        Ok(r) => r,
        Err(e) => internal(&e),
    }
}

async fn handle_inner(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    body: &[u8],
) -> anyhow::Result<Response> {
    let client_ip = peer.ip().to_string();
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        return on_empty(state, headers, &client_ip).await;
    }
    let env = match message::parse(&text, false).or_else(|_| message::parse(&text, true)) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(%client_ip, error = %e, "unparseable CWMP message");
            return Ok((StatusCode::BAD_REQUEST, e.to_string()).into_response());
        }
    };
    for w in &env.warnings {
        tracing::debug!(%client_ip, warning = %w, "CWMP parse warning");
    }
    let version = env.version;
    let request_id = env.header.id.clone();
    match Incoming::classify(env.body) {
        Err(e) => Ok((StatusCode::BAD_REQUEST, e.to_string()).into_response()),
        Ok(Incoming::Inform(inform)) => {
            if let Some(challenge) = authenticate(state, headers, "POST").await? {
                return Ok(challenge);
            }
            on_inform(state, version, request_id, *inform, client_ip, &text).await
        }
        Ok(Incoming::Request(req)) => {
            let Some((sid, stored)) = load_session(state, headers, &client_ip).await? else {
                return Ok(fault_response(
                    version,
                    request_id,
                    8003,
                    "no session; send Inform first",
                ));
            };
            let device = stored.data.device_id.clone();
            let debug = stored.data.debug;
            let opts = WriteOptions {
                next_level_numeric: stored.data.next_level_numeric,
            };
            log_exchange(state, &device, debug, true, &text).await;
            match stored.lift() {
                Lifted::CpeTurn(mut s) => {
                    record_cpe_request(state, &mut s.data, &req).await?;
                    let (s, env) = s.on_request(&req, request_id);
                    sessions::update(&state.pool, sid, &s.store()).await?;
                    let (resp, out) = xml_response_body(&env, None, opts);
                    log_exchange(state, &device, debug, false, &out).await;
                    Ok(resp)
                }
                Lifted::Awaiting(s) => {
                    // A CPE request while the ACS awaits a response violates §3.7.
                    end_with_error(
                        state,
                        s.store().data,
                        "CPE request while ACS awaited a response",
                    )
                    .await?;
                    log_exchange(state, &device, debug, false, "(204 No Content)").await;
                    Ok(no_content())
                }
            }
        }
        Ok(Incoming::Response(mut body)) => {
            let Some((_, stored)) = load_session(state, headers, &client_ip).await? else {
                return Ok(no_content());
            };
            let device = stored.data.device_id.clone();
            let debug = stored.data.debug;
            let opts = WriteOptions {
                next_level_numeric: stored.data.next_level_numeric,
            };
            log_exchange(state, &device, debug, true, &text).await;
            if stored.data.xml_char_filter
                && has_invalid_xml_char(&text)
                && let Ok(filtered) = message::parse(&text, true)
                && let Ok(Incoming::Response(b)) = Incoming::classify(filtered.body)
            {
                body = b;
            }
            match stored.lift() {
                Lifted::Awaiting(s) => match s.on_response(body) {
                    Ok((s, resp)) => {
                        drive(
                            state,
                            &device,
                            debug,
                            opts,
                            flow::step(state, s, Some(resp)).await?,
                        )
                        .await
                    }
                    Err((finished, e)) => {
                        end_with_error(state, finished.data, &e.to_string()).await?;
                        log_exchange(state, &device, debug, false, "(204 No Content)").await;
                        Ok(no_content())
                    }
                },
                Lifted::CpeTurn(s) => {
                    end_with_error(
                        state,
                        s.store().data,
                        "response without outstanding request",
                    )
                    .await?;
                    log_exchange(state, &device, debug, false, "(204 No Content)").await;
                    Ok(no_content())
                }
            }
        }
    }
}

fn fault_response(
    version: message::CwmpVersion,
    id: Option<String>,
    code: u32,
    msg: &str,
) -> Response {
    let env = Envelope {
        version,
        header: message::Header {
            id,
            hold_requests: false,
        },
        body: Body::Fault(CwmpFault::new(code, msg)),
        warnings: vec![],
    };
    let mut r = xml_response(&env, None);
    *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    r
}

async fn drive(
    state: &AppState,
    device: &DeviceId,
    debug: bool,
    opts: WriteOptions,
    next: Next,
) -> anyhow::Result<Response> {
    match next {
        Next::Send(boxed) => {
            let (env, stored) = *boxed;
            sessions::update(&state.pool, stored.data.sid(), &stored).await?;
            let (resp, out) = xml_response_body(&env, None, opts);
            log_exchange(state, device, debug, false, &out).await;
            Ok(resp)
        }
        Next::Done => {
            log_exchange(state, device, debug, false, "(204 No Content)").await;
            Ok(no_content())
        }
    }
}

async fn load_session(
    state: &AppState,
    headers: &HeaderMap,
    client_ip: &str,
) -> anyhow::Result<Option<(SessionId, Stored<Data>)>> {
    let loaded = match session_cookie(headers) {
        Some(sid) => sessions::load::<Stored<Data>>(&state.pool, sid).await?,
        None => sessions::load_by_ip::<Stored<Data>>(&state.pool, client_ip).await?,
    };
    Ok(loaded.map(|l| (l.id, l.state)))
}

async fn on_empty(
    state: &AppState,
    headers: &HeaderMap,
    client_ip: &str,
) -> anyhow::Result<Response> {
    let Some((_, stored)) = load_session(state, headers, client_ip).await? else {
        return Ok(no_content());
    };
    let device = stored.data.device_id.clone();
    let debug = stored.data.debug;
    let opts = WriteOptions {
        next_level_numeric: stored.data.next_level_numeric,
    };
    log_exchange(state, &device, debug, true, "(empty POST)").await;
    match stored.lift() {
        Lifted::CpeTurn(s) => {
            drive(
                state,
                &device,
                debug,
                opts,
                flow::step(state, s.on_empty(), None).await?,
            )
            .await
        }
        Lifted::Awaiting(s) => {
            end_with_error(
                state,
                s.store().data,
                "empty POST while a response was outstanding",
            )
            .await?;
            log_exchange(state, &device, debug, false, "(204 No Content)").await;
            Ok(no_content())
        }
    }
}

/// Ends a session after a protocol error, still recording what happened.
async fn end_with_error(state: &AppState, data: Data, error: &str) -> anyhow::Result<()> {
    tracing::warn!(device = %data.device_id, error, "CWMP protocol error");
    if let Some(p) = crate::provisioning::prepare(state, &data.device_id).await? {
        let sid = data.sid();
        let mut f = data.finish;
        f.error = Some(error.to_owned());
        f.outcome = "error".into();
        f.rpcs = data.rpcs;
        crate::provisioning::finalize(state, &p, &data.facts, Some(sid), f, "cwmp").await?;
    }
    Ok(())
}

async fn record_cpe_request(
    state: &AppState,
    data: &mut Data,
    req: &session::CpeRequest,
) -> anyhow::Result<()> {
    let tc = |ck: &Option<CommandKey>, code: u32, msg: &str| DeviceEvent::TransferComplete {
        command_key: ck.clone(),
        fault: (code != 0).then(|| DeviceFault {
            code,
            message: msg.to_owned(),
        }),
    };
    match req {
        session::CpeRequest::TransferComplete(t) => {
            data.facts
                .events
                .push(tc(&t.command_key, t.fault.code, &t.fault.string));
            if let Some(ck) = &t.command_key {
                let meta = serde_json::json!({
                    "transfer_complete": {
                        "start_time": t.start_time,
                        "complete_time": t.complete_time,
                        "fault_code": t.fault.code,
                        "fault_string": t.fault.string,
                    }
                });
                let err = (t.fault.code != 0).then(|| {
                    format!(
                        "TransferComplete fault {}: {}",
                        t.fault.code, t.fault.string
                    )
                });
                ferroacs_storage::commands::finish_by_command_key(
                    &state.pool,
                    &data.device_id,
                    ck.as_str(),
                    Some(&meta),
                    err.as_deref(),
                )
                .await?;
            }
        }
        session::CpeRequest::AutonomousTransferComplete(t) => {
            data.facts
                .event_codes
                .push(format!("ATC {}", t.transfer_url));
        }
        session::CpeRequest::DuStateChangeComplete(d) => {
            data.facts.events.push(DeviceEvent::Other {
                code: "DUStateChangeComplete".into(),
            });
            data.facts
                .event_codes
                .push("11 DU STATE CHANGE COMPLETE".into());
            if let Some(ck) = &d.command_key {
                let faults: Vec<String> = d
                    .results
                    .iter()
                    .filter(|r| r.fault.code != 0)
                    .map(|r| format!("{} ({}): {}", r.uuid, r.fault.code, r.fault.string))
                    .collect();
                let err = (!faults.is_empty()).then(|| faults.join("; "));
                let meta = serde_json::json!({ "results": d.results });
                ferroacs_storage::commands::finish_by_command_key(
                    &state.pool,
                    &data.device_id,
                    ck.as_str(),
                    Some(&meta),
                    err.as_deref(),
                )
                .await?;
            }
        }
        session::CpeRequest::GetRpcMethods => {}
    }
    Ok(())
}

/// Returns a challenge response if the request is not authenticated.
pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
) -> anyhow::Result<Option<Response>> {
    let cfg = &state.config.cwmp;
    if cfg.auth == AuthMode::None {
        return Ok(None);
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let key = state.config.secret_key.as_bytes();
    let challenge = |stale: bool| {
        let v = match cfg.auth {
            AuthMode::Digest => {
                let mut c = auth::digest_challenge(&cfg.realm, key, now);
                if stale {
                    c.push_str(", stale=true");
                }
                c
            }
            AuthMode::Basic | AuthMode::None => auth::basic_challenge(&cfg.realm),
        };
        let mut r = StatusCode::UNAUTHORIZED.into_response();
        if let Ok(v) = HeaderValue::from_str(&v) {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
        }
        r
    };
    let Some(creds) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(auth::parse_authorization)
    else {
        return Ok(Some(challenge(false)));
    };
    if cfg.auth == AuthMode::Digest && matches!(creds, auth::Credentials::Basic { .. }) {
        return Ok(Some(challenge(false)));
    }
    let user = creds.username();
    let secret = match (&cfg.username, &cfg.password) {
        (Some(u), Some(p)) if u == user => Some(auth::Secret::Password(p.clone())),
        _ => devices::credentials_by_username(&state.pool, user)
            .await?
            .map(auth::Secret::Ha1),
    };
    let Some(secret) = secret else {
        return Ok(Some(challenge(false)));
    };
    match auth::verify(&creds, &secret, &cfg.realm, method, key, now) {
        auth::Verdict::Ok => Ok(None),
        auth::Verdict::Stale => Ok(Some(challenge(true))),
        auth::Verdict::Denied => Ok(Some(challenge(false))),
    }
}

fn root_of(inform: &Inform) -> DataModelRoot {
    inform
        .parameters
        .iter()
        .find_map(|p| DataModelRoot::of(&p.path))
        .unwrap_or(DataModelRoot::InternetGatewayDevice)
}

fn facts_from_inform(inform: &Inform, client_ip: &str) -> SessionFacts {
    let mut events = Vec::new();
    let mut codes = Vec::new();
    for e in &inform.events {
        codes.push(e.code.as_wire().to_owned());
        events.push(match &e.code {
            EventCode::Bootstrap => DeviceEvent::Bootstrap,
            EventCode::Boot => DeviceEvent::Boot,
            EventCode::Periodic => DeviceEvent::Periodic,
            EventCode::Scheduled | EventCode::MScheduleInform => DeviceEvent::Scheduled,
            EventCode::ValueChange => DeviceEvent::ValueChange,
            EventCode::ConnectionRequest => DeviceEvent::ConnectionRequest,
            EventCode::MReboot => DeviceEvent::RebootCompleted {
                command_key: e.command_key.clone(),
            },
            EventCode::Kicked
            | EventCode::TransferComplete
            | EventCode::DiagnosticsComplete
            | EventCode::RequestDownload
            | EventCode::AutonomousTransferComplete
            | EventCode::DuStateChangeComplete
            | EventCode::AutonomousDuStateChangeComplete
            | EventCode::Wakeup
            | EventCode::MDownload
            | EventCode::MScheduleDownload
            | EventCode::MUpload
            | EventCode::MChangeDuState
            | EventCode::Other(_) => DeviceEvent::Other {
                code: e.code.as_wire().to_owned(),
            },
        });
    }
    let val = |suffix: &str| {
        inform
            .value(suffix)
            .map(|p| p.value.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    SessionFacts {
        started_at: OffsetDateTime::now_utc(),
        root: root_of(inform),
        events,
        event_codes: codes,
        reported_key: val("ManagementServer.ParameterKey")
            .and_then(|k| ParameterKey::try_from(k).ok()),
        reported: Reported {
            ip: Some(client_ip.to_owned()),
            software_version: val("DeviceInfo.SoftwareVersion")
                .and_then(|v| SoftwareVersion::try_from(v).ok()),
            hardware_version: val("DeviceInfo.HardwareVersion"),
            connection_request_url: val("ManagementServer.ConnectionRequestURL"),
            udp_connection_request_address: val("ManagementServer.UDPConnectionRequestAddress"),
        },
    }
}

async fn register(state: &AppState, id: &DeviceId, inform: &Inform) -> anyhow::Result<bool> {
    let hw = inform
        .value("DeviceInfo.HardwareVersion")
        .map(|v| v.value.trim().to_owned())
        .filter(|v| !v.is_empty());
    crate::provisioning::register(
        state,
        &crate::provisioning::Registrant {
            device_id: id.clone(),
            protocol: Protocol::Cwmp,
            manufacturer: inform.device_id.manufacturer.clone(),
            oui: Some(inform.device_id.oui.clone()),
            product_class: inform.device_id.product_class.clone(),
            serial: Some(inform.device_id.serial_number.clone()),
            hardware_version: hw,
        },
    )
    .await
}

async fn on_inform(
    state: &AppState,
    version: message::CwmpVersion,
    request_id: Option<String>,
    inform: Inform,
    client_ip: String,
    raw_body: &str,
) -> anyhow::Result<Response> {
    let id = DeviceId::from_cwmp(
        &inform.device_id.oui,
        inform.device_id.product_class.as_ref(),
        &inform.device_id.serial_number,
    );
    let mut facts = facts_from_inform(&inform, &client_ip);
    let mut bundle = devices::load_bundle(&state.pool, &id).await?;
    if bundle.is_none() && register(state, &id, &inform).await? {
        bundle = devices::load_bundle(&state.pool, &id).await?;
    }
    let debug = bundle
        .as_ref()
        .and_then(|b| b.debug_until)
        .is_some_and(|t| t > OffsetDateTime::now_utc());
    let (mut xml_char_filter, mut next_level_numeric) = (false, false);
    if let Some(b) = bundle.as_ref() {
        let ut = state
            .unit_types
            .get(&state.pool, b.unit_type_id, b.unit_type_version)
            .await?;
        let quirks = ut.quirks_for(
            facts
                .reported
                .software_version
                .as_ref()
                .or(b.software_version.as_ref()),
        );
        xml_char_filter = quirks.has(Quirk::XmlCharFilter);
        next_level_numeric = quirks.has(Quirk::NextLevel0InGpn);
        if xml_char_filter
            && has_invalid_xml_char(raw_body)
            && let Ok(filtered) = message::parse(raw_body, true)
            && let Body::Inform(clean) = filtered.body
        {
            facts = facts_from_inform(&clean, &client_ip);
        }
    }
    log_exchange(state, &id, debug, true, raw_body).await;
    let sid = SessionId::new();
    let phase = if bundle.is_some() {
        Phase::Start
    } else {
        tracing::info!(device = %id, %client_ip, "unknown device rejected (registration off)");
        Phase::Rejected
    };
    let data = Data {
        session_id: sid.0,
        device_id: id.clone(),
        facts,
        phase,
        rpcs: 0,
        queue: std::collections::VecDeque::default(),
        finish: Finish::default(),
        pending_pii: None,
        pending_key: None,
        pending_verified: false,
        job: None,
        job_ok_on_success: false,
        bundle: bundle.map(Box::new),
        debug,
        xml_char_filter,
        next_level_numeric,
        rebooting: false,
    };
    let (s, env) = session::accept_inform(version, request_id, data);
    sessions::insert(&state.pool, sid, &id, Some(&client_ip), &s.store()).await?;
    // Newest session wins (design/adr/0017-locking.md).
    sessions::supersede(&state.pool, &id, sid).await?;
    let (resp, out) = xml_response_body(&env, Some(sid), WriteOptions { next_level_numeric });
    log_exchange(state, &id, debug, false, &out).await;
    Ok(resp)
}
