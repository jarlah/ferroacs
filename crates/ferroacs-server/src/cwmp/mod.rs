//! CWMP (TR-069) HTTP endpoint.

pub mod auth;
pub mod flow;

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ferroacs_cwmp::message::{self, Body, CwmpFault, Envelope, EventCode, Inform};
use ferroacs_cwmp::session::{self, Incoming, Lifted, Stored};
use ferroacs_model::device::Protocol;
use ferroacs_model::ids::{
    CommandKey, DeviceId, ParameterKey, ProfileName, SoftwareVersion, UnitTypeName,
};
use ferroacs_model::job::{DeviceEvent, DeviceFault};
use ferroacs_model::param::DataModelRoot;
use ferroacs_storage::devices::{self, NewDevice, Reported};
use ferroacs_storage::sessions::{self, SessionId};
use ferroacs_storage::{profiles, unit_types};
use time::OffsetDateTime;

use crate::app::AppState;
use crate::config::{AuthMode, Registration};
use crate::provisioning::{Finish, SessionFacts};
use flow::{Data, Next, Phase};

const COOKIE: &str = "ferroacs_sid";

fn xml_response(env: &Envelope, sid: Option<SessionId>) -> Response {
    let body = message::write(env);
    let mut resp = (StatusCode::OK, body).into_response();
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
    resp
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
    match handle_inner(&state, peer, &headers, &body).await {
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
            on_inform(state, version, request_id, *inform, client_ip).await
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
            match stored.lift() {
                Lifted::CpeTurn(mut s) => {
                    record_cpe_request(&mut s.data, &req);
                    let (s, env) = s.on_request(&req, request_id);
                    sessions::update(&state.pool, sid, &s.store()).await?;
                    Ok(xml_response(&env, None))
                }
                Lifted::Awaiting(s) => {
                    // A CPE request while the ACS awaits a response violates §3.7.
                    end_with_error(
                        state,
                        s.store().data,
                        "CPE request while ACS awaited a response",
                    )
                    .await?;
                    Ok(no_content())
                }
            }
        }
        Ok(Incoming::Response(body)) => {
            let Some((_, stored)) = load_session(state, headers, &client_ip).await? else {
                return Ok(no_content());
            };
            match stored.lift() {
                Lifted::Awaiting(s) => match s.on_response(body) {
                    Ok((s, resp)) => drive(state, flow::step(state, s, Some(resp)).await?).await,
                    Err((finished, e)) => {
                        end_with_error(state, finished.data, &e.to_string()).await?;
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

async fn drive(state: &AppState, next: Next) -> anyhow::Result<Response> {
    match next {
        Next::Send(boxed) => {
            let (env, stored) = *boxed;
            sessions::update(&state.pool, stored.data.sid(), &stored).await?;
            Ok(xml_response(&env, None))
        }
        Next::Done => Ok(no_content()),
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
    match stored.lift() {
        Lifted::CpeTurn(s) => drive(state, flow::step(state, s.on_empty(), None).await?).await,
        Lifted::Awaiting(s) => {
            end_with_error(
                state,
                s.store().data,
                "empty POST while a response was outstanding",
            )
            .await?;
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

fn record_cpe_request(data: &mut Data, req: &session::CpeRequest) {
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
        }
        session::CpeRequest::AutonomousTransferComplete(t) => {
            data.facts
                .event_codes
                .push(format!("ATC {}", t.transfer_url));
        }
        session::CpeRequest::GetRpcMethods => {}
    }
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

/// Registers an unknown device according to [`Registration`]. Returns whether it now exists.
async fn register(state: &AppState, id: &DeviceId, inform: &Inform) -> anyhow::Result<bool> {
    let cfg = &state.config.provisioning;
    if cfg.registration == Registration::Off
        || cfg
            .discovery_blocklist
            .iter()
            .any(|b| id.as_str().contains(b.as_str()))
    {
        return Ok(false);
    }
    let pc = inform.device_id.product_class.as_ref().map_or_else(
        || inform.device_id.oui.as_str().to_owned(),
        |p| p.as_str().to_owned(),
    );
    let hw = inform
        .value("DeviceInfo.HardwareVersion")
        .map(|v| v.value.trim().to_owned())
        .filter(|v| !v.is_empty());
    let name = match (&hw, cfg.append_hw_version) {
        (Some(hw), true) => format!("{pc}-{hw}"),
        _ => pc,
    };
    let name = UnitTypeName::try_from(name)?;
    let ut = match unit_types::by_name(&state.pool, &name).await? {
        Some(ut) => ut.id,
        None if cfg.registration == Registration::Discovery => {
            match unit_types::create(
                &state.pool,
                &unit_types::NewUnitType {
                    name: name.clone(),
                    vendor: inform.device_id.manufacturer.clone(),
                    description: "created by discovery".into(),
                    protocol: Protocol::Cwmp,
                },
            )
            .await
            {
                Ok(id) => id,
                // Raced with another node.
                Err(ferroacs_storage::StorageError::Conflict(_)) => {
                    unit_types::by_name(&state.pool, &name)
                        .await?
                        .map(|u| u.id)
                        .ok_or_else(|| anyhow::anyhow!("unit type vanished"))?
                }
                Err(e) => return Err(e.into()),
            }
        }
        None => return Ok(false),
    };
    let default = ProfileName::try_from("default")?;
    let profile = match profiles::by_name(&state.pool, ut, &default).await? {
        Some(p) => p.id,
        None => match profiles::create(&state.pool, ut, &default).await {
            Ok(id) => id,
            Err(ferroacs_storage::StorageError::Conflict(_)) => {
                profiles::by_name(&state.pool, ut, &default)
                    .await?
                    .map(|p| p.id)
                    .ok_or_else(|| anyhow::anyhow!("profile vanished"))?
            }
            Err(e) => return Err(e.into()),
        },
    };
    devices::create_if_missing(
        &state.pool,
        &NewDevice {
            device_id: id.clone(),
            protocol: Protocol::Cwmp,
            unit_type_id: ut,
            profile_id: profile,
            oui: Some(inform.device_id.oui.clone()),
            product_class: inform.device_id.product_class.clone(),
            serial: Some(inform.device_id.serial_number.clone()),
            // SD-29: the ACS owns the connection-request credentials.
            cr_username: Some(inform.device_id.serial_number.as_str().to_owned()),
            cr_password: Some(uuid::Uuid::new_v4().simple().to_string()[..20].to_owned()),
        },
    )
    .await?;
    tracing::info!(device = %id, unit_type = %name, "device registered");
    Ok(true)
}

async fn on_inform(
    state: &AppState,
    version: message::CwmpVersion,
    request_id: Option<String>,
    inform: Inform,
    client_ip: String,
) -> anyhow::Result<Response> {
    let id = DeviceId::from_cwmp(
        &inform.device_id.oui,
        inform.device_id.product_class.as_ref(),
        &inform.device_id.serial_number,
    );
    let facts = facts_from_inform(&inform, &client_ip);
    let mut bundle = devices::load_bundle(&state.pool, &id).await?;
    if bundle.is_none() && register(state, &id, &inform).await? {
        bundle = devices::load_bundle(&state.pool, &id).await?;
    }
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
    };
    let (s, env) = session::accept_inform(version, request_id, data);
    sessions::insert(&state.pool, sid, &id, Some(&client_ip), &s.store()).await?;
    // Newest session wins (docs/adr/0017-locking.md).
    sessions::supersede(&state.pool, &id, sid).await?;
    Ok(xml_response(&env, Some(sid)))
}
