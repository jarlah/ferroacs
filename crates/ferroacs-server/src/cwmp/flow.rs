//! CWMP provisioning flow: what the ACS sends next, given the session data and the CPE's last
//! response. All state lives in [`Data`], which is stored in `cwmp_sessions` between POSTs.

use std::collections::VecDeque;

use anyhow::Context as _;
use ferroacs_cwmp::message::{
    Download, DuOperation, Envelope, FileType, SetParamAttribute, Upload,
};
use ferroacs_cwmp::session::{AcsRequest, AcsTurn, CpeResponse, Finished, Session, Stored};
use ferroacs_model::api::{DeviceCommandKind, DuOpInput};
use ferroacs_model::device::{FileKind, ProvisioningMode};
use ferroacs_model::ids::{CommandKey, DeviceId, JobId, ParameterKey};
use ferroacs_model::job::{DeviceJobStatus, Expectation, JobKind};
use ferroacs_model::param::{ObjectPath, ParameterPath, PathRef, TypedValue};
use ferroacs_model::provision::{Action, ReadPlan};
use ferroacs_storage::commands;
use ferroacs_storage::devices::Bundle;
use ferroacs_storage::sessions::SessionId;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::AppState;
use crate::provisioning::{self, Finish, Prepared, SessionFacts};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Phase {
    /// Waiting for the CPE's empty POST.
    Start,
    /// GPV outstanding (values or READALL).
    Reading { read_all: bool },
    /// GPN outstanding (discovery).
    Discovering { root: ObjectPath },
    /// GPV of the whole tree after discovery.
    DiscoverValues,
    /// An action is outstanding.
    Executing { action: Action },
    /// An on-demand device command RPC is outstanding.
    Command {
        command_id: i64,
        kind: Box<DeviceCommandKind>,
    },
    /// Follow-up SPV for initial parameters of an `AddObject` command.
    CommandSetParams {
        command_id: i64,
        object: String,
        instance: u32,
    },
    /// Device unknown and not registered: end after InformResponse.
    Rejected,
}

/// Session data stored with the CWMP typestate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Data {
    pub session_id: uuid::Uuid,
    pub device_id: DeviceId,
    pub facts: SessionFacts,
    pub phase: Phase,
    pub rpcs: u16,
    pub queue: VecDeque<Action>,
    pub finish: Finish,
    /// Values that become effective only if the matching Set succeeds.
    pub pending_pii: Option<u32>,
    pub pending_key: Option<ferroacs_model::ids::ParameterKey>,
    pub pending_verified: bool,
    pub job: Option<(JobId, JobKind)>,
    /// The started job has nothing to verify later (parameterkey quirk): OK on success.
    pub job_ok_on_success: bool,
    /// Snapshot loaded on Inform (saves a query on the empty POST).
    pub bundle: Option<Box<Bundle>>,
    /// Per-device raw conversation log active for this session (P-21).
    #[serde(default)]
    pub debug: bool,
    /// `xml_char_filter` quirk active for this session (P-20).
    #[serde(default)]
    pub xml_char_filter: bool,
    /// `next_level_0_in_gpn` quirk active for this session (P-20).
    #[serde(default)]
    pub next_level_numeric: bool,
    /// Skip on-demand commands after sending Reboot / FactoryReset.
    #[serde(default)]
    pub rebooting: bool,
}

impl Data {
    pub fn sid(&self) -> SessionId {
        SessionId(self.session_id)
    }
}

/// What the HTTP layer must do.
pub enum Next {
    /// Send this envelope and store the session.
    Send(Box<(Envelope, Stored<Data>)>),
    /// Respond 204 and forget the session (already finalized).
    Done,
}

async fn prepared(state: &AppState, data: &mut Data) -> anyhow::Result<Option<Prepared>> {
    if let Some(b) = data.bundle.take() {
        let unit_type = state
            .unit_types
            .get(&state.pool, b.unit_type_id, b.unit_type_version)
            .await?;
        let mut p = Prepared {
            bundle: *b,
            unit_type,
            rules: None,
        };
        p.rules = state.rules.get(&p);
        return Ok(Some(p));
    }
    provisioning::prepare(state, &data.device_id).await
}

fn send(s: Session<AcsTurn, Data>, req: AcsRequest) -> Next {
    let (mut s, env) = s.send(req);
    s.data.rpcs += 1;
    Next::Send(Box::new((env, s.store())))
}

async fn finish(
    state: &AppState,
    s: Session<AcsTurn, Data>,
    p: Option<&Prepared>,
) -> anyhow::Result<Next> {
    let Finished { data } = s.finish();
    let Some(p) = p else {
        // Unknown device: just drop the session row.
        let mut tx = state.pool.begin().await?;
        ferroacs_storage::sessions::delete(&mut tx, data.sid()).await?;
        tx.commit().await?;
        return Ok(Next::Done);
    };
    let sid = data.sid();
    let mut f = data.finish;
    f.rpcs = data.rpcs;
    if f.outcome.is_empty() {
        f.outcome = "up_to_date".into();
    }
    provisioning::finalize(state, p, &data.facts, Some(sid), f, "cwmp").await?;
    Ok(Next::Done)
}

/// Starts or continues the ACS's turn.
pub async fn step(
    state: &AppState,
    mut s: Session<AcsTurn, Data>,
    resp: Option<CpeResponse>,
) -> anyhow::Result<Next> {
    if matches!(s.data.phase, Phase::Rejected) {
        return finish(state, s, None).await;
    }
    let Some(p) = prepared(state, &mut s.data).await? else {
        return finish(state, s, None).await;
    };
    let phase = std::mem::replace(&mut s.data.phase, Phase::Start);
    match (phase, resp) {
        (Phase::Start, _) => {
            let plan = provisioning::read_plan(state, &p, &s.data.facts).await?;
            match plan {
                ReadPlan::Nothing => run_decision(state, s, p).await,
                ReadPlan::Values { paths } => {
                    s.data.phase = Phase::Reading { read_all: false };
                    Ok(send(s, AcsRequest::GetParameterValues { names: paths }))
                }
                ReadPlan::ReadAll { root } => {
                    s.data.phase = Phase::Reading { read_all: true };
                    Ok(send(
                        s,
                        AcsRequest::GetParameterValues {
                            names: vec![PathRef::Object(root)],
                        },
                    ))
                }
                ReadPlan::Discover { root } => {
                    s.data.phase = Phase::Discovering { root: root.clone() };
                    Ok(send(
                        s,
                        AcsRequest::GetParameterNames {
                            path: Some(root),
                            next_level: false,
                        },
                    ))
                }
            }
        }
        (Phase::Reading { read_all }, Some(CpeResponse::GetParameterValues(values))) => {
            if read_all {
                let root = ferroacs_model::param::ObjectPath::root_of(s.data.facts.root);
                ferroacs_storage::devices::prune_objects(
                    &state.pool,
                    &s.data.device_id,
                    &[root.as_str().to_owned()],
                )
                .await?;
            }
            provisioning::merge_values(
                state,
                &s.data.device_id,
                values.into_iter().map(|v| (v.path, v.value, v.ty)),
                [],
            )
            .await?;
            if read_all {
                s.data.finish.outcome = "read".into();
                return finish(state, s, Some(&p)).await;
            }
            run_decision(state, s, p).await
        }
        (Phase::Reading { .. } | Phase::DiscoverValues, Some(CpeResponse::Fault(f))) => {
            s.data.finish.error =
                Some(format!("GetParameterValues fault {}: {}", f.code, f.string));
            run_decision(state, s, p).await
        }
        (Phase::Discovering { root }, Some(CpeResponse::GetParameterNames(names))) => {
            let writable = names.into_iter().filter_map(|i| match i.path {
                PathRef::Parameter(p) => Some((p, i.writable)),
                PathRef::Object(_) => None,
            });
            provisioning::merge_values(state, &s.data.device_id, [], writable).await?;
            s.data.phase = Phase::DiscoverValues;
            Ok(send(
                s,
                AcsRequest::GetParameterValues {
                    names: vec![PathRef::Object(root)],
                },
            ))
        }
        (Phase::Discovering { .. }, Some(CpeResponse::Fault(f))) => {
            s.data.finish.error = Some(format!("GetParameterNames fault {}: {}", f.code, f.string));
            s.data.finish.clear_discover = true;
            run_decision(state, s, p).await
        }
        (Phase::DiscoverValues, Some(CpeResponse::GetParameterValues(values))) => {
            // Writability from GPN was merged first; keep it, but drop instances no longer reported.
            let reported: std::collections::BTreeSet<_> =
                values.iter().map(|v| v.path.clone()).collect();
            let tree =
                ferroacs_storage::devices::load_params(&state.pool, &s.data.device_id).await?;
            let stale: Vec<String> = tree
                .iter()
                .map(|(p, _)| p)
                .filter(|p| !reported.contains(*p))
                .map(|p| p.as_str().to_owned())
                .collect();
            if !stale.is_empty() && stale.len() < tree.len() {
                ferroacs_storage::devices::prune_objects(&state.pool, &s.data.device_id, &stale)
                    .await?;
            }
            provisioning::merge_values(
                state,
                &s.data.device_id,
                values.into_iter().map(|v| (v.path, v.value, v.ty)),
                [],
            )
            .await?;
            s.data.finish.clear_discover = true;
            provisioning::populate_schema(state, &p).await?;
            run_decision(state, s, p).await
        }
        (Phase::Executing { action }, Some(r)) => {
            on_action_result(&mut s.data, &p, &action, r);
            next_action(state, s, &p).await
        }
        (Phase::Command { command_id, kind }, Some(r)) => {
            on_command_result(state, s, &p, command_id, *kind, r).await
        }
        (
            Phase::CommandSetParams {
                command_id,
                object,
                instance,
            },
            Some(r),
        ) => {
            let path = format!("{object}{instance}.");
            match r {
                CpeResponse::SetParameterValues { status } => {
                    commands::complete(
                        &state.pool,
                        command_id,
                        &json!({ "instance": instance, "path": path, "status": status }),
                    )
                    .await?;
                }
                CpeResponse::Fault(f) => {
                    let msg = format_fault(&f);
                    commands::fail(
                        &state.pool,
                        command_id,
                        &format!("created {path} but SetParameterValues failed: {msg}"),
                        Some(&json!({ "instance": instance, "path": path })),
                    )
                    .await?;
                }
                other => {
                    commands::fail(
                        &state.pool,
                        command_id,
                        &format!("unexpected response {other:?} after AddObject"),
                        Some(&json!({ "instance": instance, "path": path })),
                    )
                    .await?;
                }
            }
            next_command(state, s, &p).await
        }
        (phase, r) => {
            s.data.finish.error = Some(format!("unexpected response {r:?} in phase {phase:?}"));
            finish(state, s, Some(&p)).await
        }
    }
}

async fn run_decision(
    state: &AppState,
    mut s: Session<AcsTurn, Data>,
    mut p: Prepared,
) -> anyhow::Result<Next> {
    let planned = provisioning::decide(state, &mut p, &s.data.facts)
        .await
        .context("provisioning decision")?;
    let d = planned.decision;
    let data = &mut s.data;
    d.outcome.as_str().clone_into(&mut data.finish.outcome);
    if !d.notes.is_empty() && data.finish.error.is_none() {
        data.finish.error = Some(d.notes.join("; "));
    }
    data.finish.clear_pending_action |= d.clear_pending_action;
    data.finish.samples = provisioning::always_read_samples(&p, &planned.params);
    data.finish.no_job_ran = planned.job.is_none();
    if let Some(task) = &d.start_task {
        if task.job_id.is_none() {
            data.finish.device_task = Some(Some(task.clone()));
        }
        data.job_ok_on_success = task.job_id.is_some() && task.expect == Expectation::Nothing;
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
    if p.bundle.mode == ProvisioningMode::ReadAll {
        data.queue.clear();
    }
    next_action(state, s, &p).await
}

fn on_action_result(data: &mut Data, p: &Prepared, action: &Action, r: CpeResponse) {
    let fail = |data: &mut Data, msg: String| {
        tracing::warn!(device = %data.device_id, %msg, "action failed");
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
    };
    match (action, r) {
        (Action::Set { values, .. }, CpeResponse::SetParameterValues { status }) => {
            data.finish.applied_values.extend(values.iter().cloned());
            if status == 1 {
                tracing::info!(device = %data.device_id, "SPV status 1: applied after reboot (SD-08)");
                if values.iter().any(|(path, _)| {
                    p.unit_type
                        .schema
                        .get(path)
                        .is_some_and(|d| d.flags.boot_required())
                }) {
                    data.finish.schedule_reboot = true;
                }
            }
            if let Some(pii) = data.pending_pii.take() {
                data.finish.periodic_interval = Some(pii);
            }
            if let Some(k) = data.pending_key.take() {
                data.finish.applied_key = Some(k);
            }
            data.finish.verified |= data.pending_verified;
            if data.job_ok_on_success
                && let Some((id, JobKind::Config)) = data.job
            {
                data.finish
                    .job_results
                    .push((id, DeviceJobStatus::CompletedOk, None));
            }
        }
        (Action::Download { .. }, CpeResponse::Download { status }) => {
            // 0 = done, 1 = TransferComplete follows later (SD-19); either way await evidence.
            tracing::debug!(device = %data.device_id, status, "download accepted");
        }
        (Action::Reboot { .. }, CpeResponse::Reboot)
        | (Action::FactoryReset, CpeResponse::FactoryReset) => {}
        (_, CpeResponse::Fault(f)) => {
            let detail: Vec<String> = f
                .spv_faults
                .iter()
                .map(|s| format!("{} {} {}", s.name, s.code, s.string))
                .collect();
            let mut msg = format!("fault {}: {}", f.code, f.string);
            if !detail.is_empty() {
                msg = format!("{msg} [{}]", detail.join("; "));
            }
            fail(data, msg);
        }
        (a, r) => fail(data, format!("unexpected response {r:?} to {a:?}")),
    }
}

fn download_request(
    state: &AppState,
    file: &ferroacs_model::device::FileRef,
    ck: &ferroacs_model::ids::CommandKey,
) -> AcsRequest {
    let base = state.config.public_url.trim_end_matches('/');
    let (username, password) = if state.config.cwmp.file_auth {
        (
            state.config.cwmp.username.clone().unwrap_or_default(),
            state.config.cwmp.password.clone().unwrap_or_default(),
        )
    } else {
        (String::new(), String::new())
    };
    AcsRequest::Download(Download {
        command_key: ck.clone(),
        file_type: match file.kind {
            FileKind::Firmware => FileType::Firmware,
            FileKind::VendorConfig => FileType::VendorConfig,
            FileKind::Misc => FileType::Other("X 000000 Misc".into()),
        },
        url: format!("{base}/{}", file.url_path),
        username,
        password,
        file_size: file.size,
        target_file_name: file.target_name.clone().unwrap_or_default(),
        delay_seconds: 0,
        success_url: String::new(),
        failure_url: String::new(),
    })
}

async fn next_action(
    state: &AppState,
    mut s: Session<AcsTurn, Data>,
    p: &Prepared,
) -> anyhow::Result<Next> {
    let Some(action) = s.data.queue.pop_front() else {
        if s.data.rebooting {
            return finish(state, s, Some(p)).await;
        }
        return next_command(state, s, p).await;
    };
    let req = match &action {
        Action::Set { values, key } => AcsRequest::SetParameterValues {
            values: values.clone(),
            key: key.clone(),
        },
        Action::Download { file, command_key } => download_request(state, file, command_key),
        Action::Reboot { command_key } => {
            s.data.rebooting = true;
            AcsRequest::Reboot {
                command_key: command_key.clone(),
            }
        }
        Action::FactoryReset => {
            s.data.rebooting = true;
            AcsRequest::FactoryReset
        }
    };
    s.data.phase = Phase::Executing { action };
    Ok(send(s, req))
}

fn format_fault(f: &ferroacs_cwmp::message::CwmpFault) -> String {
    let detail: Vec<String> = f
        .spv_faults
        .iter()
        .map(|s| format!("{} {} {}", s.name, s.code, s.string))
        .collect();
    if detail.is_empty() {
        format!("fault {}: {}", f.code, f.string)
    } else {
        format!("fault {}: {} [{}]", f.code, f.string, detail.join("; "))
    }
}

fn build_cwmp_command(
    state: &AppState,
    cmd_id: i64,
    command_key: &str,
    upload_token: Option<&str>,
    kind: &DeviceCommandKind,
) -> Result<AcsRequest, String> {
    let ck = || CommandKey::try_from(command_key).map_err(|e| format!("invalid command_key: {e}"));
    match kind {
        DeviceCommandKind::AddObject { object, .. } => {
            let object = ObjectPath::try_from(object.as_str())
                .map_err(|e| format!("invalid object: {e}"))?;
            Ok(AcsRequest::AddObject {
                object,
                key: ParameterKey::default(),
            })
        }
        DeviceCommandKind::DeleteObject { object } => {
            let object = ObjectPath::try_from(object.as_str())
                .map_err(|e| format!("invalid object: {e}"))?;
            Ok(AcsRequest::DeleteObject {
                object,
                key: ParameterKey::default(),
            })
        }
        DeviceCommandKind::GetAttributes { names } => {
            let parsed = names
                .iter()
                .map(|n| PathRef::parse(n).map_err(|e| format!("invalid path {n}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(AcsRequest::GetParameterAttributes { names: parsed })
        }
        DeviceCommandKind::SetAttributes { attrs } => {
            let parsed = attrs
                .iter()
                .map(|a| {
                    let name = PathRef::parse(&a.name)
                        .map_err(|e| format!("invalid path {}: {e}", a.name))?;
                    Ok(SetParamAttribute {
                        name,
                        notification_change: a.notification_change,
                        notification: a.notification,
                        access_list_change: a.access_list_change,
                        access_list: a.access_list.clone(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok(AcsRequest::SetParameterAttributes { attrs: parsed })
        }
        DeviceCommandKind::Upload {
            file_type,
            delay_seconds,
        } => {
            let token = upload_token.ok_or_else(|| "missing upload token".to_owned())?;
            let base = state.config.public_url.trim_end_matches('/');
            let (username, password) = if state.config.cwmp.file_auth {
                (
                    state.config.cwmp.username.clone().unwrap_or_default(),
                    state.config.cwmp.password.clone().unwrap_or_default(),
                )
            } else {
                (String::new(), String::new())
            };
            Ok(AcsRequest::Upload(Upload {
                command_key: ck()?,
                file_type: file_type.clone(),
                url: format!("{base}/uploads/{cmd_id}/{token}"),
                username,
                password,
                delay_seconds: *delay_seconds,
            }))
        }
        DeviceCommandKind::ScheduleInform { delay_seconds } => Ok(AcsRequest::ScheduleInform {
            delay_seconds: *delay_seconds,
            command_key: ck()?,
        }),
        DeviceCommandKind::ChangeDuState { operations } => {
            let ops = operations
                .iter()
                .map(|op| match op {
                    DuOpInput::Install {
                        url,
                        uuid,
                        username,
                        password,
                        execution_env_ref,
                    } => DuOperation::Install {
                        url: url.clone(),
                        uuid: uuid.clone(),
                        username: username.clone(),
                        password: password.clone(),
                        execution_env_ref: execution_env_ref.clone(),
                    },
                    DuOpInput::Update {
                        uuid,
                        version,
                        url,
                        username,
                        password,
                    } => DuOperation::Update {
                        uuid: uuid.clone(),
                        version: version.clone(),
                        url: url.clone(),
                        username: username.clone(),
                        password: password.clone(),
                    },
                    DuOpInput::Uninstall {
                        url,
                        uuid,
                        version,
                        execution_env_ref,
                    } => DuOperation::Uninstall {
                        url: url.clone(),
                        uuid: uuid.clone(),
                        version: version.clone(),
                        execution_env_ref: execution_env_ref.clone(),
                    },
                })
                .collect();
            Ok(AcsRequest::ChangeDuState {
                operations: ops,
                command_key: ck()?,
            })
        }
        DeviceCommandKind::GetInstances {
            paths,
            first_level_only,
        } => {
            let path = match paths.first() {
                Some(p) if !p.is_empty() => Some(
                    ObjectPath::try_from(p.as_str())
                        .map_err(|e| format!("invalid object path {p}: {e}"))?,
                ),
                _ => None,
            };
            Ok(AcsRequest::GetParameterNames {
                path,
                next_level: *first_level_only,
            })
        }
        DeviceCommandKind::Operate { .. }
        | DeviceCommandKind::GetSupportedProtocol
        | DeviceCommandKind::Subscribe { .. }
        | DeviceCommandKind::Unsubscribe { .. } => {
            Err("command requires USP (TR-369), not CWMP".into())
        }
    }
}

async fn next_command(
    state: &AppState,
    mut s: Session<AcsTurn, Data>,
    p: &Prepared,
) -> anyhow::Result<Next> {
    loop {
        let Some((cmd, token)) = commands::claim_next(&state.pool, &s.data.device_id).await? else {
            return finish(state, s, Some(p)).await;
        };
        let ck = cmd
            .command_key
            .clone()
            .unwrap_or_else(|| format!("cmd-{}", cmd.id));
        match build_cwmp_command(state, cmd.id, &ck, token.as_deref(), &cmd.payload) {
            Ok(req) => {
                s.data.phase = Phase::Command {
                    command_id: cmd.id,
                    kind: Box::new(cmd.payload),
                };
                return Ok(send(s, req));
            }
            Err(err) => {
                commands::fail(&state.pool, cmd.id, &err, None).await?;
            }
        }
    }
}

async fn on_command_result(
    state: &AppState,
    mut s: Session<AcsTurn, Data>,
    p: &Prepared,
    command_id: i64,
    kind: DeviceCommandKind,
    resp: CpeResponse,
) -> anyhow::Result<Next> {
    match (kind, resp) {
        (_, CpeResponse::Fault(f)) => {
            commands::fail(&state.pool, command_id, &format_fault(&f), None).await?;
        }
        (
            DeviceCommandKind::AddObject { object, params },
            CpeResponse::AddObject { instance, status },
        ) => {
            let path = format!("{object}{instance}.");
            if params.is_empty() {
                commands::complete(
                    &state.pool,
                    command_id,
                    &json!({ "instance": instance, "path": path, "status": status }),
                )
                .await?;
            } else {
                let mut spv = Vec::with_capacity(params.len());
                for (k, v) in params {
                    let full = format!("{path}{k}");
                    match ParameterPath::try_from(full.as_str()) {
                        Ok(pp) => spv.push((pp, TypedValue::string(v))),
                        Err(e) => {
                            commands::fail(
                                &state.pool,
                                command_id,
                                &format!("created {path} but invalid param {full}: {e}"),
                                Some(&json!({ "instance": instance, "path": path })),
                            )
                            .await?;
                            return next_command(state, s, p).await;
                        }
                    }
                }
                s.data.phase = Phase::CommandSetParams {
                    command_id,
                    object,
                    instance,
                };
                return Ok(send(
                    s,
                    AcsRequest::SetParameterValues {
                        values: spv,
                        key: ParameterKey::default(),
                    },
                ));
            }
        }
        (DeviceCommandKind::DeleteObject { .. }, CpeResponse::DeleteObject { status }) => {
            commands::complete(&state.pool, command_id, &json!({ "status": status })).await?;
        }
        (DeviceCommandKind::GetAttributes { .. }, CpeResponse::GetParameterAttributes(attrs)) => {
            commands::complete(&state.pool, command_id, &json!({ "attributes": attrs })).await?;
        }
        (DeviceCommandKind::SetAttributes { .. }, CpeResponse::SetParameterAttributes)
        | (DeviceCommandKind::ScheduleInform { .. }, CpeResponse::ScheduleInform) => {
            commands::complete(&state.pool, command_id, &json!({ "ok": true })).await?;
        }
        (
            DeviceCommandKind::Upload { .. },
            CpeResponse::Upload {
                status,
                start_time,
                complete_time,
            },
        ) => {
            if status == 0 {
                commands::complete(
                    &state.pool,
                    command_id,
                    &json!({
                        "status": 0,
                        "start_time": start_time,
                        "complete_time": complete_time,
                    }),
                )
                .await?;
            }
            // status == 1: TransferComplete will finish the command later.
        }
        (DeviceCommandKind::ChangeDuState { .. }, CpeResponse::ChangeDuState) => {
            // DUStateChangeComplete will finish the command later.
        }
        (DeviceCommandKind::GetInstances { .. }, CpeResponse::GetParameterNames(params)) => {
            let instances: Vec<serde_json::Value> = params
                .into_iter()
                .filter_map(|pi| match pi.path {
                    PathRef::Object(o) => Some(json!({ "path": o.as_str(), "unique_keys": {} })),
                    PathRef::Parameter(_) => None,
                })
                .collect();
            commands::complete(
                &state.pool,
                command_id,
                &json!({ "instances": instances, "errors": [] }),
            )
            .await?;
        }
        (kind, other) => {
            commands::fail(
                &state.pool,
                command_id,
                &format!("unexpected response {other:?} for {}", kind.kind_name()),
                None,
            )
            .await?;
        }
    }
    next_command(state, s, p).await
}
