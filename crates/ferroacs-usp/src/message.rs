//! USP Msg views and builders (controller side, plus helpers the simulator uses).

use std::collections::BTreeMap;

use ferroacs_model::ids::CommandKey;
use ferroacs_model::job::{DeviceEvent, DeviceFault};
use ferroacs_model::param::{ParameterPath, TypedValue};
use prost::Message as _;
use serde::{Deserialize, Serialize};

use crate::pb::{self, body::MsgBody, header::MsgType, request::ReqType, response::RespType};

#[derive(Debug, thiserror::Error)]
pub enum MsgError {
    #[error("undecodable msg: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("msg has no header or body")]
    Incomplete,
    #[error("unexpected msg type {0}")]
    Unexpected(&'static str),
}

/// A notification from an agent, in protocol-neutral terms where possible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Notification {
    /// `Device.Boot!` (TR-181): Cause, CommandKey, FirmwareUpdated, ParameterMap.
    Boot {
        cause: String,
        command_key: Option<String>,
        firmware_updated: bool,
        params: BTreeMap<String, String>,
    },
    /// `Device.LocalAgent.Controller.{i}.Periodic!`.
    Periodic,
    ValueChange {
        path: String,
        value: String,
    },
    OperationComplete {
        obj_path: String,
        command: String,
        command_key: String,
        /// `Err((code, message))` for CommandFailure.
        result: Result<BTreeMap<String, String>, (u32, String)>,
    },
    /// TR-369 OnBoardRequest: first contact, carries the identity.
    OnBoard {
        oui: String,
        product_class: String,
        serial: String,
    },
    Other(String),
}

impl Notification {
    /// Model events for the provisioning engine (job verification, bootstrap detection).
    pub fn events(&self) -> Vec<DeviceEvent> {
        let ck = |s: &str| {
            CommandKey::try_from(s)
                .ok()
                .filter(|k| !k.as_str().is_empty())
        };
        match self {
            Self::Boot {
                cause, command_key, ..
            } => {
                let mut v = vec![DeviceEvent::Boot];
                if cause.contains("FactoryReset") {
                    v.push(DeviceEvent::Bootstrap);
                }
                if cause == "RemoteReboot" {
                    v.push(DeviceEvent::RebootCompleted {
                        command_key: command_key.as_deref().and_then(ck),
                    });
                }
                v
            }
            Self::Periodic => vec![DeviceEvent::Periodic],
            Self::ValueChange { .. } => vec![DeviceEvent::ValueChange],
            Self::OperationComplete {
                command,
                command_key,
                result,
                ..
            } => {
                let key = ck(command_key);
                if command.starts_with("Download") || command.ends_with("Download()") {
                    vec![DeviceEvent::TransferComplete {
                        command_key: key,
                        fault: result.as_ref().err().map(|(code, msg)| DeviceFault {
                            code: *code,
                            message: msg.clone(),
                        }),
                    }]
                } else if command.starts_with("Reboot") {
                    vec![DeviceEvent::RebootCompleted { command_key: key }]
                } else {
                    vec![DeviceEvent::Other {
                        code: command.clone(),
                    }]
                }
            }
            Self::OnBoard { .. } => vec![DeviceEvent::Bootstrap],
            Self::Other(s) => vec![DeviceEvent::Other { code: s.clone() }],
        }
    }
}

/// Responses the controller understands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resp {
    /// Resolved `(path, value)` pairs, plus per-requested-path errors.
    Get {
        values: Vec<(String, String)>,
        errors: Vec<(String, u32, String)>,
    },
    /// Supported parameter templates (`Device.WiFi.SSID.{i}.SSID`) and whether writable.
    GetSupportedDm {
        params: Vec<(String, bool)>,
    },
    /// Discovered object instances `(instantiated_path, unique_keys)` plus per-path errors.
    GetInstances {
        instances: Vec<(String, BTreeMap<String, String>)>,
        errors: Vec<(String, u32, String)>,
    },
    /// Comma-separated list of USP versions supported by the agent (TR-369 §7.1.5).
    GetSupportedProtocol {
        versions: String,
    },
    /// Per-object failures (empty = all set).
    Set {
        failures: Vec<(String, u32, String)>,
    },
    /// Synchronous result, or `Ok(None)` if the command runs asynchronously.
    Operate {
        result: Result<Option<BTreeMap<String, String>>, (u32, String)>,
    },
    Add {
        created: Vec<String>,
        failures: Vec<(String, u32, String)>,
    },
    /// Per-path failures (empty = all deleted).
    Delete {
        failures: Vec<(String, u32, String)>,
    },
    Other(String),
}

/// A decoded inbound message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Inbound {
    Notify {
        msg_id: String,
        subscription_id: String,
        send_resp: bool,
        notification: Notification,
    },
    Response {
        msg_id: String,
        resp: Resp,
    },
    Error {
        msg_id: String,
        code: u32,
        message: String,
        /// Per-parameter detail: `(path, code, message)`. An atomic Set (`allow_partial = false`)
        /// reports its failures here (TR-369 Set: Error with `param_errs`).
        param_errs: Vec<(String, u32, String)>,
    },
}

fn sorted(m: impl IntoIterator<Item = (String, String)>) -> BTreeMap<String, String> {
    m.into_iter().collect()
}

pub fn decode(payload: &[u8]) -> Result<Inbound, MsgError> {
    let msg = pb::Msg::decode(payload)?;
    let header = msg.header.ok_or(MsgError::Incomplete)?;
    let body = msg
        .body
        .and_then(|b| b.msg_body)
        .ok_or(MsgError::Incomplete)?;
    let msg_id = header.msg_id;
    match body {
        MsgBody::Request(r) => match r.req_type {
            Some(ReqType::Notify(n)) => Ok(Inbound::Notify {
                msg_id,
                subscription_id: n.subscription_id,
                send_resp: n.send_resp,
                notification: notification(n.notification),
            }),
            _ => Err(MsgError::Unexpected("request other than Notify")),
        },
        MsgBody::Response(r) => Ok(Inbound::Response {
            msg_id,
            resp: response(r.resp_type),
        }),
        MsgBody::Error(e) => Ok(Inbound::Error {
            msg_id,
            code: e.err_code,
            message: e.err_msg,
            param_errs: e
                .param_errs
                .into_iter()
                .map(|p| (p.param_path, p.err_code, p.err_msg))
                .collect(),
        }),
    }
}

fn notification(n: Option<pb::notify::Notification>) -> Notification {
    use pb::notify::Notification as N;
    match n {
        Some(N::Event(e)) if e.event_name == "Boot!" => {
            let p = sorted(e.params);
            let mut params = BTreeMap::new();
            // ParameterMap is a JSON object {"Device.X.Y": "value", ...} (TR-181 Boot!).
            if let Some(map) = p.get("ParameterMap") {
                params = parse_flat_json(map);
            }
            Notification::Boot {
                cause: p.get("Cause").cloned().unwrap_or_default(),
                command_key: p.get("CommandKey").cloned().filter(|k| !k.is_empty()),
                firmware_updated: p
                    .get("FirmwareUpdated")
                    .is_some_and(|v| v == "true" || v == "1"),
                params,
            }
        }
        Some(N::Event(e)) if e.event_name == "Periodic!" => Notification::Periodic,
        Some(N::Event(e)) => Notification::Other(format!("{}{}", e.obj_path, e.event_name)),
        Some(N::ValueChange(v)) => Notification::ValueChange {
            path: v.param_path,
            value: v.param_value,
        },
        Some(N::OperComplete(o)) => {
            use pb::notify::operation_complete::OperationResp as R;
            Notification::OperationComplete {
                obj_path: o.obj_path,
                command: o.command_name,
                command_key: o.command_key,
                result: match o.operation_resp {
                    Some(R::ReqOutputArgs(a)) => Ok(sorted(a.output_args)),
                    Some(R::CmdFailure(f)) => Err((f.err_code, f.err_msg)),
                    None => Ok(BTreeMap::new()),
                },
            }
        }
        Some(N::OnBoardReq(o)) => Notification::OnBoard {
            oui: o.oui,
            product_class: o.product_class,
            serial: o.serial_number,
        },
        Some(N::ObjCreation(o)) => Notification::Other(format!("ObjectCreation {}", o.obj_path)),
        Some(N::ObjDeletion(o)) => Notification::Other(format!("ObjectDeletion {}", o.obj_path)),
        None => Notification::Other(String::new()),
    }
}

/// Parses `{"k": "v", ...}` with string values (the Boot! ParameterMap). Tolerant: anything it
/// cannot read is skipped.
fn parse_flat_json(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let body = s.trim().trim_start_matches('{').trim_end_matches('}');
    let mut chars = body.chars().peekable();
    let read = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| -> Option<String> {
        while chars.peek().is_some_and(|c| *c != '"') {
            chars.next();
        }
        chars.next()?;
        let mut v = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' => v.push(chars.next()?),
                '"' => return Some(v),
                c => v.push(c),
            }
        }
        None
    };
    while let Some(k) = read(&mut chars) {
        let Some(v) = read(&mut chars) else { break };
        out.insert(k, v);
    }
    out
}

fn response(r: Option<RespType>) -> Resp {
    match r {
        Some(RespType::GetResp(g)) => {
            let mut values = Vec::new();
            let mut errors = Vec::new();
            for req in g.req_path_results {
                if req.err_code != 0 {
                    errors.push((req.requested_path, req.err_code, req.err_msg));
                    continue;
                }
                for res in req.resolved_path_results {
                    for (k, v) in res.result_params {
                        values.push((format!("{}{k}", res.resolved_path), v));
                    }
                }
            }
            values.sort();
            Resp::Get { values, errors }
        }
        Some(RespType::GetSupportedDmResp(r)) => {
            use pb::get_supported_dm_resp::ParamAccessType as A;
            let mut params = Vec::new();
            for req in r.req_obj_results {
                for obj in req.supported_objs {
                    for p in obj.supported_params {
                        let writable = p.access == A::ParamReadWrite as i32
                            || p.access == A::ParamWriteOnly as i32;
                        params.push((
                            format!("{}{}", obj.supported_obj_path, p.param_name),
                            writable,
                        ));
                    }
                }
            }
            params.sort();
            Resp::GetSupportedDm { params }
        }
        Some(RespType::GetInstancesResp(r)) => {
            let mut instances = Vec::new();
            let mut errors = Vec::new();
            for req in r.req_path_results {
                if req.err_code != 0 {
                    errors.push((req.requested_path, req.err_code, req.err_msg));
                    continue;
                }
                for inst in req.curr_insts {
                    instances.push((inst.instantiated_obj_path, sorted(inst.unique_keys)));
                }
            }
            instances.sort_by(|a, b| a.0.cmp(&b.0));
            Resp::GetInstances { instances, errors }
        }
        Some(RespType::GetSupportedProtocolResp(r)) => Resp::GetSupportedProtocol {
            versions: r.agent_supported_protocol_versions,
        },
        Some(RespType::SetResp(s)) => {
            use pb::set_resp::updated_object_result::operation_status::OperStatus;
            let mut failures = Vec::new();
            for u in s.updated_obj_results {
                if let Some(OperStatus::OperFailure(f)) = u.oper_status.and_then(|o| o.oper_status)
                {
                    // Report the per-parameter reasons when the agent gives them; they are what
                    // an operator needs ("SSID: invalid value"), the object-level code is generic.
                    let before = failures.len();
                    for inst in f.updated_inst_failures {
                        for pe in inst.param_errs {
                            failures.push((
                                format!("{}{}", inst.affected_path, pe.param),
                                pe.err_code,
                                pe.err_msg,
                            ));
                        }
                    }
                    if failures.len() == before {
                        failures.push((u.requested_path, f.err_code, f.err_msg));
                    }
                }
            }
            Resp::Set { failures }
        }
        Some(RespType::OperateResp(o)) => {
            use pb::operate_resp::operation_result::OperationResp as R;
            let result = match o
                .operation_results
                .into_iter()
                .next()
                .and_then(|r| r.operation_resp)
            {
                Some(R::ReqOutputArgs(a)) => Ok(Some(sorted(a.output_args))),
                Some(R::CmdFailure(f)) => Err((f.err_code, f.err_msg)),
                Some(R::ReqObjPath(_)) | None => Ok(None),
            };
            Resp::Operate { result }
        }
        Some(RespType::AddResp(a)) => {
            use pb::add_resp::created_object_result::operation_status::OperStatus;
            let mut created = Vec::new();
            let mut failures = Vec::new();
            for c in a.created_obj_results {
                match c.oper_status.and_then(|o| o.oper_status) {
                    Some(OperStatus::OperSuccess(s)) => created.push(s.instantiated_path),
                    Some(OperStatus::OperFailure(f)) => {
                        failures.push((c.requested_path, f.err_code, f.err_msg));
                    }
                    None => {}
                }
            }
            Resp::Add { created, failures }
        }
        Some(RespType::DeleteResp(d)) => {
            use pb::delete_resp::deleted_object_result::operation_status::OperStatus;
            let mut failures = Vec::new();
            for r in d.deleted_obj_results {
                match r.oper_status.and_then(|o| o.oper_status) {
                    Some(OperStatus::OperFailure(f)) => {
                        failures.push((r.requested_path, f.err_code, f.err_msg));
                    }
                    Some(OperStatus::OperSuccess(ok)) => {
                        failures.extend(
                            ok.unaffected_path_errs
                                .into_iter()
                                .map(|e| (e.unaffected_path, e.err_code, e.err_msg)),
                        );
                    }
                    None => {}
                }
            }
            Resp::Delete { failures }
        }
        Some(other) => Resp::Other(format!("{other:?}").chars().take(40).collect()),
        None => Resp::Other(String::new()),
    }
}

/// Requests the controller sends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    Get {
        paths: Vec<String>,
    },
    GetSupportedDm {
        paths: Vec<String>,
    },
    GetInstances {
        paths: Vec<String>,
        first_level_only: bool,
    },
    GetSupportedProtocol {
        versions: String,
    },
    Set {
        values: Vec<(ParameterPath, TypedValue)>,
    },
    Operate {
        command: String,
        command_key: String,
        args: BTreeMap<String, String>,
    },
    Add {
        obj_path: String,
        params: BTreeMap<String, String>,
    },
    Delete {
        paths: Vec<String>,
    },
}

fn msg(msg_id: &str, msg_type: MsgType, body: MsgBody) -> Vec<u8> {
    pb::Msg {
        header: Some(pb::Header {
            msg_id: msg_id.to_owned(),
            msg_type: msg_type.into(),
        }),
        body: Some(pb::Body {
            msg_body: Some(body),
        }),
    }
    .encode_to_vec()
}

fn req(msg_id: &str, t: MsgType, r: ReqType) -> Vec<u8> {
    msg(
        msg_id,
        t,
        MsgBody::Request(pb::Request { req_type: Some(r) }),
    )
}

/// Groups `(path, value)` by object for a USP Set (`allow_partial = false`: atomic, like SPV).
fn set_objects(values: &[(ParameterPath, TypedValue)]) -> Vec<pb::set::UpdateObject> {
    let mut by_obj: BTreeMap<String, Vec<pb::set::UpdateParamSetting>> = BTreeMap::new();
    for (p, v) in values {
        by_obj
            .entry(p.parent().as_str().to_owned())
            .or_default()
            .push(pb::set::UpdateParamSetting {
                param: p.name().to_owned(),
                value: v.value().to_owned(),
                required: true,
            });
    }
    by_obj
        .into_iter()
        .map(|(obj_path, param_settings)| pb::set::UpdateObject {
            obj_path,
            param_settings,
        })
        .collect()
}

pub fn encode_request(msg_id: &str, r: &Request) -> Vec<u8> {
    match r {
        Request::Get { paths } => req(
            msg_id,
            MsgType::Get,
            ReqType::Get(pb::Get {
                param_paths: paths.clone(),
                max_depth: 0,
            }),
        ),
        Request::GetSupportedDm { paths } => req(
            msg_id,
            MsgType::GetSupportedDm,
            ReqType::GetSupportedDm(pb::GetSupportedDm {
                obj_paths: paths.clone(),
                first_level_only: false,
                return_commands: true,
                return_events: true,
                return_params: true,
                return_unique_key_sets: false,
            }),
        ),
        Request::GetInstances {
            paths,
            first_level_only,
        } => req(
            msg_id,
            MsgType::GetInstances,
            ReqType::GetInstances(pb::GetInstances {
                obj_paths: paths.clone(),
                first_level_only: *first_level_only,
            }),
        ),
        Request::GetSupportedProtocol { versions } => req(
            msg_id,
            MsgType::GetSupportedProto,
            ReqType::GetSupportedProtocol(pb::GetSupportedProtocol {
                controller_supported_protocol_versions: versions.clone(),
            }),
        ),
        Request::Set { values } => req(
            msg_id,
            MsgType::Set,
            ReqType::Set(pb::Set {
                allow_partial: false,
                update_objs: set_objects(values),
            }),
        ),
        Request::Operate {
            command,
            command_key,
            args,
        } => req(
            msg_id,
            MsgType::Operate,
            ReqType::Operate(pb::Operate {
                command: command.clone(),
                command_key: command_key.clone(),
                send_resp: true,
                input_args: args.clone().into_iter().collect(),
            }),
        ),
        Request::Add { obj_path, params } => req(
            msg_id,
            MsgType::Add,
            ReqType::Add(pb::Add {
                allow_partial: false,
                create_objs: vec![pb::add::CreateObject {
                    obj_path: obj_path.clone(),
                    param_settings: params
                        .iter()
                        .map(|(k, v)| pb::add::CreateParamSetting {
                            param: k.clone(),
                            value: v.clone(),
                            required: true,
                        })
                        .collect(),
                }],
            }),
        ),
        Request::Delete { paths } => req(
            msg_id,
            MsgType::Delete,
            ReqType::Delete(pb::Delete {
                allow_partial: false,
                obj_paths: paths.clone(),
            }),
        ),
    }
}

/// NotifyResp (TR-369: required when the Notify had `send_resp = true`, SD-20).
pub fn encode_notify_resp(msg_id: &str, subscription_id: &str) -> Vec<u8> {
    msg(
        msg_id,
        MsgType::NotifyResp,
        MsgBody::Response(pb::Response {
            resp_type: Some(RespType::NotifyResp(pb::NotifyResp {
                subscription_id: subscription_id.to_owned(),
            })),
        }),
    )
}

/// Agent-side helper (simulator): a Notify with an Event.
pub fn encode_event(
    msg_id: &str,
    subscription_id: &str,
    obj_path: &str,
    event: &str,
    params: &BTreeMap<String, String>,
) -> Vec<u8> {
    req(
        msg_id,
        MsgType::Notify,
        ReqType::Notify(pb::Notify {
            subscription_id: subscription_id.to_owned(),
            send_resp: true,
            notification: Some(pb::notify::Notification::Event(pb::notify::Event {
                obj_path: obj_path.to_owned(),
                event_name: event.to_owned(),
                params: params.clone().into_iter().collect(),
            })),
        }),
    )
}

/// Agent-side helper (simulator): any Notify.
pub fn encode_notify(msg_id: &str, subscription_id: &str, n: pb::notify::Notification) -> Vec<u8> {
    req(
        msg_id,
        MsgType::Notify,
        ReqType::Notify(pb::Notify {
            subscription_id: subscription_id.to_owned(),
            send_resp: true,
            notification: Some(n),
        }),
    )
}

/// Agent-side helper (simulator): a response.
pub fn encode_response(msg_id: &str, t: MsgType, r: RespType) -> Vec<u8> {
    msg(
        msg_id,
        t,
        MsgBody::Response(pb::Response { resp_type: Some(r) }),
    )
}

/// Agent-side helper (simulator): an Error.
pub fn encode_error(msg_id: &str, code: u32, message: &str) -> Vec<u8> {
    msg(
        msg_id,
        MsgType::Error,
        MsgBody::Error(pb::Error {
            err_code: code,
            err_msg: message.to_owned(),
            param_errs: vec![],
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_event_roundtrip() {
        let mut params = BTreeMap::new();
        params.insert("Cause".into(), "RemoteReboot".into());
        params.insert("CommandKey".into(), "j3r1".into());
        params.insert("FirmwareUpdated".into(), "false".into());
        params.insert(
            "ParameterMap".into(),
            r#"{"Device.DeviceInfo.SoftwareVersion":"2.0","Device.DeviceInfo.ProductClass":"Sim"}"#
                .into(),
        );
        let bytes = encode_event("m1", "sub-boot", "Device.", "Boot!", &params);
        let Inbound::Notify {
            notification,
            send_resp,
            ..
        } = decode(&bytes).unwrap()
        else {
            panic!()
        };
        assert!(send_resp);
        let Notification::Boot { params: pm, .. } = &notification else {
            panic!()
        };
        assert_eq!(pm["Device.DeviceInfo.SoftwareVersion"], "2.0");
        let ev = notification.events();
        assert!(ev.contains(&DeviceEvent::Boot));
        assert!(
            matches!(&ev[1], DeviceEvent::RebootCompleted { command_key: Some(k) } if k.as_str() == "j3r1")
        );
    }

    #[test]
    fn set_groups_by_object() {
        let p = |s: &str| ParameterPath::try_from(s).unwrap();
        let objs = set_objects(&[
            (p("Device.WiFi.SSID.1.SSID"), TypedValue::string("a")),
            (p("Device.WiFi.SSID.1.Enable"), TypedValue::boolean(true)),
            (p("Device.Time.NTPServer1"), TypedValue::string("ntp")),
        ]);
        assert_eq!(objs.len(), 2);
        assert_eq!(objs[1].obj_path, "Device.WiFi.SSID.1.");
        assert_eq!(objs[1].param_settings.len(), 2);
    }

    #[test]
    fn get_instances_and_supported_protocol_roundtrip() {
        let req_bytes = encode_request(
            "m-inst",
            &Request::GetInstances {
                paths: vec!["Device.WiFi.SSID.".into()],
                first_level_only: true,
            },
        );
        let decoded = pb::Msg::decode(req_bytes.as_slice()).unwrap();
        assert_eq!(decoded.header.unwrap().msg_id, "m-inst");

        let mut keys = BTreeMap::new();
        keys.insert("Alias".into(), "cpe-1".into());
        let resp_bytes = encode_response(
            "m-inst",
            MsgType::GetInstancesResp,
            RespType::GetInstancesResp(pb::GetInstancesResp {
                req_path_results: vec![pb::get_instances_resp::RequestedPathResult {
                    requested_path: "Device.WiFi.SSID.".into(),
                    err_code: 0,
                    err_msg: String::new(),
                    curr_insts: vec![pb::get_instances_resp::CurrInstance {
                        instantiated_obj_path: "Device.WiFi.SSID.1.".into(),
                        unique_keys: keys.clone(),
                    }],
                }],
            }),
        );
        assert_eq!(
            decode(&resp_bytes).unwrap(),
            Inbound::Response {
                msg_id: "m-inst".into(),
                resp: Resp::GetInstances {
                    instances: vec![("Device.WiFi.SSID.1.".into(), keys)],
                    errors: vec![],
                },
            }
        );

        let proto_req = encode_request(
            "m-proto",
            &Request::GetSupportedProtocol {
                versions: "1.0,1.1,1.2,1.3,1.4,1.5".into(),
            },
        );
        let decoded = pb::Msg::decode(proto_req.as_slice()).unwrap();
        assert_eq!(decoded.header.unwrap().msg_id, "m-proto");

        let proto_resp = encode_response(
            "m-proto",
            MsgType::GetSupportedProtoResp,
            RespType::GetSupportedProtocolResp(pb::GetSupportedProtocolResp {
                agent_supported_protocol_versions: "1.0,1.1,1.2,1.3".into(),
            }),
        );
        assert_eq!(
            decode(&proto_resp).unwrap(),
            Inbound::Response {
                msg_id: "m-proto".into(),
                resp: Resp::GetSupportedProtocol {
                    versions: "1.0,1.1,1.2,1.3".into(),
                },
            }
        );
    }
}
