//! Typestate CWMP session.
//!
//! The only way to obtain a [`Session<AcsTurn, _>`] (the state in which the ACS may send an RPC)
//! is through [`Session::<CpeTurn, _>::on_empty`] or a matching
//! [`Session::<Awaiting, _>::on_response`], and the only way to obtain a `Session<CpeTurn, _>` is
//! [`accept_inform`]. So sending an RPC before the Inform has been acknowledged does not compile:
//!
//! ```compile_fail
//! use ferroacs_cwmp::session::*;
//! let s: Session<CpeTurn, ()> = todo!();
//! s.send(AcsRequest::FactoryReset); // no method `send` on Session<CpeTurn, _>
//! ```
//!
//! Between HTTP requests the session is stored as [`Stored`] (serde) in Postgres and lifted back
//! with [`Stored::lift`] on whichever node receives the next POST. `AcsTurn` cannot be stored: the
//! ACS must send a request or finish within the same HTTP exchange.

use ferroacs_model::ids::{CommandKey, ParameterKey};
use ferroacs_model::param::{ObjectPath, ParameterPath, PathRef, TypedValue};
use serde::{Deserialize, Serialize};

use crate::message::{
    ACS_METHODS, AutonomousTransferComplete, Body, CwmpFault, CwmpVersion, Download, DuOperation,
    DuStateChangeComplete, Envelope, Header, Inform, ParamAttribute, ParamInfo, ParamValue,
    SetParamAttribute, TransferComplete, Upload,
};

/// After InformResponse: the CPE may send requests or an empty POST.
#[derive(Debug)]
pub struct CpeTurn;
/// The ACS may send one request or end the session.
#[derive(Debug)]
pub struct AcsTurn;
/// An ACS request is outstanding.
#[derive(Debug)]
pub struct Awaiting {
    rpc: RpcKind,
}

/// Kinds of ACS → CPE requests, used to match responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RpcKind {
    GetParameterValues,
    GetParameterNames,
    SetParameterValues,
    GetParameterAttributes,
    SetParameterAttributes,
    Download,
    Upload,
    Reboot,
    FactoryReset,
    ScheduleInform,
    ChangeDuState,
    AddObject,
    DeleteObject,
    GetRpcMethods,
}

/// Requests the ACS may send. A strict subset of [`Body`]: an ACS cannot "send" a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcsRequest {
    GetParameterValues {
        names: Vec<PathRef>,
    },
    GetParameterNames {
        path: Option<ObjectPath>,
        next_level: bool,
    },
    SetParameterValues {
        values: Vec<(ParameterPath, TypedValue)>,
        key: ParameterKey,
    },
    GetParameterAttributes {
        names: Vec<PathRef>,
    },
    SetParameterAttributes {
        attrs: Vec<SetParamAttribute>,
    },
    Download(Download),
    Upload(Upload),
    Reboot {
        command_key: CommandKey,
    },
    FactoryReset,
    ScheduleInform {
        delay_seconds: u32,
        command_key: CommandKey,
    },
    ChangeDuState {
        operations: Vec<DuOperation>,
        command_key: CommandKey,
    },
    AddObject {
        object: ObjectPath,
        key: ParameterKey,
    },
    DeleteObject {
        object: ObjectPath,
        key: ParameterKey,
    },
    GetRpcMethods,
}

impl AcsRequest {
    pub fn kind(&self) -> RpcKind {
        match self {
            Self::GetParameterValues { .. } => RpcKind::GetParameterValues,
            Self::GetParameterNames { .. } => RpcKind::GetParameterNames,
            Self::SetParameterValues { .. } => RpcKind::SetParameterValues,
            Self::GetParameterAttributes { .. } => RpcKind::GetParameterAttributes,
            Self::SetParameterAttributes { .. } => RpcKind::SetParameterAttributes,
            Self::Download(_) => RpcKind::Download,
            Self::Upload(_) => RpcKind::Upload,
            Self::Reboot { .. } => RpcKind::Reboot,
            Self::FactoryReset => RpcKind::FactoryReset,
            Self::ScheduleInform { .. } => RpcKind::ScheduleInform,
            Self::ChangeDuState { .. } => RpcKind::ChangeDuState,
            Self::AddObject { .. } => RpcKind::AddObject,
            Self::DeleteObject { .. } => RpcKind::DeleteObject,
            Self::GetRpcMethods => RpcKind::GetRpcMethods,
        }
    }

    fn into_body(self) -> Body {
        match self {
            Self::GetParameterValues { names } => Body::GetParameterValues { names },
            Self::GetParameterNames { path, next_level } => {
                Body::GetParameterNames { path, next_level }
            }
            Self::SetParameterValues { values, key } => Body::SetParameterValues { values, key },
            Self::GetParameterAttributes { names } => Body::GetParameterAttributes { names },
            Self::SetParameterAttributes { attrs } => Body::SetParameterAttributes { attrs },
            Self::Download(d) => Body::Download(d),
            Self::Upload(u) => Body::Upload(u),
            Self::Reboot { command_key } => Body::Reboot { command_key },
            Self::FactoryReset => Body::FactoryReset,
            Self::ScheduleInform {
                delay_seconds,
                command_key,
            } => Body::ScheduleInform {
                delay_seconds,
                command_key,
            },
            Self::ChangeDuState {
                operations,
                command_key,
            } => Body::ChangeDuState {
                operations,
                command_key,
            },
            Self::AddObject { object, key } => Body::AddObject { object, key },
            Self::DeleteObject { object, key } => Body::DeleteObject { object, key },
            Self::GetRpcMethods => Body::GetRpcMethods,
        }
    }
}

/// Requests a CPE may send after Inform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpeRequest {
    TransferComplete(TransferComplete),
    AutonomousTransferComplete(AutonomousTransferComplete),
    DuStateChangeComplete(DuStateChangeComplete),
    GetRpcMethods,
}

/// Responses from the CPE, already matched against the outstanding request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpeResponse {
    GetParameterValues(Vec<ParamValue>),
    GetParameterNames(Vec<ParamInfo>),
    SetParameterValues {
        status: u32,
    },
    GetParameterAttributes(Vec<ParamAttribute>),
    SetParameterAttributes,
    Download {
        status: u32,
    },
    Upload {
        status: u32,
        start_time: String,
        complete_time: String,
    },
    Reboot,
    FactoryReset,
    ScheduleInform,
    ChangeDuState,
    AddObject {
        instance: u32,
        status: u32,
    },
    DeleteObject {
        status: u32,
    },
    GetRpcMethods(Vec<String>),
    /// The CPE answered the request with a SOAP fault.
    Fault(CwmpFault),
}

/// What a POST body classified as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    Inform(Box<Inform>),
    Request(CpeRequest),
    Response(Body),
}

impl Incoming {
    /// Classifies a parsed envelope coming from a CPE. ACS-side messages are rejected.
    pub fn classify(body: Body) -> Result<Self, ProtocolError> {
        Ok(match body {
            Body::Inform(i) => Self::Inform(Box::new(i)),
            Body::TransferComplete(t) => Self::Request(CpeRequest::TransferComplete(t)),
            Body::AutonomousTransferComplete(t) => {
                Self::Request(CpeRequest::AutonomousTransferComplete(t))
            }
            Body::DuStateChangeComplete(d) => Self::Request(CpeRequest::DuStateChangeComplete(d)),
            Body::GetRpcMethods => Self::Request(CpeRequest::GetRpcMethods),
            b @ (Body::GetParameterValuesResponse { .. }
            | Body::GetParameterNamesResponse { .. }
            | Body::SetParameterValuesResponse { .. }
            | Body::GetParameterAttributesResponse { .. }
            | Body::SetParameterAttributesResponse
            | Body::DownloadResponse { .. }
            | Body::UploadResponse { .. }
            | Body::RebootResponse
            | Body::FactoryResetResponse
            | Body::ScheduleInformResponse
            | Body::ChangeDuStateResponse
            | Body::AddObjectResponse { .. }
            | Body::DeleteObjectResponse { .. }
            | Body::GetRpcMethodsResponse { .. }
            | Body::Fault(_)) => Self::Response(b),
            b @ (Body::InformResponse { .. }
            | Body::TransferCompleteResponse
            | Body::AutonomousTransferCompleteResponse
            | Body::DuStateChangeCompleteResponse
            | Body::GetParameterValues { .. }
            | Body::GetParameterNames { .. }
            | Body::SetParameterValues { .. }
            | Body::GetParameterAttributes { .. }
            | Body::SetParameterAttributes { .. }
            | Body::Download(_)
            | Body::Upload(_)
            | Body::Reboot { .. }
            | Body::FactoryReset
            | Body::ScheduleInform { .. }
            | Body::ChangeDuState { .. }
            | Body::AddObject { .. }
            | Body::DeleteObject { .. }) => {
                return Err(ProtocolError::UnexpectedMessage(b.method_name()));
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("unexpected {0} from CPE")]
    UnexpectedMessage(&'static str),
    #[error("expected a response to {expected:?}, got {got}")]
    WrongResponse {
        expected: RpcKind,
        got: &'static str,
    },
}

/// A CWMP session in state `S`, carrying orchestrator data `D`.
#[derive(Debug)]
pub struct Session<S, D> {
    version: CwmpVersion,
    /// Monotonic counter for ACS-generated `cwmp:ID`s.
    next_id: u32,
    pub data: D,
    state: S,
}

/// Result of matching a CPE response: back to `AcsTurn`, or finished with a protocol error.
pub type ResponseResult<D> =
    Result<(Session<AcsTurn, D>, CpeResponse), (Finished<D>, ProtocolError)>;

/// A finished session (respond `204 No Content`, delete the stored row).
#[derive(Debug)]
pub struct Finished<D> {
    pub data: D,
}

impl<S, D> Session<S, D> {
    pub fn version(&self) -> CwmpVersion {
        self.version
    }

    fn envelope(&self, id: Option<String>, body: Body) -> Envelope {
        Envelope {
            version: self.version,
            header: Header {
                id,
                hold_requests: false,
            },
            body,
            warnings: Vec::new(),
        }
    }

    fn with_state<T>(self, state: T) -> Session<T, D> {
        Session {
            version: self.version,
            next_id: self.next_id,
            data: self.data,
            state,
        }
    }
}

/// Accepts an Inform and produces the InformResponse (MaxEnvelopes is always 1, SD-03).
pub fn accept_inform<D>(
    version: CwmpVersion,
    request_id: Option<String>,
    data: D,
) -> (Session<CpeTurn, D>, Envelope) {
    let s = Session {
        version,
        next_id: 1,
        data,
        state: CpeTurn,
    };
    let env = s.envelope(request_id, Body::InformResponse { max_envelopes: 1 });
    (s, env)
}

impl<D> Session<CpeTurn, D> {
    /// Answers a CPE request; the session stays in `CpeTurn`.
    pub fn on_request(self, req: &CpeRequest, request_id: Option<String>) -> (Self, Envelope) {
        let body = match req {
            CpeRequest::TransferComplete(_) => Body::TransferCompleteResponse,
            CpeRequest::AutonomousTransferComplete(_) => Body::AutonomousTransferCompleteResponse,
            CpeRequest::DuStateChangeComplete(_) => Body::DuStateChangeCompleteResponse,
            CpeRequest::GetRpcMethods => Body::GetRpcMethodsResponse {
                methods: ACS_METHODS.iter().map(|m| (*m).to_owned()).collect(),
            },
        };
        let env = self.envelope(request_id, body);
        (self, env)
    }

    /// The CPE sent an empty POST: it has no more requests.
    pub fn on_empty(self) -> Session<AcsTurn, D> {
        self.with_state(AcsTurn)
    }

    pub fn store(self) -> Stored<D> {
        Stored {
            version: self.version,
            next_id: self.next_id,
            state: StoredState::CpeTurn,
            data: self.data,
        }
    }
}

impl<D> Session<AcsTurn, D> {
    /// Sends one request.
    pub fn send(mut self, req: AcsRequest) -> (Session<Awaiting, D>, Envelope) {
        let id = format!("ferroacs-{}", self.next_id);
        self.next_id += 1;
        let rpc = req.kind();
        let env = self.envelope(Some(id), req.into_body());
        (self.with_state(Awaiting { rpc }), env)
    }

    /// Ends the session (HTTP 204, SD-01).
    pub fn finish(self) -> Finished<D> {
        Finished { data: self.data }
    }
}

impl<D> Session<Awaiting, D> {
    pub fn outstanding(&self) -> RpcKind {
        self.state.rpc
    }

    /// Matches a CPE response against the outstanding request.
    pub fn on_response(self, body: Body) -> ResponseResult<D> {
        let expected = self.state.rpc;
        let resp = match (expected, body) {
            (_, Body::Fault(f)) => CpeResponse::Fault(f),
            (RpcKind::GetParameterValues, Body::GetParameterValuesResponse { values }) => {
                CpeResponse::GetParameterValues(values)
            }
            (RpcKind::GetParameterNames, Body::GetParameterNamesResponse { params }) => {
                CpeResponse::GetParameterNames(params)
            }
            (RpcKind::SetParameterValues, Body::SetParameterValuesResponse { status }) => {
                CpeResponse::SetParameterValues { status }
            }
            (RpcKind::GetParameterAttributes, Body::GetParameterAttributesResponse { attrs }) => {
                CpeResponse::GetParameterAttributes(attrs)
            }
            (RpcKind::SetParameterAttributes, Body::SetParameterAttributesResponse) => {
                CpeResponse::SetParameterAttributes
            }
            (RpcKind::Download, Body::DownloadResponse { status, .. }) => {
                CpeResponse::Download { status }
            }
            (
                RpcKind::Upload,
                Body::UploadResponse {
                    status,
                    start_time,
                    complete_time,
                },
            ) => CpeResponse::Upload {
                status,
                start_time,
                complete_time,
            },
            (RpcKind::Reboot, Body::RebootResponse) => CpeResponse::Reboot,
            (RpcKind::FactoryReset, Body::FactoryResetResponse) => CpeResponse::FactoryReset,
            (RpcKind::ScheduleInform, Body::ScheduleInformResponse) => CpeResponse::ScheduleInform,
            (RpcKind::ChangeDuState, Body::ChangeDuStateResponse) => CpeResponse::ChangeDuState,
            (RpcKind::AddObject, Body::AddObjectResponse { instance, status }) => {
                CpeResponse::AddObject { instance, status }
            }
            (RpcKind::DeleteObject, Body::DeleteObjectResponse { status }) => {
                CpeResponse::DeleteObject { status }
            }
            (RpcKind::GetRpcMethods, Body::GetRpcMethodsResponse { methods }) => {
                CpeResponse::GetRpcMethods(methods)
            }
            (expected, other) => {
                let got = other.method_name();
                return Err((
                    Finished { data: self.data },
                    ProtocolError::WrongResponse { expected, got },
                ));
            }
        };
        Ok((self.with_state(AcsTurn), resp))
    }

    pub fn store(self) -> Stored<D> {
        Stored {
            version: self.version,
            next_id: self.next_id,
            state: StoredState::Awaiting {
                rpc: self.state.rpc,
            },
            data: self.data,
        }
    }
}

/// Serialisable session state stored between HTTP requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StoredState {
    CpeTurn,
    Awaiting { rpc: RpcKind },
}

/// A stored session (JSONB in `cwmp_sessions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored<D> {
    pub version: CwmpVersion,
    pub next_id: u32,
    pub state: StoredState,
    pub data: D,
}

/// A stored session lifted back into its typestate.
#[derive(Debug)]
pub enum Lifted<D> {
    CpeTurn(Session<CpeTurn, D>),
    Awaiting(Session<Awaiting, D>),
}

impl<D> Stored<D> {
    pub fn lift(self) -> Lifted<D> {
        match self.state {
            StoredState::CpeTurn => Lifted::CpeTurn(Session {
                version: self.version,
                next_id: self.next_id,
                data: self.data,
                state: CpeTurn,
            }),
            StoredState::Awaiting { rpc } => Lifted::Awaiting(Session {
                version: self.version,
                next_id: self.next_id,
                data: self.data,
                state: Awaiting { rpc },
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::write;

    #[test]
    fn full_flow_and_persistence() {
        let (s, env) = accept_inform(CwmpVersion::V1_0, Some("7".into()), 42u32);
        assert_eq!(env.header.id.as_deref(), Some("7"));
        assert!(write(&env).contains("<MaxEnvelopes>1</MaxEnvelopes>"));
        let stored = s.store();
        let json = serde_json::to_string(&stored).unwrap();
        let back: Stored<u32> = serde_json::from_str(&json).unwrap();
        let Lifted::CpeTurn(s) = back.lift() else {
            panic!()
        };
        let (s, resp) = s.on_request(&CpeRequest::GetRpcMethods, Some("8".into()));
        assert!(matches!(resp.body, Body::GetRpcMethodsResponse { .. }));
        let s = s.on_empty();
        let (s, req) = s.send(AcsRequest::GetRpcMethods);
        assert_eq!(req.header.id.as_deref(), Some("ferroacs-1"));
        let Lifted::Awaiting(s) = s.store().lift() else {
            panic!()
        };
        assert_eq!(s.outstanding(), RpcKind::GetRpcMethods);
        let err = s.on_response(Body::RebootResponse).unwrap_err();
        assert!(matches!(err.1, ProtocolError::WrongResponse { .. }));
    }

    #[test]
    fn faults_are_valid_responses() {
        let (s, _) = accept_inform(CwmpVersion::V1_2, None, ());
        let (s, _) = s.on_empty().send(AcsRequest::FactoryReset);
        let (s, resp) = s
            .on_response(Body::Fault(CwmpFault::new(9001, "denied")))
            .unwrap();
        assert!(matches!(resp, CpeResponse::Fault(_)));
        let _finished = s.finish();
    }

    #[test]
    fn classify_rejects_acs_messages() {
        assert!(Incoming::classify(Body::FactoryReset).is_err());
        assert!(matches!(
            Incoming::classify(Body::RebootResponse),
            Ok(Incoming::Response(_))
        ));
    }
}
