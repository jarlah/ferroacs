//! CWMP SOAP messages (both directions, so the simulator reuses the same codec).
//!
//! Identifiers and paths are parsed at this boundary into model newtypes. Entries a CPE sends
//! that cannot be parsed (e.g. a parameter name with spaces) are dropped and reported in
//! [`Envelope::warnings`] instead of failing the whole message.

use std::fmt;
use std::fmt::Write as _;

use ferroacs_model::ids::{CommandKey, Oui, ParameterKey, ProductClass, SerialNumber};
use ferroacs_model::param::{ObjectPath, ParamType, ParameterPath, PathRef, TypedValue};
use serde::{Deserialize, Serialize};

use crate::xml::{self, Elem, XmlError};

const SOAP_ENV: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SOAP_ENC: &str = "http://schemas.xmlsoap.org/soap/encoding/";
const XSD: &str = "http://www.w3.org/2001/XMLSchema";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const CWMP_NS_PREFIX: &str = "urn:dslforum-org:cwmp-";

/// CWMP namespace version (`urn:dslforum-org:cwmp-1-N`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum CwmpVersion {
    V1_0,
    V1_1,
    #[default]
    V1_2,
    V1_3,
    V1_4,
}

impl CwmpVersion {
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::V1_0 => "urn:dslforum-org:cwmp-1-0",
            Self::V1_1 => "urn:dslforum-org:cwmp-1-1",
            Self::V1_2 => "urn:dslforum-org:cwmp-1-2",
            Self::V1_3 => "urn:dslforum-org:cwmp-1-3",
            Self::V1_4 => "urn:dslforum-org:cwmp-1-4",
        }
    }

    pub fn from_namespace(ns: &str) -> Option<Self> {
        match ns.strip_prefix(CWMP_NS_PREFIX)? {
            "1-0" => Some(Self::V1_0),
            "1-1" => Some(Self::V1_1),
            "1-2" => Some(Self::V1_2),
            "1-3" => Some(Self::V1_3),
            "1-4" => Some(Self::V1_4),
            _ => None,
        }
    }
}

/// SOAP header fields used by CWMP (§3.5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// `cwmp:ID`, echoed in the response (SD-03).
    pub id: Option<String>,
    /// `cwmp:HoldRequests`. TR-069 §3.5 defines it ACS → CPE only ("the CPE MUST NOT send
    /// further requests"); ferroacs never sets it and ignores it on incoming messages (some test
    /// clients, e.g. FreeACS tr069tc, send it from the CPE).
    pub hold_requests: bool,
}

/// TR-069 Inform event codes (Table 7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventCode {
    Bootstrap,
    Boot,
    Periodic,
    Scheduled,
    ValueChange,
    Kicked,
    ConnectionRequest,
    TransferComplete,
    DiagnosticsComplete,
    RequestDownload,
    AutonomousTransferComplete,
    DuStateChangeComplete,
    AutonomousDuStateChangeComplete,
    Wakeup,
    MReboot,
    MScheduleInform,
    MDownload,
    MScheduleDownload,
    MUpload,
    MChangeDuState,
    /// `X <OUI> <event>` or anything else.
    Other(String),
}

impl EventCode {
    pub fn parse(s: &str) -> Self {
        let norm: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
        match norm.to_ascii_uppercase().as_str() {
            "0 BOOTSTRAP" => Self::Bootstrap,
            "1 BOOT" => Self::Boot,
            "2 PERIODIC" => Self::Periodic,
            "3 SCHEDULED" => Self::Scheduled,
            "4 VALUE CHANGE" => Self::ValueChange,
            "5 KICKED" => Self::Kicked,
            "6 CONNECTION REQUEST" => Self::ConnectionRequest,
            "7 TRANSFER COMPLETE" => Self::TransferComplete,
            "8 DIAGNOSTICS COMPLETE" => Self::DiagnosticsComplete,
            "9 REQUEST DOWNLOAD" => Self::RequestDownload,
            "10 AUTONOMOUS TRANSFER COMPLETE" => Self::AutonomousTransferComplete,
            "11 DU STATE CHANGE COMPLETE" => Self::DuStateChangeComplete,
            "12 AUTONOMOUS DU STATE CHANGE COMPLETE" => Self::AutonomousDuStateChangeComplete,
            "13 WAKEUP" => Self::Wakeup,
            "M REBOOT" => Self::MReboot,
            "M SCHEDULEINFORM" => Self::MScheduleInform,
            "M DOWNLOAD" => Self::MDownload,
            "M SCHEDULEDOWNLOAD" => Self::MScheduleDownload,
            "M UPLOAD" => Self::MUpload,
            "M CHANGEDUSTATE" => Self::MChangeDuState,
            _ => Self::Other(norm),
        }
    }

    pub fn as_wire(&self) -> &str {
        match self {
            Self::Bootstrap => "0 BOOTSTRAP",
            Self::Boot => "1 BOOT",
            Self::Periodic => "2 PERIODIC",
            Self::Scheduled => "3 SCHEDULED",
            Self::ValueChange => "4 VALUE CHANGE",
            Self::Kicked => "5 KICKED",
            Self::ConnectionRequest => "6 CONNECTION REQUEST",
            Self::TransferComplete => "7 TRANSFER COMPLETE",
            Self::DiagnosticsComplete => "8 DIAGNOSTICS COMPLETE",
            Self::RequestDownload => "9 REQUEST DOWNLOAD",
            Self::AutonomousTransferComplete => "10 AUTONOMOUS TRANSFER COMPLETE",
            Self::DuStateChangeComplete => "11 DU STATE CHANGE COMPLETE",
            Self::AutonomousDuStateChangeComplete => "12 AUTONOMOUS DU STATE CHANGE COMPLETE",
            Self::Wakeup => "13 WAKEUP",
            Self::MReboot => "M Reboot",
            Self::MScheduleInform => "M ScheduleInform",
            Self::MDownload => "M Download",
            Self::MScheduleDownload => "M ScheduleDownload",
            Self::MUpload => "M Upload",
            Self::MChangeDuState => "M ChangeDUState",
            Self::Other(s) => s,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub code: EventCode,
    pub command_key: Option<CommandKey>,
}

/// Inform `DeviceId` struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdStruct {
    pub manufacturer: String,
    pub oui: Oui,
    pub product_class: Option<ProductClass>,
    pub serial_number: SerialNumber,
}

/// A parameter value as reported by the CPE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamValue {
    pub path: ParameterPath,
    pub value: String,
    pub ty: ParamType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inform {
    pub device_id: DeviceIdStruct,
    pub events: Vec<Event>,
    pub max_envelopes: u32,
    pub current_time: String,
    pub retry_count: u32,
    pub parameters: Vec<ParamValue>,
}

impl Inform {
    pub fn has_event(&self, code: &EventCode) -> bool {
        self.events.iter().any(|e| &e.code == code)
    }

    pub fn value(&self, suffix: &str) -> Option<&ParamValue> {
        self.parameters.iter().find(|p| {
            p.path
                .as_str()
                .split_once('.')
                .is_some_and(|(_, rest)| rest == suffix)
        })
    }
}

/// `FaultStruct` in TransferComplete and friends. Code 0 = no fault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultStruct {
    pub code: u32,
    pub string: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferComplete {
    pub command_key: Option<CommandKey>,
    pub fault: FaultStruct,
    pub start_time: String,
    pub complete_time: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutonomousTransferComplete {
    pub announce_url: String,
    pub transfer_url: String,
    pub is_download: bool,
    pub file_type: String,
    pub file_size: u64,
    pub target_file_name: String,
    pub fault: FaultStruct,
    pub start_time: String,
    pub complete_time: String,
}

/// TR-069 Download FileType.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileType {
    Firmware,
    WebContent,
    VendorConfig,
    Other(String),
}

impl FileType {
    pub fn as_wire(&self) -> &str {
        match self {
            Self::Firmware => "1 Firmware Upgrade Image",
            Self::WebContent => "2 Web Content",
            Self::VendorConfig => "3 Vendor Configuration File",
            Self::Other(s) => s,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "1 Firmware Upgrade Image" => Self::Firmware,
            "2 Web Content" => Self::WebContent,
            "3 Vendor Configuration File" => Self::VendorConfig,
            other => Self::Other(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Download {
    pub command_key: CommandKey,
    pub file_type: FileType,
    pub url: String,
    pub username: String,
    pub password: String,
    pub file_size: u64,
    pub target_file_name: String,
    pub delay_seconds: u32,
    pub success_url: String,
    pub failure_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamInfo {
    pub path: PathRef,
    pub writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpvFault {
    pub name: String,
    pub code: u32,
    pub string: String,
}

/// `cwmp:Fault` detail of a SOAP fault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CwmpFault {
    pub code: u32,
    pub string: String,
    pub spv_faults: Vec<SpvFault>,
}

impl CwmpFault {
    pub fn new(code: u32, string: impl Into<String>) -> Self {
        Self {
            code,
            string: string.into(),
            spv_faults: Vec::new(),
        }
    }

    /// SOAP `faultcode` per TR-069 Tables 14 and 15: invalid-argument style faults are
    /// `Client`, everything else `Server`.
    fn soap_faultcode(&self) -> &'static str {
        match self.code {
            8003 | 9003 | 9005..=9008 => "Client",
            _ => "Server",
        }
    }
}

/// The SOAP body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Body {
    // CPE → ACS requests
    Inform(Inform),
    TransferComplete(TransferComplete),
    AutonomousTransferComplete(AutonomousTransferComplete),
    GetRpcMethods,
    // ACS → CPE responses
    InformResponse {
        max_envelopes: u32,
    },
    TransferCompleteResponse,
    AutonomousTransferCompleteResponse,
    GetRpcMethodsResponse {
        methods: Vec<String>,
    },
    // ACS → CPE requests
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
    Download(Download),
    Reboot {
        command_key: CommandKey,
    },
    FactoryReset,
    AddObject {
        object: ObjectPath,
        key: ParameterKey,
    },
    DeleteObject {
        object: ObjectPath,
        key: ParameterKey,
    },
    // CPE → ACS responses
    GetParameterValuesResponse {
        values: Vec<ParamValue>,
    },
    GetParameterNamesResponse {
        params: Vec<ParamInfo>,
    },
    SetParameterValuesResponse {
        status: u32,
    },
    DownloadResponse {
        status: u32,
        start_time: String,
        complete_time: String,
    },
    RebootResponse,
    FactoryResetResponse,
    AddObjectResponse {
        instance: u32,
        status: u32,
    },
    DeleteObjectResponse {
        status: u32,
    },
    // Either direction
    Fault(CwmpFault),
}

impl Body {
    /// The RPC element name.
    pub fn method_name(&self) -> &'static str {
        match self {
            Self::Inform(_) => "Inform",
            Self::TransferComplete(_) => "TransferComplete",
            Self::AutonomousTransferComplete(_) => "AutonomousTransferComplete",
            Self::GetRpcMethods => "GetRPCMethods",
            Self::InformResponse { .. } => "InformResponse",
            Self::TransferCompleteResponse => "TransferCompleteResponse",
            Self::AutonomousTransferCompleteResponse => "AutonomousTransferCompleteResponse",
            Self::GetRpcMethodsResponse { .. } => "GetRPCMethodsResponse",
            Self::GetParameterValues { .. } => "GetParameterValues",
            Self::GetParameterNames { .. } => "GetParameterNames",
            Self::SetParameterValues { .. } => "SetParameterValues",
            Self::Download(_) => "Download",
            Self::Reboot { .. } => "Reboot",
            Self::FactoryReset => "FactoryReset",
            Self::AddObject { .. } => "AddObject",
            Self::DeleteObject { .. } => "DeleteObject",
            Self::GetParameterValuesResponse { .. } => "GetParameterValuesResponse",
            Self::GetParameterNamesResponse { .. } => "GetParameterNamesResponse",
            Self::SetParameterValuesResponse { .. } => "SetParameterValuesResponse",
            Self::DownloadResponse { .. } => "DownloadResponse",
            Self::RebootResponse => "RebootResponse",
            Self::FactoryResetResponse => "FactoryResetResponse",
            Self::AddObjectResponse { .. } => "AddObjectResponse",
            Self::DeleteObjectResponse { .. } => "DeleteObjectResponse",
            Self::Fault(_) => "Fault",
        }
    }
}

/// A complete CWMP envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub version: CwmpVersion,
    pub header: Header,
    pub body: Body,
    /// Entries dropped during parsing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error(transparent)]
    Xml(#[from] XmlError),
    #[error("not a SOAP envelope")]
    NotEnvelope,
    #[error("SOAP body is empty")]
    EmptyBody,
    #[error("unsupported method {0}")]
    UnsupportedMethod(String),
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },
}

fn invalid(field: &'static str, reason: impl fmt::Display) -> ParseError {
    ParseError::Invalid {
        field,
        reason: reason.to_string(),
    }
}

fn num<T: std::str::FromStr + Default>(e: &Elem, name: &str) -> T {
    e.child_text(name).parse().unwrap_or_default()
}

fn bool_text(s: &str) -> bool {
    matches!(s.trim(), "1" | "true" | "TRUE" | "True")
}

fn command_key(s: &str, warnings: &mut Vec<String>) -> Option<CommandKey> {
    if s.is_empty() {
        return None;
    }
    match CommandKey::try_from(s) {
        Ok(k) => Some(k),
        Err(e) => {
            warnings.push(e.to_string());
            None
        }
    }
}

fn fault_struct(e: Option<&Elem>) -> FaultStruct {
    e.map_or(
        FaultStruct {
            code: 0,
            string: String::new(),
        },
        |f| FaultStruct {
            code: num(f, "FaultCode"),
            string: f.child_text("FaultString").to_owned(),
        },
    )
}

fn param_values(list: Option<&Elem>, warnings: &mut Vec<String>) -> Vec<ParamValue> {
    let mut out = Vec::new();
    for pvs in list
        .into_iter()
        .flat_map(|l| l.children_named("ParameterValueStruct"))
    {
        let name = pvs.child_text("Name");
        match ParameterPath::try_from(name) {
            Ok(path) => {
                let value = pvs.child("Value");
                out.push(ParamValue {
                    path,
                    value: value.map(|v| v.text.clone()).unwrap_or_default(),
                    ty: value
                        .and_then(|v| v.attr("type"))
                        .map_or(ParamType::String, ParamType::from_wire),
                });
            }
            Err(e) => warnings.push(e.to_string()),
        }
    }
    out
}

/// Parses an envelope. `xml_char_filter` applies the quirk of the same name.
pub fn parse(input: &str, xml_char_filter: bool) -> Result<Envelope, ParseError> {
    let filtered;
    let input = if xml_char_filter {
        filtered = xml::filter_invalid_chars(input);
        filtered.as_str()
    } else {
        input
    };
    let root = xml::parse(input)?;
    if root.name != "Envelope" || root.ns.as_deref().is_some_and(|n| n != SOAP_ENV) {
        return Err(ParseError::NotEnvelope);
    }
    let mut header = Header::default();
    if let Some(h) = root.child("Header") {
        header.id = h.child("ID").map(|e| e.text.trim().to_owned());
        header.hold_requests = h.child("HoldRequests").is_some_and(|e| bool_text(&e.text));
    }
    let body_el = root.child("Body").ok_or(ParseError::EmptyBody)?;
    let rpc = body_el.children.first().ok_or(ParseError::EmptyBody)?;
    let version = rpc
        .ns
        .as_deref()
        .and_then(CwmpVersion::from_namespace)
        .or_else(|| {
            // SOAP faults are in the envelope namespace; the version is on the detail.
            rpc.child("detail")
                .and_then(|d| d.child("Fault"))
                .and_then(|f| f.ns.as_deref())
                .and_then(CwmpVersion::from_namespace)
        })
        .unwrap_or_default();
    let mut warnings = Vec::new();
    let body = parse_body(rpc, &mut warnings)?;
    Ok(Envelope {
        version,
        header,
        body,
        warnings,
    })
}

#[allow(clippy::too_many_lines)]
fn parse_body(rpc: &Elem, w: &mut Vec<String>) -> Result<Body, ParseError> {
    Ok(match rpc.name.as_str() {
        "Inform" => {
            let d = rpc
                .child("DeviceId")
                .ok_or_else(|| invalid("DeviceId", "missing"))?;
            let oui = Oui::parse_lenient(d.child_text("OUI")).map_err(|e| invalid("OUI", e))?;
            let pc = d.child_text("ProductClass");
            let product_class = if pc.is_empty() {
                None
            } else {
                Some(ProductClass::try_from(pc).map_err(|e| invalid("ProductClass", e))?)
            };
            let serial_number = SerialNumber::try_from(d.child_text("SerialNumber"))
                .map_err(|e| invalid("SerialNumber", e))?;
            let events = rpc
                .child("Event")
                .into_iter()
                .flat_map(|e| e.children_named("EventStruct"))
                .map(|es| Event {
                    code: EventCode::parse(es.child_text("EventCode")),
                    command_key: command_key(es.child_text("CommandKey"), w),
                })
                .collect();
            Body::Inform(Inform {
                device_id: DeviceIdStruct {
                    manufacturer: d.child_text("Manufacturer").to_owned(),
                    oui,
                    product_class,
                    serial_number,
                },
                events,
                max_envelopes: num(rpc, "MaxEnvelopes"),
                current_time: rpc.child_text("CurrentTime").to_owned(),
                retry_count: num(rpc, "RetryCount"),
                parameters: param_values(rpc.child("ParameterList"), w),
            })
        }
        "TransferComplete" => Body::TransferComplete(TransferComplete {
            command_key: command_key(rpc.child_text("CommandKey"), w),
            fault: fault_struct(rpc.child("FaultStruct")),
            start_time: rpc.child_text("StartTime").to_owned(),
            complete_time: rpc.child_text("CompleteTime").to_owned(),
        }),
        "AutonomousTransferComplete" => {
            Body::AutonomousTransferComplete(AutonomousTransferComplete {
                announce_url: rpc.child_text("AnnounceURL").to_owned(),
                transfer_url: rpc.child_text("TransferURL").to_owned(),
                is_download: bool_text(rpc.child_text("IsDownload")),
                file_type: rpc.child_text("FileType").to_owned(),
                file_size: num(rpc, "FileSize"),
                target_file_name: rpc.child_text("TargetFileName").to_owned(),
                fault: fault_struct(rpc.child("FaultStruct")),
                start_time: rpc.child_text("StartTime").to_owned(),
                complete_time: rpc.child_text("CompleteTime").to_owned(),
            })
        }
        "GetRPCMethods" => Body::GetRpcMethods,
        "InformResponse" => Body::InformResponse {
            max_envelopes: num(rpc, "MaxEnvelopes"),
        },
        "TransferCompleteResponse" => Body::TransferCompleteResponse,
        "AutonomousTransferCompleteResponse" => Body::AutonomousTransferCompleteResponse,
        "GetRPCMethodsResponse" => Body::GetRpcMethodsResponse {
            methods: rpc
                .child("MethodList")
                .into_iter()
                .flat_map(|l| l.children.iter())
                .map(|s| s.text.trim().to_owned())
                .collect(),
        },
        "GetParameterValues" => Body::GetParameterValues {
            names: rpc
                .child("ParameterNames")
                .into_iter()
                .flat_map(|l| l.children.iter())
                .filter_map(|s| match PathRef::parse(s.text.trim()) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        w.push(e.to_string());
                        None
                    }
                })
                .collect(),
        },
        "GetParameterNames" => {
            let p = rpc.child_text("ParameterPath");
            Body::GetParameterNames {
                path: if p.is_empty() {
                    None
                } else {
                    Some(ObjectPath::try_from(p).map_err(|e| invalid("ParameterPath", e))?)
                },
                next_level: bool_text(rpc.child_text("NextLevel")),
            }
        }
        "SetParameterValues" => {
            let mut values = Vec::new();
            for pv in param_values(rpc.child("ParameterList"), w) {
                match TypedValue::new(pv.ty, pv.value) {
                    Ok(v) => values.push((pv.path, v)),
                    Err(e) => w.push(e.to_string()),
                }
            }
            Body::SetParameterValues {
                values,
                key: ParameterKey::try_from(rpc.child_text("ParameterKey"))
                    .map_err(|e| invalid("ParameterKey", e))?,
            }
        }
        "Download" => Body::Download(Download {
            command_key: CommandKey::try_from(rpc.child_text("CommandKey"))
                .map_err(|e| invalid("CommandKey", e))?,
            file_type: FileType::parse(rpc.child_text("FileType")),
            url: rpc.child_text("URL").to_owned(),
            username: rpc.child_text("Username").to_owned(),
            password: rpc.child_text("Password").to_owned(),
            file_size: num(rpc, "FileSize"),
            target_file_name: rpc.child_text("TargetFileName").to_owned(),
            delay_seconds: num(rpc, "DelaySeconds"),
            success_url: rpc.child_text("SuccessURL").to_owned(),
            failure_url: rpc.child_text("FailureURL").to_owned(),
        }),
        "Reboot" => Body::Reboot {
            command_key: CommandKey::try_from(rpc.child_text("CommandKey"))
                .map_err(|e| invalid("CommandKey", e))?,
        },
        "FactoryReset" => Body::FactoryReset,
        "AddObject" | "DeleteObject" => {
            let object = ObjectPath::try_from(rpc.child_text("ObjectName"))
                .map_err(|e| invalid("ObjectName", e))?;
            let key = ParameterKey::try_from(rpc.child_text("ParameterKey"))
                .map_err(|e| invalid("ParameterKey", e))?;
            if rpc.name == "AddObject" {
                Body::AddObject { object, key }
            } else {
                Body::DeleteObject { object, key }
            }
        }
        "GetParameterValuesResponse" => Body::GetParameterValuesResponse {
            values: param_values(rpc.child("ParameterList"), w),
        },
        "GetParameterNamesResponse" => Body::GetParameterNamesResponse {
            params: rpc
                .child("ParameterList")
                .into_iter()
                .flat_map(|l| l.children_named("ParameterInfoStruct"))
                .filter_map(|pi| match PathRef::parse(pi.child_text("Name")) {
                    Ok(path) => Some(ParamInfo {
                        path,
                        writable: bool_text(pi.child_text("Writable")),
                    }),
                    Err(e) => {
                        w.push(e.to_string());
                        None
                    }
                })
                .collect(),
        },
        "SetParameterValuesResponse" => Body::SetParameterValuesResponse {
            status: num(rpc, "Status"),
        },
        "DownloadResponse" => Body::DownloadResponse {
            status: num(rpc, "Status"),
            start_time: rpc.child_text("StartTime").to_owned(),
            complete_time: rpc.child_text("CompleteTime").to_owned(),
        },
        "RebootResponse" => Body::RebootResponse,
        "FactoryResetResponse" => Body::FactoryResetResponse,
        "AddObjectResponse" => Body::AddObjectResponse {
            instance: num(rpc, "InstanceNumber"),
            status: num(rpc, "Status"),
        },
        "DeleteObjectResponse" => Body::DeleteObjectResponse {
            status: num(rpc, "Status"),
        },
        "Fault" => {
            let f = rpc
                .child("detail")
                .and_then(|d| d.child("Fault"))
                .ok_or_else(|| invalid("Fault", "missing cwmp:Fault detail"))?;
            Body::Fault(CwmpFault {
                code: num(f, "FaultCode"),
                string: f.child_text("FaultString").to_owned(),
                spv_faults: f
                    .children_named("SetParameterValuesFault")
                    .map(|s| SpvFault {
                        name: s.child_text("ParameterName").to_owned(),
                        code: num(s, "FaultCode"),
                        string: s.child_text("FaultString").to_owned(),
                    })
                    .collect(),
            })
        }
        other => return Err(ParseError::UnsupportedMethod(other.to_owned())),
    })
}

// ---------------------------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------------------------

fn esc(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
}

fn el(out: &mut String, name: &str, text: &str) {
    let _ = write!(out, "<{name}>");
    esc(out, text);
    let _ = write!(out, "</{name}>");
}

fn el_num(out: &mut String, name: &str, n: impl fmt::Display) {
    let _ = write!(out, "<{name}>{n}</{name}>");
}

fn fault_struct_xml(out: &mut String, f: &FaultStruct) {
    out.push_str("<FaultStruct>");
    el_num(out, "FaultCode", f.code);
    el(out, "FaultString", &f.string);
    out.push_str("</FaultStruct>");
}

fn pvs_list<'a>(
    out: &mut String,
    items: impl ExactSizeIterator<Item = (&'a str, &'a str, ParamType)>,
) {
    let _ = write!(
        out,
        "<ParameterList soap-enc:arrayType=\"cwmp:ParameterValueStruct[{}]\">",
        items.len()
    );
    for (name, value, ty) in items {
        out.push_str("<ParameterValueStruct>");
        el(out, "Name", name);
        let _ = write!(out, "<Value xsi:type=\"xsd:{}\">", ty.xsd_name());
        esc(out, value);
        out.push_str("</Value></ParameterValueStruct>");
    }
    out.push_str("</ParameterList>");
}

fn string_array(out: &mut String, wrapper: &str, item_type: &str, items: &[&str]) {
    let _ = write!(
        out,
        "<{wrapper} soap-enc:arrayType=\"xsd:{item_type}[{}]\">",
        items.len()
    );
    for i in items {
        el(out, "string", i);
    }
    let _ = write!(out, "</{wrapper}>");
}

/// Wire-format quirks applied when serialising an ACS envelope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteOptions {
    /// Emit `<NextLevel>0</NextLevel>` / `1` instead of `false` / `true` (`next_level_0_in_gpn`).
    pub next_level_numeric: bool,
}

/// Serialises an envelope with default options.
pub fn write(env: &Envelope) -> String {
    write_with(env, WriteOptions::default())
}

/// Serialises an envelope with explicit wire options.
#[allow(clippy::too_many_lines)]
pub fn write_with(env: &Envelope, opts: WriteOptions) -> String {
    let mut o = String::with_capacity(1024);
    let _ = write!(
        o,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<soap-env:Envelope xmlns:soap-env=\"{SOAP_ENV}\" xmlns:soap-enc=\"{SOAP_ENC}\" xmlns:xsd=\"{XSD}\" xmlns:xsi=\"{XSI}\" xmlns:cwmp=\"{}\">",
        env.version.namespace()
    );
    o.push_str("<soap-env:Header>");
    if let Some(id) = &env.header.id {
        o.push_str("<cwmp:ID soap-env:mustUnderstand=\"1\">");
        esc(&mut o, id);
        o.push_str("</cwmp:ID>");
    }
    if env.header.hold_requests {
        o.push_str("<cwmp:HoldRequests soap-env:mustUnderstand=\"1\">1</cwmp:HoldRequests>");
    }
    o.push_str("</soap-env:Header><soap-env:Body>");
    let name = env.body.method_name();
    match &env.body {
        Body::Fault(f) => {
            o.push_str("<soap-env:Fault>");
            el(&mut o, "faultcode", f.soap_faultcode());
            el(&mut o, "faultstring", "CWMP fault");
            o.push_str("<detail><cwmp:Fault>");
            el_num(&mut o, "FaultCode", f.code);
            el(&mut o, "FaultString", &f.string);
            for s in &f.spv_faults {
                o.push_str("<SetParameterValuesFault>");
                el(&mut o, "ParameterName", &s.name);
                el_num(&mut o, "FaultCode", s.code);
                el(&mut o, "FaultString", &s.string);
                o.push_str("</SetParameterValuesFault>");
            }
            o.push_str("</cwmp:Fault></detail></soap-env:Fault>");
        }
        body => {
            let _ = write!(o, "<cwmp:{name}>");
            write_body(&mut o, body, opts);
            let _ = write!(o, "</cwmp:{name}>");
        }
    }
    o.push_str("</soap-env:Body></soap-env:Envelope>");
    o
}

#[allow(clippy::too_many_lines)]
fn write_body(o: &mut String, body: &Body, opts: WriteOptions) {
    match body {
        Body::Inform(i) => {
            o.push_str("<DeviceId>");
            el(o, "Manufacturer", &i.device_id.manufacturer);
            el(o, "OUI", i.device_id.oui.as_str());
            el(
                o,
                "ProductClass",
                i.device_id
                    .product_class
                    .as_ref()
                    .map_or("", ProductClass::as_str),
            );
            el(o, "SerialNumber", i.device_id.serial_number.as_str());
            o.push_str("</DeviceId>");
            let _ = write!(
                o,
                "<Event soap-enc:arrayType=\"cwmp:EventStruct[{}]\">",
                i.events.len()
            );
            for e in &i.events {
                o.push_str("<EventStruct>");
                el(o, "EventCode", e.code.as_wire());
                el(
                    o,
                    "CommandKey",
                    e.command_key.as_ref().map_or("", CommandKey::as_str),
                );
                o.push_str("</EventStruct>");
            }
            o.push_str("</Event>");
            el_num(o, "MaxEnvelopes", i.max_envelopes);
            el(o, "CurrentTime", &i.current_time);
            el_num(o, "RetryCount", i.retry_count);
            pvs_list(
                o,
                i.parameters
                    .iter()
                    .map(|p| (p.path.as_str(), p.value.as_str(), p.ty)),
            );
        }
        Body::TransferComplete(t) => {
            el(
                o,
                "CommandKey",
                t.command_key.as_ref().map_or("", CommandKey::as_str),
            );
            fault_struct_xml(o, &t.fault);
            el(o, "StartTime", &t.start_time);
            el(o, "CompleteTime", &t.complete_time);
        }
        Body::AutonomousTransferComplete(t) => {
            el(o, "AnnounceURL", &t.announce_url);
            el(o, "TransferURL", &t.transfer_url);
            el(o, "IsDownload", if t.is_download { "1" } else { "0" });
            el(o, "FileType", &t.file_type);
            el_num(o, "FileSize", t.file_size);
            el(o, "TargetFileName", &t.target_file_name);
            fault_struct_xml(o, &t.fault);
            el(o, "StartTime", &t.start_time);
            el(o, "CompleteTime", &t.complete_time);
        }
        Body::InformResponse { max_envelopes } => el_num(o, "MaxEnvelopes", max_envelopes),
        Body::GetRpcMethodsResponse { methods } => {
            let m: Vec<&str> = methods.iter().map(String::as_str).collect();
            string_array(o, "MethodList", "string", &m);
        }
        Body::GetParameterValues { names } => {
            let n: Vec<&str> = names.iter().map(PathRef::as_str).collect();
            string_array(o, "ParameterNames", "string", &n);
        }
        Body::GetParameterNames { path, next_level } => {
            el(
                o,
                "ParameterPath",
                path.as_ref().map_or("", ObjectPath::as_str),
            );
            let nl = match (*next_level, opts.next_level_numeric) {
                (true, true) => "1",
                (false, true) => "0",
                (true, false) => "true",
                (false, false) => "false",
            };
            el(o, "NextLevel", nl);
        }
        Body::SetParameterValues { values, key } => {
            pvs_list(
                o,
                values.iter().map(|(p, v)| (p.as_str(), v.value(), v.ty())),
            );
            el(o, "ParameterKey", key.as_str());
        }
        Body::Download(d) => {
            el(o, "CommandKey", d.command_key.as_str());
            el(o, "FileType", d.file_type.as_wire());
            el(o, "URL", &d.url);
            el(o, "Username", &d.username);
            el(o, "Password", &d.password);
            el_num(o, "FileSize", d.file_size);
            el(o, "TargetFileName", &d.target_file_name);
            el_num(o, "DelaySeconds", d.delay_seconds);
            el(o, "SuccessURL", &d.success_url);
            el(o, "FailureURL", &d.failure_url);
        }
        Body::Reboot { command_key } => el(o, "CommandKey", command_key.as_str()),
        Body::AddObject { object, key } | Body::DeleteObject { object, key } => {
            el(o, "ObjectName", object.as_str());
            el(o, "ParameterKey", key.as_str());
        }
        Body::GetParameterValuesResponse { values } => {
            pvs_list(
                o,
                values
                    .iter()
                    .map(|p| (p.path.as_str(), p.value.as_str(), p.ty)),
            );
        }
        Body::GetParameterNamesResponse { params } => {
            let _ = write!(
                o,
                "<ParameterList soap-enc:arrayType=\"cwmp:ParameterInfoStruct[{}]\">",
                params.len()
            );
            for p in params {
                o.push_str("<ParameterInfoStruct>");
                el(o, "Name", p.path.as_str());
                el(o, "Writable", if p.writable { "1" } else { "0" });
                o.push_str("</ParameterInfoStruct>");
            }
            o.push_str("</ParameterList>");
        }
        Body::SetParameterValuesResponse { status } | Body::DeleteObjectResponse { status } => {
            el_num(o, "Status", status);
        }
        Body::DownloadResponse {
            status,
            start_time,
            complete_time,
        } => {
            el_num(o, "Status", status);
            el(o, "StartTime", start_time);
            el(o, "CompleteTime", complete_time);
        }
        Body::AddObjectResponse { instance, status } => {
            el_num(o, "InstanceNumber", instance);
            el_num(o, "Status", status);
        }
        Body::GetRpcMethods
        | Body::TransferCompleteResponse
        | Body::AutonomousTransferCompleteResponse
        | Body::FactoryReset
        | Body::RebootResponse
        | Body::FactoryResetResponse
        | Body::Fault(_) => {}
    }
}

/// RPC methods the ACS supports (§A.4.1, SD-17).
pub const ACS_METHODS: [&str; 4] = [
    "Inform",
    "GetRPCMethods",
    "TransferComplete",
    "AutonomousTransferComplete",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_codes_roundtrip() {
        for s in ["0 BOOTSTRAP", "M Reboot", "4 VALUE CHANGE", "X 00D09E Foo"] {
            assert_eq!(EventCode::parse(s).as_wire(), s);
        }
        assert_eq!(EventCode::parse("\n   2 PERIODIC\n"), EventCode::Periodic);
    }

    #[test]
    fn escaping() {
        let env = Envelope {
            version: CwmpVersion::V1_0,
            header: Header {
                id: Some("<&>".into()),
                hold_requests: false,
            },
            body: Body::SetParameterValues {
                values: vec![(
                    ParameterPath::try_from("Device.A.B").unwrap(),
                    TypedValue::string("a<b&\"c'"),
                )],
                key: ParameterKey::try_from("k").unwrap(),
            },
            warnings: vec![],
        };
        let xml = write(&env);
        let back = parse(&xml, false).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn next_level_numeric_quirk() {
        let make = |next_level| Envelope {
            version: CwmpVersion::V1_2,
            header: Header::default(),
            body: Body::GetParameterNames {
                path: Some(ObjectPath::try_from("Device.").unwrap()),
                next_level,
            },
            warnings: vec![],
        };
        assert!(write(&make(false)).contains("<NextLevel>false</NextLevel>"));
        assert!(
            write_with(
                &make(false),
                WriteOptions {
                    next_level_numeric: true
                }
            )
            .contains("<NextLevel>0</NextLevel>")
        );
        assert!(
            write_with(
                &make(true),
                WriteOptions {
                    next_level_numeric: true
                }
            )
            .contains("<NextLevel>1</NextLevel>")
        );
    }
}
