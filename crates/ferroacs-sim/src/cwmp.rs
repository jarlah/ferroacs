//! Simulated TR-069 CPE.
//!
//! Keeps a TR-181 data model in memory, executes ACS RPCs on it and emulates the effects that
//! show up in later sessions: `M Reboot` / `1 BOOT` after Reboot, `0 BOOTSTRAP` after
//! FactoryReset, `M Download` + `7 TRANSFER COMPLETE` + TransferComplete after Download.
//! Firmware files whose content starts with `FERROACS-SIM-FW:<version>\n` change the reported
//! software version.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use ferroacs_cwmp::message::{
    self, Body, CwmpFault, CwmpVersion, DeviceIdStruct, DuOpResult, DuOperation,
    DuStateChangeComplete, Envelope, Event, EventCode, FaultStruct, Header, Inform, ParamAttribute,
    ParamInfo, ParamValue, SpvFault, TransferComplete,
};
use ferroacs_model::ids::{CommandKey, Oui, ParameterKey, ProductClass, SerialNumber};
use ferroacs_model::param::{ObjectPath, ParamType, ParameterPath, PathRef};
use md5::{Digest as _, Md5};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE, WWW_AUTHENTICATE};

/// One parameter of the simulated data model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimParam {
    pub value: String,
    pub ty: ParamType,
    pub writable: bool,
    /// Password-like: GPV returns "" (TR-069 A.3.2.2).
    pub hidden: bool,
}

/// Effects to report in the next session.
#[derive(Debug, Clone, Default)]
struct Pending {
    boot: bool,
    bootstrap: bool,
    reboot_key: Option<CommandKey>,
    transfer: Option<(CommandKey, u32)>,
    du_complete: Option<DuStateChangeComplete>,
    new_sw: Option<String>,
}

/// Simulator knobs.
#[derive(Debug, Clone)]
pub struct CpeConfig {
    pub acs_url: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub oui: Oui,
    pub product_class: Option<ProductClass>,
    pub serial: SerialNumber,
    pub software_version: String,
    pub version: CwmpVersion,
    /// Extra filler parameters to make the tree realistic in size.
    pub extra_params: usize,
    /// Fail downloads with this fault code (0 = succeed).
    pub download_fault: u32,
    /// Status returned in `SetParameterValuesResponse` (0 = applied, 1 = applied after reboot).
    pub spv_status: u32,
    /// When true, `Download` holds its `TransferComplete` until cleared (for testing SD-19 / J-17).
    pub defer_transfer_complete: bool,
    /// When true, `SetParameterValues` does not update `ParameterKey` (for testing `Quirk::ParameterKey`).
    pub ignore_parameter_key: bool,
}

impl CpeConfig {
    pub fn new(acs_url: impl Into<String>, serial: &str) -> anyhow::Result<Self> {
        Ok(Self {
            acs_url: acs_url.into(),
            username: None,
            password: None,
            oui: Oui::try_from("00D09E")?,
            product_class: Some(ProductClass::try_from("SimGW")?),
            serial: SerialNumber::try_from(serial)?,
            software_version: "1.0.0".into(),
            version: CwmpVersion::V1_4,
            extra_params: 0,
            download_fault: 0,
            spv_status: 0,
            defer_transfer_complete: false,
            ignore_parameter_key: false,
        })
    }
}

/// Statistics of one session.
#[derive(Debug, Clone, Default)]
pub struct SessionStats {
    pub http_requests: u32,
    pub rpcs: Vec<&'static str>,
    pub duration: Duration,
    pub latencies: Vec<Duration>,
}

pub struct Cpe {
    pub cfg: CpeConfig,
    pub params: BTreeMap<ParameterPath, SimParam>,
    /// FileType of the most recent `Download` RPC received.
    pub last_download_file_type: Option<ferroacs_cwmp::message::FileType>,
    /// Most recent `ScheduleInform` received `(delay_seconds, command_key)`.
    pub last_schedule_inform: Option<(u32, CommandKey)>,
    /// Per-path `(notification, access_list)` for `GetParameterAttributes` / `SetParameterAttributes`.
    pub attrs: BTreeMap<String, (u8, Vec<String>)>,
    /// Dynamic object prefixes created via `AddObject`.
    created_objects: BTreeSet<String>,
    initial: BTreeMap<ParameterPath, SimParam>,
    pending: Pending,
    http: reqwest::Client,
    next_id: u64,
    nc: u32,
    challenge: Option<String>,
    cr_creds: Option<crate::cr::SharedCreds>,
}

fn p(s: &str) -> anyhow::Result<ParameterPath> {
    Ok(ParameterPath::try_from(s)?)
}

impl Cpe {
    pub fn new(cfg: CpeConfig, http: reqwest::Client) -> anyhow::Result<Self> {
        let mut params = BTreeMap::new();
        let mut put =
            |path: &str, v: &str, ty: ParamType, w: bool, hidden: bool| -> anyhow::Result<()> {
                params.insert(
                    p(path)?,
                    SimParam {
                        value: v.into(),
                        ty,
                        writable: w,
                        hidden,
                    },
                );
                Ok(())
            };
        let s = ParamType::String;
        put(
            "Device.DeviceInfo.Manufacturer",
            "ferroacs-sim",
            s,
            false,
            false,
        )?;
        put(
            "Device.DeviceInfo.ManufacturerOUI",
            cfg.oui.as_str(),
            s,
            false,
            false,
        )?;
        put("Device.DeviceInfo.ModelName", "SimGW-1", s, false, false)?;
        put(
            "Device.DeviceInfo.ProductClass",
            cfg.product_class.as_ref().map_or("", ProductClass::as_str),
            s,
            false,
            false,
        )?;
        put(
            "Device.DeviceInfo.SerialNumber",
            cfg.serial.as_str(),
            s,
            false,
            false,
        )?;
        put(
            "Device.DeviceInfo.SoftwareVersion",
            &cfg.software_version,
            s,
            false,
            false,
        )?;
        put("Device.DeviceInfo.HardwareVersion", "HW1", s, false, false)?;
        put(
            "Device.DeviceInfo.UpTime",
            "100",
            ParamType::UnsignedInt,
            false,
            false,
        )?;
        put("Device.ManagementServer.URL", &cfg.acs_url, s, true, false)?;
        put(
            "Device.ManagementServer.PeriodicInformEnable",
            "true",
            ParamType::Boolean,
            true,
            false,
        )?;
        put(
            "Device.ManagementServer.PeriodicInformInterval",
            "3600",
            ParamType::UnsignedInt,
            true,
            false,
        )?;
        put("Device.ManagementServer.ParameterKey", "", s, false, false)?;
        put(
            "Device.ManagementServer.ConnectionRequestURL",
            &format!("http://127.0.0.1:7547/{}", cfg.serial),
            s,
            false,
            false,
        )?;
        put(
            "Device.ManagementServer.ConnectionRequestUsername",
            "cr",
            s,
            true,
            false,
        )?;
        put(
            "Device.ManagementServer.ConnectionRequestPassword",
            "",
            s,
            true,
            true,
        )?;
        put(
            "Device.ManagementServer.UDPConnectionRequestAddress",
            "",
            s,
            false,
            false,
        )?;
        put("Device.WiFi.SSID.1.SSID", "factory", s, true, false)?;
        put(
            "Device.WiFi.SSID.1.Enable",
            "true",
            ParamType::Boolean,
            true,
            false,
        )?;
        put(
            "Device.WiFi.AccessPoint.1.Security.KeyPassphrase",
            "factory-key",
            s,
            true,
            true,
        )?;
        put("Device.Time.NTPServer1", "pool.ntp.org", s, true, false)?;
        for i in 0..cfg.extra_params {
            put(
                &format!("Device.X_SIM.Filler.{}.Value", i + 1),
                "0",
                ParamType::UnsignedInt,
                true,
                false,
            )?;
        }
        Ok(Self {
            initial: params.clone(),
            params,
            last_download_file_type: None,
            last_schedule_inform: None,
            attrs: BTreeMap::new(),
            created_objects: BTreeSet::new(),
            cfg,
            pending: Pending {
                bootstrap: true,
                boot: true,
                ..Pending::default()
            },
            http,
            next_id: 1,
            nc: 0,
            challenge: None,
            cr_creds: None,
        })
    }

    /// Restores compact state (load generator): the ParameterKey and whether the device has
    /// already booted once (then the next session is a periodic one).
    pub fn restore(&mut self, parameter_key: &str, booted: bool) {
        self.set("Device.ManagementServer.ParameterKey", parameter_key);
        if booted {
            self.pending = Pending::default();
        }
    }

    /// Points the CPE's connection-request addresses at a listener and keeps the listener's
    /// credentials in sync with the data model after every session.
    pub fn attach(&mut self, l: &crate::cr::CrListener) {
        self.set(
            "Device.ManagementServer.ConnectionRequestURL",
            &format!("http://{}/cr", l.http_addr),
        );
        self.set(
            "Device.ManagementServer.UDPConnectionRequestAddress",
            &l.udp_addr.to_string(),
        );
        self.cr_creds = Some(std::sync::Arc::clone(&l.creds));
        self.sync_creds();
    }

    fn sync_creds(&self) {
        if let Some(c) = &self.cr_creds {
            let u = self
                .value("Device.ManagementServer.ConnectionRequestUsername")
                .unwrap_or("")
                .to_owned();
            let p = self
                .value("Device.ManagementServer.ConnectionRequestPassword")
                .unwrap_or("")
                .to_owned();
            *c.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = (u, p);
        }
    }

    pub fn set_value(&mut self, path: &str, v: &str) {
        self.set(path, v);
    }

    pub fn value(&self, path: &str) -> Option<&str> {
        ParameterPath::try_from(path)
            .ok()
            .and_then(|k| self.params.get(&k))
            .map(|p| p.value.as_str())
    }

    fn set(&mut self, path: &str, v: &str) {
        if let Ok(k) = ParameterPath::try_from(path)
            && let Some(e) = self.params.get_mut(&k)
        {
            v.clone_into(&mut e.value);
        }
    }

    pub fn parameter_key(&self) -> &str {
        self.value("Device.ManagementServer.ParameterKey")
            .unwrap_or("")
    }

    fn envelope(&mut self, body: Body, id: Option<String>) -> Envelope {
        let id = id.unwrap_or_else(|| {
            self.next_id += 1;
            format!("sim-{}", self.next_id)
        });
        Envelope {
            version: self.cfg.version,
            header: Header {
                id: Some(id),
                hold_requests: false,
            },
            body,
            warnings: vec![],
        }
    }

    fn inform(&mut self, extra: &[EventCode]) -> anyhow::Result<Envelope> {
        let mut events = Vec::new();
        if !self.cfg.defer_transfer_complete
            && let Some(v) = self.pending.new_sw.take()
        {
            self.set("Device.DeviceInfo.SoftwareVersion", &v);
        }
        if self.pending.bootstrap {
            events.push(Event {
                code: EventCode::Bootstrap,
                command_key: None,
            });
        }
        if self.pending.boot && !self.cfg.defer_transfer_complete {
            events.push(Event {
                code: EventCode::Boot,
                command_key: None,
            });
        }
        if let Some(k) = &self.pending.reboot_key {
            events.push(Event {
                code: EventCode::MReboot,
                command_key: Some(k.clone()),
            });
        }
        if !self.cfg.defer_transfer_complete
            && let Some((k, _)) = &self.pending.transfer
        {
            events.push(Event {
                code: EventCode::TransferComplete,
                command_key: None,
            });
            events.push(Event {
                code: EventCode::MDownload,
                command_key: Some(k.clone()),
            });
        }
        for e in extra {
            events.push(Event {
                code: e.clone(),
                command_key: None,
            });
        }
        if events.is_empty() {
            events.push(Event {
                code: EventCode::Periodic,
                command_key: None,
            });
        }
        let mut parameters = Vec::new();
        for name in [
            "Device.DeviceInfo.HardwareVersion",
            "Device.DeviceInfo.SoftwareVersion",
            "Device.DeviceInfo.ProvisioningCode",
            "Device.ManagementServer.ParameterKey",
            "Device.ManagementServer.ConnectionRequestURL",
            "Device.ManagementServer.UDPConnectionRequestAddress",
        ] {
            let path = p(name)?;
            if let Some(e) = self.params.get(&path) {
                parameters.push(ParamValue {
                    path,
                    value: e.value.clone(),
                    ty: e.ty,
                });
            }
        }
        let body = Body::Inform(Inform {
            device_id: DeviceIdStruct {
                manufacturer: "ferroacs-sim".into(),
                oui: self.cfg.oui.clone(),
                product_class: self.cfg.product_class.clone(),
                serial_number: self.cfg.serial.clone(),
            },
            events,
            max_envelopes: 1,
            current_time: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            retry_count: 0,
            parameters,
        });
        Ok(self.envelope(body, None))
    }

    fn authorization(&mut self, uri: &str) -> Option<String> {
        let ch = self.challenge.as_ref()?;
        let user = self.cfg.username.as_deref()?;
        let pass = self.cfg.password.as_deref().unwrap_or("");
        self.nc += 1;
        if ch.trim_start().to_ascii_lowercase().starts_with("basic") {
            use base64_lite::encode;
            return Some(format!(
                "Basic {}",
                encode(format!("{user}:{pass}").as_bytes())
            ));
        }
        digest_header(
            ch,
            user,
            pass,
            "POST",
            uri,
            &format!("{:016x}", rand::random::<u64>()),
            self.nc,
        )
    }

    /// Posts one message and returns the ACS reply (None on 204 / empty).
    async fn post(
        &mut self,
        cookie: &mut Option<String>,
        body: Option<String>,
        stats: &mut SessionStats,
    ) -> anyhow::Result<Option<Envelope>> {
        let uri = reqwest::Url::parse(&self.cfg.acs_url)?.path().to_owned();
        for attempt in 0..2 {
            let mut req = self
                .http
                .post(&self.cfg.acs_url)
                .header(CONTENT_TYPE, "text/xml; charset=utf-8")
                .body(body.clone().unwrap_or_default());
            if let Some(c) = cookie.as_ref() {
                req = req.header(COOKIE, c);
            }
            if let Some(a) = self.authorization(&uri) {
                req = req.header(AUTHORIZATION, a);
            }
            let t0 = Instant::now();
            let resp = req.send().await.context("POST to ACS")?;
            stats.latencies.push(t0.elapsed());
            stats.http_requests += 1;
            if let Some(c) = resp.headers().get(SET_COOKIE).and_then(|v| v.to_str().ok()) {
                *cookie = c.split(';').next().map(str::to_owned);
            }
            let status = resp.status();
            if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                self.challenge = resp
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                if self.cfg.username.is_none() {
                    bail!("ACS requires authentication but the CPE has no credentials");
                }
                continue;
            }
            if status == reqwest::StatusCode::NO_CONTENT {
                return Ok(None);
            }
            if !status.is_success() {
                bail!(
                    "ACS replied {status}: {}",
                    resp.text().await.unwrap_or_default()
                );
            }
            let text = resp.text().await?;
            if text.trim().is_empty() {
                return Ok(None);
            }
            return Ok(Some(message::parse(&text, false)?));
        }
        bail!("authentication failed")
    }

    /// Runs one complete session. `extra` adds event codes (e.g. `6 CONNECTION REQUEST`).
    pub async fn session(&mut self, extra: &[EventCode]) -> anyhow::Result<SessionStats> {
        let start = Instant::now();
        let mut stats = SessionStats::default();
        let mut cookie = None;
        let inform = self.inform(extra)?;
        let reply = self
            .post(&mut cookie, Some(message::write(&inform)), &mut stats)
            .await?;
        match reply.map(|e| e.body) {
            Some(Body::InformResponse { .. }) => {}
            other => bail!("expected InformResponse, got {other:?}"),
        }
        let pending = if self.cfg.defer_transfer_complete {
            let mut p = std::mem::take(&mut self.pending);
            self.pending.transfer = p.transfer.take();
            self.pending.boot = p.boot;
            self.pending.new_sw = p.new_sw.take();
            p
        } else {
            std::mem::take(&mut self.pending)
        };
        // CPE requests: TransferComplete for a finished download.
        if let Some((ck, fault)) = pending.transfer {
            let tc = self.envelope(
                Body::TransferComplete(TransferComplete {
                    command_key: Some(ck),
                    fault: FaultStruct {
                        code: fault,
                        string: if fault == 0 {
                            String::new()
                        } else {
                            "Download failed".into()
                        },
                    },
                    start_time: "0001-01-01T00:00:00Z".into(),
                    complete_time: "0001-01-01T00:00:00Z".into(),
                }),
                None,
            );
            match self
                .post(&mut cookie, Some(message::write(&tc)), &mut stats)
                .await?
                .map(|e| e.body)
            {
                Some(Body::TransferCompleteResponse) => {}
                other => bail!("expected TransferCompleteResponse, got {other:?}"),
            }
        }
        if let Some(du) = pending.du_complete {
            let env = self.envelope(Body::DuStateChangeComplete(du), None);
            match self
                .post(&mut cookie, Some(message::write(&env)), &mut stats)
                .await?
                .map(|e| e.body)
            {
                Some(Body::DuStateChangeCompleteResponse) => {}
                other => bail!("expected DUStateChangeCompleteResponse, got {other:?}"),
            }
        }
        // Empty POST: hand the turn to the ACS, then serve its requests.
        let mut reply = self.post(&mut cookie, None, &mut stats).await?;
        let mut guard = 0;
        while let Some(env) = reply {
            guard += 1;
            if guard > 200 {
                bail!("ACS sent more than 200 requests in one session");
            }
            stats.rpcs.push(env.body.method_name());
            let id = env.header.id.clone();
            let body = self.execute(env.body).await;
            let out = self.envelope(body, id);
            reply = self
                .post(&mut cookie, Some(message::write(&out)), &mut stats)
                .await?;
        }
        stats.duration = start.elapsed();
        self.sync_creds();
        Ok(stats)
    }

    #[allow(clippy::too_many_lines)]
    async fn execute(&mut self, req: Body) -> Body {
        match req {
            Body::GetParameterValues { names } => {
                let mut values = Vec::new();
                for n in names {
                    match &n {
                        PathRef::Parameter(path) => match self.params.get(path) {
                            Some(e) => values.push(pv(path, e)),
                            None => return fault(9005, &format!("Invalid parameter name {path}")),
                        },
                        PathRef::Object(obj) => {
                            let mut any = false;
                            for (path, e) in &self.params {
                                if path.is_under(obj) {
                                    any = true;
                                    values.push(pv(path, e));
                                }
                            }
                            if !any {
                                return fault(9005, &format!("Invalid parameter name {obj}"));
                            }
                        }
                    }
                }
                Body::GetParameterValuesResponse { values }
            }
            Body::GetParameterNames { path, next_level } => {
                let obj = path.unwrap_or_else(|| {
                    ObjectPath::root_of(ferroacs_model::param::DataModelRoot::Device)
                });
                let mut objs = BTreeSet::new();
                let mut params = Vec::new();
                for (p, e) in &self.params {
                    if !p.is_under(&obj) {
                        continue;
                    }
                    let rest = p.as_str().strip_prefix(obj.as_str()).unwrap_or("");
                    if let Some((first, _)) = rest.split_once('.') {
                        let child = format!("{}{first}.", obj.as_str());
                        objs.insert(child);
                        if !next_level {
                            objs.insert(p.parent().as_str().to_owned());
                            params.push(ParamInfo {
                                path: PathRef::Parameter(p.clone()),
                                writable: e.writable,
                            });
                        }
                    } else {
                        params.push(ParamInfo {
                            path: PathRef::Parameter(p.clone()),
                            writable: e.writable,
                        });
                    }
                }
                for o in objs {
                    if let Ok(op) = ObjectPath::try_from(o.as_str()) {
                        params.push(ParamInfo {
                            path: PathRef::Object(op),
                            writable: true,
                        });
                    }
                }
                Body::GetParameterNamesResponse { params }
            }
            Body::SetParameterValues { values, key } => {
                let mut faults = Vec::new();
                for (path, v) in &values {
                    match self.params.get(path) {
                        None if self
                            .created_objects
                            .iter()
                            .any(|o| path.as_str().starts_with(o)) => {}
                        None => faults.push(SpvFault {
                            name: path.to_string(),
                            code: 9005,
                            string: "Invalid parameter name".into(),
                        }),
                        Some(e) if !e.writable => faults.push(SpvFault {
                            name: path.to_string(),
                            code: 9008,
                            string: "Attempt to set a non-writable parameter".into(),
                        }),
                        Some(e) if !e.ty.accepts(v.value()) => faults.push(SpvFault {
                            name: path.to_string(),
                            code: 9007,
                            string: "Invalid parameter value".into(),
                        }),
                        Some(_) => {}
                    }
                }
                if !faults.is_empty() {
                    // SPV is atomic: nothing applied.
                    return Body::Fault(CwmpFault {
                        code: 9003,
                        string: "Invalid arguments".into(),
                        spv_faults: faults,
                    });
                }
                for (path, v) in values {
                    if let Some(e) = self.params.get_mut(&path) {
                        v.value().clone_into(&mut e.value);
                    } else {
                        self.params.insert(
                            path,
                            SimParam {
                                value: v.value().to_owned(),
                                ty: v.ty(),
                                writable: true,
                                hidden: false,
                            },
                        );
                    }
                }
                if !self.cfg.ignore_parameter_key {
                    self.set("Device.ManagementServer.ParameterKey", key.as_str());
                }
                Body::SetParameterValuesResponse {
                    status: self.cfg.spv_status,
                }
            }
            Body::GetParameterAttributes { names } => {
                let mut attrs = Vec::new();
                for n in names {
                    match n {
                        PathRef::Parameter(p) => {
                            let (notif, acl) = self
                                .attrs
                                .get(p.as_str())
                                .cloned()
                                .unwrap_or((0, vec!["Subscriber".into()]));
                            attrs.push(ParamAttribute {
                                name: PathRef::Parameter(p),
                                notification: notif,
                                access_list: acl,
                            });
                        }
                        PathRef::Object(obj) => {
                            for p in self.params.keys().filter(|p| p.is_under(&obj)) {
                                let (notif, acl) = self
                                    .attrs
                                    .get(p.as_str())
                                    .cloned()
                                    .unwrap_or((0, vec!["Subscriber".into()]));
                                attrs.push(ParamAttribute {
                                    name: PathRef::Parameter(p.clone()),
                                    notification: notif,
                                    access_list: acl,
                                });
                            }
                        }
                    }
                }
                Body::GetParameterAttributesResponse { attrs }
            }
            Body::SetParameterAttributes { attrs } => {
                for a in attrs {
                    let targets: Vec<String> = match &a.name {
                        PathRef::Parameter(p) => vec![p.as_str().to_owned()],
                        PathRef::Object(obj) => self
                            .params
                            .keys()
                            .filter(|p| p.is_under(obj))
                            .map(|p| p.as_str().to_owned())
                            .collect(),
                    };
                    for t in targets {
                        let entry = self
                            .attrs
                            .entry(t)
                            .or_insert_with(|| (0, vec!["Subscriber".into()]));
                        if a.notification_change {
                            entry.0 = a.notification;
                        }
                        if a.access_list_change {
                            entry.1.clone_from(&a.access_list);
                        }
                    }
                }
                Body::SetParameterAttributesResponse
            }
            Body::AddObject { object, key } => {
                let base = object.as_str();
                let instance = (1u32..10_000)
                    .find(|i| {
                        let prefix = format!("{base}{i}.");
                        !self.created_objects.contains(&prefix)
                            && !self.params.keys().any(|k| k.as_str().starts_with(&prefix))
                    })
                    .unwrap_or(10_000);
                let prefix = format!("{base}{instance}.");
                self.created_objects.insert(prefix.clone());
                if let Ok(en) = ParameterPath::try_from(format!("{prefix}Enable").as_str()) {
                    self.params.insert(
                        en,
                        SimParam {
                            value: "false".into(),
                            ty: ParamType::Boolean,
                            writable: true,
                            hidden: false,
                        },
                    );
                }
                if !self.cfg.ignore_parameter_key && !key.as_str().is_empty() {
                    self.set("Device.ManagementServer.ParameterKey", key.as_str());
                }
                Body::AddObjectResponse {
                    instance,
                    status: 0,
                }
            }
            Body::DeleteObject { object, key } => {
                let prefix = object.as_str().to_owned();
                let before = self.params.len();
                self.params.retain(|k, _| !k.as_str().starts_with(&prefix));
                let had_obj = self.created_objects.remove(&prefix);
                if self.params.len() == before && !had_obj {
                    return fault(9005, &format!("Invalid object {prefix}"));
                }
                if !self.cfg.ignore_parameter_key && !key.as_str().is_empty() {
                    self.set("Device.ManagementServer.ParameterKey", key.as_str());
                }
                Body::DeleteObjectResponse { status: 0 }
            }
            Body::Upload(u) => {
                let payload = format!(
                    "FERROACS-SIM-UPLOAD\nserial={}\nfile_type={}\n",
                    self.cfg.serial, u.file_type
                );
                let mut req = self
                    .http
                    .put(&u.url)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(payload);
                if !u.username.is_empty() {
                    req = req.basic_auth(&u.username, Some(&u.password));
                }
                let fault_code = match req.send().await {
                    Ok(r) if r.status().is_success() => 0,
                    _ => 9011,
                };
                self.pending.transfer = Some((u.command_key, fault_code));
                Body::UploadResponse {
                    status: 1,
                    start_time: "2026-01-01T00:00:00Z".into(),
                    complete_time: "2026-01-01T00:00:01Z".into(),
                }
            }
            Body::ScheduleInform {
                delay_seconds,
                command_key,
            } => {
                self.last_schedule_inform = Some((delay_seconds, command_key));
                Body::ScheduleInformResponse
            }
            Body::ChangeDuState {
                operations,
                command_key,
            } => {
                let results = operations
                    .into_iter()
                    .enumerate()
                    .map(|(i, op)| {
                        let (uuid, version, state) = match op {
                            DuOperation::Install { uuid, .. } => (
                                if uuid.is_empty() {
                                    format!("du-{}", i + 1)
                                } else {
                                    uuid
                                },
                                "1.0.0".into(),
                                "Installed".into(),
                            ),
                            DuOperation::Update { uuid, version, .. } => (
                                uuid,
                                if version.is_empty() {
                                    "2.0.0".into()
                                } else {
                                    version
                                },
                                "Installed".into(),
                            ),
                            DuOperation::Uninstall { uuid, version, .. } => {
                                (uuid, version, "Uninstalled".into())
                            }
                        };
                        DuOpResult {
                            uuid,
                            deployment_unit_ref: format!(
                                "Device.SoftwareModules.DeploymentUnit.{}.",
                                i + 1
                            ),
                            version,
                            current_state: state,
                            resolved: true,
                            execution_unit_ref_list: format!(
                                "Device.SoftwareModules.ExecutionUnit.{}.",
                                i + 1
                            ),
                            start_time: "2026-01-01T00:00:00Z".into(),
                            complete_time: "2026-01-01T00:00:01Z".into(),
                            fault: FaultStruct {
                                code: 0,
                                string: String::new(),
                            },
                        }
                    })
                    .collect();
                self.pending.du_complete = Some(DuStateChangeComplete {
                    results,
                    command_key: Some(command_key),
                });
                Body::ChangeDuStateResponse
            }
            Body::Download(d) => {
                self.last_download_file_type = Some(d.file_type.clone());
                let fault_code = match self.fetch(&d.url, &d.username, &d.password).await {
                    Ok(content) => {
                        if usize::try_from(d.file_size).is_ok_and(|s| s != 0 && s != content.len())
                        {
                            9010
                        } else if self.cfg.download_fault != 0 {
                            self.cfg.download_fault
                        } else {
                            if let Some(v) = firmware_version(&content) {
                                self.pending.new_sw = Some(v);
                            }
                            0
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "sim download failed");
                        9010
                    }
                };
                self.pending.transfer = Some((d.command_key, fault_code));
                self.pending.boot = true;
                Body::DownloadResponse {
                    status: 1,
                    start_time: "0001-01-01T00:00:00Z".into(),
                    complete_time: "0001-01-01T00:00:00Z".into(),
                }
            }
            Body::Reboot { command_key } => {
                self.pending.boot = true;
                self.pending.reboot_key = Some(command_key);
                Body::RebootResponse
            }
            Body::FactoryReset => {
                let sw = self
                    .value("Device.DeviceInfo.SoftwareVersion")
                    .unwrap_or("")
                    .to_owned();
                self.params = self.initial.clone();
                self.set("Device.DeviceInfo.SoftwareVersion", &sw);
                self.pending.bootstrap = true;
                self.pending.boot = true;
                Body::FactoryResetResponse
            }
            other => fault(
                8000,
                &format!("method not supported: {}", other.method_name()),
            ),
        }
    }

    async fn fetch(&self, url: &str, user: &str, pass: &str) -> anyhow::Result<Vec<u8>> {
        let mut req = self.http.get(url);
        if !user.is_empty() {
            req = req.basic_auth(user, Some(pass));
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            bail!("GET {url}: {}", resp.status());
        }
        Ok(resp.bytes().await?.to_vec())
    }

    /// The current ParameterKey as a typed value.
    pub fn typed_parameter_key(&self) -> Option<ParameterKey> {
        ParameterKey::try_from(self.parameter_key()).ok()
    }
}

fn pv(path: &ParameterPath, e: &SimParam) -> ParamValue {
    ParamValue {
        path: path.clone(),
        value: if e.hidden {
            String::new()
        } else {
            e.value.clone()
        },
        ty: e.ty,
    }
}

fn fault(code: u32, msg: &str) -> Body {
    Body::Fault(CwmpFault::new(code, msg))
}

fn firmware_version(content: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(content.get(..content.len().min(128))?).ok()?;
    let line = s.lines().next()?;
    line.strip_prefix("FERROACS-SIM-FW:")
        .map(|v| v.trim().to_owned())
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

fn param(rest: &str, key: &str) -> Option<String> {
    rest.split(',').find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k.trim().eq_ignore_ascii_case(key)).then(|| v.trim().trim_matches('"').to_owned())
    })
}

/// Digest `Authorization` for a challenge (qop=auth).
pub fn digest_header(
    challenge: &str,
    user: &str,
    pass: &str,
    method: &str,
    uri: &str,
    cnonce: &str,
    nc: u32,
) -> Option<String> {
    let (_, rest) = challenge.trim().split_once(' ')?;
    let realm = param(rest, "realm")?;
    let nonce = param(rest, "nonce")?;
    let h1 = md5_hex(&format!("{user}:{realm}:{pass}"));
    let h2 = md5_hex(&format!("{method}:{uri}"));
    let nc = format!("{nc:08x}");
    let resp = md5_hex(&format!("{h1}:{nonce}:{nc}:{cnonce}:auth:{h2}"));
    Some(format!(
        "Digest username=\"{user}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{resp}\", algorithm=MD5"
    ))
}

/// Minimal base64 for Basic auth (avoids a dependency).
mod base64_lite {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    pub fn encode(input: &[u8]) -> String {
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }
}
