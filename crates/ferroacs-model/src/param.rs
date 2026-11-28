//! Parameter paths, types, values and the per-device parameter tree.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ids::InvalidValue;

fn valid_segment(seg: &str) -> bool {
    let mut chars = seg.chars();
    match chars.next() {
        // Instance number (TR-106 §3.6).
        Some(c) if c.is_ascii_digit() => seg.bytes().all(|b| b.is_ascii_digit()),
        // Name: letter or underscore followed by letters, digits, '_' or '-'.
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {
            chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        }
        _ => false,
    }
}

const MAX_PATH_LEN: usize = 256;

/// Full path of a leaf parameter, e.g. `Device.DeviceInfo.SoftwareVersion` (no trailing dot).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ParameterPath(String);

impl ParameterPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Root object name (`Device` or `InternetGatewayDevice`).
    pub fn root(&self) -> &str {
        self.0.split('.').next().unwrap_or_default()
    }

    /// Last segment (the parameter's own name).
    pub fn name(&self) -> &str {
        self.0.rsplit('.').next().unwrap_or_default()
    }

    /// Whether this parameter lives under `object`.
    pub fn is_under(&self, object: &ObjectPath) -> bool {
        self.0.starts_with(object.as_str())
    }

    /// The object path that contains this parameter.
    pub fn parent(&self) -> ObjectPath {
        let idx = self.0.rfind('.').unwrap_or(0);
        ObjectPath(self.0[..=idx].to_owned())
    }
}

impl TryFrom<String> for ParameterPath {
    type Error = InvalidValue;
    fn try_from(s: String) -> Result<Self, InvalidValue> {
        if s.is_empty() || s.len() > MAX_PATH_LEN {
            return Err(InvalidValue::new("parameter path", "bad length", s));
        }
        if s.ends_with('.') {
            return Err(InvalidValue::new(
                "parameter path",
                "ends with '.', which denotes an object path",
                s,
            ));
        }
        if !s.split('.').all(valid_segment) {
            return Err(InvalidValue::new("parameter path", "invalid segment", s));
        }
        if s.split('.').count() < 2 {
            return Err(InvalidValue::new(
                "parameter path",
                "must have a root object",
                s,
            ));
        }
        Ok(Self(s))
    }
}

impl TryFrom<&str> for ParameterPath {
    type Error = InvalidValue;
    fn try_from(s: &str) -> Result<Self, InvalidValue> {
        Self::try_from(s.to_owned())
    }
}

impl FromStr for ParameterPath {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        Self::try_from(s)
    }
}

impl From<ParameterPath> for String {
    fn from(p: ParameterPath) -> String {
        p.0
    }
}

impl fmt::Display for ParameterPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Path of an object (partial path), always ending in `.`, e.g. `Device.WiFi.SSID.1.`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ObjectPath(String);

impl ObjectPath {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `Device.` or `InternetGatewayDevice.`.
    pub fn root_of(root: DataModelRoot) -> Self {
        Self(format!("{}.", root.as_str()))
    }
}

impl TryFrom<String> for ObjectPath {
    type Error = InvalidValue;
    fn try_from(s: String) -> Result<Self, InvalidValue> {
        if s.len() > MAX_PATH_LEN {
            return Err(InvalidValue::new("object path", "too long", s));
        }
        let Some(body) = s.strip_suffix('.') else {
            return Err(InvalidValue::new("object path", "must end with '.'", s));
        };
        if body.is_empty() || !body.split('.').all(valid_segment) {
            return Err(InvalidValue::new("object path", "invalid segment", s));
        }
        Ok(Self(s))
    }
}

impl TryFrom<&str> for ObjectPath {
    type Error = InvalidValue;
    fn try_from(s: &str) -> Result<Self, InvalidValue> {
        Self::try_from(s.to_owned())
    }
}

impl From<ObjectPath> for String {
    fn from(p: ObjectPath) -> String {
        p.0
    }
}

impl fmt::Display for ObjectPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Either a leaf parameter or an object (subtree) path; used in Get requests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PathRef {
    Parameter(ParameterPath),
    Object(ObjectPath),
}

impl PathRef {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Parameter(p) => p.as_str(),
            Self::Object(o) => o.as_str(),
        }
    }

    pub fn parse(s: &str) -> Result<Self, InvalidValue> {
        if s.ends_with('.') {
            ObjectPath::try_from(s).map(Self::Object)
        } else {
            ParameterPath::try_from(s).map(Self::Parameter)
        }
    }
}

/// Which TR-181 / TR-098 root the device uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DataModelRoot {
    /// TR-181 `Device.` (Device:2) — always used by USP agents.
    Device,
    /// TR-098 `InternetGatewayDevice.`.
    InternetGatewayDevice,
}

impl DataModelRoot {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "Device",
            Self::InternetGatewayDevice => "InternetGatewayDevice",
        }
    }

    pub fn of(path: &ParameterPath) -> Option<Self> {
        match path.root() {
            "Device" => Some(Self::Device),
            "InternetGatewayDevice" => Some(Self::InternetGatewayDevice),
            _ => None,
        }
    }

    /// Path of `ManagementServer.PeriodicInformInterval` under this root.
    pub fn periodic_inform_interval(self) -> ParameterPath {
        ParameterPath(format!(
            "{}.ManagementServer.PeriodicInformInterval",
            self.as_str()
        ))
    }

    /// Path of `ManagementServer.PeriodicInformEnable` under this root.
    pub fn periodic_inform_enable(self) -> ParameterPath {
        ParameterPath(format!(
            "{}.ManagementServer.PeriodicInformEnable",
            self.as_str()
        ))
    }

    /// Path of `ManagementServer.ParameterKey` under this root.
    pub fn parameter_key(self) -> ParameterPath {
        ParameterPath(format!("{}.ManagementServer.ParameterKey", self.as_str()))
    }

    /// Path of `ManagementServer.ConnectionRequestURL` under this root.
    pub fn connection_request_url(self) -> ParameterPath {
        ParameterPath(format!(
            "{}.ManagementServer.ConnectionRequestURL",
            self.as_str()
        ))
    }

    /// Path of `ManagementServer.UDPConnectionRequestAddress` under this root.
    pub fn udp_connection_request_address(self) -> ParameterPath {
        ParameterPath(format!(
            "{}.ManagementServer.UDPConnectionRequestAddress",
            self.as_str()
        ))
    }

    /// Path of `DeviceInfo.SoftwareVersion` under this root.
    pub fn software_version(self) -> ParameterPath {
        ParameterPath(format!("{}.DeviceInfo.SoftwareVersion", self.as_str()))
    }

    /// Path of `DeviceInfo.HardwareVersion` under this root.
    pub fn hardware_version(self) -> ParameterPath {
        ParameterPath(format!("{}.DeviceInfo.HardwareVersion", self.as_str()))
    }
}

/// Parameter data types (TR-106 / CWMP `xsd:` types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ParamType {
    #[default]
    String,
    Int,
    UnsignedInt,
    Long,
    UnsignedLong,
    Boolean,
    DateTime,
    Base64,
    HexBinary,
    Decimal,
}

impl ParamType {
    pub const ALL: [Self; 10] = [
        Self::String,
        Self::Int,
        Self::UnsignedInt,
        Self::Long,
        Self::UnsignedLong,
        Self::Boolean,
        Self::DateTime,
        Self::Base64,
        Self::HexBinary,
        Self::Decimal,
    ];

    /// The `xsd:` local name used on the CWMP wire.
    pub const fn xsd_name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Int => "int",
            Self::UnsignedInt => "unsignedInt",
            Self::Long => "long",
            Self::UnsignedLong => "unsignedLong",
            Self::Boolean => "boolean",
            Self::DateTime => "dateTime",
            Self::Base64 => "base64",
            Self::HexBinary => "hexBinary",
            Self::Decimal => "decimal",
        }
    }

    /// Parses `xsd:string`, `string`, `cwmp:...` etc. Unknown types degrade to `String`,
    /// because CPEs send vendor-specific type names and the value is still a valid string.
    pub fn from_wire(s: &str) -> Self {
        let local = s.rsplit(':').next().unwrap_or(s);
        Self::ALL
            .into_iter()
            .find(|t| t.xsd_name().eq_ignore_ascii_case(local))
            .unwrap_or(Self::String)
    }

    /// Whether `raw` is a valid lexical value of this type.
    pub fn accepts(self, raw: &str) -> bool {
        match self {
            Self::String | Self::DateTime | Self::Base64 => true,
            Self::Int => raw.parse::<i32>().is_ok(),
            Self::UnsignedInt => raw.parse::<u32>().is_ok(),
            Self::Long => raw.parse::<i64>().is_ok(),
            Self::UnsignedLong => raw.parse::<u64>().is_ok(),
            Self::Boolean => parse_bool(raw).is_some(),
            Self::HexBinary => {
                raw.len().is_multiple_of(2) && raw.bytes().all(|b| b.is_ascii_hexdigit())
            }
            Self::Decimal => raw.parse::<f64>().is_ok_and(f64::is_finite),
        }
    }

    /// Semantic equality: `1` == `true` for booleans, `007` == `7` for integers.
    pub fn values_equal(self, a: &str, b: &str) -> bool {
        match self {
            Self::Boolean => match (parse_bool(a), parse_bool(b)) {
                (Some(x), Some(y)) => x == y,
                _ => a == b,
            },
            Self::Int | Self::Long => match (a.trim().parse::<i64>(), b.trim().parse::<i64>()) {
                (Ok(x), Ok(y)) => x == y,
                _ => a == b,
            },
            Self::UnsignedInt | Self::UnsignedLong => {
                match (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
                    (Ok(x), Ok(y)) => x == y,
                    _ => a == b,
                }
            }
            Self::HexBinary => a.eq_ignore_ascii_case(b),
            Self::String | Self::DateTime | Self::Base64 | Self::Decimal => a == b,
        }
    }
}

/// TR-069 booleans are `0`, `1`, `true`, `false`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s.trim() {
        "1" => Some(true),
        "0" => Some(false),
        t if t.eq_ignore_ascii_case("true") => Some(true),
        t if t.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// A typed value destined for a device. Constructed only through [`TypedValue::new`], so it is
/// always lexically valid for its type.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawTypedValue", into = "RawTypedValue")]
pub struct TypedValue {
    ty: ParamType,
    value: String,
}

#[derive(Serialize, Deserialize)]
struct RawTypedValue {
    t: ParamType,
    v: String,
}

impl TryFrom<RawTypedValue> for TypedValue {
    type Error = InvalidValue;
    fn try_from(r: RawTypedValue) -> Result<Self, InvalidValue> {
        Self::new(r.t, r.v)
    }
}

impl From<TypedValue> for RawTypedValue {
    fn from(v: TypedValue) -> Self {
        Self {
            t: v.ty,
            v: v.value,
        }
    }
}

impl TypedValue {
    pub fn new(ty: ParamType, value: impl Into<String>) -> Result<Self, InvalidValue> {
        let value = value.into();
        if !ty.accepts(&value) {
            return Err(InvalidValue::new(
                "parameter value",
                "not valid for its type",
                value,
            ));
        }
        Ok(Self { ty, value })
    }

    pub fn string(value: impl Into<String>) -> Self {
        Self {
            ty: ParamType::String,
            value: value.into(),
        }
    }

    pub fn boolean(b: bool) -> Self {
        Self {
            ty: ParamType::Boolean,
            value: if b { "true" } else { "false" }.to_owned(),
        }
    }

    pub fn unsigned(v: u32) -> Self {
        Self {
            ty: ParamType::UnsignedInt,
            value: v.to_string(),
        }
    }

    pub fn ty(&self) -> ParamType {
        self.ty
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One parameter as last reported by the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamEntry {
    /// Value as reported (raw lexical form).
    pub v: String,
    /// Declared type.
    #[serde(default)]
    pub t: ParamType,
    /// Writable, as reported by GetParameterNames / GetSupportedDM, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub w: Option<bool>,
}

/// The device's current parameter tree. Serialises to the flat JSONB map stored in
/// `devices.params` (`path → {v, t, w}`), see ADR-0003.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ParameterTree(BTreeMap<ParameterPath, ParamEntry>);

impl ParameterTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, path: &ParameterPath) -> Option<&ParamEntry> {
        self.0.get(path)
    }

    pub fn value(&self, path: &ParameterPath) -> Option<&str> {
        self.0.get(path).map(|e| e.v.as_str())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ParameterPath, &ParamEntry)> {
        self.0.iter()
    }

    /// Parameters under an object path.
    pub fn subtree<'a>(
        &'a self,
        object: &'a ObjectPath,
    ) -> impl Iterator<Item = (&'a ParameterPath, &'a ParamEntry)> + 'a {
        self.0
            .range(ParameterPath(object.as_str().to_owned())..)
            .take_while(move |(p, _)| p.is_under(object))
    }

    /// Records a value reported by the device. Keeps a previously known writability flag
    /// if the new report does not carry one.
    pub fn report(&mut self, path: ParameterPath, value: String, ty: ParamType) {
        match self.0.get_mut(&path) {
            Some(e) => {
                e.v = value;
                e.t = ty;
            }
            None => {
                self.0.insert(
                    path,
                    ParamEntry {
                        v: value,
                        t: ty,
                        w: None,
                    },
                );
            }
        }
    }

    /// Records writability from a GetParameterNames / GetSupportedDM response.
    pub fn report_writable(&mut self, path: ParameterPath, writable: bool) {
        self.0
            .entry(path)
            .and_modify(|e| e.w = Some(writable))
            .or_insert(ParamEntry {
                v: String::new(),
                t: ParamType::String,
                w: Some(writable),
            });
    }

    /// Removes every parameter under `object` (the object was deleted on the device).
    pub fn remove_subtree(&mut self, object: &ObjectPath) {
        self.0.retain(|p, _| !p.is_under(object));
    }

    pub fn insert(&mut self, path: ParameterPath, entry: ParamEntry) {
        self.0.insert(path, entry);
    }

    /// Detects the data-model root from the paths present.
    pub fn root(&self) -> Option<DataModelRoot> {
        self.0.keys().next().and_then(DataModelRoot::of)
    }
}

impl FromIterator<(ParameterPath, ParamEntry)> for ParameterTree {
    fn from_iter<I: IntoIterator<Item = (ParameterPath, ParamEntry)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn p(s: &str) -> ParameterPath {
        ParameterPath::try_from(s).unwrap()
    }

    #[test]
    fn path_parsing() {
        assert!(ParameterPath::try_from("Device.DeviceInfo.SoftwareVersion").is_ok());
        assert!(ParameterPath::try_from("Device.WiFi.SSID.1.SSID").is_ok());
        assert!(ParameterPath::try_from("Device.X_00D09E_Foo.Bar-baz").is_ok());
        assert!(ParameterPath::try_from("Device.").is_err());
        assert!(ParameterPath::try_from("Device..X").is_err());
        assert!(ParameterPath::try_from("Device").is_err());
        assert!(ParameterPath::try_from("Device.1abc").is_err());
        assert!(ObjectPath::try_from("Device.WiFi.").is_ok());
        assert!(ObjectPath::try_from("Device.WiFi").is_err());
        assert!(ObjectPath::try_from(".").is_err());
    }

    #[test]
    fn subtree_and_remove() {
        let mut t = ParameterTree::new();
        for path in [
            "Device.WiFi.SSID.1.SSID",
            "Device.WiFi.SSID.10.SSID",
            "Device.WiFi.SSID.2.SSID",
            "Device.DeviceInfo.SerialNumber",
        ] {
            t.report(p(path), "x".into(), ParamType::String);
        }
        let obj = ObjectPath::try_from("Device.WiFi.SSID.1.").unwrap();
        assert_eq!(t.subtree(&obj).count(), 1);
        t.remove_subtree(&obj);
        assert_eq!(t.len(), 3);
        assert_eq!(t.root(), Some(DataModelRoot::Device));
    }

    #[test]
    fn typed_values() {
        assert!(TypedValue::new(ParamType::UnsignedInt, "-1").is_err());
        assert!(TypedValue::new(ParamType::Boolean, "1").is_ok());
        assert!(ParamType::Boolean.values_equal("1", "true"));
        assert!(ParamType::UnsignedInt.values_equal("007", "7"));
        assert_eq!(
            ParamType::from_wire("xsd:unsignedInt"),
            ParamType::UnsignedInt
        );
        assert_eq!(ParamType::from_wire("xsd:weird"), ParamType::String);
    }

    #[test]
    fn tree_json_shape() {
        let mut t = ParameterTree::new();
        t.report(p("Device.A.B"), "1".into(), ParamType::UnsignedInt);
        let j = serde_json::to_string(&t).unwrap();
        assert_eq!(j, r#"{"Device.A.B":{"v":"1","t":"unsignedInt"}}"#);
        let back: ParameterTree = serde_json::from_str(&j).unwrap();
        assert_eq!(back, t);
    }

    fn arb_segment() -> impl Strategy<Value = String> {
        prop_oneof!["[A-Za-z_][A-Za-z0-9_-]{0,10}", "[0-9]{1,3}"]
    }

    proptest! {
        #[test]
        fn valid_paths_roundtrip(segs in prop::collection::vec(arb_segment(), 1..6)) {
            let s = format!("Device.{}", segs.join("."));
            let path = ParameterPath::try_from(s.clone()).unwrap();
            prop_assert_eq!(path.as_str(), s.as_str());
            let json = serde_json::to_string(&path).unwrap();
            let back: ParameterPath = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(back, path.clone());
            prop_assert!(path.is_under(&path.parent()));
        }

        #[test]
        fn arbitrary_strings_never_panic(s in ".{0,300}") {
            let _ = ParameterPath::try_from(s.clone());
            let _ = ObjectPath::try_from(s.clone());
            let _ = PathRef::parse(&s);
        }

        #[test]
        fn tree_roundtrips(entries in prop::collection::btree_map(
            prop::collection::vec(arb_segment(), 1..4), ".{0,20}", 0..20)) {
            let mut t = ParameterTree::new();
            for (segs, v) in entries {
                t.report(p(&format!("Device.{}", segs.join("."))), v, ParamType::String);
            }
            let back: ParameterTree = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
            prop_assert_eq!(back, t);
        }
    }
}
