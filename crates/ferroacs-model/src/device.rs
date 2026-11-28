//! Device-level domain types (former FreeACS "system parameters" become typed fields).

use std::collections::BTreeMap;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ids::{FileId, InvalidValue, ParameterKey, SoftwareVersion};
use crate::param::{ParameterPath, TypedValue};

/// Management protocol spoken by a device. Only the protocol adapters branch on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Cwmp,
    Usp,
}

impl Protocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cwmp => "cwmp",
            Self::Usp => "usp",
        }
    }
}

impl FromStr for Protocol {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        match s {
            "cwmp" => Ok(Self::Cwmp),
            "usp" => Ok(Self::Usp),
            _ => Err(InvalidValue::new("protocol", "expected cwmp or usp", s)),
        }
    }
}

/// FreeACS `ProvisioningMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProvisioningMode {
    /// Normal provisioning.
    #[default]
    Regular,
    /// Read the complete parameter tree every session; never write.
    ReadAll,
}

impl ProvisioningMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::ReadAll => "read_all",
        }
    }
}

impl FromStr for ProvisioningMode {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        match s {
            "regular" => Ok(Self::Regular),
            "read_all" => Ok(Self::ReadAll),
            _ => Err(InvalidValue::new("provisioning mode", "unknown", s)),
        }
    }
}

/// Operator-requested one-shot disruptive action (FreeACS `Reset=1` / `Restart=1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingAction {
    FactoryReset,
    Reboot,
}

impl PendingAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FactoryReset => "factory_reset",
            Self::Reboot => "reboot",
        }
    }
}

impl FromStr for PendingAction {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        match s {
            "factory_reset" => Ok(Self::FactoryReset),
            "reboot" => Ok(Self::Reboot),
            _ => Err(InvalidValue::new("pending action", "unknown", s)),
        }
    }
}

/// Device quirks (FreeACS `quirks.<unittype>[@version]`). Configured on a unit type, optionally
/// per software version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quirk {
    /// The CPE does not report ParameterKey correctly: trust the key the ACS last applied, and
    /// complete CONFIG jobs on a successful SPV response.
    ParameterKey,
    /// Strip characters that are illegal in XML 1.0 before parsing.
    XmlCharFilter,
    /// Do not ask for `DeviceInfo.VendorConfigFile.`.
    IgnoreVendorConfigFile,
    /// Send `<NextLevel>0</NextLevel>` instead of `false` in GetParameterNames.
    #[serde(rename = "next_level_0_in_gpn")]
    NextLevel0InGpn,
    /// Rediscover the full parameter tree every session.
    UnitDiscovery,
}

impl Quirk {
    pub const ALL: [Self; 5] = [
        Self::ParameterKey,
        Self::XmlCharFilter,
        Self::IgnoreVendorConfigFile,
        Self::NextLevel0InGpn,
        Self::UnitDiscovery,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParameterKey => "parameter_key",
            Self::XmlCharFilter => "xml_char_filter",
            Self::IgnoreVendorConfigFile => "ignore_vendor_config_file",
            Self::NextLevel0InGpn => "next_level_0_in_gpn",
            Self::UnitDiscovery => "unit_discovery",
        }
    }
}

impl FromStr for Quirk {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        Self::ALL
            .into_iter()
            .find(|q| q.as_str() == s)
            .ok_or_else(|| InvalidValue::new("quirk", "unknown", s))
    }
}

/// Set of quirks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Quirks(pub std::collections::BTreeSet<Quirk>);

impl Quirks {
    pub fn has(&self, q: Quirk) -> bool {
        self.0.contains(&q)
    }
}

/// Kind of a stored file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// TR-069 FileType `1 Firmware Upgrade Image`.
    Firmware,
    /// TR-069 FileType `3 Vendor Configuration File`.
    VendorConfig,
    /// Anything else (documentation, CSV imports, …); never sent to devices.
    Misc,
}

impl FileKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firmware => "firmware",
            Self::VendorConfig => "vendor_config",
            Self::Misc => "misc",
        }
    }
}

impl FromStr for FileKind {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        match s {
            "firmware" => Ok(Self::Firmware),
            "vendor_config" => Ok(Self::VendorConfig),
            "misc" => Ok(Self::Misc),
            _ => Err(InvalidValue::new("file kind", "unknown", s)),
        }
    }
}

/// A downloadable file as referenced by a provisioning action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    pub id: FileId,
    pub kind: FileKind,
    /// URL path relative to the ACS public URL, e.g. `files/7/fw-2.0.bin`.
    pub url_path: String,
    pub size: u64,
    pub sha256_hex: String,
    pub version: Option<SoftwareVersion>,
    /// TR-069 `TargetFileName`.
    pub target_name: Option<String>,
}

/// Desired configuration: profile values ⊕ rule output ⊕ device overrides (ADR-0004).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DesiredConfig(BTreeMap<ParameterPath, TypedValue>);

impl DesiredConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// Later layers win.
    pub fn layered<'a>(
        layers: impl IntoIterator<Item = &'a BTreeMap<ParameterPath, TypedValue>>,
    ) -> Self {
        let mut out = BTreeMap::new();
        for layer in layers {
            for (k, v) in layer {
                out.insert(k.clone(), v.clone());
            }
        }
        Self(out)
    }

    pub fn insert(&mut self, path: ParameterPath, value: TypedValue) {
        self.0.insert(path, value);
    }

    pub fn get(&self, path: &ParameterPath) -> Option<&TypedValue> {
        self.0.get(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ParameterPath, &TypedValue)> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Canonical hash used as the CWMP ParameterKey: SHA-256 over sorted
    /// `path NUL type NUL value LF`, first 24 hex characters (96 bits, fits `string(32)`).
    pub fn hash(&self) -> ParameterKey {
        let mut h = Sha256::new();
        for (p, v) in &self.0 {
            h.update(p.as_str().as_bytes());
            h.update([0]);
            h.update(v.ty().xsd_name().as_bytes());
            h.update([0]);
            h.update(v.value().as_bytes());
            h.update(b"\n");
        }
        let hex = hex::encode(h.finalize());
        ParameterKey::from_hex_digest(&hex[..24])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> ParameterPath {
        ParameterPath::try_from(s).unwrap()
    }

    #[test]
    fn layering_and_hash() {
        let mut profile = BTreeMap::new();
        profile.insert(p("Device.A.X"), TypedValue::string("1"));
        profile.insert(p("Device.A.Y"), TypedValue::string("2"));
        let mut over = BTreeMap::new();
        over.insert(p("Device.A.Y"), TypedValue::string("3"));
        let d = DesiredConfig::layered([&profile, &over]);
        assert_eq!(d.get(&p("Device.A.Y")).unwrap().value(), "3");
        let h1 = d.hash();
        assert_eq!(h1.as_str().len(), 24);
        let d2 = DesiredConfig::layered([&over, &profile]);
        assert_ne!(d2.hash(), h1);
        assert_eq!(DesiredConfig::layered([&profile, &over]).hash(), h1);
    }
}
