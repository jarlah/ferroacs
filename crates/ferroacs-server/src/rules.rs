//! Provisioning rules (ferroacs-rules), layered between profile values and device overrides.
//! Compiled rule sets are memoised per (profile, profile version, unit type version) — an
//! immutable snapshot, see ADR-0016.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use ferroacs_model::ids::ProfileId;
use ferroacs_model::param::{ParameterPath, ParameterTree, TypedValue};
use ferroacs_rules::{Context, RuleSet};
use time::OffsetDateTime;

use crate::provisioning::{Prepared, SessionFacts};

type Key = (OffsetDateTime, OffsetDateTime);
type Entry = (Key, Option<Arc<RuleSet>>);

#[derive(Default)]
pub struct RulesMemo {
    inner: Mutex<HashMap<ProfileId, Entry>>,
}

impl RulesMemo {
    /// The compiled rule set of the bundle's profile (`None` if empty or invalid).
    pub fn get(&self, p: &Prepared) -> Option<Arc<RuleSet>> {
        let b = &p.bundle;
        if b.profile_rules.trim().is_empty() {
            return None;
        }
        let key = (b.profile_version, b.unit_type_version);
        let mut map = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((k, rs)) = map.get(&b.profile_id)
            && *k == key
        {
            return rs.clone();
        }
        let rs = match ferroacs_rules::compile(&b.profile_rules, &p.unit_type.schema) {
            Ok(rs) => Some(Arc::new(rs)),
            Err(e) => {
                // Rules are validated when saved; this only happens if the unit type schema
                // changed underneath them. Provision without rules rather than fail.
                tracing::error!(profile = %b.profile_id, error = %e, "profile rules no longer compile; ignoring them");
                None
            }
        };
        if map.len() > 4096 {
            map.clear();
        }
        map.insert(b.profile_id, (key, rs.clone()));
        rs
    }
}

/// Rule output for a device.
pub fn evaluate(
    p: &Prepared,
    facts: &SessionFacts,
    params: &ParameterTree,
) -> BTreeMap<ParameterPath, TypedValue> {
    let Some(rules) = &p.rules else {
        return BTreeMap::new();
    };
    let b = &p.bundle;
    let sw = facts
        .reported
        .software_version
        .as_ref()
        .or(b.software_version.as_ref())
        .map_or("", |v| v.as_str());
    let cx = Context {
        params,
        device_id: b.device_id.as_str(),
        serial: b.serial.as_ref().map_or("", |s| s.as_str()),
        oui: b.oui.as_deref().unwrap_or(""),
        product_class: b.product_class.as_deref().unwrap_or(""),
        software_version: sw,
        hardware_version: facts
            .reported
            .hardware_version
            .as_deref()
            .or(b.hardware_version.as_deref())
            .unwrap_or(""),
        ip: facts
            .reported
            .ip
            .as_deref()
            .or(b.ip.as_deref())
            .unwrap_or(""),
        unit_type: p.unit_type.name.as_str(),
        profile: &b.profile_name,
    };
    rules.evaluate(&cx)
}
