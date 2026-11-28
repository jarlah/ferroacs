//! Provisioning rule evaluation (ferroacs-rules), layered between profile values and device
//! overrides.

use std::collections::BTreeMap;

use ferroacs_model::param::{ParameterPath, TypedValue};

use crate::provisioning::Prepared;

/// Rule output for a device. Profiles without rules produce nothing.
pub fn evaluate(p: &Prepared) -> BTreeMap<ParameterPath, TypedValue> {
    if p.bundle.profile_rules.trim().is_empty() {
        return BTreeMap::new();
    }
    BTreeMap::new()
}
