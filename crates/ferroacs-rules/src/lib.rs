//! The ferroacs provisioning rule DSL (ADR-0013).
//!
//! ```text
//! rule "guest wifi" priority 10
//! when param("Device.DeviceInfo.ModelName") ?? "" == "X1"
//!      and version(software_version) >= version("2.0")
//! set "Device.WiFi.SSID.2.SSID" = concat("guest-", serial)
//! set "Device.WiFi.SSID.2.Enable" = true
//! ```
//!
//! [`compile`] parses and type-checks a rule set against a unit type [`Schema`]. A compiled
//! [`RuleSet`] evaluates **totally**: there is no arithmetic, optionals must be unwrapped with
//! `??` or tested with `exists`, numeric literals are range-checked against their target, regex
//! literals are compiled at load time. Unknown parameters, writes to read-only parameters and
//! type mismatches are load-time errors, never session-time failures.

mod check;
mod eval;
mod parse;

pub use check::{Context, RuleSet};
pub use parse::Span;

use ferroacs_model::schema::Schema;

/// A load-time error with its source position.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {}, column {}: {message}", span.line, span.col)]
pub struct RuleError {
    pub span: Span,
    pub message: String,
}

impl RuleError {
    pub(crate) fn at(span: Span, message: impl Into<String>) -> Self {
        Self {
            span,
            message: message.into(),
        }
    }
}

/// Parses and type-checks `source` against `schema`.
pub fn compile(source: &str, schema: &Schema) -> Result<RuleSet, RuleError> {
    let ast = parse::parse(source)?;
    check::check(ast, schema)
}
