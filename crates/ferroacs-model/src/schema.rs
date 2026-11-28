//! Unit type parameter definitions: flags, constraints and the schema used to type-check
//! rules and to diff device values.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ids::InvalidValue;
use crate::param::{ParamType, ParameterPath};

/// Access mode of a unit type parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Access {
    /// `R`: read-only. The device's value wins.
    ReadOnly,
    /// `RW`: read-write. The ACS's desired value wins.
    ReadWrite,
}

/// Parameter flags. FreeACS letters: R, RW, A (always read), B (boot required),
/// C (confidential), D (displayable), S (searchable). The `X` (system) flag is gone: former
/// system parameters are typed device columns. `I` was ignored by FreeACS and is ignored here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ParamFlags {
    access: Access,
    always_read: bool,
    boot_required: bool,
    confidential: bool,
    displayable: bool,
    searchable: bool,
}

impl ParamFlags {
    pub const READ_ONLY: Self = Self {
        access: Access::ReadOnly,
        always_read: false,
        boot_required: false,
        confidential: false,
        displayable: false,
        searchable: false,
    };

    pub const READ_WRITE: Self = Self {
        access: Access::ReadWrite,
        ..Self::READ_ONLY
    };

    pub fn access(self) -> Access {
        self.access
    }
    pub fn is_writable(self) -> bool {
        self.access == Access::ReadWrite
    }
    pub fn always_read(self) -> bool {
        self.always_read
    }
    pub fn boot_required(self) -> bool {
        self.boot_required
    }
    pub fn confidential(self) -> bool {
        self.confidential
    }
    pub fn displayable(self) -> bool {
        self.displayable
    }
    pub fn searchable(self) -> bool {
        self.searchable
    }
}

impl FromStr for ParamFlags {
    type Err = InvalidValue;

    fn from_str(raw: &str) -> Result<Self, InvalidValue> {
        let err = |reason| InvalidValue::new("parameter flags", reason, raw);
        let upper = raw.trim().to_ascii_uppercase();
        if upper.is_empty() {
            return Err(err("must not be empty"));
        }
        let mut seen = [false; 26];
        for b in upper.bytes() {
            if !b"ABCDIRWS".contains(&b) {
                return Err(err("allowed letters are R, W, A, B, C, D, S"));
            }
            seen[usize::from(b - b'A')] = true;
        }
        let has = |c: u8| seen[usize::from(c - b'A')];
        if !has(b'R') {
            return Err(err("must contain R or RW"));
        }
        let access = if has(b'W') {
            Access::ReadWrite
        } else {
            Access::ReadOnly
        };
        let flags = Self {
            access,
            always_read: has(b'A'),
            boot_required: has(b'B'),
            confidential: has(b'C'),
            displayable: has(b'D'),
            searchable: has(b'S'),
        };
        if flags.always_read && access == Access::ReadWrite {
            return Err(err("A (always read) requires a read-only parameter"));
        }
        if flags.displayable && flags.confidential {
            return Err(err("D and C cannot be combined"));
        }
        if flags.boot_required && access != Access::ReadWrite {
            return Err(err("B (boot required) requires RW"));
        }
        Ok(flags)
    }
}

impl TryFrom<String> for ParamFlags {
    type Error = InvalidValue;
    fn try_from(s: String) -> Result<Self, InvalidValue> {
        s.parse()
    }
}

impl fmt::Display for ParamFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.access {
            Access::ReadOnly => "R",
            Access::ReadWrite => "RW",
        })?;
        for (on, c) in [
            (self.always_read, "A"),
            (self.boot_required, "B"),
            (self.confidential, "C"),
            (self.displayable, "D"),
            (self.searchable, "S"),
        ] {
            if on {
                f.write_str(c)?;
            }
        }
        Ok(())
    }
}

impl From<ParamFlags> for String {
    fn from(f: ParamFlags) -> String {
        f.to_string()
    }
}

/// Allowed values of a parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ParamConstraint {
    /// One of an enumerated list.
    Enum(Vec<String>),
    /// Full-match regular expression (validated by whoever stores it; see `ferroacs-rules`).
    Regex(String),
}

/// Definition of one parameter within a unit type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamDef {
    pub path: ParameterPath,
    pub ty: ParamType,
    pub flags: ParamFlags,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<ParamConstraint>,
}

impl ParamDef {
    /// Checks a desired value against the type and enum constraint. Regex constraints are
    /// checked by the storage layer, which owns the compiled regex.
    pub fn check_value(&self, value: &str) -> Result<(), InvalidValue> {
        if !self.ty.accepts(value) {
            return Err(InvalidValue::new(
                "parameter value",
                "does not match the parameter type",
                value,
            ));
        }
        match &self.constraint {
            Some(ParamConstraint::Enum(values)) if !values.iter().any(|v| v == value) => Err(
                InvalidValue::new("parameter value", "not one of the allowed values", value),
            ),
            Some(ParamConstraint::Enum(_) | ParamConstraint::Regex(_)) | None => Ok(()),
        }
    }
}

/// All parameter definitions of a unit type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Schema(BTreeMap<ParameterPath, ParamDef>);

impl Schema {
    pub fn new(defs: impl IntoIterator<Item = ParamDef>) -> Self {
        Self(defs.into_iter().map(|d| (d.path.clone(), d)).collect())
    }

    pub fn get(&self, path: &ParameterPath) -> Option<&ParamDef> {
        self.0.get(path)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ParamDef> {
        self.0.values()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn always_read(&self) -> impl Iterator<Item = &ParamDef> {
        self.0.values().filter(|d| d.flags.always_read())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_parsing_matches_freeacs_rules() {
        assert_eq!("R".parse::<ParamFlags>().unwrap(), ParamFlags::READ_ONLY);
        assert_eq!("rw".parse::<ParamFlags>().unwrap(), ParamFlags::READ_WRITE);
        assert!("RWB".parse::<ParamFlags>().unwrap().boot_required());
        assert!("RA".parse::<ParamFlags>().unwrap().always_read());
        assert!("RWA".parse::<ParamFlags>().is_err());
        assert!("RCD".parse::<ParamFlags>().is_err());
        assert!("RB".parse::<ParamFlags>().is_err());
        assert!("W".parse::<ParamFlags>().is_err());
        assert!("X".parse::<ParamFlags>().is_err());
        assert!("".parse::<ParamFlags>().is_err());
        // I is silently accepted (backwards compatible) and duplicates are fine.
        assert_eq!("RRI".parse::<ParamFlags>().unwrap().to_string(), "R");
        assert_eq!("WRSDC".parse::<ParamFlags>().is_err(), true);
        assert_eq!("WRS".parse::<ParamFlags>().unwrap().to_string(), "RWS");
    }

    #[test]
    fn enum_constraint() {
        let def = ParamDef {
            path: ParameterPath::try_from("Device.X.Mode").unwrap(),
            ty: ParamType::String,
            flags: ParamFlags::READ_WRITE,
            constraint: Some(ParamConstraint::Enum(vec!["a".into(), "b".into()])),
        };
        assert!(def.check_value("a").is_ok());
        assert!(def.check_value("c").is_err());
    }
}
