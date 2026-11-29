//! Newtypes for every identifier and constrained value.
//!
//! All of them are parsed at the boundary ("parse, don't validate"): once you hold a
//! `SerialNumber`, it is known to be valid.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Error returned when a raw value does not satisfy a newtype's invariants.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind}: {reason} (value: {value:?})")]
pub struct InvalidValue {
    pub kind: &'static str,
    pub reason: &'static str,
    pub value: String,
}

impl InvalidValue {
    pub fn new(kind: &'static str, reason: &'static str, value: impl Into<String>) -> Self {
        Self {
            kind,
            reason,
            value: value.into(),
        }
    }
}

fn check_text(kind: &'static str, s: &str, max: usize) -> Result<(), InvalidValue> {
    if s.is_empty() {
        return Err(InvalidValue::new(kind, "must not be empty", s));
    }
    if s.chars().count() > max {
        return Err(InvalidValue::new(kind, "too long", s));
    }
    if s.chars().any(char::is_control) {
        return Err(InvalidValue::new(kind, "contains control characters", s));
    }
    if s.trim() != s {
        return Err(InvalidValue::new(
            kind,
            "has leading or trailing whitespace",
            s,
        ));
    }
    Ok(())
}

/// Declares a validated string newtype with serde, `FromStr`, `Display` and optional sqlx support.
macro_rules! string_newtype {
    ($(#[$meta:meta])* $name:ident, $kind:literal, |$s:ident| $validate:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// The validated value.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the newtype, returning the inner string.
            pub fn into_inner(self) -> String {
                self.0
            }

            fn validate($s: &str) -> Result<(), InvalidValue> {
                $validate
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidValue;
            fn try_from(s: String) -> Result<Self, Self::Error> {
                Self::validate(&s)?;
                Ok(Self(s))
            }
        }

        impl TryFrom<&str> for $name {
            type Error = InvalidValue;
            fn try_from(s: &str) -> Result<Self, Self::Error> {
                Self::try_from(s.to_owned())
            }
        }

        impl FromStr for $name {
            type Err = InvalidValue;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_from(s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        #[cfg(feature = "sqlx")]
        impl sqlx::Type<sqlx::Postgres> for $name {
            fn type_info() -> sqlx::postgres::PgTypeInfo {
                <String as sqlx::Type<sqlx::Postgres>>::type_info()
            }
            fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
                <String as sqlx::Type<sqlx::Postgres>>::compatible(ty)
            }
        }

        #[cfg(feature = "sqlx")]
        impl<'q> sqlx::Encode<'q, sqlx::Postgres> for $name {
            fn encode_by_ref(
                &self,
                buf: &mut sqlx::postgres::PgArgumentBuffer,
            ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
                <&str as sqlx::Encode<sqlx::Postgres>>::encode_by_ref(&self.0.as_str(), buf)
            }
        }

        #[cfg(feature = "sqlx")]
        impl<'r> sqlx::Decode<'r, sqlx::Postgres> for $name {
            fn decode(
                value: sqlx::postgres::PgValueRef<'r>,
            ) -> Result<Self, sqlx::error::BoxDynError> {
                let s = <String as sqlx::Decode<sqlx::Postgres>>::decode(value)?;
                Ok(Self::try_from(s)?)
            }
        }
    };
}

/// Declares an integer database-id newtype.
macro_rules! int_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub i64);

        impl $name {
            pub const fn get(self) -> i64 {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl FromStr for $name {
            type Err = InvalidValue;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                s.parse::<i64>()
                    .ok()
                    .filter(|v| *v > 0)
                    .map(Self)
                    .ok_or_else(|| InvalidValue::new(stringify!($name), "not a positive integer", s))
            }
        }

        impl From<i64> for $name {
            fn from(v: i64) -> Self {
                Self(v)
            }
        }

        #[cfg(feature = "sqlx")]
        impl sqlx::Type<sqlx::Postgres> for $name {
            fn type_info() -> sqlx::postgres::PgTypeInfo {
                <i64 as sqlx::Type<sqlx::Postgres>>::type_info()
            }
        }

        #[cfg(feature = "sqlx")]
        impl<'q> sqlx::Encode<'q, sqlx::Postgres> for $name {
            fn encode_by_ref(
                &self,
                buf: &mut sqlx::postgres::PgArgumentBuffer,
            ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
                <i64 as sqlx::Encode<sqlx::Postgres>>::encode_by_ref(&self.0, buf)
            }
        }

        #[cfg(feature = "sqlx")]
        impl<'r> sqlx::Decode<'r, sqlx::Postgres> for $name {
            fn decode(
                value: sqlx::postgres::PgValueRef<'r>,
            ) -> Result<Self, sqlx::error::BoxDynError> {
                Ok(Self(<i64 as sqlx::Decode<sqlx::Postgres>>::decode(value)?))
            }
        }
    };
}

int_id!(
    /// Primary key of a unit type.
    UnitTypeId
);
int_id!(
    /// Primary key of a profile.
    ProfileId
);
int_id!(
    /// Primary key of a group.
    GroupId
);
int_id!(
    /// Primary key of a job.
    JobId
);
int_id!(
    /// Primary key of a stored file.
    FileId
);
int_id!(
    /// Primary key of a user.
    UserId
);
int_id!(
    /// Primary key of a trigger.
    TriggerId
);
int_id!(
    /// Primary key of a syslog event definition.
    SyslogEventId
);
int_id!(
    /// Primary key of a heartbeat definition.
    HeartbeatId
);

string_newtype!(
    /// Stable, protocol-independent device identifier.
    ///
    /// For CWMP devices it is `OUI-ProductClass-SerialNumber` (or `OUI-SerialNumber` when the
    /// product class is empty). For USP agents it is the agent's endpoint id.
    DeviceId,
    "device id",
    |s| check_text("device id", s, 256)
);

impl DeviceId {
    /// Builds the CWMP identity. The fields come from the Inform `DeviceId` struct and are used
    /// verbatim: no percent-decoding (see PARITY.md SD-02).
    pub fn from_cwmp(
        oui: &Oui,
        product_class: Option<&ProductClass>,
        serial: &SerialNumber,
    ) -> Self {
        let raw = match product_class {
            Some(pc) => format!("{oui}-{pc}-{serial}"),
            None => format!("{oui}-{serial}"),
        };
        // Components are individually valid and contain no control characters.
        Self(raw)
    }
}

string_newtype!(
    /// IEEE organisationally unique identifier: six hexadecimal digits, upper case.
    Oui,
    "OUI",
    |s| {
        if s.len() == 6
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        {
            Ok(())
        } else {
            Err(InvalidValue::new(
                "OUI",
                "must be 6 upper-case hex digits",
                s,
            ))
        }
    }
);

impl Oui {
    /// Lenient constructor used at the protocol boundary: upper-cases before validating.
    /// TR-069 requires upper case, but many CPEs send lower case.
    pub fn parse_lenient(s: &str) -> Result<Self, InvalidValue> {
        Self::try_from(s.trim().to_ascii_uppercase())
    }
}

string_newtype!(
    /// Device serial number (TR-069 `string(64)`).
    SerialNumber,
    "serial number",
    |s| check_text("serial number", s, 64)
);

string_newtype!(
    /// Product class (TR-069 `string(64)`); empty product classes are represented by `None`.
    ProductClass,
    "product class",
    |s| check_text("product class", s, 64)
);

string_newtype!(
    /// Name of a unit type (device model family).
    UnitTypeName,
    "unit type name",
    |s| check_text("unit type name", s, 64)
);

string_newtype!(
    /// Name of a profile within a unit type.
    ProfileName,
    "profile name",
    |s| check_text("profile name", s, 64)
);

string_newtype!(
    /// Name of a group within a unit type.
    GroupName,
    "group name",
    |s| check_text("group name", s, 64)
);

string_newtype!(
    /// Name of a job.
    JobName,
    "job name",
    |s| check_text("job name", s, 64)
);

string_newtype!(
    /// Name of a stored file.
    FileName,
    "file name",
    |s| {
        check_text("file name", s, 128)?;
        if s.contains('/') || s.contains('\\') || s == "." || s == ".." {
            Err(InvalidValue::new(
                "file name",
                "must not contain path separators",
                s,
            ))
        } else {
            Ok(())
        }
    }
);

string_newtype!(
    /// Free-form name (triggers, syslog events, heartbeats).
    Name,
    "name",
    |s| check_text("name", s, 255)
);

string_newtype!(
    /// Login name of a user.
    Username,
    "username",
    |s| {
        check_text("username", s, 64)?;
        if s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
        {
            Ok(())
        } else {
            Err(InvalidValue::new(
                "username",
                "only [A-Za-z0-9._-@] allowed",
                s,
            ))
        }
    }
);

string_newtype!(
    /// Key of an `[oidc.providers.<id>]` table. Used in URLs, env var names and `--provider`.
    ProviderId,
    "provider id",
    |s| {
        check_text("provider id", s, 32)?;
        if s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            Ok(())
        } else {
            Err(InvalidValue::new(
                "provider id",
                "only [a-z0-9-] allowed",
                s,
            ))
        }
    }
);

string_newtype!(
    /// The value of an IdP's subject claim (OpenID Connect Core §2: at most 255 characters).
    OidcSubject,
    "OIDC subject",
    |s| check_text("OIDC subject", s, 255)
);

string_newtype!(
    /// Software (firmware) version string as reported in `DeviceInfo.SoftwareVersion`.
    SoftwareVersion,
    "software version",
    |s| check_text("software version", s, 64)
);

string_newtype!(
    /// CWMP `ParameterKey` (TR-069: `string(32)`).
    ParameterKey,
    "parameter key",
    |s| {
        if s.len() > 32 {
            Err(InvalidValue::new(
                "parameter key",
                "longer than 32 characters",
                s,
            ))
        } else if s.chars().any(char::is_control) {
            Err(InvalidValue::new(
                "parameter key",
                "contains control characters",
                s,
            ))
        } else {
            Ok(())
        }
    }
);

#[allow(clippy::derivable_impls)] // generated by string_newtype! where other types cannot be empty
impl Default for ParameterKey {
    fn default() -> Self {
        Self(String::new())
    }
}

impl ParameterKey {
    /// Builds a key from a hex digest prefix (always valid: ASCII hex, at most 32 bytes).
    pub(crate) fn from_hex_digest(hex: &str) -> Self {
        debug_assert!(hex.len() <= 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        Self(hex.to_owned())
    }
}

string_newtype!(
    /// CWMP `CommandKey` (TR-069: `string(32)`).
    CommandKey,
    "command key",
    |s| {
        if s.len() > 32 {
            Err(InvalidValue::new(
                "command key",
                "longer than 32 characters",
                s,
            ))
        } else if s.chars().any(char::is_control) {
            Err(InvalidValue::new(
                "command key",
                "contains control characters",
                s,
            ))
        } else {
            Ok(())
        }
    }
);

impl CommandKey {
    /// Builds an ACS-generated key: control characters removed, truncated to 32 bytes.
    pub(crate) fn generated(raw: &str) -> Self {
        let mut s = String::new();
        for c in raw.chars().filter(|c| !c.is_control()) {
            if s.len() + c.len_utf8() > 32 {
                break;
            }
            s.push(c);
        }
        Self(s)
    }
}

string_newtype!(
    /// USP endpoint identifier (TR-369 §3.3), e.g. `os::012345-SERIAL` or `proto::controller-1`.
    EndpointId,
    "endpoint id",
    |s| {
        check_text("endpoint id", s, 256)?;
        let Some((authority, rest)) = s.split_once(':') else {
            return Err(InvalidValue::new(
                "endpoint id",
                "missing authority scheme",
                s,
            ));
        };
        if authority.is_empty() || !authority.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(InvalidValue::new(
                "endpoint id",
                "invalid authority scheme",
                s,
            ));
        }
        if rest.is_empty() {
            return Err(InvalidValue::new("endpoint id", "missing instance id", s));
        }
        Ok(())
    }
);

impl EndpointId {
    /// The default controller endpoint id, `proto::ferroacs`.
    pub fn default_controller() -> Self {
        Self("proto::ferroacs".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oui_is_upper_hex() {
        assert!(Oui::try_from("00D09E").is_ok());
        assert!(Oui::try_from("00d09e").is_err());
        assert_eq!(Oui::parse_lenient("00d09e").unwrap().as_str(), "00D09E");
        assert!(Oui::try_from("00D09").is_err());
        assert!(Oui::try_from("00D09G").is_err());
    }

    #[test]
    fn cwmp_device_id() {
        let oui = Oui::try_from("00D09E").unwrap();
        let sn = SerialNumber::try_from("ABC%20123").unwrap();
        let pc = ProductClass::try_from("IAD").unwrap();
        // No percent decoding (SD-02).
        assert_eq!(
            DeviceId::from_cwmp(&oui, Some(&pc), &sn).as_str(),
            "00D09E-IAD-ABC%20123"
        );
        assert_eq!(
            DeviceId::from_cwmp(&oui, None, &sn).as_str(),
            "00D09E-ABC%20123"
        );
    }

    #[test]
    fn text_rules() {
        assert!(SerialNumber::try_from("").is_err());
        assert!(SerialNumber::try_from(" x").is_err());
        assert!(SerialNumber::try_from("a\nb").is_err());
        assert!(SerialNumber::try_from("x".repeat(65)).is_err());
        assert!(FileName::try_from("../etc").is_err());
        assert!(ParameterKey::try_from("").is_ok());
        assert!(ParameterKey::try_from("x".repeat(33)).is_err());
    }

    #[test]
    fn endpoint_ids() {
        assert!(EndpointId::try_from("os::012345-SN1").is_ok());
        assert!(EndpointId::try_from("proto::ctrl").is_ok());
        assert!(EndpointId::try_from("nocolon").is_err());
        assert!(EndpointId::try_from("os:").is_err());
    }

    #[test]
    fn serde_rejects_invalid() {
        assert!(serde_json::from_str::<Oui>("\"zz\"").is_err());
        assert_eq!(
            serde_json::from_str::<Oui>("\"0A0B0C\"").unwrap().as_str(),
            "0A0B0C"
        );
    }
}
