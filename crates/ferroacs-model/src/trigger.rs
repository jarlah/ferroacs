//! Syslog event store policies, triggers and their typed actions (ADR-0006).

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ids::{InvalidValue, JobId};

/// FreeACS syslog event store policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorePolicy {
    Store,
    /// Store unless the same device sent the same message within [`DUPLICATE_WINDOW_SECS`].
    Duplicate,
    Discard,
}

pub const DUPLICATE_WINDOW_SECS: i64 = 60;

impl StorePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Duplicate => "duplicate",
            Self::Discard => "discard",
        }
    }
}

impl FromStr for StorePolicy {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        match s {
            "store" => Ok(Self::Store),
            "duplicate" => Ok(Self::Duplicate),
            "discard" => Ok(Self::Discard),
            _ => Err(InvalidValue::new("store policy", "unknown", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    /// Counts events of one syslog event.
    Basic,
    /// Released when all active children released within the evaluation period.
    Composite,
}

impl TriggerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Composite => "composite",
        }
    }
}

impl FromStr for TriggerKind {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        match s {
            "basic" => Ok(Self::Basic),
            "composite" => Ok(Self::Composite),
            _ => Err(InvalidValue::new("trigger kind", "unknown", s)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyType {
    Alarm,
    Report,
    /// Release is recorded, actions are not run.
    Silent,
}

impl NotifyType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Alarm => "alarm",
            Self::Report => "report",
            Self::Silent => "silent",
        }
    }

    pub const fn notifies(self) -> bool {
        match self {
            Self::Alarm | Self::Report => true,
            Self::Silent => false,
        }
    }
}

impl FromStr for NotifyType {
    type Err = InvalidValue;
    fn from_str(s: &str) -> Result<Self, InvalidValue> {
        match s {
            "alarm" => Ok(Self::Alarm),
            "report" => Ok(Self::Report),
            "silent" => Ok(Self::Silent),
            _ => Err(InvalidValue::new("notify type", "unknown", s)),
        }
    }
}

/// Typed trigger actions replacing FreeACS trigger scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerAction {
    /// E-mail the release summary.
    Email { to: Vec<String> },
    /// POST the release as JSON.
    Webhook { url: String },
    /// Start (or resume) a job, e.g. a remediation CONFIG or RESTART job.
    StartJob { job_id: JobId },
}

/// Thresholds of a basic trigger; `None` means 0 (FreeACS threw NullPointerException).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thresholds {
    pub no_events: Option<u32>,
    pub no_events_per_device: Option<u32>,
    pub no_devices: Option<u32>,
}

/// Result of evaluating a basic trigger over its period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evaluation {
    pub events: u64,
    pub devices_over_threshold: u64,
    pub released: bool,
}

impl Thresholds {
    /// FreeACS `TriggerReleaser`: released iff total ≥ no_events and the number of devices
    /// with ≥ no_events_per_device events is ≥ no_devices. At least one event is required.
    pub fn evaluate(&self, per_device: impl IntoIterator<Item = u64>) -> Evaluation {
        let per_dev = u64::from(self.no_events_per_device.unwrap_or(0));
        let (mut events, mut over) = (0u64, 0u64);
        for n in per_device {
            events += n;
            if n >= per_dev.max(1) {
                over += 1;
            }
        }
        let released = events > 0
            && events >= u64::from(self.no_events.unwrap_or(0))
            && over >= u64::from(self.no_devices.unwrap_or(0));
        Evaluation {
            events,
            devices_over_threshold: over,
            released,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds() {
        let t = Thresholds {
            no_events: Some(5),
            no_events_per_device: Some(2),
            no_devices: Some(2),
        };
        assert!(t.evaluate([3, 2, 1]).released);
        assert!(!t.evaluate([4, 1]).released);
        assert!(!t.evaluate([1, 1, 1, 1, 1]).released);
        assert!(!Thresholds::default().evaluate([]).released);
        assert!(Thresholds::default().evaluate([1]).released);
    }
}
