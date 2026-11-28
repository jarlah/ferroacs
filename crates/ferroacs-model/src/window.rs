//! Service windows and periodic-inform-interval (PII) calculation.
//!
//! Ported from FreeACS `TimeWindow` / `ServiceWindow`, with these fixes:
//! - windows are evaluated in an explicit UTC offset, not the server's local zone (SD-10);
//! - `HHMM` values are validated (FreeACS accepted `0899`);
//! - repeatable-job scheduling terminates even if the interval never hits the window, and it
//!   honours `enabled` (FreeACS looped forever / ignored the flag).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime, Time, UtcOffset};

use crate::ids::InvalidValue;

/// TR-069 allows a PII of 30 s; 31 s guards against CPEs that read the spec as "> 30".
pub const MIN_PERIODIC_INTERVAL: u32 = 31;

const DAY_MIN: i64 = 24 * 60;
const WEEK_SECS: f64 = 7.0 * 24.0 * 3600.0;
const DAY_NAMES: [&str; 7] = ["su", "mo", "tu", "we", "th", "fr", "sa"];

/// A weekly recurring window: `mo-we:0800-1200`, `sa:2200-0200`, `mo-su:0000-2400`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TimeWindow {
    /// 0 = Sunday … 6 = Saturday.
    day_start: u8,
    day_end: u8,
    /// Minutes after midnight, 0..=1440.
    start_min: u16,
    end_min: u16,
}

impl TimeWindow {
    /// The always-open window `mo-su:0000-2400`.
    pub const ALWAYS: Self = Self {
        day_start: 1,
        day_end: 0,
        start_min: 0,
        end_min: 1440,
    };

    /// Length of one daily slice.
    pub fn daily_len(self) -> Duration {
        let len = (i64::from(self.end_min) - i64::from(self.start_min)).rem_euclid(DAY_MIN);
        Duration::minutes(if len == 0 { DAY_MIN } else { len })
    }

    fn weekday_span(self) -> i64 {
        (i64::from(self.day_end) - i64::from(self.day_start)).rem_euclid(7) + 1
    }

    /// Total open time per week.
    pub fn weekly_len(self) -> Duration {
        self.daily_len() * i32::try_from(self.weekday_span()).unwrap_or(7)
    }

    fn day_allowed(self, day: u8) -> bool {
        (i64::from(day) - i64::from(self.day_start)).rem_euclid(7) < self.weekday_span()
    }

    /// Whether `t` (in `offset` local time) is inside the window. A slice belongs to the day
    /// it *starts* on, so `sa:2200-0200` covers Saturday 22:00 to Sunday 02:00 (FreeACS checked
    /// the current day and cut such windows at midnight). Both ends are inclusive.
    pub fn contains(self, t: OffsetDateTime, offset: UtcOffset) -> bool {
        [0, -1].into_iter().any(|d| {
            let s = self.start_on(t, offset, d);
            self.day_allowed(s.weekday().number_days_from_sunday())
                && s <= t
                && t <= s + self.daily_len()
        })
    }

    fn start_on(self, t: OffsetDateTime, offset: UtcOffset, day_delta: i64) -> OffsetDateTime {
        let local = t.to_offset(offset);
        let date = local.date() + Duration::days(day_delta);
        let start = Time::from_hms(
            u8::try_from(self.start_min / 60).unwrap_or(0) % 24,
            u8::try_from(self.start_min % 60).unwrap_or(0),
            0,
        )
        .unwrap_or(Time::MIDNIGHT);
        date.with_time(start).assume_offset(offset)
    }

    /// First slice start strictly after `t`.
    pub fn next_start(self, t: OffsetDateTime, offset: UtcOffset) -> OffsetDateTime {
        (0..=8)
            .map(|d| self.start_on(t, offset, d))
            .find(|c| *c > t && self.day_allowed(c.weekday().number_days_from_sunday()))
            .unwrap_or(t + Duration::weeks(1))
    }

    /// Latest slice start at or before `t`.
    pub fn previous_start(self, t: OffsetDateTime, offset: UtcOffset) -> OffsetDateTime {
        (0..=8)
            .map(|d| self.start_on(t, offset, -d))
            .find(|c| *c <= t && self.day_allowed(c.weekday().number_days_from_sunday()))
            .unwrap_or(t - Duration::weeks(1))
    }
}

fn parse_hhmm(s: &str, allow_2400: bool) -> Option<u16> {
    if s.len() != 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: u16 = s[..2].parse().ok()?;
    let m: u16 = s[2..].parse().ok()?;
    if m > 59 || h > 24 || (h == 24 && (m != 0 || !allow_2400)) {
        return None;
    }
    Some(h * 60 + m)
}

fn parse_day(s: &str) -> Option<u8> {
    DAY_NAMES
        .iter()
        .position(|d| *d == s)
        .and_then(|i| u8::try_from(i).ok())
}

impl FromStr for TimeWindow {
    type Err = InvalidValue;
    fn from_str(raw: &str) -> Result<Self, InvalidValue> {
        let err = || {
            InvalidValue::new(
                "time window",
                "expected <day>[-<day>]:HHMM-HHMM, e.g. mo-fr:0800-1700",
                raw,
            )
        };
        let s = raw.trim().to_ascii_lowercase();
        let (days, times) = s.split_once(':').ok_or_else(err)?;
        let (d1, d2) = if let Some((a, b)) = days.split_once('-') {
            (parse_day(a).ok_or_else(err)?, parse_day(b).ok_or_else(err)?)
        } else {
            let d = parse_day(days).ok_or_else(err)?;
            (d, d)
        };
        let (t1, t2) = times.split_once('-').ok_or_else(err)?;
        Ok(Self {
            day_start: d1,
            day_end: d2,
            start_min: parse_hhmm(t1, false).ok_or_else(err)?,
            end_min: parse_hhmm(t2, true).ok_or_else(err)?,
        })
    }
}

impl TryFrom<String> for TimeWindow {
    type Error = InvalidValue;
    fn try_from(s: String) -> Result<Self, InvalidValue> {
        s.parse()
    }
}

impl fmt::Display for TimeWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d1 = DAY_NAMES[usize::from(self.day_start)];
        let d2 = DAY_NAMES[usize::from(self.day_end)];
        if d1 == d2 {
            write!(f, "{d1}:")?;
        } else {
            write!(f, "{d1}-{d2}:")?;
        }
        write!(
            f,
            "{:02}{:02}-{:02}{:02}",
            self.start_min / 60,
            self.start_min % 60,
            self.end_min / 60,
            self.end_min % 60
        )
    }
}

impl From<TimeWindow> for String {
    fn from(w: TimeWindow) -> String {
        w.to_string()
    }
}

/// Provisionings per week (strictly positive, finite).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Frequency(f64);

impl Frequency {
    pub fn get(self) -> f64 {
        self.0
    }
}

impl TryFrom<f64> for Frequency {
    type Error = InvalidValue;
    fn try_from(v: f64) -> Result<Self, InvalidValue> {
        if v.is_finite() && v > 0.0 && v <= 7.0 * 24.0 * 3600.0 / f64::from(MIN_PERIODIC_INTERVAL) {
            Ok(Self(v))
        } else {
            Err(InvalidValue::new(
                "frequency",
                "must be > 0 provisionings per week",
                v.to_string(),
            ))
        }
    }
}

impl From<Frequency> for f64 {
    fn from(f: Frequency) -> f64 {
        f.0
    }
}

/// Spread percentage 0..=100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct SpreadPercent(u8);

impl SpreadPercent {
    pub const DEFAULT: Self = Self(20);
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for SpreadPercent {
    type Error = InvalidValue;
    fn try_from(v: u8) -> Result<Self, InvalidValue> {
        if v <= 100 {
            Ok(Self(v))
        } else {
            Err(InvalidValue::new(
                "spread",
                "must be 0..=100",
                v.to_string(),
            ))
        }
    }
}

impl From<SpreadPercent> for u8 {
    fn from(s: SpreadPercent) -> u8 {
        s.0
    }
}

/// Which window an action must respect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Configuration changes: regular window.
    Regular,
    /// Reboot, factory reset, downloads: disruptive window.
    Disruptive,
}

/// Service-window policy of a profile (or a device override).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ServiceWindowPolicy {
    pub enabled: bool,
    pub regular: TimeWindow,
    pub disruptive: TimeWindow,
    /// Provisionings per week; `None` = FreeACS default (once per window day).
    #[serde(default)]
    pub frequency: Option<Frequency>,
    #[serde(default = "default_spread")]
    pub spread: SpreadPercent,
    /// Offset of the windows' local time from UTC, in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

fn default_spread() -> SpreadPercent {
    SpreadPercent::DEFAULT
}

impl Default for ServiceWindowPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            regular: TimeWindow::ALWAYS,
            disruptive: TimeWindow::ALWAYS,
            frequency: None,
            spread: SpreadPercent::DEFAULT,
            utc_offset_minutes: 0,
        }
    }
}

/// A random sample in `[0, 1)`, supplied by the caller so calculations stay pure.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Jitter(f64);

impl Jitter {
    pub const MID: Self = Self(0.5);

    /// Clamps into `[0, 1)`.
    pub fn new(v: f64) -> Self {
        if v.is_finite() {
            Self(v.clamp(0.0, 0.999_999))
        } else {
            Self::MID
        }
    }

    /// Deterministic jitter from a 64-bit hash.
    #[allow(clippy::cast_precision_loss)]
    pub fn from_u64(v: u64) -> Self {
        Self::new((v >> 11) as f64 / (1u64 << 53) as f64)
    }
}

impl ServiceWindowPolicy {
    pub fn offset(&self) -> UtcOffset {
        UtcOffset::from_whole_seconds(i32::from(self.utc_offset_minutes) * 60)
            .unwrap_or(UtcOffset::UTC)
    }

    pub fn window(&self, class: ActionClass) -> TimeWindow {
        match class {
            ActionClass::Regular => self.regular,
            ActionClass::Disruptive => self.disruptive,
        }
    }

    /// Whether an action of `class` may run at `now`.
    pub fn allows(&self, class: ActionClass, now: OffsetDateTime) -> bool {
        !self.enabled || self.window(class).contains(now, self.offset())
    }

    /// Standard PII (seconds) for the given window class. Port of
    /// `ServiceWindow.calculateStdPII`.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss
    )]
    pub fn standard_pii(&self, class: ActionClass, now: OffsetDateTime, jitter: Jitter) -> u32 {
        let min = i64::from(MIN_PERIODIC_INTERVAL);
        if !self.enabled {
            let freq = self.frequency.map_or(7.0, Frequency::get);
            let pii = (WEEK_SECS / freq) as i64;
            return u32::try_from(pii.max(min)).unwrap_or(u32::MAX);
        }
        let tw = self.window(class);
        let off = self.offset();
        let daily = tw.daily_len().whole_seconds();
        let weekly = tw.weekly_len().whole_seconds() as f64;
        let freq = self.frequency.map_or(weekly / daily as f64, Frequency::get);
        let base = weekly / freq;
        let spread = f64::from(self.spread.get()) / 100.0;
        let mut interval = (base + (2.0 * jitter.0 - 1.0) * base * spread).max(0.0) as i64;

        let mut next = None;
        if tw.contains(now, off) {
            let left =
                (tw.previous_start(now, off) + Duration::seconds(daily) - now).whole_seconds();
            if interval > left {
                interval -= left;
            } else {
                next = Some(now + Duration::seconds(interval));
            }
        }
        let next = next.unwrap_or_else(|| {
            let mut start = tw.next_start(now, off);
            while daily < interval {
                interval -= daily;
                start = tw.next_start(start, off);
            }
            start + Duration::seconds(interval)
        });
        let pii = (next - now).whole_seconds();
        u32::try_from(pii.max(min)).unwrap_or(u32::MAX)
    }

    /// Next run of a repeatable job: fixed real-time intervals from the last run; runs that
    /// fall outside the window are skipped. Returns `None` if no run within ~10 000 intervals
    /// lands inside the window (FreeACS looped forever in that case).
    pub fn next_repeat(
        &self,
        class: ActionClass,
        now: OffsetDateTime,
        last_run: Option<OffsetDateTime>,
        interval: Duration,
    ) -> Option<OffsetDateTime> {
        if interval <= Duration::ZERO {
            return Some(now);
        }
        let mut next = last_run.unwrap_or(now - interval);
        if now > next {
            let n = (now - next).whole_seconds() / interval.whole_seconds().max(1);
            next += interval * i32::try_from(n - 1).unwrap_or(0);
        }
        let grace = Duration::seconds(i64::from(MIN_PERIODIC_INTERVAL));
        for _ in 0..10_000 {
            next += interval;
            if next - now < -grace {
                continue;
            }
            if self.allows(class, next) {
                return Some(next);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use time::macros::datetime;

    fn tw(s: &str) -> TimeWindow {
        s.parse().unwrap()
    }

    #[test]
    fn parse_and_display() {
        for s in [
            "mo-we:0800-1200",
            "sa:2200-0200",
            "mo-su:0000-2400",
            "su-sa:0000-0000",
        ] {
            assert_eq!(tw(s).to_string(), s);
        }
        assert!("mo-we:0899-1200".parse::<TimeWindow>().is_err());
        assert!("mo-we:2400-1200".parse::<TimeWindow>().is_err());
        assert!("xx:0800-1200".parse::<TimeWindow>().is_err());
        assert!("mo:080-1200".parse::<TimeWindow>().is_err());
    }

    #[test]
    fn lengths() {
        let w = tw("mo-we:0800-1200");
        assert_eq!(w.daily_len(), Duration::hours(4));
        assert_eq!(w.weekly_len(), Duration::hours(12));
        assert_eq!(TimeWindow::ALWAYS.weekly_len(), Duration::weeks(1));
        assert_eq!(tw("sa:2200-0200").daily_len(), Duration::hours(4));
        assert_eq!(tw("fr-mo:0000-0000").weekly_len(), Duration::days(4));
    }

    #[test]
    fn contains() {
        let w = tw("mo-we:0800-1200");
        // 2026-11-30 is a Monday.
        assert!(w.contains(datetime!(2026-11-30 08:00 UTC), UtcOffset::UTC));
        assert!(w.contains(datetime!(2026-11-30 12:00 UTC), UtcOffset::UTC));
        assert!(!w.contains(datetime!(2026-11-30 12:01 UTC), UtcOffset::UTC));
        assert!(!w.contains(datetime!(2026-11-30 07:59 UTC), UtcOffset::UTC));
        assert!(!w.contains(datetime!(2026-12-03 09:00 UTC), UtcOffset::UTC)); // Thursday
        // Crossing midnight belongs to the start day (SD fix).
        let night = tw("sa:2200-0200");
        assert!(night.contains(datetime!(2026-12-06 01:00 UTC), UtcOffset::UTC)); // Sunday 01:00
        assert!(!night.contains(datetime!(2026-12-06 22:30 UTC), UtcOffset::UTC)); // Sunday 22:30
        // Offset: 09:00 at +02:00 is 07:00 UTC.
        let plus2 = UtcOffset::from_hms(2, 0, 0).unwrap();
        assert!(w.contains(datetime!(2026-11-30 07:00 UTC), plus2));
    }

    #[test]
    fn next_and_previous_start() {
        let w = tw("mo-we:0800-1200");
        let thu = datetime!(2026-12-03 09:00 UTC);
        assert_eq!(
            w.next_start(thu, UtcOffset::UTC),
            datetime!(2026-12-07 08:00 UTC)
        );
        assert_eq!(
            w.previous_start(thu, UtcOffset::UTC),
            datetime!(2026-12-02 08:00 UTC)
        );
    }

    #[test]
    fn pii_disabled_is_daily() {
        let p = ServiceWindowPolicy {
            enabled: false,
            ..ServiceWindowPolicy::default()
        };
        assert_eq!(
            p.standard_pii(
                ActionClass::Regular,
                datetime!(2026-11-30 0:00 UTC),
                Jitter::MID
            ),
            86_400
        );
    }

    #[test]
    fn pii_default_policy_is_daily_without_jitter() {
        let p = ServiceWindowPolicy::default();
        let pii = p.standard_pii(
            ActionClass::Regular,
            datetime!(2026-11-30 10:00 UTC),
            Jitter::MID,
        );
        assert_eq!(pii, 86_400);
        // ±20 % spread.
        let lo = p.standard_pii(
            ActionClass::Regular,
            datetime!(2026-11-30 10:00 UTC),
            Jitter::new(0.0),
        );
        assert_eq!(lo, 69_120);
    }

    #[test]
    fn pii_fits_into_window() {
        // Window mo-we 08-12 (12 h per week), frequency 2 → 6 h of window time.
        let p = ServiceWindowPolicy {
            regular: tw("mo-we:0800-1200"),
            frequency: Some(Frequency::try_from(2.0).unwrap()),
            spread: SpreadPercent::try_from(0).unwrap(),
            ..ServiceWindowPolicy::default()
        };
        // Monday 08:00: 4 h left today, 2 h more on Tuesday → Tuesday 10:00.
        let now = datetime!(2026-11-30 08:00 UTC);
        let pii = p.standard_pii(ActionClass::Regular, now, Jitter::MID);
        assert_eq!(
            now + Duration::seconds(i64::from(pii)),
            datetime!(2026-12-01 10:00 UTC)
        );
        // Thursday (outside): next window Monday 08:00, 6 h → Tuesday 10:00 (4 h Mon + 2 h Tue).
        let now = datetime!(2026-12-03 09:00 UTC);
        let pii = p.standard_pii(ActionClass::Regular, now, Jitter::MID);
        assert_eq!(
            now + Duration::seconds(i64::from(pii)),
            datetime!(2026-12-08 10:00 UTC)
        );
    }

    #[test]
    fn pii_minimum() {
        let p = ServiceWindowPolicy {
            enabled: false,
            frequency: Some(Frequency::try_from(19_000.0).unwrap()),
            ..ServiceWindowPolicy::default()
        };
        assert_eq!(
            p.standard_pii(
                ActionClass::Regular,
                datetime!(2026-11-30 0:00 UTC),
                Jitter::MID
            ),
            MIN_PERIODIC_INTERVAL
        );
    }

    #[test]
    fn repeatable_skips_outside_window() {
        let p = ServiceWindowPolicy {
            regular: tw("mo-su:0800-0900"),
            ..ServiceWindowPolicy::default()
        };
        let iv = Duration::minutes(20);
        let now = datetime!(2026-11-30 08:01 UTC);
        let n1 = p.next_repeat(ActionClass::Regular, now, None, iv).unwrap();
        assert_eq!(n1, now);
        let n2 = p
            .next_repeat(ActionClass::Regular, now, Some(now), iv)
            .unwrap();
        assert_eq!(n2, datetime!(2026-11-30 08:21 UTC));
        let late = datetime!(2026-11-30 08:45 UTC);
        let n4 = p
            .next_repeat(
                ActionClass::Regular,
                late,
                Some(datetime!(2026-11-30 08:41 UTC)),
                iv,
            )
            .unwrap();
        assert_eq!(n4, datetime!(2026-12-01 08:01 UTC));
    }

    #[test]
    fn repeatable_terminates_when_never_inside() {
        // Weekly interval from a Thursday run never hits a Monday-only window.
        let p = ServiceWindowPolicy {
            regular: tw("mo:0800-0900"),
            ..ServiceWindowPolicy::default()
        };
        let thu = datetime!(2026-12-03 10:00 UTC);
        assert_eq!(
            p.next_repeat(ActionClass::Regular, thu, Some(thu), Duration::weeks(1)),
            None
        );
    }

    proptest! {
        #[test]
        fn pii_is_at_least_minimum_and_lands_in_window(
            d1 in 0u8..7, d2 in 0u8..7, s in 0u16..1440, e in 0u16..=1440,
            secs in 0i64..(3600*24*14), freq in 0.5f64..50.0, j in 0.0f64..1.0, spread in 0u8..=100
        ) {
            let w = TimeWindow { day_start: d1, day_end: d2, start_min: s, end_min: e };
            let parsed: TimeWindow = w.to_string().parse().unwrap();
            prop_assert_eq!(parsed, w);
            let p = ServiceWindowPolicy {
                regular: w,
                frequency: Some(Frequency::try_from(freq).unwrap()),
                spread: SpreadPercent::try_from(spread).unwrap(),
                ..ServiceWindowPolicy::default()
            };
            let now = datetime!(2026-11-29 00:00 UTC) + Duration::seconds(secs);
            let pii = p.standard_pii(ActionClass::Regular, now, Jitter::new(j));
            prop_assert!(pii >= MIN_PERIODIC_INTERVAL);
            if pii > MIN_PERIODIC_INTERVAL {
                let at = now + Duration::seconds(i64::from(pii));
                prop_assert!(w.contains(at, UtcOffset::UTC), "{} at {}", w, at);
            }
        }
    }
}
