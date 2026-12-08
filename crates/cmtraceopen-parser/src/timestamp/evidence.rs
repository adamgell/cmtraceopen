use std::{cmp::Ordering, fmt};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{epoch_seconds, instant_order_key, parse_legacy_json_timestamp, utc_string_with_leap};

/// A UTC evidence time that retains an explicitly recorded leap second on the wire.
/// Jiff maps `:60` to `:59`; the marker distinguishes those two source readings.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct EvidenceTimestamp {
    instant: Timestamp,
    leap_second: bool,
}

impl EvidenceTimestamp {
    /// Construct an evidence instant when its leap marker matches the UTC second.
    pub fn new(instant: Timestamp, leap_second: bool) -> Option<Self> {
        if leap_second && epoch_seconds(instant).rem_euclid(60) != 59 {
            return None;
        }
        Some(Self {
            instant,
            leap_second,
        })
    }

    pub fn instant(self) -> Timestamp {
        self.instant
    }

    pub fn is_leap_second(self) -> bool {
        self.leap_second
    }

    /// Preserve the elapsed durations historically computed from UTC calendar
    /// dates and time-of-day values, including a leap at either endpoint.
    pub fn duration_since(self, start: Self) -> SignedDuration {
        let duration = start.instant.duration_until(self.instant);
        if !self.leap_second && !start.leap_second {
            return duration;
        }
        let end_clock = epoch_seconds(self.instant).rem_euclid(86_400);
        let start_clock = epoch_seconds(start.instant).rem_euclid(86_400);
        let adjustment = match end_clock.cmp(&start_clock) {
            Ordering::Greater => i64::from(self.leap_second),
            Ordering::Less => -i64::from(start.leap_second),
            Ordering::Equal => i64::from(self.leap_second) - i64::from(start.leap_second),
        };
        duration + SignedDuration::from_secs(adjustment)
    }
}

impl From<Timestamp> for EvidenceTimestamp {
    fn from(instant: Timestamp) -> Self {
        Self {
            instant,
            leap_second: false,
        }
    }
}

impl Ord for EvidenceTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        instant_order_key(self.instant, self.leap_second)
            .cmp(&instant_order_key(other.instant, other.leap_second))
    }
}

impl PartialOrd for EvidenceTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for EvidenceTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&utc_string_with_leap(self.instant, self.leap_second))
    }
}

impl Serialize for EvidenceTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&utc_string_with_leap(self.instant, self.leap_second))
    }
}

impl<'de> Deserialize<'de> for EvidenceTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let (instant, leap_second) =
            parse_legacy_json_timestamp(&text).map_err(serde::de::Error::custom)?;
        Self::new(instant, leap_second)
            .ok_or_else(|| serde::de::Error::custom("leap marker requires UTC second 59"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(raw: &str) -> EvidenceTimestamp {
        serde_json::from_value(serde_json::json!(raw)).unwrap()
    }

    #[test]
    fn leap_markers_preserve_order_and_endpoint_duration() {
        let regular = evidence("1969-12-31T23:59:59.900Z");
        let leap = evidence("1969-12-31T23:59:60.100Z");
        let midnight = evidence("1970-01-01T00:00:00.200Z");
        assert!(regular < leap && leap < midnight);
        assert_eq!(leap.duration_since(regular).as_millis(), 200);
        assert_eq!(midnight.duration_since(leap).as_millis(), 100);
        assert_eq!(leap.duration_since(midnight).as_millis(), -100);
        assert_eq!(midnight.duration_since(regular).as_millis(), 300);
    }
}
