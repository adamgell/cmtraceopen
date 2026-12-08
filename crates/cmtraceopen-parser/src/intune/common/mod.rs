//! Shared identity and timestamp handling for Intune workloads.
pub(crate) mod identity;

use jiff::{SignedDuration, Timestamp};

// A POSIX timestamp alone makes :59 and :60 indistinguishable. Compare the
// UTC second, leap marker and fractional part in that order for timestamped evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecordedInstant {
    pub(crate) instant: Timestamp,
    pub(crate) leap: bool,
}

impl Ord for RecordedInstant {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let key = |time: &Self| crate::timestamp::instant_order_key(time.instant, time.leap);
        key(self).cmp(&key(other))
    }
}

impl PartialOrd for RecordedInstant {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl RecordedInstant {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let (instant, leap) = crate::timestamp::parse_rfc3339_with_leap(raw).ok()?;
        Some(Self { instant, leap })
    }

    pub(crate) fn parse_normalized_utc(raw: &str) -> Option<Self> {
        let (instant, leap) = crate::timestamp::parse_normalized_utc_with_leap(raw).ok()?;
        Some(Self { instant, leap })
    }

    pub(crate) fn duration_since(self, other: Self) -> SignedDuration {
        let left = crate::timestamp::epoch_seconds(self.instant);
        let right = crate::timestamp::epoch_seconds(other.instant);
        // Only the endpoints can supply evidence of a leap second. Count the
        // extra second when the interval enters it, in either direction.
        let extra = match left.cmp(&right) {
            std::cmp::Ordering::Less => -i64::from(other.leap),
            std::cmp::Ordering::Equal => i64::from(self.leap) - i64::from(other.leap),
            std::cmp::Ordering::Greater => i64::from(self.leap),
        };
        self.instant.duration_since(other.instant) + SignedDuration::from_secs(extra)
    }

    pub(crate) fn utc_string(self) -> String {
        crate::timestamp::utc_string_with_leap(self.instant, self.leap)
    }
}
