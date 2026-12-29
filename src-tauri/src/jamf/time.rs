//! Timestamp normalization for the JAMF log parsers.

use cmtraceopen_parser::timestamp::earlier_local_offset;
use jiff::{
    civil::DateTime,
    tz::{Offset, TimeZone},
    Timestamp,
};

/// Resolves a naive local timestamp to a UTC instant.
///
/// `jamf.log` (syslog style) and `selfservice.log` both record the host's local
/// wall clock with no offset, so treating the naive value as UTC — as this
/// module previously did — skewed every event by the local offset and made JAMF
/// events unalignable with sources that do carry an offset.
///
/// The log carries no zone, so the host's current zone is the only signal
/// available. Two edge cases have to be chosen explicitly:
///
/// * **Ambiguous** (the repeated hour when DST ends): take the earlier instant,
///   which keeps a log read top-to-bottom monotonic.
/// * **Nonexistent** (the skipped hour when DST begins): the clock time never
///   occurred locally, so fall back to interpreting it as UTC rather than
///   inventing a nearby instant and silently misreporting it.
pub fn local_naive_to_utc(naive: DateTime) -> Option<Timestamp> {
    earlier_local_offset(&TimeZone::system(), naive)
        .unwrap_or(Offset::UTC)
        .to_timestamp(naive)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    #[test]
    fn converts_using_the_host_offset() {
        let naive = date(2026, 4, 29).at(13, 23, 4, 0);
        let expected = naive
            .to_zoned_datetime(TimeZone::system())
            .unwrap()
            .timestamp();
        assert_eq!(local_naive_to_utc(naive), Some(expected));
    }

    #[test]
    fn is_monotonic_across_ordered_input() {
        let day = date(2026, 7, 30);
        let a = local_naive_to_utc(day.at(1, 0, 0, 0)).unwrap();
        let b = local_naive_to_utc(day.at(2, 0, 0, 0)).unwrap();
        assert!(a < b, "{a} should precede {b}");
    }
}
