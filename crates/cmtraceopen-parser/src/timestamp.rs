//! Timestamp formats shared by parser evidence and desktop IPC.
mod evidence;
pub use evidence::EvidenceTimestamp;

use std::sync::LazyLock;

use jiff::{
    civil::DateTime,
    tz::{AmbiguousOffset, Offset, TimeZone},
    SignedDuration, Timestamp,
};
use regex::Regex;
use serde::{Serialize, Serializer};

/// Native Windows includes the transition endpoint in the preceding offset interval.
pub(crate) fn local_clock_offset(zone: &TimeZone, wall: DateTime) -> AmbiguousOffset {
    let current = zone.to_ambiguous_timestamp(wall).offset();
    #[cfg(windows)]
    if wall.subsec_nanosecond() == 0 {
        if let Ok(previous) = wall.checked_sub(jiff::SignedDuration::from_nanos(1)) {
            match (zone.to_ambiguous_timestamp(previous).offset(), current) {
                (prior @ AmbiguousOffset::Unambiguous { .. }, AmbiguousOffset::Gap { .. })
                | (prior @ AmbiguousOffset::Fold { .. }, AmbiguousOffset::Unambiguous { .. }) => {
                    return prior
                }
                _ => {}
            }
        }
    }
    current
}

/// Choose the earlier offset for a repeated wall clock and return None for a gap.
pub fn earlier_local_offset(zone: &TimeZone, wall: DateTime) -> Option<Offset> {
    match local_clock_offset(zone, wall) {
        AmbiguousOffset::Unambiguous { offset } | AmbiguousOffset::Fold { before: offset, .. } => {
            Some(offset)
        }
        AmbiguousOffset::Gap { .. } => None,
    }
}

/// Parse an RFC 3339 instant with an explicit offset. Evidence paths also accept
/// a space between the date and time and truncate excess fractional digits.
pub fn parse_rfc3339(input: &str) -> Result<Timestamp, &'static str> {
    parse_rfc3339_with_leap(input).map(|(instant, _)| instant)
}

/// Parse an RFC 3339 instant and report whether the source recorded second 60.
pub fn parse_rfc3339_with_leap(input: &str) -> Result<(Timestamp, bool), &'static str> {
    parse_offset_timestamp(input, false)
}

/// Make a parsing copy when a recorded fraction exceeds nanosecond precision.
pub(crate) fn truncate_fraction_to_nanoseconds(input: &str) -> std::borrow::Cow<'_, str> {
    let mut normalized = std::borrow::Cow::Borrowed(input);
    if let Some((whole, tail)) = input.split_once('.') {
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 9 {
            let start = whole.len() + 1;
            normalized
                .to_mut()
                .replace_range(start + 9..start + digits, "");
        }
    }
    normalized
}

/// Read a normalized field, including a signed UTC year emitted by our formatter.
pub(crate) fn parse_normalized_utc_with_leap(
    input: &str,
) -> Result<(Timestamp, bool), &'static str> {
    parse_offset_timestamp(input, true)
}

fn parse_offset_timestamp(
    input: &str,
    allow_normalized_year: bool,
) -> Result<(Timestamp, bool), &'static str> {
    static SYNTAX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\A(?P<negative_year>-)?(?P<year>[0-9]{4})-[0-9]{2}-[0-9]{2}",
            r"(?P<separator>[Tt ])[0-9]{2}:[0-9]{2}:(?P<second>[0-9]{2})",
            r"(?:\.[0-9]+)?(?:[Zz]|[+\-\x{2212}](?:[01][0-9]|2[0-3]):[0-5][0-9])\z"
        ))
        .expect("valid offset timestamp syntax")
    });
    const INVALID: &str = "invalid RFC 3339 timestamp";
    let captures = SYNTAX.captures(input).ok_or(INVALID)?;
    let negative_year = captures.name("negative_year").is_some();
    if negative_year
        && (!allow_normalized_year
            || &captures["year"] == "0000"
            || &captures["separator"] != "T"
            || !input.ends_with('Z'))
    {
        return Err(INVALID);
    }
    let leap = &captures["second"] == "60";
    let mut normalized = truncate_fraction_to_nanoseconds(input);
    if let Some(index) = normalized.find('\u{2212}') {
        normalized
            .to_mut()
            .replace_range(index..index + '\u{2212}'.len_utf8(), "-");
    }
    if negative_year {
        // Jiff parses signed years with six digits.
        normalized.to_mut().insert_str(1, "00");
    }
    normalized
        .parse()
        .map(|instant| (instant, leap))
        .map_err(|_| INVALID)
}

/// Read the leap marker from a validated civil clock without an offset suffix.
pub fn clock_has_leap_second(clock: &str) -> bool {
    clock.rsplit_once(':').is_some_and(|(_, second)| {
        second
            .trim_start()
            .split(|ch: char| ch == '.' || ch.is_ascii_whitespace())
            .next()
            == Some("60")
    })
}

/// Parse a timestamp and retain its source offset for local calendar comparisons.
pub fn parse_rfc3339_zoned(input: &str) -> Result<jiff::ZonedDateTime, &'static str> {
    parse_rfc3339_zoned_with_leap(input).map(|(zoned, _)| zoned)
}

/// Parse a timestamp with its source offset and its recorded leap marker.
pub fn parse_rfc3339_zoned_with_leap(
    input: &str,
) -> Result<(jiff::ZonedDateTime, bool), &'static str> {
    let (instant, leap) = parse_rfc3339_with_leap(input)?;
    let offset = if input.ends_with(['Z', 'z']) {
        Offset::UTC
    } else {
        // The RFC 3339 parser has validated the trailing signed HH:MM.
        let suffix = &input[input.len() - 5..];
        let hours: i32 = suffix[0..2].parse().map_err(|_| "invalid offset hour")?;
        let minutes: i32 = suffix[3..].parse().map_err(|_| "invalid offset minute")?;
        let seconds = hours * 3600 + minutes * 60;
        Offset::from_seconds(if !input[..input.len() - 5].ends_with('+') {
            -seconds
        } else {
            seconds
        })
        .map_err(|_| "invalid offset")?
    };
    Ok((instant.to_zoned_datetime(offset.to_time_zone()), leap))
}

/// Whole milliseconds since the Unix epoch, rounded down for pre-epoch evidence.
pub fn epoch_millis(value: Timestamp) -> i64 {
    value.as_nanosecond().div_euclid(1_000_000) as i64
}

/// Whole seconds since the Unix epoch, rounded down for pre-epoch evidence.
pub fn epoch_seconds(value: Timestamp) -> i64 {
    value.as_nanosecond().div_euclid(1_000_000_000) as i64
}

/// Order leap seconds after all ordinary fractions of the preceding second.
pub fn instant_order_key(value: Timestamp, leap_second: bool) -> (i64, bool, Timestamp) {
    (epoch_seconds(value), leap_second, value)
}

/// Preserve UTC calendar elapsed arithmetic by adjusting explicit leap endpoints by time of day.
pub(crate) fn evidence_duration_since(
    end: Timestamp,
    end_leap: bool,
    start: Timestamp,
    start_leap: bool,
) -> SignedDuration {
    let duration = end.duration_since(start);
    if !end_leap && !start_leap {
        return duration;
    }
    let end_clock = epoch_seconds(end).rem_euclid(86_400);
    let start_clock = epoch_seconds(start).rem_euclid(86_400);
    let adjustment = match end_clock.cmp(&start_clock) {
        std::cmp::Ordering::Greater => i64::from(end_leap),
        std::cmp::Ordering::Less => -i64::from(start_leap),
        std::cmp::Ordering::Equal => i64::from(end_leap) - i64::from(start_leap),
    };
    duration + SignedDuration::from_secs(adjustment)
}

fn fraction_precision(value: Timestamp) -> usize {
    let nanos = value.subsec_nanosecond();
    if nanos == 0 {
        0
    } else if nanos % 1_000_000 == 0 {
        3
    } else if nanos % 1_000 == 0 {
        6
    } else {
        9
    }
}

/// UTC timestamp with the fractional precision used by the evidence JSON contract.
pub fn utc_string(value: Timestamp) -> String {
    utc_string_with_precision(value, false, fraction_precision(value))
}

/// UTC timestamp for fields whose contract spells the offset as +00:00.
pub fn offset_string(value: Timestamp) -> String {
    let mut formatted = utc_string(value);
    formatted.pop(); // UTC Timestamp display always ends in Z.
    formatted.push_str("+00:00");
    formatted
}

pub fn serialize_utc<S: Serializer>(value: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&utc_string(*value))
}

pub mod optional_utc {
    use super::*;
    use serde::{Deserialize, Deserializer};

    pub fn serialize<S: Serializer>(
        value: &Option<Timestamp>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.map(utc_string).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| {
                parse_legacy_json_timestamp(&text)
                    .map(|(instant, _)| instant)
                    .map_err(serde::de::Error::custom)
            })
            .transpose()
    }
}

/// Historical JSON accepts single-digit components, whitespace padding, UTC,
/// and compact offsets as well as the evidence parser's RFC 3339 syntax.
fn parse_legacy_json_timestamp(text: &str) -> Result<(Timestamp, bool), &'static str> {
    if let Ok(parsed) = parse_rfc3339_with_leap(text) {
        return Ok(parsed);
    }
    static LEGACY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\A\s*([+-][0-9]+|[0-9]{1,4})\s*-\s*([0-9]{1,2})\s*-\s*([0-9]{1,2})",
            r"[Tt ]\s*([0-9]{1,2})\s*:\s*([0-9]{1,2})\s*:\s*([0-9]{1,2})",
            r"(?:\.([0-9]+))?\s*(?:(?i:utc|z)|([+\-\x{2212}])([0-9]{2})[:\s]*([0-5][0-9]))\s*\z"
        ))
        .expect("valid legacy JSON timestamp syntax")
    });
    const INVALID: &str = "invalid timestamp";
    let parts = LEGACY.captures(text).ok_or(INVALID)?;
    let year: i16 = parts[1].parse().map_err(|_| INVALID)?;
    let year = if year < 0 {
        format!("{year:07}")
    } else {
        format!("{year:04}")
    };
    let fraction = parts.get(7).map_or("", |part| part.as_str());
    let fraction = &fraction[..fraction.len().min(9)];
    let dot = if fraction.is_empty() { "" } else { "." };
    let offset = match parts.get(8) {
        None => "Z".to_string(),
        Some(sign) => {
            let sign = if sign.as_str() == "+" { '+' } else { '-' };
            let hour: u8 = parts[9].parse().map_err(|_| INVALID)?;
            if hour >= 24 {
                return Err(INVALID);
            }
            format!("{sign}{hour:02}:{}", &parts[10])
        }
    };
    format!(
        "{year}-{:0>2}-{:0>2}T{:0>2}:{:0>2}:{:0>2}{dot}{fraction}{offset}",
        &parts[2], &parts[3], &parts[4], &parts[5], &parts[6],
    )
    .parse()
    .map(|instant| (instant, &parts[6] == "60"))
    .map_err(|_| INVALID)
}
/// Normalize the offset and fractional precision while retaining a source leap second.
pub fn rfc3339_utc_string(raw: &str) -> Result<String, &'static str> {
    let (instant, leap) = parse_rfc3339_with_leap(raw)?;
    Ok(utc_string_with_leap(instant, leap))
}

/// Format a UTC instant and restore the leap marker observed in its source text.
pub fn utc_string_with_leap(instant: Timestamp, leap: bool) -> String {
    utc_string_with_precision(instant, leap, fraction_precision(instant))
}

pub(crate) fn utc_string_with_precision(
    instant: Timestamp,
    leap: bool,
    precision: usize,
) -> String {
    let mut utc = format!("{instant:.precision$}");
    // Jiff renders negative years with six digits. Existing evidence uses four.
    if utc.starts_with("-00") {
        utc.drain(1..3);
    }
    if leap {
        // The UTC offset has minute precision, so a local :60 is also a UTC :60.
        let seconds = utc.rfind(':').expect("timestamp includes seconds") + 1;
        utc.replace_range(seconds..seconds + 2, "60");
    }
    utc
}

/// Milliseconds include the extra second encoded by an RFC 3339 leap marker.
pub fn rfc3339_millis(raw: &str) -> Result<i64, &'static str> {
    let (instant, leap) = parse_rfc3339_with_leap(raw)?;
    Ok(epoch_millis(instant) + i64::from(leap) * 1_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[test]
    fn offset_leap_second_preserves_spelling_and_epoch_carry() {
        let raw = "1970-01-01T00:59:60.120+01:00";
        assert_eq!(rfc3339_utc_string(raw).unwrap(), "1969-12-31T23:59:60.120Z");
        assert_eq!(rfc3339_millis(raw).unwrap(), 120);
        assert_eq!(rfc3339_millis("1969-12-31T23:59:59.9999Z").unwrap(), -1);
    }

    #[derive(serde::Deserialize, Serialize)]
    struct Evidence {
        #[serde(default, with = "optional_utc")]
        instant: Option<Timestamp>,
    }

    #[test]
    fn timestamp_json_preserves_wire_precision_and_nulls() {
        assert_eq!(
            serde_json::to_string(&Evidence { instant: None }).unwrap(),
            r#"{"instant":null}"#
        );
        for (input, expected) in [
            ("1969-12-31T19:00:00-05:00", "1970-01-01T00:00:00Z"),
            ("1969-12-31T23:59:59.100Z", "1969-12-31T23:59:59.100Z"),
            (
                "2026-01-01T01:30:00.010100+01:30",
                "2026-01-01T00:00:00.010100Z",
            ),
            (
                "2026-01-01T00:00:00.000000010Z",
                "2026-01-01T00:00:00.000000010Z",
            ),
        ] {
            let ts = input.parse().unwrap();
            assert_eq!(
                serde_json::to_string(&Evidence { instant: Some(ts) }).unwrap(),
                format!(r#"{{"instant":"{expected}"}}"#)
            );
            assert_eq!(offset_string(ts), expected.replace('Z', "+00:00"));
        }
    }

    #[test]
    fn optional_timestamp_reads_existing_evidence_and_nulls() {
        for input in [
            "1969-12-31T23:59:59.99999999992Z",
            "1969-12-31 18:59:59.999999999\u{2212}0500",
            "1969-12-31 23:59:59.999999999 UTC",
        ] {
            let json = serde_json::json!({ "instant": input });
            let value: Evidence = serde_json::from_value(json).unwrap();
            let instant = value.instant.unwrap();
            assert_eq!(epoch_seconds(instant), -1);
            assert_eq!(epoch_millis(instant), -1);
        }
        for json in [r#"{}"#, r#"{"instant":null}"#] {
            assert!(serde_json::from_str::<Evidence>(json)
                .unwrap()
                .instant
                .is_none());
        }
        for input in ["2026-01-01T00:00:00Z[UTC]", "2026-01-01T00:00Z", "invalid"] {
            assert!(
                serde_json::from_value::<Evidence>(serde_json::json!({ "instant": input }))
                    .is_err()
            );
        }
    }

    #[test]
    fn negative_year_json_round_trip_preserves_year_width() {
        let value: EvidenceTimestamp = serde_json::from_str(r#""-0001-01-01T00:00:00Z""#).unwrap();
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            r#""-0001-01-01T00:00:00Z""#
        );
    }
    #[test]
    fn unicode_minus_is_only_an_offset_sign() {
        let zoned = parse_rfc3339_zoned("1969-12-31T23:59:59.999\u{2212}02:30").unwrap();
        assert_eq!(zoned.offset().seconds(), -9000);
        assert_eq!(epoch_millis(zoned.timestamp()), 8_999_999);
        assert!(parse_rfc3339("1970\u{2212}01-01T00:00:00Z").is_err());
    }
}
