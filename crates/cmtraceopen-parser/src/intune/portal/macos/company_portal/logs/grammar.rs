//! Record grammar, byte decoding, and structural field extraction.
//!
//! The grammar is the Microsoft macOS house format shared with
//! [`crate::parser::intune_macos`]:
//!
//! ```text
//! YYYY-MM-DD HH:MM:SS:mmm | Process | S | ThreadID | Component | Message
//! ```
//!
//! It is re-expressed here (rather than imported) because this module needs the
//! individual captures, which the generic parser does not expose. The
//! `grammar_matches_the_generic_intune_macos_parser` test in
//! `tests/company_portal_macos_logs.rs` pins the two definitions together.

use std::sync::OnceLock;

use regex::Regex;

use super::models::{PortalDecodedText, PortalEncoding, COMPANY_PORTAL_PROCESS_TOKENS};
use crate::models::log_entry::Severity;

/// Full record grammar. Groups: y, mo, d, h, mi, s, ms, process, severity,
/// thread, component, message.
fn record_head_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(concat!(
            r"^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2}):(\d{3})",
            r"\s*\|\s*([^|]+?)\s*", // process
            r"\|\s*([A-Z])\s*",     // severity letter
            r"\|\s*(\d+)\s*",       // thread id
            r"\|\s*([^|]+?)\s*",    // component
            r"\|\s*(.*)",           // message (rest of line)
        ))
        .expect("Company Portal macOS record grammar must compile")
    })
}

/// Probe for "this line intends to start a record", used to separate malformed
/// record starts from genuine continuation lines.
fn record_start_probe_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}")
            .expect("Company Portal record-start probe must compile")
    })
}

/// Version banner, anchored at the start of a structural message field.
fn version_banner_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        // The captured version is exported verbatim. Exclude dotted quads and
        // require the entire message to match a declaration.
        Regex::new(concat!(
            r"^Company Portal version ([0-9]+(?:\.[0-9]+){1,2}(?:-preview\.[0-9]+)?)",
            r"(?: \(build (?:[0-9]+\.[0-9]+|unknown)\)",
            r"(?: starting on macOS [0-9]+(?:\.[0-9]+){1,2})?)?\z",
        ))
        .expect("Company Portal version banner pattern must compile")
    })
}

/// Activity correlation id, anchored at the start of a structural message field.
fn activity_id_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"^\[activityId=([0-9A-Za-z._:-]{1,128})\]")
            .expect("Company Portal activity-id pattern must compile")
    })
}

/// Structural fields of one record head.
///
/// The timestamp is carried as source text only. Deriving an instant or a
/// rendered form is the projection's job (`parse::to_log_entries`), which works
/// from `PortalTimestamp::raw_text`; computing them here as well would be per
/// record work that nothing reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortalRecordHead {
    pub raw_timestamp: String,
    pub process: String,
    pub severity_letter: String,
    pub thread_id: Option<u32>,
    pub component: String,
    pub message: String,
}

/// Parse a physical line as a record head. Returns `None` when the line does not
/// satisfy the full grammar.
pub(crate) fn parse_record_head(line: &str) -> Option<PortalRecordHead> {
    let trimmed = line.trim_end();
    let caps = record_head_re().captures(trimmed)?;

    // `raw_timestamp` must be the source text, not a re-rendering of the parsed
    // numbers. The grammar tolerates multiple spaces or a tab between the date
    // and the time, so reconstructing with a single space silently rewrote the
    // evidence that `PortalTimestamp::raw_text` promises to preserve verbatim.
    // Take the matched span from the first date group to the last time group.
    let raw_timestamp = match (caps.get(1), caps.get(7)) {
        (Some(first), Some(last)) => trimmed[first.start()..last.end()].to_string(),
        // Both groups are mandatory in the grammar, so this is unreachable
        // today. Falling back beats panicking if the pattern is ever edited.
        _ => trimmed
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" "),
    };

    Some(PortalRecordHead {
        raw_timestamp,
        process: caps
            .get(8)
            .map(|m| m.as_str().trim())
            .unwrap_or("")
            .to_string(),
        // Every group here is mandatory in the grammar, so no fallback is
        // reachable today. They stay empty rather than substituting a plausible
        // value: this one used to fall back to `"I"`, which would have reported a
        // record as having *declared* Informational severity if the group were
        // ever made optional. `severity_from_letter` already maps an
        // unrecognised letter to `Info`, so the rendered severity is unchanged
        // and only the fabricated claim goes away.
        severity_letter: caps.get(9).map(|m| m.as_str()).unwrap_or("").to_string(),
        thread_id: caps.get(10).and_then(|m| m.as_str().parse().ok()),
        component: caps
            .get(11)
            .map(|m| m.as_str().trim())
            .unwrap_or("")
            .to_string(),
        message: caps
            .get(12)
            .map(|m| m.as_str().trim_end())
            .unwrap_or("")
            .to_string(),
    })
}

/// True when a line looks like a record start, whether or not it is well formed.
pub(crate) fn looks_like_record_start(line: &str) -> bool {
    record_start_probe_re().is_match(line)
}

/// True when a line satisfies the full record grammar.
pub fn is_record_line(line: &str) -> bool {
    record_head_re().is_match(line.trim_end())
}

/// True when a structural process field identifies Company Portal.
///
/// Matching is exact and case-sensitive against
/// [`COMPANY_PORTAL_PROCESS_TOKENS`]; free message text is never consulted.
pub fn is_company_portal_process(process: &str) -> bool {
    COMPANY_PORTAL_PROCESS_TOKENS.contains(&process)
}

/// Map the structural severity letter to a [`Severity`].
///
/// `E` and `W` match [`crate::parser::intune_macos`], and unknown letters fall
/// back to `Info` as it does. Message text is never sniffed.
///
/// `F` is a deliberate divergence: the generic parser has no arm for it, so it
/// would land in the `Info` fallback. `Severity` has no "unknown" variant, so
/// some value must be chosen, and rendering a fatal record as `Info` would bury
/// the single most important line in a troubleshooting log. Upgrading an
/// unobserved letter to `Error` is the safe direction to be wrong in; the
/// reverse is not. No committed fixture exercises `F` yet, so this mapping is
/// asserted directly by `fatal_severity_letter_maps_to_error` rather than by a
/// fixture. If a real capture proves Company Portal never emits `F`, delete the
/// arm and the test together.
pub fn severity_from_letter(letter: &str) -> Severity {
    match letter {
        "E" | "F" => Severity::Error,
        "W" => Severity::Warning,
        _ => Severity::Info,
    }
}

/// A banner must occupy the whole record. Trailing blanks are detached by
/// framing, and a truncated detection sample cannot prove the record ended.
pub(crate) fn record_version_banner(
    message: &str,
    following: &[&str],
    reaches_eof: bool,
) -> Option<String> {
    let version = version_banner(message)?;
    let next = following.iter().find(|line| !line.trim().is_empty());
    let complete = next.map_or(reaches_eof, |line| looks_like_record_start(line));
    complete.then_some(version)
}

/// Extract a version banner from a structural message field.
pub fn version_banner(message: &str) -> Option<String> {
    version_banner_re()
        .captures(message)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

/// Extract an activity id from an anchored `[activityId=...]` message prefix.
///
/// The prefix stays in the message text; the id is additive metadata.
pub fn activity_id(message: &str) -> Option<String> {
    activity_id_re()
        .captures(message)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

/// Split decoded text into physical lines, tolerating CRLF and a trailing
/// newline. Line content is returned verbatim apart from the line terminator.
pub(crate) fn split_physical_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

/// Decode raw artifact bytes.
///
/// BOM-marked UTF-8/UTF-16 is honoured, otherwise UTF-8 is attempted and
/// Windows-1252 is the fallback (the repo-wide convention).
pub fn decode_log_bytes(bytes: &[u8]) -> PortalDecodedText {
    if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(bytes) {
        let kind = match encoding.name() {
            "UTF-8" => Some(PortalEncoding::Utf8Bom),
            "UTF-16LE" => Some(PortalEncoding::Utf16Le),
            "UTF-16BE" => Some(PortalEncoding::Utf16Be),
            _ => None,
        };
        if let Some(kind) = kind {
            let (text, had_replacement_chars) =
                encoding.decode_without_bom_handling(&bytes[bom_len..]);
            return PortalDecodedText {
                text: text.into_owned(),
                encoding: kind,
                had_bom: true,
                had_replacement_chars,
            };
        }
    }

    match core::str::from_utf8(bytes) {
        Ok(text) => PortalDecodedText {
            text: text.to_string(),
            encoding: PortalEncoding::Utf8,
            had_bom: false,
            had_replacement_chars: false,
        },
        Err(_) => {
            let (text, had_replacement_chars) =
                encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes);
            PortalDecodedText {
                text: text.into_owned(),
                encoding: PortalEncoding::Windows1252Fallback,
                had_bom: false,
                had_replacement_chars,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str =
        "2026-05-12 08:14:20:104 | CompanyPortal | I | 261481 | AppDelegate | started";

    #[test]
    fn parses_structural_fields() {
        let head = parse_record_head(SAMPLE).expect("sample must parse");
        assert_eq!(head.process, "CompanyPortal");
        assert_eq!(head.severity_letter, "I");
        assert_eq!(head.thread_id, Some(261481));
        assert_eq!(head.component, "AppDelegate");
        assert_eq!(head.message, "started");
        assert_eq!(head.raw_timestamp, "2026-05-12 08:14:20:104");
    }

    #[test]
    fn truncated_line_is_a_record_start_but_not_a_record() {
        let truncated = "2026-05-12 08:16:01:4 | CompanyPortal | I | 26149";
        assert!(looks_like_record_start(truncated));
        assert!(parse_record_head(truncated).is_none());
    }

    #[test]
    fn continuation_line_is_not_a_record_start() {
        assert!(!looks_like_record_start("  UserInfo={"));
    }

    #[test]
    fn severity_comes_from_the_letter_only() {
        assert_eq!(severity_from_letter("E"), Severity::Error);
        assert_eq!(severity_from_letter("W"), Severity::Warning);
        assert_eq!(severity_from_letter("I"), Severity::Info);
        assert_eq!(severity_from_letter("X"), Severity::Info);
    }

    #[test]
    fn version_and_activity_are_anchored() {
        assert_eq!(
            version_banner("Company Portal version 5.2504.0 (build 2504.12)").as_deref(),
            Some("5.2504.0")
        );
        assert!(version_banner("mentions Company Portal version 5.2504.0").is_none());
        assert_eq!(
            activity_id("[activityId=abc-123] doing work").as_deref(),
            Some("abc-123")
        );
        assert!(activity_id("doing work [activityId=abc-123]").is_none());
    }

    #[test]
    fn decodes_utf8_bom_and_windows_1252_fallback() {
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(b"line");
        let decoded = decode_log_bytes(&utf8_bom);
        assert_eq!(decoded.encoding, PortalEncoding::Utf8Bom);
        assert_eq!(decoded.text, "line");
        assert!(decoded.had_bom);

        let latin1 = [b'c', b'a', b'f', 0xE9];
        let decoded = decode_log_bytes(&latin1);
        assert_eq!(decoded.encoding, PortalEncoding::Windows1252Fallback);
        assert_eq!(decoded.text, "café");
    }

    #[test]
    fn splits_lines_without_inventing_a_trailing_line() {
        assert_eq!(split_physical_lines("a\nb\n"), vec!["a", "b"]);
        assert_eq!(split_physical_lines("a\r\nb"), vec!["a", "b"]);
        assert!(split_physical_lines("").is_empty());
    }
}
