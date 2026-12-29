//! Evidence-backed operational diagnosis for normalized Windows events and existing source findings.
//!
//! This module is deliberately pure: it accepts already parsed records and findings and returns
//! serializable projections. It does not read files, call Windows APIs, or infer causality from
//! timestamps. Native source references remain tagged so an operator can navigate back to the
//! source-specific evidence that produced a conclusion.

use crate::error_db::lookup::{detect_error_code_spans, lookup_error_code, ErrorLookupResult};
use crate::intune::apps::windows::common::{
    blank_redaction_tokens, is_redaction_token, redact_text, redact_text_parts,
    split_leading_token, MAX_REDACTION_TEXT_BYTES, REDACTION_OVERSIZE_MARKER,
};
use crate::intune::apps::windows::ime::models::{EventLogChannel, EventLogEntry, EventLogSeverity};
use crate::intune::common::identity::guid_re;
use crate::intune::enrollment::windows::esp::{
    EspDiagnosticFinding, EspEvidenceRef, EspFindingConfidence, EspFindingSeverity,
};
use crate::intune::evidence::{
    IntuneEvidenceRef, IntuneFinding, IntuneFindingConfidence, IntuneFindingSeverity,
};
use crate::models::log_entry::{LogEntry, Severity};
use crate::sccm::{SccmConfidence, SccmEvidenceRef, SccmFinding, SccmFindingClass};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

fn redact_labeled_value(label: &str, value: &str) -> String {
    let prefix = format!("{label}=");
    let redacted = redact_text(&format!("{prefix}{value}"));
    redacted
        .strip_prefix(&prefix)
        .unwrap_or(&redacted)
        .to_owned()
}

/// A source reference retained without flattening the source-specific evidence contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
#[non_exhaustive]
pub enum EvidenceRef {
    Intune(IntuneEvidenceRef),
    Esp(EspEvidenceRef),
    Sccm(SccmEvidenceRef),
    DsregcmdRaw(String),
    TextLog(TextLogEvidenceRef),
    Event(EventEvidenceRef),
}

type SummaryEvidence<'a> = BTreeMap<(String, Option<&'a str>), (&'a EvidenceRef, Option<u32>)>;

impl EvidenceRef {
    /// Wraps an Intune-native evidence reference.
    pub fn from_intune(value: IntuneEvidenceRef) -> Self {
        Self::Intune(value)
    }

    /// Wraps an ESP-native evidence reference.
    pub fn from_esp(value: EspEvidenceRef) -> Self {
        Self::Esp(value)
    }

    /// Wraps an SCCM-native evidence reference.
    pub fn from_sccm(value: SccmEvidenceRef) -> Self {
        Self::Sccm(value)
    }

    /// Wraps a raw dsregcmd evidence reference.
    pub fn from_dsreg_raw(value: impl Into<String>) -> Self {
        Self::DsregcmdRaw(value.into())
    }
    /// Wraps a normalized text-log evidence reference.
    pub fn from_text_log(value: TextLogEvidenceRef) -> Self {
        Self::TextLog(value)
    }

    /// Creates an event evidence reference from its stable source coordinates.
    pub fn from_event(
        source: impl Into<String>,
        provider: impl Into<String>,
        event_id: u32,
        record_id: u64,
    ) -> Self {
        Self::Event(EventEvidenceRef {
            source: source.into(),
            provider: provider.into(),
            event_id,
            record_id,
            record_id_text: None,
            fallback_identity: None,
            machine: None,
            channel: None,
            activity_id: None,
            input_record_index: None,
        })
    }

    /// A deterministic ID used for deduplication and UI navigation.
    pub fn stable_id(&self) -> String {
        match self {
            Self::Intune(value) => {
                format!("intune:{}:{}", value.source_artifact_id, value.evidence_id)
            }
            Self::Esp(value) => format!("esp:{}:{}", value.source_artifact_id, value.evidence_id),
            Self::Sccm(value) => format!("sccm:{}:{}", value.artifact_id, value.entry_id),
            Self::DsregcmdRaw(value) => format!("dsregcmd:{value}"),
            Self::TextLog(value) => value.stable_id(),
            Self::Event(value) => value.stable_id(),
        }
    }

    fn set_input_record_index(&mut self, index: Option<u32>) {
        match self {
            Self::Event(event) => event.input_record_index = index,
            Self::TextLog(text) => text.archive_record_index = index,
            _ => {}
        }
    }

    // Distinct input records can share the same source coordinates.
    fn insert_summary<'a>(&'a self, evidence: &mut SummaryEvidence<'a>) {
        let (activity, index) = match self {
            Self::Event(event) => (event.activity_id.as_deref(), event.input_record_index),
            Self::TextLog(text) => (None, text.archive_record_index),
            _ => (None, None),
        };
        let (slot, unique_index) = evidence
            .entry((self.stable_id(), activity))
            .or_insert((self, index));
        // Findings revisit citations. Once ambiguous, the aggregate stays unlinked.
        if *unique_index != index {
            *unique_index = None;
        }
        // Prefer an explicit decimal spelling over None, independent of arrival order.
        match (*slot, self) {
            (Self::Event(old), Self::Event(new)) if old.record_id_text > new.record_id_text => {}
            _ => *slot = self,
        }
    }

    /// Returns the source-native pointer or raw identifier for display and export.
    pub fn source_reference(&self) -> String {
        match self {
            Self::Intune(value) => format!("{}#{}", value.source_artifact_id, value.evidence_id),
            Self::Esp(value) => format!("{}#{}", value.source_artifact_id, value.evidence_id),
            Self::Sccm(value) => {
                let line = match (value.line_start, value.line_end) {
                    (Some(start), Some(end)) => format!(":{start}-{end}"),
                    (Some(start), None) => format!(":{start}"),
                    _ => String::new(),
                };
                format!("{}#{}{}", value.artifact_id, value.entry_id, line)
            }
            Self::DsregcmdRaw(value) => value.clone(),
            Self::TextLog(value) => value.source_reference(),
            Self::Event(value) => value.source_reference(),
        }
    }
}
/// Coordinates for a normalized text-log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextLogEvidenceRef {
    pub source: String,
    pub file_path: String,
    pub line_number: u32,
    pub entry_id: u64,
    /// Zero-based archive record position, absent for standalone or ambiguous citations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_record_index: Option<u32>,
}

impl TextLogEvidenceRef {
    fn stable_id(&self) -> String {
        format!(
            "text:{}:{}:{}",
            self.file_path, self.line_number, self.entry_id
        )
    }

    fn source_reference(&self) -> String {
        format!("{}:{}", self.file_path, self.line_number)
    }
}

/// Coordinates for a normalized event record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventEvidenceRef {
    pub source: String,
    pub provider: String,
    pub event_id: u32,
    pub record_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_id_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_id: Option<String>,
    /// Zero-based position in this session's input records. Null without a unique position.
    pub input_record_index: Option<u32>,
}

impl EventEvidenceRef {
    fn record_identity(&self) -> String {
        self.record_id_text
            .as_deref()
            .filter(|value| {
                let trimmed = value.trim();
                !trimmed.is_empty() && trimmed.chars().any(|character| character != '0')
            })
            .or(self.fallback_identity.as_deref())
            .map(str::to_string)
            .unwrap_or_else(|| self.record_id.to_string())
    }

    /// Returns the deterministic ID used for deduplication and UI navigation.
    pub fn stable_id(&self) -> String {
        let record_id = self.record_identity();
        let machine = self.machine.as_deref().unwrap_or_default();
        let channel = self.channel.as_deref().unwrap_or_default();
        let event_id = self.event_id.to_string();
        let mut id = String::from("event:");
        for value in [
            self.source.as_str(),
            machine,
            channel,
            self.provider.as_str(),
            event_id.as_str(),
            record_id.as_str(),
        ] {
            id.push_str(&value.len().to_string());
            id.push(':');
            id.push_str(value);
        }
        id
    }

    fn source_reference(&self) -> String {
        let mut scope = vec![self.source.as_str()];
        if let Some(machine) = self
            .machine
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            scope.push(machine);
        }
        if let Some(channel) = self
            .channel
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            scope.push(channel);
        }
        format!(
            "{}#{}:{}:{}",
            scope.join("/"),
            self.provider,
            self.event_id,
            self.record_identity()
        )
    }
}

/// Coverage is separate from an assertion about a source's health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum CoverageState {
    Covered,
    Unknown,
    Absent,
    AccessDenied,
    Capped,
    Skipped,
    Unsupported,
    Malformed,
    ParseFailed,
    ProviderDescriptionUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageGap {
    pub id: String,
    pub source: String,
    pub state: CoverageState,
    pub detail: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    /// Ordinals of the caller-supplied coverage gaps this row reports, in the order the caller
    /// passed them; empty for a gap the engine found itself. Rows deduplicated into one carry the
    /// ordinals of all of them. Numbers are not redacted, so a caller can join a row back to its own
    /// input after the display projection has rewritten the row's text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_indices: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum FindingClass {
    ConfirmedFailure,
    LikelyContributor,
    Symptom,
    Recovered,
    ContradictoryEvidence,
    CoverageGap,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum FindingSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum FindingConfidence {
    Unknown,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosisFinding {
    pub finding_id: String,
    pub class: FindingClass,
    pub severity: FindingSeverity,
    pub confidence: FindingConfidence,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    /// Direct evidence references omitted from this finding during response projection.
    pub evidence_omitted: usize,
    #[serde(default)]
    pub coverage_gaps: Vec<CoverageGap>,
    #[serde(default)]
    pub recommended_checks: Vec<String>,
}

fn coverage_id(source: &str, state: CoverageState, detail: &str) -> String {
    format!("coverage:{source}:{state:?}:{detail}")
}

/// Builds a non-assertive finding for an unavailable source.
pub fn finding_for_coverage(
    source: impl Into<String>,
    state: CoverageState,
    detail: String,
) -> DiagnosisFinding {
    let source = source.into();
    let gap_id = coverage_id(&source, state, &detail);
    let gap = CoverageGap {
        id: gap_id.clone(),
        source: source.clone(),
        state,
        detail: detail.clone(),
        evidence: Vec::new(),
        input_indices: Vec::new(),
    };
    DiagnosisFinding {
        finding_id: format!("coverage-gap:{source}:{detail}"),
        class: FindingClass::CoverageGap,
        severity: FindingSeverity::Info,
        confidence: FindingConfidence::Unknown,
        title: format!("{source} evidence coverage is incomplete"),
        summary: detail,
        evidence: Vec::new(),
        evidence_omitted: 0,
        coverage_gaps: vec![gap],
        recommended_checks: vec![format!(
            "Collect or grant access to the {source} evidence source."
        )],
    }
}

/// A token enriched using the existing error database without losing the original spelling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorToken {
    pub raw: String,
    pub decimal: Option<i64>,
    pub hex: Option<String>,
    pub malformed: bool,
    pub found: bool,
    pub description: Option<String>,
    pub category: Option<String>,
}

impl ErrorToken {
    /// Parses a raw token through the shared error database.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        let raw = raw.into();
        let lookup = lookup_error_code(&raw);
        Self::from_lookup(raw, lookup)
    }

    fn from_lookup(raw: String, lookup: ErrorLookupResult) -> Self {
        let malformed = lookup.code_hex.is_empty();
        Self {
            raw,
            decimal: lookup.code_decimal.parse::<i64>().ok(),
            hex: (!lookup.code_hex.is_empty()).then_some(lookup.code_hex),
            malformed,
            found: lookup.found,
            description: (!lookup.description.is_empty()
                && lookup.description != "Unknown error code"
                && lookup.description != "Invalid error code format")
                .then_some(lookup.description),
            category: (!lookup.category.is_empty()).then_some(lookup.category),
        }
    }
}

fn error_token_re() -> &'static Regex {
    static CELL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:0[xX][0-9A-Za-z]+|[-+]?[0-9]{4,}|\b[0-9A-Fa-f]{8}\b)")
            .expect("error token regex")
    });
    &CELL
}

// Identity labels in rendered event data, including the native correlation aliases.
const CORRELATION_ID_NAMES: &[&str] = &[
    "activityid",
    "correlationid",
    "transactionid",
    "eventrecordid",
    "eventrecordidtext",
    "relatedactivityid",
    "parentactivityid",
    "sessionid",
    "session",
    "correlationactivityid",
    "deviceid",
    "aaddeviceid",
    "manageddeviceid",
    "userid",
    "usersid",
    "accountsid",
    "enrollmentid",
    "tenantid",
    "aadtenantid",
    "requestid",
];
const ERROR_CONTEXT_MARKERS: [&str; 6] =
    ["error", "hresult", "code", "status", "failed", "failure"];

fn normalized_id_name(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn is_timestamp_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("TimeCreated") || name.eq_ignore_ascii_case("SystemTime")
}

fn is_xml_metadata_name(name: &str) -> bool {
    CORRELATION_ID_NAMES.contains(&normalized_id_name(name).as_str())
        || is_timestamp_name(name.trim())
        || ["Source Port", "SourcePort"]
            .iter()
            .any(|label| name.trim().eq_ignore_ascii_case(label))
}

fn xml_element_text_len(text: &str, element: &str) -> Option<usize> {
    let mut remaining = text;
    loop {
        let markup = &remaining[remaining.find('<')?..];
        if let Some(cdata) = markup.strip_prefix("<![CDATA[") {
            remaining = &cdata[cdata.find("]]>")? + 3..];
            continue;
        }
        if let Some(comment) = markup.strip_prefix("<!--") {
            remaining = &comment[comment.find("-->")? + 3..];
            continue;
        }
        if let Some(instruction) = markup.strip_prefix("<?") {
            remaining = &instruction[instruction.find("?>")? + 2..];
            continue;
        }
        let closing = markup.strip_prefix("</")?.strip_prefix(element)?;
        let length = text.len() - markup.len();
        return (length > 0 && closing.trim_start().starts_with('>')).then_some(length);
    }
}

fn identity_value_len(input: &str) -> Option<usize> {
    static ASSIGNMENT_VALUE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?ix)\A[\t\x20]*(?:"[^"\r\n]*"|'[^'\r\n]*'|\{[+-]?[a-z0-9_-]+\}|[+-]?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*)"#,
        )
        .expect("diagnosis identifier assignment value regex")
    });
    let value = ASSIGNMENT_VALUE_RE.find(input)?;
    // An empty identity field can be followed by an unquoted error label.
    let spelling = value.as_str().trim_start();
    let rest = input[value.end()..].trim_start_matches([' ', '\t']);
    let starts_status_field = status_field(spelling) && rest.starts_with([':', '=']);
    // A bare outcome word belongs to the identity unless it introduces an error value.
    let hex_argument = rest.as_bytes().get(..8).is_some_and(|word| {
        word.iter().all(u8::is_ascii_hexdigit)
            && rest
                .as_bytes()
                .get(8)
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_')
    });
    let starts_error_field = (rest.starts_with([':', '=', '+', '-'])
        || rest.starts_with(|c: char| c.is_ascii_digit())
        || hex_argument)
        && (spelling.eq_ignore_ascii_case("errorcode")
            || ERROR_CONTEXT_MARKERS
                .iter()
                .any(|label| spelling.eq_ignore_ascii_case(label)));
    if starts_status_field || starts_error_field {
        return None;
    }
    Some(value.end())
}

fn multiline_correlation_value_len(before_key: &str, value: &str) -> Option<usize> {
    const JSON_SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    if !before_key
        .trim_end_matches(JSON_SPACE)
        .ends_with(['{', ','])
    {
        return None;
    }
    let first = value.trim_start_matches(JSON_SPACE).bytes().next()?;
    if !matches!(first, b'"' | b'-' | b'0'..=b'9') {
        return None;
    }
    let mut scalar = serde_json::Deserializer::from_str(value).into_iter::<serde::de::IgnoredAny>();
    scalar.next()?.ok()?;
    let end = scalar.byte_offset();
    // Numeric IDs are integers. Keep the original spelling and byte offsets.
    if first != b'"' && value[..end].contains(['.', 'e', 'E']) {
        return None;
    }
    value[end..]
        .trim_start_matches(JSON_SPACE)
        .starts_with([',', '}'])
        .then_some(end)
}

fn collect_identity_assignment(
    text: &str,
    captures: &regex::Captures<'_>,
    offset: usize,
    ranges: &mut Vec<Range<usize>>,
) {
    let Some(assignment) = captures
        .name("assignment")
        .or_else(|| captures.name("quoted"))
        .or_else(|| captures.name("delimited"))
    else {
        return;
    };
    let field = captures.get(0).expect("field match");
    if ranges
        .last()
        .is_some_and(|range| offset + field.start() < range.end)
        || (captures.name("assignment").is_some() && text[..field.start()].ends_with(['.', '-']))
    {
        return;
    }
    let name = assignment.as_str();
    let normalized = normalized_id_name(name);
    let value = &text[field.end()..];
    let length = if is_timestamp_name(name) && !field.as_str().contains(['\r', '\n']) {
        // Consume the entire unquoted ISO value, including fractional seconds and offsets.
        static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)\A[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?")
                .expect("event timestamp assignment")
        });
        let trimmed = value.trim_start();
        TIMESTAMP
            .find(trimmed)
            .map(|m| value.len() - trimmed.len() + m.end())
            .or_else(|| {
                if trimmed.starts_with(['"', '\'']) {
                    identity_value_len(trimmed).map(|end| value.len() - trimmed.len() + end)
                } else {
                    identity_value_len(value)
                }
            })
    } else if CORRELATION_ID_NAMES.contains(&normalized.as_str()) {
        let record_id = matches!(normalized.as_str(), "eventrecordid" | "eventrecordidtext");
        let inline = value.trim_start_matches([' ', '\t', '\u{a0}']);
        if captures.name("quoted").is_some()
            && field.as_str().ends_with(':')
            && (field.as_str().contains(['\r', '\n']) || inline.starts_with(['\r', '\n']))
        {
            if record_id {
                static RECORD_ID: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r#"\A\s*("[0-9]+"|[0-9]+)\s*[,}]"#).expect("JSON event record ID")
                });
                RECORD_ID
                    .captures(value)
                    .and_then(|c| c.get(1))
                    .map(|m| m.end())
            } else {
                multiline_correlation_value_len(&text[..field.start()], value)
            }
        } else {
            let input = if record_id { inline } else { value };
            identity_value_len(input).map(|end| value.len() - input.len() + end)
        }
    } else {
        None
    };
    if let Some(length) = length {
        let start = offset + field.end();
        ranges.push(start..start + length);
    }
}

fn correlation_id_ranges(message: &str) -> Vec<Range<usize>> {
    static FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
        let spaced_names = CORRELATION_ID_NAMES
            .iter()
            .map(|name| {
                name.chars()
                    .map(|ch| ch.to_string())
                    .collect::<Vec<_>>()
                    .join(r"[\t\x20\xA0_.-]*")
            })
            .collect::<Vec<_>>()
            .join("|");
        // Recognize complete known labels without consuming prose before an inline assignment.
        Regex::new(&format!(
            r#"(?ix)
                <!\[(?-i:CDATA)\[(?P<cdata>(?s:.*?))(?:\]\]>|\z)
                | <(?P<element>(?:[a-z_][a-z0-9_.-]*:)?(?P<tag>[a-z_][a-z0-9_.-]*))
                    (?P<attributes>\s+(?:[^"'<>]|"[^"]*"|'[^']*')*)?/?>
                | (?:^|[;\r\n])[\t\x20\xA0]*(?P<delimited>{spaced_names})[\t\x20\xA0]*[:=]
                | "(?P<quoted>[^"\r\n]+)"(?:[\t\x20\xA0]*[:=]|[\t\x20\r\n]*:)
                | \b(?P<assignment>[a-z_][a-z0-9_.-]*)[\t\x20\xA0]*[:=]
            "#,
        ))
        .expect("diagnosis field boundary regex")
    });
    static ATTRIBUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?ix)\s+(?:[a-z_][a-z0-9_.-]*:)?([a-z_][a-z0-9_.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')"#,
        )
        .expect("diagnosis XML attribute regex")
    });
    let mut ranges: Vec<Range<usize>> = Vec::new();
    for captures in FIELD_RE.captures_iter(message) {
        let field = captures.get(0).expect("field match");
        if ranges.last().is_some_and(|range| field.start() < range.end) {
            continue;
        }
        if let Some(cdata) = captures.name("cdata") {
            // Scan plain assignments once. Embedded markup has no XML semantics here.
            for inner in FIELD_RE.captures_iter(cdata.as_str()) {
                collect_identity_assignment(cdata.as_str(), &inner, cdata.start(), &mut ranges);
            }
            continue;
        }
        let Some(tag) = captures.name("tag") else {
            collect_identity_assignment(message, &captures, 0, &mut ranges);
            continue;
        };
        let value_start = field.end();
        let tag = tag.as_str();
        let mut named_identity = None;
        if let Some(attributes) = captures.name("attributes") {
            for attribute in ATTRIBUTE_RE.captures_iter(attributes.as_str()) {
                let name = &attribute[1];
                let value = attribute
                    .get(2)
                    .or_else(|| attribute.get(3))
                    .expect("attribute value");
                if name.eq_ignore_ascii_case("name") {
                    named_identity.get_or_insert_with(|| {
                        quick_xml::escape::unescape(value.as_str())
                            .is_ok_and(|label| is_xml_metadata_name(&label))
                    });
                } else if is_xml_metadata_name(name) && !value.is_empty() {
                    ranges
                        .push(attributes.start() + value.start()..attributes.start() + value.end());
                }
            }
        }
        let identity_element = named_identity.unwrap_or_else(|| is_xml_metadata_name(tag));
        if identity_element && !field.as_str().ends_with("/>") {
            let after_tag = &message[value_start..];
            let value_length =
                xml_element_text_len(after_tag, &captures["element"]).or_else(|| {
                    // Truncated markup can only claim its first value, leaving neighboring fields searchable.
                    let content = after_tag.trim_start();
                    let value = content.strip_prefix("<![CDATA[").unwrap_or(content);
                    identity_value_len(value).map(|length| after_tag.len() - value.len() + length)
                });
            if let Some(length) = value_length {
                ranges.push(value_start..value_start + length);
            }
        }
    }
    ranges
}

/// Return the byte offset and raw slice of a span reported in UTF-16 units.
fn utf16_slice(value: &str, start: usize, end: usize) -> Option<(usize, &str)> {
    if start >= end {
        return None;
    }
    let mut units = 0usize;
    let mut start_byte = None;
    for (byte, character) in value.char_indices() {
        if units == start {
            start_byte = Some(byte);
        }
        units += character.len_utf16();
        if units == end {
            return start_byte.map(|begin| (begin, &value[begin..byte + character.len_utf8()]));
        }
    }
    None
}
fn has_error_context(message: &str, start: usize, end: usize) -> bool {
    let context_start = message[..start]
        .rfind(['.', ';', '\r', '\n'])
        .map(|index| index + 1)
        .unwrap_or(0);
    let context_end = message[end..]
        .find(['.', ';', '\r', '\n'])
        .map(|index| end + index)
        .unwrap_or(message.len());
    let context = message
        .get(context_start..context_end)
        .unwrap_or_default()
        .to_ascii_lowercase();
    ERROR_CONTEXT_MARKERS
        .iter()
        .any(|marker| context.contains(marker))
}

fn blank_identity_ranges<'a>(message: &'a str, identifiers: &[Vec<Range<usize>>]) -> Cow<'a, str> {
    if identifiers.iter().all(Vec::is_empty) {
        return Cow::Borrowed(message);
    }
    let mut bytes = message.as_bytes().to_vec();
    for range in identifiers.iter().flatten() {
        for byte in &mut bytes[range.clone()] {
            if !matches!(*byte, b'\r' | b'\n') {
                *byte = b' ';
            }
        }
    }
    Cow::Owned(String::from_utf8(bytes).expect("identifier ranges are complete UTF-8 spans"))
}

/// Match GUIDs across XML text, CDATA and character references. Keep the original
/// byte positions and blank horizontal space references so their semicolons
/// do not end the surrounding error clause.
fn xml_error_exclusions(message: &str) -> Vec<Range<usize>> {
    use quick_xml::{events::Event, Reader};

    let mut ranges = Vec::new();
    if !message.contains("<![CDATA[")
        && !message.contains("&#")
        && !message.contains("<!--")
        && !message.contains("<?")
    {
        return ranges;
    }
    let xml = message.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(xml);
    reader.config_mut().allow_dangling_amp = true;
    let mut depth = 0usize;
    let mut text = String::new();
    // Joined start and the byte shifts at the two ends of this part. A single
    // escaped digit can span several bytes in the source.
    let mut offsets = Vec::<(usize, usize, usize)>::new();
    while let Ok(event) = reader.read_event() {
        let end = message.len() - xml.len() + reader.buffer_position() as usize;
        let mut space = None;
        let span = match event {
            // Both forms of markup leave a gap in the source but add no text.
            Event::Comment(_) | Event::PI(_) if depth > 0 => continue,
            Event::Text(body) if depth > 0 => Some(end - body.into_inner().len()..end),
            Event::CData(body) if depth > 0 => {
                let end = end - "]]>".len();
                Some(end - body.into_inner().len()..end)
            }
            Event::GeneralRef(reference) if depth > 0 => {
                let start = end - reference.len() - 2;
                match reference.resolve_char_ref() {
                    Ok(Some(ch)) if ch.is_ascii_hexdigit() || ch == '-' => {
                        offsets.push((text.len(), start - text.len(), end - text.len() - 1));
                        text.push(ch);
                        continue;
                    }
                    Ok(Some(' ' | '\t')) => space = Some(start..end),
                    _ => {}
                }
                None
            }
            Event::Start(_) => {
                depth += 1;
                None
            }
            Event::End(_) if depth > 0 => {
                depth -= 1;
                None
            }
            Event::Eof => break,
            _ => None,
        };
        if let Some(span) = span {
            let shift = span.start - text.len();
            offsets.push((text.len(), shift, shift));
            text.push_str(&message[span]);
            continue;
        }
        if offsets.len() > 1 {
            for matched in guid_re().find_iter(&text) {
                let first = offsets.partition_point(|&(at, _, _)| at <= matched.start()) - 1;
                let last = offsets.partition_point(|&(at, _, _)| at < matched.end()) - 1;
                let range = matched.start() + offsets[first].1..matched.end() + offsets[last].2;
                if range.len() > matched.len() {
                    ranges.push(range);
                }
            }
        }
        // Preserve source order for the overlap search.
        ranges.extend(space);
        text.clear();
        offsets.clear();
    }
    ranges
}

fn error_exclusion_ranges(message: &str, xml_start: usize) -> [Vec<Range<usize>>; 4] {
    // Rendered prose may contain malformed markup. Start a fresh reader at
    // the provider boundary while retaining offsets in the combined message.
    let (rendered, provider) = message.split_at(xml_start);
    let mut xml = xml_error_exclusions(rendered);
    xml.extend(
        xml_error_exclusions(provider)
            .into_iter()
            .map(|range| xml_start + range.start..xml_start + range.end),
    );
    static SOURCE_PORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?imR)(?:^|[,;])[ \t]*Source[ \t]*Port[ \t]*[:=][ \t]*([0-9]+)\b")
            .expect("source port field regex")
    });
    let guids = guid_re()
        .find_iter(message)
        .map(|matched| matched.range())
        .collect();
    let ports = SOURCE_PORT
        .captures_iter(message)
        .map(|caps| caps.get(1).expect("port digits").range())
        .collect();
    [guids, correlation_id_ranges(message), ports, xml]
}

/// Mask provider credentials and identities without changing diagnostic prose or code casing.
pub fn redact_event_message(message: &str) -> String {
    if message.len() > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }
    if contains_xml_markup(message) {
        redact_diagnostic_xml(message)
    } else {
        redact_text(message)
    }
}

/// Prepare an event message for whole-token matching against known error codes.
/// Blank only excluded spans so another occurrence of the same code remains searchable.
pub fn error_code_search_text(message: &str) -> String {
    let projected = redact_event_message(message);
    if projected == REDACTION_OVERSIZE_MARKER {
        return String::new();
    }
    let visible = blank_redaction_tokens(&projected);
    let mut text =
        blank_identity_ranges(&visible, &error_exclusion_ranges(&visible, visible.len()))
            .into_owned();
    text.make_ascii_lowercase();
    text
}

/// Enrich every plausible error token in a message. Known spans are consulted first through the
/// shared detector; the wider token scan then keeps unknown and malformed forms lossless too.
pub fn enrich_error_tokens(message: &str) -> Vec<ErrorToken> {
    enrich_event_tokens(message, message.len())
}

fn enrich_event_tokens(message: &str, xml_start: usize) -> Vec<ErrorToken> {
    let identifiers = error_exclusion_ranges(message, xml_start);
    let overlaps_identifier = |start, end| {
        identifiers.iter().any(|ranges| {
            let index = ranges.partition_point(|range| range.end <= start);
            ranges.get(index).is_some_and(|range| range.start < end)
        })
    };
    let token_input = blank_redaction_tokens(message);
    let message = token_input.as_ref();
    // Exclude identifier text from context without moving byte offsets. Keep the
    // scanner input separate so the shared detector's UTF-16 spans stay valid.
    let context = blank_identity_ranges(message, &identifiers);
    let mut matches_known = crate::error_db::lookup::code_token_matcher(message);
    let mut candidates = detect_error_code_spans(message)
        .into_iter()
        .filter_map(|span| {
            let (start, raw) = utf16_slice(message, span.start, span.end)?;
            let end = start + raw.len();
            (!overlaps_identifier(start, end) && matches_known(start, end, true))
                .then(|| (start, raw.to_string()))
        })
        .collect::<Vec<_>>();
    let mut matches_code = crate::error_db::lookup::code_token_matcher(message);
    candidates.extend(error_token_re().find_iter(message).filter_map(|matched| {
        // The token regex can include a sign just before a GUID's first group.
        if overlaps_identifier(matched.start(), matched.end()) {
            return None;
        }
        let raw = matched.as_str();
        if !matches_code(matched.start(), matched.end(), true) {
            return None;
        }
        let explicit = raw.starts_with("0x")
            || raw.starts_with("0X")
            || raw.starts_with('+')
            || raw.starts_with('-');
        (explicit || has_error_context(&context, matched.start(), matched.end()))
            .then(|| (matched.start(), raw.to_string()))
    }));
    candidates.sort_by_key(|(start, _)| *start);

    let mut tokens = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (_, raw) in candidates {
        if seen.insert(raw.clone()) {
            tokens.push(ErrorToken::from_raw(raw));
        }
    }
    tokens
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EventFamily {
    Autopilot,
    Esp,
    MdmEnrollment,
    ConfigMgrClient,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDiagnosis {
    pub evidence: Vec<EvidenceRef>,
    pub family: EventFamily,
    #[serde(default)]
    pub findings: Vec<DiagnosisFinding>,
    #[serde(default)]
    pub error_tokens: Vec<ErrorToken>,
}

fn family_from_text(value: &str) -> Option<EventFamily> {
    let lower = value.to_ascii_lowercase();
    if lower.contains("configmgr")
        || lower.contains("configuration manager")
        || lower.contains("configurationmanagement")
        || lower.contains("sccm")
        || lower.contains("ccm")
    {
        Some(EventFamily::ConfigMgrClient)
    } else if lower.contains("autopilot") {
        Some(EventFamily::Autopilot)
    } else if lower.contains("enrollment status")
        || lower
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|token| token == "esp")
        || lower.contains("provisioning")
    {
        Some(EventFamily::Esp)
    } else if lower.contains("devicemanagement") || lower.contains("mdm") {
        Some(EventFamily::MdmEnrollment)
    } else {
        None
    }
}

/// Classifies an event into the operational families understood by diagnosis.
///
/// [`EventFamily::Other`] is deliberately neutral: those records cannot produce an operational
/// finding under the current rules and may be excluded from a bounded diagnosis projection
/// without creating a coverage gap.
pub fn event_family(entry: &EventLogEntry) -> EventFamily {
    match &entry.channel {
        crate::intune::apps::windows::ime::models::EventLogChannel::Autopilot => EventFamily::Autopilot,
        crate::intune::apps::windows::ime::models::EventLogChannel::ProvisioningDiagnosticsAdmin => EventFamily::Esp,
        crate::intune::apps::windows::ime::models::EventLogChannel::DeviceManagementAdmin
        | crate::intune::apps::windows::ime::models::EventLogChannel::DeviceManagementOperational => {
            EventFamily::MdmEnrollment
        }
        _ => {
            let source = format!("{} {}", entry.channel_display, entry.provider);
            family_from_text(&source)
                .or_else(|| family_from_text(&entry.message))
                .unwrap_or(EventFamily::Other)
        }
    }
}

/// Classifies native event source fields without first cloning them into an owned entry.
pub fn event_family_from_source(channel: &str, provider: &str, message: &str) -> EventFamily {
    let normalized_channel =
        crate::intune::apps::windows::ime::models::EventLogChannel::from_channel_string(channel);
    match normalized_channel {
        crate::intune::apps::windows::ime::models::EventLogChannel::Autopilot => EventFamily::Autopilot,
        crate::intune::apps::windows::ime::models::EventLogChannel::ProvisioningDiagnosticsAdmin => EventFamily::Esp,
        crate::intune::apps::windows::ime::models::EventLogChannel::DeviceManagementAdmin
        | crate::intune::apps::windows::ime::models::EventLogChannel::DeviceManagementOperational => {
            EventFamily::MdmEnrollment
        }
        _ => family_from_text(channel)
            .or_else(|| family_from_text(provider))
            .or_else(|| family_from_text(message))
            .unwrap_or(EventFamily::Other),
    }
}

/// Describes how an event was handled by [`EventDiagnosisAccumulator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventDiagnosisDisposition {
    /// The event is outside the operational families understood by diagnosis.
    NeutralOther,
    /// The event was retained for detailed diagnosis output.
    Retained,
    /// The event was relevant, but the caller-selected detailed-analysis budget was exhausted.
    OmittedRelevant,
}

/// Exact accounting for an incremental event-diagnosis projection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDiagnosisProjectionStats {
    pub inspected_event_count: usize,
    pub neutral_other_event_count: usize,
    pub relevant_event_count: usize,
    pub retained_event_count: usize,
    pub omitted_relevant_event_count: usize,
    pub retained_event_bytes: usize,
    pub omitted_relevant_event_bytes: usize,
}

/// Bounded event diagnoses plus explicit coverage for any relevant records that were omitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDiagnosisProjection {
    pub events: Vec<EventDiagnosis>,
    pub coverage_findings: Vec<DiagnosisFinding>,
    pub stats: EventDiagnosisProjectionStats,
    omitted_masks: Option<OmittedEventMasks>,
}

impl EventDiagnosisProjection {
    /// Merges all sources and redacts the display using retained and omitted events.
    pub fn into_summary(
        self,
        other_findings: Vec<DiagnosisFinding>,
        correlations: Vec<CorrelationEdge>,
    ) -> DiagnosisSummary {
        let (summary, masks) = self.into_summary_with_masks(other_findings, correlations);
        redacted_display_projection_with_masks(summary, masks, |_| {})
    }

    /// For callers that must order the raw summary before limiting display rows.
    /// Pass both values to [`redacted_display_projection_with_masks`] before publishing.
    pub fn into_summary_with_masks(
        self,
        mut other_findings: Vec<DiagnosisFinding>,
        correlations: Vec<CorrelationEdge>,
    ) -> (DiagnosisSummary, OmittedEventMasks) {
        let Some(masks) = self.omitted_masks else {
            let mut finding = finding_for_coverage(
                "diagnosis-redaction",
                CoverageState::Capped,
                "Diagnosis withheld because omitted events exceeded the redaction budget.".into(),
            );
            finding.recommended_checks =
                vec!["Run diagnosis on a smaller selection of records.".into()];
            return (
                summarize_cross_source(Vec::new(), vec![finding], Vec::new()),
                OmittedEventMasks::default(),
            );
        };
        other_findings.extend(self.coverage_findings);
        (
            summarize_cross_source(self.events, other_findings, correlations),
            masks,
        )
    }
}

/// Incrementally projects arbitrarily many event records into bounded detailed diagnosis output.
///
/// The caller owns the detailed-analysis budget. All records are classified, ordinary
/// [`EventFamily::Other`] records are discarded as provably neutral, and every relevant record
/// beyond the budget is represented by one exact grouped [`CoverageState::Capped`] gap returned
/// by [`Self::finish`]. This lets native callers process transport-sized chunks without retaining
/// or returning the complete event grid through diagnosis IPC.
#[derive(Debug, Clone)]
pub struct EventDiagnosisAccumulator {
    relevant_event_limit: usize,
    retained_event_byte_limit: usize,
    events: Vec<EventDiagnosis>,
    stats: EventDiagnosisProjectionStats,
    omitted_masks: Option<OmittedEventMasks>,
}

/// Display-only replacements from relevant events outside the detail budget.
/// This context never becomes evidence or part of a serialized summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OmittedEventMasks {
    values: BTreeMap<String, String>,
    bytes: usize,
    generated_gap: Option<(String, String)>,
}

impl OmittedEventMasks {
    fn include(&mut self, reference: &EvidenceRef) -> bool {
        const MAX_KEYS: usize = 4_096;
        const MAX_BYTES: usize = 256 * 1024;

        // A single event contributes at most a remote route, a machine and its bare value.
        let mut incoming = BTreeMap::new();
        collect_machines_from_evidence(reference, &mut incoming);
        for (name, replacement) in incoming {
            if name == replacement {
                continue;
            }
            if let Some(old) = self.values.get(&name) {
                // A validated remote route always takes precedence over a host token.
                if old == &replacement
                    || redacted_remote_source_label(&name).as_ref() != Some(&replacement)
                {
                    continue;
                }
                self.bytes -= name.len() + old.len();
            } else if self.values.len() >= MAX_KEYS {
                return false;
            }
            self.bytes = self
                .bytes
                .saturating_add(name.len())
                .saturating_add(replacement.len());
            if self.bytes > MAX_BYTES {
                return false;
            }
            self.values.insert(name, replacement);
        }
        true
    }
}

impl EventDiagnosisAccumulator {
    pub fn new(relevant_event_limit: usize, retained_event_byte_limit: usize) -> Self {
        Self {
            relevant_event_limit,
            retained_event_byte_limit,
            events: Vec::new(),
            stats: EventDiagnosisProjectionStats::default(),
            omitted_masks: Some(OmittedEventMasks::default()),
        }
    }

    /// Classifies and, when relevant and within budget, adapts one normalized event.
    pub fn push(
        &mut self,
        entry: EventLogEntry,
        event_data: &[String],
        raw_xml: &str,
    ) -> EventDiagnosisDisposition {
        self.push_with_record_identity(entry, event_data, raw_xml, None, None)
    }

    /// Preserves the provider's decimal record identity and the caller's input position.
    pub fn push_with_record_identity(
        &mut self,
        entry: EventLogEntry,
        event_data: &[String],
        raw_xml: &str,
        record_id_text: Option<&str>,
        input_record_index: Option<u32>,
    ) -> EventDiagnosisDisposition {
        self.stats.inspected_event_count += 1;
        let family = event_family(&entry);
        if matches!(family, EventFamily::Other) {
            self.stats.neutral_other_event_count += 1;
            return EventDiagnosisDisposition::NeutralOther;
        }

        self.stats.relevant_event_count += 1;
        let diagnosis = adapt_event_entry_for_family(
            entry,
            event_data,
            raw_xml,
            family,
            record_id_text,
            input_record_index,
        );
        let serialized_bytes = serde_json::to_vec(&diagnosis)
            .expect("event diagnosis serialization is infallible")
            .len();
        if self.events.len() >= self.relevant_event_limit
            || self
                .stats
                .retained_event_bytes
                .saturating_add(serialized_bytes)
                > self.retained_event_byte_limit
        {
            self.stats.omitted_relevant_event_count += 1;
            self.stats.omitted_relevant_event_bytes = self
                .stats
                .omitted_relevant_event_bytes
                .saturating_add(serialized_bytes);
            if self.omitted_masks.as_mut().is_some_and(|masks| {
                !diagnosis
                    .evidence
                    .iter()
                    .all(|reference| masks.include(reference))
            }) {
                // Never publish a partial set of replacements, even after later appends.
                self.omitted_masks = None;
            }
            return EventDiagnosisDisposition::OmittedRelevant;
        }
        self.events.push(diagnosis);
        self.stats.retained_event_count += 1;
        self.stats.retained_event_bytes = self
            .stats
            .retained_event_bytes
            .saturating_add(serialized_bytes);
        EventDiagnosisDisposition::Retained
    }

    pub fn stats(&self) -> EventDiagnosisProjectionStats {
        self.stats
    }

    /// Completes the projection and groups all relevant overflow into one explicit coverage gap.
    pub fn finish(mut self) -> EventDiagnosisProjection {
        let mut coverage_findings = Vec::new();
        if self.stats.omitted_relevant_event_count > 0 {
            let finding = finding_for_coverage(
                "event-diagnosis-projection",
                CoverageState::Capped,
                format!(
                    "{} of {} diagnostic-family event records ({} serialized bytes) were omitted after retaining {} records ({} serialized bytes) within the {}-record and {}-byte diagnosis budgets.",
                    self.stats.omitted_relevant_event_count,
                    self.stats.relevant_event_count,
                    self.stats.omitted_relevant_event_bytes,
                    self.stats.retained_event_count,
                    self.stats.retained_event_bytes,
                    self.relevant_event_limit,
                    self.retained_event_byte_limit,
                ),
            );
            if let Some(masks) = &mut self.omitted_masks {
                let gap = &finding.coverage_gaps[0];
                masks.generated_gap = Some((gap.id.clone(), gap.detail.clone()));
            }
            coverage_findings.push(finding);
        }
        EventDiagnosisProjection {
            events: self.events,
            coverage_findings,
            stats: self.stats,
            omitted_masks: self.omitted_masks,
        }
    }
}

fn family_label(family: EventFamily) -> &'static str {
    match family {
        EventFamily::Autopilot => "Autopilot",
        EventFamily::Esp => "ESP",
        EventFamily::MdmEnrollment => "MDM enrollment",
        EventFamily::ConfigMgrClient => "ConfigMgr client",
        EventFamily::Other => "event",
    }
}

fn event_severity(severity: EventLogSeverity) -> FindingSeverity {
    match severity {
        EventLogSeverity::Critical => FindingSeverity::Critical,
        EventLogSeverity::Error => FindingSeverity::Error,
        EventLogSeverity::Warning => FindingSeverity::Warning,
        EventLogSeverity::Information | EventLogSeverity::Verbose | EventLogSeverity::Unknown => {
            FindingSeverity::Info
        }
    }
}

fn explicit_failure(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.split(['.', ',', ';', '\n']).any(|clause| {
        [
            "failed",
            "failure",
            "error",
            "denied",
            "blocked",
            "timeout",
            "timed out",
        ]
        .iter()
        .any(|marker| {
            let negations: &[&str] = match *marker {
                "failed" => &[
                    "not failed",
                    "did not fail",
                    "no failure",
                    "without failure",
                ],
                "failure" => &["no failure", "without failure", "failure-free"],
                "error" => &[
                    "not an error",
                    "no error",
                    "without error",
                    "error-free",
                    "errorcode=0",
                    "errorcode=0x0",
                    "errorcode:0",
                    "error code = 0",
                    "error code: 0",
                ],
                "denied" => &["not denied", "no denial", "without denial"],
                "blocked" => &["not blocked", "no block", "without block"],
                "timeout" | "timed out" => &["no timeout", "without timeout", "not timed out"],
                _ => &[],
            };
            clause.contains(marker) && !negations.iter().any(|value| clause.contains(value))
        })
    })
}

fn explicit_success(message: &str) -> bool {
    message
        .to_ascii_lowercase()
        .split(['.', ',', ';', '\n'])
        .any(|clause| {
            let words = clause
                .split(|character: char| !character.is_ascii_alphanumeric())
                .filter(|word| !word.is_empty())
                .collect::<Vec<_>>();
            words.iter().enumerate().any(|(index, word)| {
                if !matches!(
                    *word,
                    "succeed"
                        | "succeeded"
                        | "success"
                        | "successful"
                        | "successfully"
                        | "complete"
                        | "completed"
                        | "installed"
                        | "enrolled"
                ) {
                    return false;
                }
                !matches!(
                    index
                        .checked_sub(1)
                        .and_then(|previous| words.get(previous))
                        .copied(),
                    Some("not" | "no" | "without")
                )
            })
        })
}

const MAX_FALLBACK_IDENTITY_COMPONENT_BYTES: usize = 256 * 1024;
const MAX_FALLBACK_IDENTITY_FIELDS: usize = 1024;

fn update_fallback_identity_text(digest: &mut Sha256, label: &str, value: &str) {
    let bytes = value.as_bytes();
    digest.update(label.as_bytes());
    digest.update((bytes.len() as u64).to_le_bytes());
    if bytes.len() <= MAX_FALLBACK_IDENTITY_COMPONENT_BYTES {
        digest.update(bytes);
        return;
    }
    digest.update(b"[hashed]");
    let mut component_digest = Sha256::new();
    component_digest.update(bytes);
    digest.update(component_digest.finalize());
}

fn event_fallback_identity(entry: &EventLogEntry, event_data: &[String], raw_xml: &str) -> String {
    let mut digest = Sha256::new();
    update_fallback_identity_text(&mut digest, "channel", entry.channel.display_name());
    if let EventLogChannel::Other(name) = &entry.channel {
        update_fallback_identity_text(&mut digest, "channelOther", name);
    }
    update_fallback_identity_text(&mut digest, "channelDisplay", &entry.channel_display);
    update_fallback_identity_text(&mut digest, "provider", &entry.provider);
    digest.update(b"eventId");
    digest.update(entry.event_id.to_le_bytes());
    let severity = match entry.severity {
        EventLogSeverity::Critical => "Critical",
        EventLogSeverity::Error => "Error",
        EventLogSeverity::Warning => "Warning",
        EventLogSeverity::Information => "Information",
        EventLogSeverity::Verbose => "Verbose",
        EventLogSeverity::Unknown => "Unknown",
    };
    update_fallback_identity_text(&mut digest, "severity", severity);
    update_fallback_identity_text(&mut digest, "source", &entry.source_file);
    update_fallback_identity_text(&mut digest, "timestamp", &entry.timestamp);
    digest.update(b"eventDataCount");
    digest.update((event_data.len() as u64).to_le_bytes());
    for (index, value) in event_data
        .iter()
        .take(MAX_FALLBACK_IDENTITY_FIELDS)
        .enumerate()
    {
        digest.update(b"eventDataIndex");
        digest.update((index as u64).to_le_bytes());
        update_fallback_identity_text(&mut digest, "eventData", value);
    }
    update_fallback_identity_text(
        &mut digest,
        "activityId",
        entry.correlation_activity_id.as_deref().unwrap_or_default(),
    );
    update_fallback_identity_text(&mut digest, "rawXml", raw_xml);
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn split_event_data_field(field: &str) -> Option<(&str, &str)> {
    field.split_once(['=', ':'])
}

fn is_event_identity(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "account name"
            | "account domain"
            | "network account name"
            | "network account domain"
            | "targetusername"
            | "subjectusername"
            | "subjectdomainname"
            | "workstation name"
            | "source network address"
    )
}

/// Display one value in the native EventData fallback summary.
pub fn event_data_summary_value(value: &str) -> Cow<'_, str> {
    if value.chars().nth(80).is_none() {
        return Cow::Borrowed(value);
    }
    let cut = value.char_indices().nth(77).unwrap().0;
    let head = diagnosis_display_text_prefix(value, cut);
    if head.len() < cut {
        // Make room for the whole marker within the 80-character summary.
        let marker = value[head.len()..].split_inclusive(']').next().unwrap();
        if let Some(room) = 77usize.checked_sub(marker.chars().count()) {
            let shorter = value.char_indices().nth(room).unwrap().0;
            let prefix = diagnosis_display_text_prefix(head, shorter);
            return Cow::Owned(format!("{prefix}...{marker}"));
        }
    }
    Cow::Owned(format!("{head}..."))
}

/// The native fallback repeats up to five fields as "name: preview". The
/// structured spelling is "name=value". Compare the two to locate the real
/// separator even when the provider name itself contains ':' or '='.
fn mask_clipped_event_values(message: &mut String, fields: &[String]) {
    let mut fields = fields.iter();
    let masked = mask_clipped_event_summary(message, |rest| {
        let field = fields.next()?;
        let name_len = field
            .bytes()
            .zip(rest.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let name = field.get(..name_len)?;
        let value = field.get(name_len..)?.strip_prefix('=')?;
        Some((name, value))
    });
    if let Cow::Owned(masked) = masked {
        *message = masked;
    }
}

/// Mask clipped fallback values using the original structured fields. The callback
/// receives the remaining summary so normalized assignments can recover their names.
pub fn mask_clipped_event_summary<'m, 'f>(
    message: &'m str,
    mut next_field: impl FnMut(&str) -> Option<(&'f str, &'f str)>,
) -> Cow<'m, str> {
    let mut masked = Cow::Borrowed(message);
    if message.len() > MAX_REDACTION_TEXT_BYTES || !message.contains("...") {
        return masked;
    }
    let mut offset = 0;
    for _ in 0..5 {
        let rest = &message[offset..];
        let Some((name, value)) = next_field(rest) else {
            break;
        };
        let Some(rendered) = rest.strip_prefix(name).and_then(|s| s.strip_prefix(": ")) else {
            break;
        };
        let preview = event_data_summary_value(value);
        let Some(tail) = rendered.strip_prefix(preview.as_ref()) else {
            break;
        };
        if !tail.is_empty() && !tail.starts_with("; ") {
            break;
        }
        let start = offset + name.len() + 2;
        let end = start + preview.len();
        // Compare before clipping so the identifying suffix is still available.
        if matches!(preview, Cow::Owned(_))
            && event_data_summary_value(&redact_event_message(value)) != preview
        {
            masked
                .to_mut()
                .replace_range(start..end, &" ".repeat(preview.len()));
        }
        if tail.is_empty() {
            break;
        }
        offset = end + 2;
    }
    masked
}

type RenderedFields<'a> = BTreeMap<String, Vec<Cow<'a, str>>>;

fn blank_rendered_identity_fields<'a>(
    message: &'a str,
    identities: &RenderedFields<'_>,
    credentials: &RenderedFields<'_>,
) -> Cow<'a, str> {
    if identities.is_empty() && credentials.is_empty() {
        return Cow::Borrowed(message);
    }

    let horizontal = |ch: char| ch.is_whitespace() && !matches!(ch, '\r' | '\n');
    let mut masked = String::new();
    let mut copied_until = 0;
    let mut segment = 0;
    let mut at_boundary = true;
    for (index, delimiter) in message.match_indices([':', '=', ';', '\r', '\n']) {
        let start = segment.max(copied_until);
        segment = index + 1;
        if !matches!(delimiter, ":" | "=") {
            at_boundary = true;
            continue;
        }
        let initial = std::mem::replace(&mut at_boundary, false);
        if index < start {
            continue;
        }
        // JSON member names can contain spaces, and the colon may be on
        // another line. Only cross a line at an object member boundary.
        let json_space = [' ', '\t', '\r', '\n'];
        let member = message[copied_until..index]
            .trim_end_matches(json_space)
            .strip_suffix('"')
            .and_then(|text| text.rsplit_once('"'))
            .filter(|(before, _)| {
                delimiter == ":" && before.trim_end_matches(json_space).ends_with(['{', ','])
            });
        let boundary = |ch| horizontal(ch) || matches!(ch, ',' | '{' | '}');
        let (from, values, allow_quotes) = if let Some((before, key)) = member {
            let key = key.to_ascii_lowercase();
            let Some(values) = identities.get(&key).or_else(|| credentials.get(&key)) else {
                continue;
            };
            (copied_until + before.len(), values, true)
        } else {
            let prefix = message[start..index].trim_end_matches(horizontal);
            let label = prefix.rsplit(boundary).next().unwrap_or_default();
            let key = match label.as_bytes() {
                [b'"', .., b'"'] | [b'\'', .., b'\''] => &label[1..label.len() - 1],
                _ => label,
            };
            if let Some(values) = credentials.get(&key.to_ascii_lowercase()) {
                (start + prefix.len() - label.len(), values, true)
            } else if let Some(values) = identities
                .get(&prefix.trim().to_ascii_lowercase())
                .filter(|_| initial)
            {
                (start, values, false)
            } else {
                continue;
            }
        };
        // The native fallback can render separators inside a structured value.
        let value = if member.is_some() {
            message[segment..].trim_start_matches(json_space)
        } else {
            message[segment..].trim_start_matches(horizontal)
        };
        let end = values
            .iter()
            .filter_map(|known| {
                let known = known.trim_matches(horizontal);
                let tail = value.strip_prefix(known).or_else(|| {
                    let quote = value.chars().next()?;
                    if !allow_quotes || !matches!(quote, '\'' | '"') {
                        return None;
                    }
                    value[1..].strip_prefix(known)?.strip_prefix(quote)
                })?;
                let rest = tail.trim_start_matches(horizontal);
                (rest.is_empty()
                    || rest.starts_with([';', '\r', '\n'])
                    || (allow_quotes && !known.is_empty() && tail.starts_with(boundary)))
                .then_some(message.len() - tail.len())
            })
            .max();
        if let Some(end) = end {
            masked.push_str(&message[copied_until..from]);
            masked.extend(std::iter::repeat_n(' ', end - from));
            copied_until = end;
        }
    }
    if copied_until == 0 {
        return Cow::Borrowed(message);
    }
    masked.push_str(&message[copied_until..]);
    Cow::Owned(masked)
}

fn event_data_pairs(event_data: &[&str], raw_xml: &str) -> Vec<(String, String)> {
    let mut pairs = event_data
        .iter()
        .filter_map(|field| {
            let field = field.trim();
            let (name, value) = split_event_data_field(field)?;
            let name = name.trim();
            let value = value.trim();
            (!name.is_empty()).then(|| (name.to_string(), value.to_string()))
        })
        .collect::<Vec<_>>();
    if pairs.iter().any(|(name, _)| status_field(name)) || raw_xml.is_empty() {
        return pairs;
    }
    pairs.extend(xml_status_pairs(raw_xml).unwrap_or_default());
    pairs
}

fn xml_status_pairs(xml: &str) -> Option<Vec<(String, String)>> {
    use quick_xml::{events::Event, Reader, XmlVersion};

    let mut pairs = Vec::new();
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_comments = true;
    loop {
        let start = reader.buffer_position() as usize;
        let element = match reader.read_event().ok()? {
            Event::Start(element) => element,
            Event::Eof => return Some(pairs),
            _ => continue,
        };
        let tag = element.local_name();
        if !tag.as_ref().eq_ignore_ascii_case("Data") && !tag.as_ref().eq_ignore_ascii_case("Field")
        {
            continue;
        }
        let mut name = None;
        for attribute in element.attributes() {
            let attribute = attribute.ok()?;
            if attribute
                .key
                .local_name()
                .as_ref()
                .eq_ignore_ascii_case("Name")
            {
                if name.is_some() {
                    return None;
                }
                let value = attribute.normalized_value(XmlVersion::Implicit1_0).ok()?;
                name = Some(value.trim().to_owned());
            }
        }
        if let Some(name) = name.filter(|name| status_field(name)) {
            let value = xml_field_text(&xml[start..])?;
            pairs.push((name, value.trim().to_owned()));
        }
    }
}

fn status_field(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "status" | "result" | "state" | "profilestatus" | "enrollmentstatus" | "operationstatus"
    )
}

fn event_status_values(pairs: &[(String, String)]) -> impl Iterator<Item = &str> {
    pairs
        .iter()
        .filter(|(name, _)| status_field(name))
        .map(|(_, value)| value.as_str())
}

fn status_matches(value: &str, markers: &[&str]) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    markers.iter().any(|marker| {
        lower == *marker
            || lower.starts_with(&format!("{marker}:"))
            || lower.starts_with(&format!("{marker} "))
            || lower.contains(&format!(" {marker} "))
    })
}

fn failure_status(value: &str) -> bool {
    status_matches(
        value,
        &[
            "failed",
            "failure",
            "error",
            "denied",
            "blocked",
            "timeout",
            "timed out",
        ],
    )
}

fn success_status(value: &str) -> bool {
    status_matches(
        value,
        &[
            "success",
            "succeeded",
            "completed",
            "complete",
            "enrolled",
            "installed",
        ],
    )
}

fn pending_status(value: &str) -> bool {
    status_matches(
        value,
        &[
            "pending",
            "started",
            "running",
            "retry",
            "queued",
            "waiting",
            "in progress",
            "in-progress",
        ],
    )
}

fn nonzero_error_token(tokens: &[ErrorToken]) -> bool {
    tokens.iter().any(|token| {
        if token.malformed {
            return false;
        }
        token
            .decimal
            .map(|value| value != 0)
            .or_else(|| {
                token.hex.as_deref().and_then(|value| {
                    let digits = value
                        .strip_prefix("0x")
                        .or_else(|| value.strip_prefix("0X"))
                        .unwrap_or(value);
                    u128::from_str_radix(digits, 16)
                        .ok()
                        .map(|number| number != 0)
                })
            })
            .unwrap_or(false)
    })
}

fn event_data_detail(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| {
            let absent_address = name.eq_ignore_ascii_case("Source Network Address")
                && matches!(value.as_str(), "(missing)" | "(unknown)" | "(none)");
            if is_event_identity(name) && !matches!(value.as_str(), "" | "-") && !absent_address {
                format!("{name}=restricted")
            } else {
                format!("{name}={value}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[allow(clippy::too_many_arguments)]
fn rule_finding(
    evidence: &EvidenceRef,
    suffix: &str,
    class: FindingClass,
    severity: FindingSeverity,
    confidence: FindingConfidence,
    title: String,
    summary: String,
    recommended_checks: Vec<String>,
) -> DiagnosisFinding {
    DiagnosisFinding {
        finding_id: format!("{}:{suffix}", evidence.stable_id()),
        class,
        severity,
        confidence,
        title,
        summary,
        evidence: vec![evidence.clone()],
        evidence_omitted: 0,
        coverage_gaps: Vec::new(),
        recommended_checks,
    }
}

fn rule_coverage_finding(
    evidence: &EvidenceRef,
    family: &str,
    suffix: &str,
    state: CoverageState,
    detail: String,
    recommended_check: String,
) -> DiagnosisFinding {
    let gap = CoverageGap {
        id: format!("{}:{suffix}", evidence.stable_id()),
        source: family.to_string(),
        state,
        detail: detail.clone(),
        evidence: vec![evidence.clone()],
        input_indices: Vec::new(),
    };
    DiagnosisFinding {
        finding_id: format!("{}:{suffix}", evidence.stable_id()),
        class: FindingClass::CoverageGap,
        severity: FindingSeverity::Info,
        confidence: FindingConfidence::Unknown,
        title: format!("{family} event evidence is incomplete"),
        summary: detail,
        evidence: vec![evidence.clone()],
        evidence_omitted: 0,
        coverage_gaps: vec![gap],
        recommended_checks: vec![recommended_check],
    }
}

fn operational_event_finding(
    family: EventFamily,
    entry: &EventLogEntry,
    evidence: &EvidenceRef,
    pairs: &[(String, String)],
    errors: &[ErrorToken],
    explicit_failure_signal: bool,
    explicit_success_signal: bool,
) -> Option<DiagnosisFinding> {
    if matches!(family, EventFamily::Other) {
        return None;
    }

    let mut status: Option<&str> = None;
    let mut status_failure = false;
    let mut status_success = false;
    let mut status_pending = false;
    for value in event_status_values(pairs) {
        status_failure |= failure_status(value);
        status_success |= success_status(value);
        status_pending |= pending_status(value);
        // Keep a deterministic example for diagnostics if every status is unrecognized.
        status = Some(status.map_or(value, |current| current.min(value)));
    }
    let status_unknown = status.is_some() && !status_failure && !status_success && !status_pending;
    let nonzero_error = nonzero_error_token(errors);
    let detail = event_data_detail(pairs);
    let message = if detail.is_empty() {
        entry.message.clone()
    } else {
        format!("{} ({detail})", entry.message)
    };
    let label = family_label(family);
    if (status_failure && (status_success || explicit_success_signal))
        || (status_pending && (status_failure || status_success))
    {
        return Some(rule_finding(
            evidence,
            "status-contradiction",
            FindingClass::ContradictoryEvidence,
            event_severity(entry.severity),
            FindingConfidence::Medium,
            format!("{label} status is contradictory"),
            message.clone(),
            vec!["Inspect the provider XML for the authoritative terminal status.".to_string()],
        ));
    }
    if status.is_none() && explicit_failure_signal && explicit_success_signal {
        return Some(rule_finding(
            evidence,
            "status-contradiction",
            FindingClass::ContradictoryEvidence,
            event_severity(entry.severity),
            FindingConfidence::Medium,
            format!("{label} status is contradictory"),
            message.clone(),
            vec!["Inspect the provider XML for the authoritative terminal status.".to_string()],
        ));
    }
    match family {
        EventFamily::Autopilot => {
            if status_failure
                || (status.is_none() && explicit_failure_signal && !explicit_success_signal)
            {
                return Some(rule_finding(
                    evidence,
                    "autopilot-profile-failure",
                    FindingClass::ConfirmedFailure,
                    event_severity(entry.severity),
                    if status_failure {
                        FindingConfidence::High
                    } else {
                        FindingConfidence::Medium
                    },
                    "Autopilot profile operation failed".to_string(),
                    message,
                    vec![
                        "Inspect the Autopilot profile assignment and the associated error code."
                            .to_string(),
                        "Compare adjacent Autopilot and ESP records for the same activity."
                            .to_string(),
                    ],
                ));
            }
            if status_success && (nonzero_error || explicit_failure_signal) {
                return Some(rule_finding(
                    evidence,
                    "autopilot-profile-contradiction",
                    FindingClass::ContradictoryEvidence,
                    event_severity(entry.severity),
                    FindingConfidence::Medium,
                    "Autopilot profile status is contradictory".to_string(),
                    message,
                    vec![
                        "Inspect the provider XML for the authoritative terminal status."
                            .to_string(),
                    ],
                ));
            }
            if status_pending {
                return Some(rule_finding(
                    evidence,
                    "autopilot-profile-pending",
                    FindingClass::Symptom,
                    FindingSeverity::Info,
                    FindingConfidence::Medium,
                    "Autopilot profile operation is still in progress".to_string(),
                    message,
                    vec![
                        "Collect the later terminal Autopilot event before concluding success."
                            .to_string(),
                    ],
                ));
            }
            if status.is_none() || status_unknown {
                return Some(rule_coverage_finding(
                    evidence,
                    label,
                    "autopilot-profile-status",
                    if status_unknown {
                        CoverageState::Malformed
                    } else {
                        CoverageState::Absent
                    },
                    if status_unknown {
                        format!(
                            "Autopilot status `{}` is not a recognized terminal or pending value.",
                            status.unwrap_or_default()
                        )
                    } else {
                        "Autopilot event did not include a profile status.".to_string()
                    },
                    "Collect the provider EventData or a later terminal Autopilot record."
                        .to_string(),
                ));
            }
        }
        EventFamily::Esp => {
            if status_failure
                || (status.is_none() && explicit_failure_signal && !explicit_success_signal)
            {
                return Some(rule_finding(
                    evidence,
                    "esp-status-failure",
                    FindingClass::ConfirmedFailure,
                    event_severity(entry.severity),
                    if status_failure {
                        FindingConfidence::High
                    } else {
                        FindingConfidence::Medium
                    },
                    "ESP provisioning status reports failure".to_string(),
                    message,
                    vec![
                        "Inspect the ESP phase and workload named by EventData.".to_string(),
                        "Compare the matching MDM enrollment and IME records.".to_string(),
                    ],
                ));
            }
            if status_success && (nonzero_error || explicit_failure_signal) {
                return Some(rule_finding(
                    evidence,
                    "esp-status-contradiction",
                    FindingClass::ContradictoryEvidence,
                    event_severity(entry.severity),
                    FindingConfidence::Medium,
                    "ESP status is contradictory".to_string(),
                    message,
                    vec!["Inspect the ESP provider XML and adjacent phase records.".to_string()],
                ));
            }
            if status_pending {
                return Some(rule_finding(
                    evidence,
                    "esp-status-pending",
                    FindingClass::Symptom,
                    FindingSeverity::Info,
                    FindingConfidence::Medium,
                    "ESP provisioning remains pending".to_string(),
                    message,
                    vec![
                        "Collect the terminal ESP event before concluding the phase outcome."
                            .to_string(),
                    ],
                ));
            }
            if status.is_none() || status_unknown {
                return Some(rule_coverage_finding(
                    evidence,
                    label,
                    "esp-status",
                    if status_unknown {
                        CoverageState::Malformed
                    } else {
                        CoverageState::Absent
                    },
                    if status_unknown {
                        format!(
                            "ESP status `{}` is not a recognized terminal or pending value.",
                            status.unwrap_or_default()
                        )
                    } else {
                        "ESP event did not include a phase status.".to_string()
                    },
                    "Collect the ESP provider EventData and the matching phase records."
                        .to_string(),
                ));
            }
        }
        EventFamily::MdmEnrollment => {
            if status_failure
                || (status.is_none() && explicit_failure_signal && !explicit_success_signal)
            {
                return Some(rule_finding(
                    evidence,
                    "mdm-enrollment-failure",
                    FindingClass::ConfirmedFailure,
                    event_severity(entry.severity),
                    if status_failure {
                        FindingConfidence::High
                    } else {
                        FindingConfidence::Medium
                    },
                    "MDM enrollment status reports failure".to_string(),
                    message,
                    vec![
                        "Inspect the enrollment provider error fields and HRESULT.".to_string(),
                        "Compare the enrollment record with the corresponding IME and ESP evidence."
                            .to_string(),
                    ],
                ));
            }
            if status_success && (nonzero_error || explicit_failure_signal) {
                return Some(rule_finding(
                    evidence,
                    "mdm-enrollment-contradiction",
                    FindingClass::ContradictoryEvidence,
                    event_severity(entry.severity),
                    FindingConfidence::Medium,
                    "MDM enrollment status is contradictory".to_string(),
                    message,
                    vec![
                        "Inspect the provider XML for the authoritative enrollment result."
                            .to_string(),
                    ],
                ));
            }
            if status_pending {
                return Some(rule_finding(
                    evidence,
                    "mdm-enrollment-pending",
                    FindingClass::Symptom,
                    FindingSeverity::Info,
                    FindingConfidence::Medium,
                    "MDM enrollment remains pending".to_string(),
                    message,
                    vec!["Collect a later enrollment terminal event.".to_string()],
                ));
            }
            if status.is_none() {
                return Some(rule_coverage_finding(
                    evidence,
                    label,
                    "mdm-enrollment-status",
                    CoverageState::Absent,
                    "MDM enrollment event did not include a status.".to_string(),
                    "Collect the provider EventData or a later terminal enrollment record."
                        .to_string(),
                ));
            }
            if status_unknown {
                return Some(rule_coverage_finding(
                    evidence,
                    label,
                    "mdm-enrollment-status",
                    CoverageState::Malformed,
                    format!(
                        "MDM enrollment status `{}` is not recognized.",
                        status.unwrap_or_default()
                    ),
                    "Inspect the provider template and preserve the raw status value.".to_string(),
                ));
            }
        }
        EventFamily::ConfigMgrClient => {
            if status_failure
                || (status.is_none() && explicit_failure_signal && !explicit_success_signal)
            {
                return Some(rule_finding(
                    evidence,
                    "configmgr-component-failure",
                    FindingClass::ConfirmedFailure,
                    event_severity(entry.severity),
                    if status_failure {
                        FindingConfidence::High
                    } else {
                        FindingConfidence::Medium
                    },
                    "ConfigMgr client component reports failure".to_string(),
                    message,
                    vec![
                        "Inspect the named ConfigMgr component and its client log.".to_string(),
                        "Check whether the same component later reports recovery.".to_string(),
                    ],
                ));
            }
            if status_success && (nonzero_error || explicit_failure_signal) {
                return Some(rule_finding(
                    evidence,
                    "configmgr-component-contradiction",
                    FindingClass::ContradictoryEvidence,
                    event_severity(entry.severity),
                    FindingConfidence::Medium,
                    "ConfigMgr client component status is contradictory".to_string(),
                    message,
                    vec![
                        "Inspect the component event XML and adjacent client records.".to_string(),
                    ],
                ));
            }
            if status_pending {
                return Some(rule_finding(
                    evidence,
                    "configmgr-component-pending",
                    FindingClass::Symptom,
                    FindingSeverity::Info,
                    FindingConfidence::Medium,
                    "ConfigMgr client component remains pending".to_string(),
                    message,
                    vec![
                        "Collect a terminal component result before concluding health.".to_string(),
                    ],
                ));
            }
            if status.is_none() {
                return Some(rule_coverage_finding(
                    evidence,
                    label,
                    "configmgr-component-status",
                    CoverageState::Absent,
                    "ConfigMgr client event did not include a component result.".to_string(),
                    "Collect the component result field or a later terminal client record."
                        .to_string(),
                ));
            }
            if status_unknown {
                return Some(rule_coverage_finding(
                    evidence,
                    label,
                    "configmgr-component-status",
                    CoverageState::Malformed,
                    format!(
                        "ConfigMgr component status `{}` is not recognized.",
                        status.unwrap_or_default()
                    ),
                    "Inspect the provider template and preserve the raw result value.".to_string(),
                ));
            }
        }
        EventFamily::Other => {}
    }
    None
}

/// Adapts the parser's normalized event model and applies the four operational event-family rules.
pub fn adapt_event_entry(entry: EventLogEntry) -> EventDiagnosis {
    adapt_event_entry_with_data_and_raw_xml(entry, &[], "")
}

/// Adapts a normalized event while retaining provider EventData values for token enrichment.
pub fn adapt_event_entry_with_data(entry: EventLogEntry, event_data: &[String]) -> EventDiagnosis {
    adapt_event_entry_with_data_and_raw_xml(entry, event_data, "")
}

fn redact_diagnostic_xml(value: &str) -> String {
    crate::intune::apps::windows::common::redact_xml_text(&mask_sensitive_xml(value), None)
        .into_text()
}

fn starts_xml_markup(after_lt: &str) -> bool {
    if after_lt.starts_with(['/', '!', '?']) {
        return true;
    }
    if !after_lt.starts_with(|c: char| c.is_alphabetic() || matches!(c, '_' | ':')) {
        return false;
    }
    // A comparison may have whitespace before its clause separator. An XML
    // name can instead be followed by a delimiter or a spaced attribute.
    let Some(end) = after_lt.find(|c: char| {
        c.is_ascii() && !(c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-'))
    }) else {
        return true;
    };
    let (name, tail) = after_lt.split_at(end);
    let next = tail.trim_ascii_start();
    if next.is_empty() || next.starts_with(['/', '>']) {
        return true;
    }
    if next.len() < tail.len()
        && next.starts_with(|c: char| {
            !c.is_ascii() || c.is_ascii_alphabetic() || matches!(c, '_' | ':')
        })
    {
        return true;
    }
    // A malformed credential opener must still reach the fail-closed XML reader.
    sensitive_xml_label(name.rsplit(':').next().unwrap_or(name))
}

pub(crate) fn contains_xml_markup(value: &str) -> bool {
    value.split('<').skip(1).any(starts_xml_markup)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum XmlMask {
    Complete,
    EventPart,
    CdataOnly,
}

pub(crate) fn mask_sensitive_xml(value: &str) -> String {
    mask_xml_layer(
        value,
        None,
        &HiddenEventFields::default(),
        XmlMask::Complete,
    )
}

pub(crate) fn mask_event_part_markup(value: &str) -> Cow<'_, str> {
    if !value.contains('<') || (!value.contains('=') && !value.contains("<![CDATA[")) {
        return Cow::Borrowed(value);
    }
    Cow::Owned(mask_xml_layer(
        value,
        None,
        &HiddenEventFields::default(),
        XmlMask::EventPart,
    ))
}

/// Mask embedded provider markup while leaving outer elements and attributes to the writer.
pub fn mask_event_cdata_markup(xml: &str) -> Cow<'_, str> {
    if !xml.contains("<![CDATA[") {
        return Cow::Borrowed(xml);
    }
    Cow::Owned(mask_xml_layer(
        xml,
        None,
        &HiddenEventFields::default(),
        XmlMask::CdataOnly,
    ))
}

#[derive(Default)]
struct HiddenEventFields<'a> {
    continuations: BTreeMap<String, std::collections::BTreeSet<&'a str>>,
    credentials: RenderedFields<'a>,
}

// Match the native reader's complete field, not just its first text node.
// An interrupted or nested value cannot prove that a hidden field is different.
fn hidden_xml_value(source: &str, values: &std::collections::BTreeSet<&str>) -> bool {
    let Some(mut text) = xml_field_text(source) else {
        return true;
    };
    text.retain(|c| matches!(c, '\t' | '\n') || !c.is_control());
    values.contains(text.trim())
}

fn xml_field_text(source: &str) -> Option<String> {
    use quick_xml::{events::Event, Reader};

    let mut reader = Reader::from_str(source);
    reader.config_mut().check_comments = true;
    if !matches!(reader.read_event(), Ok(Event::Start(_))) {
        return None;
    }
    let mut text = String::new();
    loop {
        match reader.read_event().ok()? {
            Event::Text(part) => text.push_str(&part.xml10_content()),
            Event::CData(part) => text.push_str(&part.into_inner()),
            Event::GeneralRef(reference) => {
                let raw = format!("&{};", reference.into_inner());
                text.push_str(&quick_xml::escape::unescape(&raw).ok()?);
            }
            Event::Comment(_) => {}
            Event::End(_) => return Some(text),
            _ => return None,
        }
    }
}

const SENSITIVE_XML_LABELS: &[&str] = &[
    "Computer",
    "ComputerName",
    "DeviceName",
    "MachineName",
    "HostName",
    "SubjectUserName",
    "SubjectDomainName",
    "RemoteHost",
    "SerialNumber",
    "Serial",
    "DeviceId",
    "HardwareHash",
    "DeviceHardwareData",
    "TargetUserName",
    "UserName",
    "UserPrincipalName",
    "RunAsUser",
    "UserId",
    "Account",
    "AADTenantId",
    "TenantId",
    "Password",
    "Pwd",
    "Passphrase",
    "ApiKey",
    "ApiSecret",
    "AccessToken",
    "RefreshToken",
    "BearerToken",
    "Token",
    "Secret",
    "SecretKey",
    "PrivateKey",
    "LicenseKey",
    "ProductKey",
    "ClientSecret",
    "Credential",
    "Credentials",
    "CredentialData",
    "Authorization",
];

/// Resolve a sensitive field name to the canonical label used for event export.
pub fn canonical_sensitive_label(name: &str) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("SensitiveXmlValue") {
        return Some("SensitiveXmlValue");
    }
    SENSITIVE_XML_LABELS
        .iter()
        .copied()
        .find_map(|label| {
            let matches = label.eq_ignore_ascii_case(name)
                || (name.len() > label.len()
                    && name
                        .get(name.len() - label.len()..)
                        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(label)));
            matches.then_some(if label.eq_ignore_ascii_case("Computer") {
                "ComputerName"
            } else if label.eq_ignore_ascii_case("Pwd") {
                "Password"
            } else if label.eq_ignore_ascii_case("Serial") {
                "SerialNumber"
            } else {
                label
            })
        })
        .or_else(|| has_sensitive_xml_fragment(name).then_some("SensitiveXmlValue"))
}

/// Match a credential component in a compound XML name using the export vocabulary.
fn has_sensitive_xml_fragment(name: &str) -> bool {
    const FRAGMENTS: &[&str] = &[
        "credential",
        "key",
        "passphrase",
        "password",
        "secret",
        "token",
        "userprincipal",
        "username",
    ];
    let bytes = name.as_bytes();
    let mut part_start = 0;
    let mut index = 0;
    while index <= bytes.len() {
        let at_end = index == bytes.len();
        let separator = !at_end && matches!(bytes[index], b'_' | b'-' | b'.');
        let case_boundary = !at_end
            && index > part_start
            && bytes[index].is_ascii_uppercase()
            && (bytes[index - 1].is_ascii_lowercase()
                || (bytes[index - 1].is_ascii_uppercase()
                    && bytes
                        .get(index + 1)
                        .is_some_and(|byte| byte.is_ascii_lowercase())));
        if at_end || separator || case_boundary {
            if part_start < index
                && FRAGMENTS
                    .iter()
                    .any(|fragment| name[part_start..index].eq_ignore_ascii_case(fragment))
            {
                return true;
            }
            part_start = if separator { index + 1 } else { index };
        }
        index += 1;
    }
    false
}

/// Whether replacing a literal alias could erase a sensitive event field label.
pub fn may_label_sensitive_event_field(label: &str) -> bool {
    use crate::intune::apps::windows::common::starts_redacted_field;

    sensitive_xml_label(label)
        || starts_redacted_field(&format!("{label}="))
        || starts_redacted_field(&format!("-{label} x"))
}

fn sensitive_xml_label(label: &str) -> bool {
    const SENSITIVE_FIELDS: &str = concat!(
        "Password|Pwd|Passphrase|LicenseKey|License_Key|ProductKey|Product_Key|",
        "SerialKey|Serial|ApiKey|Api_Key|ApiSecret|Api_Secret|AccessToken|",
        "Access_Token|RefreshToken|BearerToken|Token|Secret|SecretKey|PrivateKey|",
        "ClientSecret|Client_Secret|Credential|",
        "Credentials|CredentialData|Authorization|AADTenantId|TenantId|DeviceId|",
        "HardwareHash|UserName|UserId|UserPrincipalName|RunAsUser|RunAsAccount|",
        "ComputerName|MachineName|HostName|DeviceName|RemoteHost|SubjectDomainName|",
        "TargetUserName|SubjectUserName|",
        r"Workstation[ \t]+Name|Source[ \t]+Network[ \t]+Address|",
        r"(?:Network[ \t]+)?Account[ \t]+(?:Name|Domain)"
    );

    static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r"(?i)\A(?:{SENSITIVE_FIELDS})\z"))
            .expect("diagnosis sensitive XML field regex")
    });
    SENSITIVE.is_match(label) || canonical_sensitive_label(label).is_some()
}

fn mask_xml_layer(
    value: &str,
    cdata_breaks: Option<&[usize]>,
    hidden: &HiddenEventFields<'_>,
    mode: XmlMask,
) -> String {
    use quick_xml::{events::Event, Reader, XmlVersion};

    if cdata_breaks.is_none() && !contains_xml_markup(value) {
        return value.to_owned();
    }

    let original_len = value.len();
    let value = value.trim_start_matches('\u{feff}');
    let bom = original_len - value.len();
    let mut breaks = cdata_breaks
        .unwrap_or_default()
        .iter()
        .filter_map(|offset| offset.checked_sub(bom))
        .peekable();
    // Join adjacent sections for credential recognition only. Reinsert every
    // visible boundary so two original tokens cannot become one error code.
    let mut copy_visible = |out: &mut String, mut from: usize, end: usize| {
        while let Some(at) = breaks.next_if(|at| *at <= end) {
            if at >= from {
                out.push_str(&value[from..at]);
                out.push_str("]]><![CDATA[");
                from = at;
            }
        }
        out.push_str(&value[from..end]);
    };

    // Keep reader offsets aligned with the source even for prose containing comparisons.
    let mut input = Cow::Borrowed(value);
    for (index, _) in value.match_indices('<') {
        if !starts_xml_markup(&value[index + 1..]) {
            input.to_mut().replace_range(index..index + 1, " ");
        }
    }
    let mut reader = Reader::from_str(input.as_ref());
    reader.config_mut().check_comments = true;
    // Rendered messages and extracted CDATA can mix literal ampersands with markup.
    reader.config_mut().allow_dangling_amp = true;
    let mut masked = String::with_capacity(value.len());
    let mut copied = 0;
    let mut body = String::new();
    let mut boundaries = Vec::new();
    let mut body_start = None;
    let mut body_end = 0;
    loop {
        let start = reader.buffer_position() as usize;
        let event = match reader.read_event() {
            Ok(Event::CData(data)) if cdata_breaks.is_none() => {
                body_end = reader.buffer_position() as usize;
                let end = body_end - "]]>".len();
                let from = end - data.into_inner().len();
                if body_start.is_some() {
                    boundaries.push(body.len());
                }
                body_start.get_or_insert(from);
                body.push_str(&value[from..end]);
                continue;
            }
            Ok(Event::Comment(_) | Event::PI(_)) if body_start.is_some() => {
                // Neither contributes text. The next CDATA still records a break.
                continue;
            }
            event => event,
        };
        if let Some(from) = body_start.take() {
            if (mode == XmlMask::Complete && start > body_end) || contains_xml_markup(&body) {
                masked.push_str(&value[copied..from]);
                masked.push_str(&mask_xml_layer(
                    &body,
                    Some(&boundaries),
                    hidden,
                    XmlMask::Complete,
                ));
                masked.push_str("]]>");
                // Leave trailing comments for the raw exporter to mask with their parent label.
                copied = if mode != XmlMask::Complete {
                    body_end
                } else {
                    start
                };
            }
            body.clear();
            boundaries.clear();
        }
        let (element, empty) = match event {
            Ok(Event::Comment(_) | Event::PI(_)) if mode == XmlMask::Complete => {
                // Keep the text boundary for masking without treating markup as evidence.
                copy_visible(&mut masked, copied, start);
                masked.push_str("<!---->");
                copied = reader.buffer_position() as usize;
                continue;
            }
            Ok(Event::Start(_) | Event::Empty(_)) if mode == XmlMask::CdataOnly => continue,
            Ok(Event::PI(_)) => continue,
            Err(_) if mode == XmlMask::EventPart => break,
            Ok(Event::Start(element)) => (element, false),
            Ok(Event::Empty(element)) => (element, true),
            Ok(Event::Eof) => break,
            Err(_) => {
                copy_visible(&mut masked, copied, start);
                masked.push_str("[redacted]");
                return masked;
            }
            _ => continue,
        };
        // Inspect each label, including duplicates, without rescanning earlier attributes.
        // A provider can repeat the same credential continuation in its raw
        // XML. Exclude that value without hiding a separate field of the same name.
        let sensitive_label = |label: &str| {
            if sensitive_xml_label(label) {
                return true;
            }
            if hidden.continuations.is_empty() {
                return false;
            }
            let key = label.trim().to_ascii_lowercase();
            let Some(values) = hidden.continuations.get(&key) else {
                return false;
            };
            !empty && hidden_xml_value(&value[start..], values)
        };
        let tag_end = reader.buffer_position() as usize;
        let mut attr_start = start + 1 + element.name().as_ref().len();
        let mut omitted_attrs = Vec::new();
        let sensitive = (mode == XmlMask::Complete
            && sensitive_label(element.local_name().as_ref()))
            || element.attributes().with_checks(false).any(|attribute| {
                let Ok(attribute) = attribute else {
                    return true;
                };
                // Use raw quoted spans to preserve entity escapes and CDATA boundaries.
                let Some(open) = input[attr_start..tag_end].find(['"', '\'']) else {
                    return true;
                };
                let end = attr_start + open + attribute.value.len() + 2;
                if end > tag_end {
                    return true;
                }
                let key = attribute.key.local_name();
                if !attribute.key.as_ref().starts_with("xmlns:")
                    && !key.as_ref().eq_ignore_ascii_case("key")
                    && sensitive_xml_label(key.as_ref())
                {
                    omitted_attrs.push(attr_start..end);
                }
                attr_start = end;
                if mode == XmlMask::EventPart {
                    return false;
                }
                if !["name", "key", "id"]
                    .iter()
                    .any(|label| key.as_ref().eq_ignore_ascii_case(label))
                {
                    return false;
                }
                match attribute.normalized_value(XmlVersion::Implicit1_0) {
                    Ok(label) => sensitive_label(label.trim()),
                    Err(_) => true,
                }
            });
        if !sensitive {
            for attr in omitted_attrs {
                copy_visible(&mut masked, copied, attr.start);
                copied = attr.end;
            }
            continue;
        }
        if mode == XmlMask::EventPart {
            break;
        }
        copy_visible(&mut masked, copied, start);
        let name = element.name();
        masked.push('<');
        masked.push_str(name.as_ref());
        masked.push_str(">[redacted]");
        // Consume the matching end, including nested namesakes. A truncated
        // sensitive value must leave the terminal marker for the scan boundary.
        if !empty && reader.read_to_end(name).is_err() {
            return masked;
        }
        masked.push_str("</");
        masked.push_str(name.as_ref());
        masked.push('>');
        copied = reader.buffer_position() as usize;
    }
    copy_visible(&mut masked, copied, value.len());
    masked
}

fn unfinished_event_part(part: &str) -> bool {
    let trimmed = part.trim_end();
    trimmed.is_empty() || trimmed.ends_with([':', '='])
}

// Omitted ranges count the message as position zero, followed by the token
// fields. A field can have no visible slot when it closes a hidden credential.
fn visit_normalized_event_text(
    message: &str,
    fields: &[(Option<usize>, &str)],
    mut visit: impl FnMut(String, bool),
) -> Vec<Range<usize>> {
    let mut omitted = Vec::new();
    let mut chunk_start = 0;
    let mut text = String::new();
    let mut group = Vec::new();
    for (index, part) in std::iter::once(message)
        .chain(fields.iter().map(|&(_, part)| part))
        .enumerate()
    {
        group.push(part);
        // An unfinished label such as CredentialData: owns the following value.
        if index < fields.len() && unfinished_event_part(part) {
            continue;
        }
        let group_start = index + 1 - group.len();
        let projected = redact_text_parts(group[0], &group[1..]);
        if projected == REDACTION_OVERSIZE_MARKER {
            // An omitted opening tag could conceal the meaning of later fragments.
            if group.iter().any(|part| part.contains('<')) {
                omitted.push(group_start..fields.len() + 1);
                break;
            }
            omitted.push(group_start..index + 1);
            group.clear();
            continue;
        }
        group.clear();
        if !text.is_empty() && text.len() + 2 + projected.len() > MAX_REDACTION_TEXT_BYTES {
            // Split only between complete fields. Never scan the continuation of
            // a truncated tag or an open sensitive value as independent evidence.
            if let Some(start) = text.rfind('<') {
                if starts_xml_markup(&text[start + 1..]) && !text[start..].contains('>') {
                    text.truncate(start);
                    omitted.push(chunk_start..fields.len() + 1);
                    break;
                }
                text = mask_sensitive_xml(&text);
                if text.ends_with("[redacted]") || text.len() > MAX_REDACTION_TEXT_BYTES {
                    omitted.push(chunk_start..fields.len() + 1);
                    if text.len() > MAX_REDACTION_TEXT_BYTES {
                        text.clear();
                    }
                    break;
                }
            }
            visit(std::mem::take(&mut text), false);
            chunk_start = group_start;
        }
        // Commas delimit outcome clauses while keeping nearby bare numbers in error context.
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(&projected);
    }
    if contains_xml_markup(&text) {
        text = mask_sensitive_xml(&text);
        if text.len() > MAX_REDACTION_TEXT_BYTES {
            omitted.push(chunk_start..fields.len() + 1);
            text.clear();
        }
    }
    visit(text, true);
    omitted
}

/// Adapts an event while scanning both normalized fields and the provider's raw XML for error
/// tokens. Raw XML is used only for lossless token enrichment; failure classification remains based
/// on the normalized message and EventData values.
pub fn adapt_event_entry_with_data_and_raw_xml(
    entry: EventLogEntry,
    event_data: &[String],
    raw_xml: &str,
) -> EventDiagnosis {
    let family = event_family(&entry);
    adapt_event_entry_for_family(entry, event_data, raw_xml, family, None, None)
}

fn adapt_event_entry_for_family(
    entry: EventLogEntry,
    event_data: &[String],
    raw_xml: &str,
    family: EventFamily,
    record_id_text: Option<&str>,
    input_record_index: Option<u32>,
) -> EventDiagnosis {
    let evidence = EvidenceRef::Event(EventEvidenceRef {
        source: entry.source_file.clone(),
        provider: entry.provider.clone(),
        event_id: entry.event_id,
        record_id: entry.id,
        record_id_text: record_id_text
            .map(str::to_owned)
            .or_else(|| (entry.id != 0).then(|| entry.id.to_string())),
        fallback_identity: (entry.id == 0)
            .then(|| event_fallback_identity(&entry, event_data, raw_xml)),
        machine: entry.computer.clone(),
        channel: Some(entry.channel_display.clone()),
        activity_id: entry.correlation_activity_id.clone(),
        input_record_index,
    });
    let evidence_id = evidence.stable_id();
    static EMPTY_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\bCredentialData\s*["']?\s*[:=]\s*\z"#)
            .expect("unfinished credential label regex")
    });
    let mut entry = entry;
    let mut token_fields = Vec::with_capacity(event_data.len());
    let mut visible_fields = Vec::with_capacity(event_data.len());
    let mut identity_fields = RenderedFields::new();
    let mut hidden_xml = HiddenEventFields::default();
    let mut pending_credential = EMPTY_CREDENTIAL.is_match(&entry.message);
    mask_clipped_event_values(&mut entry.message, event_data);
    for (index, field) in event_data.iter().enumerate() {
        let hidden = pending_credential;
        let assignment = split_event_data_field(field);
        let sensitive = assignment
            .is_some_and(|(name, _)| !is_event_identity(name) && sensitive_xml_label(name.trim()));
        if hidden {
            pending_credential = unfinished_event_part(field);
            if !pending_credential {
                // Close the label without consuming the next independent field.
                token_fields.push((None, "[redacted]"));
            }
        } else {
            pending_credential = EMPTY_CREDENTIAL.is_match(field);
            // A label inside a sensitive value can precede an independent status.
            // Keep ambiguous payloads on the credential masking path.
            if pending_credential
                && sensitive
                && assignment.is_some_and(|(_, value)| !value.trim().is_empty())
                && event_data
                    .get(index + 1)
                    .and_then(|next| split_event_data_field(next))
                    .is_some_and(|(name, value)| {
                        status_field(name.trim()) && !unfinished_event_part(value)
                    })
            {
                pending_credential = false;
            }
            if !sensitive {
                visible_fields.push(field.as_str());
            }
        }
        if let Some((name, value)) = assignment.filter(|(name, _)| {
            hidden || sensitive || is_event_identity(name) || is_xml_metadata_name(name)
        }) {
            if hidden {
                let key = name.trim().to_ascii_lowercase();
                // Native EventData assigns Data1, Data2, ... to anonymous Data
                // elements. Empty slots are omitted from the normalized fields.
                // Match the hidden value itself so a missing slot cannot shift it.
                if key
                    .strip_prefix("data")
                    .is_some_and(|n| n.parse::<usize>().is_ok())
                {
                    hidden_xml
                        .continuations
                        .entry("data".into())
                        .or_default()
                        .insert(value.trim());
                }
                hidden_xml
                    .continuations
                    .entry(key)
                    .or_default()
                    .insert(value.trim());
            }
            // A fallback message can repeat a hidden structured value.
            let values = if sensitive && !is_xml_metadata_name(name) {
                hidden_xml
                    .credentials
                    .entry(name.trim().to_ascii_lowercase())
                    .or_default()
            } else {
                identity_fields
                    .entry(name.trim().to_ascii_lowercase())
                    .or_default()
            };
            values.push(Cow::Borrowed(value));
            if let Cow::Owned(short) = event_data_summary_value(value) {
                values.push(Cow::Owned(short));
            }
        } else if !hidden {
            token_fields.push((Some(visible_fields.len() - 1), field.as_str()));
        }
    }
    let has_repeats = !identity_fields.is_empty() || !hidden_xml.credentials.is_empty();
    let blank_repeats = |text: &str| match blank_rendered_identity_fields(
        text,
        &identity_fields,
        &hidden_xml.credentials,
    ) {
        Cow::Owned(masked) => Some(masked),
        Cow::Borrowed(_) => None,
    };
    // Token extraction and finding details must see the same protected values.
    let mut replacements = Vec::new();
    let mut projection_cut = None;
    if has_repeats {
        let project = |text: &str| -> Result<Option<String>, ()> {
            // The existing size guard needs the original markup for continuations.
            if text.len() > MAX_REDACTION_TEXT_BYTES {
                return Ok(None);
            }
            let masked = blank_repeats(text);
            let part = masked.as_deref().unwrap_or(text);
            if contains_xml_markup(part) {
                let embedded = mask_event_part_markup(part);
                match crate::intune::apps::windows::common::project_xml_fields(
                    &embedded,
                    Some(&blank_repeats),
                ) {
                    Some(Cow::Owned(projected)) => return Ok(Some(projected)),
                    Some(Cow::Borrowed(_)) => {}
                    None => return Err(()),
                }
            }
            Ok(masked)
        };
        match project(&entry.message) {
            Ok(Some(message)) => entry.message = message,
            Ok(None) => {}
            Err(()) => {
                entry.message = REDACTION_OVERSIZE_MARKER.to_owned();
                token_fields.clear();
                visible_fields.clear();
            }
        }
        for (index, &(slot, field)) in token_fields.iter().enumerate() {
            let Some(slot) = slot else { continue };
            if field.len() > MAX_REDACTION_TEXT_BYTES {
                continue;
            }
            // Keep the outer assignment intact. Only its payload can be a repeat.
            let value = split_event_data_field(field).map_or(field, |(_, value)| value);
            match project(value) {
                Ok(Some(mut masked)) => {
                    masked.insert_str(0, &field[..field.len() - value.len()]);
                    replacements.push((index, slot, masked));
                }
                Ok(None) => {}
                Err(()) => {
                    // Later fields may continue a credential in the omitted XML.
                    projection_cut = Some((index, slot));
                    break;
                }
            }
        }
    }
    if let Some((index, slot)) = projection_cut {
        token_fields.truncate(index);
        visible_fields.truncate(slot);
    }
    for (index, slot, masked) in &replacements {
        token_fields[*index].1 = masked;
        visible_fields[*slot] = masked;
    }
    let visible_xml = if raw_xml.len() > MAX_REDACTION_TEXT_BYTES {
        REDACTION_OVERSIZE_MARKER.to_owned()
    } else if raw_xml.is_empty() {
        String::new()
    } else {
        let xml = mask_xml_layer(raw_xml, None, &hidden_xml, XmlMask::Complete);
        crate::intune::apps::windows::common::redact_xml_text(
            &xml,
            if has_repeats {
                Some(&blank_repeats)
            } else {
                None
            },
        )
        .into_text()
    };
    let mut explicit_failure_signal = false;
    let mut explicit_success_signal = false;
    let mut errors = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let omitted = visit_normalized_event_text(&entry.message, &token_fields, |mut text, last| {
        let visible = blank_redaction_tokens(&text);
        let visible = blank_identity_ranges(&visible, &[correlation_id_ranges(&text)]);
        explicit_failure_signal |= explicit_failure(&visible);
        explicit_success_signal |= explicit_success(&visible);
        let xml_start = text.len();
        if last && !visible_xml.is_empty() {
            text.push(' ');
            text.push_str(&visible_xml);
        }
        for token in enrich_event_tokens(&text, xml_start) {
            if seen.insert(token.raw.clone()) {
                errors.push(token);
            }
        }
    });
    let capped =
        projection_cut.is_some() || !omitted.is_empty() || visible_xml == REDACTION_OVERSIZE_MARKER;
    for range in omitted {
        if range.start == 0 {
            entry.message = REDACTION_OVERSIZE_MARKER.to_owned();
        }
        for &(slot, _) in &token_fields[range.start.saturating_sub(1)..range.end - 1] {
            if let Some(slot) = slot {
                visible_fields[slot] = "";
            }
        }
    }
    let pairs = event_data_pairs(&visible_fields, &visible_xml);
    let status_success = event_status_values(&pairs).any(success_status);
    let failure = explicit_failure_signal
        || (matches!(
            entry.severity,
            EventLogSeverity::Critical | EventLogSeverity::Error
        ) && !status_success);
    let contradictory = failure && explicit_success_signal;
    let mut findings = Vec::new();
    let operational = operational_event_finding(
        family,
        &entry,
        &evidence,
        &pairs,
        &errors,
        explicit_failure_signal,
        explicit_success_signal,
    );
    if let Some(finding) = operational {
        findings.push(finding);
    } else if !matches!(family, EventFamily::Other) && contradictory {
        findings.push(DiagnosisFinding {
            finding_id: format!("{evidence_id}:contradictory"),
            class: FindingClass::ContradictoryEvidence,
            severity: event_severity(entry.severity),
            confidence: FindingConfidence::Medium,
            title: format!("{} event contains contradictory status signals", family_label(family)),
            summary: "The same event contains both success and failure language; no terminal outcome is asserted.".to_string(),
            evidence: vec![evidence.clone()],
            evidence_omitted: 0,
            coverage_gaps: Vec::new(),
            recommended_checks: vec!["Inspect the provider XML and adjacent records for the authoritative terminal state.".to_string()],
        });
    } else if !matches!(family, EventFamily::Other) && failure && !status_success {
        let confidence = if explicit_failure_signal {
            FindingConfidence::High
        } else {
            FindingConfidence::Medium
        };
        findings.push(DiagnosisFinding {
            finding_id: format!("{evidence_id}:failure"),
            class: FindingClass::ConfirmedFailure,
            severity: event_severity(entry.severity),
            confidence,
            title: format!("{} event reports a failure", family_label(family)),
            summary: entry.message.clone(),
            evidence: vec![evidence.clone()],
            evidence_omitted: 0,
            coverage_gaps: Vec::new(),
            recommended_checks: vec![format!(
                "Inspect the {} source record and its provider-specific error details.",
                family_label(family)
            )],
        });
    } else if !matches!(family, EventFamily::Other)
        && matches!(entry.severity, EventLogSeverity::Warning)
    {
        findings.push(DiagnosisFinding {
            finding_id: format!("{evidence_id}:symptom"),
            class: FindingClass::Symptom,
            severity: FindingSeverity::Warning,
            confidence: FindingConfidence::Medium,
            title: format!("{} event is a warning", family_label(family)),
            summary: entry.message.clone(),
            evidence: vec![evidence.clone()],
            evidence_omitted: 0,
            coverage_gaps: Vec::new(),
            recommended_checks: vec![
                "Compare this warning with the surrounding timeline and source coverage."
                    .to_string(),
            ],
        });
    }
    if capped {
        findings.push(rule_coverage_finding(
            &evidence,
            family_label(family),
            "event-text-capped",
            CoverageState::Capped,
            "Some event text was omitted at the redaction size limit.".into(),
            "Inspect the original event for additional details.".into(),
        ));
    }
    EventDiagnosis {
        evidence: vec![evidence],
        family,
        findings,
        error_tokens: errors,
    }
}
/// Adapts an existing normalized text-log entry without asserting that neutral lines are failures.
pub fn adapt_log_entry(entry: LogEntry) -> Option<DiagnosisFinding> {
    adapt_log_entry_with_record_index(entry, None)
}

/// Preserves the submitted record position when the text came from an archive.
pub fn adapt_log_entry_with_record_index(
    entry: LogEntry,
    archive_record_index: Option<u32>,
) -> Option<DiagnosisFinding> {
    let evidence = EvidenceRef::from_text_log(TextLogEvidenceRef {
        source: entry
            .source_file
            .clone()
            .unwrap_or_else(|| entry.file_path.clone()),
        file_path: entry.file_path.clone(),
        line_number: entry.line_number,
        entry_id: entry.id,
        archive_record_index,
    });
    let mut diagnostic_text = entry.message.clone();
    for value in [entry.result_code.as_deref(), entry.gle_code.as_deref()]
        .into_iter()
        .flatten()
    {
        diagnostic_text.push(' ');
        diagnostic_text.push_str(value);
    }
    let explicit = explicit_failure(&diagnostic_text);
    let failure = explicit || matches!(entry.severity, Severity::Error);
    let warning = matches!(entry.severity, Severity::Warning);
    if !failure && !warning {
        return None;
    }
    let class = if failure {
        FindingClass::ConfirmedFailure
    } else {
        FindingClass::Symptom
    };
    let severity = match entry.severity {
        Severity::Error => FindingSeverity::Error,
        Severity::Warning => FindingSeverity::Warning,
        Severity::Success | Severity::Info if explicit => FindingSeverity::Error,
        Severity::Success | Severity::Info => FindingSeverity::Info,
    };
    Some(DiagnosisFinding {
        finding_id: format!("{}:{class:?}", evidence.stable_id()),
        class,
        severity,
        confidence: if explicit {
            FindingConfidence::High
        } else {
            FindingConfidence::Medium
        },
        title: if failure {
            "Text log reports a failure".to_string()
        } else {
            "Text log contains a warning".to_string()
        },
        summary: entry.message,
        evidence: vec![evidence],
        evidence_omitted: 0,
        coverage_gaps: Vec::new(),
        recommended_checks: vec![
            "Inspect the source log entry and adjacent records for the terminal operation state."
                .to_string(),
        ],
    })
}

fn map_intune_severity(value: IntuneFindingSeverity) -> FindingSeverity {
    match value {
        IntuneFindingSeverity::Info => FindingSeverity::Info,
        IntuneFindingSeverity::Warning => FindingSeverity::Warning,
        IntuneFindingSeverity::Error => FindingSeverity::Error,
        IntuneFindingSeverity::Blocker => FindingSeverity::Critical,
    }
}

fn map_intune_confidence(value: IntuneFindingConfidence) -> FindingConfidence {
    match value {
        IntuneFindingConfidence::Low => FindingConfidence::Low,
        IntuneFindingConfidence::Medium => FindingConfidence::Medium,
        IntuneFindingConfidence::High => FindingConfidence::High,
    }
}

/// Adapts an Intune finding as a `LikelyContributor`; it preserves source assertions without adding new semantics.
pub fn adapt_intune_finding(value: &IntuneFinding) -> DiagnosisFinding {
    DiagnosisFinding {
        finding_id: value.finding_id.clone(),
        class: FindingClass::LikelyContributor,
        severity: map_intune_severity(value.severity.clone()),
        confidence: map_intune_confidence(value.confidence.clone()),
        title: value.title.clone(),
        summary: value.summary.clone(),
        evidence: value
            .evidence
            .iter()
            .cloned()
            .map(EvidenceRef::Intune)
            .collect(),
        evidence_omitted: 0,
        coverage_gaps: value
            .coverage_gap_ids
            .iter()
            .map(|id| CoverageGap {
                id: id.clone(),
                source: "intune".to_string(),
                state: CoverageState::Unknown,
                detail:
                    "Intune finding cites an incomplete artifact; capture state was not supplied."
                        .to_string(),
                evidence: Vec::new(),
                input_indices: Vec::new(),
            })
            .collect(),
        recommended_checks: value.recommended_checks.clone(),
    }
}

fn map_esp_severity(value: EspFindingSeverity) -> FindingSeverity {
    match value {
        EspFindingSeverity::Info => FindingSeverity::Info,
        EspFindingSeverity::Warning => FindingSeverity::Warning,
        EspFindingSeverity::Error => FindingSeverity::Error,
        EspFindingSeverity::Blocker => FindingSeverity::Critical,
    }
}

fn map_esp_confidence(value: EspFindingConfidence) -> FindingConfidence {
    match value {
        EspFindingConfidence::Low => FindingConfidence::Low,
        EspFindingConfidence::Medium => FindingConfidence::Medium,
        EspFindingConfidence::High => FindingConfidence::High,
    }
}

/// Adapts an ESP finding as a `LikelyContributor`; it preserves source assertions without adding new semantics.
pub fn adapt_esp_finding(value: &EspDiagnosticFinding) -> DiagnosisFinding {
    DiagnosisFinding {
        finding_id: value.finding_id.clone(),
        class: FindingClass::LikelyContributor,
        severity: map_esp_severity(value.severity.clone()),
        confidence: map_esp_confidence(value.confidence.clone()),
        title: value.title.clone(),
        summary: value.summary.clone(),
        evidence: value
            .evidence
            .iter()
            .cloned()
            .map(EvidenceRef::Esp)
            .collect(),
        evidence_omitted: 0,
        coverage_gaps: value
            .coverage_gap_ids
            .iter()
            .map(|id| CoverageGap {
                id: id.clone(),
                source: "esp".to_string(),
                state: CoverageState::Unknown,
                detail: "ESP finding cites an incomplete artifact; capture state was not supplied."
                    .to_string(),
                evidence: Vec::new(),
                input_indices: Vec::new(),
            })
            .collect(),
        recommended_checks: value.recommended_checks.clone(),
    }
}

fn map_sccm_class(value: SccmFindingClass) -> FindingClass {
    match value {
        SccmFindingClass::ConfirmedFailure => FindingClass::ConfirmedFailure,
        SccmFindingClass::LikelyContributor => FindingClass::LikelyContributor,
        SccmFindingClass::Symptom => FindingClass::Symptom,
        SccmFindingClass::ContradictoryEvidence => FindingClass::ContradictoryEvidence,
        SccmFindingClass::BlockedOrDeferred | SccmFindingClass::InsufficientEvidence => {
            FindingClass::CoverageGap
        }
        SccmFindingClass::Recovered => FindingClass::Recovered,
    }
}

fn map_sccm_severity(value: Severity) -> FindingSeverity {
    match value {
        Severity::Success | Severity::Info => FindingSeverity::Info,
        Severity::Warning => FindingSeverity::Warning,
        Severity::Error => FindingSeverity::Error,
    }
}

fn map_sccm_confidence(value: SccmConfidence) -> FindingConfidence {
    match value {
        SccmConfidence::None => FindingConfidence::Unknown,
        SccmConfidence::Low => FindingConfidence::Low,
        SccmConfidence::Moderate => FindingConfidence::Medium,
        SccmConfidence::High => FindingConfidence::High,
    }
}

/// Adapts an SCCM finding while preserving its source classification without adding new semantics.
pub fn adapt_sccm_finding(value: &SccmFinding) -> DiagnosisFinding {
    let mut evidence: Vec<EvidenceRef> = value
        .evidence
        .iter()
        .cloned()
        .map(EvidenceRef::Sccm)
        .collect();
    evidence.extend(
        value
            .terminal_evidence
            .iter()
            .map(|terminal| EvidenceRef::Sccm(terminal.reference.clone())),
    );
    DiagnosisFinding {
        finding_id: value.finding_id.clone(),
        class: map_sccm_class(value.class.clone()),
        severity: map_sccm_severity(value.severity),
        confidence: map_sccm_confidence(value.confidence),
        title: value.title.clone(),
        summary: value.summary.clone(),
        evidence,
        evidence_omitted: 0,
        coverage_gaps: value
            .coverage_gaps
            .iter()
            .map(|gap| CoverageGap {
                id: gap.artifact_id.clone(),
                source: gap.artifact_id.clone(),
                state: match gap.coverage {
                    crate::sccm::SccmCoverageState::Captured => CoverageState::Covered,
                    crate::sccm::SccmCoverageState::Absent => CoverageState::Absent,
                    crate::sccm::SccmCoverageState::AccessDenied => CoverageState::AccessDenied,
                    crate::sccm::SccmCoverageState::Capped => CoverageState::Capped,
                    crate::sccm::SccmCoverageState::Skipped => CoverageState::Skipped,
                    crate::sccm::SccmCoverageState::Unsupported => CoverageState::Unsupported,
                    crate::sccm::SccmCoverageState::ParseFailed => CoverageState::ParseFailed,
                },
                detail: "SCCM source coverage is incomplete.".to_string(),
                evidence: Vec::new(),
                input_indices: Vec::new(),
            })
            .collect(),
        recommended_checks: value
            .next_artifacts
            .iter()
            .map(|request| request.reason.clone())
            .collect(),
    }
}

/// Adapts a dsregcmd insight as a `LikelyContributor`; it preserves the insight without adding new semantics.
pub fn adapt_dsregcmd_insight(
    value: &crate::dsregcmd::DsregcmdDiagnosticInsight,
) -> DiagnosisFinding {
    DiagnosisFinding {
        finding_id: value.id.clone(),
        class: FindingClass::LikelyContributor,
        severity: match value.severity.clone() {
            crate::intune::apps::windows::ime::models::IntuneDiagnosticSeverity::Info => {
                FindingSeverity::Info
            }
            crate::intune::apps::windows::ime::models::IntuneDiagnosticSeverity::Warning => {
                FindingSeverity::Warning
            }
            crate::intune::apps::windows::ime::models::IntuneDiagnosticSeverity::Error => {
                FindingSeverity::Error
            }
        },
        confidence: FindingConfidence::Medium,
        title: value.title.clone(),
        summary: value.summary.clone(),
        evidence: value
            .evidence
            .iter()
            .cloned()
            .map(EvidenceRef::DsregcmdRaw)
            .collect(),
        evidence_omitted: 0,
        coverage_gaps: Vec::new(),
        recommended_checks: value.next_checks.clone(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum CorrelationBasis {
    ExactIdentifier,
    CandidateIdentifier,
    TimestampOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum CorrelationStatus {
    Exact,
    Candidate,
    Ambiguous,
    CoverageBlocked,
    NotCausal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationEvidence {
    pub origin_id: String,
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrelationEdge {
    pub left: String,
    pub right: Option<String>,
    pub basis: CorrelationBasis,
    pub status: CorrelationStatus,
    #[serde(default)]
    pub candidate_ids: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<CorrelationEvidence>,
}

/// Converts the unified timeline's exact-first edge into the diagnosis edge contract.
pub fn adapt_timeline_edge(
    value: &crate::unified_timeline::TimelineCorrelationEdge,
) -> CorrelationEdge {
    use crate::unified_timeline::{TimelineCorrelationCoverageState, TimelineCorrelationStrength};

    let basis = match &value.key.kind {
        crate::unified_timeline::TimelineCorrelationKeyKind::Secondary => {
            CorrelationBasis::CandidateIdentifier
        }
        _ => CorrelationBasis::ExactIdentifier,
    };
    let status = match (value.strength, &value.coverage.state) {
        (TimelineCorrelationStrength::Ambiguous, _) => CorrelationStatus::Ambiguous,
        (_, TimelineCorrelationCoverageState::Gap) => CorrelationStatus::CoverageBlocked,
        (TimelineCorrelationStrength::Exact, _) => CorrelationStatus::Exact,
        (TimelineCorrelationStrength::Candidate, _) => CorrelationStatus::Candidate,
    };
    CorrelationEdge {
        left: value.from_id.clone(),
        right: value.to_id.clone(),
        basis,
        status,
        candidate_ids: value.candidate_ids.clone(),
        evidence: value
            .evidence
            .iter()
            .map(|item| CorrelationEvidence {
                origin_id: item.origin_id.clone(),
                field: item.field.clone(),
                value: item.value.clone(),
            })
            .collect(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosisOverview {
    /// Stable, non-causal outcome selected from finding precedence.
    pub outcome: String,
    pub headline: String,
    pub finding_count: usize,
    /// Exact count of non-coverage findings before any native display projection is truncated.
    pub actionable_finding_count: usize,
    pub coverage_gap_count: usize,
    pub evidence_count: usize,
    pub correlation_count: usize,
    /// Exact count of diagnosed events carrying at least one enriched error token.
    pub error_token_event_count: usize,
}

impl Default for DiagnosisOverview {
    fn default() -> Self {
        Self {
            outcome: "noFindings".to_string(),
            headline: "No issues detected.".to_string(),
            finding_count: 0,
            actionable_finding_count: 0,
            coverage_gap_count: 0,
            evidence_count: 0,
            correlation_count: 0,
            error_token_event_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosisSummary {
    pub findings: Vec<DiagnosisFinding>,
    pub evidence: Vec<EvidenceRef>,
    pub coverage_gaps: Vec<CoverageGap>,
    pub correlations: Vec<CorrelationEdge>,
    pub events: Vec<EventDiagnosis>,
    pub overview: DiagnosisOverview,
}

struct MachineReplacements<'a> {
    by_value: &'a BTreeMap<String, String>,
    ordered: Vec<(&'a str, &'a str)>,
    generated_gap: Option<(String, String)>,
}

impl<'a> MachineReplacements<'a> {
    fn new(by_value: &'a BTreeMap<String, String>) -> Self {
        let mut ordered: Vec<_> = by_value
            .iter()
            .filter(|(machine, replacement)| machine != replacement)
            .map(|(machine, replacement)| (machine.as_str(), replacement.as_str()))
            .collect();
        ordered.sort_unstable_by(|(left, _), (right, _)| {
            right.len().cmp(&left.len()).then_with(|| left.cmp(right))
        });
        Self {
            by_value,
            ordered,
            generated_gap: None,
        }
    }
}

/// Apply workload-specific literal masking only to source text between generated spans.
pub(crate) fn map_event_source_gaps(
    value: &str,
    mut scrub: impl FnMut(&str, Option<char>, Option<char>, bool) -> String,
) -> String {
    use crate::intune::apps::windows::common::{redact_rendered_text_with_spans, redact_xml_text};

    if value.len() > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }
    let xml = contains_xml_markup(value);
    let tracked = if xml {
        redact_xml_text(&mask_sensitive_xml(value), None)
    } else {
        redact_rendered_text_with_spans(value)
    };
    tracked.map_source_gaps(|source, before, after| scrub(source, before, after, xml))
}

fn redact_identifier(value: &str, machines: &MachineReplacements<'_>) -> String {
    redact_identifier_fields(value, machines, None, |_| None)
}

fn redact_identifier_fields(
    value: &str,
    machines: &MachineReplacements<'_>,
    origin: Option<(&str, &str)>,
    coordinate: impl Fn(&str) -> Option<Range<usize>>,
) -> String {
    use crate::intune::apps::windows::common::redact_text_with_field_spans;

    if value.len() > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }
    let origin = origin.filter(|(source, _)| value.contains(*source));
    if origin.is_none() && machines.ordered.is_empty() {
        return redact_event_message(value);
    }
    // Only original text participates in machine substitution. Generated labels
    // and the digests of credentials that contain them must remain intact.
    let scrub = |source: &str, xml: bool| {
        if machines.ordered.is_empty() {
            return source.to_owned();
        }
        let mut out = String::with_capacity(source.len());
        let mut cursor = 0;
        for (at, _) in source.char_indices() {
            if at < cursor {
                continue;
            }
            let Some(&(name, replacement)) = machines
                .ordered
                .iter()
                .find(|&&(name, _)| !name.is_empty() && source[at..].starts_with(name))
            else {
                continue;
            };
            // Retain only the fixed XML marker and the label of an existing host
            // token. The payload and arbitrary source labels remain maskable.
            if source[..at].ends_with('[') {
                let tail = &source[at - 1..];
                if (xml && name == "redacted" && tail.starts_with("[redacted]"))
                    || (name == "host"
                        && tail.starts_with("[host:")
                        && split_leading_token(tail).is_some())
                {
                    continue;
                }
            }
            out.push_str(&source[cursor..at]);
            out.push_str(replacement);
            cursor = at + name.len();
        }
        out.push_str(&source[cursor..]);
        out
    };
    let mut fields: Vec<_> = origin.into_iter().collect();
    if value.contains("Remote: ") {
        fields.extend(machines.ordered.iter().copied().filter(|&(source, label)| {
            source.starts_with("Remote: ")
                && label == "Remote: [redacted]"
                && value.contains(source)
        }));
    }
    let protected = coordinate(value);
    if fields.is_empty() && protected.is_none() {
        return map_event_source_gaps(value, |text, _, _, xml| scrub(text, xml));
    }

    // Match whole origins and longest recorded routes before broad masking.
    // Keep each field intact so a credential can consume the entire replacement.
    let locate = |text: &str| {
        let mut spans = Vec::new();
        if !fields.is_empty() {
            let mut cursor = 0;
            for (at, _) in text.char_indices() {
                if at < cursor {
                    continue;
                }
                if let Some(&(source, label)) = fields
                    .iter()
                    .find(|&&(source, _)| text[at..].starts_with(source))
                {
                    cursor = at + source.len();
                    spans.push((at..cursor, label));
                }
            }
        }
        spans
    };
    let original = locate(value);
    let tracked = redact_text_with_field_spans(value, None, |prepared| {
        let found = locate(prepared);
        if original
            .iter()
            .map(|(range, _)| &value[range.clone()])
            .ne(found.iter().map(|(range, _)| &prepared[range.clone()]))
        {
            // XML or Security field masking has already split a recorded source.
            return vec![(0..prepared.len(), "[redacted]".to_owned())];
        }
        let mut bytes = prepared.len();
        let mut spans = Vec::new();
        for (range, label) in found {
            bytes = bytes.saturating_add(label.len().saturating_sub(range.len()));
            if bytes > MAX_REDACTION_TEXT_BYTES {
                return vec![(0..prepared.len(), REDACTION_OVERSIZE_MARKER.to_owned())];
            }
            spans.push((range, label.to_owned()));
        }
        if let (Some(raw), Some(slot)) = (protected, coordinate(prepared)) {
            if value[raw] == prepared[slot.clone()]
                && spans
                    .iter()
                    .all(|(range, _)| range.end <= slot.start || slot.end <= range.start)
            {
                spans.push((slot.clone(), prepared[slot].to_owned()));
                spans.sort_unstable_by_key(|(range, _)| range.start);
            }
        }
        spans
    });
    let xml = contains_xml_markup(value);
    let projected = tracked.map_source_gaps(|text, _, _| scrub(text, xml));
    if projected.len() > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }
    projected
}

fn redact_evidence(reference: &mut EvidenceRef, machines: &MachineReplacements<'_>) {
    match reference {
        EvidenceRef::Intune(value) => {
            value.source_artifact_id = redact_identifier(&value.source_artifact_id, machines);
            value.evidence_id = redact_identifier(&value.evidence_id, machines);
        }
        EvidenceRef::Esp(value) => {
            value.source_artifact_id = redact_identifier(&value.source_artifact_id, machines);
            value.evidence_id = redact_identifier(&value.evidence_id, machines);
        }
        EvidenceRef::Sccm(value) => {
            value.artifact_id = redact_identifier(&value.artifact_id, machines);
            value.entry_id = redact_identifier(&value.entry_id, machines);
        }
        EvidenceRef::DsregcmdRaw(value) => *value = redact_identifier(value, machines),
        EvidenceRef::TextLog(value) => {
            value.source = redact_identifier(&value.source, machines);
            value.file_path = redact_identifier(&value.file_path, machines);
        }
        EvidenceRef::Event(value) => {
            value.source = redact_identifier(&value.source, machines);
            value.provider = redact_identifier(&value.provider, machines);
            if let Some(text) = &mut value.record_id_text {
                // Decimal record coordinates can contain a numeric hostname by coincidence.
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    *text = redact_identifier(text, machines);
                }
            }
            value.fallback_identity = value
                .fallback_identity
                .as_deref()
                .map(|value| redact_identifier(value, machines));
            value.machine = value.machine.as_deref().map(|machine| {
                machines
                    .by_value
                    .get(machine)
                    .cloned()
                    .unwrap_or_else(|| redact_labeled_value("ComputerName", machine))
            });
            value.channel = value
                .channel
                .as_deref()
                .map(|value| redact_identifier(value, machines));
            value.activity_id = value
                .activity_id
                .as_deref()
                .map(|value| redact_identifier(value, machines));
        }
    }
}

/// Event Logs has no caller-provided analysis secret. Mask remote aliases without
/// preserving equality across exports (ADR-004 revision 1, ruling 4).
pub const REDACTED_REMOTE_HOST: &str = "[redacted]";

/// Byte range of a Windows refusal code in a native remote coverage message.
/// This preserves numeric evidence during masking. The caller supplies the coverage kind.
pub fn remote_refusal_code_range(reason: &str) -> Option<std::ops::Range<usize>> {
    const QUERY: &str = "the Event Log service refused the channel query (Windows error ";
    if let Some(status) = reason.strip_prefix(QUERY) {
        let code = match status {
            "5: Access is denied)" => "5",
            "1314: A required privilege is not held by the client)" => "1314",
            _ => return None,
        };
        return Some(QUERY.len()..QUERY.len() + code.len());
    }
    // Tail startup, enumeration and interrupted reads can wrap the native error.
    let body = reason.strip_suffix(')')?;
    let body = body.strip_suffix(')').unwrap_or(body);
    let (detail, allowed): (&str, &[&str]) =
        if let Some((_, detail)) = body.rsplit_once(": access denied (") {
            (detail, &["5", "1314"])
        } else {
            let (_, detail) = body.rsplit_once(": credentials rejected (")?;
            (detail, &["86", "1326", "1327", "1385"])
        };
    let code = match detail.rsplit_once(", error ") {
        Some((_, code)) => code,
        None => detail.strip_prefix("error ")?,
    };
    allowed
        .contains(&code)
        .then(|| body.len() - code.len()..body.len())
}

/// Masks the normalized remote route without interpreting file paths as hosts.
pub fn redacted_remote_source_label(source: &str) -> Option<String> {
    let machine = source.strip_prefix("Remote: ")?;
    if machine.is_empty()
        || machine.trim() != machine
        || machine.contains(['/', '\\'])
        || machine.chars().any(char::is_control)
    {
        return None;
    }
    Some(format!("Remote: {REDACTED_REMOTE_HOST}"))
}

fn collect_machines_from_evidence(
    reference: &EvidenceRef,
    machines: &mut BTreeMap<String, String>,
) {
    if let EvidenceRef::Event(value) = reference {
        if let Some(masked) = redacted_remote_source_label(&value.source) {
            machines.insert(value.source.clone(), masked);
        }
        if let Some(machine) = value.machine.as_deref() {
            let labeled = machine.split_once('=');
            if labeled.is_none() && machines.contains_key(machine) {
                return;
            }
            let (label, value) = labeled.unwrap_or(("ComputerName", machine));
            let replacement = redact_labeled_value(label, value);
            machines
                .entry(machine.to_owned())
                .or_insert_with(|| replacement.clone());
            if labeled.is_some() && !value.is_empty() {
                let prefix = format!("{label}=");
                let value_replacement = replacement
                    .strip_prefix(&prefix)
                    .unwrap_or(&replacement)
                    .to_owned();
                machines
                    .entry(value.to_owned())
                    .or_insert(value_replacement);
            }
        }
    }
}

fn collect_machines_from_gap(gap: &CoverageGap, machines: &mut BTreeMap<String, String>) {
    for evidence in &gap.evidence {
        collect_machines_from_evidence(evidence, machines);
    }
}

fn collect_machines_from_finding(
    finding: &DiagnosisFinding,
    machines: &mut BTreeMap<String, String>,
) {
    for evidence in &finding.evidence {
        collect_machines_from_evidence(evidence, machines);
    }
    for gap in &finding.coverage_gaps {
        collect_machines_from_gap(gap, machines);
    }
}

// Native event origins can repeat the machine in the source and machine fields.
// Hash the whole identity, including any occurrence suffix, even when clipped.
fn timeline_origin_label(origin: &str) -> Option<String> {
    let (len, _) = origin.strip_prefix("source")?.split_once(':')?;
    if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    use std::fmt::Write;
    let mut label = String::from("event:");
    for byte in Sha256::digest(origin.as_bytes()) {
        write!(label, "{byte:02x}").expect("writing to a string");
    }

    // Delimiters can be literal source data. Only expose a record number after
    // walking all three byte-counted fields of the original event ID.
    let mut tail = origin;
    for field in ["source", "|machine", "|channel"] {
        let Some(rest) = tail
            .strip_prefix(field)
            .and_then(|value| value.split_once(':'))
            .and_then(|(size, value)| value.get(size.parse::<usize>().ok()?..))
        else {
            return Some(label);
        };
        tail = rest;
    }
    if let Some(record) = tail.strip_prefix("|record") {
        if !record.is_empty() && record.bytes().all(|b| b.is_ascii_digit()) {
            label.push_str(tail);
        }
    }
    Some(label)
}

fn timeline_coverage_source(gap: &CoverageGap) -> Option<String> {
    let origin = gap.source.strip_prefix("timeline:")?;
    // SCCM artifacts can resemble timeline sources. Verify that the coverage
    // constructor derived this gap's ID from its original source and detail.
    if gap.id != coverage_id(&gap.source, gap.state, &gap.detail) {
        return None;
    }
    timeline_origin_label(origin).map(|label| format!("timeline:{label}"))
}

fn redact_coverage_id(value: &str, machines: &MachineReplacements<'_>) -> String {
    redact_identifier_fields(value, machines, None, |text| {
        let (token, rest) = split_leading_token(text)?;
        (token.starts_with("[tailwatch:") && rest.starts_with('/')).then_some(0..token.len())
    })
}

fn redact_coverage_gap(gap: &mut CoverageGap, machines: &MachineReplacements<'_>) {
    if let Some(label) = timeline_coverage_source(gap) {
        gap.detail =
            redact_identifier_fields(&gap.detail, machines, Some((&gap.source, &label)), |_| None);
        gap.id = coverage_id(&label, gap.state, &gap.detail);
        gap.source = label;
    } else {
        let remote = gap
            .source
            .strip_prefix(REDACTED_REMOTE_HOST)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'));
        // A numeric computer name can coincide with a generated omission count.
        let generated = machines
            .generated_gap
            .as_ref()
            .is_some_and(|(id, detail)| id == &gap.id && detail == &gap.detail);
        if !generated {
            gap.detail = if remote {
                redact_identifier_fields(&gap.detail, machines, None, remote_refusal_code_range)
            } else {
                redact_identifier(&gap.detail, machines)
            };
        }
        gap.id = redact_coverage_id(&gap.id, machines);
        gap.source = redact_identifier(&gap.source, machines);
    }
    for evidence in &mut gap.evidence {
        redact_evidence(evidence, machines);
    }
}

fn redact_finding(finding: &mut DiagnosisFinding, machines: &MachineReplacements<'_>) {
    let timeline = match finding.coverage_gaps.as_slice() {
        [gap] if finding.class == FindingClass::CoverageGap => {
            timeline_coverage_source(gap).map(|label| (gap.source.as_str(), label))
        }
        _ => None,
    };
    let origin = timeline
        .as_ref()
        .map(|(source, label)| (*source, label.as_str()));
    let project = |text: &str| redact_identifier_fields(text, machines, origin, |_| None);
    let coverage = finding.class == FindingClass::CoverageGap;
    let mirrors_gap = coverage
        && matches!(finding.coverage_gaps.as_slice(), [gap] if finding.summary == gap.detail);
    finding.finding_id = if coverage && origin.is_none() {
        redact_coverage_id(&finding.finding_id, machines)
    } else {
        project(&finding.finding_id)
    };
    finding.title = project(&finding.title);
    if !mirrors_gap {
        finding.summary = project(&finding.summary);
    }
    for check in &mut finding.recommended_checks {
        *check = project(check);
    }
    for evidence in &mut finding.evidence {
        redact_evidence(evidence, machines);
    }
    for gap in &mut finding.coverage_gaps {
        redact_coverage_gap(gap, machines);
    }
    if mirrors_gap {
        finding.summary.clone_from(&finding.coverage_gaps[0].detail);
    }
}

fn redact_error_token(token: &mut ErrorToken, machines: &MachineReplacements<'_>) {
    // A machine can have the same spelling as a real code. Trust only a
    // canonical hex value independently confirmed by the parsed number.
    let canonical = !token.malformed
        && token
            .decimal
            .and_then(|decimal| i32::try_from(decimal).ok())
            .zip(token.hex.as_deref())
            .is_some_and(|(decimal, hex)| hex == format!("0x{:08X}", decimal as u32));
    if !canonical || token.hex.as_deref() != Some(&token.raw) {
        token.raw = redact_identifier(&token.raw, machines);
    }
    if !canonical {
        if let Some(hex) = &mut token.hex {
            *hex = redact_identifier(hex, machines);
        }
    }
    token.description = token
        .description
        .as_deref()
        .map(|value| redact_identifier(value, machines));
    token.category = token
        .category
        .as_deref()
        .map(|value| redact_identifier(value, machines));
}

fn redact_correlation(edge: &mut CorrelationEdge, machines: &MachineReplacements<'_>) {
    let project =
        |id: &str| timeline_origin_label(id).unwrap_or_else(|| redact_identifier(id, machines));
    edge.left = project(&edge.left);
    edge.right = edge.right.as_deref().map(project);
    for candidate in &mut edge.candidate_ids {
        *candidate = project(candidate);
    }
    for evidence in &mut edge.evidence {
        evidence.origin_id = project(&evidence.origin_id);
        let field = evidence.field.to_ascii_lowercase();
        evidence.field = redact_identifier(&evidence.field, machines);
        let field_label = match field.as_str() {
            "enrollmentid" => {
                evidence.value = "[redacted]".to_owned();
                continue;
            }
            "deviceid" => Some("DeviceId"),
            "userid" => Some("UserId"),
            "sessionid" => Some("SessionId"),
            "activityid" => Some("ActivityId"),
            "relatedactivityid" => Some("RelatedActivityId"),
            "computer" | "computername" | "machine" | "machinename" => Some("ComputerName"),
            "username" => Some("UserName"),
            "userprincipalname" => Some("UserPrincipalName"),
            _ => None,
        };
        let value = redact_identifier(&evidence.value, machines);
        evidence.value = field_label
            .map(|label| redact_labeled_value(label, &value))
            .unwrap_or(value);
    }
}

/// Projects diagnosis into a safe display/IPC representation.
///
/// Rule evaluation receives the original bounded records so error tokens and
/// identity conclusions remain lossless. Only strings in the returned
/// presentation graph are redacted, including derived identifiers, so source
/// paths and identity-bearing text cannot bypass the UI boundary.
pub fn redacted_display_projection(summary: DiagnosisSummary) -> DiagnosisSummary {
    redacted_display_projection_with(summary, |_| {})
}

/// Projects a diagnosis display after the caller removes rows from the response.
///
/// Collects structured machine replacements from the original summary before
/// `retain_rows` removes rows, then redacts the retained rows.
pub fn redacted_display_projection_with(
    summary: DiagnosisSummary,
    retain_rows: impl FnOnce(&mut DiagnosisSummary),
) -> DiagnosisSummary {
    redacted_display_projection_with_masks(summary, OmittedEventMasks::default(), retain_rows)
}

/// Includes masks from the accumulator before applying the response preview limit.
pub fn redacted_display_projection_with_masks(
    mut summary: DiagnosisSummary,
    omitted_masks: OmittedEventMasks,
    retain_rows: impl FnOnce(&mut DiagnosisSummary),
) -> DiagnosisSummary {
    let mut machine_values = BTreeMap::new();
    for evidence in &summary.evidence {
        collect_machines_from_evidence(evidence, &mut machine_values);
    }
    for gap in &summary.coverage_gaps {
        collect_machines_from_gap(gap, &mut machine_values);
    }
    for finding in &summary.findings {
        collect_machines_from_finding(finding, &mut machine_values);
    }
    for event in &summary.events {
        for evidence in &event.evidence {
            collect_machines_from_evidence(evidence, &mut machine_values);
        }
        for finding in &event.findings {
            collect_machines_from_finding(finding, &mut machine_values);
        }
    }
    for (name, replacement) in omitted_masks.values {
        if redacted_remote_source_label(&name).as_ref() == Some(&replacement) {
            machine_values.insert(name, replacement);
        } else {
            machine_values.entry(name).or_insert(replacement);
        }
    }
    retain_rows(&mut summary);
    let mut machines = MachineReplacements::new(&machine_values);
    machines.generated_gap = omitted_masks.generated_gap;

    for finding in &mut summary.findings {
        redact_finding(finding, &machines);
    }
    for evidence in &mut summary.evidence {
        redact_evidence(evidence, &machines);
    }
    for gap in &mut summary.coverage_gaps {
        redact_coverage_gap(gap, &machines);
    }
    for edge in &mut summary.correlations {
        redact_correlation(edge, &machines);
    }
    for event in &mut summary.events {
        for evidence in &mut event.evidence {
            redact_evidence(evidence, &machines);
        }
        for finding in &mut event.findings {
            redact_finding(finding, &machines);
        }
        for token in &mut event.error_tokens {
            redact_error_token(token, &machines);
        }
    }
    summary.overview.headline = redact_identifier(&summary.overview.headline, &machines);
    summary
}

/// Clip already projected diagnosis text at a UTF-8 boundary without splitting a replacement.
pub fn diagnosis_display_text_prefix(value: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(value.len());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(start) = value[..end].rfind('[') {
        if let Some(closing) = value[start..].find(']') {
            let marker_end = start + closing + 1;
            let marker = &value[start..marker_end];
            if end < marker_end && (marker == "[redacted]" || is_redaction_token(marker)) {
                end = start;
            }
        }
    }
    &value[..end]
}

fn normalize_correlation(mut edge: CorrelationEdge) -> CorrelationEdge {
    if matches!(edge.basis, CorrelationBasis::TimestampOnly)
        && matches!(edge.status, CorrelationStatus::Exact)
    {
        edge.status = CorrelationStatus::Ambiguous;
    }
    if matches!(edge.basis, CorrelationBasis::CandidateIdentifier)
        && matches!(edge.status, CorrelationStatus::Exact)
    {
        edge.status = CorrelationStatus::Candidate;
    }

    edge
}
/// Merges event and text findings without discarding source references or coverage gaps.
/// Timestamp-only relationships are always retained as ambiguous candidates, never causal edges.
pub fn summarize_cross_source(
    events: Vec<EventDiagnosis>,
    text_findings: Vec<DiagnosisFinding>,
    correlations: Vec<CorrelationEdge>,
) -> DiagnosisSummary {
    let mut findings = Vec::new();
    let mut coverage_gaps = Vec::new();
    let mut evidence = BTreeMap::new();
    for event in &events {
        for reference in &event.evidence {
            reference.insert_summary(&mut evidence);
        }
        findings.extend(event.findings.clone());
    }
    findings.extend(text_findings);
    for finding in &findings {
        for reference in &finding.evidence {
            reference.insert_summary(&mut evidence);
        }
        for gap in &finding.coverage_gaps {
            for reference in &gap.evidence {
                reference.insert_summary(&mut evidence);
            }
            coverage_gaps.push(gap.clone());
        }
    }
    let evidence: Vec<_> = evidence
        .into_values()
        .map(|(reference, index)| {
            let mut reference = reference.clone();
            reference.set_input_record_index(index);
            reference
        })
        .collect();
    // A colon in a source or detail can give distinct gaps the same formatted ID.
    let compare_gaps = |left: &CoverageGap, right: &CoverageGap| {
        (&left.id, &left.source, left.state, &left.detail).cmp(&(
            &right.id,
            &right.source,
            right.state,
            &right.detail,
        ))
    };
    coverage_gaps.sort_by(compare_gaps);
    coverage_gaps.dedup_by(|later, kept| {
        if !compare_gaps(later, kept).is_eq() {
            return false;
        }
        kept.input_indices.append(&mut later.input_indices);
        for (position, reference) in kept.evidence.iter_mut().enumerate() {
            if later.evidence.get(position) == Some(&*reference) {
                continue;
            }
            reference.set_input_record_index(None);
        }
        true
    });
    for gap in &mut coverage_gaps {
        gap.input_indices.sort_unstable();
        gap.input_indices.dedup();
    }
    let correlations = correlations
        .into_iter()
        .map(normalize_correlation)
        .collect::<Vec<_>>();
    let outcome = if findings
        .iter()
        .any(|finding| finding.class == FindingClass::ContradictoryEvidence)
    {
        (
            "contradictoryEvidence",
            "Evidence contains contradictory outcomes; no terminal conclusion is asserted.",
        )
    } else if findings
        .iter()
        .any(|finding| finding.class == FindingClass::ConfirmedFailure)
    {
        (
            "confirmedFailure",
            "Evidence contains confirmed operational failure(s).",
        )
    } else if findings.iter().any(|finding| {
        matches!(
            finding.class,
            FindingClass::LikelyContributor | FindingClass::Symptom | FindingClass::Recovered
        )
    }) {
        (
            "symptomsOnly",
            "Evidence contains symptoms or contributing signals but no confirmed failure.",
        )
    } else if !coverage_gaps.is_empty() {
        (
            "insufficientEvidence",
            "Evidence is insufficient to determine whether issues are present.",
        )
    } else {
        ("noFindings", "No issues detected.")
    };
    let overview = DiagnosisOverview {
        outcome: outcome.0.to_string(),
        headline: outcome.1.to_string(),
        finding_count: findings.len(),
        actionable_finding_count: findings
            .iter()
            .filter(|finding| !matches!(finding.class, FindingClass::CoverageGap))
            .count(),
        coverage_gap_count: coverage_gaps.len(),
        evidence_count: evidence.len(),
        correlation_count: correlations.len(),
        error_token_event_count: events
            .iter()
            .filter(|event| !event.error_tokens.is_empty())
            .count(),
    };
    DiagnosisSummary {
        findings,
        evidence,
        coverage_gaps,
        correlations,
        events,
        overview,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        adapt_event_entry_with_data_and_raw_xml, enrich_error_tokens, CoverageState,
        EventDiagnosisAccumulator, EventDiagnosisDisposition, EventLogChannel, EventLogEntry,
        EventLogSeverity, FindingClass,
    };
    use std::collections::BTreeMap;

    #[test]
    fn timeline_edge_status_respects_typed_strength_and_coverage() {
        use super::{adapt_timeline_edge, CorrelationStatus};
        use crate::unified_timeline::{
            TimelineCorrelationConfidence, TimelineCorrelationCoverage,
            TimelineCorrelationCoverageState as Coverage, TimelineCorrelationEdge,
            TimelineCorrelationKey, TimelineCorrelationKeyKind,
            TimelineCorrelationStrength as Strength, TimelineCoverageGap,
        };

        for (strength, coverage, expected) in [
            (
                Strength::Ambiguous,
                Coverage::Gap,
                CorrelationStatus::Ambiguous,
            ),
            (
                Strength::Ambiguous,
                Coverage::Covered,
                CorrelationStatus::Ambiguous,
            ),
            (
                Strength::Exact,
                Coverage::Gap,
                CorrelationStatus::CoverageBlocked,
            ),
            (
                Strength::Candidate,
                Coverage::Gap,
                CorrelationStatus::CoverageBlocked,
            ),
            (Strength::Exact, Coverage::Covered, CorrelationStatus::Exact),
            (
                Strength::Candidate,
                Coverage::Covered,
                CorrelationStatus::Candidate,
            ),
        ] {
            let gap = (coverage == Coverage::Gap).then(|| TimelineCoverageGap {
                source: "correlation".into(),
                reason: "multiple exact identity candidates remain".into(),
            });
            let edge = TimelineCorrelationEdge {
                id: "edge".into(),
                from_id: "first".into(),
                to_id: Some("second".into()),
                key: TimelineCorrelationKey {
                    kind: TimelineCorrelationKeyKind::ActivityId,
                    value: "activity".into(),
                },
                strength,
                confidence: TimelineCorrelationConfidence::Unknown,
                candidate_ids: Vec::new(),
                evidence: Vec::new(),
                coverage: TimelineCorrelationCoverage {
                    state: coverage,
                    gap,
                    other_omission: None,
                },
            };
            assert_eq!(
                adapt_timeline_edge(&edge).status,
                expected,
                "{strength:?} with {:?} coverage",
                edge.coverage.state,
            );
        }
    }

    #[test]
    fn default_overview_uses_a_valid_no_findings_outcome() {
        let overview = super::DiagnosisOverview::default();
        assert_eq!(overview.outcome, "noFindings");
        assert_eq!(overview.headline, "No issues detected.");
    }

    #[test]
    fn malformed_token_is_visible_without_normalized_value() {
        let token = enrich_error_tokens("0xZZZZ").pop().expect("token");
        assert!(token.malformed);
        assert_eq!(token.hex, None);
        assert_eq!(token.decimal, None);
    }

    #[test]
    fn nonzero_error_token_accepts_uppercase_and_wide_hex() {
        let token = super::ErrorToken {
            raw: "0X8000000000000000".into(),
            decimal: None,
            hex: Some("0X8000000000000000".into()),
            malformed: false,
            found: false,
            description: None,
            category: None,
        };
        assert!(super::nonzero_error_token(&[token]));

        let token = super::ErrorToken {
            raw: "0x10000000000000000000000000000000".into(),
            decimal: None,
            hex: Some("0x10000000000000000000000000000000".into()),
            malformed: false,
            found: false,
            description: None,
            category: None,
        };
        assert!(super::nonzero_error_token(&[token]));
    }

    #[test]
    fn machine_redaction_prefers_longer_overlapping_names() {
        let mut machines = BTreeMap::new();
        machines.insert("HOST".to_string(), "<redacted>".to_string());
        machines.insert("HOST-01".to_string(), "<redacted>".to_string());

        let machines = super::MachineReplacements::new(&machines);
        assert_eq!(super::redact_identifier("HOST-01", &machines), "<redacted>");
    }

    #[test]
    fn coverage_state_only_marks_gap() {
        let finding =
            super::finding_for_coverage("mdm", CoverageState::Skipped, "not collected".into());
        assert_eq!(finding.class, FindingClass::CoverageGap);
        assert_eq!(finding.confidence, super::FindingConfidence::Unknown);
    }

    #[test]
    fn coverage_only_overview_reports_insufficient_evidence() {
        let finding =
            super::finding_for_coverage("event", CoverageState::Skipped, "not available".into());
        let summary = super::summarize_cross_source(Vec::new(), vec![finding], Vec::new());

        assert_eq!(summary.overview.outcome, "insufficientEvidence");
        assert!(summary.overview.headline.contains("insufficient"));
        assert!(!summary
            .overview
            .headline
            .to_lowercase()
            .contains("no issues"));
    }

    #[test]
    fn neutral_summaries_match_the_rendered_contract() {
        let finding =
            super::finding_for_coverage("event", CoverageState::Skipped, "not available".into());
        let incomplete = super::summarize_cross_source(Vec::new(), vec![finding], Vec::new());
        let complete = super::summarize_cross_source(Vec::new(), Vec::new(), Vec::new());
        let expected: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/diagnosis/neutral-summaries.json"
        ))
        .expect("the frontend diagnosis fixture is valid JSON");

        assert_eq!(
            serde_json::json!({
                "insufficientEvidence": incomplete,
                "noFindings": complete,
            }),
            expected,
            "the rendered fixtures must carry the producer's actual headlines"
        );
    }

    #[test]
    fn display_projection_masks_sensitive_strings_without_changing_findings() {
        let source = r"C:\Users\Jane Doe\AppData\Local\event.evtx".to_string();
        let evidence = super::EvidenceRef::Event(super::EventEvidenceRef {
            source: source.clone(),
            provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
            event_id: 404,
            record_id: 17,
            record_id_text: None,
            fallback_identity: Some("jane.doe@example.invalid".into()),
            machine: Some("ComputerName=DESKTOP-JANE".into()),
            channel: Some("DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into()),
            activity_id: None,
            input_record_index: None,
        });
        let finding = super::DiagnosisFinding {
            finding_id: format!("event:{source}:failure"),
            class: super::FindingClass::ConfirmedFailure,
            severity: super::FindingSeverity::Error,
            confidence: super::FindingConfidence::High,
            title: "Enrollment failed".into(),
            summary: "jane.doe@example.invalid failed with PASSWORD=hunter2 <Password>xml-secret</Password>".into(),
            evidence: vec![evidence.clone()],
            evidence_omitted: 0,
            coverage_gaps: vec![super::CoverageGap {
                id: format!("coverage:{source}"),
                source: source.clone(),
                state: super::CoverageState::Covered,
                detail: "Retry for jane.doe@example.invalid on DESKTOP-JANE".into(),
                evidence: vec![evidence.clone()],
                input_indices: Vec::new(),
            }],
            recommended_checks: vec![r"Inspect C:\Users\Jane Doe\AppData\Local\event.evtx".into()],
        };
        let summary = super::DiagnosisSummary {
            findings: vec![finding],
            evidence: vec![evidence],
            ..Default::default()
        };

        let redacted = super::redacted_display_projection(summary);
        let serialized = serde_json::to_string(&redacted).expect("diagnosis serializes");

        assert!(!serialized.contains("Jane Doe"), "{serialized}");
        assert!(
            !serialized.contains("jane.doe@example.invalid"),
            "{serialized}"
        );
        assert!(!serialized.contains("xml-secret"), "{serialized}");
        assert!(!serialized.contains("DESKTOP-JANE"), "{serialized}");
        assert!(serialized.contains("Enrollment failed"), "{serialized}");
        assert_eq!(redacted.overview, super::DiagnosisOverview::default());
    }
    // Synthetic structured evidence uses the source coordinates of the neighboring projection test.
    fn display_projection_machine_fixture(machine: &str) -> super::EvidenceRef {
        super::EvidenceRef::Event(super::EventEvidenceRef {
            source: "Live/Application".into(),
            provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
            event_id: 404,
            record_id: 17,
            record_id_text: None,
            fallback_identity: None,
            machine: Some(machine.into()),
            channel: Some("DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into()),
            activity_id: None,
            input_record_index: None,
        })
    }

    #[test]
    fn display_projection_redacts_field_labeled_correlation_values() {
        let summary = super::DiagnosisSummary {
            correlations: vec![super::CorrelationEdge {
                left: "event:left".into(),
                right: Some("event:right".into()),
                basis: super::CorrelationBasis::ExactIdentifier,
                status: super::CorrelationStatus::Exact,
                candidate_ids: Vec::new(),
                evidence: vec![super::CorrelationEvidence {
                    origin_id: "event:left".into(),
                    field: "deviceId".into(),
                    value: "device-secret-guid".into(),
                }],
            }],
            ..Default::default()
        };

        let redacted = super::redacted_display_projection(summary.clone());
        let serialized = serde_json::to_string(&redacted).expect("diagnosis serializes");
        assert!(!serialized.contains("device-secret-guid"), "{serialized}");

        let summary = super::DiagnosisSummary {
            evidence: vec![display_projection_machine_fixture("deviceId")],
            ..summary
        };
        let redacted = super::redacted_display_projection_with(summary, |summary| {
            summary.evidence.clear();
        });
        assert!(redacted.evidence.is_empty());
        let evidence = &redacted.correlations[0].evidence[0];
        assert_eq!(
            evidence.field,
            super::redact_labeled_value("ComputerName", "deviceId")
        );
        let serialized = serde_json::to_string(&redacted).expect("diagnosis serializes");
        assert!(
            !serialized.contains("device-secret-guid"),
            "the original field label must govern redaction after its display string changes"
        );
        assert_eq!(
            evidence.value,
            super::redact_labeled_value("DeviceId", "device-secret-guid")
        );
    }

    #[test]
    fn display_projection_preserves_outcome_when_omitted_machine_matches() {
        let mut summary = super::DiagnosisSummary {
            evidence: vec![display_projection_machine_fixture("noFindings")],
            ..Default::default()
        };
        summary.overview.headline = "Enrollment failed on noFindings.".into();

        let redacted = super::redacted_display_projection_with(summary, |summary| {
            summary.evidence.clear();
        });
        assert!(redacted.evidence.is_empty());
        let token = super::redact_labeled_value("ComputerName", "noFindings");
        assert_eq!(
            redacted.overview.headline,
            format!("Enrollment failed on {token}.")
        );
        assert_eq!(redacted.overview.outcome, "noFindings");
    }

    #[test]
    fn display_projection_preserves_host_tokens_when_omitted_machine_matches() {
        let existing = super::redact_labeled_value("ComputerName", "FIXTURE-A");
        let emitted = super::redact_labeled_value("ComputerName", "FIXTURE-B");
        let labeled = super::redact_labeled_value("ComputerName", "FIXTURE-C");
        let short = super::redact_labeled_value("ComputerName", "host");
        let mut summary = super::DiagnosisSummary {
            evidence: vec![
                display_projection_machine_fixture("host"),
                display_projection_machine_fixture("FIXTURE-B"),
            ],
            ..Default::default()
        };
        summary.overview.headline =
            format!("Compare {existing} with FIXTURE-B on host.\nComputerName=FIXTURE-C");

        let projected = super::redacted_display_projection_with(summary, |summary| {
            summary.evidence.clear();
        });

        assert!(projected.evidence.is_empty());
        assert_eq!(
            projected.overview.headline,
            format!("Compare {existing} with {emitted} on {short}.\nComputerName={labeled}")
        );
    }

    #[test]
    fn display_projection_preserves_only_verified_canonical_error_hex() {
        let machine = "0x80070005";
        let parsed = super::ErrorToken::from_raw("-2147024891");
        assert_eq!(parsed.hex.as_deref(), Some(machine));
        let mut inconsistent = super::ErrorToken::from_raw("2");
        assert_ne!(inconsistent.hex.as_deref(), Some(machine));
        inconsistent.hex = Some(machine.into());
        let mut summary = super::DiagnosisSummary {
            evidence: vec![display_projection_machine_fixture(machine)],
            events: vec![super::EventDiagnosis {
                evidence: Vec::new(),
                family: super::EventFamily::MdmEnrollment,
                findings: Vec::new(),
                error_tokens: vec![parsed, inconsistent],
            }],
            ..Default::default()
        };
        summary.overview.headline = format!("Enrollment failed on {machine}.");
        let projected = super::redacted_display_projection_with(summary, |summary| {
            summary.evidence.clear();
        });

        let masked = super::redact_labeled_value("ComputerName", machine);
        assert!(projected.evidence.is_empty());
        assert_eq!(
            projected.overview.headline,
            format!("Enrollment failed on {masked}.")
        );
        let tokens = &projected.events[0].error_tokens;
        assert_eq!(tokens[0].raw, "-2147024891");
        assert_eq!(tokens[0].hex.as_deref(), Some(machine));
        assert_eq!(tokens[1].hex.as_deref(), Some(masked.as_str()));
    }

    #[test]
    fn diagnostic_xml_redacts_sensitive_attributes_and_preserves_safe_elements() {
        let raw_xml = concat!(
            "<EventData>",
            r#"<Password value="0xDEADBEEF"/>"#,
            r#"<Data Name="Password" value="0xBADCAFE"/>"#,
            r#"<Status value="0xCAFEBABE"/>"#,
            "</EventData>",
        );
        let masked = super::redact_diagnostic_xml(raw_xml);
        assert!(!masked.contains("DEADBEEF"), "{masked}");
        assert!(!masked.contains("BADCAFE"), "{masked}");
        assert!(
            masked.contains("<Password>[redacted]</Password>"),
            "{masked}"
        );
        assert!(masked.contains("<Data>[redacted]</Data>"), "{masked}");
        assert!(
            masked.contains(r#"<Status value="0xCAFEBABE"/>"#),
            "{masked}"
        );

        let diagnosis = adapt_event_entry_with_data_and_raw_xml(
            EventLogEntry {
                id: 1,
                channel: EventLogChannel::DeviceManagementAdmin,
                channel_display: "DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into(),
                provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider"
                    .into(),
                event_id: 404,
                severity: EventLogSeverity::Error,
                timestamp: "2025-01-01T00:00:00Z".into(),
                computer: None,
                message: "operation failed".into(),
                correlation_activity_id: None,
                source_file: "event.evtx".into(),
            },
            &[],
            raw_xml,
        );
        let serialized = serde_json::to_string(&diagnosis).expect("diagnosis serializes");
        assert!(!serialized.contains("DEADBEEF"), "{serialized}");
        assert!(!serialized.contains("BADCAFE"), "{serialized}");
    }

    #[test]
    fn missing_id_events_with_distinct_raw_xml_have_distinct_fallback_identity() {
        let entry = || EventLogEntry {
            id: 0,
            channel: EventLogChannel::DeviceManagementAdmin,
            channel_display: "DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into(),
            provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
            event_id: 404,
            severity: EventLogSeverity::Error,
            timestamp: "2025-01-01T00:00:00Z".into(),
            computer: None,
            message: "operation failed".into(),
            correlation_activity_id: None,
            source_file: "event.evtx".into(),
        };
        let left = adapt_event_entry_with_data_and_raw_xml(
            entry(),
            &[],
            r#"<EventData><Data Name="Status">Error</Data><Data Name="Payload">one</Data></EventData>"#,
        );
        let right = adapt_event_entry_with_data_and_raw_xml(
            entry(),
            &[],
            r#"<EventData><Data Name="Status">Error</Data><Data Name="Payload">two</Data></EventData>"#,
        );
        let left_id = left.evidence[0].stable_id();
        let right_id = right.evidence[0].stable_id();
        assert_ne!(left_id, right_id);
        assert_ne!(left.findings[0].finding_id, right.findings[0].finding_id);
    }

    fn ordinary_event(id: u64, system: bool) -> EventLogEntry {
        let (channel, channel_display) = if system {
            (EventLogChannel::SystemLog, "System")
        } else {
            (EventLogChannel::Other("Application".into()), "Application")
        };
        EventLogEntry {
            id,
            channel,
            channel_display: channel_display.into(),
            provider: "Microsoft-Windows-Kernel-General".into(),
            event_id: 12,
            severity: if id.is_multiple_of(2) {
                EventLogSeverity::Error
            } else {
                EventLogSeverity::Information
            },
            timestamp: "2025-01-01T00:00:00Z".into(),
            computer: Some("machine.example.invalid".into()),
            message: "A generic operating system event was recorded.".into(),
            correlation_activity_id: None,
            source_file: channel_display.into(),
        }
    }

    fn mdm_success_event(id: u64) -> EventLogEntry {
        EventLogEntry {
            id,
            channel: EventLogChannel::DeviceManagementAdmin,
            channel_display: "DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into(),
            provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
            event_id: 75,
            severity: EventLogSeverity::Information,
            timestamp: "2025-01-01T00:00:00Z".into(),
            computer: Some("machine.example.invalid".into()),
            message: "Enrollment completed.".into(),
            correlation_activity_id: None,
            source_file: "DeviceManagement.evtx".into(),
        }
    }

    #[test]
    fn incremental_projection_discards_400k_ordinary_events_as_neutral() {
        const EVENT_COUNT: usize = 400_000;
        let mut accumulator = EventDiagnosisAccumulator::new(8, usize::MAX);

        for index in 0..EVENT_COUNT {
            assert_eq!(
                accumulator.push(ordinary_event(index as u64 + 1, index % 2 == 0), &[], ""),
                EventDiagnosisDisposition::NeutralOther
            );
        }

        let projection = accumulator.finish();
        assert_eq!(projection.stats.inspected_event_count, EVENT_COUNT);
        assert_eq!(projection.stats.neutral_other_event_count, EVENT_COUNT);
        assert_eq!(projection.stats.relevant_event_count, 0);
        assert_eq!(projection.stats.retained_event_count, 0);
        assert_eq!(projection.stats.omitted_relevant_event_count, 0);
        assert!(projection.events.is_empty());
        assert!(projection.coverage_findings.is_empty());

        let summary = projection.into_summary(Vec::new(), Vec::new());
        assert!(summary.findings.is_empty());
        assert!(summary.coverage_gaps.is_empty());
        assert!(summary.evidence.is_empty());
        assert!(summary.events.is_empty());
        assert_eq!(summary.overview.outcome, "noFindings");
    }

    #[test]
    fn incremental_projection_groups_relevant_overflow_into_one_exact_gap() {
        let mut accumulator = EventDiagnosisAccumulator::new(2, usize::MAX);
        for index in 0..2_000 {
            assert_eq!(
                accumulator.push(ordinary_event(index + 1, index % 2 == 0), &[], ""),
                EventDiagnosisDisposition::NeutralOther
            );
        }
        for id in 2_001..=2_004 {
            let disposition =
                accumulator.push(mdm_success_event(id), &["Status=Success".into()], "");
            assert_eq!(
                disposition,
                if id <= 2_002 {
                    EventDiagnosisDisposition::Retained
                } else {
                    EventDiagnosisDisposition::OmittedRelevant
                }
            );
        }

        let projection = accumulator.finish();
        assert_eq!(projection.stats.inspected_event_count, 2_004);
        assert_eq!(projection.stats.neutral_other_event_count, 2_000);
        assert_eq!(projection.stats.relevant_event_count, 4);
        assert_eq!(projection.stats.retained_event_count, 2);
        assert_eq!(projection.stats.omitted_relevant_event_count, 2);
        assert_eq!(projection.events.len(), 2);
        assert_eq!(projection.coverage_findings.len(), 1);
        assert_eq!(projection.coverage_findings[0].coverage_gaps.len(), 1);
        let gap = &projection.coverage_findings[0].coverage_gaps[0];
        assert_eq!(gap.state, CoverageState::Capped);
        assert_eq!(gap.source, "event-diagnosis-projection");
        assert!(gap
            .detail
            .starts_with("2 of 4 diagnostic-family event records ("));
        assert!(gap
            .detail
            .contains("were omitted after retaining 2 records ("));
        assert!(gap.detail.ends_with(&format!(
            "within the 2-record and {}-byte diagnosis budgets.",
            usize::MAX
        )));

        let summary = projection.into_summary(Vec::new(), Vec::new());
        assert_eq!(summary.overview.outcome, "insufficientEvidence");
        assert_eq!(summary.coverage_gaps.len(), 1);
        assert_eq!(summary.events.len(), 2);
    }

    #[test]
    fn incremental_projection_groups_large_relevant_byte_overflow_exactly() {
        const BYTE_LIMIT: usize = 512 * 1024;
        const EVENT_COUNT: usize = 100;
        let mut accumulator = EventDiagnosisAccumulator::new(EVENT_COUNT, BYTE_LIMIT);
        for id in 1..=EVENT_COUNT {
            let mut event = mdm_success_event(id as u64);
            event.message = format!(
                "Enrollment failed with error 0x80070005. {}",
                "detail".repeat(10_000)
            );
            accumulator.push(event, &["Status=Failure".into()], "");
        }

        let projection = accumulator.finish();

        assert_eq!(projection.stats.relevant_event_count, EVENT_COUNT);
        assert_eq!(
            projection.stats.retained_event_count + projection.stats.omitted_relevant_event_count,
            EVENT_COUNT
        );
        assert!(projection.stats.retained_event_bytes <= BYTE_LIMIT);
        assert!(projection.stats.omitted_relevant_event_count > 0);
        assert!(projection.stats.omitted_relevant_event_bytes > BYTE_LIMIT);
        assert_eq!(
            projection.events.len(),
            projection.stats.retained_event_count
        );
        assert_eq!(projection.coverage_findings.len(), 1);
        assert!(projection.coverage_findings[0].coverage_gaps[0]
            .detail
            .contains(&format!(
                "{} serialized bytes",
                projection.stats.omitted_relevant_event_bytes
            )));
    }

    fn input_gap(source: &str, detail: &str, ordinal: u32) -> super::DiagnosisFinding {
        let mut finding =
            super::finding_for_coverage(source, CoverageState::ParseFailed, detail.to_string());
        finding.coverage_gaps[0].input_indices = vec![ordinal];
        finding
    }

    #[test]
    fn deduplicated_coverage_rows_keep_every_input_ordinal() {
        // Two supplied gaps that report the same row, and one that reports its own.
        let summary = super::summarize_cross_source(
            Vec::new(),
            vec![
                input_gap("System", "chunk 3 is missing (chunk 3)", 4),
                input_gap("Application", "record unavailable", 1),
                input_gap("System", "chunk 3 is missing (chunk 3)", 0),
            ],
            Vec::new(),
        );

        let ordinals = summary
            .coverage_gaps
            .iter()
            .map(|gap| (gap.source.as_str(), gap.input_indices.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            ordinals,
            vec![("Application", vec![1]), ("System", vec![0, 4])]
        );
        assert_eq!(summary.overview.coverage_gap_count, 2);
    }

    #[test]
    fn distinct_absent_gaps_keep_their_own_input_ordinals() {
        let absent = |source: &str, detail: &str, ordinal: u32| {
            let mut finding =
                super::finding_for_coverage(source, CoverageState::Absent, detail.to_owned());
            finding.coverage_gaps[0].input_indices = vec![ordinal];
            finding
        };
        let summary = super::summarize_cross_source(
            Vec::new(),
            vec![
                absent("A", "B:Absent:C", 0),
                absent("A:Absent:B", "C", 1),
                absent("A", "B:Absent:C", 2),
            ],
            Vec::new(),
        );
        assert_eq!(summary.overview.coverage_gap_count, 2);
        let mut rows = summary
            .coverage_gaps
            .iter()
            .map(|gap| (gap.source.as_str(), gap.detail.as_str(), &gap.input_indices))
            .collect::<Vec<_>>();
        rows.sort();
        assert_eq!(
            rows,
            vec![
                ("A", "B:Absent:C", &vec![0, 2]),
                ("A:Absent:B", "C", &vec![1])
            ]
        );
    }

    #[test]
    fn display_projection_keeps_input_ordinals_on_a_redacted_profile_path() {
        let source = r"C:\Users\alice\Downloads\System.evtx";
        let summary = super::summarize_cross_source(
            Vec::new(),
            vec![input_gap(
                source,
                "chunk 3 is missing or zero-filled (chunk 3)",
                7,
            )],
            Vec::new(),
        );

        let redacted = super::redacted_display_projection(summary);

        let gap = &redacted.coverage_gaps[0];
        assert!(!gap.source.contains("alice"), "{}", gap.source);
        assert_ne!(gap.source, source);
        assert_eq!(gap.input_indices, vec![7]);
        assert_eq!(redacted.findings[0].coverage_gaps[0].input_indices, vec![7]);
    }

    #[test]
    fn input_ordinals_serialize_camel_case_and_only_when_present() {
        let mut engine_found =
            super::finding_for_coverage("intune", CoverageState::Unknown, "not captured".into());
        let supplied = input_gap("System", "record unavailable", 2);
        let engine_json =
            serde_json::to_value(&engine_found.coverage_gaps[0]).expect("gap serializes");
        assert!(engine_json.get("inputIndices").is_none(), "{engine_json}");
        let supplied_json =
            serde_json::to_value(&supplied.coverage_gaps[0]).expect("gap serializes");
        assert_eq!(supplied_json["inputIndices"], serde_json::json!([2]));

        // An older payload without the field still reads, as an engine-found gap.
        let mut value = engine_json;
        value.as_object_mut().unwrap().remove("inputIndices");
        let read: super::CoverageGap = serde_json::from_value(value).expect("gap deserializes");
        engine_found.coverage_gaps[0].input_indices.clear();
        assert_eq!(read, engine_found.coverage_gaps[0]);
    }
}
