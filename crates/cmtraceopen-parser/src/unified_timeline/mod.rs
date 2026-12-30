//! Merging Windows events and parsed text logs into one chronological view.
//!
//! Every event viewer surveyed for issue #539 is events-only, and every log viewer is text-only.
//! Nobody puts them side by side, which is the one thing that actually explains a failure: the
//! `DeviceManagement-Enterprise-Diagnostics-Provider` event says enrollment failed with an HRESULT,
//! and the `IntuneManagementExtension.log` line thirty seconds earlier says why.
//!
//! This module owns the merge. It is pure and holds no knowledge of where items came from, so the
//! event side can live in the host layer while the log side comes straight from
//! [`LogEntry`](crate::models::log_entry::LogEntry).
//!
//! The hard part is not sorting. It is refusing to place things that cannot honestly be placed:
//! an entry with no timestamp has no position on a timeline, and putting it at the epoch or at the
//! previous entry's time would invent a sequence the evidence does not support.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::intune::enrollment::windows::esp::{
    normalized_process_start, EspTimestamp, EspTimestampKind,
};
use crate::models::log_entry::{LogEntry, Severity};

/// Severity normalized across both sides of the merge.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "camelCase")]
pub enum TimelineSeverity {
    /// Diagnostic detail, from a verbose event. Text logs have no equivalent.
    Verbose,
    /// Ordinary progress. The default, since a line carrying no severity is not a problem.
    #[default]
    Info,
    /// Something the source flagged as worth noticing but did not treat as a failure.
    Warning,
    /// A failure the source reported. The highest a text log reaches.
    Error,
    /// Only events carry this; text logs top out at error.
    Critical,
}

impl TimelineSeverity {
    /// Maps a text log severity.
    ///
    /// `Success` maps to `Info` rather than gaining a level of its own: on a merged timeline it is
    /// an ordinary informational line, and a separate rank would sort it away from the events it
    /// sits between.
    pub fn from_log(severity: Severity) -> Self {
        match severity {
            Severity::Error => Self::Error,
            Severity::Warning => Self::Warning,
            Severity::Info | Severity::Success => Self::Info,
        }
    }

    /// Maps a Windows event level value as written in `System/Level`.
    ///
    /// Level 0 means "not set", which providers use for events that are not classified. It maps to
    /// `Info` because treating an unclassified event as critical would flood a severity filter.
    pub fn from_event_level(level: u8) -> Self {
        match level {
            1 => Self::Critical,
            2 => Self::Error,
            3 => Self::Warning,
            5 => Self::Verbose,
            _ => Self::Info,
        }
    }
}

/// Native identity fields whose displayed text is a bounded preview.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactedIdentities {
    /// True when the machine name used to scope correlation was shortened.
    pub machine: bool,
    /// True when the activity ID was shortened.
    pub activity_id: bool,
    /// True when the related activity ID was shortened.
    pub related_activity_id: bool,
    /// True when the session ID was shortened.
    pub session_id: bool,
    /// True when the device ID was shortened.
    pub device_id: bool,
    /// True when the user ID was shortened.
    pub user_id: bool,
}

impl CompactedIdentities {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn group(self, kind: &TimelineCorrelationKeyKind) -> u8 {
        let shortened = match kind {
            TimelineCorrelationKeyKind::ActivityId => self.activity_id,
            TimelineCorrelationKeyKind::RelatedActivityId => self.related_activity_id,
            TimelineCorrelationKeyKind::SessionId => self.session_id,
            TimelineCorrelationKeyKind::DeviceId => self.device_id,
            TimelineCorrelationKeyKind::UserId => self.user_id,
            _ => false,
        };
        (u8::from(self.machine) << 1) | u8::from(shortened)
    }
}

/// Where a timeline item came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
// Growable: a third kind of source, such as a registry export or an ETW trace read directly, is a
// plausible addition. Marking it now keeps that a minor change.
#[non_exhaustive]
// rename_all covers the variant names; rename_all_fields is what camel-cases the fields inside a
// struct variant. Without the second one, event_id went over the wire as "event_id" while the
// timeline view reads origin.eventId, so every event row rendered undefined.
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
// Keep the flattened wire shape and avoid allocating every event origin behind a Box.
#[allow(clippy::large_enum_variant)]
pub enum TimelineOrigin {
    /// A line from a parsed text log.
    Log {
        /// File the line came from, as the parser recorded it.
        file: String,
        /// Emitting component, when the format carries one.
        component: Option<String>,
        /// 1-based line number, so the item can be traced back to the source.
        line: u32,
        /// Stable source label. This is the source file when one is available.
        source: String,
        /// Machine that emitted the line, when the source records one.
        machine: Option<String>,
        /// Containing evidence bundle, when the source path identifies one.
        bundle: Option<String>,
        /// Stable parser record identity.
        record_id: u64,
    },
    /// A Windows event.
    Event {
        /// Stable identity composed from source identity, channel, and EventRecordID.
        ///
        /// `EvtxRecord.id` is a mutable UI index and must not be used here: live appends can
        /// reorder records and renumber it.
        stable_id: String,
        /// Zero-based position in the input records, independent of display order and identity.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_ordinal: Option<usize>,
        source: String,
        /// Compaction removed the separator that identified a relative Windows path.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hidden_windows_case: bool,
        /// Machine that emitted the event, when the source records one.
        machine: Option<String>,
        /// Containing evidence bundle, when known.
        bundle: Option<String>,
        /// Channel the event was read from, for example `Microsoft-Windows-DNSServer/Audit`.
        channel: String,
        /// Publisher that raised it, as the event's own `System` block names it.
        provider: String,
        /// True when the provider is missing and `Unknown` is a display placeholder.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        provider_missing: bool,
        /// Emitting process, when the event declares one.
        process_id: Option<u32>,
        /// Correlation ActivityID, when the event declares one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        activity_id: Option<String>,
        /// Related ActivityID, when the event declares one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        related_activity_id: Option<String>,
        /// Session identifier, when the event declares one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        /// Device identifier, when the event declares one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_id: Option<String>,
        /// Explicit Windows enrollment GUID from event data.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enrollment_id: Option<String>,
        /// User identifier, when the event declares one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        /// Process start evidence paired with `process_id`, when present in event data.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process_start_time: Option<String>,
        /// Identity fields that conflict or cannot identify this occurrence uniquely.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        identity_conflicts: Vec<String>,
        /// Distinguishes shortened native identities from literal preview-shaped values.
        #[serde(default, skip_serializing_if = "CompactedIdentities::is_empty")]
        compacted_identities: CompactedIdentities,
        /// Event ID, which identifies the event only in combination with the provider.
        event_id: u32,
        /// True when System/EventID was absent or unreadable. An omitted flag defaults to
        /// false, so a supplied event ID of zero remains a genuine ID.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        event_id_missing: bool,
        record_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        record_id_text: Option<String>,
        /// Native observation identity before display projection and navigation suffixing.
        #[serde(skip)]
        observation_digest: Option<[u8; 32]>,
        /// Stable ID of the first row representing this same native observation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duplicate_of: Option<String>,
    },
}

/// One placed item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineItem {
    /// Milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
    /// How serious the source said this was, normalized across event levels and log levels.
    pub severity: TimelineSeverity,
    /// The rendered text, already whatever the source's own formatting produced.
    pub message: String,
    /// True only for placeholders generated by the native preview budget.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub message_projected: bool,
    /// Evidence about a missing correlation peer follows this row across selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omission: Option<TimelineOmission>,
    /// Which file or channel this came from, so a row on a merged timeline stays attributable.
    pub origin: TimelineOrigin,
    /// Text rows use their source array and position. Events carry origin.inputOrdinal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_input: Option<LogInput>,
}

impl TimelineItem {
    /// A preview-budget placeholder carries no comparable message evidence.
    pub fn retained_message(&self) -> Option<&str> {
        (!self.message_projected).then_some(self.message.as_str())
    }

    /// Retain a known message whenever one is available, independent of row order.
    pub fn conflicts_with_retained<'a>(&'a self, first: &mut Option<&'a Self>) -> bool {
        let previous = *first.get_or_insert(self);
        if previous.message_projected {
            *first = Some(self);
        }
        self.timestamp_ms != previous.timestamp_ms
            || self.severity != previous.severity
            || self
                .retained_message()
                .zip(previous.retained_message())
                .is_some_and(|(left, right)| left != right)
    }
}

/// All navigable rows, including copies excluded from correlation membership.
pub fn timeline_rows<'a>(
    items: &'a [TimelineItem],
    unplaced: &'a [UnplacedItem],
) -> impl Iterator<Item = (&'a TimelineOrigin, Option<&'a TimelineItem>)> + Clone {
    items
        .iter()
        .map(|item| (&item.origin, Some(item)))
        .chain(unplaced.iter().map(|item| (&item.origin, None)))
}

/// Maximum UTF-8 bytes in a timeline message preview.
pub const MAX_TIMELINE_MESSAGE_BYTES: usize = 8 * 1024;

/// Original input position for a text row, before timeline sorting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum LogInput {
    Record { ordinal: usize },
    Entry { ordinal: usize },
}

/// Something that could not be placed, and why.
///
/// Surfaced rather than dropped: a timeline that silently omits a third of a log file looks
/// complete and is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnplacedItem {
    /// Where it came from, so an operator can go and look.
    pub origin: TimelineOrigin,
    /// Why it has no position.
    pub reason: UnplacedReason,
    /// Text rows use their source array and position. Events carry origin.inputOrdinal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_input: Option<LogInput>,
    /// Redacted, byte-bounded source text for the unplaced list.
    pub message: String,
    /// The native builder counts oversized fields once per row.
    #[serde(skip)]
    pub message_compacted: bool,
    /// True when the parser or native builder replaced the message with a preview-budget placeholder.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub message_projected: bool,
    /// Evidence about a missing correlation peer follows this row across selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omission: Option<TimelineOmission>,
}

impl UnplacedItem {
    /// Keep navigation independent of display redaction and compaction.
    pub fn missing_timestamp(origin: TimelineOrigin, text: &str) -> Self {
        use crate::diagnosis::{diagnosis_display_text_prefix, redact_event_message};
        use crate::intune::apps::windows::common::REDACTION_OVERSIZE_MARKER;

        let mut message = redact_event_message(text);
        let message_compacted = message.len() > MAX_TIMELINE_MESSAGE_BYTES
            || (message == REDACTION_OVERSIZE_MARKER && text != REDACTION_OVERSIZE_MARKER);
        if message.len() > MAX_TIMELINE_MESSAGE_BYTES {
            let prefix = diagnosis_display_text_prefix(
                &message,
                MAX_TIMELINE_MESSAGE_BYTES - '…'.len_utf8(),
            );
            message = format!("{prefix}…");
        }
        Self {
            origin,
            reason: UnplacedReason::MissingTimestamp,
            log_input: None,
            message,
            message_compacted,
            message_projected: false,
            omission: None,
        }
    }
}

/// Why an item has no position on the timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum UnplacedReason {
    /// The source carried no timestamp, or one the parser could not read.
    MissingTimestamp,
}

/// Identity key that can be used to correlate two timeline origins.
///
/// Exact keys are explicit provider/event identities. `Secondary` is deliberately weaker and can
/// only produce a candidate edge; it is never promoted to causal evidence.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimelineCorrelationKeyKind {
    ActivityId,
    RelatedActivityId,
    ProviderChannelEventRecord,
    ProcessStart,
    SessionId,
    DeviceId,
    /// A nonzero enrollment GUID. An exact link requires a unique counterpart
    /// on the same known machine.
    EnrollmentId,
    UserId,
    Secondary,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCorrelationKey {
    pub kind: TimelineCorrelationKeyKind,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCorrelationObservation {
    pub origin_id: String,
    pub machine: Option<String>,
    pub exact_keys: Vec<TimelineCorrelationKey>,
    #[serde(default)]
    pub secondary_keys: Vec<TimelineCorrelationKey>,
    #[serde(default)]
    pub coverage_gaps: Vec<TimelineCoverageGap>,
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimelineCorrelationStrength {
    Exact,
    Candidate,
    Ambiguous,
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimelineCorrelationConfidence {
    High,
    Low,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCorrelationEvidence {
    pub origin_id: String,
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCoverageGap {
    pub source: String,
    pub reason: String,
}
/// Classification for a timeline coverage gap.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimelineCoverageState {
    /// Work was intentionally skipped because the available identity was insufficient.
    Skipped,
    /// Required source identity was not available.
    Absent,
    /// A source value was present but could not be interpreted.
    Malformed,
    /// A configured item or relation budget was reached.
    Capped,
    /// The source or correlation mode is not supported.
    Unsupported,
    /// The source was observed but has no stronger classification.
    Unknown,
}
/// Classifies a producer-owned timeline coverage reason without duplicating its
/// wire strings in consumers.
pub fn coverage_state(reason: &str) -> TimelineCoverageState {
    let lower = reason.to_ascii_lowercase();
    let is_correlation_group_limit = (lower.starts_with("exact ")
        && lower.contains(" identity group exceeds the ")
        && lower.ends_with(" correlation limit"))
        || (lower.starts_with("secondary ")
            && lower.contains(" identity group exceeds the ")
            && lower.ends_with(" correlation limit"));

    if lower == "no explicit identity keys were present; timestamp-only correlation is not causal"
        || lower == "only secondary identity was present; correlation remains low confidence"
    {
        TimelineCoverageState::Skipped
    } else if lower == "machine identity unavailable; exact correlation is restricted"
        || lower == "process start identity was unavailable for a nonzero process id"
        || lower == "process start identity requires a nonzero process id"
    {
        TimelineCoverageState::Absent
    } else if lower == REUSED_EVENT_RECORD_REASON
        || lower == TRANSPORT_PROJECTED_PEER_REASON
        || lower.starts_with("conflicting explicit identity aliases for ")
        || lower.eq_ignore_ascii_case(ENROLLMENT_CONFLICT_REASON)
        || lower.starts_with("multiple exact identity candidates remain: ")
    {
        TimelineCoverageState::Skipped
    } else if lower.starts_with("duplicate origin identity coalesced from ") {
        TimelineCoverageState::Unknown
    } else if lower.starts_with("process start identity was present but its timestamp was invalid")
    {
        TimelineCoverageState::Malformed
    } else if (lower.starts_with("correlation relation budget") && lower.ends_with(" was reached"))
        || lower.starts_with("coverage gap limit reached;")
        || lower.starts_with("correlation input limit reached;")
        || lower.starts_with("timeline message preview budget reached;")
        || lower.starts_with("correlation candidate output budget reached;")
        || lower.starts_with("correlation edge output budget reached;")
        || is_correlation_group_limit
    {
        TimelineCoverageState::Capped
    } else {
        TimelineCoverageState::Unsupported
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimelineCorrelationCoverageState {
    Covered,
    Gap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCorrelationCoverage {
    pub state: TimelineCorrelationCoverageState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<TimelineCoverageGap>,
    /// Independent omission on the endpoint not cited by the displayed gap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_omission: Option<TimelineCoverageGap>,
}

impl TimelineCorrelationCoverage {
    fn covered() -> Self {
        Self {
            state: TimelineCorrelationCoverageState::Covered,
            gap: None,
            other_omission: None,
        }
    }
    fn gap(gap: TimelineCoverageGap, other_omission: Option<TimelineCoverageGap>) -> Self {
        Self {
            state: TimelineCorrelationCoverageState::Gap,
            gap: Some(gap),
            other_omission,
        }
    }
}

/// An evidence-backed relationship between two stable timeline origins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCorrelationEdge {
    pub id: String,
    pub from_id: String,
    pub to_id: Option<String>,
    pub key: TimelineCorrelationKey,
    pub strength: TimelineCorrelationStrength,
    pub confidence: TimelineCorrelationConfidence,
    #[serde(default)]
    pub candidate_ids: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<TimelineCorrelationEvidence>,
    pub coverage: TimelineCorrelationCoverage,
}

/// Native counters used to carry one preview budget across multiple appends.
/// Use the default value for timelines constructed without native preview accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimelineProjection {
    /// Rows with bounded list-view fields.
    pub compacted_items: usize,
    /// Messages replaced by placeholders.
    pub projected_messages: usize,
    /// Original message bytes replaced.
    pub original_bytes: usize,
    /// Preview bytes retained before placeholder substitution.
    pub retained_bytes: usize,
    /// Bytes occupied by placeholders, outside the retained preview budget.
    pub placeholder_bytes: usize,
}

/// A merged timeline plus everything that could not be placed on it or assessed for correlation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnifiedTimeline {
    /// Next record ordinal, including archived text rows but excluding separate log entries.
    pub input_record_count: usize,
    /// Next standalone log entry ordinal, including entries filtered out of this selection.
    pub input_entry_count: usize,
    /// [`merge_projected`] preserves stable assembly order for logs tied on timestamp and origin.
    /// Raw parser timelines from [`merge`] and [`from_log_entries`] use message and severity
    /// to break those ties.
    pub preserve_log_order: bool,
    /// Items in chronological order.
    pub items: Vec<TimelineItem>,
    /// Items with no honest position, in input order.
    pub unplaced: Vec<UnplacedItem>,
    /// Evidence-backed relationships between placed or unplaced origins.
    #[serde(default)]
    pub edges: Vec<TimelineCorrelationEdge>,
    /// Missing/unsupported identity coverage that prevents a stronger conclusion.
    #[serde(default)]
    pub coverage_gaps: Vec<TimelineCoverageGap>,
    /// Restored gaps without native counters remain independent of new projections.
    #[serde(skip)]
    pub projection: TimelineProjection,
}

impl UnifiedTimeline {
    /// Clear invalid claims before sorting or extending either submitted input.
    pub fn clear_invalid_input_positions(&mut self) {
        let records = self.input_record_count;
        let entries = self.input_entry_count;
        let check = |origin: &mut TimelineOrigin, log: &mut Option<LogInput>| match origin {
            TimelineOrigin::Log { .. } => {
                *log = log.filter(|&input| match input {
                    LogInput::Record { ordinal } => ordinal < records,
                    LogInput::Entry { ordinal } => ordinal < entries,
                });
            }
            TimelineOrigin::Event { input_ordinal, .. } => {
                // A conflicting text claim also invalidates the event position.
                let mixed = log.take().is_some();
                *input_ordinal = input_ordinal.filter(|&i| !mixed && i < records);
            }
        };
        for item in &mut self.items {
            check(&mut item.origin, &mut item.log_input);
        }
        for row in &mut self.unplaced {
            check(&mut row.origin, &mut row.log_input);
        }
    }

    /// True when everything supplied was placed.
    pub fn is_complete(&self) -> bool {
        self.unplaced.is_empty()
    }

    /// Inclusive time span covered, or `None` when nothing was placed.
    pub fn span_ms(&self) -> Option<(i64, i64)> {
        let mut stamps = self.items.iter().map(|item| item.timestamp_ms);
        let first = stamps.next()?;
        Some(stamps.fold((first, first), |(low, high), stamp| {
            (low.min(stamp), high.max(stamp))
        }))
    }
}

fn identity_value(value: &str) -> Option<&str> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty()
        || matches!(
            value.to_ascii_lowercase().as_str(),
            "unknown" | "n/a" | "na" | "none" | "null" | "not available" | "not_applicable"
        )
    {
        None
    } else {
        Some(value)
    }
}

fn normalized_identity(value: &str) -> Option<String> {
    identity_value(value).map(str::to_ascii_lowercase)
}

/// Whether an event source uses Windows ASCII case folding for record reuse.
pub fn source_uses_windows_case(value: &str) -> bool {
    let value = value.trim_start();
    let bytes = value.as_bytes();
    let has_windows_drive = bytes.get(1) == Some(&b':') && bytes[0].is_ascii_alphabetic();
    has_windows_drive || (!value.starts_with('/') && value.contains('\\'))
}

fn source_identity(value: &str, hidden_windows_case: bool) -> Option<String> {
    let value = identity_value(value)?;
    Some(if hidden_windows_case || source_uses_windows_case(value) {
        value.to_ascii_lowercase()
    } else {
        value.to_string()
    })
}

fn usable_record_text(value: Option<&str>) -> Option<String> {
    value
        .and_then(normalized_identity)
        .filter(|value| value.bytes().any(|byte| byte != b'0'))
}

/// Normalizes a machine name without ever treating an unknown sentinel as a concrete host.
pub fn normalize_machine_identity(value: Option<&str>) -> Option<String> {
    normalized_identity(value?.trim_end_matches(|c: char| c == '.' || c.is_whitespace()))
}

/// Canonical nonzero enrollment GUID shared by native ingestion and timeline correlation.
pub fn normalized_enrollment_id(value: &str) -> Option<String> {
    let guid = crate::dsregcmd::extended::unbraced_guid(value.trim())?;
    (guid != "00000000-0000-0000-0000-000000000000").then(|| guid.to_ascii_lowercase())
}

const ENROLLMENT_CONFLICT_REASON: &str = "invalid or conflicting enrollmentId evidence";

fn enrollment_conflict(source: &str) -> TimelineCoverageGap {
    TimelineCoverageGap {
        source: source.to_owned(),
        reason: ENROLLMENT_CONFLICT_REASON.to_owned(),
    }
}

fn key_label(kind: &TimelineCorrelationKeyKind) -> &'static str {
    match kind {
        TimelineCorrelationKeyKind::ActivityId => "activityId",
        TimelineCorrelationKeyKind::RelatedActivityId => "relatedActivityId",
        TimelineCorrelationKeyKind::ProviderChannelEventRecord => "providerChannelEventRecord",
        TimelineCorrelationKeyKind::ProcessStart => "processStart",
        TimelineCorrelationKeyKind::SessionId => "sessionId",
        TimelineCorrelationKeyKind::DeviceId => "deviceId",
        TimelineCorrelationKeyKind::EnrollmentId => "enrollmentId",
        TimelineCorrelationKeyKind::UserId => "userId",
        TimelineCorrelationKeyKind::Secondary => "secondary",
    }
}

fn correlation_kind(kind: &TimelineCorrelationKeyKind) -> TimelineCorrelationKeyKind {
    match kind {
        TimelineCorrelationKeyKind::ActivityId | TimelineCorrelationKeyKind::RelatedActivityId => {
            TimelineCorrelationKeyKind::ActivityId
        }
        other => other.clone(),
    }
}

fn validated_process_start(value: Option<&str>) -> Option<String> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    let is_wmi = raw.len() == 25 && raw.as_bytes().get(14) == Some(&b'.');
    let kind = if is_wmi {
        EspTimestampKind::Offset
    } else if crate::timestamp::parse_rfc3339(raw).is_ok() {
        if raw.ends_with('Z') || raw.ends_with('z') || raw.ends_with("+00:00") {
            EspTimestampKind::Utc
        } else if !raw.ends_with("-00:00") {
            EspTimestampKind::Offset
        } else {
            return None;
        }
    } else {
        return None;
    };
    let timestamp = EspTimestamp {
        raw_text: raw.to_string(),
        original_offset: None,
        normalized_utc: None,
        kind,
    };
    normalized_process_start(&timestamp)
}

/// The native record number identifies multiple occurrences within the same source scope.
pub const REUSED_EVENT_RECORD_ID: &str = "recordId";

/// Transport discarded fields needed to establish whether two observations are copies.
pub const TRANSPORT_PROJECTED_EVENT: &str = "transportProjection";

/// Returns whether [`TRANSPORT_PROJECTED_EVENT`] marks an event whose identity
/// evidence was lost in transport. Such a row cannot prove a unique match.
pub fn is_transport_projected(origin: &TimelineOrigin) -> bool {
    matches!(
        origin,
        TimelineOrigin::Event { identity_conflicts, .. }
            if identity_conflicts.iter().any(|field| field == TRANSPORT_PROJECTED_EVENT)
    )
}

const REUSED_EVENT_RECORD_REASON: &str =
    "reused event record numbers were excluded as exact correlation evidence";

/// Coverage when a record number cannot identify one occurrence in the loaded data.
pub fn event_record_reuse_gap() -> TimelineCoverageGap {
    TimelineCoverageGap {
        source: "timeline-record-id-collision".to_string(),
        reason: REUSED_EVENT_RECORD_REASON.to_string(),
    }
}

/// Checks record reuse across loaded origins, including rows left out of correlation.
pub fn has_reused_event_record_numbers<'a>(
    origins: impl IntoIterator<Item = &'a TimelineOrigin>,
) -> bool {
    EventRecordReuse::retained(origins).found
}

struct RecordOccurrence<'a> {
    origin: &'a TimelineOrigin,
    digest: Option<&'a [u8; 32]>,
}

type RecordOccurrences<'a> = HashMap<String, RecordOccurrence<'a>>;

#[derive(Default)]
struct EventRecordReuse<'a> {
    by_scope: HashMap<(String, String, String), RecordOccurrences<'a>>,
    found: bool,
}

impl<'a> EventRecordReuse<'a> {
    fn retained(origins: impl IntoIterator<Item = &'a TimelineOrigin>) -> Self {
        let mut records = Self::default();
        for origin in origins {
            records.observe(origin, true);
            if records.found {
                break;
            }
        }
        records
    }

    fn observe(&mut self, origin: &'a TimelineOrigin, retain: bool) {
        if self.found {
            return;
        }
        let TimelineOrigin::Event {
            source,
            hidden_windows_case,
            machine,
            channel,
            record_id,
            record_id_text,
            observation_digest,
            identity_conflicts,
            ..
        } = origin
        else {
            return;
        };
        if identity_conflicts
            .iter()
            .any(|field| field == REUSED_EVENT_RECORD_ID)
        {
            self.found = true;
            return;
        }
        if is_transport_projected(origin) {
            return;
        }
        let record = usable_record_text(record_id_text.as_deref())
            .map(|value| {
                if value.bytes().all(|byte| byte.is_ascii_digit()) {
                    value.trim_start_matches('0').to_owned()
                } else {
                    value
                }
            })
            .or_else(|| (*record_id != 0).then(|| record_id.to_string()));
        let (Some(source), Some(machine), Some(channel), Some(record)) = (
            source_identity(source, *hidden_windows_case),
            normalize_machine_identity(machine.as_deref()),
            normalized_identity(channel),
            record,
        ) else {
            return;
        };
        let digest = observation_digest.as_ref();
        let scope = (source, machine, channel);
        let first = if retain {
            use std::collections::hash_map::Entry;
            match self.by_scope.entry(scope).or_default().entry(record) {
                Entry::Vacant(entry) => {
                    entry.insert(RecordOccurrence { origin, digest });
                    return;
                }
                Entry::Occupied(entry) => entry.into_mut(),
            }
        } else {
            // Probe retained scopes without growing the index for omitted events.
            let Some(first) = self
                .by_scope
                .get_mut(&scope)
                .and_then(|records| records.get_mut(&record))
            else {
                return;
            };
            first
        };
        self.found = match first.digest.zip(digest) {
            Some((a, b)) => a != b,
            None => event_copy_evidence(first.origin) != event_copy_evidence(origin),
        };
        // A restored row may precede both native observations.
        first.digest = first.digest.or(digest);
    }
}

/// The event origin key before its decimal occurrence suffix.
pub fn event_origin_base_id(stable_id: &str) -> &str {
    stable_id
        .rsplit_once('-')
        .filter(|(_, suffix)| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
        })
        .map_or(stable_id, |(base, _)| base)
}

fn event_origin_order_id<'a>(stable_id: &'a str, identity_conflicts: &[String]) -> &'a str {
    if identity_conflicts
        .iter()
        .any(|field| field == REUSED_EVENT_RECORD_ID)
    {
        event_origin_base_id(stable_id)
    } else {
        stable_id
    }
}

fn observation_from_origin(origin: &TimelineOrigin) -> TimelineCorrelationObservation {
    let (origin_id, machine, exact_keys, secondary_keys, coverage_gaps) = match origin {
        TimelineOrigin::Log { .. } => {
            let id = origin_id(origin);
            (id, None, Vec::new(), Vec::new(), Vec::new())
        }
        TimelineOrigin::Event {
            stable_id,
            source,
            hidden_windows_case,
            machine,
            provider,
            provider_missing,
            channel,
            process_id,
            activity_id,
            related_activity_id,
            session_id,
            device_id,
            enrollment_id,
            user_id,
            process_start_time,
            identity_conflicts,
            event_id,
            event_id_missing,
            record_id,
            record_id_text,
            ..
        } => {
            let mut exact_keys = Vec::new();
            let mut coverage_gaps = identity_conflicts
                .iter()
                .filter(|field| {
                    !matches!(
                        field.as_str(),
                        REUSED_EVENT_RECORD_ID | TRANSPORT_PROJECTED_EVENT
                    )
                })
                .map(|field| {
                    if field == "enrollmentId" {
                        enrollment_conflict(stable_id)
                    } else {
                        TimelineCoverageGap {
                            source: stable_id.clone(),
                            reason: format!("conflicting explicit identity aliases for {field}"),
                        }
                    }
                })
                .collect::<Vec<_>>();
            let is_conflicted =
                |field: &str| identity_conflicts.iter().any(|conflict| conflict == field);
            let push_exact = |keys: &mut Vec<TimelineCorrelationKey>,
                              kind: TimelineCorrelationKeyKind,
                              value: Option<&str>,
                              field: &str| {
                if !is_conflicted(field) {
                    if let Some(value) = value.and_then(normalized_identity) {
                        keys.push(TimelineCorrelationKey { kind, value });
                    }
                }
            };
            push_exact(
                &mut exact_keys,
                TimelineCorrelationKeyKind::ActivityId,
                activity_id.as_deref(),
                "activityId",
            );
            push_exact(
                &mut exact_keys,
                TimelineCorrelationKeyKind::RelatedActivityId,
                related_activity_id.as_deref(),
                "relatedActivityId",
            );
            push_exact(
                &mut exact_keys,
                TimelineCorrelationKeyKind::SessionId,
                session_id.as_deref(),
                "sessionId",
            );
            push_exact(
                &mut exact_keys,
                TimelineCorrelationKeyKind::DeviceId,
                device_id.as_deref(),
                "deviceId",
            );
            push_exact(
                &mut exact_keys,
                TimelineCorrelationKeyKind::UserId,
                user_id.as_deref(),
                "userId",
            );
            if let Some(raw) = enrollment_id
                .as_deref()
                .filter(|_| !is_conflicted("enrollmentId"))
            {
                if let Some(value) = normalized_enrollment_id(raw) {
                    exact_keys.push(TimelineCorrelationKey {
                        kind: TimelineCorrelationKeyKind::EnrollmentId,
                        value,
                    });
                } else {
                    coverage_gaps.push(enrollment_conflict(stable_id));
                }
            }
            let record = if *provider_missing
                || *event_id_missing
                || is_conflicted(REUSED_EVENT_RECORD_ID)
            {
                None
            } else {
                usable_record_text(record_id_text.as_deref())
                    .or_else(|| (*record_id != 0).then(|| record_id.to_string()))
            };
            if let (Some(source), Some(provider), Some(channel), Some(record)) = (
                source_identity(source, *hidden_windows_case),
                normalized_identity(provider),
                normalized_identity(channel),
                record,
            ) {
                exact_keys.push(TimelineCorrelationKey {
                    kind: TimelineCorrelationKeyKind::ProviderChannelEventRecord,
                    value: format!(
                        "{}|{}|{}|{}|{}",
                        key_part(&source),
                        key_part(&provider),
                        key_part(&channel),
                        event_id,
                        key_part(&record)
                    ),
                });
            }
            if let Some(process_start_time) = process_start_time.as_deref() {
                if let Some(process_id) = (*process_id).filter(|value| *value != 0) {
                    if !is_conflicted("processStartTime") {
                        if let Some(start) = validated_process_start(Some(process_start_time)) {
                            exact_keys.push(TimelineCorrelationKey {
                                kind: TimelineCorrelationKeyKind::ProcessStart,
                                value: format!("{process_id}|{start}"),
                            });
                        } else {
                            coverage_gaps.push(TimelineCoverageGap {
                                source: stable_id.clone(),
                                reason: "process start identity was present but its timestamp was invalid"
                                    .to_string(),
                            });
                        }
                    }
                } else {
                    coverage_gaps.push(TimelineCoverageGap {
                        source: stable_id.clone(),
                        reason: "process start identity requires a nonzero process id".to_string(),
                    });
                }
            }
            (
                stable_id.clone(),
                normalize_machine_identity(machine.as_deref()),
                exact_keys,
                Vec::new(),
                coverage_gaps,
            )
        }
    };
    TimelineCorrelationObservation {
        origin_id,
        machine,
        exact_keys,
        secondary_keys,
        coverage_gaps,
    }
}

/// Returns the stable ID used by correlation edges for an origin.
pub fn origin_id(origin: &TimelineOrigin) -> String {
    match origin {
        TimelineOrigin::Log {
            source,
            file,
            line,
            record_id,
            ..
        } => format!(
            "log|{}|{}|{line}|{record_id}",
            key_part(source),
            key_part(file)
        ),
        TimelineOrigin::Event { stable_id, .. } => stable_id.clone(),
    }
}

/// Reduces explicit identity observations into deterministic, evidence-backed edges.
///
/// Exact groups are scoped by normalized machine identity and require a unique counterpart. A
/// conflicting set of exact keys remains ambiguous with all candidate IDs. Secondary process-only
/// identity can only produce a low-confidence candidate edge. No timestamp, channel proximity, or
/// message/error text participates in this reducer.
const MAX_CORRELATION_GROUP_MEMBERS: usize = 256;
const MAX_CORRELATION_RELATIONS: usize = 25_000;
/// Maximum number of correlation coverage notes in a timeline snapshot.
pub const MAX_CORRELATION_GAPS: usize = 4_096;
/// Maximum number of relevant origins selected for one native correlation pass.
/// Rows outside the selection stay on the timeline. The reducer also uses this
/// limit to bound omission witnesses retained beyond the visible gap list.
pub const MAX_TIMELINE_CORRELATION_ORIGINS: usize = 25_000;
const CORRELATION_GAP_TRUNCATION_SOURCE: &str = "correlation";
const MAX_CORRELATION_CANDIDATE_BYTES: usize = 1_048_576;
const CORRELATION_CANDIDATE_BUDGET_REASON: &str =
    "correlation candidate output budget reached; candidate IDs omitted";
const MAX_CORRELATION_EDGE_BYTES: usize = 16 * 1024 * 1024;
const CORRELATION_EDGE_BUDGET_REASON: &str =
    "correlation edge output budget reached; additional edges omitted";
const CORRELATION_INPUT_ID_REASON: &str =
    "correlation input limit reached; an omitted event conflicts with this origin ID";
const CORRELATION_INPUT_PEER_REASON: &str =
    "correlation input limit reached; a same-machine exact identity peer was omitted";
const TRANSPORT_PROJECTED_PEER_REASON: &str =
    "transport projection removed evidence needed to distinguish event identities";

/// A row can outlive both its visible gap and the correlation projection.
/// Strongest evidence sorts first, so merging witnesses takes the minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimelineOmission {
    /// An omitted event conflicts with this origin ID. This takes highest precedence.
    ConflictingId,
    /// The input limit excluded a same-machine peer with an exact identity match.
    /// This takes precedence over [`Self::ProjectedPeer`].
    MissingPeer,
    /// Transport projection removed evidence needed to distinguish event identities.
    ProjectedPeer,
}

impl TimelineOmission {
    /// Recognizes the exact coverage-gap messages for an origin ID conflict,
    /// an omitted exact peer, or identity evidence lost in transport.
    /// Returns `None` for every other string.
    pub fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            CORRELATION_INPUT_ID_REASON => Some(Self::ConflictingId),
            CORRELATION_INPUT_PEER_REASON => Some(Self::MissingPeer),
            TRANSPORT_PROJECTED_PEER_REASON => Some(Self::ProjectedPeer),
            _ => None,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::ConflictingId => CORRELATION_INPUT_ID_REASON,
            Self::MissingPeer => CORRELATION_INPUT_PEER_REASON,
            Self::ProjectedPeer => TRANSPORT_PROJECTED_PEER_REASON,
        }
    }
}

/// Bind saved omission witnesses to surviving events before append rewrites copy links.
pub fn retained_omissions<'a>(
    retained: impl Iterator<Item = (&'a TimelineOrigin, Option<TimelineOmission>)> + Clone,
    gaps: &[TimelineCoverageGap],
    edges: &[TimelineCorrelationEdge],
) -> Vec<TimelineCoverageGap> {
    use std::collections::BTreeMap;

    // Each endpoint can have its own witness outside the bounded detail list.
    let edge_gaps = edges
        .iter()
        .take(MAX_CORRELATION_RELATIONS)
        .filter(|edge| edge.coverage.state == TimelineCorrelationCoverageState::Gap)
        .flat_map(|edge| {
            edge.coverage
                .gap
                .iter()
                .chain(edge.coverage.other_omission.iter())
                .filter(move |gap| {
                    gap.source == edge.from_id || edge.to_id.as_ref() == Some(&gap.source)
                })
        });
    let mut pending = BTreeMap::<_, TimelineOmission>::new();
    for gap in gaps.iter().take(MAX_CORRELATION_GAPS).chain(edge_gaps) {
        if let Some(reason) = TimelineOmission::from_reason(&gap.reason) {
            pending
                .entry(gap.source.as_str())
                .and_modify(|saved| *saved = (*saved).min(reason))
                .or_insert(reason);
        }
    }
    // A saved copy link is only one part of the observation identity. A
    // conflicting original must neither inherit nor consume this row's gap.
    let mut groups = HashMap::new();
    for (origin, omission) in retained.clone() {
        if let TimelineOrigin::Event { stable_id, .. } = origin {
            let visible = pending.remove(stable_id.as_str());
            if let Some(reason) = omission.into_iter().chain(visible).min() {
                let group = groups
                    .entry(event_copy_key(origin))
                    .or_insert((reason, origin));
                group.0 = group.0.min(reason);
            }
        }
    }
    if groups.is_empty() && pending.is_empty() {
        return Vec::new();
    }
    for (origin, _) in retained {
        let TimelineOrigin::Event { duplicate_of, .. } = origin else {
            continue;
        };
        // Only a removed original can leave an unbound gap for a copy.
        let key = event_copy_key(origin);
        let group = match duplicate_of.as_deref().and_then(|id| pending.get(id)) {
            Some(&reason) => groups
                .entry(key)
                .and_modify(|group| group.0 = group.0.min(reason))
                .or_insert((reason, origin)),
            None => {
                let Some(group) = groups.get_mut(&key) else {
                    continue;
                };
                group
            }
        };
        if event_copy_priority(origin) > event_copy_priority(group.1) {
            group.1 = origin;
        }
    }
    let mut witnesses: Vec<_> = groups
        .into_values()
        .map(|(reason, best)| TimelineCoverageGap {
            source: origin_id(best),
            reason: reason.reason().to_owned(),
        })
        .collect();
    witnesses.sort_by(|left, right| left.source.cmp(&right.source));
    witnesses
}

fn disambiguate_observation_ids(
    observations: &[TimelineCorrelationObservation],
) -> Vec<TimelineCorrelationObservation> {
    use std::collections::{BTreeMap, BTreeSet};

    // A duplicate origin is already represented by multiple timeline items. Keep its
    // canonical base ID and merge only the identity material used by correlation. Adding
    // an occurrence suffix here would make edges and gaps refer to an ID no timeline
    // origin owns.
    struct Accumulator {
        observation: TimelineCorrelationObservation,
        machines: BTreeSet<String>,
        count: usize,
    }

    let mut grouped = BTreeMap::<String, Accumulator>::new();
    for observation in observations {
        let entry = grouped
            .entry(observation.origin_id.clone())
            .or_insert_with(|| Accumulator {
                observation: TimelineCorrelationObservation {
                    origin_id: observation.origin_id.clone(),
                    machine: None,
                    exact_keys: Vec::new(),
                    secondary_keys: Vec::new(),
                    coverage_gaps: Vec::new(),
                },
                machines: BTreeSet::new(),
                count: 0,
            });
        entry.count += 1;
        if let Some(machine) = normalize_machine_identity(observation.machine.as_deref()) {
            entry.machines.insert(machine);
        }
        entry
            .observation
            .exact_keys
            .extend(observation.exact_keys.iter().cloned());
        entry
            .observation
            .secondary_keys
            .extend(observation.secondary_keys.iter().cloned());
        entry
            .observation
            .coverage_gaps
            .extend(observation.coverage_gaps.iter().cloned());
    }

    grouped
        .into_values()
        .map(|mut entry| {
            if entry.count > 1 {
                let origin_id = entry.observation.origin_id.clone();
                entry.observation.coverage_gaps.push(TimelineCoverageGap {
                    source: origin_id,
                    reason: format!(
                        "duplicate origin identity coalesced from {} observations",
                        entry.count
                    ),
                });
            }
            let observation = &mut entry.observation;
            observation.exact_keys.sort();
            observation.exact_keys.dedup();
            observation.secondary_keys.sort();
            observation.secondary_keys.dedup();
            observation.coverage_gaps.sort_by(|left, right| {
                left.source
                    .cmp(&right.source)
                    .then_with(|| left.reason.cmp(&right.reason))
            });
            observation
                .coverage_gaps
                .dedup_by(|left, right| left.source == right.source && left.reason == right.reason);
            observation.machine = (entry.machines.len() == 1)
                .then(|| entry.machines.into_iter().next().expect("one machine"));
            entry.observation
        })
        .collect()
}

pub fn correlate_observations(
    observations: &[TimelineCorrelationObservation],
) -> (Vec<TimelineCorrelationEdge>, Vec<TimelineCoverageGap>) {
    // Validate aliases within each original observation. A different row sharing
    // its navigation ID can still supply independent competing evidence.
    let mut conflicting_ids = HashSet::new();
    let mut rows = std::borrow::Cow::Borrowed(observations);
    if observations.iter().any(|row| {
        row.exact_keys
            .iter()
            .any(|key| key.kind == TimelineCorrelationKeyKind::EnrollmentId)
    }) {
        for (row, original) in rows.to_mut().iter_mut().zip(observations) {
            let mut enrollment = None;
            let mut conflict = false;
            row.exact_keys.retain(|key| {
                if key.kind != TimelineCorrelationKeyKind::EnrollmentId {
                    return true;
                }
                match normalized_enrollment_id(&key.value) {
                    Some(value) if enrollment.as_ref().is_none_or(|id| id == &value) => {
                        enrollment = Some(value)
                    }
                    _ => conflict = true,
                }
                false
            });
            if conflict {
                conflicting_ids.insert(original.origin_id.as_str());
                row.coverage_gaps.push(enrollment_conflict(&row.origin_id));
            } else if let Some(value) = enrollment {
                row.exact_keys.push(TimelineCorrelationKey {
                    kind: TimelineCorrelationKeyKind::EnrollmentId,
                    value,
                });
            }
        }
    }
    if !conflicting_ids.is_empty() {
        conflicting_ids = rows
            .iter()
            .filter(|row| {
                conflicting_ids.contains(row.origin_id.as_str())
                    && row
                        .exact_keys
                        .iter()
                        .any(|key| key.kind == TimelineCorrelationKeyKind::EnrollmentId)
                    && normalize_machine_identity(row.machine.as_deref()).is_some()
            })
            .map(|row| row.origin_id.as_str())
            .collect();
    }
    let (edges, gaps, _) = correlate_observations_inner(
        &rows,
        false,
        EventRecordReuse::default(),
        &conflicting_ids,
        &[],
        std::iter::empty(),
        &[],
    );
    (edges, gaps)
}

fn correlate_observations_inner<'a>(
    observations: &[TimelineCorrelationObservation],
    quarantine_reused_record_keys: bool,
    mut records: EventRecordReuse<'a>,
    conflicting_ids: &HashSet<&str>,
    compacted: &[CompactedIdentities],
    omitted_origins: impl IntoIterator<Item = (&'a TimelineOrigin, bool)>,
    prior_gaps: &[&TimelineCoverageGap],
) -> (
    Vec<TimelineCorrelationEdge>,
    Vec<TimelineCoverageGap>,
    Vec<TimelineCoverageGap>,
) {
    use std::collections::{BTreeMap, BTreeSet};

    let disambiguated = disambiguate_observation_ids(observations);
    // Coalesced keys are sorted and deduplicated. Conflicting endpoints still
    // belong to their original groups, but cannot establish an exact pair.
    let enrollment_conflicts: HashSet<&str> = disambiguated
        .iter()
        .filter(|row| {
            let mut keys = row
                .exact_keys
                .iter()
                .filter(|key| key.kind == TimelineCorrelationKeyKind::EnrollmentId);
            keys.next().is_some() && (row.machine.is_none() || keys.next().is_some())
        })
        .map(|row| row.origin_id.as_str())
        .collect();
    let mut ordered: Vec<_> = disambiguated.iter().collect();
    ordered.sort_by(|left, right| left.origin_id.cmp(&right.origin_id));

    let mut exact_groups = BTreeMap::<_, BTreeMap<String, &TimelineCorrelationKey>>::new();
    let mut secondary_groups: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let by_id: BTreeMap<_, _> = ordered
        .iter()
        .map(|observation| (observation.origin_id.clone(), *observation))
        .collect();

    // One navigation ID may merge keys from differently shortened observations.
    // Group the original keys and retain their actual fields for citations.
    for (index, observation) in observations.iter().enumerate() {
        let merged_machine = by_id[&observation.origin_id].machine.as_ref();
        let fields = compacted.get(index).copied().unwrap_or_default();
        for key in &observation.exact_keys {
            let machine = if key.kind == TimelineCorrelationKeyKind::EnrollmentId {
                normalize_machine_identity(observation.machine.as_deref())
            } else {
                merged_machine.cloned()
            };
            let Some(machine) = machine else { continue };
            exact_groups
                .entry((
                    machine,
                    correlation_kind(&key.kind),
                    key.value.clone(),
                    fields.group(&key.kind),
                ))
                .or_default()
                .entry(observation.origin_id.clone())
                .and_modify(|existing| *existing = (*existing).min(key))
                .or_insert(key);
        }
        let Some(machine) = merged_machine else {
            continue;
        };
        for key in &observation.secondary_keys {
            if key.kind == TimelineCorrelationKeyKind::EnrollmentId {
                continue;
            }
            secondary_groups
                .entry((machine.clone(), key.value.clone()))
                .or_default()
                .insert(observation.origin_id.clone());
        }
    }

    // Omitted observations can disprove uniqueness, but must not participate in
    // pairing. Retain at most one witness per retained group, never the omitted rows.
    let mut groups_with_omitted_peers = BTreeSet::new();
    let mut origins_with_omitted_peers = BTreeMap::<_, TimelineOmission>::new();
    // Only admitted rows can take part in a relation. Displaced rows keep
    // their own reason until a later selection brings them back into scope.
    for gap in prior_gaps {
        if let Some(reason) = TimelineOmission::from_reason(&gap.reason) {
            if let Some((id, _)) = by_id.get_key_value(&gap.source) {
                origins_with_omitted_peers
                    .entry(id.as_str())
                    .and_modify(|saved| *saved = (*saved).min(reason))
                    .or_insert(reason);
            }
        }
    }
    for (origin, is_peer) in omitted_origins {
        // A replay can carry a reuse warning learned after the retained observation.
        records.observe(origin, false);
        if !is_peer {
            continue;
        }
        let projected = is_transport_projected(origin);
        let observation = observation_from_origin(origin);
        // After replay and copy filtering, even a projected row can conflict
        // with a retained navigation ID across different activities.
        if let Some((id, _)) = by_id.get_key_value(&observation.origin_id) {
            let reason = if projected {
                TimelineOmission::ProjectedPeer
            } else {
                TimelineOmission::ConflictingId
            };
            origins_with_omitted_peers
                .entry(id.as_str())
                .and_modify(|saved| *saved = (*saved).min(reason))
                .or_insert(reason);
        }
        let Some(machine) = observation.machine else {
            continue;
        };
        for key in observation.exact_keys {
            let kind = correlation_kind(&key.kind);
            if kind == TimelineCorrelationKeyKind::ProviderChannelEventRecord {
                continue;
            }
            let class = match origin {
                TimelineOrigin::Event {
                    compacted_identities,
                    ..
                } => compacted_identities.group(&key.kind),
                _ => 0,
            };
            // Transport can hide whether either the machine or the key was shortened.
            let classes = if projected { 0..=3 } else { class..=class };
            let mut group_key = (machine.clone(), kind, key.value, class);
            for candidate in classes {
                group_key.3 = candidate;
                let Some((group, members)) = exact_groups.get_key_value(&group_key) else {
                    continue;
                };
                if groups_with_omitted_peers.insert((group, projected)) {
                    let reason = if projected {
                        TimelineOmission::ProjectedPeer
                    } else {
                        TimelineOmission::MissingPeer
                    };
                    for member in members.keys() {
                        origins_with_omitted_peers
                            .entry(member.as_str())
                            .and_modify(|saved| *saved = (*saved).min(reason))
                            .or_insert(reason);
                    }
                }
            }
        }
    }

    let mut reused_record_key = records.found;
    drop(records);

    type Relation = (String, String);
    let mut exact_candidates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut relation_keys = BTreeMap::new();
    let mut fanout_gaps = BTreeSet::new();
    let mut skipped_exact_peers: BTreeMap<&str, Vec<(&str, String)>> = BTreeMap::new();
    let mut relation_budget = MAX_CORRELATION_RELATIONS;
    for ((_, kind, _, _), ids) in &exact_groups {
        if ids.len() < 2 {
            continue;
        }
        // Distinct observations can share this key after machine or source normalization.
        // Such a record number cannot provide independent evidence for a relation.
        if quarantine_reused_record_keys
            && *kind == TimelineCorrelationKeyKind::ProviderChannelEventRecord
        {
            reused_record_key = true;
            continue;
        }
        let pair_count = ids.len().saturating_mul(ids.len().saturating_sub(1)) / 2;
        let skip_reason = if ids.len() > MAX_CORRELATION_GROUP_MEMBERS {
            Some(format!(
                "exact {kind:?} identity group exceeds the {MAX_CORRELATION_GROUP_MEMBERS}-member correlation limit"
            ))
        } else if pair_count > relation_budget {
            // A skipped group consumes no relations. Smaller groups may still fit.
            Some(format!(
                "correlation relation budget of {MAX_CORRELATION_RELATIONS} was reached"
            ))
        } else {
            None
        };
        if let Some(reason) = skip_reason {
            for id in ids.keys() {
                fanout_gaps.insert((id.clone(), reason.clone()));
                let peers = skipped_exact_peers.entry(id).or_default();
                // One witness can be the edge's known partner. Two distinct
                // witnesses suffice to detect any skipped competing partner.
                for peer in ids.keys().filter(|peer| *peer != id).take(2) {
                    if peers.len() == 2 {
                        break;
                    }
                    if !peers.iter().any(|(seen, _)| *seen == peer.as_str()) {
                        peers.push((peer, reason.clone()));
                    }
                }
            }
            continue;
        }
        let ordered_ids: Vec<_> = ids.keys().cloned().collect();
        for (left_index, left) in ordered_ids.iter().enumerate() {
            for right in ordered_ids.iter().skip(left_index + 1) {
                relation_budget -= 1;
                exact_candidates
                    .entry(left.clone())
                    .or_default()
                    .insert(right.clone());
                exact_candidates
                    .entry(right.clone())
                    .or_default()
                    .insert(left.clone());
                let fields = [ids[left], ids[right]];
                let choice = (fields[0].min(fields[1]), fields);
                let best = relation_keys
                    .entry((left.clone(), right.clone()))
                    .or_insert(choice);
                *best = (*best).min(choice);
            }
        }
    }

    let mut candidate_relations: BTreeMap<Relation, BTreeSet<TimelineCorrelationKey>> =
        BTreeMap::new();
    for ((machine, value), ids) in &secondary_groups {
        if ids.len() < 2 {
            continue;
        }
        if ids.len() > MAX_CORRELATION_GROUP_MEMBERS {
            let reason = format!(
                "secondary identity group exceeds the {MAX_CORRELATION_GROUP_MEMBERS}-member correlation limit"
            );
            for id in ids {
                fanout_gaps.insert((id.clone(), reason.clone()));
            }
            continue;
        }
        if relation_budget == 0 {
            let reason =
                format!("correlation relation budget of {MAX_CORRELATION_RELATIONS} was reached");
            for id in ids {
                fanout_gaps.insert((id.clone(), reason.clone()));
            }
            continue;
        }
        let ids: Vec<_> = ids.iter().cloned().collect();
        let mut truncated = false;
        'secondary_pairs: for (left_index, left) in ids.iter().enumerate() {
            if exact_candidates
                .get(left)
                .is_some_and(|candidates| !candidates.is_empty())
            {
                continue;
            }
            for right in ids.iter().skip(left_index + 1) {
                if relation_budget == 0 {
                    truncated = true;
                    break 'secondary_pairs;
                }
                if exact_candidates
                    .get(right)
                    .is_some_and(|candidates| !candidates.is_empty())
                {
                    continue;
                }
                relation_budget -= 1;
                candidate_relations
                    .entry((left.clone(), right.clone()))
                    .or_default()
                    .insert(TimelineCorrelationKey {
                        kind: TimelineCorrelationKeyKind::Secondary,
                        value: format!("{machine}|{value}"),
                    });
            }
        }
        if truncated {
            let reason =
                format!("correlation relation budget of {MAX_CORRELATION_RELATIONS} was reached");
            for id in ids {
                fanout_gaps.insert((id, reason.clone()));
            }
        }
    }

    let mut edges = Vec::new();
    let mut candidate_output_budget = MAX_CORRELATION_CANDIDATE_BYTES;
    let mut edge_output_budget = MAX_CORRELATION_EDGE_BYTES;
    let mut edge_output_truncated = false;
    let exact_relations = relation_keys
        .into_iter()
        .map(|(relation, (key, fields))| (relation, key.clone(), Some(fields)));
    let secondary_relations = candidate_relations.into_iter().map(|(relation, keys)| {
        let key = keys.into_iter().next().expect("relation has a key");
        (relation, key, None)
    });
    for ((left, right), key, fields) in exact_relations.chain(secondary_relations) {
        if edge_output_truncated {
            continue;
        }
        let exact = fields.is_some();
        let mut candidates = BTreeSet::new();
        if exact {
            candidates.extend(exact_candidates.get(&left).into_iter().flatten().cloned());
            candidates.extend(exact_candidates.get(&right).into_iter().flatten().cloned());
        } else {
            candidates.insert(right.clone());
        }
        let conflicting_candidates: BTreeSet<_> = candidates
            .iter()
            .filter(|candidate| *candidate != &left && *candidate != &right)
            .cloned()
            .collect();
        let skipped_partner = [
            (left.as_str(), right.as_str()),
            (right.as_str(), left.as_str()),
        ]
        .into_iter()
        .find_map(|(source, partner)| {
            skipped_exact_peers
                .get(source)?
                .iter()
                .find(|(peer, _)| *peer != partner)
                .map(|(_, reason)| (source, reason.as_str()))
        });
        let omitted_partner = [left.as_str(), right.as_str()]
            .into_iter()
            .filter_map(|source| {
                origins_with_omitted_peers
                    .get(source)
                    .map(|&reason| (source, reason))
            })
            .min_by_key(|&(_, reason)| reason)
            .map(|(source, reason)| (source, reason.reason()));
        let ambiguous = exact
            && (!conflicting_candidates.is_empty()
                || skipped_partner.is_some()
                || omitted_partner.is_some()
                || enrollment_conflicts.contains(left.as_str())
                || enrollment_conflicts.contains(right.as_str())
                || conflicting_ids.contains(left.as_str())
                || conflicting_ids.contains(right.as_str()));
        let strength = if ambiguous {
            TimelineCorrelationStrength::Ambiguous
        } else if exact {
            TimelineCorrelationStrength::Exact
        } else {
            TimelineCorrelationStrength::Candidate
        };
        let confidence = match strength {
            TimelineCorrelationStrength::Exact => TimelineCorrelationConfidence::High,
            TimelineCorrelationStrength::Candidate => TimelineCorrelationConfidence::Low,
            TimelineCorrelationStrength::Ambiguous => TimelineCorrelationConfidence::Unknown,
        };
        let mut evidence = Vec::new();
        for (index, endpoint) in [&left, &right].into_iter().enumerate() {
            let field = match fields {
                Some(pair) => key_label(&pair[index].kind),
                None => key_label(&key.kind),
            };
            evidence.push(TimelineCorrelationEvidence {
                origin_id: endpoint.clone(),
                field: field.to_string(),
                value: key.value.clone(),
            });
        }
        let candidate_bytes = if ambiguous {
            candidates
                .iter()
                .filter(|candidate| *candidate != &left)
                .fold(0usize, |total, candidate| {
                    total.saturating_add(candidate.len())
                })
        } else {
            0
        };
        let candidate_output_truncated = ambiguous && candidate_bytes > candidate_output_budget;
        if candidate_output_truncated {
            fanout_gaps.insert((
                CORRELATION_GAP_TRUNCATION_SOURCE.to_string(),
                CORRELATION_CANDIDATE_BUDGET_REASON.to_string(),
            ));
        }
        let candidate_ids: Vec<_> = if ambiguous && !candidate_output_truncated {
            candidate_output_budget = candidate_output_budget.saturating_sub(candidate_bytes);
            candidates
                .iter()
                .filter(|candidate| *candidate != &left)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let id = format!(
            "edge|{}|{}|{}|{}",
            key_part(&left),
            key_part(&right),
            key_label(&key.kind),
            key_part(&key.value)
        );
        // An omitted peer cannot be rediscovered from the retained rows on append.
        // Keep its scoped witness even if other notes consume the detail budget.
        let coverage_gap = if let Some((source, reason)) = omitted_partner {
            Some(TimelineCoverageGap {
                source: source.to_owned(),
                reason: reason.to_owned(),
            })
        } else if candidate_output_truncated {
            Some(TimelineCoverageGap {
                source: left.clone(),
                reason: CORRELATION_CANDIDATE_BUDGET_REASON.to_string(),
            })
        } else {
            [&left, &right]
                .iter()
                .find_map(|endpoint| {
                    by_id
                        .get(*endpoint)?
                        .coverage_gaps
                        .iter()
                        .find(|gap| {
                            key.kind == TimelineCorrelationKeyKind::EnrollmentId
                                || gap.reason != ENROLLMENT_CONFLICT_REASON
                        })
                        .cloned()
                })
                .or_else(|| {
                    skipped_partner.map(|(source, reason)| TimelineCoverageGap {
                        source: source.to_string(),
                        reason: reason.to_string(),
                    })
                })
                .or_else(|| {
                    ambiguous.then(|| TimelineCoverageGap {
                        source: left.clone(),
                        reason: format!(
                            "multiple exact identity candidates remain: {}",
                            candidate_ids.join(", ")
                        ),
                    })
                })
        };
        let other_omission = omitted_partner.and_then(|(source, _)| {
            let other = if source == left { &right } else { &left };
            let reason = origins_with_omitted_peers.get(other.as_str())?;
            Some(TimelineCoverageGap {
                source: other.clone(),
                reason: reason.reason().to_owned(),
            })
        });
        let coverage = coverage_gap
            .map(|gap| TimelineCorrelationCoverage::gap(gap, other_omission))
            .unwrap_or_else(TimelineCorrelationCoverage::covered);
        let evidence_bytes = evidence
            .iter()
            .map(|entry| {
                entry
                    .origin_id
                    .len()
                    .saturating_add(entry.field.len())
                    .saturating_add(entry.value.len())
            })
            .sum::<usize>();
        let coverage_bytes = coverage
            .gap
            .iter()
            .chain(coverage.other_omission.iter())
            .fold(0usize, |bytes, gap| {
                bytes
                    .saturating_add(gap.source.len())
                    .saturating_add(gap.reason.len())
            });
        let edge_payload_bytes = id
            .len()
            .saturating_add(left.len())
            .saturating_add(right.len())
            .saturating_add(key_label(&key.kind).len())
            .saturating_add(key.value.len())
            .saturating_add(
                candidate_ids
                    .iter()
                    .fold(0usize, |total, value| total.saturating_add(value.len())),
            )
            .saturating_add(evidence_bytes)
            .saturating_add(coverage_bytes)
            .saturating_add(512);
        let estimated_edge_bytes = edge_payload_bytes.saturating_mul(8);
        if estimated_edge_bytes > edge_output_budget {
            edge_output_truncated = true;
            fanout_gaps.insert((
                CORRELATION_GAP_TRUNCATION_SOURCE.to_string(),
                CORRELATION_EDGE_BUDGET_REASON.to_string(),
            ));
            continue;
        }
        edge_output_budget = edge_output_budget.saturating_sub(estimated_edge_bytes);
        edges.push(TimelineCorrelationEdge {
            id,
            from_id: left,
            to_id: Some(right),
            key,
            strength,
            confidence,
            candidate_ids,
            evidence,
            coverage,
        });
    }

    let mut gap_set = fanout_gaps;
    gap_set.extend(
        origins_with_omitted_peers
            .into_iter()
            .map(|(id, reason)| (id.to_string(), reason.reason().to_owned())),
    );
    if reused_record_key {
        let gap = event_record_reuse_gap();
        gap_set.insert((gap.source, gap.reason));
    }
    for observation in ordered {
        gap_set.extend(
            observation
                .coverage_gaps
                .iter()
                .cloned()
                .map(|gap| (gap.source, gap.reason)),
        );
        let has_specific_gap = observation
            .coverage_gaps
            .iter()
            .any(|gap| gap.source == observation.origin_id);
        if normalize_machine_identity(observation.machine.as_deref()).is_none() {
            gap_set.insert((
                observation.origin_id.clone(),
                "machine identity unavailable; exact correlation is restricted".to_string(),
            ));
        } else if observation.exact_keys.is_empty()
            && !observation.secondary_keys.is_empty()
            && !has_specific_gap
        {
            gap_set.insert((
                observation.origin_id.clone(),
                "only secondary identity was present; correlation remains low confidence"
                    .to_string(),
            ));
        }
    }
    let truncated = gap_set.len() > MAX_CORRELATION_GAPS;
    let retained_limit = if truncated {
        MAX_CORRELATION_GAPS.saturating_sub(1)
    } else {
        MAX_CORRELATION_GAPS
    };
    let omitted_count = gap_set.len().saturating_sub(retained_limit);
    // Preserve omission witnesses before reproducible detail when space runs out.
    let mut details =
        gap_set
            .iter()
            .filter(|(_, reason)| truncated && TimelineOmission::from_reason(reason).is_some())
            .chain(gap_set.iter().filter(|(_, reason)| {
                !truncated || TimelineOmission::from_reason(reason).is_none()
            }))
            .map(|(source, reason)| TimelineCoverageGap {
                source: source.clone(),
                reason: reason.clone(),
            });
    let mut gaps: Vec<_> = details.by_ref().take(retained_limit).collect();
    // An endpoint can lose all visible edges between two appends.
    let omission_witnesses = details
        .take_while(|gap| TimelineOmission::from_reason(&gap.reason).is_some())
        .take(MAX_TIMELINE_CORRELATION_ORIGINS)
        .collect();
    if truncated {
        let gap_label = if omitted_count == 1 { "gap" } else { "gaps" };
        gaps.push(TimelineCoverageGap {
            source: CORRELATION_GAP_TRUNCATION_SOURCE.to_string(),
            reason: format!(
                "coverage gap limit reached; {omitted_count} additional {gap_label} omitted"
            ),
        });
    }
    (edges, gaps, omission_witnesses)
}

/// Correlates all placed and unplaced origins in a timeline.
pub fn correlate_timeline(
    items: &[TimelineItem],
    unplaced: &[UnplacedItem],
) -> (Vec<TimelineCorrelationEdge>, Vec<TimelineCoverageGap>) {
    let rows = items
        .iter()
        .map(|item| (&item.origin, item.omission))
        .chain(unplaced.iter().map(|item| (&item.origin, item.omission)));
    let omissions = retained_omissions(rows.clone(), &[], &[]);
    let prior: Vec<_> = omissions.iter().collect();
    let (edges, gaps, _) = correlate_origins_with_prior_gaps(
        rows.map(|(origin, _)| origin),
        std::iter::empty(),
        &prior,
        timeline_rows(items, unplaced),
    );
    (edges, gaps)
}

/// Correlates a caller-selected set of timeline origins.
///
/// Native callers use this to project a very large timeline down to the origins that carry
/// meaningful cross-record identity before correlation materializes its owned observations.
/// Loaded timeline rows can reuse a native record number after source or machine normalization.
pub fn correlate_origins<'a>(
    origins: impl IntoIterator<Item = &'a TimelineOrigin>,
) -> (Vec<TimelineCorrelationEdge>, Vec<TimelineCoverageGap>) {
    correlate_origins_with_omissions(origins, std::iter::empty())
}

/// Prefer an original, then native evidence, a reuse warning and the lowest occurrence.
/// Compare only equivalent observations. Non-event origins have no priority.
pub fn event_copy_priority(origin: &TimelineOrigin) -> Option<impl Ord + '_> {
    let TimelineOrigin::Event {
        identity_conflicts,
        duplicate_of,
        stable_id,
        observation_digest,
        ..
    } = origin
    else {
        return None;
    };
    Some((
        duplicate_of.is_none(),
        observation_digest.is_some(),
        identity_conflicts
            .iter()
            .any(|name| name == REUSED_EVENT_RECORD_ID),
        std::cmp::Reverse((stable_id.len(), stable_id.as_str())),
    ))
}

/// Public evidence for validating an explicit `duplicateOf` link.
/// Equal keys alone cannot establish that two native events are copies.
pub fn event_copy_key(origin: &TimelineOrigin) -> Option<impl Eq + std::hash::Hash + '_> {
    let TimelineOrigin::Event {
        source,
        hidden_windows_case,
        machine,
        channel,
        record_id,
        record_id_text,
        ..
    } = origin
    else {
        return None;
    };
    let number = record_id_text
        .as_deref()
        .map(|value| value.trim_start_matches('0'))
        .filter(|value| !value.is_empty())
        .map_or(Ok(*record_id), |value| {
            value.parse::<u64>().map_err(|_| value)
        });
    Some((
        (source, hidden_windows_case),
        machine,
        channel,
        number,
        event_copy_evidence(origin)?,
    ))
}

// The reuse index has already normalized source, machine, channel and record number.
fn event_copy_evidence(origin: &TimelineOrigin) -> Option<impl Eq + std::hash::Hash + '_> {
    let TimelineOrigin::Event {
        stable_id,
        duplicate_of,
        ..
    } = origin
    else {
        return None;
    };
    Some((
        duplicate_of.as_ref().unwrap_or(stable_id),
        event_record_fields(origin)?,
    ))
}

/// Public fields that distinguish unprojected events within one record scope.
/// Navigation suffixes and copy links are independent of these fields.
pub fn event_record_fields(origin: &TimelineOrigin) -> Option<impl Eq + std::hash::Hash + '_> {
    let TimelineOrigin::Event {
        bundle,
        provider,
        provider_missing,
        event_id,
        event_id_missing,
        process_id,
        activity_id,
        related_activity_id,
        session_id,
        device_id,
        enrollment_id,
        user_id,
        process_start_time,
        identity_conflicts,
        compacted_identities,
        ..
    } = origin
    else {
        return None;
    };
    Some((
        (
            bundle,
            provider,
            provider_missing,
            event_id,
            event_id_missing,
            compacted_identities,
        ),
        (
            process_id,
            activity_id,
            related_activity_id,
            session_id,
            device_id,
            enrollment_id,
            user_id,
            process_start_time,
            // Reuse can be discovered by a later append. It disqualifies the
            // record number, but cannot make an explicit copy independent.
            identity_conflicts
                .iter()
                .filter(|name| *name != REUSED_EVENT_RECORD_ID)
                .collect::<std::collections::BTreeSet<_>>(),
        ),
    ))
}

// Native digests and explicit copies have already been deduplicated. One
// navigation ID can still represent more than one distinct observation.
fn conflicting_event_ids<'a>(
    origins: &[&'a TimelineOrigin],
    rows: impl IntoIterator<Item = (&'a TimelineOrigin, Option<&'a TimelineItem>)>,
    reused: &mut bool,
) -> HashSet<&'a str> {
    let mut first_by_id = HashMap::<&str, (&TimelineOrigin, bool, Option<&TimelineItem>)>::new();
    let mut selected_copies = HashMap::new();
    let mut conflicts = HashSet::new();
    for &origin in origins {
        let TimelineOrigin::Event {
            stable_id,
            duplicate_of,
            observation_digest,
            ..
        } = origin
        else {
            continue;
        };
        if is_transport_projected(origin) {
            continue;
        }
        let id = stable_id.as_str();
        if duplicate_of.is_some() {
            selected_copies.insert(event_copy_key(origin), id);
        }
        let native = observation_digest.is_some();
        if let Some((first, first_native, _)) = first_by_id.get(id) {
            // Equal public keys cannot establish a replay across the JSON boundary.
            if native || *first_native || event_copy_key(first) != event_copy_key(origin) {
                conflicts.insert(id);
            }
        } else {
            first_by_id.insert(id, (origin, native, None));
        }
    }
    // Copy selection changes correlation membership, never navigation ownership.
    for (origin, item) in rows {
        let TimelineOrigin::Event {
            stable_id,
            duplicate_of,
            record_id,
            record_id_text,
            observation_digest,
            ..
        } = origin
        else {
            continue;
        };
        if let Some(&(owner, _, _)) = first_by_id.get(stable_id.as_str()) {
            if !std::ptr::eq(owner, origin)
                && (event_copy_key(owner) != event_copy_key(origin)
                    || matches!(owner, TimelineOrigin::Event { observation_digest: Some(first), .. }
                        if observation_digest.as_ref().is_some_and(|other| first != other)))
            {
                conflicts.insert(stable_id.as_str());
            }
        }
        let Some(item) = item else { continue };
        if is_transport_projected(origin) {
            continue;
        }
        let id = if let Some(original) = duplicate_of {
            let key = event_copy_key(&item.origin);
            if let Some(&representative) = selected_copies.get(&key) {
                representative
            } else if first_by_id
                .get(original.as_str())
                .is_some_and(|(origin, _, _)| event_copy_key(origin) == key)
            {
                original.as_str()
            } else {
                continue;
            }
        } else {
            stable_id.as_str()
        };
        if let Some((_, _, first_placement)) = first_by_id.get_mut(id) {
            if item.conflicts_with_retained(first_placement) {
                conflicts.insert(id);
                *reused |=
                    *record_id != 0 || usable_record_text(record_id_text.as_deref()).is_some();
            }
        }
    }
    conflicts
}

/// Correlates retained origins while allowing omitted exact peers to disprove uniqueness.
pub fn correlate_origins_with_omissions<'a>(
    origins: impl IntoIterator<Item = &'a TimelineOrigin>,
    omitted_origins: impl IntoIterator<Item = &'a TimelineOrigin>,
) -> (Vec<TimelineCorrelationEdge>, Vec<TimelineCoverageGap>) {
    let origins: Vec<_> = origins.into_iter().collect();
    let (edges, gaps, _) = correlate_origins_with_prior_gaps(
        origins.iter().copied(),
        omitted_origins,
        &[],
        origins.iter().map(|&origin| (origin, None)),
    );
    (edges, gaps)
}

/// Returns edges, display gaps and undisplayed omission witnesses for the next append.
pub fn correlate_origins_with_prior_gaps<'a>(
    origins: impl IntoIterator<Item = &'a TimelineOrigin>,
    omitted_origins: impl IntoIterator<Item = &'a TimelineOrigin>,
    prior_gaps: &[&TimelineCoverageGap],
    rows: impl IntoIterator<Item = (&'a TimelineOrigin, Option<&'a TimelineItem>)>,
) -> (
    Vec<TimelineCorrelationEdge>,
    Vec<TimelineCoverageGap>,
    Vec<TimelineCoverageGap>,
) {
    let event = |origin: &'a TimelineOrigin| {
        let TimelineOrigin::Event {
            observation_digest,
            duplicate_of,
            ..
        } = origin
        else {
            return None;
        };
        Some((
            event_copy_key(origin)?,
            observation_digest.as_ref(),
            duplicate_of.is_some(),
        ))
    };

    // Index retained rows only. Native digests remain authoritative when both exist.
    #[derive(Default)]
    struct Retained<'a> {
        native_digest: Option<&'a [u8; 32]>,
        multiple_digests: bool,
        original: Option<&'a TimelineOrigin>,
        restored_original: bool,
        restored_copy_slot: Option<usize>,
        copy: bool,
    }
    let mut digests = HashMap::new();
    let mut reused_digests = HashSet::new();
    let mut reused_originals = HashSet::new();
    let mut retained = HashMap::<_, Retained>::new();
    let mut selected: Vec<&TimelineOrigin> = Vec::new();
    for origin in origins {
        if let Some((key, digest, is_copy)) = event(origin) {
            let group = retained.entry(key).or_default();
            if !is_copy {
                group.original = Some(origin);
            }
            if digest.is_some() {
                // A selected native original owns its copies. They cannot also
                // establish that an independent restored original is a replay.
                group.copy = is_copy && (group.native_digest.is_none() || group.copy);
            }
            if let TimelineOrigin::Event {
                stable_id,
                duplicate_of,
                identity_conflicts,
                ..
            } = origin
            {
                if identity_conflicts
                    .iter()
                    .any(|name| name == REUSED_EVENT_RECORD_ID)
                {
                    reused_originals.insert(duplicate_of.as_ref().unwrap_or(stable_id));
                    if let Some(digest) = digest {
                        reused_digests.insert(digest);
                    }
                }
            }
            let slot = if let Some(digest) = digest {
                group.multiple_digests |= group
                    .native_digest
                    .replace(digest)
                    .is_some_and(|previous| previous != digest);
                *digests.entry(digest).or_insert(selected.len())
            } else if is_copy {
                *group.restored_copy_slot.get_or_insert(selected.len())
            } else {
                group.restored_original = true;
                selected.len()
            };
            if let Some(&current) = selected.get(slot) {
                if event_copy_priority(origin) > event_copy_priority(current) {
                    selected[slot] = origin;
                }
                continue;
            }
        }
        selected.push(origin);
    }
    let mut records = EventRecordReuse::default();
    let mut origins = selected;
    origins.retain_mut(|origin| {
        let observation = *origin;
        let Some((key, digest, is_copy)) = event(observation) else {
            return true;
        };
        let Some(group) = retained.get_mut(&key) else {
            return true;
        };
        if digest.is_some() {
            // Only an unambiguous native copy can stand in for a restored original.
            if is_copy && !group.multiple_digests {
                if let Some(original) = group.original {
                    *origin = original;
                }
            }
        } else {
            if group.copy || (is_copy && group.original.is_some()) {
                return false;
            }
            group.copy |= is_copy;
        }
        // Keep the native digest even when navigation uses the restored original.
        records.observe(observation, true);
        true
    });
    let is_omitted_peer = |origin: &'a TimelineOrigin| {
        let Some((key, digest, is_copy)) = event(origin) else {
            return false;
        };
        if digest.is_some_and(|digest| digests.contains_key(digest)) {
            return false;
        }
        let Some(group) = retained.get(&key) else {
            return true;
        };
        if digest.is_some() && group.native_digest.is_some() {
            return true;
        }
        !is_copy && !group.copy && (digest.is_some() || !group.restored_original)
    };
    let omitted_origins = omitted_origins
        .into_iter()
        .map(|origin| (origin, is_omitted_peer(origin)));
    records.found |= !reused_originals.is_empty();
    let conflicting_ids = conflicting_event_ids(&origins, rows, &mut records.found);
    let (observations, compacted): (Vec<_>, Vec<_>) = origins
        .iter()
        .copied()
        .filter(|origin| !is_transport_projected(origin))
        .map(|origin| {
            let mut observation = observation_from_origin(origin);
            if matches!(origin, TimelineOrigin::Event { observation_digest, stable_id, duplicate_of, .. }
                if reused_originals.contains(duplicate_of.as_ref().unwrap_or(stable_id))
                    || observation_digest.as_ref().is_some_and(|digest| reused_digests.contains(digest)))
            {
                observation.exact_keys.retain(|key| {
                    key.kind != TimelineCorrelationKeyKind::ProviderChannelEventRecord
                });
            }
            let fields = match origin {
                TimelineOrigin::Event {compacted_identities, ..} => *compacted_identities,
                _ => CompactedIdentities::default(),
            };
            (observation, fields)
        })
        .unzip();
    let projected = origins
        .into_iter()
        .filter(|origin| is_transport_projected(origin))
        .map(|origin| (origin, true));
    correlate_observations_inner(
        &observations,
        true,
        records,
        &conflicting_ids,
        &compacted,
        projected.chain(omitted_origins),
        prior_gaps,
    )
}

/// Validates the collector's generated bundle-directory identifier.
fn is_collector_bundle_id(segment: &str) -> bool {
    const PREFIX: &str = "CMTRACE-";
    const NONCE_LENGTH: usize = 32;

    let Some(prefix) = segment.get(..PREFIX.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(PREFIX) {
        return false;
    }
    let mut parts = segment[PREFIX.len()..].splitn(3, '-');
    let (Some(date), Some(time), Some(host_and_nonce)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some((hostname, nonce)) = host_and_nonce.rsplit_once('-') else {
        return false;
    };
    let valid_date = date.len() == 8 && date.bytes().all(|byte| byte.is_ascii_digit()) && {
        let year = date[..4].parse::<i16>().expect("validated year digits");
        let month = date[4..6].parse::<i8>().expect("validated month digits");
        let day = date[6..8].parse::<i8>().expect("validated day digits");
        year >= 1 && jiff::civil::Date::new(year, month, day).is_ok()
    };
    let valid_time = time.len() == 6 && time.bytes().all(|byte| byte.is_ascii_digit()) && {
        let hour = time[..2].parse::<i8>().expect("validated hour digits");
        let minute = time[2..4].parse::<i8>().expect("validated minute digits");
        let second = time[4..6].parse::<i8>().expect("validated second digits");
        jiff::civil::Time::new(hour, minute, second, 0).is_ok()
    };
    valid_date
        && valid_time
        && !hostname.is_empty()
        && nonce.len() == NONCE_LENGTH
        && nonce.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Returns the bundle identifier from the collector's bundle-id/evidence directory layout.
pub fn bundle_from_source(source: &str) -> Option<String> {
    let segments = source
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    segments.windows(2).find_map(|pair| {
        let [bundle_id, evidence] = pair else {
            return None;
        };
        (evidence.eq_ignore_ascii_case("evidence") && is_collector_bundle_id(bundle_id))
            .then(|| (*bundle_id).to_string())
    })
}

/// Converts a parsed log entry, or reports why it cannot be placed.
pub fn from_log_entry(entry: &LogEntry) -> Result<TimelineItem, Box<UnplacedItem>> {
    let file = entry.file_path.clone();
    let source = entry.source_file.clone().unwrap_or_else(|| file.clone());
    let bundle = bundle_from_source(&source).or_else(|| bundle_from_source(&file));
    let origin = TimelineOrigin::Log {
        file,
        component: entry.component.clone(),
        line: entry.line_number,
        bundle,
        // LogEntry::host_name is DHCP client payload, not the machine that emitted the log.
        machine: None,
        record_id: entry.id,
        source,
    };

    match entry.timestamp {
        Some(timestamp_ms) => Ok(TimelineItem {
            timestamp_ms,
            severity: TimelineSeverity::from_log(entry.severity),
            message: entry.message.clone(),
            message_projected: false,
            omission: None,
            origin,
            log_input: None,
        }),
        None => Err(Box::new(UnplacedItem::missing_timestamp(
            origin,
            &entry.message,
        ))),
    }
}

const MAX_UNPLACED_PREVIEW_BYTES: usize = 512 * 1024;

fn retain_unplaced_preview(row: &mut UnplacedItem, remaining: &mut usize) {
    if row.message_projected {
        return;
    }
    if let Some(left) = remaining.checked_sub(row.message.len()) {
        *remaining = left;
    } else {
        row.message = "Message omitted by the preview limit".to_owned();
        row.message_projected = true;
    }
}

/// Appends parsed log entries without losing existing placed or unplaced records.
pub fn append(timeline: &mut UnifiedTimeline, entries: &[LogEntry]) {
    timeline.clear_invalid_input_positions();
    let first_entry = timeline.input_entry_count;
    timeline.input_entry_count += entries.len();
    let mut placed = std::mem::take(&mut timeline.items);
    let mut unplaced = std::mem::take(&mut timeline.unplaced);
    let mut remaining = MAX_UNPLACED_PREVIEW_BYTES;
    for row in &mut unplaced {
        retain_unplaced_preview(row, &mut remaining);
    }
    for (index, entry) in entries.iter().enumerate() {
        let log_input = Some(LogInput::Entry {
            ordinal: first_entry + index,
        });
        match from_log_entry(entry) {
            Ok(mut item) => {
                item.log_input = log_input;
                placed.push(item);
            }
            Err(mut row) => {
                row.log_input = log_input;
                retain_unplaced_preview(&mut row, &mut remaining);
                unplaced.push(*row);
            }
        }
    }
    // Standalone logs do not change native record ordinals, correlations or coverage.
    let sorted = merge_ordered(
        placed,
        unplaced,
        timeline.input_record_count,
        timeline.input_entry_count,
        timeline.preserve_log_order,
    );
    timeline.items = sorted.items;
    timeline.unplaced = sorted.unplaced;
}
fn key_part(value: &str) -> String {
    format!("{}:{value}", value.len())
}

fn write_key_part(output: &mut impl std::fmt::Write, value: &str) -> std::fmt::Result {
    write!(output, "{}:", value.len())?;
    output.write_str(value)
}

fn write_optional_text_key(
    output: &mut impl std::fmt::Write,
    value: Option<&str>,
) -> std::fmt::Result {
    match value {
        Some(value) => write_key_part(output, value),
        None => output.write_str("none"),
    }
}

fn write_optional_number_key<T: std::fmt::Display>(
    output: &mut impl std::fmt::Write,
    value: Option<T>,
) -> std::fmt::Result {
    match value {
        Some(number) => write!(output, "some:{number}"),
        None => output.write_str("none"),
    }
}

fn write_origin_sort_key(
    output: &mut impl std::fmt::Write,
    origin: &TimelineOrigin,
) -> std::fmt::Result {
    match origin {
        TimelineOrigin::Log {
            source,
            file,
            line,
            component,
            machine,
            bundle,
            record_id,
        } => {
            output.write_str("log|")?;
            write_key_part(output, source)?;
            output.write_char('|')?;
            write_key_part(output, file)?;
            write!(output, "|{line:010}|{record_id:020}|")?;
            write_optional_text_key(output, component.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, machine.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, bundle.as_deref())
        }
        TimelineOrigin::Event {
            stable_id,
            source,
            machine,
            bundle,
            channel,
            provider,
            process_id,
            activity_id,
            related_activity_id,
            session_id,
            device_id,
            enrollment_id,
            user_id,
            process_start_time,
            identity_conflicts,
            event_id,
            record_id,
            record_id_text,
            ..
        } => {
            output.write_str("event|")?;
            write_key_part(output, event_origin_order_id(stable_id, identity_conflicts))?;
            output.write_char('|')?;
            write_key_part(output, source)?;
            output.write_char('|')?;
            write_optional_text_key(output, machine.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, bundle.as_deref())?;
            output.write_char('|')?;
            write_key_part(output, channel)?;
            output.write_char('|')?;
            write_key_part(output, provider)?;
            output.write_char('|')?;
            write_optional_number_key(output, *process_id)?;
            output.write_char('|')?;
            write_optional_text_key(output, activity_id.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, related_activity_id.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, session_id.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, device_id.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, user_id.as_deref())?;
            output.write_char('|')?;
            write_optional_text_key(output, process_start_time.as_deref())?;
            output.write_char('|')?;
            for (index, conflict) in identity_conflicts.iter().enumerate() {
                if index > 0 {
                    output.write_char(',')?;
                }
                write_key_part(output, conflict)?;
            }
            write!(output, "|{event_id:010}|{record_id:020}|")?;
            write_optional_text_key(output, record_id_text.as_deref())?;
            if let Some(id) = enrollment_id {
                output.write_char('|')?;
                write_key_part(output, id)?;
            }
            Ok(())
        }
    }
}

/// Returns the canonical textual provenance key used by serialized identities and tests.
pub fn origin_sort_key(origin: &TimelineOrigin) -> String {
    let mut output = String::new();
    write_origin_sort_key(&mut output, origin).expect("string writer is infallible");
    output
}

fn decimal_bytes_with_terminator(mut value: u128, terminator: u8, output: &mut [u8; 40]) -> &[u8] {
    let mut index = output.len() - 1;
    output[index] = terminator;
    loop {
        index -= 1;
        output[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            return &output[index..];
        }
    }
}

fn compare_decimal_text(left: u128, right: u128, terminator: u8) -> Ordering {
    let mut left_buffer = [0u8; 40];
    let mut right_buffer = [0u8; 40];
    decimal_bytes_with_terminator(left, terminator, &mut left_buffer).cmp(
        decimal_bytes_with_terminator(right, terminator, &mut right_buffer),
    )
}

fn compare_key_part(left: &str, right: &str) -> Ordering {
    compare_decimal_text(left.len() as u128, right.len() as u128, b':')
        .then_with(|| left.cmp(right))
}

fn compare_optional_text(left: Option<&str>, right: Option<&str>) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => compare_key_part(left, right),
        // Textual Some keys begin with a decimal length; `none` begins with `n`.
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn compare_optional_number(left: Option<u32>, right: Option<u32>) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => compare_decimal_text(left.into(), right.into(), b'|'),
        // The canonical strings are `none` and `some:<number>`.
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn compare_conflicts(left: &[String], right: &[String]) -> Ordering {
    for (left, right) in left.iter().zip(right) {
        let ordering = compare_key_part(left, right);
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    right.len().cmp(&left.len())
}

/// Compares provenance in exactly the same order as [`origin_sort_key`] without allocating.
///
/// Large same-timestamp selections exercise this comparator O(n log n), so it deliberately uses
/// only borrowed fields and fixed stack buffers.
pub fn origin_sort_cmp(left: &TimelineOrigin, right: &TimelineOrigin) -> Ordering {
    match (left, right) {
        (
            TimelineOrigin::Log {
                source: left_source,
                file: left_file,
                line: left_line,
                component: left_component,
                machine: left_machine,
                bundle: left_bundle,
                record_id: left_record_id,
            },
            TimelineOrigin::Log {
                source: right_source,
                file: right_file,
                line: right_line,
                component: right_component,
                machine: right_machine,
                bundle: right_bundle,
                record_id: right_record_id,
            },
        ) => compare_key_part(left_source, right_source)
            .then_with(|| compare_key_part(left_file, right_file))
            .then_with(|| left_line.cmp(right_line))
            .then_with(|| left_record_id.cmp(right_record_id))
            .then_with(|| {
                compare_optional_text(left_component.as_deref(), right_component.as_deref())
            })
            .then_with(|| compare_optional_text(left_machine.as_deref(), right_machine.as_deref()))
            .then_with(|| compare_optional_text(left_bundle.as_deref(), right_bundle.as_deref())),
        (
            TimelineOrigin::Event {
                stable_id: left_stable_id,
                source: left_source,
                machine: left_machine,
                bundle: left_bundle,
                channel: left_channel,
                provider: left_provider,
                process_id: left_process_id,
                activity_id: left_activity_id,
                related_activity_id: left_related_activity_id,
                session_id: left_session_id,
                device_id: left_device_id,
                enrollment_id: left_enrollment_id,
                user_id: left_user_id,
                process_start_time: left_process_start_time,
                identity_conflicts: left_identity_conflicts,
                event_id: left_event_id,
                record_id: left_record_id,
                record_id_text: left_record_id_text,
                ..
            },
            TimelineOrigin::Event {
                stable_id: right_stable_id,
                source: right_source,
                machine: right_machine,
                bundle: right_bundle,
                channel: right_channel,
                provider: right_provider,
                process_id: right_process_id,
                activity_id: right_activity_id,
                related_activity_id: right_related_activity_id,
                session_id: right_session_id,
                device_id: right_device_id,
                enrollment_id: right_enrollment_id,
                user_id: right_user_id,
                process_start_time: right_process_start_time,
                identity_conflicts: right_identity_conflicts,
                event_id: right_event_id,
                record_id: right_record_id,
                record_id_text: right_record_id_text,
                ..
            },
        ) => compare_key_part(
            event_origin_order_id(left_stable_id, left_identity_conflicts),
            event_origin_order_id(right_stable_id, right_identity_conflicts),
        )
        .then_with(|| compare_key_part(left_source, right_source))
        .then_with(|| compare_optional_text(left_machine.as_deref(), right_machine.as_deref()))
        .then_with(|| compare_optional_text(left_bundle.as_deref(), right_bundle.as_deref()))
        .then_with(|| compare_key_part(left_channel, right_channel))
        .then_with(|| compare_key_part(left_provider, right_provider))
        .then_with(|| compare_optional_number(*left_process_id, *right_process_id))
        .then_with(|| {
            compare_optional_text(left_activity_id.as_deref(), right_activity_id.as_deref())
        })
        .then_with(|| {
            compare_optional_text(
                left_related_activity_id.as_deref(),
                right_related_activity_id.as_deref(),
            )
        })
        .then_with(|| {
            compare_optional_text(left_session_id.as_deref(), right_session_id.as_deref())
        })
        .then_with(|| compare_optional_text(left_device_id.as_deref(), right_device_id.as_deref()))
        .then_with(|| compare_optional_text(left_user_id.as_deref(), right_user_id.as_deref()))
        .then_with(|| {
            compare_optional_text(
                left_process_start_time.as_deref(),
                right_process_start_time.as_deref(),
            )
        })
        .then_with(|| compare_conflicts(left_identity_conflicts, right_identity_conflicts))
        .then_with(|| left_event_id.cmp(right_event_id))
        .then_with(|| left_record_id.cmp(right_record_id))
        .then_with(|| {
            compare_optional_text(
                left_record_id_text.as_deref(),
                right_record_id_text.as_deref(),
            )
        })
        .then_with(|| match (left_enrollment_id, right_enrollment_id) {
            (Some(left), Some(right)) => compare_key_part(left, right),
            _ => left_enrollment_id
                .is_some()
                .cmp(&right_enrollment_id.is_some()),
        }),
        (TimelineOrigin::Event { .. }, TimelineOrigin::Log { .. }) => Ordering::Less,
        (TimelineOrigin::Log { .. }, TimelineOrigin::Event { .. }) => Ordering::Greater,
    }
}

/// Merges already-converted items into one chronological timeline.
///
/// Equal timestamps use deterministic source and row identity ordering. Unplaced rows are
/// sorted by origin after the parser allocates 512 KiB to message previews in input order.
/// Placeholders consume none of that budget. A message that does not fit leaves the remaining
/// bytes available for later messages. On append, existing rows use the budget first.
/// Input counts include all submitted records and standalone entries, even filtered rows.
pub fn merge(
    placed: impl IntoIterator<Item = TimelineItem>,
    unplaced: impl IntoIterator<Item = UnplacedItem>,
    input_record_count: usize,
    input_entry_count: usize,
) -> UnifiedTimeline {
    let mut remaining = MAX_UNPLACED_PREVIEW_BYTES;
    let unplaced = unplaced
        .into_iter()
        .map(|mut row| {
            retain_unplaced_preview(&mut row, &mut remaining);
            row
        })
        .collect();
    merge_ordered(
        placed.into_iter().collect(),
        unplaced,
        input_record_count,
        input_entry_count,
        false,
    )
}

/// Orders rows whose caller has already applied its preview budget.
/// Both input counts include filtered rows, as in [`merge`].
pub fn merge_projected(
    items: Vec<TimelineItem>,
    unplaced: Vec<UnplacedItem>,
    input_record_count: usize,
    input_entry_count: usize,
) -> UnifiedTimeline {
    merge_ordered(items, unplaced, input_record_count, input_entry_count, true)
}

fn merge_ordered(
    items: Vec<TimelineItem>,
    unplaced: Vec<UnplacedItem>,
    input_record_count: usize,
    input_entry_count: usize,
    preserve_log_order: bool,
) -> UnifiedTimeline {
    // Preview loss can change reuse and overlap markers. Compare the same base ID
    // regardless of those markers, and let stable sorting retain restored ties.
    fn projected_cmp(left: &TimelineOrigin, right: &TimelineOrigin) -> Ordering {
        match (left, right) {
            (
                TimelineOrigin::Event {
                    stable_id: left_id,
                    observation_digest: left_digest,
                    ..
                },
                TimelineOrigin::Event {
                    stable_id: right_id,
                    observation_digest: right_digest,
                    ..
                },
            ) => compare_key_part(
                event_origin_base_id(left_id),
                event_origin_base_id(right_id),
            )
            .then_with(|| left_digest.cmp(right_digest)),
            _ => origin_sort_cmp(left, right),
        }
    }

    fn text_tie(item: &TimelineItem) -> Option<(&str, TimelineSeverity)> {
        match &item.origin {
            TimelineOrigin::Log { .. }
            | TimelineOrigin::Event {
                input_ordinal: None,
                observation_digest: None,
                ..
            } => Some((&item.message, item.severity)),
            _ => None,
        }
    }

    let mut timeline = UnifiedTimeline {
        input_record_count,
        input_entry_count,
        preserve_log_order,
        items,
        unplaced,
        ..UnifiedTimeline::default()
    };
    timeline.clear_invalid_input_positions();
    timeline.items.sort_by(|left, right| {
        left.timestamp_ms
            .cmp(&right.timestamp_ms)
            .then_with(|| projected_cmp(&left.origin, &right.origin))
            .then_with(|| {
                if preserve_log_order && matches!(left.origin, TimelineOrigin::Log { .. }) {
                    Ordering::Equal
                } else {
                    text_tie(left).cmp(&text_tie(right))
                }
            })
    });
    timeline
        .unplaced
        .sort_by(|left, right| projected_cmp(&left.origin, &right.origin));
    timeline
}

/// Converts and merges a slice of log entries, collecting the ones that cannot be placed.
pub fn from_log_entries(entries: &[LogEntry]) -> UnifiedTimeline {
    let mut timeline = UnifiedTimeline::default();
    append(&mut timeline, entries);
    timeline
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log_entry(timestamp: Option<i64>, message: &str, severity: Severity) -> LogEntry {
        LogEntry {
            id: 0,
            line_number: 7,
            message: message.to_string(),
            component: Some("IME".to_string()),
            timestamp,
            severity,
            file_path: "C:/logs/IntuneManagementExtension.log".to_string(),
            ..LogEntry::default()
        }
    }

    fn event(timestamp_ms: i64, message: &str, severity: TimelineSeverity) -> TimelineItem {
        TimelineItem {
            timestamp_ms,
            severity,
            message: message.to_string(),
            message_projected: false,
            omission: None,
            log_input: None,
            origin: TimelineOrigin::Event {
                stable_id: "Live/Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin#1"
                    .to_string(),
                source: "Live".to_string(),
                hidden_windows_case: false,
                machine: Some("TESTHOST".to_string()),
                bundle: None,
                channel: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin"
                    .to_string(),
                provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider"
                    .to_string(),
                provider_missing: false,
                process_id: None,
                activity_id: None,
                related_activity_id: None,
                session_id: None,
                device_id: None,
                enrollment_id: None,
                user_id: None,
                process_start_time: None,
                identity_conflicts: Vec::new(),
                event_id: 76,
                event_id_missing: false,
                record_id: 1,
                record_id_text: Some("1".to_string()),
                compacted_identities: CompactedIdentities::default(),
                observation_digest: None,
                input_ordinal: None,
                duplicate_of: None,
            },
        }
    }

    #[test]
    fn missing_event_id_cannot_supply_an_exact_record_key() {
        for missing in [false, true] {
            let mut origin = event(1_000, "same", TimelineSeverity::Info).origin;
            let TimelineOrigin::Event {
                event_id,
                event_id_missing,
                ..
            } = &mut origin
            else {
                panic!("expected event");
            };
            *event_id = 0;
            *event_id_missing = missing;
            let observation = observation_from_origin(&origin);
            assert_eq!(
                observation.exact_keys.iter().any(|key| {
                    key.kind == TimelineCorrelationKeyKind::ProviderChannelEventRecord
                }),
                !missing
            );
        }
    }

    #[test]
    fn events_and_log_lines_interleave_by_time() {
        // The whole point: the event says enrollment failed, the log line before it says why.
        let logs = [
            log_entry(Some(1_000), "Checking enrollment", Severity::Info),
            log_entry(Some(3_000), "Token request rejected", Severity::Error),
        ];
        let timeline = merge(
            logs.iter()
                .filter_map(|entry| from_log_entry(entry).ok())
                .chain([event(2_000, "MDM enroll failed", TimelineSeverity::Error)]),
            [],
            1,
            logs.len(),
        );

        let messages: Vec<&str> = timeline.items.iter().map(|i| i.message.as_str()).collect();
        assert_eq!(
            messages,
            vec![
                "Checking enrollment",
                "MDM enroll failed",
                "Token request rejected"
            ]
        );
    }

    #[test]
    fn an_entry_without_a_timestamp_is_reported_rather_than_placed() {
        let entries = [
            log_entry(Some(1_000), "placed", Severity::Info),
            log_entry(None, "continuation line", Severity::Info),
        ];
        let timeline = from_log_entries(&entries);

        assert_eq!(timeline.items.len(), 1);
        assert_eq!(timeline.unplaced.len(), 1);
        assert_eq!(
            timeline.unplaced[0].reason,
            UnplacedReason::MissingTimestamp
        );
        assert!(!timeline.is_complete());
    }

    #[test]
    fn an_unplaced_item_still_says_where_it_came_from() {
        let timeline = from_log_entries(&[log_entry(None, "orphan", Severity::Error)]);
        match &timeline.unplaced[0].origin {
            TimelineOrigin::Log {
                file,
                line,
                component,
                ..
            } => {
                assert!(file.ends_with("IntuneManagementExtension.log"));
                assert_eq!(*line, 7);
                assert_eq!(component.as_deref(), Some("IME"));
            }
            other => panic!("expected a log origin, got {other:?}"),
        }
    }

    #[test]
    fn items_sharing_a_timestamp_use_canonical_row_order() {
        // Equal timestamps cannot be ordered by time, so the complete row key must govern both
        // one-shot builds and append reconciliation.
        let timeline = merge(
            [
                event(5_000, "third supplied", TimelineSeverity::Error),
                event(5_000, "first supplied", TimelineSeverity::Verbose),
                event(5_000, "second supplied", TimelineSeverity::Critical),
            ],
            [],
            3,
            0,
        );
        let messages: Vec<&str> = timeline.items.iter().map(|i| i.message.as_str()).collect();
        assert_eq!(
            messages,
            vec!["first supplied", "second supplied", "third supplied"]
        );
    }

    #[test]
    fn negative_timestamps_sort_before_the_epoch_rather_than_wrapping() {
        let timeline = merge(
            [
                event(10, "after", TimelineSeverity::Info),
                event(-10, "before", TimelineSeverity::Info),
            ],
            [],
            2,
            0,
        );
        assert_eq!(timeline.items[0].message, "before");
    }

    #[test]
    fn the_span_covers_first_to_last() {
        let timeline = merge(
            [
                event(3_000, "c", TimelineSeverity::Info),
                event(1_000, "a", TimelineSeverity::Info),
            ],
            [],
            2,
            0,
        );
        assert_eq!(timeline.span_ms(), Some((1_000, 3_000)));
    }

    #[test]
    fn an_empty_timeline_has_no_span_rather_than_a_zero_one() {
        let timeline = UnifiedTimeline::default();
        assert_eq!(timeline.span_ms(), None);
        assert!(timeline.is_complete());
    }

    #[test]
    fn log_success_is_informational_not_a_rank_of_its_own() {
        // A separate rank would sort Success away from the events it sits between.
        assert_eq!(
            TimelineSeverity::from_log(Severity::Success),
            TimelineSeverity::Info
        );
        assert_eq!(
            TimelineSeverity::from_log(Severity::Error),
            TimelineSeverity::Error
        );
    }

    #[test]
    fn event_level_zero_is_informational_not_critical() {
        // Level 0 means "not set". Ranking it critical would flood a severity filter.
        assert_eq!(
            TimelineSeverity::from_event_level(0),
            TimelineSeverity::Info
        );
        assert_eq!(
            TimelineSeverity::from_event_level(1),
            TimelineSeverity::Critical
        );
        assert_eq!(
            TimelineSeverity::from_event_level(5),
            TimelineSeverity::Verbose
        );
        // An undeclared level must not panic or invent a rank.
        assert_eq!(
            TimelineSeverity::from_event_level(9),
            TimelineSeverity::Info
        );
    }

    #[test]
    fn severity_orders_from_verbose_to_critical() {
        assert!(TimelineSeverity::Verbose < TimelineSeverity::Info);
        assert!(TimelineSeverity::Error < TimelineSeverity::Critical);
    }

    #[test]
    fn a_log_entry_falls_back_to_its_file_path_when_no_source_file_is_recorded() {
        let timeline = from_log_entries(&[log_entry(Some(1), "x", Severity::Info)]);
        match &timeline.items[0].origin {
            TimelineOrigin::Log { file, .. } => assert!(file.contains("IntuneManagementExtension")),
            other => panic!("expected a log origin, got {other:?}"),
        }
    }

    #[test]
    fn an_event_origin_preserves_all_cross_source_provenance() {
        let origin = TimelineOrigin::Event {
            stable_id: "capture.evtx/Application#42".into(),
            source: "capture.evtx".into(),
            hidden_windows_case: false,
            machine: Some("HOST-A".into()),
            bundle: Some("bundle-123".into()),
            channel: "Application".into(),
            provider: "ESENT".into(),
            provider_missing: false,
            process_id: Some(4321),
            activity_id: Some("{activity}".into()),
            related_activity_id: None,
            session_id: None,
            device_id: None,
            enrollment_id: None,
            user_id: None,
            process_start_time: None,
            identity_conflicts: Vec::new(),
            event_id: 326,
            event_id_missing: false,
            record_id: 42,
            record_id_text: Some("42".into()),
            compacted_identities: CompactedIdentities::default(),
            observation_digest: None,
            input_ordinal: None,
            duplicate_of: None,
        };
        let json = serde_json::to_value(&origin).expect("serializes");

        assert_eq!(json["kind"], "event");
        assert_eq!(json["source"], "capture.evtx");
        assert_eq!(json["machine"], "HOST-A");
        assert_eq!(json["bundle"], "bundle-123");
        assert_eq!(json["channel"], "Application");
        assert_eq!(json["provider"], "ESENT");
        assert_eq!(json["processId"], 4321);
        assert_eq!(json["activityId"], "{activity}");
        assert_eq!(json["eventId"], 326);
        assert_eq!(json["stableId"], "capture.evtx/Application#42");
        assert_eq!(json["recordId"], 42);
    }

    #[test]
    fn appending_records_reconciles_into_the_same_deterministic_order() {
        let mut timeline = merge([event(3_000, "last", TimelineSeverity::Info)], [], 1, 0);
        append(
            &mut timeline,
            &[log_entry(Some(1_000), "first", Severity::Info)],
        );

        let messages: Vec<&str> = timeline
            .items
            .iter()
            .map(|item| item.message.as_str())
            .collect();
        assert_eq!(messages, vec!["first", "last"]);
        assert!(timeline.is_complete());
    }

    #[test]
    fn equal_timestamps_order_cross_source_identity_not_input_history() {
        let log = from_log_entries(&[log_entry(Some(5_000), "text", Severity::Info)])
            .items
            .pop()
            .expect("log item");
        let event_item = event(5_000, "event", TimelineSeverity::Info);
        let one = merge([log.clone(), event_item.clone()], [], 1, 1);
        let two = merge([event_item, log], [], 1, 1);
        let messages_one: Vec<_> = one.items.iter().map(|item| item.message.as_str()).collect();
        let messages_two: Vec<_> = two.items.iter().map(|item| item.message.as_str()).collect();
        assert_eq!(messages_one, messages_two);
        assert_eq!(messages_one, vec!["event", "text"]);
    }

    #[test]
    fn append_keeps_missing_timestamps_visible_and_counts_them() {
        let mut timeline = merge([event(1_000, "placed", TimelineSeverity::Info)], [], 1, 0);
        append(
            &mut timeline,
            &[log_entry(None, "unplaced", Severity::Info)],
        );

        assert_eq!(timeline.items.len(), 1);
        assert_eq!(timeline.unplaced.len(), 1);
        assert_eq!(
            timeline.unplaced[0].reason,
            UnplacedReason::MissingTimestamp
        );
        assert!(!timeline.is_complete());
    }

    #[test]
    fn equal_timestamps_use_canonical_order_for_live_reconciliation() {
        let mut timeline = UnifiedTimeline::default();
        append(
            &mut timeline,
            &[log_entry(Some(5_000), "second", Severity::Info)],
        );
        append(
            &mut timeline,
            &[log_entry(Some(5_000), "first", Severity::Info)],
        );

        let messages: Vec<&str> = timeline
            .items
            .iter()
            .map(|item| item.message.as_str())
            .collect();
        assert_eq!(messages, vec!["first", "second"]);
    }

    #[test]
    fn log_origin_does_not_treat_dhcp_client_name_as_machine_provenance() {
        let mut entry = log_entry(Some(1_000), "line", Severity::Info);
        entry.id = 99;
        entry.host_name = Some("LEASED-CLIENT".into());
        entry.source_file = Some(
            "/ProgramData/CmtraceOpen/Evidence/CMTRACE-20260822-120000-HOST-0123456789abcdef0123456789abcdef/evidence/dhcp.log"
                .into(),
        );
        let timeline = from_log_entries(&[entry]);

        match &timeline.items[0].origin {
            TimelineOrigin::Log {
                source,
                machine,
                bundle,
                record_id,
                ..
            } => {
                assert_eq!(
                    source,
                    "/ProgramData/CmtraceOpen/Evidence/CMTRACE-20260822-120000-HOST-0123456789abcdef0123456789abcdef/evidence/dhcp.log"
                );
                assert_eq!(machine, &None);
                assert_eq!(
                    bundle.as_deref(),
                    Some("CMTRACE-20260822-120000-HOST-0123456789abcdef0123456789abcdef")
                );
                assert_eq!(*record_id, 99);
            }
            other => panic!("expected a log origin, got {other:?}"),
        }
    }

    #[test]
    fn log_origin_keeps_physical_file_separate_from_parser_source_token() {
        let mut entry = log_entry(Some(1_000), "line", Severity::Info);
        entry.source_file = Some("store.cs:1".into());
        entry.file_path = r"C:\ProgramData\CmtraceOpen\Evidence\CMTRACE-20260822-120000-HOST-abcdef0123456789abcdef0123456789\evidence\ccm.log".into();
        let timeline = from_log_entries(&[entry]);

        match &timeline.items[0].origin {
            TimelineOrigin::Log {
                file,
                source,
                bundle,
                ..
            } => {
                assert_eq!(
                    file,
                    r"C:\ProgramData\CmtraceOpen\Evidence\CMTRACE-20260822-120000-HOST-abcdef0123456789abcdef0123456789\evidence\ccm.log"
                );
                assert_eq!(source, "store.cs:1");
                assert_eq!(
                    bundle.as_deref(),
                    Some("CMTRACE-20260822-120000-HOST-abcdef0123456789abcdef0123456789")
                );
            }
            other => panic!("expected a log origin, got {other:?}"),
        }
    }

    #[test]
    fn bundle_provenance_rejects_paths_that_are_not_collector_output() {
        assert_eq!(
            bundle_from_source("/captures/arbitrary/bundle/evidence/event.evtx"),
            None
        );
        assert_eq!(
            bundle_from_source(
                "/captures/CMTRACE-20260822-120000-HOST-not-a-uuid/evidence/event.evtx"
            ),
            None
        );
        assert_eq!(
            bundle_from_source(
                "/captures/CMTRACE-20261340-120000-HOST-0123456789abcdef0123456789abcdef/evidence/event.evtx"
            ),
            None
        );
        assert_eq!(
            bundle_from_source(
                "/captures/CMTRACE-20260822-250061-HOST-0123456789abcdef0123456789abcdef/evidence/event.evtx"
            ),
            None
        );
        assert_eq!(
            bundle_from_source(
                "/captures/CMTRACE-00000101-120000-HOST-0123456789abcdef0123456789abcdef/evidence/event.evtx"
            ),
            None
        );
        assert_eq!(
            bundle_from_source(
                "/captures/CMTRACE-20260822-235960-HOST-0123456789abcdef0123456789abcdef/evidence/event.evtx"
            ),
            None
        );
    }

    #[test]
    fn non_ccm_log_origin_uses_physical_file_when_no_source_token_exists() {
        let mut entry = log_entry(Some(1_000), "panther line", Severity::Info);
        entry.source_file = None;
        entry.file_path = "/logs/setupact.log".into();
        let timeline = from_log_entries(&[entry]);

        match &timeline.items[0].origin {
            TimelineOrigin::Log {
                file,
                source,
                bundle,
                ..
            } => {
                assert_eq!(file, "/logs/setupact.log");
                assert_eq!(source, "/logs/setupact.log");
                assert_eq!(bundle, &None);
            }
            other => panic!("expected a log origin, got {other:?}"),
        }
    }

    #[test]
    fn a_log_origin_keeps_its_wire_keys() {
        let origin = TimelineOrigin::Log {
            file: "cmt.log".into(),
            component: Some("Agent".into()),
            line: 7,
            source: "cmt.log".into(),
            machine: None,
            bundle: None,
            record_id: 7,
        };
        let json = serde_json::to_value(&origin).expect("serializes");
        assert_eq!(json["kind"], "log");
        assert_eq!(json["file"], "cmt.log");
        assert_eq!(json["line"], 7);
        assert_eq!(json["source"], "cmt.log");
        assert_eq!(json["recordId"], 7);
    }

    #[test]
    fn duplicate_log_origins_keep_a_resolvable_base_gap() {
        let mut first = log_entry(Some(1_000), "first", Severity::Info);
        first.id = 17;
        let mut second = first.clone();
        second.message = "second".to_string();
        let timeline = from_log_entries(&[first, second]);

        let (edges, gaps) = correlate_timeline(&timeline.items, &timeline.unplaced);

        assert!(edges.is_empty());
        assert_eq!(gaps.len(), 2);
        assert!(gaps
            .iter()
            .all(|gap| gap.source == origin_id(&timeline.items[0].origin)));
        assert!(gaps.iter().any(|gap| {
            gap.reason
                .contains("duplicate origin identity coalesced from 2 observations")
        }));
    }

    #[test]
    fn duplicate_observations_merge_keys_without_synthetic_edge_references() {
        let observations = [
            observation(
                "same-origin",
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::ActivityId, "activity")],
                &[],
            ),
            observation(
                "same-origin",
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::SessionId, "session")],
                &[],
            ),
            observation(
                "other-origin",
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::RelatedActivityId, "activity")],
                &[],
            ),
        ];
        let mut reversed = observations.to_vec();
        reversed.reverse();
        assert_eq!(
            correlate_observations(&observations),
            correlate_observations(&reversed)
        );

        let (edges, gaps) = correlate_observations(&observations);

        assert_eq!(edges.len(), 1);
        let edge = &edges[0];
        assert_eq!(edge.from_id, "other-origin");
        assert_eq!(edge.to_id.as_deref(), Some("same-origin"));
        assert!(edge
            .evidence
            .iter()
            .all(|evidence| evidence.origin_id == "other-origin"
                || evidence.origin_id == "same-origin"));
        assert!(!edge.id.contains("#occurrence-"));
        assert!(gaps.iter().any(|gap| {
            gap.source == "same-origin"
                && gap
                    .reason
                    .contains("duplicate origin identity coalesced from 2 observations")
        }));
        assert!(gaps.iter().all(|gap| !gap.source.contains("#occurrence-")));
    }
    fn observation(
        id: &str,
        machine: Option<&str>,
        exact: &[(TimelineCorrelationKeyKind, &str)],
        secondary: &[&str],
    ) -> TimelineCorrelationObservation {
        TimelineCorrelationObservation {
            origin_id: id.into(),
            machine: machine.map(str::to_string),
            exact_keys: exact
                .iter()
                .map(|(kind, value)| TimelineCorrelationKey {
                    kind: kind.clone(),
                    value: (*value).into(),
                })
                .collect(),
            secondary_keys: secondary
                .iter()
                .map(|value| TimelineCorrelationKey {
                    kind: TimelineCorrelationKeyKind::Secondary,
                    value: (*value).into(),
                })
                .collect(),
            coverage_gaps: Vec::new(),
        }
    }
    #[test]
    fn correlation_gap_budget_reports_omitted_gaps() {
        let observations = (0..=MAX_CORRELATION_GAPS)
            .map(|index| observation(&format!("missing-machine-{index}"), None, &[], &[]))
            .collect::<Vec<_>>();

        let (_, gaps) = correlate_observations(&observations);

        assert_eq!(gaps.len(), MAX_CORRELATION_GAPS);
        assert!(gaps.iter().any(|gap| {
            gap.source == "correlation"
                && gap.reason == "coverage gap limit reached; 2 additional gaps omitted"
        }));
    }

    #[test]
    fn relation_budget_gap_precedes_member_limit_for_small_exact_group() {
        let mut observations = (0..224)
            .map(|index| {
                observation(
                    &format!("exact-large-{index}"),
                    Some("HOST"),
                    &[(TimelineCorrelationKeyKind::ActivityId, "a")],
                    &[],
                )
            })
            .collect::<Vec<_>>();
        for group in 0..24 {
            let value = format!("b-{group:02}");
            observations.extend((0..2).map(|index| {
                observation(
                    &format!("exact-pair-{group}-{index}"),
                    Some("HOST"),
                    &[(TimelineCorrelationKeyKind::ActivityId, &value)],
                    &[],
                )
            }));
        }
        observations.extend((0..2).map(|index| {
            observation(
                &format!("exact-small-{index}"),
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::ActivityId, "z")],
                &[],
            )
        }));

        let (_, gaps) = correlate_observations(&observations);

        assert!(gaps.iter().any(|gap| {
            gap.source == "exact-small-0" && gap.reason.contains("relation budget")
        }));
    }

    #[test]
    fn relation_budget_gap_precedes_member_limit_for_small_secondary_group() {
        let mut observations = (0..224)
            .map(|index| {
                observation(
                    &format!("secondary-large-{index}"),
                    Some("HOST"),
                    &[],
                    &["a"],
                )
            })
            .collect::<Vec<_>>();
        for group in 0..24 {
            let value = format!("b-{group:02}");
            observations.extend((0..2).map(|index| {
                observation(
                    &format!("secondary-pair-{group}-{index}"),
                    Some("HOST"),
                    &[],
                    &[&value],
                )
            }));
        }
        observations.extend((0..2).map(|index| {
            observation(
                &format!("secondary-small-{index}"),
                Some("HOST"),
                &[],
                &["z"],
            )
        }));

        let (_, gaps) = correlate_observations(&observations);

        assert!(gaps.iter().any(|gap| {
            gap.source == "secondary-small-0" && gap.reason.contains("relation budget")
        }));
    }

    #[test]
    fn oversized_exact_identity_group_is_reported_without_pair_expansion() {
        let observations = (0..=MAX_CORRELATION_GROUP_MEMBERS)
            .map(|index| {
                observation(
                    &format!("event-{index}"),
                    Some("HOST"),
                    &[(TimelineCorrelationKeyKind::ActivityId, "same-activity")],
                    &[],
                )
            })
            .collect::<Vec<_>>();

        let (edges, gaps) = correlate_observations(&observations);

        assert!(edges.is_empty());
        assert_eq!(gaps.len(), MAX_CORRELATION_GROUP_MEMBERS + 1);
        assert!(gaps
            .iter()
            .all(|gap| gap.reason.contains("correlation limit")));
    }

    #[test]
    fn relation_budget_does_not_emit_partial_exact_group_edges() {
        let mut observations = (0..224)
            .map(|index| {
                observation(
                    &format!("large-{index}"),
                    Some("HOST"),
                    &[(TimelineCorrelationKeyKind::ActivityId, "a")],
                    &[],
                )
            })
            .collect::<Vec<_>>();
        for group in 0..23 {
            let value = format!("b-{group}");
            observations.extend((0..2).map(|index| {
                observation(
                    &format!("pair-{group}-{index}"),
                    Some("HOST"),
                    &[(TimelineCorrelationKeyKind::ActivityId, &value)],
                    &[],
                )
            }));
        }
        observations.extend((0..3).map(|index| {
            observation(
                &format!("truncated-{index}"),
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::ActivityId, "z")],
                &[],
            )
        }));

        let (edges, gaps) = correlate_observations(&observations);

        assert!(edges.iter().all(|edge| {
            !edge.from_id.starts_with("truncated-")
                && !edge
                    .to_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("truncated-"))
        }));
        assert!(gaps
            .iter()
            .filter(|gap| gap.source.starts_with("truncated-"))
            .all(|gap| gap.reason.contains("relation budget")));
    }
    #[test]
    fn correlation_output_budgets_bound_ambiguous_fanout() {
        let observations = (0..224)
            .map(|index| {
                observation(
                    &format!("origin-{index:03}-{}", "x".repeat(100_000)),
                    Some("HOST"),
                    &[(TimelineCorrelationKeyKind::ActivityId, "activity")],
                    &[],
                )
            })
            .collect::<Vec<_>>();

        let (edges, gaps) = correlate_observations(&observations);
        let candidate_bytes = edges
            .iter()
            .flat_map(|edge| edge.candidate_ids.iter())
            .fold(0usize, |total, value| total.saturating_add(value.len()));
        let serialized = serde_json::to_vec(&edges).expect("edges serialize");

        assert!(candidate_bytes <= MAX_CORRELATION_CANDIDATE_BYTES);
        assert!(serialized.len() <= MAX_CORRELATION_EDGE_BYTES * 2);
        assert!(gaps.iter().any(|gap| {
            gap.source == CORRELATION_GAP_TRUNCATION_SOURCE
                && (gap.reason == CORRELATION_CANDIDATE_BUDGET_REASON
                    || gap.reason == CORRELATION_EDGE_BUDGET_REASON)
        }));
    }

    #[test]
    fn related_activity_identity_matches_an_activity_identity_with_directional_evidence() {
        let observations = [
            observation(
                "producer",
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::ActivityId, "activity-1")],
                &[],
            ),
            observation(
                "child",
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::RelatedActivityId, "activity-1")],
                &[],
            ),
        ];

        let (edges, gaps) = correlate_observations(&observations);

        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
        assert!(gaps.is_empty());
        assert_eq!(
            edges[0]
                .evidence
                .iter()
                .find(|evidence| evidence.origin_id == "child")
                .map(|evidence| evidence.field.as_str()),
            Some("relatedActivityId")
        );
    }

    #[test]
    fn provider_record_identity_is_scoped_to_source() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (item, source) in [
            (&mut first, "capture-a.evtx"),
            (&mut second, "capture-b.evtx"),
        ] {
            if let TimelineOrigin::Event {
                stable_id,
                source: origin_source,
                ..
            } = &mut item.origin
            {
                *origin_source = source.to_string();
                *stable_id = format!("{source}/Application#1");
            }
        }

        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];
        let (edges, _) = correlate_observations(&observations);

        assert!(edges.is_empty());
    }

    #[test]
    fn provider_record_identity_case_folds_windows_shaped_sources() {
        for (first_source, second_source) in [
            (r"C:\Captures\Capture.evtx", r"c:\captures\capture.evtx"),
            (
                r"\\Server\Share\Capture.evtx",
                r"\\server\share\capture.evtx",
            ),
            (r"Captures\Capture.evtx", r"captures\capture.evtx"),
        ] {
            let mut first = event(1_000, "first", TimelineSeverity::Info);
            let mut second = event(2_000, "second", TimelineSeverity::Info);
            for (item, source) in [(&mut first, first_source), (&mut second, second_source)] {
                if let TimelineOrigin::Event {
                    stable_id,
                    source: origin_source,
                    ..
                } = &mut item.origin
                {
                    *origin_source = source.to_string();
                    *stable_id = format!("{source}/Application#1");
                }
            }
            let observations = [
                observation_from_origin(&first.origin),
                observation_from_origin(&second.origin),
            ];

            let (edges, _) = correlate_observations(&observations);
            assert_eq!(edges.len(), 1, "{first_source} and {second_source}");
        }
    }

    #[test]
    fn provider_record_identity_preserves_unix_source_case() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (item, source) in [
            (&mut first, "/captures/Capture.evtx"),
            (&mut second, "/captures/capture.evtx"),
        ] {
            if let TimelineOrigin::Event {
                stable_id,
                source: origin_source,
                ..
            } = &mut item.origin
            {
                *origin_source = source.to_string();
                *stable_id = format!("{source}/Application#1");
            }
        }
        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];

        let (edges, _) = correlate_observations(&observations);
        assert!(edges.is_empty());
    }

    #[test]
    fn provider_record_identity_preserves_posix_double_slash_source_case() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (item, source) in [
            (&mut first, "//captures/Capture.evtx"),
            (&mut second, "//captures/capture.evtx"),
        ] {
            if let TimelineOrigin::Event {
                stable_id,
                source: origin_source,
                ..
            } = &mut item.origin
            {
                *origin_source = source.to_string();
                *stable_id = format!("{source}/Application#1");
            }
        }
        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];

        let (edges, _) = correlate_observations(&observations);
        assert!(edges.is_empty());
    }

    #[test]
    fn provider_record_identity_preserves_backslashes_inside_unix_sources() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (item, source) in [
            (&mut first, r"/captures/Folder\Capture.evtx"),
            (&mut second, r"/captures/folder\capture.evtx"),
        ] {
            if let TimelineOrigin::Event {
                stable_id,
                source: origin_source,
                ..
            } = &mut item.origin
            {
                *origin_source = source.to_string();
                *stable_id = format!("{source}/Application#1");
            }
        }
        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];

        let (edges, _) = correlate_observations(&observations);
        assert!(edges.is_empty());
    }

    #[test]
    fn public_correlation_reports_explicit_record_reuse_without_other_identity() {
        let mut events = [
            event(1_000, "first", TimelineSeverity::Info),
            event(2_000, "second", TimelineSeverity::Info),
        ];
        for (index, item) in events.iter_mut().enumerate() {
            if let TimelineOrigin::Event {
                stable_id,
                identity_conflicts,
                ..
            } = &mut item.origin
            {
                *stable_id = format!("reused-record-{index}");
                identity_conflicts.push(REUSED_EVENT_RECORD_ID.to_string());
            }
        }
        let expected = (Vec::new(), vec![event_record_reuse_gap()]);
        assert_eq!(
            correlate_origins(events.iter().map(|item| &item.origin)),
            expected
        );
        assert_eq!(correlate_timeline(&events, &[]), expected);
    }

    #[test]
    fn public_correlation_reports_record_reuse_across_event_ids() {
        let mut events = [
            event(1_000, "start", TimelineSeverity::Info),
            event(2_000, "related", TimelineSeverity::Info),
            event(3_000, "unrelated", TimelineSeverity::Info),
        ];
        for (index, item) in events.iter_mut().enumerate() {
            let TimelineOrigin::Event {
                stable_id,
                event_id,
                record_id,
                record_id_text,
                activity_id,
                related_activity_id,
                ..
            } = &mut item.origin
            else {
                unreachable!("event fixture must have event origin");
            };
            *stable_id = format!("record-{index}");
            *event_id = 76 + index as u32;
            *record_id = if index < 2 { 7 } else { 8 };
            *record_id_text = Some(record_id.to_string());
            if index == 0 {
                *activity_id = Some("shared-activity".to_string());
            } else if index == 1 {
                *related_activity_id = Some("shared-activity".to_string());
            }
        }

        let (edges, gaps) = correlate_timeline(&events, &[]);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].from_id, "record-0");
        assert_eq!(edges[0].to_id.as_deref(), Some("record-1"));
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
        assert_eq!(gaps, vec![event_record_reuse_gap()]);
        assert_eq!(
            correlate_origins(events.iter().map(|item| &item.origin)),
            (edges, gaps)
        );
    }

    #[test]
    fn public_correlation_does_not_report_duplicate_observations_as_record_reuse() {
        let first = event(1_000, "observed twice", TimelineSeverity::Info);
        let events = [first.clone(), first];

        let (edges, gaps) = correlate_timeline(&events, &[]);
        assert!(edges.is_empty());
        assert!(!gaps.contains(&event_record_reuse_gap()));
        assert_eq!(
            correlate_origins(events.iter().map(|item| &item.origin)),
            (edges, gaps)
        );
    }

    #[test]
    fn conflicting_identity_aliases_cannot_form_exact_edges() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (index, item) in [&mut first, &mut second].into_iter().enumerate() {
            if let TimelineOrigin::Event {
                stable_id,
                activity_id,
                record_id,
                record_id_text,
                identity_conflicts,
                ..
            } = &mut item.origin
            {
                *stable_id = format!("conflicting-activity-{index}");
                *activity_id = Some("same-activity".to_string());
                *identity_conflicts = vec!["activityId".to_string()];
                *record_id = 0;
                *record_id_text = None;
            }
        }
        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];
        let (edges, gaps) = correlate_observations(&observations);

        assert!(edges.is_empty());
        assert!(gaps
            .iter()
            .any(|gap| gap.reason.contains("conflicting explicit identity aliases")));
    }

    #[test]
    fn malformed_process_start_is_rejected_with_a_coverage_gap() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (index, item) in [&mut first, &mut second].into_iter().enumerate() {
            if let TimelineOrigin::Event {
                stable_id,
                process_id,
                process_start_time,
                record_id,
                record_id_text,
                ..
            } = &mut item.origin
            {
                *stable_id = format!("process-{index}");
                *process_id = Some(123);
                *process_start_time = Some("not-a-timestamp".to_string());
                *record_id = 0;
                *record_id_text = None;
            }
        }

        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];
        let (edges, gaps) = correlate_observations(&observations);

        assert!(edges
            .iter()
            .all(|edge| edge.strength != TimelineCorrelationStrength::Exact));
        assert!(gaps.iter().any(|gap| gap.reason.contains("process start")));
    }

    #[test]
    fn valid_process_start_is_an_exact_pid_identity() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (index, item) in [&mut first, &mut second].into_iter().enumerate() {
            if let TimelineOrigin::Event {
                stable_id,
                process_id,
                process_start_time,
                record_id,
                record_id_text,
                ..
            } = &mut item.origin
            {
                *stable_id = format!("valid-process-{index}");
                *process_id = Some(123);
                *process_start_time = Some(if index == 0 {
                    "2026-08-18T10:00:00Z".to_string()
                } else {
                    "2026-08-18T12:00:00+02:00".to_string()
                });
                *record_id = 0;
                *record_id_text = None;
            }
        }

        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];
        let (edges, gaps) = correlate_observations(&observations);

        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].key.kind, TimelineCorrelationKeyKind::ProcessStart);
        assert_eq!(edges[0].key.value, "123|2026-08-18T10:00:00Z".to_string());
        assert!(gaps.is_empty());
    }

    #[test]
    fn edge_surfaces_endpoint_coverage_gap() {
        let mut first = observation(
            "a",
            Some("HOST"),
            &[(TimelineCorrelationKeyKind::ActivityId, "x")],
            &[],
        );
        first.coverage_gaps.push(TimelineCoverageGap {
            source: "a".to_string(),
            reason: "process start identity unavailable".to_string(),
        });
        let second = observation(
            "b",
            Some("HOST"),
            &[(TimelineCorrelationKeyKind::RelatedActivityId, "x")],
            &[],
        );

        let (edges, _) = correlate_observations(&[first, second]);

        assert_eq!(edges.len(), 1);
        assert_eq!(
            edges[0].coverage.state,
            TimelineCorrelationCoverageState::Gap
        );
        assert_eq!(
            edges[0]
                .coverage
                .gap
                .as_ref()
                .map(|gap| gap.reason.as_str()),
            Some("process start identity unavailable")
        );
    }

    #[test]
    fn process_id_without_process_start_is_neutral() {
        let mut first = event(1_000, "first", TimelineSeverity::Info);
        let mut second = event(2_000, "second", TimelineSeverity::Info);
        for (index, item) in [&mut first, &mut second].into_iter().enumerate() {
            if let TimelineOrigin::Event {
                stable_id,
                process_id,
                process_start_time,
                record_id,
                record_id_text,
                ..
            } = &mut item.origin
            {
                *stable_id = format!("missing-process-{index}");
                *process_id = Some(123);
                *process_start_time = None;
                *record_id = 0;
                *record_id_text = None;
            }
        }
        let observations = [
            observation_from_origin(&first.origin),
            observation_from_origin(&second.origin),
        ];
        let (edges, gaps) = correlate_observations(&observations);
        assert!(edges.is_empty());
        assert!(gaps.is_empty());
    }

    #[test]
    fn exact_activity_identity_requires_same_machine() {
        let observations = [
            observation(
                "a",
                Some("HOST-A"),
                &[(TimelineCorrelationKeyKind::ActivityId, "x")],
                &[],
            ),
            observation(
                "b",
                Some("host-a."),
                &[(TimelineCorrelationKeyKind::ActivityId, "x")],
                &[],
            ),
            observation(
                "c",
                Some("HOST-B"),
                &[(TimelineCorrelationKeyKind::ActivityId, "x")],
                &[],
            ),
        ];
        let (edges, gaps) = correlate_observations(&observations);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
        assert_eq!(edges[0].confidence, TimelineCorrelationConfidence::High);
        assert!(gaps.is_empty());
    }

    #[test]
    fn process_id_and_start_time_are_one_exact_key() {
        let observations = [
            observation(
                "a",
                Some("HOST"),
                &[(
                    TimelineCorrelationKeyKind::ProcessStart,
                    "123|2026-08-18t10:00:00z",
                )],
                &["process:123"],
            ),
            observation(
                "b",
                Some("HOST"),
                &[(
                    TimelineCorrelationKeyKind::ProcessStart,
                    "123|2026-08-18t10:00:00z",
                )],
                &["process:123"],
            ),
        ];
        let (edges, _) = correlate_observations(&observations);
        assert_eq!(edges[0].key.kind, TimelineCorrelationKeyKind::ProcessStart);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
    }

    #[test]
    fn contradictory_exact_keys_remain_ambiguous_with_candidates() {
        let observations = [
            observation(
                "a",
                Some("HOST"),
                &[
                    (TimelineCorrelationKeyKind::ActivityId, "activity-a"),
                    (TimelineCorrelationKeyKind::SessionId, "session-a"),
                ],
                &[],
            ),
            observation(
                "b",
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::ActivityId, "activity-a")],
                &[],
            ),
            observation(
                "c",
                Some("HOST"),
                &[(TimelineCorrelationKeyKind::SessionId, "session-a")],
                &[],
            ),
        ];
        let (edges, _) = correlate_observations(&observations);
        assert_eq!(edges.len(), 2);
        assert!(edges
            .iter()
            .all(|edge| edge.strength == TimelineCorrelationStrength::Ambiguous));
        assert!(edges
            .iter()
            .all(|edge| edge.candidate_ids.contains(&"b".to_string())
                || edge.candidate_ids.contains(&"c".to_string())));
    }

    #[test]
    fn timestamp_or_secondary_only_never_becomes_exact_causality() {
        let observations = [
            observation("a", Some("HOST"), &[], &["process:123"]),
            observation("b", Some("HOST"), &[], &["process:123"]),
        ];
        let (edges, gaps) = correlate_observations(&observations);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Candidate);
        assert_eq!(edges[0].confidence, TimelineCorrelationConfidence::Low);
        assert!(gaps.iter().all(|gap| gap.reason.contains("secondary")));
    }

    #[test]
    fn known_machine_observation_without_identity_keys_is_neutral() {
        let observations = [observation("ordinary-event", Some("HOST"), &[], &[])];

        let (edges, gaps) = correlate_observations(&observations);

        assert!(edges.is_empty());
        assert!(gaps.is_empty());
    }

    #[test]
    fn unknown_machine_is_a_coverage_gap_not_a_match() {
        let observations = [
            observation(
                "a",
                Some("unknown"),
                &[(TimelineCorrelationKeyKind::ActivityId, "x")],
                &[],
            ),
            observation(
                "b",
                None,
                &[(TimelineCorrelationKeyKind::ActivityId, "x")],
                &[],
            ),
        ];
        let (edges, gaps) = correlate_observations(&observations);
        assert!(edges.is_empty());
        assert_eq!(gaps.len(), 2);
    }

    #[test]
    fn correlation_group_budget_reasons_are_capped() {
        assert_eq!(
            super::coverage_state(
                "exact ActivityId identity group exceeds the 64-member correlation limit"
            ),
            super::TimelineCoverageState::Capped
        );
        assert_eq!(
            super::coverage_state(
                "secondary identity group exceeds the 64-member correlation limit"
            ),
            super::TimelineCoverageState::Capped
        );
    }
}
