//! Backend-owned event-log timeline and diagnosis sessions.
//!
//! A large event selection must not be serialized into one monolithic timeline command and then
//! serialized back again for diagnosis. Sessions accept bounded record chunks, immediately project
//! them into compact timeline and diagnosis models, and expose the finalized timeline by page.

mod origin_lookup;
pub mod report;

pub use origin_lookup::EventLogAnalysisTimelineOriginPage;
use origin_lookup::OriginIndex;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cmtraceopen_parser::diagnosis::{
    diagnosis_display_text_prefix, CorrelationEdge, CoverageGap, CoverageState, DiagnosisFinding,
    DiagnosisSummary, EventDiagnosis, EventDiagnosisAccumulator, EventDiagnosisProjection,
    EvidenceRef, FindingClass, OmittedEventMasks,
};
use cmtraceopen_parser::models::log_entry::LogEntry;
use cmtraceopen_parser::unified_timeline::{
    TimelineCorrelationEdge, TimelineCoverageGap, TimelineItem, TimelineSeverity, UnifiedTimeline,
    UnplacedItem,
};
use serde::{Deserialize, Serialize};

use super::commands::{
    append_diagnosis_cap_finding, diagnosis_event_input, diagnosis_finding_for_input_gap,
    diagnosis_record_identity, evtx_log_entry, timeline_coverage_state,
    validate_diagnosis_coverage_gaps, validate_diagnosis_log_entry, validate_diagnosis_record,
    DiagnosisRecordIdentity, MAX_DIAGNOSIS_ARCHIVE_TEXT_RECORDS, MAX_DIAGNOSIS_EVENT_RECORDS,
    MAX_DIAGNOSIS_TEXT_ENTRIES, MAX_DIAGNOSIS_TIMELINE_EDGES,
};
use super::models::{
    EvtxCoverageGap, EvtxCoverageGapKind, EvtxOriginKind, EvtxRecord, MAX_SAFE_EVENT_RECORD_ID,
};
use super::timeline::{
    TimelineBuilder, MAX_SERIALIZED_TIMELINE_ITEM_BYTES, TIMELINE_ITEM_PROJECTION_SOURCE,
    TIMELINE_MESSAGE_PROJECTION_SOURCE,
};
use crate::state::app_state::AppState;

const RECORD_IDENTITY_SOURCE: &str = "event-record-identity";
const MAX_ANALYSIS_TIMELINE_PAGE_ITEMS: usize = 1_000;
const MAX_ANALYSIS_TIMELINE_PAGE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ANALYSIS_TIMELINE_PREVIEW_BYTES: usize = 512 * 1024;
const MAX_ANALYSIS_TIMELINE_PREVIEW_ITEMS: usize = 100;
// Covers the reducer's 4,096-gap budget and additional timeline projection sources.
const MAX_ANALYSIS_COVERAGE_GAP_SOURCES: usize = 5_000;
const MAX_ANALYSIS_COVERAGE_GAP_SOURCE_BYTES: usize = 512 * 1024;
const MAX_DIAGNOSIS_RESPONSE_ROWS: usize = 100;
const MAX_ANALYSIS_SESSION_ID_BYTES: usize = 128;
const DIAGNOSIS_RESPONSE_PROJECTION_SOURCE: &str = "diagnosis-response-projection";
const MAX_DIAGNOSIS_RETAINED_EVENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_DIAGNOSIS_RETAINED_TEXT_FINDING_BYTES: usize = 4 * 1024 * 1024;
const TEXT_DIAGNOSIS_PROJECTION_SOURCE: &str = "text-diagnosis-projection";
const MAX_DIAGNOSIS_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES: usize = 4 * 1024;
const MAX_DIAGNOSIS_NESTED_ROWS: usize = 4;
const MAX_ANALYSIS_APPEND_ROWS: usize = 1_000;
const MAX_ANALYSIS_APPEND_BYTES: usize = 8 * 1024 * 1024;
const DIAGNOSIS_INPUT_PROJECTION_SOURCE: &str = "diagnosis-input-projection";
const TIMELINE_TRANSPORT_PROJECTION_SOURCE: &str = "timeline-transport-projection";
const MAX_ANALYSIS_SESSIONS: usize = 16;
const ANALYSIS_SESSION_IDLE_TTL: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAnalysisSessionStatus {
    pub session_id: String,
    pub revision: u64,
    pub total_items: u64,
    pub event_items: u64,
    pub log_items: u64,
    pub total_unplaced: u64,
    pub total_edges: u64,
    pub total_coverage_gaps: u64,
    pub finalized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAnalysisTimelinePage {
    pub session_id: String,
    pub revision: u64,
    pub offset: u64,
    pub next_offset: Option<u64>,
    pub total_items: u64,
    pub event_items: u64,
    pub log_items: u64,
    pub total_unplaced: u64,
    pub total_edges: u64,
    pub total_coverage_gaps: u64,
    pub items: Vec<TimelineItem>,
    pub unplaced_preview: Vec<UnplacedItem>,
    pub edges_preview: Vec<TimelineCorrelationEdge>,
    pub coverage_gaps_preview: Vec<TimelineCoverageGap>,
    /// First-page structural evidence. Later pages carry null.
    pub coverage_gap_sources: Option<EventLogAnalysisCoverageGapSources>,
    pub serialized_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAnalysisCoverageGapSources {
    pub sources: Vec<EventLogAnalysisCoverageGapSource>,
    /// Distinct sources in the finalized timeline, including any omitted from this reply.
    pub total_sources: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventLogAnalysisCoverageGapSource {
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAnalysisCoverageGapSourcePage {
    pub session_id: String,
    pub revision: u64,
    pub offset: u64,
    #[serde(flatten)]
    pub coverage: EventLogAnalysisCoverageGapSources,
}

/// Timeline items whose `timestampMs` lies in the closed interval `[startMs, endMs]`.
///
/// `items` is the longest byte-bounded prefix of the window, in the same order as
/// `EventLogAnalysisTimelinePage::items`, so it is exactly the slice of the concatenated pages that
/// starts at `offset`. Nothing inside the window is skipped: whatever does not fit is counted in
/// `omittedItems`, and `nextOffset` is the timeline offset of the first omitted item.
///
/// To continue a truncated window, loop: `remaining = omittedItems`, `offset = nextOffset`; while
/// `remaining > 0`, call `page(offset, min(limit, remaining))`, subtract the rows it returned from
/// `remaining` and continue from its `nextOffset`. The byte budget can cut a page short, so this
/// can take more than one call. Never re-window from the last returned timestamp: items tied on
/// that timestamp would be repeated or dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAnalysisTimelineWindow {
    pub session_id: String,
    pub revision: u64,
    pub start_ms: i64,
    pub end_ms: i64,
    /// Timeline offset of the first item at or after `startMs`. When the window holds no items this
    /// is the position where the window would begin, and `items` is empty.
    pub offset: u64,
    /// Timeline offset of the first in-window item that was left out, or `null` when none was.
    pub next_offset: Option<u64>,
    pub total_items: u64,
    /// Every item inside the window, returned or not.
    pub window_items: u64,
    /// All in-window items strictly before the exact midpoint, including omitted items.
    pub window_items_before_center: u64,
    /// In-window items left out by the item limit or the byte budget.
    pub omitted_items: u64,
    pub items: Vec<TimelineItem>,
    pub serialized_bytes: u64,
}

/// A byte-bounded slice of `UnifiedTimeline::edges`.
///
/// The edge order is the order `correlate_origins` produced at finalize: exact and ambiguous
/// relations in ascending relation-key order, then candidate relations in the same order. The list
/// is immutable once the session is finalized, so offsets are stable for a given `revision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventLogAnalysisEdgePage {
    pub session_id: String,
    pub revision: u64,
    pub offset: u64,
    pub next_offset: Option<u64>,
    pub total_edges: u64,
    pub edges: Vec<TimelineCorrelationEdge>,
    pub serialized_bytes: u64,
}

pub(crate) type SharedEventLogAnalysisSession = Arc<Mutex<EventLogAnalysisSession>>;

pub(crate) struct EventLogAnalysisSessionEntry {
    owner: SessionOwner,
    session: SharedEventLogAnalysisSession,
    last_access: Instant,
}

pub(crate) type EventLogAnalysisSessionRegistry = HashMap<String, EventLogAnalysisSessionEntry>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventLogAnalysisRecordInput {
    pub record: EvtxRecord,
    pub original_serialized_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub message_omitted: bool,
    /// XML-confirmed enrollment hint for projected timeline competitors only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_enrollment_id: Option<String>,
}

impl EventLogAnalysisRecordInput {
    #[cfg(test)]
    fn complete(record: EvtxRecord) -> Self {
        Self {
            record,
            original_serialized_bytes: None,
            message_omitted: false,
            projected_enrollment_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EventLogAnalysisLogEntryInput {
    pub entry: LogEntry,
    pub original_serialized_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub message_omitted: bool,
}

impl EventLogAnalysisLogEntryInput {
    #[cfg(test)]
    fn complete(entry: LogEntry) -> Self {
        Self {
            entry,
            original_serialized_bytes: None,
            message_omitted: false,
        }
    }
}

pub(crate) struct EventLogAnalysisSession {
    id: String,
    revision: u64,
    builder: Option<TimelineBuilder>,
    timeline: Option<UnifiedTimeline>,
    origin_index: OriginIndex,
    // Record ordinals include archived text. Unplaced timeline rows omit their level.
    record_levels: Vec<TimelineSeverity>,
    finalized_timeline_counts: (usize, usize, usize),
    diagnosis_events: EventDiagnosisAccumulator,
    diagnosis_text_findings: Vec<DiagnosisFinding>,
    diagnosis_text_finding_bytes: usize,
    omitted_text_finding_count: usize,
    omitted_text_finding_bytes: usize,
    identity_gap_counts: BTreeMap<String, usize>,
    diagnosis_input_gap_counts: BTreeMap<String, usize>,
    diagnosis_coverage_digest: Option<[u8; 32]>,
    projected_row_count: usize,
    projected_original_bytes: u64,
    projected_retained_bytes: u64,
    admitted_archive_text_records: usize,
    admitted_text_entries: usize,
    omitted_archive_text_records: usize,
    omitted_text_entries: usize,
}

impl EventLogAnalysisSession {
    fn new(id: String) -> Self {
        Self::with_diagnosis_limit(id, MAX_DIAGNOSIS_EVENT_RECORDS)
    }

    fn with_diagnosis_limit(id: String, relevant_event_limit: usize) -> Self {
        Self {
            id,
            revision: 0,
            builder: Some(TimelineBuilder::default()),
            timeline: None,
            origin_index: OriginIndex::default(),
            record_levels: Vec::new(),
            finalized_timeline_counts: (0, 0, 0),
            diagnosis_events: EventDiagnosisAccumulator::new(
                relevant_event_limit,
                MAX_DIAGNOSIS_RETAINED_EVENT_BYTES,
            ),
            diagnosis_text_findings: Vec::new(),
            diagnosis_text_finding_bytes: 0,
            omitted_text_finding_count: 0,
            omitted_text_finding_bytes: 0,
            identity_gap_counts: BTreeMap::new(),
            diagnosis_input_gap_counts: BTreeMap::new(),
            diagnosis_coverage_digest: None,
            projected_row_count: 0,
            projected_original_bytes: 0,
            projected_retained_bytes: 0,
            admitted_archive_text_records: 0,
            admitted_text_entries: 0,
            omitted_archive_text_records: 0,
            omitted_text_entries: 0,
        }
    }

    #[cfg(test)]
    fn append(
        &mut self,
        records: Vec<EvtxRecord>,
        entries: Vec<LogEntry>,
    ) -> Result<EventLogAnalysisSessionStatus, String> {
        self.append_inputs(
            records
                .into_iter()
                .map(EventLogAnalysisRecordInput::complete)
                .collect(),
            entries
                .into_iter()
                .map(EventLogAnalysisLogEntryInput::complete)
                .collect(),
        )
    }

    fn append_inputs(
        &mut self,
        records: Vec<EventLogAnalysisRecordInput>,
        entries: Vec<EventLogAnalysisLogEntryInput>,
    ) -> Result<EventLogAnalysisSessionStatus, String> {
        if self.timeline.is_some() {
            return Err("event-log analysis session is already finalized".to_string());
        }
        validate_analysis_chunk(&records, &entries)?;
        let identities = records
            .iter()
            .map(|input| diagnosis_record_identity(&input.record))
            .collect::<Vec<_>>();
        if self.builder.is_none() {
            return Err("event-log analysis session has no active builder".to_string());
        }

        for (input, identity) in records.into_iter().zip(identities) {
            let EventLogAnalysisRecordInput {
                mut record,
                original_serialized_bytes,
                message_omitted,
                projected_enrollment_id,
            } = input;
            let relevant_event = matches!(record.origin_kind, EvtxOriginKind::Event)
                && !matches!(
                    cmtraceopen_parser::diagnosis::event_family_from_source(
                        &record.channel,
                        &record.provider,
                        &record.message,
                    ),
                    cmtraceopen_parser::diagnosis::EventFamily::Other
                );
            if let Some(original_serialized_bytes) = original_serialized_bytes {
                let retained_bytes = serde_json::to_vec(&record)
                    .map_err(|error| {
                        format!("projected event record serialization failed: {error}")
                    })?
                    .len();
                self.projected_row_count += 1;
                self.projected_original_bytes = self
                    .projected_original_bytes
                    .saturating_add(original_serialized_bytes);
                self.projected_retained_bytes = self
                    .projected_retained_bytes
                    .saturating_add(usize_to_u64(retained_bytes));
            }
            self.record_levels
                .push(super::timeline::severity_of(record.level));
            if matches!(record.origin_kind, EvtxOriginKind::Event) {
                if let DiagnosisRecordIdentity::Malformed { detail } = &identity {
                    *self.identity_gap_counts.entry(detail.clone()).or_default() += 1;
                    // Capture only confirmed enrollment evidence before sanitization drops XML.
                    let enrollment_id = if original_serialized_bytes.is_some() {
                        projected_enrollment_id
                    } else {
                        super::event_node::extract_enrollment_id(
                            &record.event_data,
                            &record.raw_xml,
                            &mut Vec::new(),
                        )
                    };
                    sanitize_malformed_timeline_record(&mut record);
                    // Sanitization discarded evidence needed to prove two rows are copies.
                    self.builder
                        .as_mut()
                        .expect("active builder checked above")
                        .push_analysis_record(
                            &record,
                            true,
                            message_omitted,
                            enrollment_id.as_deref(),
                        );
                    continue;
                }
            }
            let input_record_index = self
                .builder
                .as_mut()
                .expect("active builder checked above")
                .push_analysis_record(
                    &record,
                    original_serialized_bytes.is_some(),
                    message_omitted,
                    projected_enrollment_id.as_deref(),
                );

            // Omitted prose could contradict even a surviving structured status.
            if message_omitted {
                continue;
            }
            match record.origin_kind {
                EvtxOriginKind::Event => {
                    if relevant_event {
                        let mut diagnosis_bytes = 0usize;
                        if let Err(detail) =
                            validate_diagnosis_record(&record, &mut diagnosis_bytes)
                        {
                            *self.diagnosis_input_gap_counts.entry(detail).or_default() += 1;
                            continue;
                        }
                    }
                    // Projection can discard a status that contradicts the retained message.
                    if original_serialized_bytes.is_some() {
                        continue;
                    }
                    match diagnosis_event_input(record, &identity) {
                        Ok(input) => {
                            self.diagnosis_events.push_with_record_identity(
                                input.entry,
                                &input.event_data,
                                &input.raw_xml,
                                input.record_id_text.as_deref(),
                                u32::try_from(input_record_index).ok(),
                            );
                        }
                        Err(_) => {
                            return Err(
                                "validated event identity was unexpectedly rejected by diagnosis"
                                    .to_string(),
                            )
                        }
                    }
                }
                EvtxOriginKind::Log => {
                    if self.admitted_archive_text_records >= MAX_DIAGNOSIS_ARCHIVE_TEXT_RECORDS {
                        self.omitted_archive_text_records += 1;
                        continue;
                    }
                    self.admitted_archive_text_records += 1;
                    let mut diagnosis_bytes = 0usize;
                    if let Err(detail) = validate_diagnosis_record(&record, &mut diagnosis_bytes) {
                        *self.diagnosis_input_gap_counts.entry(detail).or_default() += 1;
                        continue;
                    }
                    // Text-log citations carry only a numeric ID across the JavaScript boundary.
                    let archive_record_index = match identity {
                        DiagnosisRecordIdentity::Valid { id, .. }
                            if id == record.event_record_id && id <= MAX_SAFE_EVENT_RECORD_ID =>
                        {
                            u32::try_from(input_record_index).ok()
                        }
                        _ => None,
                    };
                    if let Some(finding) =
                        cmtraceopen_parser::diagnosis::adapt_log_entry_with_record_index(
                            evtx_log_entry(record),
                            archive_record_index,
                        )
                    {
                        self.retain_text_finding(finding)?;
                    }
                }
            }
        }

        for input in entries {
            let EventLogAnalysisLogEntryInput {
                entry,
                original_serialized_bytes,
                message_omitted,
            } = input;
            if let Some(original_serialized_bytes) = original_serialized_bytes {
                let retained_bytes = serde_json::to_vec(&entry)
                    .map_err(|error| format!("projected log entry serialization failed: {error}"))?
                    .len();
                self.projected_row_count += 1;
                self.projected_original_bytes = self
                    .projected_original_bytes
                    .saturating_add(original_serialized_bytes);
                self.projected_retained_bytes = self
                    .projected_retained_bytes
                    .saturating_add(usize_to_u64(retained_bytes));
            }
            self.builder
                .as_mut()
                .expect("active builder checked above")
                .push_analysis_log_entry(&entry, message_omitted);
            // Projection can discard result codes even when the message survives.
            if message_omitted || original_serialized_bytes.is_some() {
                continue;
            }
            if self.admitted_text_entries >= MAX_DIAGNOSIS_TEXT_ENTRIES {
                self.omitted_text_entries += 1;
                continue;
            }
            self.admitted_text_entries += 1;
            let mut diagnosis_bytes = 0usize;
            if let Err(detail) = validate_diagnosis_log_entry(&entry, &mut diagnosis_bytes) {
                *self.diagnosis_input_gap_counts.entry(detail).or_default() += 1;
                continue;
            }
            if let Some(finding) = cmtraceopen_parser::diagnosis::adapt_log_entry(entry) {
                self.retain_text_finding(finding)?;
            }
        }

        self.revision = self.revision.saturating_add(1);
        Ok(self.status())
    }

    fn retain_text_finding(&mut self, finding: DiagnosisFinding) -> Result<(), String> {
        let serialized_bytes = serde_json::to_vec(&finding)
            .map_err(|error| format!("text diagnosis finding serialization failed: {error}"))?
            .len();
        if self
            .diagnosis_text_finding_bytes
            .saturating_add(serialized_bytes)
            > MAX_DIAGNOSIS_RETAINED_TEXT_FINDING_BYTES
        {
            self.omitted_text_finding_count += 1;
            self.omitted_text_finding_bytes = self
                .omitted_text_finding_bytes
                .saturating_add(serialized_bytes);
            return Ok(());
        }
        self.diagnosis_text_finding_bytes = self
            .diagnosis_text_finding_bytes
            .saturating_add(serialized_bytes);
        self.diagnosis_text_findings.push(finding);
        Ok(())
    }

    fn finalize(&mut self) -> Result<EventLogAnalysisSessionStatus, String> {
        if self.timeline.is_none() {
            let builder = self
                .builder
                .take()
                .ok_or_else(|| "event-log analysis session has no active builder".to_string())?;
            self.finalized_timeline_counts = builder.counts();
            let mut timeline = builder.finish();
            if self.projected_row_count > 0 {
                timeline.coverage_gaps.push(TimelineCoverageGap {
                    source: TIMELINE_TRANSPORT_PROJECTION_SOURCE.to_string(),
                    reason: format!(
                        "timeline transport projection affected {} rows totaling {} original serialized bytes and {} retained bytes; omitted identity or derived fields prevent projected events from proving exact matches while full records remain in the event grid or log view",
                        self.projected_row_count,
                        self.projected_original_bytes,
                        self.projected_retained_bytes,
                    ),
                });
            }
            timeline
                .coverage_gaps
                .extend(self.identity_gap_counts.iter().map(|(detail, count)| {
                    TimelineCoverageGap {
                        source: RECORD_IDENTITY_SOURCE.to_string(),
                        reason: grouped_identity_gap_detail(detail, *count),
                    }
                }));
            self.origin_index = OriginIndex::new(&timeline.items);
            self.timeline = Some(timeline);
            self.revision = self.revision.saturating_add(1);
        }
        Ok(self.status())
    }

    fn status(&self) -> EventLogAnalysisSessionStatus {
        let (event_items, log_items, total_unplaced, total_edges, total_coverage_gaps) =
            if let Some(timeline) = self.timeline.as_ref() {
                let (event_items, log_items, total_unplaced) = self.finalized_timeline_counts;
                (
                    event_items,
                    log_items,
                    total_unplaced,
                    timeline.edges.len(),
                    timeline.coverage_gaps.len(),
                )
            } else {
                let (event_items, log_items, total_unplaced) = self
                    .builder
                    .as_ref()
                    .map(TimelineBuilder::counts)
                    .unwrap_or_default();
                (
                    event_items,
                    log_items,
                    total_unplaced,
                    0,
                    self.identity_gap_counts.len(),
                )
            };
        EventLogAnalysisSessionStatus {
            session_id: self.id.clone(),
            revision: self.revision,
            total_items: usize_to_u64(event_items.saturating_add(log_items)),
            event_items: usize_to_u64(event_items),
            log_items: usize_to_u64(log_items),
            total_unplaced: usize_to_u64(total_unplaced),
            total_edges: usize_to_u64(total_edges),
            total_coverage_gaps: usize_to_u64(total_coverage_gaps),
            finalized: self.timeline.is_some(),
        }
    }

    fn page(&self, offset: u64, limit: u32) -> Result<EventLogAnalysisTimelinePage, String> {
        let timeline = self.finalized_timeline()?;
        let limit = validated_timeline_limit(limit, "timeline page")?;
        let start = validated_timeline_offset(offset, "timeline page")?.min(timeline.items.len());
        let requested_end = start.saturating_add(limit).min(timeline.items.len());
        let status = self.status();
        let include_previews = offset == 0;
        let mut preview_bytes = MAX_ANALYSIS_TIMELINE_PREVIEW_BYTES.saturating_sub(4_096);
        // Reserve navigation first. Short messages can cost less than a flagged placeholder.
        let mut unplaced_preview = Vec::new();
        let mut deferred_messages = Vec::new();
        if include_previews {
            for original in timeline
                .unplaced
                .iter()
                .take(MAX_ANALYSIS_TIMELINE_PREVIEW_ITEMS)
            {
                let mut row = original.clone();
                row.message = "Message omitted by the preview limit".to_owned();
                row.message_projected = true;
                let full = serialized_len(original)?;
                let reserved = serialized_len(&row)?.min(full);
                let Some(remaining) = preview_bytes.checked_sub(reserved + 1) else {
                    break;
                };
                preview_bytes = remaining;
                unplaced_preview.push(row);
                deferred_messages.push((original, full - reserved));
            }
        }
        let edges_preview = if include_previews {
            bounded_preview(timeline.edges.iter(), &mut preview_bytes)
        } else {
            Vec::new()
        };
        let coverage_gaps_preview = if include_previews {
            bounded_preview(timeline.coverage_gaps.iter(), &mut preview_bytes)
        } else {
            Vec::new()
        };
        // A large message cannot block a later small one. Restore the original projection flag too.
        for (row, (original, extra)) in unplaced_preview.iter_mut().zip(deferred_messages) {
            if extra <= preview_bytes {
                preview_bytes -= extra;
                row.message.clone_from(&original.message);
                row.message_projected = original.message_projected;
            }
        }
        let mut page = EventLogAnalysisTimelinePage {
            session_id: status.session_id,
            revision: status.revision,
            offset: usize_to_u64(start),
            // Reserve the longest serialized u64 while selecting items. The actual value is set
            // after the variable-size page boundary is known.
            next_offset: Some(u64::MAX),
            total_items: status.total_items,
            event_items: status.event_items,
            log_items: status.log_items,
            total_unplaced: status.total_unplaced,
            total_edges: status.total_edges,
            total_coverage_gaps: status.total_coverage_gaps,
            items: Vec::new(),
            unplaced_preview,
            edges_preview,
            coverage_gaps_preview,
            coverage_gap_sources: include_previews
                .then(|| project_coverage_gap_sources(&timeline.coverage_gaps, 0, 0))
                .transpose()?,
            // Reserve the longest serialized u64 while selecting items. The exact self-inclusive
            // response size is fixed after `nextOffset` is known.
            serialized_bytes: u64::MAX,
        };

        let empty_page_bytes = serialized_len(&page)?;
        let candidates = &timeline.items[start..requested_end];
        let selected = select_bounded_prefix(
            candidates,
            empty_page_bytes,
            MAX_SERIALIZED_TIMELINE_ITEM_BYTES,
            "timeline item",
        )?;
        page.items.extend_from_slice(&candidates[..selected]);

        let end = start.saturating_add(page.items.len());
        page.next_offset = (end < timeline.items.len()).then(|| usize_to_u64(end));
        converge_serialized_bytes(
            &mut page,
            |value| value.serialized_bytes,
            |value, bytes| value.serialized_bytes = bytes,
        )?;
        if usize::try_from(page.serialized_bytes).unwrap_or(usize::MAX)
            > MAX_ANALYSIS_TIMELINE_PAGE_BYTES
        {
            return Err("timeline page projection exceeded its serialized byte budget".to_string());
        }
        Ok(page)
    }

    fn finalized_timeline(&self) -> Result<&UnifiedTimeline, String> {
        self.timeline
            .as_ref()
            .ok_or_else(|| "event-log analysis session is not finalized".to_string())
    }

    /// Items with `start_ms <= timestampMs <= end_ms`, located by binary search.
    ///
    /// `UnifiedTimeline::items` is sorted by `timestampMs` ascending (`merge` in the parser crate,
    /// called from `TimelineBuilder::finish`), so both window edges are partition points and the
    /// window is one contiguous range of the timeline.
    ///
    /// A truncated window continues with a loop over `page(offset, min(limit, remaining))`, starting
    /// at `next_offset` with `remaining = omitted_items` and subtracting each page's row count
    /// (see `EventLogAnalysisTimelineWindow`). Never re-window from the last returned timestamp
    /// (ties would repeat or drop items).
    fn window(
        &self,
        start_ms: i64,
        end_ms: i64,
        limit: u32,
    ) -> Result<EventLogAnalysisTimelineWindow, String> {
        let timeline = self.finalized_timeline()?;
        let limit = validated_timeline_limit(limit, "timeline window")?;
        if start_ms > end_ms {
            return Err("timeline window start must not be after its end".to_string());
        }
        let first = timeline
            .items
            .partition_point(|item| item.timestamp_ms < start_ms);
        let after_last = timeline
            .items
            .partition_point(|item| item.timestamp_ms <= end_ms);
        let twice_center = i128::from(start_ms) + i128::from(end_ms);
        let before_center = timeline.items[first..after_last]
            .partition_point(|item| 2 * i128::from(item.timestamp_ms) < twice_center);
        let requested_end = first.saturating_add(limit).min(after_last);
        let status = self.status();
        let mut window = EventLogAnalysisTimelineWindow {
            session_id: status.session_id,
            revision: status.revision,
            start_ms,
            end_ms,
            offset: usize_to_u64(first),
            // Reserve the widest serialized u64 while selecting items; the real values are set
            // once the boundary is known.
            next_offset: Some(u64::MAX),
            total_items: status.total_items,
            window_items: usize_to_u64(after_last - first),
            window_items_before_center: usize_to_u64(before_center),
            omitted_items: u64::MAX,
            items: Vec::new(),
            serialized_bytes: u64::MAX,
        };
        let empty_bytes = serialized_len(&window)?;
        let candidates = &timeline.items[first..requested_end];
        let selected = select_bounded_prefix(
            candidates,
            empty_bytes,
            MAX_SERIALIZED_TIMELINE_ITEM_BYTES,
            "timeline item",
        )?;
        window.items.extend_from_slice(&candidates[..selected]);
        let end = first + selected;
        window.next_offset = (end < after_last).then(|| usize_to_u64(end));
        window.omitted_items = usize_to_u64(after_last - end);
        converge_serialized_bytes(
            &mut window,
            |value| value.serialized_bytes,
            |value, bytes| value.serialized_bytes = bytes,
        )?;
        if usize::try_from(window.serialized_bytes).unwrap_or(usize::MAX)
            > MAX_ANALYSIS_TIMELINE_PAGE_BYTES
        {
            return Err(
                "timeline window projection exceeded its serialized byte budget".to_string(),
            );
        }
        Ok(window)
    }

    fn timeline_origins(
        &self,
        revision: u64,
        origin_ids: &[String],
        offset: u32,
        occurrence_offset: u32,
    ) -> Result<EventLogAnalysisTimelineOriginPage, String> {
        let timeline = self.finalized_timeline()?;
        if revision != self.revision {
            return Err("event-log analysis session revision changed".to_string());
        }
        self.origin_index.page(
            &timeline.items,
            &self.id,
            self.revision,
            origin_ids,
            offset,
            occurrence_offset,
        )
    }

    fn coverage_gap_source_page(
        &self,
        revision: u64,
        offset: u64,
    ) -> Result<EventLogAnalysisCoverageGapSourcePage, String> {
        let timeline = self.finalized_timeline()?;
        if revision != self.revision {
            return Err("event-log analysis session revision changed".to_string());
        }
        let start = validated_timeline_offset(offset, "coverage gap source page")?;
        // The validated 128-byte session ID can double when JSON-escaped. The remaining
        // 256 bytes cover field names, delimiters and three decimal u64 values.
        let coverage = project_coverage_gap_sources(&timeline.coverage_gaps, start, 512)?;
        if offset >= coverage.total_sources {
            return Err("coverage gap source offset is past the available sources".to_string());
        }
        if coverage.sources.is_empty() {
            return Err("coverage gap source exceeds the page byte budget".to_string());
        }
        Ok(EventLogAnalysisCoverageGapSourcePage {
            session_id: self.id.clone(),
            revision,
            offset,
            coverage,
        })
    }

    /// Edges `[offset, offset + limit)`, trimmed to the shared page byte budget.
    fn edge_page(&self, offset: u64, limit: u32) -> Result<EventLogAnalysisEdgePage, String> {
        let timeline = self.finalized_timeline()?;
        let limit = validated_timeline_limit(limit, "edge page")?;
        let start = validated_timeline_offset(offset, "edge page")?.min(timeline.edges.len());
        let requested_end = start.saturating_add(limit).min(timeline.edges.len());
        let status = self.status();
        let mut page = EventLogAnalysisEdgePage {
            session_id: status.session_id,
            revision: status.revision,
            offset: usize_to_u64(start),
            next_offset: Some(u64::MAX),
            total_edges: status.total_edges,
            edges: Vec::new(),
            serialized_bytes: u64::MAX,
        };
        let empty_bytes = serialized_len(&page)?;
        let candidates = &timeline.edges[start..requested_end];
        let selected = select_bounded_prefix(
            candidates,
            empty_bytes,
            MAX_ANALYSIS_TIMELINE_PAGE_BYTES,
            "correlation edge",
        )?;
        page.edges.extend_from_slice(&candidates[..selected]);
        let end = start + selected;
        page.next_offset = (end < timeline.edges.len()).then(|| usize_to_u64(end));
        converge_serialized_bytes(
            &mut page,
            |value| value.serialized_bytes,
            |value, bytes| value.serialized_bytes = bytes,
        )?;
        if usize::try_from(page.serialized_bytes).unwrap_or(usize::MAX)
            > MAX_ANALYSIS_TIMELINE_PAGE_BYTES
        {
            return Err("edge page projection exceeded its serialized byte budget".to_string());
        }
        Ok(page)
    }

    // Coverage arrives separately from the immutable timeline. Bind its ordered
    // fields without keeping a second copy of the supplied source names and reasons.
    fn coverage_digest(gaps: &[EvtxCoverageGap]) -> Result<[u8; 32], String> {
        use sha2::Digest;
        validate_diagnosis_coverage_gaps(gaps)?;
        let bytes = serde_json::to_vec(gaps)
            .map_err(|_| "Could not encode diagnosis coverage".to_string())?;
        Ok(sha2::Sha256::digest(bytes).into())
    }

    fn diagnosis_snapshot_for_coverage(
        &mut self,
        gaps: &[EvtxCoverageGap],
    ) -> Result<DiagnosisSnapshot, String> {
        let digest = Self::coverage_digest(gaps)?;
        if self
            .diagnosis_coverage_digest
            .is_some_and(|bound| bound != digest)
        {
            return Err("Analysis coverage changed".into());
        }
        let snapshot = self.diagnosis_snapshot()?;
        self.diagnosis_coverage_digest = Some(digest);
        Ok(snapshot)
    }

    fn prepare_published_report(
        &self,
        revision: u64,
        input_ordinals: &[usize],
        scope: report::ReportScope,
        gaps: &[EvtxCoverageGap],
    ) -> Result<report::PreparedReport, String> {
        if self.diagnosis_coverage_digest != Some(Self::coverage_digest(gaps)?) {
            return Err("Report coverage does not match the diagnosis".into());
        }
        report::prepare_report_for_ordinals(self, revision, input_ordinals, scope)
    }

    fn diagnosis_snapshot(&self) -> Result<DiagnosisSnapshot, String> {
        let timeline = self.finalized_timeline()?;
        let mut snapshot = DiagnosisSnapshot {
            event_projection: self.diagnosis_events.clone().finish(),
            text_findings: self.diagnosis_text_findings.clone(),
            identity_findings: self
                .identity_gap_counts
                .iter()
                .map(|(detail, count)| {
                    super::commands::diagnosis_identity_finding(grouped_identity_gap_detail(
                        detail, *count,
                    ))
                })
                .collect(),
            diagnosis_input_findings: {
                let mut findings = self
                    .diagnosis_input_gap_counts
                    .iter()
                    .map(|(detail, count)| {
                        cmtraceopen_parser::diagnosis::finding_for_coverage(
                            DIAGNOSIS_INPUT_PROJECTION_SOURCE,
                            CoverageState::Capped,
                            format!(
                                "{count} diagnosis-relevant records were omitted because {detail}."
                            ),
                        )
                    })
                    .collect::<Vec<_>>();
                if self.projected_row_count > 0 {
                    findings.push(cmtraceopen_parser::diagnosis::finding_for_coverage(
                        DIAGNOSIS_INPUT_PROJECTION_SOURCE,
                        CoverageState::Capped,
                        format!(
                            "{} rows totaling {} original serialized bytes were transport-projected to {} bytes; diagnosis cannot establish whether omitted fields were neutral.",
                            self.projected_row_count,
                            self.projected_original_bytes,
                            self.projected_retained_bytes,
                        ),
                    ));
                }
                findings
            },
            timeline_edges: timeline
                .edges
                .iter()
                .take(MAX_DIAGNOSIS_TIMELINE_EDGES)
                .map(cmtraceopen_parser::diagnosis::adapt_timeline_edge)
                .collect(),
            timeline_edge_count: timeline.edges.len(),
            timeline_coverage_gaps: timeline
                .coverage_gaps
                .iter()
                .filter(|gap| {
                    gap.source != RECORD_IDENTITY_SOURCE
                        && gap.source != TIMELINE_ITEM_PROJECTION_SOURCE
                        && gap.source != TIMELINE_MESSAGE_PROJECTION_SOURCE
                        && gap.source != TIMELINE_TRANSPORT_PROJECTION_SOURCE
                })
                .cloned()
                .collect(),
            omitted_archive_text_records: self.omitted_archive_text_records,
            omitted_text_entries: self.omitted_text_entries,
            retained_text_finding_count: self.diagnosis_text_findings.len(),
            retained_text_finding_bytes: self.diagnosis_text_finding_bytes,
            omitted_text_finding_count: self.omitted_text_finding_count,
            omitted_text_finding_bytes: self.omitted_text_finding_bytes,
        };
        snapshot.mask_event_origins(timeline);
        Ok(snapshot)
    }
}

struct DiagnosisSnapshot {
    event_projection: EventDiagnosisProjection,
    text_findings: Vec<DiagnosisFinding>,
    identity_findings: Vec<DiagnosisFinding>,
    diagnosis_input_findings: Vec<DiagnosisFinding>,
    timeline_edges: Vec<CorrelationEdge>,
    timeline_edge_count: usize,
    timeline_coverage_gaps: Vec<TimelineCoverageGap>,
    omitted_archive_text_records: usize,
    omitted_text_entries: usize,
    retained_text_finding_count: usize,
    retained_text_finding_bytes: usize,
    omitted_text_finding_count: usize,
    omitted_text_finding_bytes: usize,
}

impl DiagnosisSnapshot {
    // Neutral remote events may contribute edges without supplying diagnosis evidence.
    // Let the parser preserve validated record numbers for local event IDs.
    fn mask_event_origins(&mut self, timeline: &UnifiedTimeline) {
        use cmtraceopen_parser::unified_timeline::TimelineOrigin;
        let mut referenced = HashSet::new();
        for edge in &self.timeline_edges {
            for id in std::iter::once(&edge.left)
                .chain(edge.right.iter())
                .chain(&edge.candidate_ids)
                .chain(edge.evidence.iter().map(|item| &item.origin_id))
            {
                referenced.insert(id.as_str());
            }
        }
        for gap in &self.timeline_coverage_gaps {
            referenced.insert(gap.source.as_str());
        }
        if referenced.is_empty() {
            return;
        }
        let mut replacements = HashMap::new();
        let origins = timeline
            .items
            .iter()
            .map(|item| &item.origin)
            .chain(timeline.unplaced.iter().map(|item| &item.origin));
        for (index, origin) in origins.enumerate() {
            let TimelineOrigin::Event {
                stable_id, source, ..
            } = origin
            else {
                continue;
            };
            if referenced.contains(stable_id.as_str())
                && cmtraceopen_parser::diagnosis::redacted_remote_source_label(source).is_some()
            {
                replacements.entry(stable_id.as_str()).or_insert(index + 1);
            }
        }
        drop(referenced);
        let project = |id: &mut String| {
            if let Some(row) = replacements.get(id.as_str()) {
                *id = format!("event:{row}");
                return true;
            }
            false
        };
        for edge in &mut self.timeline_edges {
            project(&mut edge.left);
            for id in edge.right.iter_mut().chain(&mut edge.candidate_ids) {
                project(id);
            }
            for item in &mut edge.evidence {
                if project(&mut item.origin_id) && item.field == "providerChannelEventRecord" {
                    // This composite key embeds the original remote source.
                    item.value = cmtraceopen_parser::diagnosis::REDACTED_REMOTE_HOST.into();
                }
            }
        }
        for gap in &mut self.timeline_coverage_gaps {
            project(&mut gap.source);
        }
    }

    fn summarize(self, coverage_gaps: Vec<EvtxCoverageGap>) -> DiagnosisSummary {
        let mut findings = self.text_findings;
        let mut tail_summary_ids = HashSet::new();
        let mut exact_details = HashMap::new();
        for (position, gap) in coverage_gaps.into_iter().enumerate() {
            let is_tail_summary = gap.kind == EvtxCoverageGapKind::TailDiagnosticsCoalesced;
            let numbered_loss = matches!(
                gap.kind,
                EvtxCoverageGapKind::TailReceiptMissing | EvtxCoverageGapKind::TailDelivery
            ) && gap.tail_sequence.is_some()
                && gap.chunk_id.is_none()
                && gap.event_record_id.is_none()
                && gap.event_record_id_text.is_none();
            let remote = gap.remote_machine.is_some();
            let mut finding = diagnosis_finding_for_input_gap(position, gap);
            if remote {
                // A constant mask must not collapse separate sources with equal counts.
                let row = format!("/row-{position}");
                finding.finding_id.push_str(&row);
                finding.coverage_gaps[0].id.push_str(&row);
            }
            if is_tail_summary {
                tail_summary_ids.insert(finding.coverage_gaps[0].id.clone());
            }
            if is_tail_summary || numbered_loss {
                let generated = &finding.coverage_gaps[0];
                exact_details.insert(generated.id.clone(), generated.detail.clone());
            }
            findings.push(finding);
        }
        // These validators report fixed field labels and limits without copying input values.
        let mut remember_totals = |totals: &[DiagnosisFinding]| {
            for gap in totals.iter().flat_map(|finding| &finding.coverage_gaps) {
                exact_details.insert(gap.id.clone(), gap.detail.clone());
            }
        };
        remember_totals(&self.identity_findings);
        remember_totals(&self.diagnosis_input_findings);
        findings.extend(self.identity_findings);
        findings.extend(self.diagnosis_input_findings);
        findings.extend(self.timeline_coverage_gaps.iter().map(|gap| {
            cmtraceopen_parser::diagnosis::finding_for_coverage(
                format!("timeline:{}", gap.source),
                timeline_coverage_state(&gap.reason),
                gap.reason.clone(),
            )
        }));
        let cap_start = findings.len();
        append_diagnosis_cap_finding(
            &mut findings,
            "archive-text-records",
            self.omitted_archive_text_records,
            MAX_DIAGNOSIS_ARCHIVE_TEXT_RECORDS,
            "archive text records",
        );
        append_diagnosis_cap_finding(
            &mut findings,
            "text-entries",
            self.omitted_text_entries,
            MAX_DIAGNOSIS_TEXT_ENTRIES,
            "supplied text entries",
        );
        append_diagnosis_cap_finding(
            &mut findings,
            "timeline-correlation-edges",
            self.timeline_edge_count
                .saturating_sub(MAX_DIAGNOSIS_TIMELINE_EDGES),
            MAX_DIAGNOSIS_TIMELINE_EDGES,
            "timeline correlation edges",
        );
        if self.omitted_text_finding_count > 0 {
            findings.push(cmtraceopen_parser::diagnosis::finding_for_coverage(
                TEXT_DIAGNOSIS_PROJECTION_SOURCE,
                CoverageState::Capped,
                format!(
                    "{} text-log diagnosis findings ({} serialized bytes) were omitted after retaining {} findings ({} serialized bytes) within the {}-byte diagnosis budget.",
                    self.omitted_text_finding_count,
                    self.omitted_text_finding_bytes,
                    self.retained_text_finding_count,
                    self.retained_text_finding_bytes,
                    MAX_DIAGNOSIS_RETAINED_TEXT_FINDING_BYTES,
                ),
            ));
        }
        remember_totals(&findings[cap_start..]);
        let (mut summary, omitted_masks) = self
            .event_projection
            .into_summary_with_masks(findings, self.timeline_edges);
        // Reserve space for typed totals and refusals ahead of ordinary gaps.
        // Keep actionable findings ahead of duplicate coverage details under pressure.
        let priority = |gap: &CoverageGap| {
            if tail_summary_ids.contains(&gap.id) {
                1
            } else if gap.state == CoverageState::AccessDenied {
                2
            } else {
                3
            }
        };
        if !tail_summary_ids.is_empty()
            || summary.coverage_gaps.len() >= MAX_DIAGNOSIS_RESPONSE_ROWS
        {
            summary.coverage_gaps.sort_by_key(priority);
        }
        if summary.findings.len() >= MAX_DIAGNOSIS_RESPONSE_ROWS {
            summary.findings.sort_by_key(|finding| {
                if finding.class == FindingClass::CoverageGap {
                    finding.coverage_gaps.first().map_or(3, priority)
                } else {
                    0
                }
            });
        }
        bound_diagnosis_response(summary, &exact_details, omitted_masks)
    }
}

fn sanitize_malformed_timeline_record(record: &mut EvtxRecord) {
    record.activity_id = None;
    record.related_activity_id = None;
    record.session_id = None;
    record.device_id = None;
    record.user_id = None;
    record.user_sid = None;
    record.process_id = None;
    record.process_start_time = None;
    if let std::borrow::Cow::Owned(masked) = super::timeline::masked_event_summary(record) {
        record.message = masked;
    }
    record.event_data.clear();
    record.mapped.clear();
    record.raw_xml.clear();
    if record.event_record_id > 0 && record.event_record_id <= MAX_SAFE_EVENT_RECORD_ID {
        record.event_record_id_text = Some(record.event_record_id.to_string());
    } else {
        record.event_record_id = 0;
        record.event_record_id_text = None;
    }
}

fn serialized_array_bytes<'a, T: Serialize + 'a>(
    rows: impl IntoIterator<Item = &'a T>,
) -> Result<usize, String> {
    let mut serialized_bytes = 2usize;
    for (index, row) in rows.into_iter().enumerate() {
        let row_bytes = serde_json::to_vec(row)
            .map_err(|error| format!("event-log analysis row serialization failed: {error}"))?
            .len();
        serialized_bytes = serialized_bytes
            .saturating_add(usize::from(index > 0))
            .saturating_add(row_bytes);
    }
    Ok(serialized_bytes)
}

fn valid_transport_message_notice(message: &str, original_bytes: Option<u64>) -> bool {
    original_bytes.is_some()
        && message
            .strip_prefix("Message omitted by the analysis transport limit …[truncated:")
            .and_then(|digest| digest.strip_suffix(']'))
            .is_some_and(|digest| {
                digest.len() == 16 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
}

fn validate_analysis_chunk(
    records: &[EventLogAnalysisRecordInput],
    entries: &[EventLogAnalysisLogEntryInput],
) -> Result<(), String> {
    let row_count = records.len().saturating_add(entries.len());
    if row_count > MAX_ANALYSIS_APPEND_ROWS {
        return Err(format!(
            "event-log analysis chunk contains {row_count} rows; at most {MAX_ANALYSIS_APPEND_ROWS} are allowed"
        ));
    }
    for input in records {
        if let Some(id) = input.projected_enrollment_id.as_deref() {
            if input.original_serialized_bytes.is_none()
                || input.record.origin_kind != EvtxOriginKind::Event
                || cmtraceopen_parser::unified_timeline::normalized_enrollment_id(id).as_deref()
                    != Some(id)
            {
                return Err("invalid projected enrollment hint".to_string());
            }
        }
        if input.message_omitted
            && !valid_transport_message_notice(
                &input.record.message,
                input.original_serialized_bytes,
            )
        {
            return Err("invalid omitted event message projection".to_string());
        }
        if let Some(original_serialized_bytes) = input.original_serialized_bytes {
            if original_serialized_bytes == 0
                || original_serialized_bytes > MAX_SAFE_EVENT_RECORD_ID
            {
                return Err(
                    "projected record originalSerializedBytes must be a positive JavaScript-safe integer"
                        .to_string(),
                );
            }
            let retained_bytes = usize_to_u64(
                serde_json::to_vec(&input.record)
                    .map_err(|error| {
                        format!("projected event record serialization failed: {error}")
                    })?
                    .len(),
            );
            if original_serialized_bytes <= retained_bytes {
                return Err(
                    "projected record originalSerializedBytes must exceed the retained record size"
                        .to_string(),
                );
            }
        }
    }
    for input in entries {
        if input.message_omitted
            && !valid_transport_message_notice(
                &input.entry.message,
                input.original_serialized_bytes,
            )
        {
            return Err("invalid omitted log message projection".to_string());
        }
        if let Some(original_serialized_bytes) = input.original_serialized_bytes {
            if original_serialized_bytes == 0
                || original_serialized_bytes > MAX_SAFE_EVENT_RECORD_ID
            {
                return Err(
                    "projected log entry originalSerializedBytes must be a positive JavaScript-safe integer"
                        .to_string(),
                );
            }
            let retained_bytes = usize_to_u64(
                serde_json::to_vec(&input.entry)
                    .map_err(|error| format!("projected log entry serialization failed: {error}"))?
                    .len(),
            );
            if original_serialized_bytes <= retained_bytes {
                return Err(
                    "projected log entry originalSerializedBytes must exceed the retained entry size"
                        .to_string(),
                );
            }
        }
    }
    let serialized_bytes = if records.is_empty() {
        serialized_array_bytes(entries)?
    } else if entries.is_empty() {
        serialized_array_bytes(records)?
    } else {
        serialized_array_bytes(records)?.saturating_add(serialized_array_bytes(entries)?)
    };
    if serialized_bytes > MAX_ANALYSIS_APPEND_BYTES {
        return Err(format!(
            "event-log analysis chunk exceeds the {MAX_ANALYSIS_APPEND_BYTES}-byte envelope limit"
        ));
    }
    Ok(())
}

fn grouped_identity_gap_detail(detail: &str, count: usize) -> String {
    let label = if count == 1 {
        "record was"
    } else {
        "records were"
    };
    format!(
        "{count} event {label} excluded from diagnosis because {detail}; timeline rows were retained."
    )
}

#[derive(Default)]
struct DiagnosisDisplayProjectionStats {
    compacted_text_fields: usize,
    omitted_nested_rows: usize,
}

fn display_text_digest(value: &str) -> String {
    let mut digest = 2_166_136_261_u32;
    for &byte in value.as_bytes() {
        digest = (digest ^ u32::from(byte)).wrapping_mul(16_777_619);
    }
    format!("{digest:08x}")
}

fn compact_display_text(value: &mut String, stats: &mut DiagnosisDisplayProjectionStats) {
    if value.len() <= MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES {
        if value.as_str()
            == cmtraceopen_parser::intune::apps::windows::common::REDACTION_OVERSIZE_MARKER
        {
            stats.compacted_text_fields += 1;
        }
        return;
    }
    let suffix = format!(
        "...[{} bytes; digest={}]",
        value.len(),
        display_text_digest(value)
    );
    let max_prefix = MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES.saturating_sub(suffix.len());
    let end = diagnosis_display_text_prefix(value, max_prefix).len();
    value.truncate(end);
    value.push_str(&suffix);
    stats.compacted_text_fields += 1;
}

fn compact_optional_display_text(
    value: &mut Option<String>,
    stats: &mut DiagnosisDisplayProjectionStats,
) {
    if let Some(value) = value {
        compact_display_text(value, stats);
    }
}

fn truncate_nested<T>(rows: &mut Vec<T>, stats: &mut DiagnosisDisplayProjectionStats) {
    if rows.len() > MAX_DIAGNOSIS_NESTED_ROWS {
        stats.omitted_nested_rows += rows.len() - MAX_DIAGNOSIS_NESTED_ROWS;
        rows.truncate(MAX_DIAGNOSIS_NESTED_ROWS);
    }
}

fn truncate_finding_details(
    finding: &mut DiagnosisFinding,
    stats: &mut DiagnosisDisplayProjectionStats,
) {
    truncate_nested(&mut finding.recommended_checks, stats);
    let evidence_before = finding.evidence.len();
    truncate_nested(&mut finding.evidence, stats);
    finding.evidence_omitted = finding
        .evidence_omitted
        .saturating_add(evidence_before - finding.evidence.len());
    truncate_nested(&mut finding.coverage_gaps, stats);
    for gap in &mut finding.coverage_gaps {
        truncate_nested(&mut gap.evidence, stats);
    }
}

fn truncate_diagnosis_detail_rows(
    summary: &mut DiagnosisSummary,
    stats: &mut DiagnosisDisplayProjectionStats,
) {
    for finding in &mut summary.findings {
        truncate_finding_details(finding, stats);
    }
    for gap in &mut summary.coverage_gaps {
        truncate_nested(&mut gap.evidence, stats);
    }
    for edge in &mut summary.correlations {
        truncate_nested(&mut edge.candidate_ids, stats);
        truncate_nested(&mut edge.evidence, stats);
    }
    for event in &mut summary.events {
        truncate_nested(&mut event.evidence, stats);
        truncate_nested(&mut event.findings, stats);
        truncate_nested(&mut event.error_tokens, stats);
        for finding in &mut event.findings {
            truncate_finding_details(finding, stats);
        }
    }
}

fn compact_evidence(reference: &mut EvidenceRef, stats: &mut DiagnosisDisplayProjectionStats) {
    match reference {
        EvidenceRef::Event(value) => {
            compact_display_text(&mut value.source, stats);
            compact_display_text(&mut value.provider, stats);
            compact_optional_display_text(&mut value.record_id_text, stats);
            compact_optional_display_text(&mut value.fallback_identity, stats);
            compact_optional_display_text(&mut value.machine, stats);
            compact_optional_display_text(&mut value.channel, stats);
            compact_optional_display_text(&mut value.activity_id, stats);
        }
        EvidenceRef::TextLog(value) => {
            compact_display_text(&mut value.source, stats);
            compact_display_text(&mut value.file_path, stats);
        }
        _ => {}
    }
}

fn compact_coverage_gap(gap: &mut CoverageGap, stats: &mut DiagnosisDisplayProjectionStats) {
    compact_display_text(&mut gap.id, stats);
    compact_display_text(&mut gap.source, stats);
    compact_display_text(&mut gap.detail, stats);
    for evidence in &mut gap.evidence {
        compact_evidence(evidence, stats);
    }
}

fn compact_finding(finding: &mut DiagnosisFinding, stats: &mut DiagnosisDisplayProjectionStats) {
    compact_display_text(&mut finding.finding_id, stats);
    compact_display_text(&mut finding.title, stats);
    compact_display_text(&mut finding.summary, stats);
    for check in &mut finding.recommended_checks {
        compact_display_text(check, stats);
    }
    for evidence in &mut finding.evidence {
        compact_evidence(evidence, stats);
    }
    for gap in &mut finding.coverage_gaps {
        compact_coverage_gap(gap, stats);
    }
}

fn compact_correlation(edge: &mut CorrelationEdge, stats: &mut DiagnosisDisplayProjectionStats) {
    compact_display_text(&mut edge.left, stats);
    compact_optional_display_text(&mut edge.right, stats);
    for candidate in &mut edge.candidate_ids {
        compact_display_text(candidate, stats);
    }
    for evidence in &mut edge.evidence {
        compact_display_text(&mut evidence.origin_id, stats);
        compact_display_text(&mut evidence.field, stats);
        compact_display_text(&mut evidence.value, stats);
    }
}

fn compact_event(event: &mut EventDiagnosis, stats: &mut DiagnosisDisplayProjectionStats) {
    for evidence in &mut event.evidence {
        compact_evidence(evidence, stats);
    }
    for finding in &mut event.findings {
        compact_finding(finding, stats);
    }
    for token in &mut event.error_tokens {
        compact_display_text(&mut token.raw, stats);
        compact_optional_display_text(&mut token.hex, stats);
        compact_optional_display_text(&mut token.description, stats);
        compact_optional_display_text(&mut token.category, stats);
    }
}

fn compact_diagnosis_details(
    summary: &mut DiagnosisSummary,
    stats: &mut DiagnosisDisplayProjectionStats,
) {
    compact_display_text(&mut summary.overview.outcome, stats);
    compact_display_text(&mut summary.overview.headline, stats);
    for finding in &mut summary.findings {
        compact_finding(finding, stats);
    }
    for evidence in &mut summary.evidence {
        compact_evidence(evidence, stats);
    }
    for gap in &mut summary.coverage_gaps {
        compact_coverage_gap(gap, stats);
    }
    for correlation in &mut summary.correlations {
        compact_correlation(correlation, stats);
    }
    for event in &mut summary.events {
        compact_event(event, stats);
    }
}

fn projection_detail(
    summary: &DiagnosisSummary,
    totals: [usize; 5],
    stats: &DiagnosisDisplayProjectionStats,
) -> String {
    let correlation_notice = if summary.correlations.len() < totals[3] {
        " Some correlations were omitted."
    } else {
        ""
    };
    format!(
        "Bounded diagnosis response omitted {} of {} findings, {} of {} evidence references, {} of {} coverage gaps, and {} of {} diagnosed events.{correlation_notice} It compacted {} oversized text fields and omitted {} nested detail rows. The serialized response is limited to {} bytes.",
        totals[0].saturating_sub(summary.findings.len()),
        totals[0],
        totals[1].saturating_sub(summary.evidence.len()),
        totals[1],
        totals[2].saturating_sub(summary.coverage_gaps.len()),
        totals[2],
        totals[4].saturating_sub(summary.events.len()),
        totals[4],
        stats.compacted_text_fields,
        stats.omitted_nested_rows,
        MAX_DIAGNOSIS_RESPONSE_BYTES,
    )
}

fn update_projection_detail(
    summary: &mut DiagnosisSummary,
    totals: [usize; 5],
    stats: &DiagnosisDisplayProjectionStats,
) {
    let finding = cmtraceopen_parser::diagnosis::finding_for_coverage(
        DIAGNOSIS_RESPONSE_PROJECTION_SOURCE,
        CoverageState::Capped,
        projection_detail(summary, totals, stats),
    );
    let gap = finding
        .coverage_gaps
        .first()
        .cloned()
        .expect("coverage finding owns one gap");
    summary.findings[0] = finding;
    summary.coverage_gaps[0] = gap;
}

fn pop_largest_detail_row(summary: &mut DiagnosisSummary) -> Option<usize> {
    let mut candidates = Vec::with_capacity(5);
    if summary.findings.len() > 1 {
        candidates.push((
            serde_json::to_vec(summary.findings.last()?).ok()?.len(),
            0usize,
        ));
    }
    if !summary.evidence.is_empty() {
        candidates.push((
            serde_json::to_vec(summary.evidence.last()?).ok()?.len(),
            1usize,
        ));
    }
    if summary.coverage_gaps.len() > 1 {
        candidates.push((
            serde_json::to_vec(summary.coverage_gaps.last()?)
                .ok()?
                .len(),
            2usize,
        ));
    }
    if !summary.correlations.is_empty() {
        candidates.push((
            serde_json::to_vec(summary.correlations.last()?).ok()?.len(),
            3usize,
        ));
    }
    if !summary.events.is_empty() {
        candidates.push((
            serde_json::to_vec(summary.events.last()?).ok()?.len(),
            4usize,
        ));
    }
    let (bytes, section) = candidates.into_iter().max_by_key(|value| value.0)?;
    match section {
        0 => {
            summary.findings.pop();
        }
        1 => {
            summary.evidence.pop();
        }
        2 => {
            summary.coverage_gaps.pop();
        }
        3 => {
            summary.correlations.pop();
        }
        4 => {
            summary.events.pop();
        }
        _ => unreachable!("known diagnosis section"),
    }
    Some(bytes.saturating_add(1))
}

fn bound_diagnosis_response(
    summary: DiagnosisSummary,
    exact_details: &HashMap<String, String>,
    omitted_masks: OmittedEventMasks,
) -> DiagnosisSummary {
    let actionable_finding_count = summary
        .findings
        .iter()
        .filter(|finding| !matches!(finding.class, FindingClass::CoverageGap))
        .count();
    let error_token_event_count = summary
        .events
        .iter()
        .filter(|event| !event.error_tokens.is_empty())
        .count();
    let original_totals = [
        summary.findings.len(),
        summary.evidence.len(),
        summary.coverage_gaps.len(),
        summary.correlations.len(),
        summary.events.len(),
    ];
    // Only restore fixed messages generated from validated numbers. A host can
    // have the same spelling as an omission count or missing batch sequence.
    let generated = |gap: &CoverageGap| exact_details.get(&gap.id) == Some(&gap.detail);
    let tail_details = summary
        .coverage_gaps
        .iter()
        .take(MAX_DIAGNOSIS_RESPONSE_ROWS)
        .enumerate()
        .filter(|(_, gap)| generated(gap))
        .map(|(index, gap)| (index, gap.detail.clone()))
        .collect::<Vec<_>>();
    let tail_finding_details = summary
        .findings
        .iter()
        .take(MAX_DIAGNOSIS_RESPONSE_ROWS)
        .enumerate()
        .filter_map(|(index, finding)| {
            let [gap] = finding.coverage_gaps.as_slice() else {
                return None;
            };
            (finding.class == FindingClass::CoverageGap
                && generated(gap)
                && finding.summary == gap.detail)
                .then(|| (index, gap.detail.clone()))
        })
        .collect::<Vec<_>>();
    let mut display_stats = DiagnosisDisplayProjectionStats::default();
    let mut summary = cmtraceopen_parser::diagnosis::redacted_display_projection_with_masks(
        summary,
        omitted_masks,
        |summary| {
            summary.findings.truncate(MAX_DIAGNOSIS_RESPONSE_ROWS);
            summary.evidence.truncate(MAX_DIAGNOSIS_RESPONSE_ROWS);
            summary.coverage_gaps.truncate(MAX_DIAGNOSIS_RESPONSE_ROWS);
            summary.correlations.truncate(MAX_DIAGNOSIS_RESPONSE_ROWS);
            summary.events.truncate(MAX_DIAGNOSIS_RESPONSE_ROWS);
            truncate_diagnosis_detail_rows(summary, &mut display_stats);
        },
    );
    for (index, detail) in tail_details {
        summary.coverage_gaps[index].detail = detail;
    }
    for (index, detail) in tail_finding_details {
        let finding = &mut summary.findings[index];
        finding.summary.clone_from(&detail);
        finding.coverage_gaps[0].detail = detail;
    }
    compact_diagnosis_details(&mut summary, &mut display_stats);
    let row_projection = original_totals
        .into_iter()
        .any(|count| count > MAX_DIAGNOSIS_RESPONSE_ROWS);
    let needs_projection = row_projection
        || display_stats.compacted_text_fields > 0
        || display_stats.omitted_nested_rows > 0
        || serialized_len(&summary).unwrap_or(usize::MAX) > MAX_DIAGNOSIS_RESPONSE_BYTES;
    let projection_rows = usize::from(needs_projection);
    let totals = [
        original_totals[0].saturating_add(projection_rows),
        original_totals[1],
        original_totals[2].saturating_add(projection_rows),
        original_totals[3],
        original_totals[4],
    ];
    if needs_projection {
        summary
            .findings
            .truncate(MAX_DIAGNOSIS_RESPONSE_ROWS.saturating_sub(1));
        summary
            .coverage_gaps
            .truncate(MAX_DIAGNOSIS_RESPONSE_ROWS.saturating_sub(1));
        let placeholder = cmtraceopen_parser::diagnosis::finding_for_coverage(
            DIAGNOSIS_RESPONSE_PROJECTION_SOURCE,
            CoverageState::Capped,
            String::new(),
        );
        let placeholder_gap = placeholder.coverage_gaps[0].clone();
        summary.findings.insert(0, placeholder);
        summary.coverage_gaps.insert(0, placeholder_gap);
        update_projection_detail(&mut summary, totals, &display_stats);

        let mut estimated_bytes = serialized_len(&summary).unwrap_or(usize::MAX);
        let target_bytes = MAX_DIAGNOSIS_RESPONSE_BYTES.saturating_sub(16 * 1024);
        while estimated_bytes > target_bytes {
            let Some(removed_bytes) = pop_largest_detail_row(&mut summary) else {
                break;
            };
            estimated_bytes = estimated_bytes.saturating_sub(removed_bytes);
        }
        update_projection_detail(&mut summary, totals, &display_stats);
        while serialized_len(&summary).unwrap_or(usize::MAX) > MAX_DIAGNOSIS_RESPONSE_BYTES {
            if pop_largest_detail_row(&mut summary).is_none() {
                break;
            }
            update_projection_detail(&mut summary, totals, &display_stats);
        }
    }

    summary.overview.finding_count = totals[0];
    summary.overview.actionable_finding_count = actionable_finding_count;
    summary.overview.coverage_gap_count = totals[2];
    summary.overview.evidence_count = totals[1];
    summary.overview.correlation_count = totals[3];
    summary.overview.error_token_event_count = error_token_event_count;
    if needs_projection {
        while serialized_len(&summary).unwrap_or(usize::MAX) > MAX_DIAGNOSIS_RESPONSE_BYTES {
            if pop_largest_detail_row(&mut summary).is_none() {
                break;
            }
            update_projection_detail(&mut summary, totals, &display_stats);
        }
    }
    debug_assert!(
        serialized_len(&summary).unwrap_or(usize::MAX) <= MAX_DIAGNOSIS_RESPONSE_BYTES,
        "diagnosis response projection must fit the serialized byte budget"
    );
    summary
}

fn serialized_len<T: Serialize>(value: &T) -> Result<usize, String> {
    serde_json::to_vec(value)
        .map(|encoded| encoded.len())
        .map_err(|error| format!("event-log analysis response serialization failed: {error}"))
}

/// Converts a row offset; `resource` names what is being paged in the error text.
fn validated_timeline_offset(offset: u64, resource: &str) -> Result<usize, String> {
    usize::try_from(offset).map_err(|_| format!("{resource} offset is not representable"))
}

/// Validates a row limit; `resource` names what is being paged in the error text.
fn validated_timeline_limit(limit: u32, resource: &str) -> Result<usize, String> {
    let limit =
        usize::try_from(limit).map_err(|_| format!("{resource} limit is not representable"))?;
    if limit == 0 || limit > MAX_ANALYSIS_TIMELINE_PAGE_ITEMS {
        return Err(format!(
            "{resource} limit must be between 1 and {MAX_ANALYSIS_TIMELINE_PAGE_ITEMS}"
        ));
    }
    Ok(limit)
}

/// Selects the longest prefix of `rows` whose serialized array still fits the page byte budget.
///
/// `empty_envelope_bytes` is the size of the response with no rows (and with every variable-width
/// field already reserved at its widest). Each row is checked against `max_row_bytes` first, so a
/// stored row that breaks its projection invariant is an error rather than a silent skip. At least
/// one row is always selected when `rows` is non-empty, so a caller can always make progress.
/// Rows are never skipped: the selected rows are exactly `rows[..returned]`.
fn select_bounded_prefix<T: Serialize>(
    rows: &[T],
    empty_envelope_bytes: usize,
    max_row_bytes: usize,
    row_label: &str,
) -> Result<usize, String> {
    let mut serialized_row_bytes = 0usize;
    let mut selected = 0usize;
    for row in rows {
        let row_bytes = serde_json::to_vec(row)
            .map_err(|error| format!("{row_label} serialization failed: {error}"))?
            .len();
        if row_bytes > max_row_bytes {
            return Err(format!(
                "stored {row_label} exceeds the {max_row_bytes}-byte projection invariant"
            ));
        }
        let separator_bytes = usize::from(selected > 0);
        let projected_bytes = empty_envelope_bytes
            .saturating_add(serialized_row_bytes)
            .saturating_add(separator_bytes)
            .saturating_add(row_bytes);
        if selected > 0 && projected_bytes > MAX_ANALYSIS_TIMELINE_PAGE_BYTES {
            break;
        }
        serialized_row_bytes = serialized_row_bytes
            .saturating_add(separator_bytes)
            .saturating_add(row_bytes);
        selected += 1;
    }
    Ok(selected)
}

/// Sets `serialized_bytes` to the exact self-inclusive serialized size of the response.
fn converge_serialized_bytes<T: Serialize>(
    response: &mut T,
    get: impl Fn(&T) -> u64,
    set: impl Fn(&mut T, u64),
) -> Result<(), String> {
    for _ in 0..4 {
        let serialized_bytes = usize_to_u64(serialized_len(response)?);
        if get(response) == serialized_bytes {
            return Ok(());
        }
        set(response, serialized_bytes);
    }
    Err("analysis response serialized byte size did not converge".to_string())
}

fn project_coverage_gap_sources(
    gaps: &[TimelineCoverageGap],
    start: usize,
    envelope_bytes: usize,
) -> Result<EventLogAnalysisCoverageGapSources, String> {
    let names: BTreeSet<_> = gaps.iter().map(|gap| gap.source.as_str()).collect();
    let total_sources = usize_to_u64(names.len());
    let mut sources = Vec::new();
    let mut remaining_bytes = MAX_ANALYSIS_COVERAGE_GAP_SOURCE_BYTES - 2 - envelope_bytes;
    for source in names
        .into_iter()
        .skip(start)
        .take(MAX_ANALYSIS_COVERAGE_GAP_SOURCES)
    {
        let row = EventLogAnalysisCoverageGapSource {
            source: source.to_string(),
        };
        let row_bytes = serialized_len(&row)?.saturating_add(1);
        if row_bytes > remaining_bytes {
            break;
        }
        remaining_bytes -= row_bytes;
        sources.push(row);
    }
    Ok(EventLogAnalysisCoverageGapSources {
        sources,
        total_sources,
    })
}

fn bounded_preview<'a, T: Clone + Serialize + 'a>(
    rows: impl IntoIterator<Item = &'a T>,
    remaining_bytes: &mut usize,
) -> Vec<T> {
    let mut preview = Vec::new();
    for row in rows.into_iter().take(MAX_ANALYSIS_TIMELINE_PREVIEW_ITEMS) {
        let Ok(encoded) = serde_json::to_vec(row) else {
            break;
        };
        let row_bytes = encoded.len().saturating_add(1);
        if row_bytes > *remaining_bytes {
            break;
        }
        preview.push(row.clone());
        *remaining_bytes = remaining_bytes.saturating_sub(row_bytes);
    }
    preview
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn validate_session_id(session_id: &str) -> Result<(), String> {
    if session_id.is_empty()
        || session_id.len() > MAX_ANALYSIS_SESSION_ID_BYTES
        || session_id.chars().any(char::is_control)
    {
        return Err("invalid event-log analysis session ID".to_string());
    }
    Ok(())
}

fn prune_stale_analysis_sessions(sessions: &mut EventLogAnalysisSessionRegistry, now: Instant) {
    sessions.retain(|_, entry| {
        now.saturating_duration_since(entry.last_access) < ANALYSIS_SESSION_IDLE_TTL
    });
}

fn insert_analysis_session(
    sessions: &mut EventLogAnalysisSessionRegistry,
    id: String,
    session: SharedEventLogAnalysisSession,
    owner: SessionOwner,
    now: Instant,
) -> Result<(), String> {
    prune_stale_analysis_sessions(sessions, now);
    if sessions.len() >= MAX_ANALYSIS_SESSIONS {
        return Err(format!(
            "event-log analysis session capacity of {MAX_ANALYSIS_SESSIONS} is in use; close an existing analysis session and retry"
        ));
    }
    sessions.insert(
        id,
        EventLogAnalysisSessionEntry {
            owner,
            session,
            last_access: now,
        },
    );
    Ok(())
}

fn access_analysis_session(
    sessions: &mut EventLogAnalysisSessionRegistry,
    session_id: &str,
    owner: &SessionOwner,
    now: Instant,
) -> Option<SharedEventLogAnalysisSession> {
    let session = sessions
        .get_mut(session_id)
        .filter(|entry| &entry.owner == owner)
        .map(|entry| {
            entry.last_access = now;
            entry.session.clone()
        })?;
    prune_stale_analysis_sessions(sessions, now);
    Some(session)
}

/// Looks a session up in the registry it is given.
///
/// Taking the registry rather than the whole app state lets a blocking task own the lookup: the
/// access bookkeeping prunes stale sessions, so the lock can drop a session's buffers before it
/// releases. Every caller that runs on the async executor goes through `spawn_blocking` first.
fn find_session_in(
    sessions: &Mutex<EventLogAnalysisSessionRegistry>,
    session_id: &str,
    owner: &SessionOwner,
) -> Result<SharedEventLogAnalysisSession, String> {
    validate_session_id(session_id)?;
    let mut guard = sessions
        .lock()
        .map_err(|_| "event-log analysis session registry lock was poisoned".to_string())?;
    access_analysis_session(&mut guard, session_id, owner, Instant::now())
        .ok_or_else(|| "event-log analysis session was not found".to_string())
}

#[tauri::command]
pub fn evtx_create_analysis_session(
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisSessionStatus, String> {
    let id = uuid::Uuid::new_v4().to_string();
    let session = EventLogAnalysisSession::new(id.clone());
    let status = session.status();
    let owner = session_owner(&webview);
    let mut sessions = state
        .event_log_analysis_sessions
        .lock()
        .map_err(|_| "event-log analysis session registry lock was poisoned".to_string())?;
    insert_analysis_session(
        &mut sessions,
        id,
        Arc::new(Mutex::new(session)),
        owner,
        Instant::now(),
    )?;
    Ok(status)
}

#[tauri::command]
pub async fn evtx_append_analysis_chunk(
    session_id: String,
    records: Vec<EventLogAnalysisRecordInput>,
    entries: Vec<EventLogAnalysisLogEntryInput>,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisSessionStatus, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .append_inputs(records, entries)
    })
    .await
    .map_err(|error| format!("event-log analysis append task failed: {error}"))?
}

#[tauri::command]
pub async fn evtx_finalize_analysis_session(
    session_id: String,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisSessionStatus, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .finalize()
    })
    .await
    .map_err(|error| format!("event-log analysis finalize task failed: {error}"))?
}

#[tauri::command]
pub async fn evtx_query_analysis_timeline(
    session_id: String,
    offset: u64,
    limit: u32,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisTimelinePage, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .page(offset, limit)
    })
    .await
    .map_err(|error| format!("event-log analysis page task failed: {error}"))?
}

#[tauri::command]
pub async fn evtx_query_analysis_timeline_window(
    session_id: String,
    start_ms: i64,
    end_ms: i64,
    limit: u32,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisTimelineWindow, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .window(start_ms, end_ms, limit)
    })
    .await
    .map_err(|error| format!("event-log analysis window task failed: {error}"))?
}

#[tauri::command]
pub async fn evtx_query_analysis_timeline_origins(
    session_id: String,
    revision: u64,
    origin_ids: Vec<String>,
    offset: u32,
    occurrence_offset: u32,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisTimelineOriginPage, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .timeline_origins(revision, &origin_ids, offset, occurrence_offset)
    })
    .await
    .map_err(|error| format!("event-log analysis origin lookup task failed: {error}"))?
}

#[tauri::command]
pub async fn evtx_query_analysis_gap_sources(
    session_id: String,
    revision: u64,
    offset: u64,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisCoverageGapSourcePage, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .coverage_gap_source_page(revision, offset)
    })
    .await
    .map_err(|error| format!("event-log analysis gap source task failed: {error}"))?
}

#[tauri::command]
pub async fn evtx_query_analysis_edges(
    session_id: String,
    offset: u64,
    limit: u32,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EventLogAnalysisEdgePage, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .edge_page(offset, limit)
    })
    .await
    .map_err(|error| format!("event-log analysis edge task failed: {error}"))?
}

#[tauri::command]
pub async fn evtx_diagnose_analysis_session(
    session_id: String,
    coverage_gaps: Option<Vec<EvtxCoverageGap>>,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<DiagnosisSummary, String> {
    let coverage_gaps = coverage_gaps.unwrap_or_default();
    // Everything below the handle clone belongs off the async executor: the registry lookup runs the
    // stale-session prune, and the snapshot clones the bounded event projection, the text findings
    // and the identity findings. Only the handles are taken here, before the first await.
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        let snapshot = find_session_in(&sessions, &session_id, &owner)?
            .lock()
            .map_err(|_| "event-log analysis session lock was poisoned".to_string())?
            .diagnosis_snapshot_for_coverage(&coverage_gaps)?;
        // The session guard was released with the statement above, so the summary runs without it.
        Ok(snapshot.summarize(coverage_gaps))
    })
    .await
    .map_err(|error| format!("event-log analysis diagnosis task failed: {error}"))?
}

#[tauri::command]
pub fn evtx_close_analysis_session(
    session_id: String,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    close_session_in(
        &state.event_log_analysis_sessions,
        &session_id,
        &session_owner(&webview),
    )
}

type SessionOwner = (String, String);

fn session_owner(webview: &tauri::Webview) -> SessionOwner {
    (
        webview.window().label().to_owned(),
        webview.label().to_owned(),
    )
}

fn close_session_in(
    sessions: &Mutex<EventLogAnalysisSessionRegistry>,
    id: &str,
    owner: &SessionOwner,
) -> Result<(), String> {
    validate_session_id(id)?;
    let mut guard = sessions
        .lock()
        .map_err(|_| "event-log analysis session registry lock was poisoned")?;
    if guard.get(id).is_some_and(|entry| &entry.owner == owner) {
        guard.remove(id);
    }
    Ok(())
}

fn retire_analysis_sessions(
    registry: &mut EventLogAnalysisSessionRegistry,
    window: &str,
    webview: Option<&str>,
) {
    registry.retain(|_, entry| {
        entry.owner.0 != window || webview.is_some_and(|label| entry.owner.1 != label)
    });
}

pub(crate) fn retire_analysis_owner(state: &AppState, window: &str, webview: Option<&str>) {
    match state.event_log_analysis_sessions.lock() {
        Ok(mut registry) => retire_analysis_sessions(&mut registry, window, webview),
        Err(_) => {
            log::error!("event-log analysis session registry lock was poisoned during teardown")
        }
    }
}

#[tauri::command]
pub async fn evtx_render_analysis_report(
    webview: tauri::Webview,
    session_id: String,
    revision: u64,
    input_ordinals: Vec<usize>,
    scope: report::ReportScope,
    coverage_gaps: Vec<EvtxCoverageGap>,
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let owner = session_owner(&webview);
    let sessions = Arc::clone(&state.event_log_analysis_sessions);
    tokio::task::spawn_blocking(move || {
        let session = find_session_in(&sessions, &session_id, &owner)?;
        let prepared = {
            let guard = session
                .lock()
                .map_err(|_| "event-log analysis session lock was poisoned")?;
            guard.prepare_published_report(revision, &input_ordinals, scope, &coverage_gaps)?
        };
        let markdown = prepared.render(coverage_gaps)?;
        let current = find_session_in(&sessions, &session_id, &owner)?;
        if !Arc::ptr_eq(&session, &current) {
            return Err("Analysis session changed".into());
        }
        Ok(markdown)
    })
    .await
    .map_err(|_| "Analysis report task failed".to_string())?
}

#[cfg(test)]
mod tests {
    mod coverage_tests;
    mod ownership;

    use super::*;
    use crate::event_log::models::{EvtxField, EvtxLevel, EvtxOriginKind};

    mod remote_publication;
    mod report;

    fn record(id: u64, timestamp: i64, message: &str) -> EvtxRecord {
        EvtxRecord {
            id,
            event_record_id: id,
            event_record_id_text: Some(id.to_string()),
            file_header_record_id_text: None,
            timestamp: format!("2026-08-30T12:00:{:02}.000Z", id % 60),
            timestamp_epoch: Some(timestamp),
            provider: "Ordinary.Application.Provider".to_string(),
            channel: "Application".to_string(),
            event_channel: None,
            computer_missing: false,
            provider_missing: false,
            event_descriptor_missing: false,
            event_id: 100,
            event_id_missing: false,
            level: EvtxLevel::Information,
            computer: "TESTHOST".to_string(),
            message: message.to_string(),
            event_data: Vec::new(),
            insertion_strings: None,
            raw_xml: String::new(),
            source_label: "Live/Application".to_string(),
            origin_kind: EvtxOriginKind::Event,
            task: None,
            opcode: None,
            process_id: None,
            activity_id: None,
            related_activity_id: None,
            session_id: None,
            device_id: None,
            user_id: None,
            process_start_time: None,
            thread_id: None,
            user_sid: None,
            keywords: None,
            mapped: Vec::new(),
        }
    }

    fn mdm_success_record(id: u64) -> EvtxRecord {
        let mut record = record(id, id as i64, "Enrollment completed.");
        record.channel =
            "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into();
        record.provider =
            "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into();
        record.event_data = vec![EvtxField {
            name: "Status".into(),
            value: "Success".into(),
        }];
        record
    }

    fn shared_session(id: &str) -> SharedEventLogAnalysisSession {
        Arc::new(Mutex::new(EventLogAnalysisSession::new(id.to_string())))
    }

    #[test]
    fn registry_touches_requested_stale_session_and_prunes_other_stale_sessions() {
        let now = Instant::now();
        let stale = now
            .checked_sub(ANALYSIS_SESSION_IDLE_TTL + Duration::from_secs(1))
            .unwrap();
        let mut sessions = EventLogAnalysisSessionRegistry::new();
        sessions.insert(
            "requested".into(),
            EventLogAnalysisSessionEntry {
                owner: ("main".into(), "events".into()),
                session: shared_session("requested"),
                last_access: stale,
            },
        );
        sessions.insert(
            "other".into(),
            EventLogAnalysisSessionEntry {
                owner: ("main".into(), "events".into()),
                session: shared_session("other"),
                last_access: stale,
            },
        );

        assert!(access_analysis_session(
            &mut sessions,
            "requested",
            &("main".into(), "events".into()),
            now
        )
        .is_some());
        assert!(sessions.contains_key("requested"));
        assert!(!sessions.contains_key("other"));
        assert_eq!(sessions["requested"].last_access, now);
    }

    #[test]
    fn registry_rejects_capacity_until_a_stale_session_can_be_pruned() {
        let now = Instant::now();
        let mut sessions = EventLogAnalysisSessionRegistry::new();
        for index in 0..MAX_ANALYSIS_SESSIONS {
            let id = format!("session-{index}");
            insert_analysis_session(
                &mut sessions,
                id.clone(),
                shared_session(&id),
                ("main".into(), "events".into()),
                now,
            )
            .unwrap();
        }
        assert!(insert_analysis_session(
            &mut sessions,
            "overflow".into(),
            shared_session("overflow"),
            ("main".into(), "events".into()),
            now,
        )
        .unwrap_err()
        .contains("capacity"));

        sessions.get_mut("session-0").unwrap().last_access = now
            .checked_sub(ANALYSIS_SESSION_IDLE_TTL + Duration::from_secs(1))
            .unwrap();
        insert_analysis_session(
            &mut sessions,
            "replacement".into(),
            shared_session("replacement"),
            ("main".into(), "events".into()),
            now,
        )
        .unwrap();
        assert_eq!(sessions.len(), MAX_ANALYSIS_SESSIONS);
        assert!(!sessions.contains_key("session-0"));
        assert!(sessions.contains_key("replacement"));
    }

    #[test]
    fn thousands_of_ordinary_events_remain_neutral_and_paged() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        for chunk in 0..5 {
            let records = (0..1_000)
                .map(|index| {
                    let id = chunk * 1_000 + index + 1;
                    record(id, id as i64, "ordinary informational event")
                })
                .collect();
            session.append(records, Vec::new()).unwrap();
        }
        let status = session.finalize().unwrap();
        assert_eq!(status.total_items, 5_000);
        assert_eq!(status.event_items, 5_000);
        assert_eq!(status.log_items, 0);
        assert!(status.finalized);

        let first = session.page(0, 1_000).unwrap();
        let last = session.page(4_000, 1_000).unwrap();
        assert_eq!(first.items.len(), 1_000);
        assert_eq!(last.items.len(), 1_000);
        assert_eq!(first.total_items, 5_000);

        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert!(summary.findings.is_empty());
        assert!(summary.coverage_gaps.is_empty());
        assert!(summary.events.is_empty());
        assert!(summary.evidence.is_empty());
        assert_eq!(summary.overview.outcome, "noFindings");
    }

    #[test]
    fn relevant_overflow_is_counted_after_neutral_events_are_discarded() {
        let mut session =
            EventLogAnalysisSession::with_diagnosis_limit("test-session".to_string(), 2);
        let mut records = (1..=2_000)
            .map(|id| record(id, id as i64, "ordinary informational event"))
            .collect::<Vec<_>>();
        records.extend((2_001..=2_004).map(mdm_success_record));

        for chunk in records.chunks(MAX_ANALYSIS_APPEND_ROWS) {
            session.append(chunk.to_vec(), Vec::new()).unwrap();
        }
        session.finalize().unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());

        assert_eq!(summary.events.len(), 2);
        assert_eq!(summary.coverage_gaps.len(), 1);
        let gap = &summary.coverage_gaps[0];
        assert_eq!(
            gap.state,
            cmtraceopen_parser::diagnosis::CoverageState::Capped
        );
        assert_eq!(gap.source, "event-diagnosis-projection");
        assert!(gap
            .detail
            .starts_with("2 of 4 diagnostic-family event records ("));
        assert!(gap
            .detail
            .contains("were omitted after retaining 2 records ("));
        assert_eq!(summary.overview.outcome, "insufficientEvidence");
    }

    #[test]
    fn cumulative_input_can_exceed_one_ipc_budget_without_retaining_raw_xml() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let raw_xml = "x".repeat(250_000);
        for chunk in 0..10 {
            let records = (0..28)
                .map(|index| {
                    let id = chunk * 28 + index + 1;
                    let mut record = record(id, id as i64, "ordinary informational event");
                    record.raw_xml = raw_xml.clone();
                    record
                })
                .collect();
            session.append(records, Vec::new()).unwrap();
        }
        let status = session.finalize().unwrap();
        assert_eq!(status.total_items, 280);
        assert!(280usize.saturating_mul(raw_xml.len()) > 64 * 1024 * 1024);
        let page = session.page(0, 1).unwrap();
        assert_eq!(page.items[0].message, "ordinary informational event");
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert!(summary.events.is_empty());
        assert!(summary.evidence.is_empty());
        assert!(summary.coverage_gaps.is_empty());
    }

    #[test]
    fn oversized_ordinary_event_skips_diagnosis_only_validation_neutrally() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let mut ordinary = record(1, 1, &"ordinary ".repeat(40_000));
        ordinary.raw_xml = "x".repeat(400_000);

        session.append(vec![ordinary], Vec::new()).unwrap();
        let status = session.finalize().unwrap();

        assert_eq!(status.total_items, 1);
        let page = session.page(0, 1).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.items[0].message.len() <= super::super::timeline::MAX_TIMELINE_MESSAGE_BYTES);
        assert!(page
            .coverage_gaps_preview
            .iter()
            .any(|gap| gap.source == TIMELINE_ITEM_PROJECTION_SOURCE));
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert!(summary.findings.is_empty());
        assert!(summary.coverage_gaps.is_empty());
        assert!(summary.events.is_empty());
        assert_eq!(summary.overview.outcome, "noFindings");
    }

    #[test]
    fn projected_competitors_cannot_prove_an_exact_activity_pair() {
        use cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength;

        // Equal-length original XML can differ even when both projections are identical.
        let first: EventLogAnalysisRecordInput = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/projected-activity-event.json"
        ))
        .unwrap();
        let mut second = first.clone();
        second.record.id = 4;
        let peer = EventLogAnalysisRecordInput::complete(correlated_records(3).pop().unwrap());
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        session
            .append_inputs(vec![first, second, peer], Vec::new())
            .unwrap();
        let status = session.finalize().unwrap();
        assert_eq!(status.total_items, 3);
        let page = session.page(0, 3).unwrap();
        assert!(page
            .coverage_gaps_preview
            .iter()
            .any(|gap| gap.source == TIMELINE_TRANSPORT_PROJECTION_SOURCE));
        assert!(
            page.edges_preview
                .iter()
                .all(|edge| edge.strength != TimelineCorrelationStrength::Exact),
            "{:?}",
            page.edges_preview
        );
    }

    #[test]
    fn projected_peer_only_weakens_its_own_activity_after_replay() {
        use cmtraceopen_parser::unified_timeline::{
            correlate_timeline, TimelineCorrelationStrength,
        };

        let mut projected: EventLogAnalysisRecordInput = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/projected-activity-event.json"
        ))
        .unwrap();
        projected.record.id = 6;
        projected.record.event_record_id = 0;
        projected.record.event_record_id_text = None;
        let mut inputs = vec![projected];
        inputs.extend(
            correlated_records(5)
                .into_iter()
                .skip(1)
                .map(EventLogAnalysisRecordInput::complete),
        );
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        session.append_inputs(inputs, Vec::new()).unwrap();
        assert_eq!(session.finalize().unwrap().total_items, 5);
        let timeline = session.timeline.as_ref().unwrap();
        assert_eq!(timeline.edges.len(), 2);
        let pair = |activity: &str| {
            timeline
                .edges
                .iter()
                .find(|edge| edge.key.value == activity)
                .unwrap()
        };
        let affected = pair("{00000001-0000-0000-0000-000000000000}");
        assert_eq!(affected.strength, TimelineCorrelationStrength::Ambiguous);
        assert!(affected
            .coverage
            .gap
            .as_ref()
            .unwrap()
            .reason
            .contains("transport projection"));
        let unaffected = pair("{00000002-0000-0000-0000-000000000000}");
        assert_eq!(unaffected.strength, TimelineCorrelationStrength::Exact);
        assert!(unaffected.coverage.gap.is_none());

        let decoded: UnifiedTimeline =
            serde_json::from_slice(&serde_json::to_vec(timeline).unwrap()).unwrap();
        let (edges, _) = correlate_timeline(&decoded.items, &decoded.unplaced);
        assert_eq!(edges, timeline.edges);
    }

    #[test]
    fn projected_record_preserves_timeline_and_groups_diagnosis_uncertainty() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let mut projected = record(1, 1, "ordinary projected event");
        // The original oversized row had a conflicting EventData ActivityID, but transport
        // projection retained only the bounded System identity.
        projected.activity_id = Some("{system-activity}".into());
        let projected_bytes = serde_json::to_vec(&projected).unwrap().len() as u64;
        let original_bytes = 12 * 1024 * 1024_u64;

        session
            .append_inputs(
                vec![EventLogAnalysisRecordInput {
                    projected_enrollment_id: None,
                    record: projected,
                    original_serialized_bytes: Some(original_bytes),
                    message_omitted: false,
                }],
                Vec::new(),
            )
            .unwrap();
        let status = session.finalize().unwrap();
        assert_eq!(status.total_items, 1);
        assert_eq!(status.total_coverage_gaps, 1);
        let page = session.page(0, 1).unwrap();
        let timeline_gap = page
            .coverage_gaps_preview
            .iter()
            .find(|gap| gap.source == TIMELINE_TRANSPORT_PROJECTION_SOURCE)
            .expect("transport projection must remain visible to timeline correlation");
        assert!(timeline_gap
            .reason
            .contains("omitted identity or derived fields"));
        assert!(timeline_gap.reason.contains(&original_bytes.to_string()));
        assert!(timeline_gap.reason.contains(&projected_bytes.to_string()));

        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert!(summary.events.is_empty());
        let gap = summary
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == DIAGNOSIS_INPUT_PROJECTION_SOURCE)
            .expect("projected input must be honest about diagnosis uncertainty");
        assert!(gap.detail.contains("1 rows"));
        assert!(gap.detail.contains(&original_bytes.to_string()));
        assert!(gap.detail.contains(&projected_bytes.to_string()));
    }

    #[test]
    fn projected_log_entry_preserves_timeline_and_groups_diagnosis_uncertainty() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let projected = LogEntry {
            line_number: 7,
            message: "ordinary projected log entry".to_string(),
            timestamp: Some(1_000),
            file_path: "C:/logs/example.log".to_string(),
            ..LogEntry::default()
        };
        let retained_bytes = serde_json::to_vec(&projected).unwrap().len() as u64;
        let original_bytes = retained_bytes + 1_000_000;

        session
            .append_inputs(
                Vec::new(),
                vec![EventLogAnalysisLogEntryInput {
                    entry: projected,
                    original_serialized_bytes: Some(original_bytes),
                    message_omitted: false,
                }],
            )
            .unwrap();
        let status = session.finalize().unwrap();
        assert_eq!(status.total_items, 1);
        assert_eq!(status.total_coverage_gaps, 1);

        let page = session.page(0, 1).unwrap();
        assert_eq!(page.items.len(), 1);
        let timeline_gap = page
            .coverage_gaps_preview
            .iter()
            .find(|gap| gap.source == TIMELINE_TRANSPORT_PROJECTION_SOURCE)
            .expect("projected log entry must preserve transport uncertainty");
        assert!(timeline_gap.reason.contains("1 rows"));
        assert!(timeline_gap.reason.contains(&original_bytes.to_string()));
        assert!(timeline_gap.reason.contains(&retained_bytes.to_string()));

        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        let diagnosis_gap = summary
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == DIAGNOSIS_INPUT_PROJECTION_SOURCE)
            .expect("projected log entry must preserve diagnosis uncertainty");
        assert!(diagnosis_gap.detail.contains("1 rows"));
        assert!(diagnosis_gap.detail.contains(&original_bytes.to_string()));
        assert!(diagnosis_gap.detail.contains(&retained_bytes.to_string()));
    }

    #[test]
    fn provider_description_gap_remains_grouped_without_parse_failure() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        session
            .append(vec![mdm_success_record(1)], Vec::new())
            .unwrap();
        session.finalize().unwrap();
        let provider_gap = super::super::live::provider_message_gap(
            "remote-host/ForwardedEvents",
            "Example.Provider",
            super::super::models::ProviderMessageStage::FormatMessage,
            15_027,
        );

        let summary = session
            .diagnosis_snapshot()
            .unwrap()
            .summarize(vec![provider_gap]);
        let gap = summary
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == "remote-host/ForwardedEvents")
            .expect("provider-description gap remains visible");
        assert_eq!(gap.state, CoverageState::ProviderDescriptionUnavailable);
        assert_ne!(gap.state, CoverageState::ParseFailed);
    }

    fn supplied_gap(source: &str, reason: &str) -> EvtxCoverageGap {
        EvtxCoverageGap::new(
            source,
            super::super::models::EvtxCoverageGapKind::Record,
            reason,
        )
    }

    fn summarize_supplied(gaps: Vec<EvtxCoverageGap>) -> DiagnosisSummary {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        session
            .append(vec![mdm_success_record(1)], Vec::new())
            .unwrap();
        session.finalize().unwrap();
        session.diagnosis_snapshot().unwrap().summarize(gaps)
    }

    #[test]
    fn supplied_coverage_rows_carry_their_input_ordinals_through_deduplication() {
        // Ordinals 0 and 2 report the same row; 1 reports its own.
        let summary = summarize_supplied(vec![
            supplied_gap("System", "record unavailable"),
            supplied_gap("Application", "record unavailable"),
            supplied_gap("System", "record unavailable"),
        ]);

        let ordinals = |source: &str| {
            summary
                .coverage_gaps
                .iter()
                .find(|gap| gap.source == source)
                .map(|gap| gap.input_indices.clone())
        };
        assert_eq!(ordinals("System"), Some(vec![0, 2]));
        assert_eq!(ordinals("Application"), Some(vec![1]));
        // Gaps the engine found itself carry none.
        assert!(summary
            .coverage_gaps
            .iter()
            .filter(|gap| gap.source != "System" && gap.source != "Application")
            .all(|gap| gap.input_indices.is_empty()));
    }

    #[test]
    fn input_ordinals_survive_the_display_projection_of_a_profile_path() {
        let source = r"C:\Users\alice\Downloads\System.evtx";
        let mut gap = EvtxCoverageGap::new(
            source,
            super::super::models::EvtxCoverageGapKind::Chunk,
            "chunk 3 is missing or zero-filled",
        );
        gap.chunk_id = Some(3);

        let summary = summarize_supplied(vec![supplied_gap("Application", "skipped"), gap]);

        let row = summary
            .coverage_gaps
            .iter()
            .find(|row| row.input_indices == vec![1])
            .expect("the supplied gap keeps its ordinal");
        assert!(!row.source.contains("alice"), "{}", row.source);
        assert_ne!(row.source, source);
        assert!(row.detail.contains("(chunk 3)"), "{}", row.detail);
    }

    #[test]
    fn input_ordinals_survive_compaction_of_an_oversized_reason() {
        let reason = "x".repeat(MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES + 1_000);

        let summary = summarize_supplied(vec![supplied_gap("System", &reason)]);

        let row = summary
            .coverage_gaps
            .iter()
            .find(|row| row.input_indices == vec![0])
            .expect("the compacted row keeps its ordinal");
        assert!(
            row.detail.len() <= MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES,
            "{}",
            row.detail.len()
        );
        assert!(row.detail.contains("digest="), "{}", row.detail);
    }

    #[test]
    fn input_ordinals_survive_row_truncation() {
        let gaps = (0..150)
            .map(|index| supplied_gap(&format!("Channel-{index:03}"), "record unavailable"))
            .collect::<Vec<_>>();

        let summary = summarize_supplied(gaps);

        assert!(summary.coverage_gaps.len() <= MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert!(summary.overview.coverage_gap_count > summary.coverage_gaps.len());
        let supplied = summary
            .coverage_gaps
            .iter()
            .filter(|row| !row.input_indices.is_empty())
            .collect::<Vec<_>>();
        assert!(!supplied.is_empty());
        for row in supplied {
            // Each retained row still names exactly the input it came from.
            assert_eq!(row.input_indices.len(), 1);
            assert_eq!(row.source, format!("Channel-{:03}", row.input_indices[0]));
        }
    }

    #[test]
    fn session_keeps_event_and_archive_text_diagnosis_sources_separate() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let event = mdm_success_record(1);
        let mut archive = record(2, 2, "Enrollment failed with error 0x80070005");
        archive.origin_kind = EvtxOriginKind::Log;
        archive.source_label = "Application.evtx".into();

        session.append(vec![event, archive], Vec::new()).unwrap();
        session.finalize().unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());

        assert_eq!(summary.events.len(), 1);
        assert!(summary.findings.iter().any(|finding| {
            finding.evidence.iter().any(|evidence| {
                matches!(
                    evidence,
                    EvidenceRef::TextLog(value)
                        if value.source == "Application.evtx" && value.entry_id == 2
                )
            })
        }));
    }

    #[test]
    fn native_fallback_abbreviated_identity_is_not_an_error() {
        for real_error in [false, true] {
            let mut event = mdm_success_record(1);
            event.event_data.insert(
                0,
                EvtxField {
                    name: "ParentActivityId".into(),
                    value: format!("flag=0x80070490 {}", "x".repeat(65)),
                },
            );
            if real_error {
                event.event_data.push(EvtxField {
                    name: "ErrorCode".into(),
                    value: "0x80070005".into(),
                });
            }
            event.message = crate::event_log::rendered::build_event_data_summary(&event.event_data);
            assert!(event.message.contains("...; Status: Success"));
            let mut session = EventLogAnalysisSession::new("test-session".into());
            session.append(vec![event], Vec::new()).unwrap();
            session.finalize().unwrap();
            let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
            let codes: Vec<_> = summary.events[0]
                .error_tokens
                .iter()
                .map(|t| t.raw.as_str())
                .collect();
            assert_eq!(
                codes,
                if real_error {
                    vec!["0x80070005"]
                } else {
                    vec![]
                }
            );
            assert_eq!(
                summary.overview.outcome == "contradictoryEvidence",
                real_error
            );
        }
    }

    #[test]
    fn session_response_redacts_sensitive_event_display_strings() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let mut event = mdm_success_record(1);
        event.message = "Enrollment failed for jane.doe@example.invalid PASSWORD=hunter2".into();
        event.computer = "DESKTOP-JANE".into();
        event.source_label = r"C:\Users\Jane Doe\AppData\Local\event.evtx".into();
        event.event_data = vec![EvtxField {
            name: "Password".into(),
            value: "hunter2".into(),
        }];

        session.append(vec![event], Vec::new()).unwrap();
        session.finalize().unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        let serialized = serde_json::to_string(&summary).unwrap();

        assert!(!serialized.contains("jane.doe@example.invalid"));
        assert!(!serialized.contains("Jane Doe"));
        assert!(!serialized.contains("DESKTOP-JANE"));
        assert!(!serialized.contains("hunter2"));
        assert!(serialized.contains("Enrollment failed"));
    }

    #[test]
    fn session_response_redacts_identifiers_before_compacting_display_text() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let identifiers = [
            "jane.doe@long-identity.fixture.redaction-boundary.example.invalid",
            "S-1-5-21-397955417-626881126-188441444-1010",
        ];
        let start = MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES - 41;
        let lead = "Enrollment failed for ";
        let events = identifiers
            .iter()
            .enumerate()
            .map(|(index, identifier)| {
                let mut event = mdm_success_record((index + 1) as u64);
                event.message =
                    format!("{lead}{} {identifier}", "x".repeat(start - lead.len() - 1));
                event.event_data[0].value = "Failure".into();
                assert_eq!(event.message.find(identifier), Some(start));
                assert!(event.message.len() > MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES);
                event
            })
            .collect();
        session.append(events, Vec::new()).unwrap();
        session.finalize().unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        let serialized = serde_json::to_string(&summary).unwrap();

        assert_eq!(
            serialized.matches(lead).count(),
            4,
            "both findings must be present"
        );
        let exposed = ["jane.doe", "S-1-5-21"].map(|prefix| serialized.contains(prefix));
        assert_eq!(exposed, [false, false], "UPN or SID fragments remained");
        assert!(serialized.len() <= MAX_DIAGNOSIS_RESPONSE_BYTES);
    }

    #[test]
    fn session_response_preserves_rendered_logon_redaction_at_the_display_limit() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let mut event = mdm_success_record(1);
        let label = "\nAccount Name: ";
        let account = format!("fixture-account-{}", "z".repeat(128));
        let start = MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES - 96;
        event.message = format!(
            "{}{label}{account}\n{}",
            "x".repeat(start - label.len()),
            "y".repeat(MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES)
        );
        event.event_data[0].value = "Failure".into();
        assert_eq!(event.message.find(&account), Some(start));
        assert!(start + account.len() > MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES);

        session.append(vec![event], Vec::new()).unwrap();
        session.finalize().unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        let serialized = serde_json::to_string(&summary).unwrap();
        let account_token = cmtraceopen_parser::intune::apps::windows::common::redact_field_value(
            "account", &account,
        );
        assert!(serialized.contains("Account Name: restricted"));
        assert!(!serialized.contains(&account_token));
        assert!(!serialized.contains("fixture-account-"));
        assert!(serialized.len() <= MAX_DIAGNOSIS_RESPONSE_BYTES);
    }

    #[test]
    fn diagnosis_display_compaction_keeps_or_drops_a_whole_redaction_token() {
        let input_len = MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES + 128;
        let suffix_len = format!("...[{input_len} bytes; digest=01234567]").len();
        let cut = MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES - suffix_len;
        for (token, shift) in [
            ("[upn:0123456789abcdef]", 0),
            ("[upn:0123456789abcdef]", 1),
            ("[redacted]", 0),
            ("[redacted]", 1),
        ] {
            let start = cut - token.len() + shift;
            let mut value = format!(
                "{}{}{}",
                "x".repeat(start),
                token,
                "y".repeat(input_len - start - token.len())
            );
            compact_display_text(&mut value, &mut DiagnosisDisplayProjectionStats::default());
            let kept = if shift == 0 { token } else { "" };
            assert!(value.starts_with(&format!("{}{kept}...[", "x".repeat(start))));
            assert!(value.len() <= MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES);
        }
    }

    #[test]
    fn session_preserves_lossless_event_record_text_identity() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let mut first = mdm_success_record(9_007_199_254_740_993);
        first.event_record_id_text = Some("9007199254740993".into());
        let mut second = mdm_success_record(9_007_199_254_740_994);
        second.event_record_id_text = Some("9007199254740994".into());
        session.append(vec![first, second], Vec::new()).unwrap();
        session.finalize().unwrap();

        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert_eq!(summary.events.len(), 2);
        assert!(matches!(
            &summary.events[0].evidence[0],
            EvidenceRef::Event(value)
                if value.record_id_text.as_deref() == Some("9007199254740993")
        ));
        assert!(matches!(
            &summary.events[1].evidence[0],
            EvidenceRef::Event(value)
                if value.record_id_text.as_deref() == Some("9007199254740994")
        ));
        assert_ne!(
            summary.events[0].evidence[0].stable_id(),
            summary.events[1].evidence[0].stable_id()
        );
    }

    #[test]
    fn timeline_pages_and_previews_are_bounded() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let records = (1..=1_250)
            .map(|id| record(id, id as i64, "ordinary informational event"))
            .collect::<Vec<_>>();
        for chunk in records.chunks(MAX_ANALYSIS_APPEND_ROWS) {
            session.append(chunk.to_vec(), Vec::new()).unwrap();
        }
        session.finalize().unwrap();

        assert!(session.page(0, 1_001).is_err());
        let page = session.page(1_000, 1_000).unwrap();
        assert_eq!(page.items.len(), 250);
        assert!(page.unplaced_preview.is_empty());
        assert!(page.edges_preview.is_empty());
        assert!(page.coverage_gaps_preview.is_empty());
    }

    #[test]
    fn timeline_pages_are_byte_bounded_and_next_offset_never_skips_rows() {
        const RECORD_COUNT: usize = 1_000;
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let message = "x".repeat(16 * 1024);
        let records = (1..=RECORD_COUNT)
            .map(|id| record(id as u64, id as i64, &message))
            .collect::<Vec<_>>();
        for chunk in records.chunks(400) {
            session.append(chunk.to_vec(), Vec::new()).unwrap();
        }
        session.finalize().unwrap();

        let mut next_offset = Some(0u64);
        let mut seen_ids = Vec::new();
        let mut page_count = 0;
        while let Some(offset) = next_offset {
            let page = session.page(offset, 1_000).unwrap();
            assert_eq!(page.offset, offset);
            assert!(!page.items.is_empty());
            assert!(
                serialized_len(&page).unwrap() <= MAX_ANALYSIS_TIMELINE_PAGE_BYTES,
                "timeline page exceeded the serialized byte budget"
            );
            assert_eq!(
                page.serialized_bytes,
                usize_to_u64(serialized_len(&page).unwrap())
            );
            seen_ids.extend(page.items.iter().map(|item| match &item.origin {
                cmtraceopen_parser::unified_timeline::TimelineOrigin::Event {
                    record_id, ..
                } => *record_id,
                other => panic!("expected event origin, got {other:?}"),
            }));
            next_offset = page.next_offset;
            page_count += 1;
        }

        assert!(
            page_count > 1,
            "large rows must produce a variable-size page"
        );
        assert_eq!(seen_ids.len(), RECORD_COUNT);
        assert_eq!(seen_ids, (1..=RECORD_COUNT as u64).collect::<Vec<_>>());
    }

    fn finalized_session(records: Vec<EvtxRecord>) -> EventLogAnalysisSession {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        // Small chunks keep large-message fixtures inside the per-append envelope budget.
        for chunk in records.chunks(400) {
            session.append(chunk.to_vec(), Vec::new()).unwrap();
        }
        session.finalize().unwrap();
        session
    }

    fn all_page_items(session: &EventLogAnalysisSession) -> Vec<TimelineItem> {
        let mut items = Vec::new();
        let mut next_offset = Some(0u64);
        while let Some(offset) = next_offset {
            let page = session.page(offset, 1_000).unwrap();
            items.extend(page.items);
            next_offset = page.next_offset;
        }
        items
    }

    #[test]
    fn origin_lookup_requires_a_finalized_matching_revision() {
        let mut session = EventLogAnalysisSession::new("session".to_string());
        assert!(session
            .timeline_origins(0, &[], 0, 0)
            .unwrap_err()
            .contains("not finalized"));
        session
            .append(vec![record(1, 1, "message")], Vec::new())
            .unwrap();
        let status = session.finalize().unwrap();
        let placed = session.page(0, 1).unwrap().items.remove(0);
        let origin_id = cmtraceopen_parser::unified_timeline::origin_id(&placed.origin);
        assert!(session
            .timeline_origins(status.revision - 1, std::slice::from_ref(&origin_id), 0, 0)
            .unwrap_err()
            .contains("revision"));
        let page = session
            .timeline_origins(status.revision, &[origin_id], 0, 0)
            .unwrap();
        assert_eq!(page.items, vec![placed]);
        assert_eq!(page.revision, status.revision);
    }

    fn item_record_id(item: &TimelineItem) -> u64 {
        match &item.origin {
            cmtraceopen_parser::unified_timeline::TimelineOrigin::Event { record_id, .. } => {
                *record_id
            }
            other => panic!("expected event origin, got {other:?}"),
        }
    }

    /// Records 1..=count at 10 ms spacing (timestamp = id * 10), appended in a scrambled order so
    /// the finalize sort, not insertion order, is what the window search relies on.
    fn scrambled_session(count: u64) -> EventLogAnalysisSession {
        let mut ids = (1..=count).collect::<Vec<_>>();
        ids.reverse();
        let shift = 7 % ids.len().max(1);
        ids.rotate_left(shift);
        finalized_session(
            ids.into_iter()
                .map(|id| record(id, (id * 10) as i64, "ordinary informational event"))
                .collect(),
        )
    }

    #[test]
    fn event_origins_keep_input_ordinals_across_chunks_and_sorting() {
        let mut session = EventLogAnalysisSession::new("ordinal-test".into());
        let mut first = record(42, 300, "same observation");
        first.source_label = "capture.zip/Application.evtx".into();
        let mut log = record(71, 200, "archive text");
        log.origin_kind = EvtxOriginKind::Log;
        let mut untimed = record(82, 0, "unplaced");
        untimed.timestamp.clear();
        untimed.timestamp_epoch = None;
        session.append(vec![first.clone(), log], vec![]).unwrap();
        session
            .append(vec![untimed, first, record(99, 100, "earliest")], vec![])
            .unwrap();
        session.finalize().unwrap();
        let page = serde_json::to_value(session.page(0, 10).unwrap()).unwrap();
        assert_eq!(page["items"][0]["origin"]["inputOrdinal"], 4);
        assert_eq!(page["unplacedPreview"][0]["origin"]["inputOrdinal"], 2);
        let mut copies = [2, 3].map(|i| page["items"][i]["origin"]["inputOrdinal"].as_u64());
        copies.sort();
        assert_eq!(copies, [Some(0), Some(3)]);
    }

    #[test]
    fn timeline_items_are_sorted_by_timestamp_after_finalize() {
        let session = scrambled_session(200);
        let items = all_page_items(&session);
        assert_eq!(items.len(), 200);
        assert!(items
            .windows(2)
            .all(|pair| pair[0].timestamp_ms <= pair[1].timestamp_ms));
    }

    #[test]
    fn window_bounds_are_inclusive_at_both_ends() {
        let session = scrambled_session(100);
        let window = session.window(200, 300, 1_000).unwrap();
        let ids = window.items.iter().map(item_record_id).collect::<Vec<_>>();
        assert_eq!(ids, (20..=30).collect::<Vec<_>>());
        assert_eq!(window.offset, 19);
        assert_eq!(window.window_items, 11);
        assert_eq!(window.omitted_items, 0);
        assert_eq!(window.next_offset, None);

        // A one-point window selects exactly the items stamped at that instant.
        let point = session.window(500, 500, 10).unwrap();
        assert_eq!(
            point.items.iter().map(item_record_id).collect::<Vec<_>>(),
            vec![50]
        );
        // One millisecond inside either end excludes the boundary item.
        let inner = session.window(201, 299, 1_000).unwrap();
        assert_eq!(
            inner.items.iter().map(item_record_id).collect::<Vec<_>>(),
            (21..=29).collect::<Vec<_>>()
        );
    }

    #[test]
    fn window_between_items_before_first_and_after_last_is_empty() {
        let session = scrambled_session(100);

        let between = session.window(201, 209, 10).unwrap();
        assert!(between.items.is_empty());
        assert_eq!(between.offset, 20);
        assert_eq!((between.window_items, between.omitted_items), (0, 0));
        assert_eq!(between.next_offset, None);

        let before = session.window(-1_000, 5, 10).unwrap();
        assert!(before.items.is_empty());
        assert_eq!(before.offset, 0);

        let after = session.window(1_001, 9_999, 10).unwrap();
        assert!(after.items.is_empty());
        assert_eq!(after.offset, 100);
        assert_eq!(after.next_offset, None);
        assert_eq!(after.total_items, 100);
    }

    #[test]
    fn window_rejects_inverted_range_zero_limit_and_oversized_limit() {
        let session = scrambled_session(10);
        assert!(session.window(10, 9, 10).is_err());
        assert!(session.window(0, 100, 0).is_err());
        assert!(session.window(0, 100, 1_001).is_err());
    }

    #[test]
    fn window_requires_a_finalized_session() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        session
            .append(
                vec![record(1, 10, "ordinary informational event")],
                Vec::new(),
            )
            .unwrap();
        assert_eq!(
            session.window(0, 100, 10).unwrap_err(),
            "event-log analysis session is not finalized"
        );
        assert_eq!(
            session.edge_page(0, 10).unwrap_err(),
            "event-log analysis session is not finalized"
        );
    }

    #[test]
    fn window_limit_truncation_reports_the_left_out_count_and_continuation() {
        let session = scrambled_session(100);
        let window = session.window(100, 900, 25).unwrap();
        assert_eq!(window.items.len(), 25);
        assert_eq!(window.window_items, 81);
        assert_eq!(window.omitted_items, 56);
        assert_eq!(window.offset, 9);
        assert_eq!(window.next_offset, Some(34));

        // Continuing from `nextOffset` through `page()` yields the rest of the window with no gap.
        let rest = session.page(34, 1_000).unwrap();
        let rest_in_window = rest
            .items
            .iter()
            .take_while(|item| item.timestamp_ms <= 900)
            .count();
        assert_eq!(rest_in_window as u64, window.omitted_items);
    }

    #[test]
    fn window_is_byte_bounded_with_the_same_budget_and_never_skips_items() {
        const RECORD_COUNT: usize = 1_000;
        let message = "x".repeat(16 * 1024);
        let session = finalized_session(
            (1..=RECORD_COUNT)
                .map(|id| record(id as u64, id as i64, &message))
                .collect(),
        );

        let first = session.window(1, RECORD_COUNT as i64, 1_000).unwrap();
        assert!(!first.items.is_empty());
        assert!(serialized_len(&first).unwrap() <= MAX_ANALYSIS_TIMELINE_PAGE_BYTES);
        assert_eq!(
            first.serialized_bytes,
            usize_to_u64(serialized_len(&first).unwrap())
        );
        assert_eq!(
            first.omitted_items,
            first.window_items - usize_to_u64(first.items.len())
        );
        assert!(
            first.omitted_items > 0,
            "large rows must force a byte-budget truncation"
        );
        let mut seen = first.items.iter().map(item_record_id).collect::<Vec<_>>();

        // Continue the documented way: a loop of pages clipped to the rows still remaining.
        let mut offset = first.next_offset.unwrap();
        let mut remaining = first.omitted_items;
        while remaining > 0 {
            let clip = u32::try_from(remaining.min(1_000)).unwrap();
            let page = session.page(offset, clip).unwrap();
            assert_eq!(page.offset, offset);
            assert!(!page.items.is_empty() && page.items.len() <= clip as usize);
            seen.extend(page.items.iter().map(item_record_id));
            offset += usize_to_u64(page.items.len());
            remaining -= usize_to_u64(page.items.len());
        }
        assert_eq!(seen, (1..=RECORD_COUNT as u64).collect::<Vec<_>>());
    }

    #[test]
    fn window_includes_every_row_tied_on_both_bounds_across_event_and_log_items() {
        let log = |line: u64, timestamp: i64| EventLogAnalysisLogEntryInput {
            entry: LogEntry {
                line_number: line as u32,
                message: format!("tied log row {line}"),
                timestamp: Some(timestamp),
                file_path: "C:/logs/tied.log".to_string(),
                ..LogEntry::default()
            },
            original_serialized_bytes: None,
            message_omitted: false,
        };
        let event = |id: u64, timestamp: i64| {
            EventLogAnalysisRecordInput::complete(record(id, timestamp, "tied event row"))
        };
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        session
            .append_inputs(
                vec![
                    event(1, 500),
                    event(2, 1_000),
                    event(3, 1_000),
                    event(4, 1_000),
                    event(5, 2_000),
                    event(6, 2_000),
                    event(7, 2_500),
                ],
                vec![log(1, 1_000), log(2, 1_000), log(3, 2_000), log(4, 2_500)],
            )
            .unwrap();
        session.finalize().unwrap();

        // 1_000: 3 events + 2 log rows; 2_000: 2 events + 1 log row.
        for (start, end, expected) in [
            (1_000, 3_000, 5),
            (1_000, 3_001, 8),
            (1_000, 1_000, 0),
            (i64::MIN, i64::MAX, 0),
            (1_000, i64::MAX, 10),
        ] {
            let window = session.window(start, end, 1).unwrap();
            assert!(window.omitted_items > 0);
            let json = serde_json::to_value(&window).unwrap();
            assert_eq!(json["windowItemsBeforeCenter"], expected, "{start}..={end}");
        }

        let full = session.window(1_000, 2_000, 1_000).unwrap();
        assert_eq!(full.offset, 1);
        assert_eq!(full.window_items, 8);
        assert_eq!(full.items.len(), 8);
        assert_eq!(full.omitted_items, 0);
        assert_eq!(full.next_offset, None);
        assert!(full
            .items
            .iter()
            .all(|item| (1_000..=2_000).contains(&item.timestamp_ms)));
        let log_rows = full
            .items
            .iter()
            .filter(|item| {
                matches!(
                    item.origin,
                    cmtraceopen_parser::unified_timeline::TimelineOrigin::Log { .. }
                )
            })
            .count();
        assert_eq!(log_rows, 3);

        // A limit that splits the tie at the end bound reports the rest exactly.
        let cut = session.window(1_000, 2_000, 6).unwrap();
        assert_eq!(cut.items.len(), 6);
        assert_eq!(cut.omitted_items, 2);
        assert_eq!(cut.next_offset, Some(7));
        let rest = session.page(7, 2).unwrap();
        let mut joined = cut.items.clone();
        joined.extend(rest.items);
        assert_eq!(joined, full.items);

        // Windows pinned on a single tied instant return the whole tie.
        assert_eq!(session.window(1_000, 1_000, 10).unwrap().items.len(), 5);
        assert_eq!(session.window(2_000, 2_000, 10).unwrap().items.len(), 3);
    }

    #[test]
    fn limit_and_not_finalized_errors_are_one_text_per_resource() {
        let session = scrambled_session(10);
        for limit in [0u32, 1_001] {
            assert_eq!(
                session.page(0, limit).unwrap_err(),
                "timeline page limit must be between 1 and 1000"
            );
            assert_eq!(
                session.window(0, 100, limit).unwrap_err(),
                "timeline window limit must be between 1 and 1000"
            );
            assert_eq!(
                session.edge_page(0, limit).unwrap_err(),
                "edge page limit must be between 1 and 1000"
            );
        }
        let unfinalized = EventLogAnalysisSession::new("test-session".to_string());
        for error in [
            unfinalized.page(0, 10).unwrap_err(),
            unfinalized.window(0, 1, 10).unwrap_err(),
            unfinalized.edge_page(0, 10).unwrap_err(),
            unfinalized.diagnosis_snapshot().err().unwrap(),
        ] {
            assert_eq!(error, "event-log analysis session is not finalized");
        }
    }

    #[test]
    fn window_equals_the_matching_slice_of_the_concatenated_pages() {
        let session = scrambled_session(1_500);
        let all = all_page_items(&session);
        for (start, end) in [
            (0, 15_000),
            (4_000, 4_990),
            (7_777, 7_777),
            (14_990, 99_999),
        ] {
            let window = session.window(start, end, 1_000).unwrap();
            let first = usize::try_from(window.offset).unwrap();
            let expected = all
                .iter()
                .filter(|item| item.timestamp_ms >= start && item.timestamp_ms <= end)
                .take(window.items.len())
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(window.items, expected);
            assert_eq!(window.items, all[first..first + window.items.len()]);
            assert_eq!(
                window.window_items,
                all.iter()
                    .filter(|item| item.timestamp_ms >= start && item.timestamp_ms <= end)
                    .count() as u64
            );
        }
    }

    fn correlated_records(count: u64) -> Vec<EvtxRecord> {
        (1..=count)
            .map(|id| {
                let mut record = record(id, id as i64, "ordinary informational event");
                // Pairs of records share an activity id so each pair yields one exact edge.
                record.activity_id =
                    Some(format!("{{{:08X}-0000-0000-0000-000000000000}}", id / 2));
                record
            })
            .collect()
    }

    fn overfull_activity_group_records(groups: u64) -> Vec<EvtxRecord> {
        (0..groups * 257)
            .map(|index| {
                let id = index + 1;
                let mut record = record(id, id as i64, "ordinary informational event");
                record.activity_id = Some(format!(
                    "{{{:08X}-0000-0000-0000-000000000000}}",
                    index / 257
                ));
                record
            })
            .collect()
    }

    #[test]
    fn coverage_gap_sources_include_all_257_exact_members_beyond_the_preview() {
        use cmtraceopen_parser::unified_timeline::origin_id;

        let mut records = overfull_activity_group_records(1);
        records.push(record(258, 258, "ordinary informational event"));
        let session = finalized_session(records);
        let status = session.status();
        let page = session.page(0, 1_000).unwrap();
        assert_eq!(page.revision, status.revision);
        assert_eq!(page.total_edges, 0);
        assert_eq!(page.total_coverage_gaps, 257);
        assert_eq!(page.coverage_gaps_preview.len(), 100);

        let encoded = serde_json::to_value(&page).unwrap();
        let coverage = &encoded["coverageGapSources"];
        assert_eq!(coverage["totalSources"], 257);
        let actual = coverage["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["source"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        let expected = page.items[..257]
            .iter()
            .map(|item| origin_id(&item.origin))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual, expected.iter().map(String::as_str).collect());
        assert!(!actual.contains(origin_id(&page.items[257].origin).as_str()));

        let later = serde_json::to_value(session.page(100, 100).unwrap()).unwrap();
        assert_eq!(
            later.get("coverageGapSources"),
            Some(&serde_json::Value::Null)
        );
    }

    #[test]
    fn coverage_gap_sources_include_the_global_marker_when_the_engine_omits_gaps() {
        let session = finalized_session(overfull_activity_group_records(16));
        let page = session.page(0, 1).unwrap();
        assert_eq!(page.total_coverage_gaps, 4_096);
        assert!(!page
            .coverage_gaps_preview
            .iter()
            .any(|gap| gap.source == "correlation"));

        let encoded = serde_json::to_value(&page).unwrap();
        let coverage = &encoded["coverageGapSources"];
        assert_eq!(coverage["totalSources"], 4_096);
        let sources = coverage["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 4_096);
        assert!(sources.iter().any(|row| row["source"] == "correlation"));
    }

    #[test]
    fn coverage_gap_sources_report_the_full_count_when_the_byte_budget_cuts_the_list() {
        let mut session = finalized_session(vec![record(1, 1, "ordinary informational event")]);
        let timeline = session.timeline.as_mut().unwrap();
        timeline.coverage_gaps = (0..256)
            .map(|i| TimelineCoverageGap {
                source: format!("{i:03}-{}", "x".repeat(4096)),
                reason: "coverage omitted for this origin".into(),
            })
            .collect();
        timeline.coverage_gaps.push(TimelineCoverageGap {
            source: timeline.coverage_gaps[0].source.clone(),
            reason: "additional coverage gap for the same origin".into(),
        });
        let page = session.page(0, 1).unwrap();
        assert_eq!(page.total_coverage_gaps, 257);
        let encoded = serde_json::to_value(&page).unwrap();
        let coverage = &encoded["coverageGapSources"];
        assert_eq!(coverage["totalSources"], 256);
        let sources = coverage["sources"].as_array().unwrap();
        assert!(!sources.is_empty());
        assert!(sources.len() < 256);
        assert!(serialized_len(sources).unwrap() <= 512 * 1024);
        assert_eq!(
            page.serialized_bytes,
            usize_to_u64(serialized_len(&page).unwrap())
        );
    }

    fn spread_records(count: u64, spacing_ms: i64) -> Vec<EvtxRecord> {
        (1..=count)
            .map(|id| record(id, id as i64 * spacing_ms, "ordinary informational event"))
            .collect()
    }

    #[test]
    fn edge_paging_walks_every_edge_once_and_matches_status() {
        let session = finalized_session(correlated_records(600));
        let total = session.status().total_edges;
        assert!(total > 100, "fixture must produce a meaningful edge list");

        let mut ids = Vec::new();
        let mut next_offset = Some(0u64);
        let mut pages = 0;
        while let Some(offset) = next_offset {
            let page = session.edge_page(offset, 64).unwrap();
            assert_eq!(page.offset, offset);
            assert_eq!(page.total_edges, total);
            assert_eq!(page.revision, session.status().revision);
            assert!(!page.edges.is_empty());
            assert!(page.edges.len() <= 64);
            assert_eq!(
                page.serialized_bytes,
                usize_to_u64(serialized_len(&page).unwrap())
            );
            ids.extend(page.edges.iter().map(|edge| edge.id.clone()));
            next_offset = page.next_offset;
            pages += 1;
        }
        assert!(pages > 1);
        assert_eq!(usize_to_u64(ids.len()), total);
        let expected = session
            .timeline
            .as_ref()
            .unwrap()
            .edges
            .iter()
            .map(|edge| edge.id.clone())
            .collect::<Vec<_>>();
        assert_eq!(ids, expected);

        let past_end = session.edge_page(total + 5, 10).unwrap();
        assert!(past_end.edges.is_empty());
        assert_eq!(past_end.offset, total);
        assert_eq!(past_end.next_offset, None);
        assert!(session.edge_page(0, 0).is_err());
    }

    #[test]
    #[ignore = "latency measurement; run with --ignored --nocapture"]
    fn latency_100k_records_window_and_edge_walk() {
        const RECORDS: u64 = 100_000;
        let build_start = Instant::now();
        let session = finalized_session(correlated_records(RECORDS));
        let build = build_start.elapsed();
        let status = session.status();

        let mut window_micros = Vec::new();
        for center in [1_000i64, 25_000, 50_000, 75_000, 99_000] {
            let started = Instant::now();
            let window = session.window(center - 75, center + 75, 1_000).unwrap();
            window_micros.push(started.elapsed().as_micros());
            assert_eq!(window.items.len(), 151);
        }
        // The spec window: +-75 SECONDS around the selected event.
        // Dense fixture: 1 ms spacing, so the window overflows the 1000-item cap.
        let dense_started = Instant::now();
        let dense = session
            .window(50_000 - 75_000, 50_000 + 75_000, 1_000)
            .unwrap();
        let dense_micros = dense_started.elapsed().as_micros();
        assert_eq!(dense.items.len(), 1_000);
        assert!(dense.omitted_items > 0);
        // Realistic fixture: the same 100k records spread over 24 hours (864 ms apart), so a
        // 150 s window holds about 174 items.
        let spread = finalized_session(spread_records(RECORDS, 86_400_000 / RECORDS as i64));
        let mut spread_micros = Vec::new();
        let mut spread_items = 0usize;
        for center in [3_600_000i64, 21_600_000, 43_200_000, 64_800_000, 82_800_000] {
            let started = Instant::now();
            let window = spread
                .window(center - 75_000, center + 75_000, 1_000)
                .unwrap();
            spread_micros.push(started.elapsed().as_micros());
            assert_eq!(window.omitted_items, 0);
            spread_items = window.items.len();
        }
        let wide_started = Instant::now();
        let wide = session.window(0, i64::MAX, 1_000).unwrap();
        let wide_micros = wide_started.elapsed().as_micros();

        let walk_started = Instant::now();
        let mut walked = 0u64;
        let mut pages = 0u32;
        let mut next_offset = Some(0u64);
        while let Some(offset) = next_offset {
            let page = session.edge_page(offset, 1_000).unwrap();
            walked += usize_to_u64(page.edges.len());
            pages += 1;
            next_offset = page.next_offset;
        }
        let walk = walk_started.elapsed();
        assert_eq!(walked, status.total_edges);

        println!(
            "LATENCY records={RECORDS} items={} edges={} build_and_finalize={build:?}",
            status.total_items, status.total_edges
        );
        println!("LATENCY window(+-75 MILLISECONDS, 151 items) micros per call={window_micros:?}");
        println!(
            "LATENCY window(+-75 SECONDS, dense 1 ms spacing, {} returned, {} omitted) micros={dense_micros}",
            dense.items.len(),
            dense.omitted_items
        );
        println!(
            "LATENCY window(+-75 SECONDS, 24 h spread, {spread_items} items) micros per call={spread_micros:?}"
        );
        println!(
            "LATENCY window(all, limit 1000, {} items returned) micros={wide_micros}",
            wide.items.len()
        );
        println!("LATENCY full edge walk pages={pages} edges={walked} total={walk:?}");
    }

    #[test]
    fn insertion_strings_count_toward_analysis_envelope_budget() {
        let mut wire = serde_json::to_value(record(1, 1, "ordinary")).unwrap();
        wire["insertionStrings"] = serde_json::json!(["x".repeat(MAX_ANALYSIS_APPEND_BYTES)]);
        let event = serde_json::from_value(wire).unwrap();
        let input = EventLogAnalysisRecordInput::complete(event);
        assert!(validate_analysis_chunk(&[input], &[])
            .unwrap_err()
            .contains("envelope limit"));
    }

    #[test]
    fn append_enforces_server_side_row_and_envelope_budgets() {
        let too_many = (1..=MAX_ANALYSIS_APPEND_ROWS + 1)
            .map(|id| record(id as u64, id as i64, "ordinary"))
            .collect::<Vec<_>>();
        let too_many = too_many
            .into_iter()
            .map(EventLogAnalysisRecordInput::complete)
            .collect::<Vec<_>>();
        assert!(validate_analysis_chunk(&too_many, &[])
            .unwrap_err()
            .contains("at most 1000"));

        let mut oversized = EventLogAnalysisRecordInput::complete(record(1, 1, "ordinary"));
        oversized.record.raw_xml = "x".repeat(MAX_ANALYSIS_APPEND_BYTES);
        assert!(validate_analysis_chunk(&[oversized], &[])
            .unwrap_err()
            .contains("envelope limit"));

        let mut boundary = EventLogAnalysisRecordInput::complete(record(1, 1, "ordinary"));
        let empty_bytes = serde_json::to_vec(&boundary).unwrap().len();
        boundary.record.raw_xml = "x".repeat(MAX_ANALYSIS_APPEND_BYTES - 2 - empty_bytes);
        assert_eq!(
            serde_json::to_vec(&boundary).unwrap().len() + 2,
            MAX_ANALYSIS_APPEND_BYTES
        );
        validate_analysis_chunk(&[boundary.clone()], &[]).unwrap();
        boundary.record.raw_xml.push('x');
        assert!(validate_analysis_chunk(&[boundary], &[])
            .unwrap_err()
            .contains("envelope limit"));

        let mut false_projection = EventLogAnalysisRecordInput::complete(record(1, 1, "ordinary"));
        false_projection.original_serialized_bytes =
            Some(serde_json::to_vec(&false_projection.record).unwrap().len() as u64);
        assert!(validate_analysis_chunk(&[false_projection], &[])
            .unwrap_err()
            .contains("must exceed the retained record size"));
    }

    #[test]
    fn bounded_response_discloses_only_truncated_correlations_without_counts() {
        for (shared, total, omitted) in [(15, 105, true), (14, 91, false)] {
            let mut records: Vec<_> = (1..=101).map(mdm_success_record).collect();
            for record in &mut records[..shared] {
                record.activity_id = Some("{00000001-0000-0000-0000-000000000000}".into());
            }
            let summary = finalized_session(records)
                .diagnosis_snapshot()
                .unwrap()
                .summarize(Vec::new());
            assert_eq!(summary.overview.correlation_count, total);
            assert_eq!(
                summary.correlations.len(),
                total.min(MAX_DIAGNOSIS_RESPONSE_ROWS)
            );
            let detail = &summary
                .coverage_gaps
                .iter()
                .find(|gap| gap.source == DIAGNOSIS_RESPONSE_PROJECTION_SOURCE)
                .expect("diagnosed events exceed the response limit")
                .detail;
            assert!(detail.contains("1 of 101 diagnosed events"), "{detail}");
            assert!(
                !detail.contains(&format!("of {total} correlations")),
                "{detail}"
            );
            assert_eq!(
                detail.contains("Some correlations were omitted."),
                omitted,
                "{detail}"
            );
        }
    }

    #[test]
    fn nested_diagnosis_omissions_are_grouped_in_response_coverage() {
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let mut event = mdm_success_record(1);
        event.message = "Enrollment failed with error 0x80070005 despite Success status.".into();
        session.append(vec![event], Vec::new()).unwrap();
        session.finalize().unwrap();
        let mut summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        summary.events[0].findings[0].recommended_checks =
            (0..10).map(|index| format!("check {index}")).collect();

        let bounded =
            bound_diagnosis_response(summary, &HashMap::new(), OmittedEventMasks::default());

        assert_eq!(
            bounded.events[0].findings[0].recommended_checks.len(),
            MAX_DIAGNOSIS_NESTED_ROWS
        );
        let projection_gap = bounded
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == DIAGNOSIS_RESPONSE_PROJECTION_SOURCE)
            .expect("nested truncation must produce grouped response coverage");
        assert!(projection_gap
            .detail
            .contains("omitted 6 nested detail rows"));
    }

    // In-memory response fixtures reuse mdm_success_record's source coordinates and the parser's
    // structured Event evidence shape. The machine markers and finding prose are synthetic.
    fn projection_fixture_evidence(id: u64, machine: Option<&str>) -> EvidenceRef {
        let record = mdm_success_record(id);
        EvidenceRef::Event(cmtraceopen_parser::diagnosis::EventEvidenceRef {
            source: record.source_label,
            provider: record.provider,
            event_id: record.event_id,
            record_id: record.event_record_id,
            record_id_text: record.event_record_id_text,
            fallback_identity: None,
            machine: machine.map(str::to_owned),
            channel: Some(record.channel),
            activity_id: None,
            input_record_index: None,
        })
    }

    fn projection_fixture_finding(index: usize) -> DiagnosisFinding {
        use cmtraceopen_parser::diagnosis::{FindingConfidence, FindingSeverity};

        DiagnosisFinding {
            finding_id: format!("fixture-enrollment-{index}"),
            class: FindingClass::ConfirmedFailure,
            severity: FindingSeverity::Error,
            confidence: FindingConfidence::High,
            title: "Enrollment failed".into(),
            summary: "Enrollment failed.".into(),
            evidence: Vec::new(),
            evidence_omitted: 0,
            coverage_gaps: Vec::new(),
            recommended_checks: Vec::new(),
        }
    }

    fn assert_projection_redacts_fixture_machine(bounded: &DiagnosisSummary, machine: &str) {
        let serialized = serde_json::to_string(bounded).unwrap();
        assert!(serialized.len() <= MAX_DIAGNOSIS_RESPONSE_BYTES);
        assert!(
            !serialized.contains(machine),
            "structured machine marker escaped into the serialized diagnosis"
        );
        let token =
            cmtraceopen_parser::intune::apps::windows::common::redact_field_value("host", machine);
        assert_eq!(
            bounded.findings[1].summary,
            format!("Enrollment failed on {token} during setup.")
        );
        assert!(bounded.findings[1].summary.len() <= MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES);
    }

    #[test]
    fn diagnosis_response_projection_keeps_decimal_ids_when_omitted_machine_is_numeric() {
        let mut finding = projection_fixture_finding(0);
        finding.summary = "Enrollment failed on 123 during setup.".into();
        finding.evidence = (0..MAX_DIAGNOSIS_NESTED_ROWS)
            .map(|offset| projection_fixture_evidence(1234 + offset as u64, None))
            .collect();
        finding
            .evidence
            .push(projection_fixture_evidence(9, Some("123")));
        let bounded = bound_diagnosis_response(
            DiagnosisSummary {
                findings: vec![finding],
                ..DiagnosisSummary::default()
            },
            &HashMap::new(),
            OmittedEventMasks::default(),
        );
        let retained = &bounded.findings[1];
        assert_eq!(retained.evidence.len(), MAX_DIAGNOSIS_NESTED_ROWS);
        let token =
            cmtraceopen_parser::intune::apps::windows::common::redact_field_value("host", "123");
        assert_eq!(
            retained.summary,
            format!("Enrollment failed on {token} during setup.")
        );
        let EvidenceRef::Event(event) = &retained.evidence[0] else {
            panic!("expected retained event evidence");
        };
        assert_eq!(event.record_id_text.as_deref(), Some("1234"));
    }

    #[test]
    fn diagnosis_response_projection_counts_summaries_over_the_redaction_limit() {
        use cmtraceopen_parser::intune::apps::windows::common::MAX_REDACTION_TEXT_BYTES;

        let mut session = EventLogAnalysisSession::new("test-session".into());
        let mut event = mdm_success_record(1);
        let lead = "Enrollment failed for jane.doe@example.invalid ";
        event.message = format!(
            "{lead}{}",
            "x".repeat(MAX_REDACTION_TEXT_BYTES - lead.len())
        );
        event.event_data[0].value = "Failure".into();
        session.append(vec![event], Vec::new()).unwrap();
        session.finalize().unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert_eq!(summary.events.len(), 1);
        assert_eq!(summary.events[0].findings.len(), 1);
        let serialized = serde_json::to_string(&summary).unwrap();
        assert!(!serialized.contains("jane.doe"));
        assert!(serialized.len() <= MAX_DIAGNOSIS_RESPONSE_BYTES);
        let gap = summary
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == DIAGNOSIS_RESPONSE_PROJECTION_SOURCE)
            .expect("both oversized finding summaries must be disclosed");
        assert_eq!(gap.state, CoverageState::Capped);
        assert!(
            gap.detail.contains("compacted 2 oversized text fields"),
            "{}",
            gap.detail
        );
    }

    #[test]
    fn diagnosis_response_redacts_machine_from_omitted_direct_evidence() {
        let machine = "TESTHOST-RANK-FIVE-974";
        let retained: Vec<_> = (1..=MAX_DIAGNOSIS_NESTED_ROWS as u64)
            .map(|id| projection_fixture_evidence(id, None))
            .collect();
        let mut finding = projection_fixture_finding(0);
        finding.summary = format!("Enrollment failed on {machine} during setup.");
        finding.evidence = retained.clone();
        finding.evidence.push(projection_fixture_evidence(
            MAX_DIAGNOSIS_NESTED_ROWS as u64 + 1,
            Some(machine),
        ));

        let bounded = bound_diagnosis_response(
            DiagnosisSummary {
                findings: vec![finding],
                ..DiagnosisSummary::default()
            },
            &HashMap::new(),
            OmittedEventMasks::default(),
        );

        assert_eq!(bounded.findings.len(), 2);
        assert_eq!(bounded.findings[1].evidence, retained);
        let [gap] = bounded.coverage_gaps.as_slice() else {
            panic!("expected one grouped response projection gap");
        };
        assert_eq!(gap.source, DIAGNOSIS_RESPONSE_PROJECTION_SOURCE);
        assert_eq!(gap.state, CoverageState::Capped);
        assert!(gap.detail.contains("omitted 1 nested detail rows"));
        assert_projection_redacts_fixture_machine(&bounded, machine);
    }

    #[test]
    fn diagnosis_response_redacts_machine_from_omitted_top_level_finding() {
        let machine = "TESTHOST-FINDING-OVERFLOW-974";
        let mut findings: Vec<_> = (0..=MAX_DIAGNOSIS_RESPONSE_ROWS)
            .map(projection_fixture_finding)
            .collect();
        findings[0].summary = format!("Enrollment failed on {machine} during setup.");
        findings[MAX_DIAGNOSIS_RESPONSE_ROWS]
            .evidence
            .push(projection_fixture_evidence(1, Some(machine)));
        let original_count = findings.len();

        let bounded = bound_diagnosis_response(
            DiagnosisSummary {
                findings,
                ..DiagnosisSummary::default()
            },
            &HashMap::new(),
            OmittedEventMasks::default(),
        );

        assert_eq!(bounded.findings.len(), MAX_DIAGNOSIS_RESPONSE_ROWS);
        for (index, finding) in bounded.findings[1..].iter().enumerate() {
            assert_eq!(finding.finding_id, format!("fixture-enrollment-{index}"));
            assert!(finding.evidence.is_empty());
        }
        let [gap] = bounded.coverage_gaps.as_slice() else {
            panic!("expected one grouped response projection gap");
        };
        assert_eq!(gap.source, DIAGNOSIS_RESPONSE_PROJECTION_SOURCE);
        assert_eq!(gap.state, CoverageState::Capped);
        let omitted_findings = original_count - (bounded.findings.len() - 1);
        assert!(gap
            .detail
            .contains(&format!("omitted {omitted_findings} of ")));
        assert!(gap.detail.contains("omitted 0 nested detail rows"));
        assert_projection_redacts_fixture_machine(&bounded, machine);
    }

    #[test]
    fn malformed_session_rows_cannot_prove_copies_after_sanitization() {
        use cmtraceopen_parser::unified_timeline::{origin_id, TimelineOrigin};

        let mut first = record(1234, 1_000, "malformed identity");
        first.event_record_id_text = Some("not-decimal".into());
        first.activity_id = Some("{first-activity}".into());
        let mut second = first.clone();
        second.raw_xml =
            "<Event><System><EventRecordID>1234</EventRecordID></System></Event>".into();
        let page = finalized_session(vec![first, second]).page(0, 2).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_ne!(
            origin_id(&page.items[0].origin),
            origin_id(&page.items[1].origin)
        );
        assert_eq!(page.total_edges, 0);
        assert_eq!(page.total_coverage_gaps, 1);
        assert_eq!(
            page.coverage_gaps_preview[0].source,
            "event-record-identity"
        );
        assert!(page.items.iter().all(|item| matches!(
            &item.origin,
            TimelineOrigin::Event {
                activity_id: None,
                duplicate_of: None,
                observation_digest: None,
                ..
            }
        )));
    }

    #[test]
    fn twenty_five_thousand_malformed_identities_are_one_exact_grouped_gap() {
        const RECORD_COUNT: usize = 25_000;
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        for chunk in 0..25 {
            let records = (0..1_000)
                .map(|index| {
                    let id = chunk * 1_000 + index + 1;
                    let mut record = record(id as u64, id as i64, "malformed identity");
                    record.event_record_id_text = Some("not-decimal".to_string());
                    record
                })
                .collect();
            session.append(records, Vec::new()).unwrap();
        }

        let status = session.finalize().unwrap();
        assert_eq!(status.total_items, RECORD_COUNT as u64);
        assert_eq!(status.total_coverage_gaps, 1);
        let page = session.page(0, 1).unwrap();
        assert_eq!(page.coverage_gaps_preview.len(), 1);
        assert_eq!(
            page.coverage_gaps_preview[0].reason,
            format!(
                "{RECORD_COUNT} event records were excluded from diagnosis because EventRecordID text must be a non-empty decimal value; timeline rows were retained."
            )
        );

        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert_eq!(summary.findings.len(), 1);
        assert_eq!(summary.coverage_gaps.len(), 1);
        assert_eq!(summary.overview.finding_count, 1);
        assert_eq!(summary.overview.actionable_finding_count, 0);
        assert_eq!(summary.overview.coverage_gap_count, 1);
        assert_eq!(
            summary.coverage_gaps[0].detail,
            format!(
                "{RECORD_COUNT} event records were excluded from diagnosis because EventRecordID text must be a non-empty decimal value; timeline rows were retained."
            )
        );
    }

    #[test]
    fn many_large_relevant_records_are_byte_bounded_with_grouped_coverage() {
        const RECORD_COUNT: usize = 240;
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        let detail = "diagnostic-detail".repeat(7_000);
        for chunk in 0..6 {
            let records = (0..40)
                .map(|index| {
                    let id = chunk * 40 + index + 1;
                    let mut record = mdm_success_record(id as u64);
                    record.message = format!("Enrollment failed with error 0x80070005. {detail}");
                    record.event_data[0].value = "Failure".to_string();
                    record
                })
                .collect();
            session.append(records, Vec::new()).unwrap();
        }
        session.finalize().unwrap();

        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());

        assert!(summary.overview.actionable_finding_count < RECORD_COUNT);
        assert!(summary.coverage_gaps.iter().any(|gap| {
            gap.source == "event-diagnosis-projection"
                && gap.detail.contains("serialized bytes")
                && gap.detail.contains("were omitted")
        }));
        assert!(serialized_len(&summary).unwrap() <= MAX_DIAGNOSIS_RESPONSE_BYTES);
    }

    #[test]
    fn diagnosis_response_retains_tail_omission_totals_under_row_pressure() {
        let tail_totals = [("Application", 18), ("System", 9)];
        let mut coverage = tail_totals
            .map(|(source, count)| EvtxCoverageGap::tail_diagnostics_summary(source, count))
            .to_vec();
        coverage.extend((0..100).map(|index| {
            EvtxCoverageGap::new(
                "A-ordinary",
                EvtxCoverageGapKind::Record,
                format!("ordinary input gap {index:03}"),
            )
        }));
        coverage.push(EvtxCoverageGap::new(
            "A-text-lookalike",
            EvtxCoverageGapKind::LimitReached,
            "9 additional live tail diagnostics were coalesced",
        ));
        validate_diagnosis_coverage_gaps(&coverage).unwrap();

        let mut event_projection = EventDiagnosisAccumulator::new(0, 0).finish();
        event_projection.events.push(EventDiagnosis {
            family: cmtraceopen_parser::diagnosis::EventFamily::Other,
            evidence: vec![EvidenceRef::Event(
                cmtraceopen_parser::diagnosis::EventEvidenceRef {
                    source: "18/Application".into(),
                    provider: "Test.Provider".into(),
                    event_id: 100,
                    record_id: 3,
                    record_id_text: None,
                    fallback_identity: None,
                    machine: Some("18".into()),
                    channel: Some("Application".into()),
                    activity_id: None,
                    input_record_index: None,
                },
            )],
            findings: Vec::new(),
            error_tokens: Vec::new(),
        });
        let summary = DiagnosisSnapshot {
            event_projection,
            text_findings: Vec::new(),
            identity_findings: Vec::new(),
            diagnosis_input_findings: Vec::new(),
            timeline_edges: Vec::new(),
            timeline_edge_count: 0,
            timeline_coverage_gaps: Vec::new(),
            omitted_archive_text_records: 0,
            omitted_text_entries: 0,
            retained_text_finding_count: 0,
            retained_text_finding_bytes: 0,
            omitted_text_finding_count: 0,
            omitted_text_finding_bytes: 0,
        }
        .summarize(coverage);

        assert_eq!(summary.coverage_gaps.len(), MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert_eq!(summary.overview.coverage_gap_count, 104);
        assert_eq!(summary.overview.actionable_finding_count, 0);
        assert!(!serde_json::to_string(&summary.evidence)
            .unwrap()
            .contains("18/Application"));
        assert_eq!(
            summary.coverage_gaps[0].source,
            DIAGNOSIS_RESPONSE_PROJECTION_SOURCE
        );
        assert!(summary.coverage_gaps[0]
            .detail
            .contains("4 of 104 coverage gaps"));
        assert!(serialized_len(&summary).unwrap() <= MAX_DIAGNOSIS_RESPONSE_BYTES);
        assert!(!summary
            .coverage_gaps
            .iter()
            .any(|gap| gap.source == "A-text-lookalike"));
        for (source, count) in tail_totals {
            let detail = format!("{count} additional live tail diagnostics were coalesced");
            assert!(
                summary.coverage_gaps.iter().any(|gap| {
                    gap.source == source
                        && gap.state == CoverageState::Capped
                        && gap.detail == detail
                }),
                "missing exact total for {source}"
            );
            assert!(summary.findings.iter().any(|finding| {
                finding.summary == detail
                    && finding
                        .coverage_gaps
                        .iter()
                        .any(|gap| gap.source == source && gap.detail == detail)
            }));
        }
    }

    #[test]
    fn diagnosis_response_redacts_remote_coverage_without_event_evidence() {
        let mut session = EventLogAnalysisSession::new("remote-coverage-only".into());
        session.finalize().unwrap();

        let machines = ["LAB-TAIL-A", "LAB-TAIL-B"];
        let mut refusal = EvtxCoverageGap::new(
            format!("{}/Security", machines[0]),
            EvtxCoverageGapKind::AccessDenied,
            format!(
                "live tail unavailable (cannot open remote session to {}: Windows error 5)",
                machines[0]
            ),
        );
        refusal.remote_machine = Some(machines[0].into());

        let count = 9_007_199_254_740_993;
        let tail_totals = machines.map(|machine| {
            let mut gap =
                EvtxCoverageGap::tail_diagnostics_summary(&format!("{machine}/Security"), count);
            gap.remote_machine = Some(machine.into());
            gap
        });
        let local_sources = [
            "Microsoft-Windows-AAD/Operational",
            "D:/case.zip::logs/System.evtx",
        ];
        let coverage = [refusal]
            .into_iter()
            .chain(tail_totals)
            .chain(local_sources.map(|source| {
                EvtxCoverageGap::new(source, EvtxCoverageGapKind::Record, "could not read")
            }))
            .collect::<Vec<_>>();

        validate_diagnosis_coverage_gaps(&coverage).unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(coverage);
        assert!(summary.events.is_empty());

        let json = serde_json::to_string(&summary).unwrap();
        let detail = format!("{count} additional live tail diagnostics were coalesced");
        for machine in machines {
            assert!(!json.contains(machine));
        }
        let rows = summary
            .coverage_gaps
            .iter()
            .filter(|gap| gap.source == "[redacted]/Security" && gap.detail == detail)
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), machines.len());
        for gap in rows {
            assert!(summary.findings.iter().any(|finding| {
                finding.summary == detail
                    && finding
                        .coverage_gaps
                        .iter()
                        .any(|nested| nested.id == gap.id)
            }));
        }
        let redacted_refusal =
            "live tail unavailable (cannot open remote session to [redacted]: Windows error 5)";
        assert!(summary
            .findings
            .iter()
            .any(|finding| finding.summary == redacted_refusal));
        for source in local_sources {
            assert!(summary.coverage_gaps.iter().any(|gap| gap.source == source));
        }
    }

    #[test]
    fn diagnosis_response_preserves_the_remote_mask_during_event_projection() {
        let mut session = EventLogAnalysisSession::new("remote-coverage-marker".into());
        let machine = "host";
        let mut event = mdm_success_record(1);
        event.computer = machine.into();
        session.append(vec![event], Vec::new()).unwrap();
        session.finalize().unwrap();

        let mut gap = EvtxCoverageGap::tail_diagnostics_summary("host/Security", 18);
        gap.remote_machine = Some(machine.into());
        validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();

        let summary = session.diagnosis_snapshot().unwrap().summarize(vec![gap]);
        assert_eq!(summary.events.len(), 1);
        assert!(summary
            .coverage_gaps
            .iter()
            .any(|gap| gap.source == "[redacted]/Security"));
    }

    #[test]
    fn diagnosis_rejects_an_invalid_typed_tail_summary() {
        let kind = EvtxCoverageGapKind::TailDiagnosticsCoalesced;
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            "tailDiagnosticsCoalesced"
        );
        let summary = EvtxCoverageGap::tail_diagnostics_summary("Application", 18);
        validate_diagnosis_coverage_gaps(std::slice::from_ref(&summary)).unwrap();

        let mut invalid_count = summary.clone();
        invalid_count.coalesced_count = None;
        assert!(validate_diagnosis_coverage_gaps(std::slice::from_ref(&invalid_count)).is_err());
        invalid_count.coalesced_count = Some("018".into());
        assert!(validate_diagnosis_coverage_gaps(&[invalid_count]).is_err());

        let mut event_bound = summary;
        event_bound.set_event_record_id(3);
        assert!(validate_diagnosis_coverage_gaps(&[event_bound]).is_err());
    }

    #[test]
    fn diagnosis_preserves_same_field_tail_and_ordinary_gap_identities() {
        let reason = "18 additional live tail diagnostics were coalesced";
        let gaps = [
            EvtxCoverageGap::new("Application", EvtxCoverageGapKind::LimitReached, reason),
            EvtxCoverageGap::tail_diagnostics_summary("Application", 18),
        ];
        validate_diagnosis_coverage_gaps(&gaps).unwrap();
        let findings = gaps
            .into_iter()
            .enumerate()
            .map(|(ordinal, gap)| diagnosis_finding_for_input_gap(ordinal, gap))
            .collect();
        let summary =
            cmtraceopen_parser::diagnosis::summarize_cross_source(Vec::new(), findings, Vec::new());

        assert_eq!(summary.overview.coverage_gap_count, 2);
        assert_eq!(summary.coverage_gaps.len(), 2);
        assert_ne!(summary.coverage_gaps[0].id, summary.coverage_gaps[1].id);
        assert_ne!(
            summary.findings[0].finding_id,
            summary.findings[1].finding_id
        );
        assert!(summary.coverage_gaps.iter().all(|gap| {
            gap.source == "Application"
                && gap.state == CoverageState::Capped
                && gap.detail == reason
        }));
    }

    #[test]
    fn twenty_five_thousand_relevant_events_return_bounded_exact_previews() {
        const RECORD_COUNT: usize = 25_000;
        const ERROR_EVENT_COUNT: usize = 137;
        let mut session = EventLogAnalysisSession::new("test-session".to_string());
        for chunk in 0..25 {
            let records = (0..1_000)
                .map(|index| {
                    let id = chunk * 1_000 + index + 1;
                    let mut record = mdm_success_record(id as u64);
                    if id <= ERROR_EVENT_COUNT {
                        record.message =
                            "Enrollment failed with error 0x80070005 despite Success status."
                                .to_string();
                    }
                    record
                })
                .collect();
            session.append(records, Vec::new()).unwrap();
        }
        session.finalize().unwrap();

        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());

        assert!(summary.findings.len() <= MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert!(summary.evidence.len() <= MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert!(summary.coverage_gaps.len() <= MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert!(summary.correlations.len() <= MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert!(summary.events.len() <= MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert_eq!(summary.overview.actionable_finding_count, ERROR_EVENT_COUNT);
        assert_eq!(summary.overview.error_token_event_count, ERROR_EVENT_COUNT);
        assert_eq!(summary.overview.finding_count, ERROR_EVENT_COUNT + 1);
        assert_eq!(summary.overview.evidence_count, RECORD_COUNT);
        assert_eq!(summary.overview.coverage_gap_count, 1);
        assert_eq!(summary.overview.correlation_count, 0);
        assert_eq!(summary.overview.outcome, "contradictoryEvidence");
        let projection_gap = summary
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == DIAGNOSIS_RESPONSE_PROJECTION_SOURCE)
            .expect("one grouped response projection gap");
        assert!(projection_gap
            .detail
            .contains("24900 of 25000 evidence references"));
        assert!(projection_gap
            .detail
            .contains("24900 of 25000 diagnosed events"));
        assert!(projection_gap
            .detail
            .contains("The serialized response is limited to 8388608 bytes."));
        let encoded = serde_json::to_vec(&summary).unwrap();
        assert!(
            encoded.len() < 2 * 1024 * 1024,
            "bounded diagnosis response was {} bytes",
            encoded.len()
        );
    }
}

/// The Event Logs screenshot harness replies, and the always-on test that keeps them honest.
///
/// `e2e/fixtures/event-log-engine-input.json` is the synthetic engine input and
/// `e2e/fixtures/event-log-engine-replies.json` is what the engine answered for it. Both are
/// committed. `engine_replies_for_input` is the one place that turns the former into the latter, so
/// the env-gated capture test and the regular drift test cannot diverge.
#[cfg(test)]
mod screenshot_replies {
    use super::*;
    use sha2::Digest;

    const REGENERATE: &str = "regenerate with `node e2e/fixtures/capture-event-log-replies.mjs`";

    /// Replays the UI's call sequence over `input`: create, append in chunks, finalize, every
    /// timeline page, linked origins, requested windows, diagnose. Uses no Tauri runtime.
    fn engine_replies_for_input(
        input: &serde_json::Value,
        mut windows: serde_json::Value,
    ) -> serde_json::Value {
        let records: Vec<EvtxRecord> = serde_json::from_value(input["records"].clone()).unwrap();
        let entries: Vec<LogEntry> = match input.get("entries") {
            Some(value) => serde_json::from_value(value.clone()).expect("log entry array"),
            None => Vec::new(),
        };
        let gaps: Vec<EvtxCoverageGap> =
            serde_json::from_value(input["coverageGaps"].clone()).unwrap();
        let chunk_limit = input["chunkRecordLimit"].as_u64().unwrap() as usize;
        let page_size = input["pageSize"].as_u64().unwrap() as u32;
        let session_id = input["sessionId"].as_str().unwrap().to_string();

        let mut session = EventLogAnalysisSession::new(session_id.clone());
        let create = session.status();
        let mut append = Vec::new();
        let mut chunk_counts = Vec::new();
        for chunk in records.chunks(chunk_limit) {
            let inputs = chunk
                .iter()
                .cloned()
                .map(EventLogAnalysisRecordInput::complete)
                .collect();
            append.push(session.append_inputs(inputs, Vec::new()).unwrap());
            chunk_counts.push(chunk.len());
        }
        let mut entry_counts = vec![0; chunk_counts.len()];
        for chunk in entries.chunks(chunk_limit) {
            let inputs = chunk
                .iter()
                .cloned()
                .map(EventLogAnalysisLogEntryInput::complete)
                .collect();
            append.push(session.append_inputs(Vec::new(), inputs).unwrap());
            chunk_counts.push(0);
            entry_counts.push(chunk.len());
        }
        let finalize = session.finalize().unwrap();
        let mut pages = Vec::new();
        let mut origins = None;
        let mut offset = 0u64;
        loop {
            let page = session.page(offset, page_size).unwrap();
            let next = page.next_offset;
            if offset == 0 && page.total_edges > 0 {
                assert_eq!(usize_to_u64(page.edges_preview.len()), page.total_edges);
                let mut seen = HashSet::new();
                let mut origin_ids = Vec::new();
                for edge in &page.edges_preview {
                    for id in std::iter::once(&edge.from_id)
                        .chain(&edge.to_id)
                        .chain(&edge.candidate_ids)
                    {
                        if seen.insert(id) {
                            origin_ids.push(id.clone());
                        }
                    }
                }
                let lookup = session
                    .timeline_origins(finalize.revision, &origin_ids, 0, 0)
                    .unwrap();
                assert!(lookup.next_offset.is_none());
                assert!(lookup.omitted_by.is_none());
                assert!(lookup.not_found_ids.is_empty());
                assert_eq!(lookup.items.len(), origin_ids.len());
                origins = Some(serde_json::json!({ "originIds": origin_ids, "page": lookup }));
            }
            pages.push(serde_json::json!({ "offset": offset, "limit": page_size, "page": page }));
            match next {
                Some(next) => offset = next,
                None => break,
            }
        }
        for request in windows.as_array_mut().expect("timeline window requests") {
            let start_ms = request["startMs"].as_i64().unwrap();
            let end_ms = request["endMs"].as_i64().unwrap();
            let limit = u32::try_from(request["limit"].as_u64().unwrap()).unwrap();
            let window = session.window(start_ms, end_ms, limit).unwrap();
            request["window"] = serde_json::to_value(window).unwrap();
        }
        let diagnosis = session
            .diagnosis_snapshot_for_coverage(&gaps)
            .unwrap()
            .summarize(gaps.clone());

        serde_json::json!({
            "sessionId": session_id,
            "appendChunkRecordCounts": chunk_counts,
            "appendChunkEntryCounts": entry_counts,
            "diagnoseCoverageGaps": gaps,
            "create": create,
            "append": append,
            "finalize": finalize,
            "timelinePages": pages,
            "timelineOrigins": origins,
            "timelineWindows": windows,
            "diagnosis": diagnosis,
        })
    }

    /// Captures the real engine's replies. Not a regression test: it only runs when
    /// `CMTRACE_EVENT_LOG_REPLIES_INPUT` and `CMTRACE_EVENT_LOG_REPLIES_OUTPUT` are both set, which
    /// `e2e/fixtures/capture-event-log-replies.mjs` does.
    #[test]
    #[ignore = "run by e2e/fixtures/capture-event-log-replies.mjs"]
    fn capture_event_log_replies() {
        let (Some(input_path), Some(output_path)) = (
            std::env::var_os("CMTRACE_EVENT_LOG_REPLIES_INPUT"),
            std::env::var_os("CMTRACE_EVENT_LOG_REPLIES_OUTPUT"),
        ) else {
            println!(
                "skipping: set CMTRACE_EVENT_LOG_REPLIES_INPUT and CMTRACE_EVENT_LOG_REPLIES_OUTPUT to capture"
            );
            return;
        };
        let input_text = std::fs::read_to_string(&input_path)
            .unwrap_or_else(|error| panic!("read {}: {error}", input_path.to_string_lossy()));
        let mut envelope: serde_json::Value = serde_json::from_str(&input_text)
            .unwrap_or_else(|error| panic!("parse {}: {error}", input_path.to_string_lossy()));
        let windows = envelope["timelineWindows"].take();
        let output = engine_replies_for_input(&envelope["input"], windows);
        std::fs::write(&output_path, serde_json::to_string(&output).unwrap())
            .unwrap_or_else(|error| panic!("write {}: {error}", output_path.to_string_lossy()));
    }

    fn read_fixture_text(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("e2e")
            .join("fixtures")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}; {REGENERATE}", path.display()))
    }

    fn read_fixture(name: &str) -> serde_json::Value {
        let text = read_fixture_text(name);
        serde_json::from_str(&text)
            .unwrap_or_else(|error| panic!("parse {name}: {error}; {REGENERATE}"))
    }

    /// Always on: the committed replies must be exactly what the engine answers for the committed
    /// input. A hand edit of the replies, or an engine change that alters them, fails here.
    ///
    /// Also pins `provenance.inputSha256` (the link the screenshot spec uses between the dataset
    /// and the replies) to the SHA-256 of the committed input file's bytes.
    ///
    /// Not compared: `about`, `provenance.engineCommit`, `provenance.engineTreeDirty` and
    /// `provenance.capturedBy`. `provenance.inputSha256` is pinned here to the input bytes, and
    /// `capture-event-log-replies.mjs --check` verifies `provenance.engineSourceSha256`.
    #[test]
    fn committed_engine_replies_match_the_engine() {
        for scope in [
            "",
            "-brush",
            "-resize-start",
            "-resize-end",
            "-finding",
            "-brush-text",
            "-triage",
            "-linked",
        ] {
            assert_engine_replies(
                &format!("event-log-engine{scope}-input.json"),
                &format!("event-log-engine{scope}-replies.json"),
            );
        }
    }

    fn assert_engine_replies(input_name: &str, replies_name: &str) {
        let input_text = read_fixture_text(input_name);
        let input: serde_json::Value = serde_json::from_str(&input_text)
            .unwrap_or_else(|error| panic!("parse {input_name}: {error}"));
        let mut committed = read_fixture(replies_name);
        let committed = committed.as_object_mut().expect("replies are an object");
        committed.remove("about");
        let provenance = committed
            .remove("provenance")
            .expect("replies have provenance");
        let input_sha256: String = sha2::Sha256::digest(input_text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            provenance["inputSha256"].as_str(),
            Some(input_sha256.as_str()),
            "e2e/fixtures/{replies_name} provenance.inputSha256 is not the SHA-256 of \
             e2e/fixtures/{input_name}; {REGENERATE} (do not hand-edit the replies)"
        );

        let window_file = match input_name {
            "event-log-engine-input.json" => Some("event-log-engine-windows.json"),
            "event-log-engine-linked-input.json" => Some("event-log-engine-linked-windows.json"),
            _ => None,
        };
        let windows = if let Some(name) = window_file {
            let mut manifest = read_fixture(name);
            assert_eq!(
                manifest["inputSha256"].as_str(),
                Some(input_sha256.as_str()),
                "{name} does not match {input_name}; {REGENERATE}"
            );
            manifest["timelineWindows"].take()
        } else {
            serde_json::json!([])
        };
        let actual = engine_replies_for_input(&input, windows);
        let actual = actual.as_object().expect("engine replies are an object");

        let mut keys: Vec<&String> = committed.keys().chain(actual.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            assert!(
                committed.get(key) == actual.get(key),
                "e2e/fixtures/{replies_name} field `{key}` no longer matches what the \
                 engine answers for e2e/fixtures/{input_name}; {REGENERATE} \
                 (do not hand-edit the replies)"
            );
        }
    }
}
