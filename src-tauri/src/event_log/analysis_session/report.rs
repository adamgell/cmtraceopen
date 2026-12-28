//! Markdown report for one finalized analysis timeline.

mod chains;

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use cmtraceopen_parser::unified_timeline::{
    timeline_rows, TimelineOrigin, TimelineSeverity, UnifiedTimeline,
};

use super::{
    CoverageState, DiagnosisSnapshot, EventLogAnalysisSession, EvtxCoverageGap, FindingClass,
    MAX_SAFE_EVENT_RECORD_ID,
};
use cmtraceopen_parser::intune::apps::windows::common::redact_text;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReportScope {
    source_mode: SourceMode,
    window: Option<[i64; 2]>,
    event_since: Option<i64>,
    filters: std::collections::BTreeSet<ReportFilter>,
    chains: Vec<chains::ReportChain>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
enum SourceMode {
    Live,
    Files,
    Remote,
}

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
enum ReportFilter {
    Channel,
    Level,
    EventId,
    Search,
    QuickFilter,
    RecordScope,
}

pub(super) struct PreparedReport {
    scope: ReportScope,
    tables: Option<String>,
    correlations: String,
    text_count: usize,
    diagnosis: DiagnosisSnapshot,
}

// Submitted record positions include archived logs. Only native event origins can
// consume a requested position, including those omitted from the unplaced preview.
pub(super) fn prepare_report_for_ordinals(
    session: &EventLogAnalysisSession,
    revision: u64,
    input_ordinals: &[usize],
    scope: ReportScope,
) -> Result<PreparedReport, String> {
    let timeline = session.finalized_timeline()?;
    let row_count = timeline.items.len() + timeline.unplaced.len();
    if input_ordinals.len() > row_count {
        return Err(INVALID_SELECTION.into());
    }
    let mut pending = vec![false; row_count];
    for &ordinal in input_ordinals {
        let slot = pending.get_mut(ordinal).ok_or(INVALID_SELECTION)?;
        if std::mem::replace(slot, true) {
            return Err(INVALID_SELECTION.into());
        }
    }
    let mut ids = Vec::with_capacity(input_ordinals.len());
    for (origin, _) in timeline_rows(&timeline.items, &timeline.unplaced) {
        if let TimelineOrigin::Event {
            input_ordinal,
            stable_id,
            ..
        } = origin
        {
            let ordinal = input_ordinal.ok_or(INVALID_SELECTION)?;
            let slot = pending.get_mut(ordinal).ok_or(INVALID_SELECTION)?;
            if !std::mem::take(slot) {
                return Err(INVALID_SELECTION.into());
            }
            ids.push(stable_id.as_str());
        }
    }
    if ids.len() != input_ordinals.len() {
        return Err(INVALID_SELECTION.into());
    }
    prepare_report(session, revision, &ids, scope)
}

// The diagnosis covers every input rather than a page of results. A narrower event
// selection must be analyzed in its own session before it can use the findings.
pub(super) fn prepare_report(
    session: &EventLogAnalysisSession,
    revision: u64,
    ids: &[impl AsRef<str>],
    scope: ReportScope,
) -> Result<PreparedReport, String> {
    let timeline = session.finalized_timeline()?;
    if session.revision != revision {
        return Err("Analysis revision changed".into());
    }
    if let Some([from, to]) = scope.window {
        if from > to
            || from.unsigned_abs() > MAX_SAFE_EVENT_RECORD_ID
            || to.unsigned_abs() > MAX_SAFE_EVENT_RECORD_ID
            || !timeline.unplaced.is_empty()
            || timeline
                .items
                .iter()
                .any(|item| !(from..=to).contains(&item.timestamp_ms))
        {
            return Err("Invalid report time window".into());
        }
    }
    if let Some(since) = scope.event_since {
        if since.unsigned_abs() > MAX_SAFE_EVENT_RECORD_ID
            || timeline_rows(&timeline.items, &timeline.unplaced).any(|(origin, item)| {
                matches!(origin, TimelineOrigin::Event { .. })
                    && item.is_none_or(|row| row.timestamp_ms < since)
            })
        {
            return Err("Invalid report event cutoff".into());
        }
    }
    let text_count = timeline_rows(&timeline.items, &timeline.unplaced)
        .filter(|(origin, _)| matches!(origin, TimelineOrigin::Log { .. }))
        .count();
    if ids.len() != timeline.items.len() + timeline.unplaced.len() - text_count {
        return Err(INVALID_SELECTION.into());
    }
    let tables = if ids.is_empty() {
        None
    } else {
        Some(render_event_tables(timeline, ids, &session.record_levels)?)
    };
    let correlations = chains::render_chains(timeline, &scope.chains)?;
    Ok(PreparedReport {
        correlations,
        scope,
        tables,
        text_count,
        diagnosis: session.diagnosis_snapshot()?,
    })
}

fn counted(count: usize, noun: &str) -> String {
    let suffix = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{suffix}")
}

fn finding_label(class: FindingClass) -> &'static str {
    match class {
        FindingClass::ConfirmedFailure => "Confirmed failure",
        FindingClass::LikelyContributor => "Likely contributor",
        FindingClass::Symptom => "Symptom",
        FindingClass::Recovered => "Recovered",
        FindingClass::ContradictoryEvidence => "Contradictory evidence",
        FindingClass::CoverageGap => "Coverage gap",
        _ => "Unknown",
    }
}

impl PreparedReport {
    pub(super) fn render(self, gaps: Vec<EvtxCoverageGap>) -> Result<String, String> {
        super::validate_diagnosis_coverage_gaps(&gaps)?;
        // summarize collects known machines before truncation and applies the native
        // redacted display projection. Never publish gap labels, paths or message bodies.
        let summary = self.diagnosis.summarize(gaps);
        let totals = &summary.overview;
        if self.tables.is_none() && self.text_count == 0 && totals.coverage_gap_count == 0 {
            return Err(INVALID_SELECTION.into());
        }
        let mut out = format!(
            "# Event Logs report\n\nSource mode: {:?}\n\nMachine: [redacted]\n\n",
            self.scope.source_mode
        );
        if let Some([from, to]) = self.scope.window {
            writeln!(out, "Time window (epoch ms): {from} to {to}\n").unwrap();
        } else if self.scope.event_since.is_none() {
            out.push_str("Time window: All available times\n\n");
        }
        if let Some(since) = self.scope.event_since {
            writeln!(out, "Events since (epoch ms): {since}\n").unwrap();
        }
        let filters = self
            .scope
            .filters
            .iter()
            .map(|filter| match filter {
                ReportFilter::Channel => "Channel",
                ReportFilter::Level => "Level",
                ReportFilter::EventId => "Event ID",
                ReportFilter::Search => "Search",
                ReportFilter::QuickFilter => "Quick filter",
                ReportFilter::RecordScope => "Record scope",
            })
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            out,
            "Filters: {}\n",
            if filters.is_empty() { "None" } else { &filters }
        )
        .unwrap();
        writeln!(out, "Text log entries in analysis: {}\n", self.text_count).unwrap();
        writeln!(
            out,
            "## Findings\n\n{}, {}\n",
            counted(totals.finding_count, "finding"),
            counted(totals.coverage_gap_count, "coverage gap")
        )
        .unwrap();
        // The engine bounds findings and coverage separately. An access denial can
        // survive in the coverage list after its mirrored finding has been dropped.
        let mut coverage = BTreeMap::new();
        for gap in &summary.coverage_gaps {
            let state = match gap.state {
                CoverageState::AccessDenied => "Access denied".to_owned(),
                CoverageState::ParseFailed => "Parse failed".to_owned(),
                CoverageState::ProviderDescriptionUnavailable => {
                    "Provider description unavailable".to_owned()
                }
                state => format!("{state:?}"),
            };
            *coverage.entry(state).or_insert(0usize) += 1;
        }
        for (state, count) in coverage {
            writeln!(out, "- Coverage gap: {state} ({count})").unwrap();
        }
        let omitted_gaps = totals
            .coverage_gap_count
            .saturating_sub(summary.coverage_gaps.len());
        if omitted_gaps > 0 {
            writeln!(out, "\n{} omitted\n", counted(omitted_gaps, "coverage gap")).unwrap();
        }
        for finding in &summary.findings {
            if finding.class == FindingClass::CoverageGap {
                continue;
            }
            // Engine titles are the only text field. A single-line code span prevents
            // Markdown, HTML and automatic links from executing in the saved report.
            let title = redact_text(&finding.title).replace(
                |c: char| c.is_control() || c == '`' || matches!(c, '\u{2028}' | '\u{2029}'),
                " ",
            );
            writeln!(
                out,
                "- `{title}` ({}, {:?}, {:?} confidence)",
                finding_label(finding.class),
                finding.severity,
                finding.confidence
            )
            .unwrap();
            // The report also omits every reference retained by the display projection.
            let omitted = finding
                .evidence_omitted
                .saturating_add(finding.evidence.len());
            if omitted > 0 {
                writeln!(
                    out,
                    "  - {} omitted",
                    counted(omitted, "evidence reference")
                )
                .unwrap();
            }
        }
        let omitted = totals.finding_count.saturating_sub(summary.findings.len());
        if omitted > 0 {
            writeln!(out, "\n{} omitted", counted(omitted, "finding")).unwrap();
        }
        out.push('\n');
        out.push_str(&self.correlations);
        out.push_str(self.tables.as_deref().unwrap_or("No event rows\n"));
        Ok(out)
    }
}

const ROW_LIMIT: usize = 500;
const INVALID_SELECTION: &str = "Missing or ambiguous event selection";

fn event_id_label(id: u32, missing: bool) -> String {
    if missing {
        "Unknown".to_owned()
    } else {
        id.to_string()
    }
}

fn record_number(numeric: u64, text: Option<&str>) -> Option<u64> {
    let number = match text {
        Some(value) if value.bytes().all(|byte| byte.is_ascii_digit()) => {
            let exact = value.parse().ok()?;
            if numeric <= MAX_SAFE_EVENT_RECORD_ID && exact != numeric {
                return None;
            }
            exact
        }
        None if numeric <= MAX_SAFE_EVENT_RECORD_ID => numeric,
        _ => return None,
    };
    (number != 0).then_some(number)
}

/// Select by complete occurrence ID. Never interpolate these IDs, source fields or
/// free text into Markdown. Only numbers and native level names reach the tables.
pub fn render_event_tables(
    timeline: &UnifiedTimeline,
    ids: &[impl AsRef<str>],
    record_levels: &[TimelineSeverity],
) -> Result<String, String> {
    if ids.is_empty() || ids.len() > timeline.items.len() + timeline.unplaced.len() {
        return Err(INVALID_SELECTION.into());
    }
    let mut selected = HashMap::with_capacity(ids.len());
    for id in ids {
        let id = id.as_ref();
        if id.trim().is_empty() || selected.insert(id, false).is_some() {
            return Err(INVALID_SELECTION.into());
        }
    }

    let mut levels = BTreeMap::new();
    let mut events = HashMap::new();
    let mut rows = String::new();
    let mut count = 0;
    for (origin, item) in timeline_rows(&timeline.items, &timeline.unplaced) {
        let TimelineOrigin::Event {
            stable_id,
            input_ordinal,
            event_id,
            event_id_missing,
            record_id,
            record_id_text,
            ..
        } = origin
        else {
            continue;
        };
        let Some(seen) = selected.get_mut(stable_id.as_str()) else {
            continue;
        };
        if std::mem::replace(seen, true) {
            return Err(INVALID_SELECTION.into());
        }
        let level = record_levels
            .get(input_ordinal.ok_or(INVALID_SELECTION)?)
            .copied()
            .ok_or(INVALID_SELECTION)?;
        *levels.entry(level).or_insert(0usize) += 1;
        if !*event_id_missing {
            *events.entry(*event_id).or_insert(0usize) += 1;
        }
        count += 1;
        if count <= ROW_LIMIT {
            let event_id = event_id_label(*event_id, *event_id_missing);
            let time =
                item.map_or_else(|| "Unplaced".to_owned(), |row| row.timestamp_ms.to_string());
            let number = record_number(*record_id, record_id_text.as_deref())
                .map_or_else(|| "Unknown".to_owned(), |value| value.to_string());
            writeln!(
                rows,
                "| {time} | {event_id} | {} | {number} |",
                level_name(level)
            )
            .unwrap();
        }
    }
    if count != ids.len() {
        return Err(INVALID_SELECTION.into());
    }

    let mut report = String::from("## Level mix\n\n| Level | Count |\n|---|---:|\n");
    for (level, n) in levels {
        writeln!(report, "| {} | {n} |", level_name(level)).unwrap();
    }
    report
        .push_str("\n## Top 10 event IDs across providers\n\n| Event ID | Count |\n|---:|---:|\n");
    let mut ranked: Vec<_> = events.into_iter().collect();
    ranked.sort_unstable_by_key(|&(id, n)| (Reverse(n), id));
    for (id, n) in ranked.into_iter().take(10) {
        writeln!(report, "| {id} | {n} |").unwrap();
    }
    writeln!(report, "\n## Visible events ({count})\n").unwrap();
    if timeline
        .coverage_gaps
        .iter()
        .any(|gap| gap.source == super::RECORD_IDENTITY_SOURCE)
    {
        report.push_str("Some record numbers in this session could not be verified. Check the original records before using these numbers.\n\n");
    }
    report.push_str("| Epoch ms | Event ID | Level | Record number |\n|---:|---:|---|---:|\n");
    report.push_str(&rows);
    if count > ROW_LIMIT {
        writeln!(
            report,
            "\n{} omitted from the event table.",
            count - ROW_LIMIT
        )
        .unwrap();
    }
    Ok(report)
}

fn level_name(level: TimelineSeverity) -> &'static str {
    use TimelineSeverity::*;
    match level {
        Critical => "Critical",
        Error => "Error",
        Warning => "Warning",
        Info => "Info",
        Verbose => "Verbose",
    }
}
