//! Markdown tables for the events selected in one finalized analysis timeline.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use cmtraceopen_parser::unified_timeline::{
    timeline_rows, TimelineOrigin, TimelineSeverity, UnifiedTimeline,
};

use super::MAX_SAFE_EVENT_RECORD_ID;

const ROW_LIMIT: usize = 500;
const INVALID_SELECTION: &str = "Missing or ambiguous event selection";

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
pub fn render_event_tables(timeline: &UnifiedTimeline, ids: &[String]) -> Result<String, String> {
    if ids.is_empty() || ids.len() > timeline.items.len() + timeline.unplaced.len() {
        return Err(INVALID_SELECTION.into());
    }
    let mut selected = HashMap::with_capacity(ids.len());
    for id in ids {
        if id.trim().is_empty() || selected.insert(id.as_str(), false).is_some() {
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
            event_id,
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
        let level = item.map(|row| row.severity);
        *levels.entry(level).or_insert(0usize) += 1;
        *events.entry(*event_id).or_insert(0usize) += 1;
        count += 1;
        if count <= ROW_LIMIT {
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

fn level_name(level: Option<TimelineSeverity>) -> &'static str {
    use TimelineSeverity::*;
    match level {
        Some(Critical) => "Critical",
        Some(Error) => "Error",
        Some(Warning) => "Warning",
        Some(Info) => "Info",
        Some(Verbose) => "Verbose",
        None => "Unknown",
    }
}
