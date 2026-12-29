//! Verify the UI's connected groups against the complete native edge list.
//! The report never interpolates source identifiers, key values or witness text.

use super::counted;
use cmtraceopen_parser::unified_timeline::{
    origin_id, timeline_rows, TimelineCorrelationConfidence as Confidence,
    TimelineCorrelationCoverageState as Coverage, TimelineCorrelationEdge as Edge,
    TimelineCorrelationKeyKind as Key, TimelineCorrelationStrength as Strength, TimelineOrigin,
    UnifiedTimeline,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
enum Claim {
    Exact,
    Candidate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ReportChain {
    strength: Claim,
    members: Vec<String>,
    edge_offsets: Vec<usize>,
}

const INVALID: &str = "Invalid report chain selection";

fn pair(edge: &Edge) -> Option<(&str, &str)> {
    let a = edge.from_id.as_str();
    let b = edge.to_id.as_deref()?;
    (a != b).then(|| (a.min(b), a.max(b)))
}

fn evidence(edge: &Edge) -> Result<(Claim, &'static str), String> {
    let (field, label) = match edge.key.kind {
        Key::ActivityId | Key::RelatedActivityId => ("activityId", "Activity ID"),
        Key::ProviderChannelEventRecord => {
            ("providerChannelEventRecord", "Provider, channel and record")
        }
        Key::ProcessStart => ("processStart", "Process start"),
        Key::SessionId => ("sessionId", "Session ID"),
        Key::DeviceId => ("deviceId", "Device ID"),
        Key::EnrollmentId => ("enrollmentId", "Enrollment ID"),
        Key::UserId => ("userId", "User ID"),
        Key::Secondary => ("secondary", "Secondary identifier"),
        _ => return Err(INVALID.into()),
    };
    let (a, b) = pair(edge).ok_or(INVALID)?;
    if edge.key.value.is_empty()
        || !edge.candidate_ids.is_empty()
        || edge.evidence.len() != 2
        || ![a, b].iter().all(|id| {
            edge.evidence.iter().any(|w| {
                w.origin_id == *id
                    && w.value == edge.key.value
                    && (w.field == field
                        || (field == "activityId" && w.field == "relatedActivityId"))
            })
        })
    {
        return Err(INVALID.into());
    }
    let claim = match (edge.strength, edge.confidence, &edge.key.kind) {
        (Strength::Candidate, Confidence::Low, Key::Secondary) => Claim::Candidate,
        (Strength::Exact, Confidence::High, kind) if kind != &Key::Secondary => Claim::Exact,
        _ => return Err(INVALID.into()),
    };
    Ok((claim, label))
}

// Number events in the order of the visible-events table. Text entries use
// a separate series. A repeated origin cannot identify a particular row.
fn references<'a>(
    timeline: &UnifiedTimeline,
    chains: &'a [ReportChain],
) -> Result<HashMap<&'a str, String>, String> {
    let mut references = HashMap::new();
    for member in chains.iter().flat_map(|chain| &chain.members) {
        if member.is_empty() || references.insert(member.as_str(), String::new()).is_some() {
            return Err(INVALID.into());
        }
    }
    if references.is_empty() {
        return Ok(references);
    }
    let (mut events, mut logs) = (0usize, 0usize);
    for (origin, _) in timeline_rows(&timeline.items, &timeline.unplaced) {
        let (kind, index, slot) = match origin {
            TimelineOrigin::Event { stable_id, .. } => {
                events += 1;
                ("Event", events, references.get_mut(stable_id.as_str()))
            }
            TimelineOrigin::Log { .. } => {
                logs += 1;
                ("Log", logs, references.get_mut(origin_id(origin).as_str()))
            }
            _ => return Err(INVALID.into()),
        };
        if let Some(slot) = slot {
            if !slot.is_empty() {
                return Err(INVALID.into());
            }
            *slot = format!("{kind} {index}");
            if index > super::ROW_LIMIT {
                if let TimelineOrigin::Event {
                    event_id,
                    event_id_missing,
                    record_id,
                    record_id_text,
                    ..
                } = origin
                {
                    let event_id = super::event_id_label(*event_id, *event_id_missing);
                    let number = super::record_number(*record_id, record_id_text.as_deref())
                        .map_or_else(|| "unavailable".to_owned(), |n| n.to_string());
                    write!(slot, " (event ID {event_id}, record {number})").unwrap();
                }
            }
        }
    }
    if references.values().any(String::is_empty) {
        return Err(INVALID.into());
    }
    Ok(references)
}

pub(super) fn render_chains(
    timeline: &UnifiedTimeline,
    chains: &[ReportChain],
) -> Result<String, String> {
    // One ambiguous or uncovered observation vetoes the whole unordered pair,
    // even if the caller omitted that offset or it fell outside the preview.
    let veto: HashSet<_> = timeline
        .edges
        .iter()
        .filter(|e| {
            e.strength == Strength::Ambiguous
                || e.coverage.state != Coverage::Covered
                || e.coverage.gap.is_some()
                || e.coverage.other_omission.is_some()
        })
        .filter_map(pair)
        .collect();
    let mut eligible: HashSet<_> = timeline
        .edges
        .iter()
        .enumerate()
        .filter_map(|(index, e)| pair(e).filter(|p| !veto.contains(p)).map(|_| index))
        .collect();
    let references = references(timeline, chains)?;
    let mut out = String::from("## Correlation chains\n\n");
    if !timeline.coverage_gaps.is_empty() {
        out.push_str(
            "The timeline has coverage gaps. Additional relationships may be missing.\n\n",
        );
    }
    if !veto.is_empty() {
        writeln!(
            out,
            "{} excluded because of incomplete coverage or ambiguous evidence.\n",
            counted(veto.len(), "pair")
        )
        .unwrap();
    }
    if chains.is_empty() {
        out.push_str("No exact or candidate links qualified for this report.\n\n");
    } else {
        out.push_str("Event numbers follow the event table. Log numbers follow timeline order. Unplaced entries come last in each series.\n\n");
    }
    for chain in chains {
        if chain.members.len() < 2 {
            return Err(INVALID.into());
        }
        let mut graph: HashMap<&str, Vec<&str>> = chain
            .members
            .iter()
            .map(|id| (id.as_str(), Vec::new()))
            .collect();
        let mut weakest = Claim::Exact;
        let title = match chain.strength {
            Claim::Exact => "Exact",
            Claim::Candidate => "Candidate",
        };
        writeln!(
            out,
            "### {title} · {} · {}\n",
            counted(chain.members.len(), "member"),
            counted(chain.edge_offsets.len(), "observation")
        )
        .unwrap();
        for offset in &chain.edge_offsets {
            if !eligible.remove(offset) {
                return Err(INVALID.into());
            }
            let edge = &timeline.edges[*offset];
            let (a, b) = pair(edge).ok_or(INVALID)?;
            graph.get_mut(a).ok_or(INVALID)?.push(b);
            graph.get_mut(b).ok_or(INVALID)?.push(a);
            let (claim, label) = evidence(edge)?;
            if claim == Claim::Candidate {
                weakest = Claim::Candidate;
            }
            let related = |id: &str| {
                edge.evidence
                    .iter()
                    .any(|w| w.origin_id == id && w.field == "relatedActivityId")
            };
            match (related(a), related(b)) {
                (true, false) => writeln!(
                    out,
                    "- {} · Related Activity ID and {} · Activity ID",
                    references[a], references[b]
                ),
                (false, true) => writeln!(
                    out,
                    "- {} · Activity ID and {} · Related Activity ID",
                    references[a], references[b]
                ),
                (true, true) => writeln!(
                    out,
                    "- {} and {} · Related Activity ID",
                    references[a], references[b]
                ),
                (false, false) => {
                    writeln!(out, "- {} and {} · {label}", references[a], references[b])
                }
            }
            .unwrap();
        }
        out.push('\n');
        let mut pending = vec![chain.members[0].as_str()];
        while let Some(id) = pending.pop() {
            if let Some(peers) = graph.remove(id) {
                pending.extend(peers);
            }
        }
        if !graph.is_empty() || weakest != chain.strength {
            return Err(INVALID.into());
        }
    }
    if !eligible.is_empty() {
        return Err(INVALID.into());
    }
    out.push_str("## Nearby, not linked\n\nNo independent proximity evidence is available for this report.\n\n");
    Ok(out)
}
