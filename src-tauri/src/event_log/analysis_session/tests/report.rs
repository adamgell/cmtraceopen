use super::super::report::render_event_tables;
use super::*;
use cmtraceopen_parser::unified_timeline::{origin_id, timeline_rows, TimelineOrigin};

fn visible_ids(timeline: &UnifiedTimeline) -> Vec<String> {
    timeline_rows(&timeline.items, &timeline.unplaced)
        .filter(|(origin, _)| matches!(origin, TimelineOrigin::Event { .. }))
        .map(|(origin, _)| origin_id(origin))
        .collect()
}

#[test]
fn report_projection_excludes_source_text_and_markdown_injection() {
    let machine = "DESKTOP-JANE";
    let sid = "S-1-5-21-397955417-626881126-188441444-1010";
    let tenant = "00000001-0000-0000-0000-000000000000";
    let mut row = mdm_success_record(1);
    row.computer = machine.into();
    row.user_sid = Some(sid.into());
    row.source_label = format!("{machine}/{tenant}");
    row.provider = format!("![image](https://example.invalid/{sid})");
    row.message = format!("Computer={machine} UserSid={sid} TenantId={tenant}\n# forged");
    row.event_data.push(EvtxField {
        name: "TenantId".into(),
        value: tenant.into(),
    });
    let session = finalized_session(vec![row]);
    let timeline = session.finalized_timeline().unwrap();
    let report = render_event_tables(timeline, &visible_ids(timeline)).unwrap();
    assert!(report.contains("| 1 | 100 | Info | 1 |"));
    for secret in [machine, sid, tenant, "https:", "forged"] {
        assert!(!report.contains(secret));
    }
}

#[test]
fn report_selects_the_exact_source_and_keeps_decimal_record_ids() {
    let mut a = record(1, 70, "first");
    a.event_record_id = 9_007_199_254_740_992;
    a.event_record_id_text = Some("9007199254740993".into());
    let mut b = a.clone();
    b.computer = "OTHER".into();
    b.event_id = 702;
    b.timestamp_epoch = Some(80);
    let session = finalized_session(vec![a, b]);
    let timeline = session.finalized_timeline().unwrap();
    let ids = visible_ids(timeline);
    assert_eq!(ids.len(), 2);
    let report = render_event_tables(timeline, &ids[1..]).unwrap();
    assert!(report.contains("| 80 | 702 | Info | 9007199254740993 |"));
    assert!(!report.contains("100"));
    assert!(!report.contains("9007199254740992"));
}

#[test]
fn report_rejects_unknown_repeated_and_ambiguous_keys_without_echoing_input() {
    let session = scrambled_session(2);
    let mut timeline = session.finalized_timeline().unwrap().clone();
    let ids = visible_ids(&timeline);
    for bad in [
        vec![],
        vec![ids[0].clone(), "PRIVATE".into()],
        vec![ids[0].clone(); 2],
    ] {
        assert!(!render_event_tables(&timeline, &bad)
            .unwrap_err()
            .contains("PRIVATE"));
    }
    timeline.items[1].origin = timeline.items[0].origin.clone();
    assert!(render_event_tables(&timeline, &ids[..1]).is_err());
}

#[test]
fn report_counts_all_visible_rows_before_capping_the_table() {
    let mut rows: Vec<_> = (1..=501).map(|n| record(n, n as i64, "event")).collect();
    rows[500].event_id = 888;
    rows[500].level = EvtxLevel::Critical;
    let session = finalized_session(rows);
    let timeline = session.finalized_timeline().unwrap();
    let mut ids = visible_ids(timeline);
    ids.reverse();
    let report = render_event_tables(timeline, &ids).unwrap();
    assert!(report.contains("| 100 | 500 |"));
    assert!(report.contains("| 888 | 1 |"));
    assert!(report.contains("| Critical | 1 |"));
    assert!(report.contains("1 omitted"));
    assert_eq!(report.matches(" | Info | ").count(), 500);
    assert!(report.contains("| 500 | 100 | Info | 500 |"));
    assert!(!report.contains("| 501 | 888 |"));
}

#[test]
fn report_discloses_unplaced_events_without_inventing_time_or_level() {
    let mut row = record(4, 0, "unplaced");
    row.timestamp_epoch = None;
    row.timestamp.clear();
    let session = finalized_session(vec![row]);
    let timeline = session.finalized_timeline().unwrap();
    let report = render_event_tables(timeline, &visible_ids(timeline)).unwrap();
    assert!(report.contains("| Unplaced | 100 | Unknown | 4 |"));
    assert!(report.contains("| Unknown | 1 |"));
    assert!(!report.contains("Info"));
}

#[test]
fn report_sees_past_the_preview_and_separates_epoch_zero_from_unplaced() {
    let mut rows = vec![record(1, 0, "epoch")];
    for n in 2..=102 {
        let mut row = record(n, 0, "missing");
        row.timestamp_epoch = None;
        row.timestamp.clear();
        rows.push(row);
    }
    let session = finalized_session(rows);
    let page = session.page(0, 1).unwrap();
    assert!(page.unplaced_preview.len() < 101);
    let timeline = session.finalized_timeline().unwrap();
    let report = render_event_tables(timeline, &visible_ids(timeline)).unwrap();
    assert!(report.contains("| 0 | 100 | Info | 1 |"));
    assert!(report.contains("| Unplaced | 100 | Unknown | 102 |"));
    assert!(report.contains("| Unknown | 101 |"));
    assert!(report.contains("| 100 | 102 |"));
}

#[test]
fn report_never_presents_a_rounded_number_as_exact() {
    let mut row = record(1, 30, "missing identity");
    row.event_record_id = 9_007_199_254_740_992;
    row.event_record_id_text = Some("![](https://private)".into());
    let session = finalized_session(vec![row]);
    let timeline = session.finalized_timeline().unwrap();
    let report = render_event_tables(timeline, &visible_ids(timeline)).unwrap();
    assert!(report.contains("| 30 | 100 | Info | Unknown |"));
    assert!(!report.contains("9007199254740992"));
    assert!(!report.contains("private"));
}

#[test]
fn report_discloses_sanitized_record_numbers_without_copying_diagnostics() {
    let mut row = record(1234, 30, "repaired");
    row.event_record_id_text = Some("![](https://private)".into());
    let session = finalized_session(vec![row]);
    let timeline = session.finalized_timeline().unwrap();
    let report = render_event_tables(timeline, &visible_ids(timeline)).unwrap();
    assert!(report.contains("| 30 | 100 | Info | 1234 |"));
    assert!(report.contains("Some record numbers in this session could not be verified"));
    assert!(!report.contains("private"));
    assert!(!report.contains("decimal"));
}

#[test]
fn report_breaks_ties_by_numeric_event_id_before_limiting_the_ranking() {
    let rows = (1..=11)
        .map(|id| {
            let mut row = record(id, id as i64, "tie");
            row.event_id = 12 - id as u32;
            row
        })
        .collect();
    let session = finalized_session(rows);
    let timeline = session.finalized_timeline().unwrap();
    let mut ids = visible_ids(timeline);
    let report = render_event_tables(timeline, &ids).unwrap();
    assert!(!report.contains("could not be verified"));
    ids.reverse();
    assert_eq!(render_event_tables(timeline, &ids).unwrap(), report);
    let ranking = report
        .split_once("## Top 10")
        .unwrap()
        .1
        .split_once("## Visible")
        .unwrap()
        .0;
    let expected = (1..=10)
        .map(|id| format!("| {id} | 1 |\n"))
        .collect::<String>();
    assert!(ranking.ends_with(&format!("{expected}\n")));
    assert!(!ranking.contains("| 11 |"));
}

use super::super::report::{prepare_report, ReportScope};

fn report_scope() -> ReportScope {
    serde_json::from_value(serde_json::json!({
        "sourceMode": "live",
        "window": [0, 1000],
        "filters": ["level", "eventId", "search"], "chains":[]
    }))
    .unwrap()
}

fn render(
    session: &EventLogAnalysisSession,
    revision: u64,
    ids: &[String],
    gaps: Vec<EvtxCoverageGap>,
) -> Result<String, String> {
    prepare_report(session, revision, ids, report_scope())?.render(gaps)
}

#[test]
fn session_report_requires_current_revision_and_complete_occurrence_membership() {
    let session = finalized_session(vec![mdm_success_record(1), mdm_success_record(2)]);
    let timeline = session.finalized_timeline().unwrap();
    let ids = visible_ids(timeline);
    let revision = session.status().revision;
    let report = render(&session, revision, &ids, vec![]).unwrap();
    assert!(report.contains(&render_event_tables(timeline, &ids).unwrap()));
    assert!(render(&session, revision - 1, &ids, vec![]).is_err());
    let other = finalized_session(vec![mdm_success_record(3)]);
    let foreign = visible_ids(other.finalized_timeline().unwrap());
    for invalid in [
        ids[..1].to_vec(),
        vec![ids[0].clone(); 2],
        vec![ids[0].clone(), foreign[0].clone()],
    ] {
        assert!(render(&session, revision, &invalid, vec![]).is_err());
    }
    let mut pending = EventLogAnalysisSession::new("pending".into());
    pending.append(vec![mdm_success_record(1)], vec![]).unwrap();
    assert!(render(&pending, pending.status().revision, &ids[..1], vec![]).is_err());
}

#[test]
fn session_report_projects_engine_findings_without_source_markdown_or_identifiers() {
    let machine = "DESKTOP-JANE";
    let sid = "S-1-5-21-397955417-626881126-188441444-1010";
    let tenant = "00000001-0000-0000-0000-000000000000";
    let attack = "\n# forged\n![image](https://example.invalid/private)\n| injected |";
    let mut row = mdm_success_record(1);
    row.event_data[0].value = "Failed".into();
    row.computer = machine.into();
    row.user_sid = Some(sid.into());
    row.message =
        format!("Enrollment failed. Computer={machine} UserSid={sid} TenantId={tenant}{attack}");
    row.event_data.push(EvtxField {
        name: "TenantId".into(),
        value: tenant.into(),
    });
    let session = finalized_session(vec![row]);
    let gap = EvtxCoverageGap::new(
        "LAB-PRIVATE/Security",
        EvtxCoverageGapKind::AccessDenied,
        format!("LAB-PRIVATE {tenant} {sid}{attack}"),
    );
    let diagnosis = session
        .diagnosis_snapshot()
        .unwrap()
        .summarize(vec![gap.clone()]);
    let finding = diagnosis
        .findings
        .iter()
        .find(|f| f.class == FindingClass::ConfirmedFailure)
        .unwrap();
    let ids = visible_ids(session.finalized_timeline().unwrap());
    let report = render(&session, session.status().revision, &ids, vec![gap]).unwrap();
    for expected in [
        "Live",
        "Machine: [redacted]",
        "Time window",
        "1000",
        "Filters",
        "Level",
        "Search",
        "## Findings",
        "2 findings, 1 coverage gap\n",
        "Confirmed failure",
        "Coverage gap",
        "Access denied",
        &finding.title,
        "| 1 | 100 | Info | 1 |",
    ] {
        assert!(report.contains(expected), "missing {expected}");
    }
    for secret in [
        machine,
        sid,
        tenant,
        "test-session",
        "LAB-PRIVATE",
        "# forged",
        "![image]",
        "https:",
        "injected",
        &ids[0],
    ] {
        assert!(!report.contains(secret), "unsafe report projection");
    }
}

#[test]
fn session_report_rejects_free_text_and_invalid_windows() {
    let valid = serde_json::json!({"sourceMode":"files","filters":[],"window":null,"chains":[]});
    for field in ["sourceMode", "machine", "filters", "findings", "levels"] {
        let mut bad = valid.clone();
        bad[field] = serde_json::json!("# forged");
        assert!(
            serde_json::from_value::<ReportScope>(bad).is_err(),
            "{field}"
        );
    }
    let session = scrambled_session(1);
    let ids = visible_ids(session.finalized_timeline().unwrap());
    for window in [[20, 10], [0, 9_007_199_254_740_992i64]] {
        let mut bad = valid.clone();
        bad["window"] = serde_json::json!(window);
        let scope = serde_json::from_value(bad).unwrap();
        assert!(prepare_report(&session, session.status().revision, &ids, scope).is_err());
    }
}

#[test]
fn session_report_does_not_turn_a_refusal_into_a_clean_empty_read() {
    let session = finalized_session(vec![]);
    let gap = EvtxCoverageGap::new(
        "PRIVATEHOST/Security",
        EvtxCoverageGapKind::AccessDenied,
        "PRIVATEHOST access denied",
    );
    let report = render(&session, session.status().revision, &[], vec![gap]).unwrap();
    assert!(report.contains("Access denied"));
    assert!(report.contains("No event rows"));
    assert!(!report.contains("PRIVATEHOST"));
    assert!(!report.contains("No issues"));
    assert!(render(&session, session.status().revision, &[], vec![]).is_err());
}

#[test]
fn session_report_discloses_omitted_findings_using_the_engine_total() {
    let session = scrambled_session(1);
    let gaps: Vec<_> = (0..110)
        .map(|n| {
            EvtxCoverageGap::new(
                format!("PRIVATE-{n}"),
                EvtxCoverageGapKind::AccessDenied,
                "Access denied",
            )
        })
        .collect();
    let summary = session
        .diagnosis_snapshot()
        .unwrap()
        .summarize(gaps.clone());
    let omitted = summary.overview.finding_count - summary.findings.len();
    assert!(omitted > 0);
    let ids = visible_ids(session.finalized_timeline().unwrap());
    let report = render(&session, session.status().revision, &ids, gaps).unwrap();
    assert!(report.contains(&format!("{omitted} findings omitted")));
    let omitted_gaps = summary.overview.coverage_gap_count - summary.coverage_gaps.len();
    assert!(omitted_gaps > 0);
    assert!(report.contains(&format!("{omitted_gaps} coverage gaps omitted")));
    assert!(!report.contains("PRIVATE-"));
}

#[test]
fn session_report_validates_the_entire_window_including_unplaced_rows() {
    for stamp in [Some(2000), Some(-1), None] {
        let mut row = record(1, 0, "outside scope");
        row.timestamp_epoch = stamp;
        row.timestamp.clear();
        let session = finalized_session(vec![row]);
        let ids = visible_ids(session.finalized_timeline().unwrap());
        assert_eq!(ids.len(), 1);
        assert!(render(&session, session.status().revision, &ids, vec![]).is_err());
    }
    let session = finalized_session(vec![record(1, 0, "first"), record(2, 1000, "last")]);
    let ids = visible_ids(session.finalized_timeline().unwrap());
    assert!(render(&session, session.status().revision, &ids, vec![]).is_ok());
}

#[test]
fn session_report_keeps_access_denied_when_actionable_findings_fill_the_preview() {
    let rows = (1..=100)
        .map(|id| {
            let mut event = mdm_success_record(id);
            event.message = "Enrollment failed with error 0x80070005".into();
            event.event_data[0].value = "Failed".into();
            event
        })
        .collect();
    let session = finalized_session(rows);
    let gap = EvtxCoverageGap::new(
        "PRIVATEHOST/Security",
        EvtxCoverageGapKind::AccessDenied,
        "PRIVATEHOST access denied",
    );
    let summary = session
        .diagnosis_snapshot()
        .unwrap()
        .summarize(vec![gap.clone()]);
    assert_eq!(summary.overview.actionable_finding_count, 100);
    assert!(summary.overview.finding_count > summary.findings.len());
    assert!(!summary.findings.iter().any(|finding| finding
        .coverage_gaps
        .iter()
        .any(|gap| gap.state == CoverageState::AccessDenied)));
    assert_eq!(
        summary
            .coverage_gaps
            .iter()
            .filter(|gap| gap.state == CoverageState::AccessDenied)
            .count(),
        1
    );
    let ids = visible_ids(session.finalized_timeline().unwrap());
    let report = render(&session, session.status().revision, &ids, vec![gap]).unwrap();
    assert_eq!(report.matches("Access denied").count(), 1);
    assert!(!report.contains("PRIVATEHOST"));
}

fn chain_scope(
    session: &EventLogAnalysisSession,
    chains: serde_json::Value,
) -> Result<String, String> {
    let ids = visible_ids(session.finalized_timeline()?);
    let scope: ReportScope = serde_json::from_value(serde_json::json!({
        "sourceMode":"live","window":null,"filters":[],"chains":chains
    }))
    .unwrap();
    prepare_report(session, session.revision, &ids, scope)?.render(vec![])
}

fn exact_chains(timeline: &UnifiedTimeline) -> Vec<serde_json::Value> {
    timeline
        .edges
        .iter()
        .enumerate()
        .map(|(i, edge)| {
            serde_json::json!({
                "strength":"exact","members":[edge.from_id,edge.to_id],"edgeOffsets":[i]
            })
        })
        .collect()
}

#[test]
fn session_report_chain_uses_all_edges_without_emitting_identifiers() {
    let session = finalized_session(correlated_records(203));
    let timeline = session.finalized_timeline().unwrap();
    let chains = exact_chains(timeline);
    assert_eq!(chains.len(), 101);
    let report = chain_scope(&session, chains.into()).unwrap();
    assert_eq!(report.matches("### Exact").count(), 101);
    assert_eq!(report.matches("Activity ID").count(), 101);
    assert!(report.contains("## Nearby, not linked"));
    assert!(!report.contains("1 edges"));
    for edge in &timeline.edges {
        for private in [
            &edge.id,
            &edge.from_id,
            edge.to_id.as_ref().unwrap(),
            &edge.key.value,
        ] {
            assert!(!report.contains(private.as_str()));
        }
    }
}

#[test]
fn session_report_chain_rejects_incomplete_disconnected_or_foreign_groups() {
    use serde_json::json;
    let session = finalized_session(correlated_records(5));
    let t = session.finalized_timeline().unwrap();
    let chains = exact_chains(t);
    let (a, b) = (&t.edges[0], &t.edges[1]);
    assert!(chain_scope(&session, json!([chains[0]])).is_err());
    let disconnected = json!({"strength":"exact","members":[a.from_id,a.to_id,b.from_id,b.to_id],"edgeOffsets":[0,1]});
    assert!(chain_scope(&session, json!([disconnected])).is_err());
    for (field, value) in [
        ("members", json!([a.from_id, b.to_id])),
        ("members", json!([a.from_id, "PRIVATE"])),
        ("members", json!([a.from_id, a.to_id, a.to_id])),
        ("edgeOffsets", json!([0, 0])),
        ("edgeOffsets", json!([2])),
        ("strength", json!("candidate")),
    ] {
        let mut bad = chains.clone();
        bad[0][field] = value;
        assert!(!chain_scope(&session, bad.into())
            .unwrap_err()
            .contains("PRIVATE"));
    }
}

#[test]
fn session_report_chain_last_page_veto_removes_the_entire_pair() {
    use cmtraceopen_parser::unified_timeline::{
        TimelineCorrelationConfidence, TimelineCorrelationStrength,
    };
    let mut session = finalized_session(correlated_records(203));
    let timeline = session.timeline.as_mut().unwrap();
    let mut chains = exact_chains(timeline);
    let mut veto = timeline.edges[0].clone();
    veto.strength = TimelineCorrelationStrength::Ambiguous;
    veto.confidence = TimelineCorrelationConfidence::Unknown;
    veto.candidate_ids.clear();
    timeline.edges.push(veto);
    assert!(chain_scope(&session, chains.clone().into()).is_err());
    chains.remove(0);
    let report = chain_scope(&session, chains.into()).unwrap();
    assert_eq!(report.matches("### Exact").count(), 100);
}

#[test]
fn session_report_chain_requires_both_witnesses_and_the_weakest_strength() {
    use cmtraceopen_parser::unified_timeline::{
        TimelineCorrelationConfidence, TimelineCorrelationKeyKind, TimelineCorrelationStrength,
    };
    let mut session = finalized_session(correlated_records(3));
    let timeline = session.timeline.as_mut().unwrap();
    let mut chains = exact_chains(timeline);
    let mut other = timeline.edges[0].clone();
    other.strength = TimelineCorrelationStrength::Candidate;
    other.confidence = TimelineCorrelationConfidence::Low;
    other.key.kind = TimelineCorrelationKeyKind::Secondary;
    for witness in &mut other.evidence {
        witness.field = "secondary".into();
    }
    timeline.edges.push(other);
    assert!(chain_scope(&session, chains.clone().into()).is_err());
    chains[0]["edgeOffsets"] = serde_json::json!([0, 1]);
    assert!(chain_scope(&session, chains.clone().into()).is_err());
    chains[0]["strength"] = "candidate".into();
    let report = chain_scope(&session, chains.clone().into()).unwrap();
    assert!(report.contains("### Candidate"));
    assert!(!report.contains("### Exact"));
    session.timeline.as_mut().unwrap().edges[0].evidence.pop();
    assert!(chain_scope(&session, chains.into()).is_err());
}

#[test]
fn session_report_chain_discloses_coverage_exclusion() {
    use cmtraceopen_parser::unified_timeline::{
        TimelineCorrelationCoverageState, TimelineCoverageGap,
    };
    let mut session = finalized_session(correlated_records(3));
    let timeline = session.timeline.as_mut().unwrap();
    assert_eq!(timeline.edges.len(), 1);
    let coverage = &mut timeline.edges[0].coverage;
    coverage.state = TimelineCorrelationCoverageState::Gap;
    coverage.gap = Some(TimelineCoverageGap {
        source: "PRIVATEHOST/Security".into(),
        reason: "PRIVATEHOST access denied".into(),
    });
    let report = chain_scope(&session, serde_json::json!([])).unwrap();
    assert!(!report.contains("### Exact"));
    assert!(!report.contains("PRIVATEHOST"));
    assert!(report.contains("1 pair excluded because of incomplete coverage"));
    assert!(!report.contains("links in the retained evidence"));
}

#[test]
fn session_report_chain_preserves_directional_evidence_beyond_table_cap() {
    let mut records = correlated_records(503);
    let child = &mut records[502];
    child.related_activity_id = child.activity_id.take();
    child.message = "PRIVATE | `value`\n### forged\n![image](https://example.invalid)".into();
    let session = finalized_session(records);
    let timeline = session.finalized_timeline().unwrap();
    let ids = visible_ids(timeline);
    let chains = exact_chains(timeline);
    assert_eq!(chains.len(), 251);
    assert!(timeline.edges.iter().any(|edge| {
        edge.evidence
            .iter()
            .any(|w| w.origin_id == ids[501] && w.field == "activityId")
            && edge
                .evidence
                .iter()
                .any(|w| w.origin_id == ids[502] && w.field == "relatedActivityId")
    }));
    let report = chain_scope(&session, chains.into()).unwrap();
    assert_eq!(report.matches("### Exact").count(), 251);
    assert!(report.contains("3 omitted from the event table."));
    assert!(!report.contains("| 503 | 100 | Info | 503 |"));
    for private in ["PRIVATE", "`value`", "### forged", "example.invalid"] {
        assert!(!report.contains(private));
    }
    let parent = "Event 502 (event ID 100, record 502)";
    let child = "Event 503 (event ID 100, record 503)";
    let link = report
        .lines()
        .find(|line| line.contains(parent) && line.contains(child))
        .unwrap();
    assert!(
        link.contains(&format!("{child} · Related Activity ID")),
        "{link}"
    );
}

#[test]
fn session_report_chain_identifies_events_beyond_table_cap() {
    let session = finalized_session(correlated_records(503));
    let chains = exact_chains(session.finalized_timeline().unwrap());
    let report = chain_scope(&session, chains.into()).unwrap();
    assert!(report.contains("| 500 | 100 | Info | 500 |"));
    assert!(!report.contains("| 501 | 100 | Info | 501 |"));
    assert!(report.contains("Event 503 (event ID 100, record 503)"));
}
