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
