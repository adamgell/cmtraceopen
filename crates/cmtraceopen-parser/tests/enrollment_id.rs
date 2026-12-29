use cmtraceopen_parser::unified_timeline::{
    correlate_observations, correlate_origins, correlate_origins_with_omissions, event_copy_key,
    origin_sort_cmp, origin_sort_key, TimelineCorrelationConfidence,
    TimelineCorrelationObservation, TimelineCorrelationStrength, TimelineOrigin,
};
use serde_json::{json, Value};

const ID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const BRACED: &str = " {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} ";
const INVALID: [&str; 3] = [
    "00000000-0000-0000-0000-000000000000",
    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.",
    "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
];

fn event(record: u64, machine: Option<&str>, fields: Value) -> TimelineOrigin {
    let mut value = json!({
        "kind": "event", "stableId": format!("Live/Admin#{record}"), "source": "Live",
        "channel": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
        "provider": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
        "eventId": 76, "recordId": record, "machine": machine
    });
    value
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    serde_json::from_value(value).unwrap()
}

fn enrolled(record: u64, id: &str) -> TimelineOrigin {
    event(record, Some("TESTHOST"), json!({"enrollmentId": id}))
}

#[test]
fn only_a_unique_pair_on_one_known_machine_is_exact() {
    let first = enrolled(1, ID);
    let second = event(2, Some(" testhost. "), json!({"enrollmentId": BRACED}));
    let other = event(3, Some("other"), json!({"enrollmentId": ID}));
    let device = event(4, Some("TESTHOST"), json!({"deviceId": ID}));
    let (edges, gaps) = correlate_origins([&first, &second, &other, &device]);
    assert_eq!(edges.len(), 1);
    assert!(gaps.is_empty());
    let edge = &edges[0];
    assert_eq!(edge.from_id, "Live/Admin#1");
    assert_eq!(edge.to_id.as_deref(), Some("Live/Admin#2"));
    assert_eq!(edge.strength, TimelineCorrelationStrength::Exact);
    assert_eq!(edge.confidence, TimelineCorrelationConfidence::High);
    assert_eq!(
        serde_json::to_value(&edge.key).unwrap(),
        json!({"kind":"enrollmentId", "value":ID})
    );
    assert_eq!(edge.evidence.len(), 2);
    assert!(edge
        .evidence
        .iter()
        .all(|item| item.field == "enrollmentId"));
    for machine in [None, Some("unknown")] {
        let unknown = event(5, machine, json!({"enrollmentId": ID}));
        let (edges, gaps) = correlate_origins([&first, &unknown]);
        assert!(edges.is_empty());
        assert!(gaps.iter().any(|gap| gap.source == "Live/Admin#5"));
    }
}

#[test]
fn retained_and_omitted_competitors_disprove_uniqueness() {
    let a = enrolled(1, ID);
    let b = enrolled(2, ID);
    let c = enrolled(3, BRACED);
    let (all, _) = correlate_origins([&a, &b, &c]);
    let (retained, _) = correlate_origins_with_omissions([&a, &b], [&c]);
    assert_eq!(all.len(), 3);
    assert_eq!(retained.len(), 1);
    assert!(all
        .iter()
        .chain(&retained)
        .all(|edge| edge.strength == TimelineCorrelationStrength::Ambiguous));
}

#[test]
fn conflicted_or_invalid_enrollment_ids_cannot_match() {
    let conflict = event(
        2,
        Some("TESTHOST"),
        json!({"enrollmentId":ID, "identityConflicts":["enrollmentId"]}),
    );
    let (edges, gaps) = correlate_origins([&enrolled(1, ID), &conflict]);
    assert!(edges.is_empty());
    assert!(gaps.iter().any(|gap| gap.reason.contains("enrollmentId")));
    for id in INVALID {
        assert!(
            correlate_origins([&enrolled(1, id), &enrolled(2, id)])
                .0
                .is_empty(),
            "{id}"
        );
    }
}

#[test]
fn restored_enrollment_distinguishes_copy_and_sort_keys() {
    let a = enrolled(1, ID);
    let b = event(1, Some("TESTHOST"), json!({}));
    assert_eq!(serde_json::to_value(&a).unwrap()["enrollmentId"], ID);
    assert!(serde_json::to_value(&b)
        .unwrap()
        .get("enrollmentId")
        .is_none());
    assert!(event_copy_key(&a) != event_copy_key(&b));
    assert_ne!(origin_sort_key(&a), origin_sort_key(&b));
    assert_eq!(
        origin_sort_cmp(&a, &b),
        origin_sort_key(&a).cmp(&origin_sort_key(&b))
    );
}

fn observation(origin: &str, value: &str) -> TimelineCorrelationObservation {
    serde_json::from_value(json!({
        "originId": origin, "machine": "TESTHOST",
        "exactKeys": [{"kind":"enrollmentId", "value":value}]
    }))
    .expect("enrollmentId is a typed correlation key")
}

#[test]
fn omitted_enrollment_peer_uses_the_same_machine_as_retained_rows() {
    let [a, b, c] =
        [1, 2, 3].map(|record| event(record, Some("HOST ."), json!({"enrollmentId": ID})));
    let (edges, _) = correlate_origins_with_omissions([&a, &b], [&c]);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
}

#[test]
fn trailing_machine_separators_cannot_turn_unknown_into_a_host() {
    for machine in ["unknown .", " UNKNOWN . . "] {
        let rows = ["a", "b"].map(|origin| {
            let mut row = observation(origin, ID);
            row.machine = Some(machine.into());
            row
        });
        let (edges, gaps) = correlate_observations(&rows);
        assert!(edges.is_empty(), "{machine}");
        assert_eq!(gaps.len(), 2);
    }
}

#[test]
fn conflicting_enrollments_on_one_endpoint_prevent_an_exact_pair() {
    let (edges, _) = correlate_observations(&[
        observation("a", ID),
        observation("c", BRACED),
        observation("c", "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"),
    ]);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
}

#[test]
fn invalid_enrollment_does_not_demote_a_valid_activity_pair() {
    use cmtraceopen_parser::unified_timeline::{
        TimelineCorrelationKey, TimelineCorrelationKeyKind,
    };

    let activity = TimelineCorrelationKey {
        kind: TimelineCorrelationKeyKind::ActivityId,
        value: "k".into(),
    };
    let mut a = observation("a", INVALID[0]);
    a.exact_keys.push(activity.clone());
    let mut b = a.clone();
    b.origin_id = "b".into();
    b.exact_keys = vec![activity.clone()];
    let (edges, gaps) = correlate_observations(&[a, b]);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].key, activity);
    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
    assert!(gaps
        .iter()
        .any(|gap| gap.source == "a" && gap.reason.contains("enrollmentId")));
    assert!(edges[0].coverage.gap.is_none());
    assert_eq!(
        edges[0].coverage.state,
        cmtraceopen_parser::unified_timeline::TimelineCorrelationCoverageState::Covered
    );
    assert_eq!(
        cmtraceopen_parser::diagnosis::adapt_timeline_edge(&edges[0]).status,
        cmtraceopen_parser::diagnosis::CorrelationStatus::Exact
    );
}

#[test]
fn conflicting_aliases_on_a_repeated_origin_keep_the_pair_ambiguous() {
    let mut conflict = observation("c", "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
    conflict.exact_keys.extend(observation("c", ID).exact_keys);
    let mut rows = [observation("a", ID), observation("c", ID), conflict];
    for _ in 0..2 {
        let (edges, _) = correlate_observations(&rows);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
        rows.swap(1, 2);
    }
}

#[test]
fn repeated_origin_cannot_erase_a_competing_enrollment() {
    for machine in ["TESTHOST", "other"] {
        let mut other = observation("c", "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
        other.machine = Some(machine.into());
        let mut rows = [
            observation("a", ID),
            observation("b", ID),
            observation("c", BRACED),
            other,
        ];
        let (edges, _) = correlate_observations(&rows);
        let pair = edges
            .iter()
            .find(|edge| edge.from_id == "a" && edge.to_id.as_deref() == Some("b"))
            .expect("the retained pair remains visible");
        assert_eq!(
            pair.strength,
            TimelineCorrelationStrength::Ambiguous,
            "{machine}"
        );
        assert!(edges
            .iter()
            .all(|edge| edge.strength != TimelineCorrelationStrength::Exact));
        rows.reverse();
        assert_eq!(edges, correlate_observations(&rows).0);
    }
}

#[test]
fn repeated_origin_cannot_lend_a_machine_to_an_enrollment() {
    for machine in [None, Some("unknown".to_owned())] {
        let mut unscoped = observation("a", ID);
        unscoped.machine = machine;
        let mut scoped = observation("a", ID);
        scoped.exact_keys.clear();
        let (edges, _) = correlate_observations(&[unscoped, scoped, observation("b", ID)]);
        assert!(edges.is_empty());
    }
}

#[test]
fn secondary_enrollment_keys_cannot_match_untyped_or_other_identity_values() {
    use cmtraceopen_parser::unified_timeline::TimelineCorrelationKeyKind;

    for value in [ID, INVALID[0], INVALID[2]] {
        let mut a = observation("a", value);
        a.secondary_keys = std::mem::take(&mut a.exact_keys);
        let mut b = a.clone();
        b.origin_id = "b".into();
        for kind in [
            TimelineCorrelationKeyKind::Secondary,
            TimelineCorrelationKeyKind::DeviceId,
            a.secondary_keys[0].kind.clone(),
        ] {
            b.secondary_keys[0].kind = kind;
            assert!(correlate_observations(&[a.clone(), b.clone()]).0.is_empty());
        }
    }
}

#[test]
fn direct_observations_require_valid_normalized_enrollment_keys() {
    let (edges, _) = correlate_observations(&[observation("a", BRACED), observation("b", ID)]);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
    assert_eq!(edges[0].key.value, ID);
    for id in INVALID {
        assert!(
            correlate_observations(&[observation("a", id), observation("b", id)])
                .0
                .is_empty(),
            "{id}"
        );
    }
}
