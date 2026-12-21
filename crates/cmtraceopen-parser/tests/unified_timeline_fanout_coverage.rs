use cmtraceopen_parser::unified_timeline::{
    correlate_observations, coverage_state, TimelineCorrelationConfidence,
    TimelineCorrelationCoverageState, TimelineCorrelationKey, TimelineCorrelationKeyKind,
    TimelineCorrelationObservation, TimelineCorrelationStrength, TimelineCoverageGap,
    TimelineCoverageState,
};

use TimelineCorrelationKeyKind::{ActivityId, Secondary, UserId};

fn observation(
    id: &str,
    keys: &[(TimelineCorrelationKeyKind, &str)],
) -> TimelineCorrelationObservation {
    TimelineCorrelationObservation {
        origin_id: id.into(),
        machine: Some("host.test".into()),
        exact_keys: keys
            .iter()
            .map(|(kind, value)| TimelineCorrelationKey {
                kind: kind.clone(),
                value: (*value).into(),
            })
            .collect(),
        secondary_keys: Vec::new(),
        coverage_gaps: Vec::new(),
    }
}

fn activity_pair() -> [TimelineCorrelationObservation; 2] {
    [
        observation(
            "activity-a",
            &[(ActivityId, "activity"), (UserId, "shared-user")],
        ),
        observation(
            "activity-b",
            &[(ActivityId, "activity"), (UserId, "shared-user")],
        ),
    ]
}

#[test]
fn skipped_exact_group_blocks_coverage_for_surviving_activity_edge() {
    let mut observations = Vec::from(activity_pair());
    observations.extend([
        observation("control-a", &[(ActivityId, "control")]),
        observation("control-b", &[(ActivityId, "control")]),
    ]);
    observations.extend(
        (0..300).map(|index| observation(&format!("user-{index}"), &[(UserId, "shared-user")])),
    );

    let (edges, gaps) = correlate_observations(&observations);
    let control = edges
        .iter()
        .find(|edge| edge.from_id == "control-a" && edge.to_id.as_deref() == Some("control-b"))
        .expect("unrelated activity edge survives");
    assert_eq!(control.strength, TimelineCorrelationStrength::Exact);
    assert_eq!(control.confidence, TimelineCorrelationConfidence::High);
    assert_eq!(
        control.coverage.state,
        TimelineCorrelationCoverageState::Covered
    );

    let affected = edges
        .iter()
        .find(|edge| edge.from_id == "activity-a" && edge.to_id.as_deref() == Some("activity-b"))
        .expect("known activity evidence survives");
    assert_eq!(affected.key.kind, ActivityId);
    assert!(gaps.iter().any(|gap| gap.source == "activity-a"
        && gap.reason.contains("exact UserId identity group exceeds")));
    assert_eq!(
        affected.coverage.state,
        TimelineCorrelationCoverageState::Gap
    );
    let gap = affected
        .coverage
        .gap
        .as_ref()
        .expect("edge carries the skipped identity reason");
    assert!(gap.source == "activity-a" || gap.source == "activity-b");
    assert!(gap.reason.contains("exact UserId identity group exceeds"));
    assert_eq!(coverage_state(&gap.reason), TimelineCoverageState::Capped);
    assert!(gaps.contains(gap));
    assert_eq!(affected.strength, TimelineCorrelationStrength::Ambiguous);
    assert_eq!(affected.confidence, TimelineCorrelationConfidence::Unknown);
    assert!(affected.candidate_ids.iter().all(|id| id == "activity-b"));
}

fn activity_pair_at_relation_limit() -> Vec<TimelineCorrelationObservation> {
    let mut observations = Vec::from(activity_pair());
    // 224 origins contribute 24,976 relations. Together with the activity pair and
    // at least 23 two-member groups, this exhausts the 25,000-relation budget
    // before the UserId group is visited.
    observations.extend(
        (0..224).map(|index| observation(&format!("bulk-{index}"), &[(ActivityId, "bulk")])),
    );
    for group in 0..24 {
        let value = format!("fill-{group:02}");
        observations.extend(
            (0..2).map(|index| {
                observation(&format!("fill-{group}-{index}"), &[(ActivityId, &value)])
            }),
        );
    }
    observations
}

#[test]
fn relation_budget_gap_marks_an_edge_with_unexpanded_exact_partners() {
    let mut observations = activity_pair_at_relation_limit();
    observations[0].exact_keys.push(TimelineCorrelationKey {
        kind: UserId,
        value: "z-other-user".into(),
    });
    observations.push(observation("unexpanded-user", &[(UserId, "z-other-user")]));
    let (edges, gaps) = correlate_observations(&observations);
    let affected = edges
        .iter()
        .find(|edge| edge.from_id == "activity-a" && edge.to_id.as_deref() == Some("activity-b"))
        .expect("the activity relation precedes the exhausted budget");
    assert!(gaps.iter().any(
        |gap| gap.source == "activity-a" && gap.reason.contains("correlation relation budget")
    ));
    assert_eq!(affected.strength, TimelineCorrelationStrength::Ambiguous);
    assert_eq!(affected.confidence, TimelineCorrelationConfidence::Unknown);
    let gap = affected
        .coverage
        .gap
        .as_ref()
        .expect("edge carries the relation budget gap");
    assert_eq!(coverage_state(&gap.reason), TimelineCoverageState::Capped);
    assert!(gaps.contains(gap));
}

#[test]
fn skipped_duplicate_exact_pair_preserves_covered_activity() {
    let (edges, gaps) = correlate_observations(&activity_pair_at_relation_limit());
    let affected = edges
        .iter()
        .find(|edge| edge.from_id == "activity-a" && edge.to_id.as_deref() == Some("activity-b"))
        .expect("the activity relation precedes the exhausted budget");
    assert!(gaps.iter().any(
        |gap| gap.source == "activity-a" && gap.reason.contains("correlation relation budget")
    ));
    assert_eq!(affected.strength, TimelineCorrelationStrength::Exact);
    assert_eq!(affected.confidence, TimelineCorrelationConfidence::High);
    assert_eq!(
        affected.coverage.state,
        TimelineCorrelationCoverageState::Covered
    );
}

#[test]
fn skipped_secondary_group_does_not_block_exact_pair() {
    let secondary_key = TimelineCorrelationKey {
        kind: Secondary,
        value: "shared-name".into(),
    };
    let mut observations = Vec::from(activity_pair());
    observations.extend((0..300).map(|index| observation(&format!("secondary-{index}"), &[])));
    for item in &mut observations {
        item.secondary_keys.push(secondary_key.clone());
    }
    let (edges, gaps) = correlate_observations(&observations);
    let affected = edges
        .iter()
        .find(|edge| edge.from_id == "activity-a" && edge.to_id.as_deref() == Some("activity-b"))
        .expect("the exact pair is independently established");
    assert!(gaps
        .iter()
        .any(|gap| gap.source == "activity-a"
            && gap.reason.contains("secondary identity group exceeds")));
    assert_eq!(affected.strength, TimelineCorrelationStrength::Exact);
    assert_eq!(affected.confidence, TimelineCorrelationConfidence::High);
    assert_eq!(
        affected.coverage.state,
        TimelineCorrelationCoverageState::Covered
    );
}

#[test]
fn direct_endpoint_gap_retains_attribution_with_skipped_exact_group() {
    let mut observations = Vec::from(activity_pair());
    let direct_gap = TimelineCoverageGap {
        source: "system.evtx".into(),
        reason: "access denied".into(),
    };
    observations[0].coverage_gaps.push(direct_gap.clone());
    observations.extend(
        (0..300).map(|index| observation(&format!("user-{index}"), &[(UserId, "shared-user")])),
    );
    let (edges, gaps) = correlate_observations(&observations);
    let affected = edges
        .iter()
        .find(|edge| edge.from_id == "activity-a" && edge.to_id.as_deref() == Some("activity-b"))
        .expect("known activity evidence survives");
    assert!(gaps.iter().any(|gap| gap.source == "activity-a"
        && gap.reason.contains("exact UserId identity group exceeds")));
    assert_eq!(affected.strength, TimelineCorrelationStrength::Ambiguous);
    assert_eq!(affected.confidence, TimelineCorrelationConfidence::Unknown);
    assert_eq!(affected.coverage.gap.as_ref(), Some(&direct_gap));
}

#[test]
fn skipped_exact_group_leaves_unused_capacity_for_an_independent_pair() {
    // 225 members need 25,200 relations. The group cannot fit even before
    // any relations are emitted. The later independent pair needs only one.
    let mut observations = (0..225)
        .map(|index| observation(&format!("bulk-{index}"), &[(ActivityId, "bulk")]))
        .collect::<Vec<_>>();
    observations.extend([
        observation("control-a", &[(ActivityId, "control")]),
        observation("control-b", &[(ActivityId, "control")]),
    ]);

    let (edges, gaps) = correlate_observations(&observations);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].from_id, "control-a");
    assert_eq!(edges[0].to_id.as_deref(), Some("control-b"));
    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Exact);
    assert_eq!(
        edges[0].coverage.state,
        TimelineCorrelationCoverageState::Covered
    );
    assert_eq!(gaps.len(), 225);
    assert!(gaps.iter().all(|gap| gap.source.starts_with("bulk-")
        && gap.reason.contains("relation budget")
        && coverage_state(&gap.reason) == TimelineCoverageState::Capped));

    observations.reverse();
    assert_eq!(correlate_observations(&observations), (edges, gaps));
}

#[test]
fn omitted_reused_id_disproves_a_unique_partner_but_a_replay_does_not() {
    use cmtraceopen_parser::unified_timeline::{correlate_origins_with_omissions, TimelineOrigin};

    let event = |id: &str, record: u64, event_id: u32| -> TimelineOrigin {
        serde_json::from_value(serde_json::json!({
            "kind": "event", "stableId": id, "source": "Live", "machine": "TESTHOST",
            "channel": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
            "provider": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
            "eventId": event_id, "recordId": record, "activityId": "shared-activity"
        }))
        .expect("event origin")
    };
    let a = event("activity-a", 7, 76);
    let b = event("activity-b", 8, 77);
    let competitor = event("activity-a", 7, 78);
    let (replayed, _) = correlate_origins_with_omissions([&a, &b], [&a]);
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].strength, TimelineCorrelationStrength::Exact);
    assert_eq!(
        replayed[0].coverage.state,
        TimelineCorrelationCoverageState::Covered
    );

    let (edges, gaps) = correlate_origins_with_omissions([&a, &b], [&competitor]);
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].strength, TimelineCorrelationStrength::Ambiguous);
    assert_eq!(edges[0].confidence, TimelineCorrelationConfidence::Unknown);
    let gap = edges[0].coverage.gap.as_ref().expect("omitted peer");
    assert_eq!(coverage_state(&gap.reason), TimelineCoverageState::Capped);
    assert!(gaps.contains(gap));

    use cmtraceopen_parser::unified_timeline::{correlate_origins, event_record_reuse_gap};

    let restored = |fields: [&str; 2]| {
        let mut origin = a.clone();
        if let TimelineOrigin::Event {
            identity_conflicts, ..
        } = &mut origin
        {
            *identity_conflicts = fields.into_iter().map(String::from).collect();
        }
        origin
    };
    let original = restored(["userId", "deviceId"]);
    let replay = restored(["deviceId", "userId"]);
    let expected = correlate_origins([&original, &b]);
    assert_eq!(expected.0.len(), 1);
    assert_eq!(expected.0[0].strength, TimelineCorrelationStrength::Exact);
    let (retained, _) = correlate_origins([&original, &b, &replay]);
    assert_eq!(retained[0].strength, TimelineCorrelationStrength::Exact);
    assert_eq!(
        correlate_origins_with_omissions([&original, &b], [&replay]),
        expected
    );

    let copy = a.clone();
    let (copies, copy_gaps) = correlate_origins([&a, &b, &copy]);
    assert_eq!(copies.len(), 1);
    assert_eq!(copies[0].strength, TimelineCorrelationStrength::Exact);
    assert_eq!(copies[0].confidence, TimelineCorrelationConfidence::High);
    assert!(!copy_gaps.contains(&event_record_reuse_gap()));

    for rows in [[&a, &b, &competitor], [&competitor, &b, &a]] {
        let (retained, retained_gaps) = correlate_origins(rows);
        assert!(retained_gaps.contains(&event_record_reuse_gap()));
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].id, edges[0].id);
        assert_eq!(retained[0].strength, edges[0].strength);
        assert_eq!(retained[0].confidence, edges[0].confidence);
    }

    let mut projected = event("activity-c", 9, 78);
    if let TimelineOrigin::Event {
        identity_conflicts, ..
    } = &mut projected
    {
        identity_conflicts
            .push(cmtraceopen_parser::unified_timeline::TRANSPORT_PROJECTED_EVENT.into());
    }
    let (projected_edges, _) = correlate_origins([&a, &b, &projected]);
    let gap = projected_edges[0]
        .coverage
        .gap
        .as_ref()
        .expect("projected peer");
    assert_eq!(coverage_state(&gap.reason), TimelineCoverageState::Skipped);
    assert!(gap.reason.contains("transport projection"));

    for (id, expected) in [("activity-c", &replayed[0]), ("activity-a", &edges[0])] {
        let mut other = event(id, 7, 78);
        if let TimelineOrigin::Event { activity_id, .. } = &mut other {
            *activity_id = Some("other-activity".into());
        }
        let (full, full_gaps) = correlate_origins([&a, &b, &other]);
        let (limited, limited_gaps) = correlate_origins_with_omissions([&a, &b], [&other]);
        assert!(full_gaps.contains(&event_record_reuse_gap()));
        assert!(limited_gaps.contains(&event_record_reuse_gap()), "{id}");
        if id == "activity-a" {
            let gap = limited[0]
                .coverage
                .gap
                .as_ref()
                .expect("omitted ID conflict");
            assert_eq!(gap.source, id);
            assert_eq!(coverage_state(&gap.reason), TimelineCoverageState::Capped);
            assert!(limited_gaps.contains(gap));
        } else {
            assert_eq!(
                limited[0].coverage.state,
                TimelineCorrelationCoverageState::Covered
            );
        }
        for result in [full, limited] {
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].id, expected.id);
            assert_eq!(result[0].strength, expected.strength, "{id}");
            assert_eq!(result[0].confidence, expected.confidence, "{id}");
        }

        use cmtraceopen_parser::unified_timeline::TRANSPORT_PROJECTED_EVENT;
        if let TimelineOrigin::Event {
            identity_conflicts, ..
        } = &mut other
        {
            identity_conflicts.push(TRANSPORT_PROJECTED_EVENT.into());
        }
        for (result, gaps) in [
            correlate_origins([&a, &b, &other]),
            correlate_origins_with_omissions([&a, &b], [&other]),
        ] {
            assert_eq!(result.len(), 1);
            assert!(!gaps.contains(&event_record_reuse_gap()));
            let edge = &result[0];
            assert_eq!(edge.id, expected.id);
            assert_eq!(edge.strength, expected.strength, "projected {id}");
            assert_eq!(edge.confidence, expected.confidence, "projected {id}");
            if id == "activity-a" {
                let gap = edge.coverage.gap.as_ref().expect("projected ID conflict");
                assert_eq!(gap.source, id);
                assert_eq!(coverage_state(&gap.reason), TimelineCoverageState::Skipped);
                assert!(gap.reason.contains("transport projection"));
                assert!(gaps.contains(gap));
            } else {
                assert_eq!(
                    edge.coverage.state,
                    TimelineCorrelationCoverageState::Covered
                );
            }
        }
    }
}

#[test]
fn retained_copy_omissions_keep_the_original_and_the_strongest_reason() {
    use cmtraceopen_parser::unified_timeline::{
        retained_omissions, TimelineOmission, TimelineOrigin,
    };

    let event = |id: &str, duplicate: Option<&str>| -> TimelineOrigin {
        serde_json::from_value(serde_json::json!({
            "kind": "event", "stableId": id, "duplicateOf": duplicate,
            "source": "Live", "machine": "TESTHOST",
            "channel": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
            "provider": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
            "eventId": 76, "recordId": 7, "activityId": "shared-activity"
        }))
        .expect("restored event")
    };
    let original = event("activity-a", None);
    let copy = event("activity-a-1", Some("activity-a"));
    let projected = (&original, Some(TimelineOmission::ProjectedPeer));
    let capped = (&copy, Some(TimelineOmission::MissingPeer));
    for rows in [[projected, capped], [capped, projected]] {
        let gaps = retained_omissions(rows.into_iter(), &[], &[]);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].source, "activity-a");
        assert_eq!(
            TimelineOmission::from_reason(&gaps[0].reason),
            Some(TimelineOmission::MissingPeer)
        );
    }
}

#[test]
fn omitted_restored_copy_with_conflicting_activity_preserves_record_reuse() {
    use cmtraceopen_parser::unified_timeline::{
        correlate_origins, correlate_origins_with_omissions, event_record_reuse_gap, TimelineOrigin,
    };

    let copy = |id: &str, activity: &str| -> TimelineOrigin {
        serde_json::from_value(serde_json::json!({
            "kind": "event", "stableId": id, "duplicateOf": "activity-a",
            "source": "Live", "machine": "TESTHOST",
            "channel": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
            "provider": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
            "eventId": 76, "recordId": 7, "activityId": activity
        }))
        .expect("restored event copy")
    };
    let a = copy("activity-a-1", "shared-activity");
    let b = copy("activity-a-2", "other-activity");
    let expected = (Vec::new(), vec![event_record_reuse_gap()]);
    assert_eq!(correlate_origins([&a, &b]), expected);
    assert_eq!(correlate_origins_with_omissions([&a], [&b]), expected);

    use cmtraceopen_parser::unified_timeline::has_reused_event_record_numbers;

    let mut padded = b;
    if let TimelineOrigin::Event { record_id_text, .. } = &mut padded {
        *record_id_text = Some("0007".into());
    }
    let detected = has_reused_event_record_numbers([&a, &padded]);
    let full = correlate_origins([&a, &padded]);
    let bounded = correlate_origins_with_omissions([&a], [&padded]);
    assert_eq!(
        (detected, full, bounded),
        (true, expected.clone(), expected)
    );
}

#[test]
fn restored_copies_with_reordered_conflicts_do_not_report_record_reuse() {
    use cmtraceopen_parser::unified_timeline::{
        correlate_origins, correlate_origins_with_omissions, event_record_reuse_gap, TimelineOrigin,
    };

    let copy = |id: &str, conflicts: [&str; 2]| -> TimelineOrigin {
        serde_json::from_value(serde_json::json!({
            "kind": "event", "stableId": id, "duplicateOf": "activity-a",
            "source": "Live", "machine": "TESTHOST",
            "channel": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
            "provider": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
            "eventId": 76, "recordId": 7, "activityId": "shared-activity",
            "identityConflicts": conflicts
        }))
        .expect("restored event copy")
    };
    let a = copy("activity-a-1", ["userId", "deviceId"]);
    let b = copy("activity-a-2", ["deviceId", "userId"]);
    let expected = correlate_origins([&a]);
    assert!(!expected.1.contains(&event_record_reuse_gap()));
    assert_eq!(correlate_origins([&a, &b]), expected);
    assert_eq!(correlate_origins_with_omissions([&a], [&b]), expected);
}

#[test]
fn record_reuse_requires_distinct_known_native_digests_for_the_same_public_identity() {
    use cmtraceopen_parser::unified_timeline::{
        correlate_origins, correlate_origins_with_omissions, event_record_reuse_gap,
        has_reused_event_record_numbers, TimelineOrigin,
    };

    let event = |digest: Option<u8>| {
        let mut origin: TimelineOrigin = serde_json::from_value(serde_json::json!({
            "kind": "event", "stableId": "activity-a", "source": "Live", "machine": "TESTHOST",
            "channel": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
            "provider": "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
            "eventId": 76, "recordId": 7, "activityId": "shared-activity"
        }))
        .expect("event origin");
        if let TimelineOrigin::Event {
            observation_digest, ..
        } = &mut origin
        {
            *observation_digest = digest.map(|byte| [byte; 32]);
        }
        origin
    };
    let (restored, first, replay, other) =
        (event(None), event(Some(1)), event(Some(1)), event(Some(2)));
    let mut native_copy = first.clone();
    if let TimelineOrigin::Event {
        stable_id,
        duplicate_of,
        ..
    } = &mut native_copy
    {
        *duplicate_of = Some(stable_id.clone());
        *stable_id = "activity-a-1".into();
    }
    let gap = event_record_reuse_gap();
    for (retained, candidate, expected) in [
        (vec![&restored, &native_copy], &other, true),
        (vec![&native_copy, &restored], &other, true),
        (vec![&restored], &restored, false),
        (vec![&restored], &first, false),
        (vec![&first], &restored, false),
        (vec![&first], &replay, false),
        (vec![&first], &other, true),
        (vec![&restored, &first], &other, true),
    ] {
        let mut all = retained.clone();
        all.push(candidate);
        let detected = has_reused_event_record_numbers(all.iter().copied());
        let (_, full) = correlate_origins(all);
        let (_, limited) = correlate_origins_with_omissions(retained, [candidate]);
        assert_eq!(
            (detected, full.contains(&gap), limited.contains(&gap)),
            (expected, expected, expected),
            "direct, retained, omitted"
        );
    }
}

#[test]
fn excluded_reused_record_numbers_are_skipped_evidence() {
    use cmtraceopen_parser::unified_timeline::event_record_reuse_gap;

    assert_eq!(
        coverage_state(&event_record_reuse_gap().reason),
        TimelineCoverageState::Skipped
    );
}
