use cmtraceopen_parser::unified_timeline::{
    correlate_observations, coverage_state, TimelineCorrelationConfidence,
    TimelineCorrelationCoverageState, TimelineCorrelationKey, TimelineCorrelationKeyKind,
    TimelineCorrelationObservation, TimelineCorrelationStrength, TimelineCoverageState,
};

use TimelineCorrelationKeyKind::{ActivityId, UserId};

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

#[test]
fn relation_budget_gap_marks_an_edge_with_unexpanded_exact_partners() {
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
    observations.push(observation("unexpanded-user", &[(UserId, "shared-user")]));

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
