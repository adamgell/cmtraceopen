use super::*;

#[test]
fn remote_coverage_masks_whole_sid_shaped_aliases_before_identity_projection() {
    let session = finalized_session(Vec::new());
    let machine = "LAB-S-1-5-21-42";
    let mut failures = Vec::new();
    for reason in [
        "remote source access denied (cannot open remote session to LAB-S-1-5-21-42: access denied (error 5))",
        "Could not reach LAB-S-1-5-21-42.",
    ] {
        let mut gap = EvtxCoverageGap::new(
            format!("{machine}/Security"),
            EvtxCoverageGapKind::AccessDenied,
            reason,
        );
        gap.remote_machine = Some(machine.into());
        validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(vec![gap]);
        assert!(summary.events.is_empty());
        let wire = serde_json::to_string(&summary).unwrap();
        let expected = reason.replace(machine, "[redacted]");
        if wire.contains("LAB-")
            || wire.contains("[sid:")
            || !summary.coverage_gaps.iter().any(|gap| {
                gap.source == "[redacted]/Security" && gap.detail == expected
            })
        {
            failures.push(reason);
        }
    }
    assert!(
        failures.is_empty(),
        "incomplete remote masking: {failures:?}"
    );
}

#[test]
fn remote_alias_matching_a_credential_label_cannot_expose_its_value() {
    let session = finalized_session(Vec::new());
    let anchor =
        "cannot open remote session to ApiSecret: access denied (ApiSecret=hunter2, error 5)";
    let mut leaks = Vec::new();
    for (format, field) in [
        ("plain", "ApiSecret=hunter2"),
        ("json", r#"{"ApiSecret":"hunter2"}"#),
        ("xml", r#"<Data Name="ApiSecret">hunter2</Data>"#),
    ] {
        let mut gap = EvtxCoverageGap::new(
            "ApiSecret/Security",
            EvtxCoverageGapKind::AccessDenied,
            anchor.replace("ApiSecret=hunter2", field),
        );
        gap.remote_machine = Some("ApiSecret".into());
        validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(vec![gap]);
        assert!(summary.events.is_empty());
        let wire = serde_json::to_string(&summary).unwrap();
        if wire.contains("hunter2") {
            leaks.push(format);
        }
        assert!(
            summary.coverage_gaps.iter().any(|gap| {
                gap.state == CoverageState::AccessDenied
                    && gap.source == "[redacted]/Security"
                    && gap
                        .detail
                        .starts_with("cannot open remote session to [redacted]: access denied (")
                    && gap.detail.ends_with("error 5)")
            }),
            "{format}"
        );
    }
    assert!(leaks.is_empty(), "credential exposed in {leaks:?}");
}

#[test]
fn remote_denial_masks_both_root_dot_spellings_without_hiding_a_longer_name() {
    let session = finalized_session(Vec::new());
    for (machine, reported) in [
        ("LAB-TAIL-A.example.", "lab-tail-a.example"),
        ("LAB-TAIL-A.example", "lab-tail-a.example."),
    ] {
        let mut gap = EvtxCoverageGap::new(
            format!("{machine}/Security"),
            EvtxCoverageGapKind::AccessDenied,
            format!("Cannot open remote session to {reported} (Windows error 5). LAB-TAIL-A.example.other is separate."),
        );
        gap.remote_machine = Some(machine.into());
        validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(vec![gap]);
        let wire = serde_json::to_string(&summary)
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            !wire
                .replace("lab-tail-a.example.other", "")
                .contains("lab-tail-a.example"),
            "{machine}"
        );
        assert!(summary.coverage_gaps.iter().any(|gap| {
            gap.state == CoverageState::AccessDenied
                && gap.source == "[redacted]/Security"
                && gap.detail.contains("[redacted]")
                && gap.detail.contains("Windows error 5")
                && gap.detail.contains("LAB-TAIL-A.example.other")
        }));
    }
}

#[test]
fn remote_aliases_do_not_mint_global_tokens_or_merge_equal_totals() {
    let session = finalized_session(Vec::new());
    let aliases = ["LAB-TAIL-A", "LAB-TAIL-B", "[host:0123456789abcdef]"];
    let gaps = aliases.map(|machine| {
        let mut gap = EvtxCoverageGap::tail_diagnostics_summary(&format!("{machine}/Security"), 18);
        gap.remote_machine = Some(machine.into());
        gap
    });
    validate_diagnosis_coverage_gaps(&gaps).unwrap();
    let summary = session.diagnosis_snapshot().unwrap().summarize(gaps.into());
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(!wire.contains("[host:"), "{wire}");
    for machine in aliases {
        assert!(!wire.contains(machine));
    }
    let rows = summary
        .coverage_gaps
        .iter()
        .filter(|gap| gap.detail == "18 additional live tail diagnostics were coalesced")
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), aliases.len());
    assert!(rows.iter().all(|gap| gap.source == "[redacted]/Security"));
    assert_eq!(
        rows.iter().map(|gap| &gap.id).collect::<HashSet<_>>().len(),
        aliases.len()
    );
    for row in rows {
        assert!(summary.findings.iter().any(|finding| {
            finding
                .coverage_gaps
                .iter()
                .any(|gap| gap.id == row.id && gap.source == row.source)
        }));
    }
}

#[test]
fn neutral_correlation_keeps_both_endpoints_private_without_retained_evidence() {
    let mut rows = correlated_records(3);
    rows.remove(0);
    for row in &mut rows {
        row.source_label = "Remote: LAB-ALIAS".into();
        row.computer = "LAB-REAL".into();
    }
    let session = finalized_session(rows);
    let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
    assert!(summary.events.is_empty());
    assert!(summary.evidence.is_empty());
    assert_eq!(summary.correlations.len(), 1);
    let edge = &summary.correlations[0];
    assert_ne!(edge.left, *edge.right.as_ref().unwrap());
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(!wire.contains("LAB-ALIAS"));
    assert!(!wire.contains("LAB-REAL"));
    assert!(session.finalized_timeline().unwrap().edges[0]
        .from_id
        .contains("LAB-ALIAS"));
}

#[test]
fn remote_numeric_alias_preserves_windows_refusal_codes() {
    let session = finalized_session(Vec::new());
    for (code, detail) in [
        ("5", "Access is denied"),
        ("1314", "A required privilege is not held by the client"),
    ] {
        for machine in [format!("{code}."), code.to_string()] {
            let status = format!(
                "the Event Log service refused the channel query (Windows error {code}: {detail})"
            );
            let refusal = format!(
                "cannot open remote session to {machine}: access denied ({detail}., error {code})"
            );
            for reason in [&status, &refusal] {
                let mut gap = EvtxCoverageGap::new(
                    format!("{machine}/Security"),
                    EvtxCoverageGapKind::AccessDenied,
                    reason.clone(),
                );
                gap.remote_machine = Some(machine.clone());
                validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
                let summary = session.diagnosis_snapshot().unwrap().summarize(vec![gap]);
                let published = summary
                    .coverage_gaps
                    .iter()
                    .find(|gap| {
                        gap.state == CoverageState::AccessDenied
                            && gap.source == "[redacted]/Security"
                    })
                    .unwrap();
                if reason == &status {
                    assert_eq!(published.detail, status, "{machine}");
                } else {
                    assert!(published.detail.contains("session to [redacted]"));
                    assert!(published.detail.ends_with(&format!("error {code})")));
                }
            }
        }
    }
}

#[test]
fn wrapped_remote_codes_survive_event_projection_without_exposing_numeric_aliases() {
    use EvtxCoverageGapKind::{AccessDenied, Record};

    let mut failures = Vec::new();
    for (machine, channel, kind, reason, expected) in [
        ("5", "/Security", AccessDenied,
            "the Event Log service refused the channel query (Windows error 5: Access is denied)",
            "the Event Log service refused the channel query (Windows error 5: Access is denied)"),
        ("5", "/Security", AccessDenied,
            "live tail unavailable (cannot open remote session to 5: access denied (Access is denied., error 5))",
            "live tail unavailable (cannot open remote session to [redacted]: access denied (Access is denied., error 5))"),
        ("1314", "", AccessDenied,
            "remote source access denied (EvtOpenChannelEnum: access denied (error 1314))",
            "remote source access denied (EvtOpenChannelEnum: access denied (error 1314))"),
        ("13", "", AccessDenied,
            "remote source access denied (EvtOpenChannelEnum: access denied (error 1314))",
            "remote source access denied (EvtOpenChannelEnum: access denied (error 1314))"),
        ("5", "/Security", Record,
            "query status could not be inspected after EvtQuery; channel completeness is unknown (EvtGetQueryInfo(EvtQueryStatuses): access denied (Access is denied., error 5))",
            "query status could not be inspected after EvtQuery; channel completeness is unknown (EvtGetQueryInfo(EvtQueryStatuses): access denied (Access is denied., error 5))"),
        ("5", "/Security", AccessDenied,
            "private-marker on 5, error 5)",
            "private-marker on [redacted], error [redacted])"),
        ("15007", "", AccessDenied,
            "remote source access denied (EvtOpenChannelEnum: access denied (error 15007))",
            "remote source access denied (EvtOpenChannelEnum: access denied (error [redacted]))"),
    ] {
        for computer in [None, Some(machine), Some("1")] {
            let events = computer.into_iter().map(|host| {
                let mut event = mdm_success_record(1);
                event.computer = host.into();
                event
            });
            let session = finalized_session(events.collect());
            let mut gap = EvtxCoverageGap::new(format!("{machine}{channel}"), kind, reason);
            gap.remote_machine = Some(machine.into());
            validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
            let summary = session.diagnosis_snapshot().unwrap().summarize(vec![gap]);
            let source = format!("[redacted]{channel}");
            let state = if kind == Record {
                CoverageState::ParseFailed
            } else {
                CoverageState::AccessDenied
            };
            let published = summary.coverage_gaps.iter().find(|gap| gap.source == source);
            if !published.is_some_and(|gap| {
                gap.state == state && gap.detail == expected && summary.findings.iter().any(|finding| {
                    finding.summary == expected && finding.coverage_gaps.iter().any(|nested| {
                        nested.id == gap.id && nested.detail == expected
                    })
                })
            }) {
                failures.push((machine, computer, reason, published.map(|gap| gap.detail.clone())));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn numeric_host_cannot_hide_missing_receipt_coordinates() {
    let mut event = mdm_success_record(1);
    event.computer = "18".into();
    let session = finalized_session(vec![event]);
    let mut gap = EvtxCoverageGap::new(
        "18/Security",
        EvtxCoverageGapKind::TailReceiptMissing,
        "private-marker on 18, batch 999",
    );
    gap.remote_machine = Some("18".into());
    gap.tail_sequence = Some(18);
    gap.tail_watch_generation = Some(1);
    let mut range = gap.clone();
    range.tail_last_sequence = Some(20);
    let gaps = vec![gap, range];
    validate_diagnosis_coverage_gaps(&gaps).unwrap();
    let summary = session.diagnosis_snapshot().unwrap().summarize(gaps);
    let json = serde_json::to_string(&summary).unwrap();
    assert!(!json.contains("private-marker"));
    assert!(!json.contains("18/Security"));
    for detail in [
        "live tail batch 18 was not received",
        "live tail batches 18–20 were not received",
    ] {
        assert!(summary
            .coverage_gaps
            .iter()
            .any(|gap| { gap.source == "[redacted]/Security" && gap.detail == detail }));
        assert!(summary.findings.iter().any(|finding| {
            finding.summary == detail
                && finding
                    .coverage_gaps
                    .iter()
                    .any(|gap| gap.source == "[redacted]/Security" && gap.detail == detail)
        }));
    }
}

#[test]
fn retained_remote_routes_mask_token_shaped_aliases() {
    for alias in [
        "[host:0123456789abcdef]",
        "LAB-ALIAS[host:0123456789abcdef]",
        "LAB-S-1-5-21-42",
    ] {
        let mut event = mdm_success_record(1);
        event.source_label = format!("Remote: {alias}");
        event.computer = "LAB-NODE".into();
        let session = finalized_session(vec![event]);
        let summary = session.diagnosis_snapshot().unwrap().summarize(Vec::new());
        assert_eq!(summary.events.len(), 1);
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("[host:0123456789abcdef]"));
        assert!(!wire.contains("LAB-ALIAS"));
        assert!(!wire.contains("Remote: LAB-"));
        assert!(wire.contains("Remote: [redacted]"));
        assert!(!wire.contains("LAB-NODE"));
    }
}

#[test]
fn delivery_coordinates_cannot_restore_or_collapse_an_unrelated_reason() {
    for (kind, action) in [
        (EvtxCoverageGapKind::TailReceiptMissing, "received"),
        (EvtxCoverageGapKind::TailDelivery, "delivered"),
    ] {
        let mut loss =
            EvtxCoverageGap::new("Application:Capped:person@example.com", kind, "ignored");
        loss.tail_sequence = Some(18);
        let detail = format!("live tail batch 18 was not {action}");
        let ordinary = EvtxCoverageGap::new(
            "Application",
            EvtxCoverageGapKind::LimitReached,
            format!("person@example.com:Capped:{detail}"),
        );
        let gaps = vec![loss, ordinary];
        validate_diagnosis_coverage_gaps(&gaps).unwrap();
        let session = finalized_session(Vec::new());
        let summary = session.diagnosis_snapshot().unwrap().summarize(gaps);
        let wire = serde_json::to_string(&summary).unwrap();
        assert!(!wire.contains("person@example.com"));
        assert_eq!(summary.coverage_gaps.len(), 2);
        assert_ne!(summary.coverage_gaps[0].id, summary.coverage_gaps[1].id);
        assert!(summary.coverage_gaps.iter().any(|gap| gap.detail == detail));
        assert!(summary
            .coverage_gaps
            .iter()
            .all(|gap| summary.findings.iter().any(|finding| finding
                .coverage_gaps
                .iter()
                .any(|nested| nested.id == gap.id && nested.detail == gap.detail))));
    }
}

#[test]
fn late_batch_exclusions_remain_distinct_from_failed_delivery() {
    let session = finalized_session(Vec::new());
    let payload = serde_json::json!({
        "source": "18/Security", "remoteMachine": "18", "kind": "tailDelivery",
        "tailWatchGeneration": 1, "tailSequence": 18, "tailExcludedRecords": 18,
        "reason": "private-marker (999 records excluded)"
    });
    let gap: EvtxCoverageGap = serde_json::from_value(payload.clone()).unwrap();
    validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
    let summary = session.diagnosis_snapshot().unwrap().summarize(vec![gap]);
    let expected = "live tail batch 18 arrived after retirement (18 records excluded)";
    assert!(summary
        .coverage_gaps
        .iter()
        .any(|gap| gap.detail == expected));
    assert!(summary
        .findings
        .iter()
        .any(|finding| finding.summary == expected
            && finding
                .coverage_gaps
                .iter()
                .any(|gap| gap.detail == expected)));
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(!wire.contains("was not delivered"));
    assert!(!wire.contains("private-marker"));
    for (field, value) in [
        ("tailSequence", serde_json::Value::Null),
        ("tailLastSequence", serde_json::json!(22)),
        ("kind", serde_json::json!("tailReceiptMissing")),
        ("tailExcludedRecords", serde_json::json!(0)),
        (
            "tailExcludedRecords",
            serde_json::json!(9007199254740992u64),
        ),
    ] {
        let mut invalid = payload.clone();
        invalid[field] = value;
        let gap: EvtxCoverageGap = serde_json::from_value(invalid).unwrap();
        assert!(validate_diagnosis_coverage_gaps(&[gap]).is_err(), "{field}");
    }
}

#[test]
fn numeric_host_cannot_hide_failed_delivery_coordinates() {
    let mut event = mdm_success_record(1);
    event.computer = "18".into();
    let session = finalized_session(vec![event]);
    let mut gap = EvtxCoverageGap::new(
        "18/Security",
        EvtxCoverageGapKind::TailDelivery,
        "live tail batch 999 was not delivered (private-marker on 18)",
    );
    gap.remote_machine = Some("18".into());
    gap.tail_sequence = Some(18);
    gap.tail_watch_generation = Some(1);
    let mut range = gap.clone();
    range.tail_last_sequence = Some(20);
    let gaps = vec![gap, range];
    validate_diagnosis_coverage_gaps(&gaps).unwrap();
    let summary = session.diagnosis_snapshot().unwrap().summarize(gaps);
    let wire = serde_json::to_string(&summary).unwrap();
    assert!(!wire.contains("18/Security"));
    assert!(!wire.contains("private-marker"));
    assert!(!wire.contains("batch 999"));
    for detail in [
        "live tail batch 18 was not delivered",
        "live tail batches 18–20 were not delivered",
    ] {
        assert!(summary
            .coverage_gaps
            .iter()
            .any(|gap| gap.source == "[redacted]/Security" && gap.detail == detail));
        assert!(summary
            .findings
            .iter()
            .any(|finding| finding.summary == detail
                && finding
                    .coverage_gaps
                    .iter()
                    .any(|gap| gap.source == "[redacted]/Security" && gap.detail == detail)));
    }
}

#[test]
fn remote_refusal_and_tail_total_survive_response_row_pressure() {
    let session = finalized_session(Vec::new());
    let mut gaps: Vec<_> = (0..MAX_DIAGNOSIS_RESPONSE_ROWS)
        .map(|index| {
            EvtxCoverageGap::new(
                "A-ordinary",
                EvtxCoverageGapKind::Record,
                format!("ordinary input gap {index:03}"),
            )
        })
        .collect();
    let source = "LAB-TAIL-A/Security";
    let mut refusal = EvtxCoverageGap::new(
        source,
        EvtxCoverageGapKind::AccessDenied,
        "live tail unavailable (cannot open remote session to LAB-TAIL-A: Windows error 5)",
    );
    refusal.remote_machine = Some("LAB-TAIL-A".into());
    let mut total = EvtxCoverageGap::tail_diagnostics_summary(source, 18);
    total.remote_machine = refusal.remote_machine.clone();
    gaps.extend([refusal, total]);

    let mut failures = Vec::new();
    for (order, input) in [gaps.clone(), gaps.into_iter().rev().collect()]
        .into_iter()
        .enumerate()
    {
        validate_diagnosis_coverage_gaps(&input).unwrap();
        let summary = session.diagnosis_snapshot().unwrap().summarize(input);
        assert_eq!(summary.coverage_gaps.len(), MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert_eq!(summary.findings.len(), MAX_DIAGNOSIS_RESPONSE_ROWS);
        assert_eq!(summary.overview.coverage_gap_count, 103);
        assert!(!serde_json::to_string(&summary)
            .unwrap()
            .contains("LAB-TAIL-A"));
        for (state, detail) in [
            (
                CoverageState::AccessDenied,
                "live tail unavailable (cannot open remote session to [redacted]: Windows error 5)",
            ),
            (
                CoverageState::Capped,
                "18 additional live tail diagnostics were coalesced",
            ),
        ] {
            let matches = |gap: &&CoverageGap| {
                gap.source == "[redacted]/Security" && gap.state == state && gap.detail == detail
            };
            let top = summary.coverage_gaps.iter().find(matches);
            let nested = summary
                .findings
                .iter()
                .filter(|finding| {
                    finding.class == FindingClass::CoverageGap && finding.summary == detail
                })
                .flat_map(|finding| &finding.coverage_gaps)
                .find(matches);
            if top.is_none() || top != nested {
                failures.push((order, state, top.is_some(), nested.is_some()));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "(order, state, top, nested): {failures:?}"
    );
}
