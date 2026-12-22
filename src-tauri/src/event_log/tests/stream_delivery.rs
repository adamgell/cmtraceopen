use super::super::comparison_projection::{ComparisonProjection, QueryBatch};
use super::*;

#[test]
fn streamed_failed_emit_preserves_delivered_counts_and_prior_gaps() {
    let parsed = parse_event_xml("<Event><System><Provider Name='Fixture Provider'/><EventID>42</EventID><Level>2</Level><TimeCreated SystemTime='2026-08-11T12:00:00.001Z'/><Channel>Application</Channel></System><EventData><Data Name='detail'>fixture text</Data></EventData></Event>").unwrap();
    let projection = ComparisonProjection::default();
    let batch = |size: usize| {
        let mut rows = QueryBatch::default();
        for _ in 0..size {
            rows.push_event(
                Some(&projection),
                &parsed,
                "Application",
                |_, _| unreachable!(),
                |_, _, _| unreachable!(),
            );
        }
        rows
    };
    let prior = ScanGap::record("Application: earlier render gap".into());
    let mut scan = ChannelScan {
        records: vec![],
        delivered: 0,
        gaps: vec![prior.clone()],
        provider_gaps: vec![],
        cancelled: false,
    };
    let progress = std::cell::RefCell::new(Vec::new());
    let report = |n: usize, _: Option<usize>| progress.borrow_mut().push(n);
    let mut sequence = 0;
    let mut emit = |rows: &mut QueryBatch| -> Result<(), String> {
        assert!(rows.records.is_empty());
        let counts = std::mem::take(&mut rows.counts);
        if sequence == 1 {
            assert_eq!(counts.len(), 1);
            return Err("batch emit failed".into());
        }
        assert_eq!(counts.len(), 42);
        sequence += 1;
        Ok(())
    };
    assert!(scan.deliver_batch(batch(42), vec![], report, &mut emit));
    let outcome = scan.deliver_batch(batch(1), vec![], report, &mut emit);
    assert_eq!(sequence, 1);
    assert_eq!(progress.into_inner(), vec![42]);
    assert_eq!(scan.delivered, 42);
    assert!(scan.records.is_empty());
    assert!(!outcome);
    assert_eq!(scan.gaps.len(), 2);
    assert_eq!(scan.gaps[0], prior);
    assert!(scan.gaps[1]
        .message
        .contains("delivery failed after 42 delivered events"));
    assert_eq!(scan.gaps[1].read_failure_path, None);
}

#[test]
fn streamed_late_comparison_stop_marks_an_exhausted_scan_cancelled() {
    let mut scan = ChannelScan {
        records: vec![],
        delivered: 42,
        gaps: vec![],
        provider_gaps: vec![],
        cancelled: false,
    };
    scan.finish_comparison_retention(
        "Application",
        Some("2026-08-11T12:00:00.001Z"),
        true,
        || panic!("a stopped comparison must not issue another native query"),
    );
    assert!(scan.cancelled, "skipped retention must not look complete");
    assert_eq!(scan.delivered, 42);
    assert!(scan.records.is_empty());
}

#[test]
fn streamed_ordinary_batches_retain_undrained_rows_and_report_progress() {
    let mut scan = ChannelScan::default();
    let progress = std::cell::Cell::new(0);
    for message in ["first", "second"] {
        let mut batch = QueryBatch::default();
        batch.records.push(portable_tests::test_record(message));
        assert!(scan.deliver_batch(batch, vec![], |n, _| progress.set(n), |_| Ok(())));
    }
    assert_eq!(scan.delivered, 2);
    assert_eq!(progress.get(), 2);
    assert_eq!(scan.records.len(), 2);
    assert_eq!(scan.records[0].message, "first");
    assert_eq!(scan.records[1].message, "second");
    assert!(scan.gaps.is_empty());
}

#[test]
fn streamed_first_failed_batch_reports_no_progress_or_private_error_text() {
    let mut scan = ChannelScan::default();
    let mut batch = QueryBatch::default();
    batch
        .records
        .push(portable_tests::test_record("undelivered"));
    assert!(!scan.deliver_batch(
        batch,
        vec![],
        |_, _| panic!("failed delivery must not report progress"),
        |rows| {
            assert_eq!(std::mem::take(&mut rows.records).len(), 1);
            Err("private@example.invalid".into())
        },
    ));
    assert_eq!(scan.delivered, 0);
    assert!(scan.records.is_empty());
    assert!(!scan.cancelled);
    assert!(!scan.is_entirely_unread());
    assert_eq!(scan.gaps.len(), 1);
    let gap = &scan.gaps[0];
    assert_eq!(gap.kind, EvtxCoverageGapKind::Record);
    assert_eq!(gap.read_failure_path, None);
    assert!(!gap.message.is_empty());
    assert!(!gap.message.contains("private@example.invalid"));
}

#[test]
fn streamed_completed_empty_comparison_still_checks_retention() {
    let mut scan = ChannelScan::default();
    let mut probed = false;
    scan.finish_comparison_retention(
        "Application",
        Some("2026-08-11T12:00:00.001Z"),
        false,
        || {
            probed = true;
            Some("2026-08-11T12:00:00.002Z".into())
        },
    );
    assert!(probed);
    assert!(!scan.cancelled);
    assert_eq!(scan.delivered, 0);
    assert_eq!(scan.gaps.len(), 1);
    assert!(scan.gaps[0]
        .message
        .contains("newer than the comparison start"));
}

#[test]
fn streamed_provider_gaps_follow_only_accepted_rows() {
    let mut scan = ChannelScan::default();
    let batch = |message: &str| {
        let mut rows = QueryBatch::default();
        rows.records.push(portable_tests::test_record(message));
        rows
    };
    let accepted = provider_message_gap(
        "Application",
        "Example.Provider",
        ProviderMessageStage::FormatMessage,
        15027,
    );
    assert!(scan.deliver_batch(
        batch("first"),
        vec![accepted.clone()],
        |_, _| {},
        |rows| {
            assert_eq!(std::mem::take(&mut rows.records).len(), 1);
            Ok(())
        }
    ));
    assert_eq!(scan.provider_gaps.len(), 1);
    assert_eq!(scan.provider_gaps[0].reason, accepted.reason);
    let rejected = provider_message_gap(
        "Application",
        "Example.Provider",
        ProviderMessageStage::OpenPublisherMetadata,
        2,
    );
    assert!(!scan.deliver_batch(
        batch("undelivered"),
        vec![rejected],
        |_, _| unreachable!(),
        |rows| {
            assert_eq!(std::mem::take(&mut rows.records).len(), 1);
            Err("batch emit failed".into())
        }
    ));
    assert_eq!(scan.delivered, 1);
    assert!(scan.records.is_empty());
    assert_eq!(scan.provider_gaps.len(), 1);
    assert_eq!(scan.provider_gaps[0].reason, accepted.reason);
    assert_eq!(scan.gaps.len(), 1);
    assert_eq!(scan.gaps[0].kind, EvtxCoverageGapKind::Record);
}
