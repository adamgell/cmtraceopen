use super::*;

#[test]
fn initial_intake_keeps_a_refusal_when_providers_fill_the_pending_batch() {
    check_refusal_priority(EvtxCoverageGapKind::Provider);
}

#[test]
fn initial_intake_keeps_a_refusal_when_xml_fills_the_pending_batch() {
    check_refusal_priority(EvtxCoverageGapKind::Xml);
}

fn check_refusal_priority(kind: EvtxCoverageGapKind) {
    let source = "Application";
    let mut pending = PendingTailBatch::default();
    for index in 0..MAX_TAIL_COVERAGE_GAPS - 1 {
        let gap = if kind == EvtxCoverageGapKind::Xml {
            EvtxCoverageGap::new(source, EvtxCoverageGapKind::Xml, format!("gap-{index}"))
        } else {
            provider_message_gap(
                source,
                &format!("Example.Provider.{index}"),
                ProviderMessageStage::FormatMessage,
                15027,
            )
        };
        push_bounded_tail_coverage_gap(&mut pending.coverage_gaps, gap, source);
    }
    let refusal = EvtxCoverageGap::new(
        source,
        EvtxCoverageGapKind::AccessDenied,
        "subscription callback reported an error",
    );
    push_bounded_tail_coverage_gap(&mut pending.coverage_gaps, refusal.clone(), source);
    let (_, gaps) = pending.take();
    assert_eq!(gaps.len(), 256);
    assert!(gaps.contains(&refusal));
    assert_eq!(gaps.iter().filter(|gap| gap.kind == kind).count(), 254);
    assert_eq!(
        gaps.last(),
        Some(&EvtxCoverageGap::tail_diagnostics_summary(source, 1))
    );
}

#[test]
fn bulk_stop_keeps_the_first_channel_until_retry() {
    let mut registry = TailRegistry::default();
    let request = "bulk-stop";
    for index in 0..129 {
        let channel = format!("Channel-{index}");
        let status = EvtxTailStatus {
            request_id: request.to_owned(),
            channel: channel.clone(),
            mode: EvtxLiveMode::Polling,
            active: false,
            next_sequence: index,
            coverage_gaps: Vec::new(),
        };
        registry.remember_stop(tail_key(request, &channel), &status);
    }
    let key = tail_key(request, "Channel-0");
    assert_eq!(registry.take_receipt(&key).unwrap().next_sequence, 0);
    assert!(registry.take_receipt(&key).is_none());
}

#[test]
fn lost_stop_reply_can_be_replayed_once_for_the_same_watch() {
    let request = "lost-stop-reply";
    let channel = "Application";
    let stopped = Arc::new(AtomicBool::new(false));
    let mut failure = EvtxCoverageGap::new(
        channel,
        EvtxCoverageGapKind::TailDelivery,
        "delivery failed".to_string(),
    );
    failure.tail_sequence = Some(6);
    let tail = ActiveTail {
        request_id: request.into(),
        channel: channel.into(),
        mode: EvtxLiveMode::Polling,
        stop: Arc::clone(&stopped),
        sequence: Arc::new(AtomicU64::new(7)),
        coverage_gaps: Arc::new(Mutex::new(vec![failure.clone()])),
        subscription: None,
        context: None,
        session: None,
        worker: None,
    };
    active_tails()
        .lock()
        .unwrap()
        .insert(tail_key(request, channel), tail);
    let first = stop_channel_tail(request, channel).expect("registered watch");
    assert!(stopped.load(Ordering::Acquire));
    assert!(!first.active);
    assert_eq!(first.next_sequence, 7);
    assert_eq!(first.coverage_gaps, [failure]);
    assert!(stop_channel_tail(request, "System").is_err());
    let retry = stop_channel_tail(request, channel).expect("lost Stop reply");
    assert_eq!(
        serde_json::to_value(retry).unwrap(),
        serde_json::to_value(first).unwrap()
    );
    assert!(stop_channel_tail(request, channel).is_err());
}

#[test]
fn replay_keeps_a_pending_refusal_when_provider_diagnostics_fill_the_batch() {
    let source = "fixture/Security";
    let stored = Mutex::new(Vec::new());
    let batch = |sequence, coverage_gaps| EvtxTailBatch {
        request_id: "request".into(),
        channel: "Security".into(),
        sequence,
        mode: EvtxLiveMode::Polling,
        records: Vec::new(),
        coverage_gaps,
    };
    let mut refusal =
        EvtxCoverageGap::new(source, EvtxCoverageGapKind::AccessDenied, "Lecture refusée");
    refusal.unread_channel = Some("Security".into());
    deliver_tail_batch(&stored, source, batch(4, vec![refusal.clone()]), |_| {
        Err("disconnected")
    });

    let providers: Vec<_> = (0..MAX_TAIL_COVERAGE_GAPS - 1)
        .map(|index| {
            provider_message_gap(
                source,
                &format!("Example.Provider.{index}"),
                ProviderMessageStage::FormatMessage,
                15027,
            )
        })
        .collect();
    let verify = |replay: &EvtxTailBatch| {
        let gaps = &replay.coverage_gaps;
        assert_eq!(gaps.len(), MAX_TAIL_COVERAGE_GAPS);
        assert!(gaps.contains(&refusal));
        assert_eq!(
            gaps.last()
                .and_then(EvtxCoverageGap::tail_diagnostics_count),
            Some(2)
        );
        Ok::<_, &str>(())
    };
    deliver_tail_batch(&stored, source, batch(5, providers.clone()), verify);
    assert!(!has_pending_tail_coverage(&stored));
    deliver_tail_batch(&stored, source, batch(6, providers), |_| {
        Err("disconnected")
    });
    deliver_tail_batch(&stored, source, batch(7, vec![refusal.clone()]), verify);
    assert!(!has_pending_tail_coverage(&stored));
}
