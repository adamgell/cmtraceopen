use super::*;

#[test]
fn credential_refusals_after_start_are_remote_only() {
    use EvtxCoverageGapKind::{AccessDenied, File, Record, TailDelivery};

    let source = "fixture/Security";
    for code in [1326, 86, 1327, 1385, 15007] {
        for machine in [None, Some("fixture")] {
            let channel = if machine.is_some() {
                "Security"
            } else {
                source
            };
            let statuses = decode_query_path_status_list(
                vec![channel.to_string()],
                vec![code],
                source,
                machine,
            )
            .unwrap();
            let mut scan = ChannelScan {
                records: Vec::new(),
                delivered: 0,
                gaps: Vec::new(),
                provider_gaps: Vec::new(),
                cancelled: false,
            };
            let remote = machine.is_some();
            append_query_status_gaps(
                remote,
                &mut scan,
                &QueryStatusInspection::Available(statuses),
            );
            let projection = project_polling_tail_scan(
                channel,
                source,
                scan,
                &mut ProviderGapDedup::persistent_tail(),
            );
            let gap = &projection.coverage_gaps[0];
            assert_eq!(gap.source, source);
            assert_eq!(gap.unread_channel.as_deref(), Some(channel));

            let failure = ChannelQueryError::win32(code, "lecture refusée".to_string());
            let stopped = ScanGap::read_stopped(failure.clone(), source, remote)
                .to_coverage(source, channel, false);
            assert_eq!(stopped.unread_channel, None);
            assert_eq!(stopped.reason, failure.message);
            let expected = if machine.is_some() && code != 15007 {
                [AccessDenied; 4]
            } else {
                [Record, Record, File, TailDelivery]
            };
            assert_eq!(
                [
                    gap.kind,
                    stopped.kind,
                    failure.coverage_kind(remote, File),
                    channel_failure_kind(code, remote, TailDelivery),
                ],
                expected,
                "machine {machine:?}, code {code}"
            );
        }
    }
}
