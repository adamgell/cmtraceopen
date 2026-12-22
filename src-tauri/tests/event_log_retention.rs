#![cfg(feature = "event-log")]

use app_lib::event_log::live::ChannelScan;

#[test]
fn previous_period_requires_independent_retention_evidence() {
    let from = "2026-08-08T12:00:00.000Z";
    for (oldest, delivered, gap) in [
        (Some("2026-08-08T11:59:59.9999999Z"), 0, false),
        (Some("2026-08-08T12:00:00.0000000Z"), 0, false),
        (Some("2026-08-08T12:00:00.0000001Z"), 0, true),
        (Some("2026-08-10T11:40:00.000Z"), 0, true),
        (Some("2026-08-08T12:20:00.000Z"), 3, true),
        (None, 0, true),
        (Some("unavailable"), 0, true),
        (Some("1601-01-01T00:00:00Z"), 0, true),
        (Some("1970-01-01T00:00:00Z"), 0, true),
    ] {
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };
        scan.note_comparison_retention("SRV01/System", from, oldest);
        assert_eq!(scan.gaps.len(), usize::from(gap), "oldest={oldest:?}");
        if gap {
            assert!(scan.gaps[0].message.starts_with("SRV01/System: "));
            assert!(!scan.gaps[0].message.contains("overwritten"));
        }
        assert_eq!(scan.delivered, delivered);
        assert!(scan.records.is_empty());
        assert!(scan.provider_gaps.is_empty());
    }
}
