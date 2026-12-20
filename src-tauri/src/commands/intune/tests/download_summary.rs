use super::{
    build_summary, download_stats, event_tracker, intune_diagnostics, logical, timeline,
    GuidRegistry,
};

#[test]
fn fold_download_failure_reaches_summary() {
    if std::env::var_os("CMTRACE_DOWNLOAD_FOLD_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "fold_download_failure_reaches_summary",
                "--nocapture",
                "--format=pretty",
                "--color=never",
            ])
            .env("TZ", "America/New_York")
            .env("CMTRACE_DOWNLOAD_FOLD_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let (_, attrs) = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../crates/cmtraceopen-parser/tests/fixtures/intune/apps/windows/win32/complete-success/evidence/ime-current/current/IntuneManagementExtension.log"))
        .lines().nth(1).unwrap().split_once("]LOG]!>").unwrap();
    let record = |msg: &str, time: &str| {
        format!("<![LOG[{msg}]LOG]!>{attrs}")
            .replace("7-31-2026", "11-01-2026")
            .replace("10:00:00.000+000", time)
    };
    let registry = GuidRegistry::new();
    let ok = record(
        "Content retrieval completed successfully for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "00:30:00.000-240",
    );
    let start = record(
        "Starting content download for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "01:30:00.000",
    );
    let timeout = record(
        "AppWorkload download hung for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
        "01:30:00.000",
    );
    let mixed = format!("{ok}\n{start}");
    let current = (&ok, "AppWorkload.log");
    let earlier = (&timeout, "AppWorkload-1.log");
    for (files, success) in [
        (vec![(&mixed, "AppWorkload.log")], true),
        (vec![current, earlier], false),
        (vec![earlier, current], false),
    ] {
        let mut events = Vec::new();
        let mut stats = Vec::new();
        for (content, source) in files {
            let lines = logical::parse_ime_content(content);
            events.extend(event_tracker::extract_events(&lines, source, &registry));
            stats.extend(download_stats::extract_downloads(&lines, source, &registry));
        }
        assert_eq!((events.len(), stats.len()), (2, 0));
        assert_eq!(super::merge_synthesized_downloads(&mut stats, &events), 1);
        let summary = build_summary(&timeline::build_timeline(events), &stats);
        assert_eq!(
            (
                stats[0].success,
                stats[0].timestamp_epoch.is_some(),
                summary.successful_downloads,
                summary.failed_downloads
            ),
            (success, success, u32::from(success), u32::from(!success)),
            "{stats:?}"
        );
    }
    for (success, failure, unresolved) in [
        ("00:30:00.000-240", "01:30:00.000", true),
        ("00:30:00.000-240", "", true),
        ("02:30:00.000-300", "01:30:00.000-240", false),
    ] {
        let ok = record(
            "Download completed successfully for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            success,
        );
        let err = record("Download failed for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890 with error code = 0x87D30067", failure);
        let lines = logical::parse_ime_content(&format!("{ok}\n{err}"));
        let mut events = timeline::build_timeline(event_tracker::extract_events(
            &lines,
            "AppWorkload.log",
            &registry,
        ));
        let mut stats = download_stats::extract_downloads(&lines, "AppWorkload.log", &registry);
        assert_eq!((events.len(), stats.len()), (2, 2));
        assert_eq!(
            stats
                .iter()
                .find(|s| !s.success)
                .unwrap()
                .timestamp
                .is_none(),
            unresolved
        );
        assert_eq!(
            events
                .iter()
                .find(|e| e.status_is_failed())
                .unwrap()
                .start_time
                .is_none(),
            unresolved
        );
        let start = record(
            "Starting content download for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            "00:10:00.000-240",
        );
        let timeout = record(
            "AppWorkload download hung for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
            failure,
        );
        let earlier = logical::parse_ime_content(&format!("{start}\n{timeout}"));
        let current = logical::parse_ime_content(&ok);
        let mut pair = event_tracker::extract_events(&earlier, "AppWorkload-1.log", &registry);
        assert_eq!(pair.len(), 1);
        assert!(pair[0].start_time.is_some() && pair[0].status == super::IntuneStatus::Timeout);
        assert_eq!(pair[0].end_time.is_none(), unresolved);
        pair.extend(event_tracker::extract_events(
            &current,
            "AppWorkload.log",
            &registry,
        ));
        let mut pair = timeline::build_timeline(pair);
        let mut combined =
            download_stats::extract_downloads(&current, "AppWorkload.log", &registry);
        combined.extend(download_stats::extract_downloads(
            &earlier,
            "AppWorkload-1.log",
            &registry,
        ));
        super::merge_synthesized_downloads(&mut combined, &pair);
        for _ in 0..2 {
            for signals in [combined.as_slice(), &[]] {
                let summary = build_summary(&pair, signals);
                assert_eq!(
                    (
                        summary.total_downloads,
                        summary.successful_downloads,
                        summary.failed_downloads
                    ),
                    (1, u32::from(!unresolved), u32::from(unresolved)),
                    "paired timeout, unresolved={unresolved}, stats={signals:?}"
                );
            }
            pair.reverse();
            combined.reverse();
        }

        if !unresolved {
            let folded = err.replace("01:30:00.000-240", "01:30:00.000");
            let lines = logical::parse_ime_content(&format!("{ok}\n{err}\n{folded}"));
            let mut signals =
                download_stats::extract_downloads(&lines, "AppWorkload.log", &registry);
            assert_eq!(signals.len(), 3);
            assert_eq!(
                signals
                    .iter()
                    .filter(|s| !s.success && s.timestamp.is_none())
                    .count(),
                1
            );
            for _ in 0..2 {
                for _ in 0..3 {
                    let summary = build_summary(&[], &signals);
                    assert_eq!(
                        (
                            summary.total_downloads,
                            summary.successful_downloads,
                            summary.failed_downloads
                        ),
                        (1, 0, 1)
                    );
                    signals.rotate_left(1);
                }
                signals.reverse();
            }
        }
        for _ in 0..2 {
            for (rows, downloads) in [
                (events.as_slice(), stats.as_slice()),
                (&events, &[]),
                (&[], &stats),
            ] {
                let summary = build_summary(rows, downloads);
                assert_eq!(
                    (
                        summary.total_downloads,
                        summary.successful_downloads,
                        summary.failed_downloads
                    ),
                    (1, u32::from(!unresolved), u32::from(unresolved))
                );
                let findings = intune_diagnostics::build_diagnostics(rows, downloads, &summary);
                assert_eq!(
                    findings.iter().any(|d| d.id == "download-failures"),
                    unresolved
                );
            }
            events.reverse();
            stats.reverse();
        }
    }
}
