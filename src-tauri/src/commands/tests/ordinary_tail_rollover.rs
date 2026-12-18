use super::TailPayload;
use crate::fs_identity::{file_identity, FileIdentity};
use crate::parser::ResolvedParser;
use crate::watcher::tail::{
    start_tail_session, TailReader, TailSession, TailStart, VerifiedRetiredSource,
};
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct WatchedEvent {
    payload: Value,
    retired_source: Option<Arc<VerifiedRetiredSource>>,
}

struct WatchedSource {
    session: TailSession,
    events: Receiver<WatchedEvent>,
}

impl WatchedSource {
    fn start(path: &Path, epoch: u64) -> Self {
        Self::start_at(path, epoch, 0, Some(identity(path)))
    }

    fn start_at(path: &Path, epoch: u64, byte_offset: u64, seed: Option<FileIdentity>) -> Self {
        Self::start_selected(path, epoch, byte_offset, seed, ResolvedParser::plain_text())
    }

    fn start_selected(
        path: &Path,
        epoch: u64,
        byte_offset: u64,
        seed: Option<FileIdentity>,
        parser_selection: ResolvedParser,
    ) -> Self {
        let (send, events) = mpsc::channel();
        let event_path = path.to_str().unwrap().to_owned();
        let session = start_tail_session(
            path.to_path_buf(),
            TailStart {
                prefix_sha256: crate::parser::prefix_sha256(
                    &fs::read(path).unwrap()[..byte_offset as usize],
                ),
                replay_from_start: false,
                byte_offset,
                parser_selection,
                next_id: 0,
                next_line: 1,
                initial_logical_record: None,
                file_identity: seed,
            },
            move |batch, first_id| {
                let retired_source = batch.retired_source.clone();
                let payload = TailPayload::ordinary(event_path.clone(), epoch, batch, first_id);
                let _ = send.send(WatchedEvent {
                    payload: serde_json::to_value(payload).unwrap(),
                    retired_source,
                });
            },
        )
        .unwrap();
        Self { session, events }
    }

    fn event(&self, matches: impl Fn(&Value) -> bool) -> WatchedEvent {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let payload = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("real watcher did not report the expected batch");
            if matches(&payload.payload) {
                return payload;
            }
        }
    }
}

impl Drop for WatchedSource {
    fn drop(&mut self) {
        self.session.stop();
    }
}

const CORPUS: &str = include_str!("../../../tests/corpus/simple/clean/basic.log");

fn write_line(path: &Path, line: &str) {
    fs::write(path, format!("{line}\n")).unwrap();
}

fn identity(path: &Path) -> FileIdentity {
    let file = File::open(path).unwrap();
    file_identity(&file, &file.metadata().unwrap()).expect("fixture requires native file identity")
}

#[test]
fn ordinary_watcher_resumes_after_a_same_length_rewrite_during_pause() {
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    write_line(&active, "first");
    let modified = active.metadata().unwrap().modified().unwrap();
    let watch = WatchedSource::start(&active, 1);
    watch.event(|event| event["entries"][0]["message"] == "first");
    watch.session.set_paused(true);
    write_line(&active, "other");
    fs::OpenOptions::new()
        .write(true)
        .open(&active)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    assert!(matches!(
        watch.events.recv_timeout(Duration::from_millis(900)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    watch.session.set_paused(false);
    let event = watch.event(|event| event["reset"] == true);
    assert_eq!(event.payload["entries"][0]["message"], "other");
}

#[test]
fn ordinary_watcher_releases_deleted_source_without_publishing_during_pause() {
    check_paused_deletion(false, &[]);
}

#[test]
fn ordinary_watcher_reports_invalid_utf8_after_deleted_suffix() {
    check_paused_deletion(false, &[0xff]);
}

#[cfg(windows)]
#[test]
fn ordinary_watcher_flushes_deleted_source_on_shutdown_before_resume() {
    check_paused_deletion(true, &[]);
}

#[test]
fn ordinary_watcher_counts_a_deleted_split_scalar_once_on_shutdown() {
    check_paused_deletion(true, &[0xe2, 0x82]);
}

#[test]
fn ordinary_watcher_preserves_company_portal_lines_across_notifications() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("Log_1.log");
    let header = concat!(
        "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  ",
        "1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] "
    );
    fs::write(&active, format!("{header}first\n{header}second\n")).unwrap();
    let watch = WatchedSource::start_selected(
        &active,
        1,
        0,
        Some(identity(&active)),
        ResolvedParser::company_portal(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let receive = || {
        watch
            .events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap()
            .payload
    };
    let first = receive();
    assert_eq!(first["entries"][0]["message"], "[Sync] first");
    assert_eq!(first["entries"].as_array().unwrap().len(), 1);
    let detail = "System.Net.Http.HttpRequestException: response status 403";
    let mut writer = fs::OpenOptions::new().append(true).open(&active).unwrap();
    writer
        .write_all(format!("{detail}\n{header}third\n").as_bytes())
        .unwrap();
    drop(writer);

    // If the writer was preempted, the debounce may already have flushed
    // the second header. Preserve the physical lines in either case.
    let mut rows = Vec::new();
    let mut errors = 0;
    while rows.len() < 3 {
        let batch = receive();
        assert_eq!(batch["reset"], false);
        errors += batch["parseErrors"].as_u64().unwrap();
        for entry in batch["entries"].as_array().unwrap() {
            let line = entry["lineNumber"].as_u64().unwrap();
            rows.push((line, entry["message"].as_str().unwrap().to_owned()));
        }
        if rows.last().is_some_and(|(line, _)| *line == 4) {
            break;
        }
    }
    let mut expected = vec![(2, "[Sync] second".to_string())];
    if rows.len() == 3 {
        expected.push((3, detail.to_owned()));
        assert_eq!(errors, 1);
    } else {
        expected[0].1.push_str(&format!("\n{detail}"));
        assert_eq!(errors, 0);
    }
    expected.push((4, "[Sync] third".to_string()));
    assert_eq!(rows, expected);
    watch.session.stop();
    assert!(matches!(
        watch.events.recv_timeout(Duration::from_secs(5)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
}

#[test]
fn ordinary_watcher_discards_deleted_unverified_inventory_remainder() {
    use cmtraceopen_parser::intune::device::windows::inventory::DeviceInventoryLogDialect;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::DeleteFileW;

    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("InventoryAdaptor.log");
    let header = "[Thu Jul 30 13:05:02 2026][8604] - Oversized partial action.";
    fs::write(&active, format!("{header}\n{}", "x".repeat(1024 * 1024))).unwrap();
    let watch = WatchedSource::start_selected(
        &active,
        1,
        0,
        Some(identity(&active)),
        ResolvedParser::intune_device_inventory(DeviceInventoryLogDialect::InventoryAdaptor),
    );
    watch.event(|event| event["parseErrors"] == 1);
    watch.session.set_paused(true);
    let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
    file.write_all(&[0xff]).unwrap();
    drop(file);
    let wide: Vec<u16> = active.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: wide is NUL-terminated for the duration of the call.
    unsafe { DeleteFileW(PCWSTR(wide.as_ptr())) }.unwrap();
    assert!(matches!(
        watch.events.recv_timeout(Duration::from_millis(1500)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    watch.session.stop();
    let gap = watch
        .events
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .payload;
    assert_eq!(gap["parseErrors"], 1);
    assert!(gap["entries"].as_array().unwrap().is_empty());
    assert!(matches!(
        watch.events.recv_timeout(Duration::from_secs(5)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
}

#[cfg(windows)]
fn check_paused_deletion(stop: bool, trailing: &[u8]) {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::DeleteFileW;

    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    write_line(&active, "first");
    let watch = WatchedSource::start(&active, 1);
    watch.event(|event| event["entries"][0]["message"] == "first");
    watch.session.set_paused(true);
    let mut writer = fs::OpenOptions::new().append(true).open(&active).unwrap();
    writeln!(writer, "old suffix").unwrap();
    writer.write_all(trailing).unwrap();
    drop(writer);
    let wide: Vec<u16> = active.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: wide is NUL-terminated for the duration of the call.
    unsafe { DeleteFileW(PCWSTR(wide.as_ptr())) }.unwrap();
    assert!(matches!(
        watch.events.recv_timeout(Duration::from_millis(1_500)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    let mut new = File::create_new(&active).unwrap();
    writeln!(new, "fresh").unwrap();
    drop(new);
    if stop {
        watch.session.stop();
    } else {
        watch.session.set_paused(false);
    }
    let end = watch
        .events
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .payload;
    assert_eq!(end["entries"][0]["message"], "old suffix");
    assert_eq!(end["reset"], false);
    assert_eq!(end["entries"].as_array().unwrap().len(), 1);
    assert_eq!(end["observedThroughLine"], 2);
    assert!(end["retiredSource"].is_null());
    assert_eq!(end["parseErrors"], u32::from(!trailing.is_empty()));
    if stop {
        assert!(matches!(
            watch.events.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        return;
    }
    let reset = watch.event(|event| event["reset"] == true);
    assert_eq!(reset.payload["entries"][0]["message"], "fresh");
    assert_eq!(reset.payload["parseErrors"], 0);
}

#[test]
fn ordinary_watcher_reads_despite_continuous_sibling_notifications() {
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    let sibling = dir.path().join("B.log");
    write_line(&active, "first");
    let watch = WatchedSource::start(&active, 1);
    let receive_while_busy = |deadline: Instant| loop {
        write_line(&sibling, "busy");
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "sibling activity starved the watcher");
        match watch
            .events
            .recv_timeout(remaining.min(Duration::from_millis(40)))
        {
            Ok(batch) => return batch.payload,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("watcher stopped"),
        }
    };
    let initial = receive_while_busy(Instant::now() + Duration::from_secs(3));
    assert_eq!(initial["entries"][0]["message"], "first");
    assert_eq!(initial["entries"].as_array().unwrap().len(), 1);

    use std::io::Write;
    let deadline = Instant::now() + Duration::from_secs(3);
    for message in ["second", "third"] {
        let mut writer = fs::OpenOptions::new().append(true).open(&active).unwrap();
        writer.write_all(format!("{message}\n").as_bytes()).unwrap();
        drop(writer);
        write_line(&sibling, "busy");
    }
    let mut rows = Vec::new();
    while rows.len() < 2 {
        let next = receive_while_busy(deadline);
        assert_eq!(next["reset"], false);
        assert_eq!(next["parseErrors"], 0);
        for entry in next["entries"].as_array().unwrap() {
            rows.push((
                entry["lineNumber"].as_u64().unwrap(),
                entry["message"].as_str().unwrap().to_owned(),
            ));
        }
    }
    assert_eq!(rows, [(2, "second".to_string()), (3, "third".to_string())]);
    watch.session.stop();
    assert!(matches!(
        watch.events.recv_timeout(Duration::from_secs(5)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
}

#[test]
fn ordinary_watcher_reports_verified_retired_path_and_replacement_line_one() {
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    let untouched = dir.path().join("B.log");
    let retired = dir.path().join("explicit-archive.lo_");
    let staged = dir.path().join("incoming.tmp");
    let lines: Vec<_> = CORPUS.lines().collect();
    write_line(&active, lines[0]);
    write_line(&untouched, lines[1]);
    write_line(&staged, lines[2]);
    let original = identity(&active);
    let original_b = identity(&untouched);

    let watch_a = WatchedSource::start(&active, 1);
    let watch_b = WatchedSource::start(&untouched, 2);
    let initial_a = watch_a.event(|event| event["entries"][0]["message"] == lines[0]);
    assert_eq!(initial_a.payload["ordinaryTailSequence"], 1);
    let initial_b = watch_b.event(|event| event["entries"][0]["message"] == lines[1]);

    fs::rename(&active, &retired).unwrap();
    fs::rename(&staged, &active).unwrap();
    assert_eq!(identity(&retired), original);
    assert_ne!(identity(&active), original);

    let reset = watch_a.event(|event| event["reset"] == true);
    assert_eq!(reset.payload["ordinaryTailSequence"], 2);
    let replacement = &reset.payload["entries"][0];
    assert_eq!(replacement["message"], lines[2]);
    assert_eq!(replacement["lineNumber"], 1);
    assert_eq!(
        replacement["sourceRecordId"],
        initial_a.payload["entries"][0]["sourceRecordId"]
    );
    assert_eq!(initial_b.payload["entries"][0]["lineNumber"], 1);
    assert_eq!(identity(&untouched), original_b);
    assert!(matches!(
        watch_b.events.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
    assert_eq!(fs::read_to_string(&untouched).unwrap().trim_end(), lines[1]);
    let reported = reset.payload["retiredSource"]["path"]
        .as_str()
        .expect("replacement must report the explicitly renamed and verified source");
    assert_eq!(
        fs::canonicalize(reported).unwrap(),
        fs::canonicalize(&retired).unwrap()
    );
    assert_eq!(
        reset.payload["replacedIdentity"],
        initial_a.payload["sourceIdentity"]
    );
    assert_ne!(
        reset.payload["sourceIdentity"],
        initial_a.payload["sourceIdentity"]
    );

    let source = reset
        .retired_source
        .expect("retired path must have a live native proof");
    let verified_file = source.open().unwrap();
    fs::rename(&retired, dir.path().join("moved-again.tmp")).unwrap();
    write_line(&retired, lines[1]);
    assert_ne!(identity(&retired), original);
    assert!(source.open().is_err());
    let physical_line_index = usize::try_from(
        initial_a.payload["entries"][0]["lineNumber"]
            .as_u64()
            .unwrap(),
    )
    .unwrap()
        - 1;
    assert_eq!(
        BufReader::new(verified_file)
            .lines()
            .nth(physical_line_index)
            .unwrap()
            .unwrap(),
        lines[0]
    );
}

#[test]
fn verified_rollover_keeps_both_generations_appended_before_the_poll() {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    let retired = dir.path().join("A.lo_");
    let staged = dir.path().join("incoming.tmp");
    write_line(&active, "old initial");
    write_line(&staged, "new initial");
    let original = identity(&active);
    let mut reader = TailReader::new(active.clone(), 0, ResolvedParser::plain_text(), 0, 1);
    reader.seed_file_identity(Some(original));
    let first = reader.read_new_entries().unwrap();
    assert_eq!(first.entries[0].message, "old initial");
    let append = |line: &str| {
        let mut f = fs::OpenOptions::new().append(true).open(&active).unwrap();
        writeln!(f, "{line}").unwrap();
    };
    append("old final");
    fs::rename(&active, &retired).unwrap();
    fs::rename(&staged, &active).unwrap();
    append("new appended");
    assert_eq!(identity(&retired), original);
    assert_ne!(identity(&active), original);

    let mut reset = reader.read_new_entries().unwrap();
    assert!(reset.reset);
    reset.sequence = Some(2);
    let id = reset.entries[0].id;
    let receipt = serde_json::to_value(TailPayload::ordinary(
        active.to_str().unwrap().to_owned(),
        1,
        reset,
        id,
    ))
    .unwrap();
    let fresh = receipt["entries"].as_array().unwrap();
    assert_eq!(fresh.len(), 2);
    assert_eq!(fresh[0]["message"], "new initial");
    assert_eq!(fresh[0]["lineNumber"], 1);
    assert_eq!(fresh[1]["message"], "new appended");
    assert_eq!(fresh[1]["lineNumber"], 2);
    let old = receipt["retiredSource"]["finalBatch"]["entries"]
        .as_array()
        .unwrap();
    assert_eq!(old.len(), 1);
    assert_eq!(old[0]["message"], "old final");
    assert_eq!(old[0]["lineNumber"], 2);
    let next = reader.read_new_entries().unwrap();
    assert!(!next.reset);
    assert!(next.entries.is_empty());
    assert!(next.retired_source.is_none());
}

#[test]
fn verified_rollover_preserves_lines_written_between_reads() {
    assert_verified_rollover_preserves_retired_tail(false);
}

#[test]
fn verified_rollover_finalizes_buffered_line_without_newline() {
    assert_verified_rollover_preserves_retired_tail(true);
}

fn assert_verified_rollover_preserves_retired_tail(poll_before_rollover: bool) {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    let retired = dir.path().join("explicit-archive.lo_");
    let staged = dir.path().join("incoming.tmp");
    let lines: Vec<_> = CORPUS.lines().collect();
    write_line(&active, lines[0]);
    write_line(&staged, lines[2]);

    let original = identity(&active);
    let mut reader = TailReader::new(active.clone(), 0, ResolvedParser::plain_text(), 0, 1);
    reader.seed_file_identity(Some(original));
    let mut initial = reader.read_new_entries().unwrap();
    assert_eq!(initial.entries.len(), 1);
    assert_eq!(initial.entries[0].message, lines[0]);
    // The controlled polls replace the background scheduler for this fixture.
    initial.sequence = Some(1);
    let initial_first_id = initial.entries[0].id;
    let initial_a = TailPayload::ordinary(
        active.to_str().unwrap().into(),
        1,
        initial,
        initial_first_id,
    );

    {
        let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
        if poll_before_rollover {
            file.write_all(lines[1].as_bytes()).unwrap();
        } else {
            writeln!(file, "{}", lines[1]).unwrap();
        }
    }
    if poll_before_rollover {
        // Consume the bytes without publishing the incomplete physical line.
        let buffered = reader.read_new_entries().unwrap();
        assert!(buffered.entries.is_empty());
    }
    fs::rename(&active, &retired).unwrap();
    fs::rename(&staged, &active).unwrap();
    assert_eq!(identity(&retired), original);
    assert_ne!(identity(&active), original);

    let mut reset = reader.read_new_entries().unwrap();
    assert!(reset.reset);
    assert!(reset.retired_source.is_some());
    reset.sequence = Some(2);
    let fresh_first_id = reset.entries[0].id;
    let receipt = serde_json::to_value(TailPayload::ordinary(
        active.to_str().unwrap().to_owned(),
        1,
        reset,
        fresh_first_id,
    ))
    .unwrap();
    assert_eq!(receipt["entries"][0]["message"], lines[2]);
    assert_eq!(receipt["entries"][0]["lineNumber"], 1);
    assert_eq!(receipt["entries"][0]["sourceRecordId"], 0);
    let retired_batch = &receipt["retiredSource"]["finalBatch"];
    assert_eq!(retired_batch["readIncomplete"], false);
    assert_eq!(retired_batch["parseErrors"], 0);
    let entries = retired_batch["entries"]
        .as_array()
        .expect("the verified reset must carry the unread retired rows");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["message"], lines[1]);
    assert_eq!(entries[0]["lineNumber"], 2);
    assert_eq!(entries[0]["sourceRecordId"], 1);
    assert_eq!(retired_batch["observedThroughLine"], 2);
    assert!(reader.read_new_entries().unwrap().entries.is_empty());

    if poll_before_rollover {
        return;
    }
    if let Some(path) = std::env::var_os("CMTRACE_ROLLOVER_TRACE") {
        let sibling = dir.path().join("B.log");
        let sibling_line = format!("Sibling: {}", lines[0]);
        write_line(&sibling, &sibling_line);
        let watcher = WatchedSource::start(&sibling, 2);
        let initial_b = watcher.event(|event| event["entries"][0]["message"] == sibling_line);
        let trace = serde_json::json!({
            "initialA": initial_a,
            "initialB": initial_b.payload,
            "resetA": receipt,
        });
        fs::write(path, serde_json::to_vec_pretty(&trace).unwrap()).unwrap();
    }
}

#[test]
fn verified_rollover_preserves_only_complete_lines_before_retired_decode_failure() {
    use std::io::Write;

    for corrupt in [0xFF, 0xC3] {
        for delimited in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let active = dir.path().join("A.log");
            let retired = dir.path().join("explicit-archive.lo_");
            let staged = dir.path().join("incoming.tmp");
            let lines: Vec<_> = CORPUS.lines().collect();
            write_line(&active, lines[0]);
            write_line(&staged, lines[2]);

            let mut reader = TailReader::new(active.clone(), 0, ResolvedParser::plain_text(), 0, 1);
            reader.seed_file_identity(Some(identity(&active)));
            assert_eq!(
                reader.read_new_entries().unwrap().entries[0].message,
                lines[0]
            );

            let mut suffix = fs::OpenOptions::new().append(true).open(&active).unwrap();
            suffix.write_all(lines[1].as_bytes()).unwrap();
            assert!(reader.read_new_entries().unwrap().entries.is_empty());
            if delimited {
                write!(suffix, "\n{}\n{}", lines[0], lines[1]).unwrap();
            }
            suffix.write_all(&[corrupt]).unwrap();
            if corrupt == 0xFF {
                writeln!(suffix, "\n{}", lines[2]).unwrap();
            }
            drop(suffix);
            fs::rename(&active, &retired).unwrap();
            fs::rename(&staged, &active).unwrap();

            let reset = reader.read_new_entries().unwrap();
            assert!(reset.reset);
            assert_eq!(reset.entries[0].message, lines[2]);
            assert_eq!(reset.entries[0].line_number, 1);
            let final_batch = reset
                .retired_final_batch
                .expect("verified retired final batch");
            assert!(final_batch.read_incomplete);
            let actual: Vec<_> = final_batch
                .batch
                .entries
                .iter()
                .map(|entry| (entry.line_number, entry.message.as_str()))
                .collect();
            let expected = if delimited {
                vec![(2, lines[1]), (3, lines[0])]
            } else {
                Vec::new()
            };
            assert_eq!(
                actual, expected,
                "corrupt={corrupt:#x}, delimited={delimited}"
            );
            assert_eq!(
                final_batch.batch.observed_through_line,
                delimited.then_some(3)
            );
        }
    }
}

#[test]
fn verified_rollover_carries_split_utf16_pairs_only_within_their_generation() {
    use std::io::Write;

    let lines: Vec<_> = CORPUS.lines().collect();
    let prefix = format!("\u{feff}{}\r\n{}", lines[0], lines[1]);
    let start = prefix.encode_utf16().count() * 2;
    let second = format!("{}\u{1f600}", lines[1]);
    for little in [true, false] {
        let bytes = if little {
            u16::to_le_bytes
        } else {
            u16::to_be_bytes
        };
        let data: Vec<_> = format!("{prefix}\u{1f600}\r\n{}\r\n", lines[2])
            .encode_utf16()
            .flat_map(bytes)
            .collect();
        for (first, held) in [(2, 2), (3, 3), (2, 3), (1, 1)] {
            for (complete, poll) in [(true, false), (true, true), (false, false)] {
                let dir = tempfile::tempdir().unwrap();
                let active = dir.path().join("A.log");
                fs::write(&active, &data[..start + first]).unwrap();
                let append = |chunk: &[u8]| {
                    let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
                    file.write_all(chunk).unwrap();
                };
                let mut reader =
                    TailReader::new(active.clone(), 0, ResolvedParser::plain_text(), 0, 1);
                reader.seed_file_identity(Some(identity(&active)));
                let initial = reader.read_new_entries().unwrap();
                assert_eq!(initial.entries.len(), 1);
                assert_eq!(initial.entries[0].message, lines[0]);
                if held > first {
                    append(&data[start + first..start + held]);
                    assert!(reader.read_new_entries().unwrap().entries.is_empty());
                }
                if complete {
                    append(&data[start + held..]);
                }
                let polled = poll.then(|| reader.read_new_entries().unwrap());
                fs::rename(&active, active.with_extension("lo_")).unwrap();
                write_line(&active, lines[0]);
                let reset = reader.read_new_entries().unwrap();
                assert!(reset.reset);
                assert_eq!(reset.entries.len(), 1);
                assert_eq!(reset.entries[0].message, lines[0]);
                assert_eq!(reset.entries[0].line_number, 1);

                let batch = if let Some(batch) = polled {
                    assert!(reset.retired_final_batch.is_none());
                    batch
                } else {
                    let retired = reset.retired_final_batch.expect("verified retired batch");
                    assert_eq!(
                        retired.read_incomplete, !complete,
                        "little={little}, first={first}, held={held}"
                    );
                    retired.batch
                };
                if complete {
                    assert_eq!(batch.entries.len(), 2);
                    assert_eq!(batch.entries[0].message, second);
                    assert_eq!(batch.entries[0].line_number, 2);
                    assert_eq!(batch.entries[1].message, lines[2]);
                    assert_eq!(batch.entries[1].line_number, 3);
                    assert_eq!(batch.observed_through_line, Some(3));
                } else {
                    assert!(batch.entries.is_empty());
                    assert_eq!(batch.observed_through_line, None);
                }
            }
        }
    }
}

#[test]
fn verified_rollover_stops_before_an_unpaired_utf16_surrogate() {
    use std::io::Write;

    let lines: Vec<_> = CORPUS.lines().collect();
    for little in [true, false] {
        let bytes = |unit: u16| {
            if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("A.log");
        let initial: Vec<_> = format!("\u{feff}{}\n", lines[0])
            .encode_utf16()
            .flat_map(bytes)
            .collect();
        fs::write(&active, initial).unwrap();
        let mut reader = TailReader::new(active.clone(), 0, ResolvedParser::plain_text(), 0, 1);
        reader.seed_file_identity(Some(identity(&active)));
        assert_eq!(
            reader.read_new_entries().unwrap().entries[0].message,
            lines[0]
        );

        let suffix: Vec<_> = format!("{}\n{}", lines[1], lines[2])
            .encode_utf16()
            .chain([0xd800])
            .flat_map(bytes)
            .collect();
        let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
        file.write_all(&suffix).unwrap();
        drop(file);
        fs::rename(&active, active.with_extension("lo_")).unwrap();
        write_line(&active, lines[0]);

        let reset = reader.read_new_entries().unwrap();
        assert!(reset.reset);
        assert_eq!(reset.entries[0].line_number, 1);
        assert_eq!(reset.entries[0].message, lines[0]);
        let retired = reset
            .retired_final_batch
            .expect("verified retired final batch");
        assert!(retired.read_incomplete, "little_endian={little}");
        assert_eq!(retired.batch.entries.len(), 1);
        assert_eq!(retired.batch.entries[0].line_number, 2);
        assert_eq!(retired.batch.entries[0].message, lines[1]);
        assert_eq!(retired.batch.observed_through_line, Some(2));
    }
}

#[test]
fn verified_rollover_counts_the_ime_eof_record_as_a_physical_line() {
    use std::io::Write;

    let corpus =
        include_str!("../../../tests/corpus/timeline/scenario_win32app_failure/AgentExecutor.log");
    let lines: Vec<_> = corpus.lines().take(3).collect();
    let fragment = &lines[2][..20];
    let cases: [(&str, &str, &[u32]); 4] = [
        ("", "", &[2]),
        ("\n", "", &[2]),
        ("", fragment, &[2, 2]),
        ("\n", fragment, &[2, 3]),
    ];
    for (separator, suffix, expected_lines) in cases {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("AgentExecutor.log");
        let retired = dir.path().join("AgentExecutor.lo_");
        let staged = dir.path().join("incoming.tmp");
        write_line(&active, lines[0]);
        write_line(&staged, lines[2]);

        let mut reader = TailReader::new(active.clone(), 0, ResolvedParser::ime(), 0, 1);
        reader.seed_file_identity(Some(identity(&active)));
        let initial = reader.read_new_entries().unwrap();
        assert_eq!(initial.entries.len(), 1);
        assert_eq!(initial.observed_through_line, Some(1));

        let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
        write!(file, "{}{separator}{suffix}", lines[1]).unwrap();
        drop(file);
        fs::rename(&active, &retired).unwrap();
        fs::rename(&staged, &active).unwrap();

        let reset = reader.read_new_entries().unwrap();
        assert!(reset.reset);
        assert_eq!(reset.entries[0].line_number, 1);
        let final_batch = reset
            .retired_final_batch
            .expect("verified retired final batch");
        assert!(!final_batch.read_incomplete);
        let citations: Vec<_> = final_batch
            .batch
            .entries
            .iter()
            .map(|entry| entry.line_number)
            .collect();
        assert_eq!(
            citations, expected_lines,
            "separator={separator:?}, suffix={suffix:?}"
        );
        assert_eq!(
            final_batch.batch.observed_through_line,
            expected_lines.last().copied(),
            "separator={separator:?}, suffix={suffix:?}"
        );
    }
}

#[test]
fn verified_rollover_keeps_held_inventory_record_before_invalid_utf8() {
    use cmtraceopen_parser::intune::device::windows::inventory::DeviceInventoryLogDialect;
    use std::io::Write;

    let corpus = include_str!(
        "../../../tests/corpus/intune_device_inventory/clean/IntuneInventoryHarvesterLog.log"
    );
    let lines: Vec<_> = corpus.lines().collect();
    for fragment in ["", lines[1]] {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("IntuneInventoryHarvesterLog.log");
        fs::write(&active, format!("{}\n{fragment}", lines[0])).unwrap();
        let selection =
            ResolvedParser::intune_device_inventory(DeviceInventoryLogDialect::Harvester);
        let mut reader = TailReader::new(active.clone(), 0, selection, 0, 1);
        reader.seed_file_identity(Some(identity(&active)));
        assert!(reader.read_new_entries().unwrap().entries.is_empty());

        let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
        file.write_all(&[0xff]).unwrap();
        drop(file);
        fs::rename(&active, active.with_extension("lo_")).unwrap();
        write_line(&active, lines[2]);

        let reset = reader.read_new_entries().unwrap();
        assert!(reset.reset);
        assert!(reset.entries.is_empty());
        let retired = reset
            .retired_final_batch
            .expect("verified retired final batch");
        assert!(retired.read_incomplete);
        assert_eq!(retired.batch.entries.len(), 1, "fragment={fragment:?}");
        let entry = &retired.batch.entries[0];
        assert_eq!(entry.message, lines[0].split_once("] ").unwrap().1);
        assert_eq!(entry.line_number, 1);
        assert_eq!(retired.batch.observed_through_line, Some(1));
    }
}

#[test]
fn verified_rollover_keeps_held_company_portal_record_before_invalid_utf8() {
    use std::io::Write;

    let header = concat!(
        "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  ",
        "1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] started\n"
    );
    for (fragment, poll_before_rollover) in [
        ("", false),
        (
            "System.Net.Http.HttpRequestException: response status 403",
            false,
        ),
        ("", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("Log_1.log");
        fs::write(&active, format!("{header}{fragment}")).unwrap();
        let mut reader = TailReader::new(active.clone(), 0, ResolvedParser::company_portal(), 0, 1);
        reader.seed_file_identity(Some(identity(&active)));
        assert!(reader.read_new_entries().unwrap().entries.is_empty());

        if poll_before_rollover {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
        file.write_all(&[0xff]).unwrap();
        drop(file);
        let mut entries = Vec::new();
        if poll_before_rollover {
            let error = match reader.read_new_entries() {
                Err(error) => error,
                Ok(early) => {
                    assert!(!early.reset);
                    assert_eq!(early.observed_through_line, Some(1));
                    assert!(early.amendments.is_empty());
                    entries.extend(early.entries);
                    reader.read_new_entries().err().expect("invalid UTF-8")
                }
            };
            assert!(error.to_string().contains("invalid UTF-8"));
        }
        fs::rename(&active, active.with_extension("lo_")).unwrap();
        fs::write(&active, header.replace("started", "finished")).unwrap();

        let reset = reader.read_new_entries().unwrap();
        assert!(reset.reset);
        assert!(reset.entries.is_empty());
        let retired = reset
            .retired_final_batch
            .expect("verified retired final batch");
        assert!(retired.read_incomplete);
        if entries.is_empty() {
            assert_eq!(retired.batch.observed_through_line, Some(1));
        }
        assert!(retired.batch.amendments.is_empty());
        entries.extend(retired.batch.entries);
        assert_eq!(
            entries.len(),
            1,
            "fragment={fragment:?}, poll_before_rollover={poll_before_rollover}"
        );
        assert_eq!(entries[0].message, "[Sync] started");
        assert_eq!(entries[0].line_number, 1);
    }
}

#[test]
fn verified_rollover_bounds_an_already_read_company_portal_amendment() {
    use crate::watcher::tail::InitialLogicalRecord;
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join(
        r"Users\Adele\AppData\Local\Packages\Microsoft.CompanyPortal_8wekyb3d8bbwe\LocalState\Log_1.log",
    );
    fs::create_dir_all(active.parent().unwrap()).unwrap();
    let retired = active.with_extension("lo_");
    let header = concat!(
        "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  ",
        "1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] started"
    );
    write_line(&active, header);
    let (initial, selection) = crate::parser::parse_file(active.to_str().unwrap()).unwrap();
    let seed = InitialLogicalRecord::from_parse_result(&initial, &selection).unwrap();
    let mut reader = TailReader::new_with_initial_logical_record(
        active.clone(),
        initial.byte_offset,
        selection,
        initial.entries.len() as u64,
        initial.total_lines + 1,
        seed,
    );
    reader.seed_file_identity(Some(identity(&active)));
    let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
    writeln!(
        file,
        "System.Net.Http.HttpRequestException: response status 403"
    )
    .unwrap();
    drop(file);
    let buffered = reader.read_new_entries().unwrap();
    assert_eq!(buffered.observed_through_line, Some(2));
    assert!(buffered.amendments.is_empty());

    fs::rename(&active, &retired).unwrap();
    write_line(&active, header);
    let reset = reader.read_new_entries().unwrap();
    assert!(reset.reset);
    let retired = reset
        .retired_final_batch
        .expect("verified retired final batch");
    assert!(!retired.read_incomplete);
    assert!(retired.batch.entries.is_empty());
    assert_eq!(retired.batch.amendments.len(), 1);
    assert_eq!(retired.batch.amendments[0].continuation_end_line, 2);
    assert_eq!(retired.batch.observed_through_line, Some(2));
}

#[test]
fn ordinary_watcher_truncation_has_no_retired_source() {
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    let lines: Vec<_> = CORPUS.lines().collect();
    fs::write(&active, CORPUS).unwrap();
    let original = identity(&active);
    let watch = WatchedSource::start(&active, 1);
    watch.event(|event| event["observedThroughLine"] == 3);

    write_line(&active, lines[2]);
    let reset = watch.event(|event| event["reset"] == true);
    assert_eq!(identity(&active), original);
    assert!(reset.payload["retiredSource"].is_null());
    assert!(reset.retired_source.is_none());
}

#[test]
fn ordinary_watcher_does_not_claim_a_retired_path_without_the_old_handle() {
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    let retired = dir.path().join("explicit-archive.log_");
    let lines: Vec<_> = CORPUS.lines().collect();
    write_line(&active, lines[0]);
    let original = identity(&active);
    fs::rename(&active, &retired).unwrap();
    write_line(&active, lines[2]);

    let watch = WatchedSource::start_at(&active, 1, 0, Some(original));
    let reset = watch.event(|event| event["reset"] == true);
    assert_eq!(reset.payload["entries"][0]["lineNumber"], 1);
    assert_eq!(reset.payload["entries"][0]["message"], lines[2]);
    assert!(reset.payload["retiredSource"].is_null());
    assert!(reset.retired_source.is_none());
}

#[test]
fn ordinary_watcher_does_not_retire_a_snapshot_with_unknown_provenance() {
    let dir = tempfile::tempdir().unwrap();
    let active = dir.path().join("A.log");
    let retired = dir.path().join("explicit-archive.log_");
    let staged = dir.path().join("incoming.tmp");
    let lines: Vec<_> = CORPUS.lines().collect();
    write_line(&active, lines[0]);
    let offset = fs::metadata(&active).unwrap().len();
    fs::write(&active, format!("{}\n{}\n", lines[0], lines[1])).unwrap();
    write_line(&staged, lines[2]);

    let watch = WatchedSource::start_at(&active, 1, offset, None);
    // The watcher reads an append before rotation, but no accepted parse
    // identity connects the snapshot rows to that first opened generation.
    watch.event(|event| event["entries"][0]["message"] == lines[1]);
    fs::rename(&active, &retired).unwrap();
    fs::rename(&staged, &active).unwrap();

    let reset = watch.event(|event| event["reset"] == true);
    assert_eq!(reset.payload["entries"][0]["message"], lines[2]);
    assert!(reset.payload["retiredSource"].is_null());
}

#[test]
fn ordinary_ime_eof_before_terminator() {
    assert_ime_eof_before_terminator(false);
}

#[test]
fn replacement_ime_eof_before_terminator() {
    assert_ime_eof_before_terminator(true);
}

fn assert_ime_eof_before_terminator(replace: bool) {
    use std::io::Write;

    let corpus =
        include_str!("../../../tests/corpus/timeline/scenario_win32app_failure/AgentExecutor.log");
    let lines: Vec<_> = corpus.lines().take(3).collect();
    for split_cr in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("AgentExecutor.log");
        write_line(&active, lines[0]);
        let mut reader = TailReader::new(active.clone(), 0, ResolvedParser::ime(), 0, 1);
        reader.seed_file_identity(Some(identity(&active)));
        assert_eq!(reader.read_new_entries().unwrap().entries.len(), 1);
        if replace {
            fs::rename(&active, dir.path().join("AgentExecutor.lo_")).unwrap();
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active)
            .unwrap();
        file.write_all(lines[1].as_bytes()).unwrap();
        let batch = reader.read_new_entries().unwrap();
        let line = if replace { 1 } else { 2 };
        assert_eq!(batch.reset, replace);
        assert_eq!(batch.entries.len(), 1);
        assert_eq!(batch.entries[0].line_number, line);
        assert_eq!(batch.observed_through_line, Some(line));
        if split_cr {
            file.write_all(b"\r").unwrap();
            assert!(reader.read_new_entries().unwrap().entries.is_empty());
        }
        file.write_all(b"\n").unwrap();
        assert!(reader.read_new_entries().unwrap().entries.is_empty());
        writeln!(file, "{}", lines[2]).unwrap();
        let next = reader.read_new_entries().unwrap();
        assert_eq!(next.entries.len(), 1);
        assert_eq!(next.entries[0].line_number, line + 1);
        assert_eq!(next.observed_through_line, Some(line + 1));
    }
}
