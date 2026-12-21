use super::*;
use crate::commands::file_ops::open_log_file_impl;
use crate::models::log_entry::ParserKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const PORTAL_CORPUS: &str = include_str!("../../../tests/corpus/company_portal/clean/Log_1.log");
const SIMPLE_CORPUS: &str = include_str!("../../../tests/corpus/simple/clean/basic.log");

fn portal_state() -> (AppState, tempfile::TempDir, PathBuf, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Log_1.log");
    std::fs::write(&path, PORTAL_CORPUS).unwrap();
    let state = AppState::new(vec![]);
    let parsed = open_log_file_impl(path.to_str().unwrap(), &state).unwrap();
    let seed = parsed.ordinary_tail_seed.unwrap();
    (state, dir, path, seed)
}

fn start_controlled(state: &AppState, path: &Path, epoch: u64, seed: &str) -> Arc<AtomicBool> {
    let (session, flag) = tail::TailSession::controlled();
    admit_tail_start(
        state,
        path,
        &TailSessionLease::Ordinary(epoch),
        Some(seed),
        |plan| {
            assert!(matches!(plan, TailLaunch::Ordinary(_, accepted) if accepted == epoch));
            Ok(session)
        },
    )
    .unwrap();
    flag
}

#[test]
fn ordinary_reads_release_native_state() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(vec![]);
    for index in 0..32 {
        let path = dir.path().join(format!("ordinary-{index}.log"));
        let text = if index == 0 { "" } else { "first row\n" };
        std::fs::write(&path, text).unwrap();
        let parsed = open_log_file_impl(path.to_str().unwrap(), &state).unwrap();
        if !text.is_empty() {
            assert!(parsed.ordinary_tail_seed.is_some());
        }
    }
    assert_eq!(state.open_files.lock().unwrap().len(), 0);
}

#[test]
fn ordinary_ime_tail_keeps_the_opening_physical_line_until_its_lf() {
    use std::io::Write;

    let corpus =
        include_str!("../../../tests/corpus/timeline/scenario_win32app_failure/AgentExecutor.log");
    let lines: Vec<_> = corpus.lines().take(2).collect();
    let attributes = lines[0].replace(" date=", "\ndate=");
    for (initial, ending, separator, expected_line) in [
        (lines[0], "", "", 1),
        (lines[0], "", "\n", 2),
        (lines[0], "\n", "", 2),
        (attributes.as_str(), "", "", 2),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("AgentExecutor.log");
        std::fs::write(&path, format!("{initial}{ending}")).unwrap();
        let state = AppState::new(vec![]);
        let parsed = open_log_file_impl(path.to_str().unwrap(), &state).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert_eq!(parsed.total_lines as usize, initial.lines().count());
        assert!(!parsed.entries[0].message.contains('\n'));
        let start =
            OrdinaryTailSeed::decode_for_path(parsed.ordinary_tail_seed.as_deref().unwrap(), &path)
                .unwrap();
        let mut reader = tail::TailReader::new(
            path.clone(),
            start.byte_offset,
            start.parser_selection,
            start.next_id,
            start.next_line,
        );
        reader.seed_file_identity(start.file_identity);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "{separator}{}", lines[1]).unwrap();
        drop(file);
        let batch = reader.read_new_entries().unwrap();
        assert_eq!(batch.entries.len(), 1);
        assert_eq!(batch.entries[0].id, parsed.entries[0].id + 1);
        assert_eq!(batch.entries[0].line_number, expected_line);
        assert_eq!(batch.observed_through_line, Some(expected_line));
    }
}

#[test]
fn merged_replay_reports_a_file_back_at_its_original_nonzero_offset() {
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("basic.log");
    let original = "first row\n";
    std::fs::write(&path, original).unwrap();
    let parsed = open_log_file_impl(path.to_str().unwrap(), &AppState::new(vec![])).unwrap();
    let mut start =
        OrdinaryTailSeed::decode_for_path(parsed.ordinary_tail_seed.as_deref().unwrap(), &path)
            .unwrap();
    assert_eq!(start.byte_offset as usize, original.len());
    std::fs::write(&path, "first row\nsecond row\n").unwrap();
    std::fs::write(&path, original).unwrap();
    start.replay_from_start = true;
    let (send, receive) = mpsc::channel();
    let session = tail::start_tail_session(path, start, move |batch, first_id| {
        let _ = send.send(TailPayload::ordinary(String::new(), 2, batch, first_id));
    })
    .unwrap();
    let result = receive.recv_timeout(Duration::from_secs(5));
    session.stop();
    let batch = result.unwrap();
    assert!(batch.reset);
    assert_eq!(batch.replay_from_start, Some(true));
    assert_eq!(batch.entries.len(), 1);
    assert_eq!(batch.entries[0].entry.message, "first row");
    assert_eq!(batch.entries[0].source_record_id, Some(0));
    assert_eq!(batch.entries[0].entry.id, 0);
    assert_eq!(batch.observed_through_line, Some(1));
}

#[test]
fn ordinary_restart_checks_the_parsed_prefix_on_the_same_file() {
    use std::io::Write;
    use std::sync::mpsc;
    use std::time::Duration;

    let initial = SIMPLE_CORPUS.lines().collect::<Vec<_>>().join("\n") + "\n";
    let rewritten = initial.replace("policy update", "policy Update");
    assert_ne!(initial, rewritten);
    assert_eq!(initial.len(), rewritten.len());
    for (changed, append) in [(false, true), (true, true), (true, false)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("basic.log");
        std::fs::write(&path, &initial).unwrap();
        let modified = path.metadata().unwrap().modified().unwrap();
        let parsed = open_log_file_impl(path.to_str().unwrap(), &AppState::new(vec![])).unwrap();
        let seed = parsed.ordinary_tail_seed.as_deref().unwrap();
        if changed {
            std::fs::write(&path, &rewritten).unwrap();
        }
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        assert_eq!(file.metadata().unwrap().len(), parsed.byte_offset);
        if append {
            writeln!(file, "{}", initial.lines().next().unwrap()).unwrap();
        }
        file.set_modified(modified).unwrap();
        drop(file);
        let start = OrdinaryTailSeed::decode_for_path(seed, &path).unwrap();
        let identity = start.file_identity.unwrap();
        let (send, receive) = mpsc::channel();
        let session = tail::start_tail_session(path, start, move |batch, first_id| {
            let _ = send.send(TailPayload::ordinary(String::new(), 2, batch, first_id));
        })
        .unwrap();
        let result = receive.recv_timeout(Duration::from_secs(5));
        session.stop();
        let batch = result.expect("restart must publish the rewritten prefix even without growth");
        assert_eq!(batch.source_identity, Some(identity.wire_token()));
        assert!(batch.replaced_identity.is_none());
        assert_eq!(batch.reset, changed, "changed={changed}, append={append}");
        if changed {
            assert_eq!(
                batch.entries.len(),
                parsed.entries.len() + usize::from(append)
            );
            assert_eq!(batch.entries[0].source_record_id, Some(0));
            assert_eq!(batch.entries[0].entry.line_number, 1);
            assert_eq!(batch.entries[1].entry.message, "Processing policy Update");
            assert!(batch.ordinary_tail_seed.is_some());
        } else {
            assert_eq!(batch.entries.len(), 1);
            assert_eq!(batch.entries[0].entry.line_number, parsed.total_lines + 1);
        }
    }
}

#[test]
fn ordinary_reset_restarts_at_the_rewritten_file_origin() {
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rewrite.log");
    let initial = "ime start\nime later\n";
    let rewritten = "replacement header\r\n";
    assert_eq!(initial.len(), rewritten.len());
    std::fs::write(&path, initial).unwrap();
    let state = AppState::new(vec![]);
    let parsed = open_log_file_impl(path.to_str().unwrap(), &state).unwrap();
    let start =
        OrdinaryTailSeed::decode_for_path(parsed.ordinary_tail_seed.as_deref().unwrap(), &path)
            .unwrap();
    let mut reader = tail::TailReader::new(
        path.clone(),
        start.byte_offset,
        start.parser_selection,
        start.next_id,
        start.next_line,
    );
    reader.seed_file_identity(start.file_identity);
    std::fs::write(&path, "").unwrap();
    let batch = reader.read_new_entries().unwrap();
    assert!(batch.reset);
    let payload = TailPayload::ordinary(path.to_str().unwrap().to_owned(), 1, batch, start.next_id);
    let wire = serde_json::to_value(payload).unwrap();
    let encoded = wire["ordinaryTailSeed"].as_str().expect("fresh reset seed");
    assert!(OrdinaryTailSeed::decode_for_path(encoded, &path.with_extension("other")).is_err());
    let replay = OrdinaryTailSeed::decode_for_path(encoded, &path).unwrap();
    assert_eq!(
        (replay.byte_offset, replay.next_id, replay.next_line),
        (0, 0, 1)
    );
    assert!(replay.initial_logical_record.is_none());
    assert_eq!(replay.file_identity, start.file_identity);

    std::fs::write(&path, rewritten).unwrap();
    let (send, receive) = mpsc::channel();
    let session = tail::start_tail_session(path.clone(), replay, move |batch, first_id| {
        let _ = send.send(TailPayload::ordinary(String::new(), 2, batch, first_id));
    })
    .unwrap();
    let replayed = receive.recv_timeout(Duration::from_secs(5));
    session.stop();
    let replayed = replayed.unwrap();
    assert!(replayed.reset);
    assert_eq!(replayed.entries.len(), 1);
    assert_eq!(replayed.entries[0].entry.message, "replacement header");
    assert_eq!(replayed.entries[0].source_record_id, Some(0));
    assert_eq!(replayed.observed_through_line, Some(1));
    let wire = serde_json::to_value(replayed).unwrap();
    assert_eq!(wire["replayFromStart"], true);
    assert!(wire.get("replacedIdentity").is_none());
}

#[test]
fn ordinary_tail_controls_require_an_issued_epoch_and_an_exclusive_token() {
    let state = AppState::new(vec![]);
    assert!(tail_lease(&state, None, Some(1)).is_err());
    let epoch = state.allocate_tail_watch_epoch().unwrap();
    assert_eq!(epoch, 1);
    assert!(matches!(
        tail_lease(&state, None, Some(epoch)),
        Ok(TailSessionLease::Ordinary(1))
    ));
    assert!(tail_lease(&state, None, Some(0)).is_err());
    assert!(tail_lease(&state, None, Some(epoch + 1)).is_err());
    assert!(tail_lease(&state, None, Some(9_007_199_254_740_991)).is_err());
    assert!(tail_lease(&state, None, None).is_err());
    let firewall = FirewallControlToken {
        source_session_id: "firewall".into(),
        watch_epoch: 1,
    };
    assert!(tail_lease(&state, Some(firewall), Some(epoch)).is_err());
}

#[test]
fn ordinary_start_uses_the_accepted_read_after_a_discarded_same_path_parse() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Log_1.log");
    let path_text = path.to_str().unwrap();
    std::fs::write(&path, PORTAL_CORPUS).unwrap();
    let state = AppState::new(vec![]);
    let accepted = open_log_file_impl(path_text, &state).unwrap();
    assert_eq!(accepted.parser_selection.parser, ParserKind::CompanyPortal);
    let old_identity = {
        let file = std::fs::File::open(&path).unwrap();
        crate::fs_identity::file_identity(&file, &file.metadata().unwrap())
    };
    let accepted_last_id = accepted.entries.last().unwrap().id;
    let epoch = state.allocate_tail_watch_epoch().unwrap();

    std::fs::rename(&path, dir.path().join("retired.log")).unwrap();
    std::fs::write(&path, SIMPLE_CORPUS.repeat(4)).unwrap();
    // A background consumer can parse successfully before rejecting the format.
    let discarded = open_log_file_impl(path_text, &state).unwrap();
    assert_eq!(discarded.parser_selection.parser, ParserKind::Simple);
    assert!(discarded.byte_offset > accepted.byte_offset);

    let mut launched = false;
    admit_tail_start(
        &state,
        &path,
        &TailSessionLease::Ordinary(epoch),
        accepted.ordinary_tail_seed.as_deref(),
        |launch| {
            launched = true;
            let TailLaunch::Ordinary(start, _) = launch else {
                panic!("the accepted parse belongs to an ordinary watcher");
            };
            assert_eq!(start.parser_selection.parser, ParserKind::CompanyPortal);
            assert_eq!(start.file_identity, old_identity);
            assert_eq!(start.byte_offset, accepted.byte_offset);
            assert_eq!(start.next_id, accepted_last_id + 1);
            assert_eq!(start.next_line, accepted.total_lines + 1);
            assert_eq!(
                start.initial_logical_record.unwrap().entry_id_for_test(),
                accepted_last_id
            );
            Ok(tail::TailSession::controlled().0)
        },
    )
    .unwrap();
    assert!(launched);
}

#[test]
fn ordinary_tail_seed_round_trips_native_identifiers_and_binds_the_path() {
    let (_state, _dir, path, encoded) = portal_state();
    let mut start = OrdinaryTailSeed::decode_for_path(&encoded, &path).unwrap();
    let index = (1u128 << 96) | 9_007_199_254_740_993u128;
    start.file_identity = Some(
        serde_json::from_value(serde_json::json!({
            "volume": u64::MAX,
            "index": index.to_le_bytes()
        }))
        .unwrap(),
    );
    let expected_identity = start.file_identity;
    let seed = OrdinaryTailSeed {
        path: path.clone(),
        start,
    }
    .encode()
    .unwrap();
    let wire = serde_json::to_string(&seed).unwrap();
    let returned = serde_json::from_str::<String>(&wire).unwrap();
    let restored = OrdinaryTailSeed::decode_for_path(&returned, &path).unwrap();
    assert_eq!(restored.file_identity, expected_identity);
    assert_eq!(
        restored.file_identity.unwrap().wire_token(),
        format!("{:016x}:{index:032x}", u64::MAX),
    );
    assert!(OrdinaryTailSeed::decode_for_path(&returned, &path.with_extension("other")).is_err());
}

#[test]
fn ordinary_tail_seed_rejects_unrepresentable_start_counters() {
    let (_state, _dir, path, encoded) = portal_state();
    for (field, value) in [
        ("next_id", u64::MAX),
        ("next_id", 9_007_199_254_740_992),
        ("next_id", 9_007_199_254_740_991),
        ("next_id", PORTAL_CORPUS.len() as u64 + 1),
        ("next_line", 0),
        ("next_line", u64::from(u32::MAX)),
        ("next_line", u64::from(u32::MAX - 1)),
        ("next_line", PORTAL_CORPUS.len() as u64 + 2),
    ] {
        let mut seed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        seed["start"][field] = value.into();
        assert!(
            matches!(
                OrdinaryTailSeed::decode_for_path(&seed.to_string(), &path),
                Err(AppError::InvalidInput(_))
            ),
            "accepted {field} = {value}"
        );
    }
}

#[test]
fn ordinary_watcher_setup_failure_preserves_the_active_session() {
    let (state, dir, path, seed) = portal_state();
    let previous = start_controlled(&state, &path, 1, &seed);
    // The accepted parse is valid, but its parent directory can no longer be watched.
    dir.close().unwrap();
    let result = admit_tail_start(
        &state,
        &path,
        &TailSessionLease::Ordinary(2),
        Some(&seed),
        |launch| {
            let TailLaunch::Ordinary(start, _) = launch else {
                panic!("expected an ordinary watcher");
            };
            tail::start_tail_session(path.clone(), start, |_, _| {})
        },
    );

    assert!(
        result.is_err(),
        "watch registration failure must reach the caller"
    );
    assert!(!previous.load(Ordering::Relaxed));
    assert!(matches!(
        state.tail_sessions.lock().unwrap()[&path].active.as_ref(),
        Some((TailSessionLease::Ordinary(1), _))
    ));
}

#[test]
fn failed_ordinary_launch_allows_only_an_uncancelled_retry() {
    for cancelled in [false, true] {
        let (state, _dir, path, seed) = portal_state();
        let previous = start_controlled(&state, &path, 1, &seed);
        let lease = TailSessionLease::Ordinary(3);
        let result = admit_tail_start(&state, &path, &lease, Some(&seed), |_| {
            Err(AppError::State("watch setup failed".into()))
        });
        assert!(result.is_err());
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Ordinary(2),
            Some(&seed),
            |_| panic!("older lease cannot replace the active watcher"),
        )
        .unwrap();
        if cancelled {
            control_tail(&state, &path, &lease, TailControl::Stop).unwrap();
        }
        let mut launched = false;
        admit_tail_start(&state, &path, &lease, Some(&seed), |_| {
            launched = true;
            Ok(tail::TailSession::controlled().0)
        })
        .unwrap();
        assert_eq!(launched, !cancelled);
        assert_eq!(previous.load(Ordering::Relaxed), !cancelled);
    }
}

#[test]
fn ordinary_renderer_reload_allocates_a_new_epoch_for_the_same_path() {
    let (state, _dir, path, seed) = portal_state();
    let previous_epoch = state.allocate_tail_watch_epoch().unwrap();
    let previous = start_controlled(&state, &path, previous_epoch, &seed);

    let replacement_epoch = state.allocate_tail_watch_epoch().unwrap();
    assert!(replacement_epoch > previous_epoch);
    let replacement = start_controlled(&state, &path, replacement_epoch, &seed);
    assert!(previous.load(Ordering::Relaxed));

    control_tail(
        &state,
        &path,
        &TailSessionLease::Ordinary(previous_epoch),
        TailControl::Stop,
    )
    .unwrap();
    assert!(!replacement.load(Ordering::Relaxed));
}

#[test]
fn ordinary_cancellation_fences_late_starts_and_preserves_exact_cleanup() {
    let (state, _dir, path, seed) = portal_state();
    let earlier = start_controlled(&state, &path, 4, &seed);
    control_tail(
        &state,
        &path,
        &TailSessionLease::Ordinary(6),
        TailControl::Stop,
    )
    .unwrap();
    assert!(!earlier.load(Ordering::Relaxed));
    for epoch in [5, 6] {
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Ordinary(epoch),
            Some(&seed),
            |_| panic!("cancelled or stale epoch must not launch"),
        )
        .unwrap();
    }
    control_tail(
        &state,
        &path,
        &TailSessionLease::Ordinary(4),
        TailControl::Stop,
    )
    .unwrap();
    assert!(earlier.load(Ordering::Relaxed));

    let replacement = start_controlled(&state, &path, 7, &seed);
    for epoch in [4, 6] {
        control_tail(
            &state,
            &path,
            &TailSessionLease::Ordinary(epoch),
            TailControl::Stop,
        )
        .unwrap();
    }
    assert!(!replacement.load(Ordering::Relaxed));
    control_tail(
        &state,
        &path,
        &TailSessionLease::Ordinary(7),
        TailControl::Stop,
    )
    .unwrap();
    assert!(replacement.load(Ordering::Relaxed));
}

#[test]
fn retired_controls_cannot_pause_or_resume_the_replacement() {
    let (state, _dir, path, seed) = portal_state();
    start_controlled(&state, &path, 4, &seed);
    start_controlled(&state, &path, 5, &seed);
    let paused = || {
        state.tail_sessions.lock().unwrap()[&path]
            .active
            .as_ref()
            .unwrap()
            .1
            .is_paused_for_test()
    };
    let retired = TailSessionLease::Ordinary(4);
    let current = TailSessionLease::Ordinary(5);
    control_tail(&state, &path, &retired, TailControl::Pause).unwrap();
    assert!(!paused());
    control_tail(&state, &path, &current, TailControl::Pause).unwrap();
    control_tail(&state, &path, &retired, TailControl::Resume).unwrap();
    assert!(paused());
    control_tail(&state, &path, &current, TailControl::Resume).unwrap();
    assert!(!paused());
}

#[test]
fn ordinary_accepted_seed_keeps_its_initial_continuation_on_restart() {
    let (state, _dir, path, seed) = portal_state();
    let previous = start_controlled(&state, &path, 8, &seed);
    for epoch in [7, 8] {
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Ordinary(epoch),
            Some(&seed),
            |_| panic!("stale or duplicate lease must not consume the seed"),
        )
        .unwrap();
    }
    assert!(!previous.load(Ordering::Relaxed));
    admit_tail_start(
        &state,
        &path,
        &TailSessionLease::Ordinary(9),
        Some(&seed),
        |plan| {
            let TailLaunch::Ordinary(start, 9) = plan else {
                panic!("expected ordinary epoch 9");
            };
            assert!(start.initial_logical_record.is_some());
            Ok(tail::TailSession::controlled().0)
        },
    )
    .unwrap();
    assert!(previous.load(Ordering::Relaxed));
}
