use super::*;
use crate::state::app_state::OpenFile;
use crate::watcher::tail::InitialLogicalRecord;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const PORTAL_CORPUS: &str = include_str!("../../../tests/corpus/company_portal/clean/Log_1.log");

fn portal_state() -> (AppState, tempfile::TempDir, PathBuf, u64, u64, u32) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Log_1.log");
    std::fs::write(&path, PORTAL_CORPUS).unwrap();
    let parsed = crate::parser::parse_file_with_artifacts(path.to_str().unwrap()).unwrap();
    let offset = parsed.result.byte_offset;
    let next_id = parsed.result.entries.last().unwrap().id + 1;
    let next_line = parsed.result.total_lines + 1;
    let anchor = InitialLogicalRecord::from_parse_result(&parsed.result, &parsed.selection);
    assert!(
        anchor.is_some(),
        "the parsed fixture supplies an initial continuation"
    );
    let state = AppState::new(vec![]);
    state.open_files.lock().unwrap().insert(
        path.clone(),
        OpenFile {
            path: path.clone(),
            parser_selection: parsed.selection,
            initial_logical_record: anchor,
            byte_offset: offset,
            file_identity: parsed.identity,
            firewall: None,
        },
    );

    (state, dir, path, offset, next_id, next_line)
}

fn start_controlled(state: &AppState, path: &Path, epoch: u64) -> Arc<AtomicBool> {
    let (session, flag) = tail::TailSession::controlled();
    admit_tail_start(
        state,
        path,
        &TailSessionLease::Ordinary(epoch),
        0,
        0,
        1,
        |plan| {
            assert!(matches!(plan, TailLaunch::Ordinary(_, accepted) if accepted == epoch));
            Ok(session)
        },
    )
    .unwrap();
    flag
}

#[test]
fn ordinary_tail_controls_require_an_issued_epoch_and_an_exclusive_token() {
    let state = AppState::new(vec![]);
    assert!(tail_lease(&state, None, Some(1)).is_err());
    let epoch = state.allocate_ordinary_watch_epoch().unwrap();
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
fn ordinary_renderer_reload_allocates_a_new_epoch_for_the_same_path() {
    let (state, _dir, path, _, _, _) = portal_state();
    let previous_epoch = state.allocate_ordinary_watch_epoch().unwrap();
    let previous = start_controlled(&state, &path, previous_epoch);

    let replacement_epoch = state.allocate_ordinary_watch_epoch().unwrap();
    assert!(replacement_epoch > previous_epoch);
    let replacement = start_controlled(&state, &path, replacement_epoch);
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
    let (state, _dir, path, _, _, _) = portal_state();
    let earlier = start_controlled(&state, &path, 4);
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
            0,
            0,
            1,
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

    let replacement = start_controlled(&state, &path, 7);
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
    let (state, _dir, path, _, _, _) = portal_state();
    start_controlled(&state, &path, 4);
    start_controlled(&state, &path, 5);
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
fn ordinary_stale_start_cannot_consume_the_current_continuation() {
    let (state, _dir, path, offset, next_id, next_line) = portal_state();
    // Starting at another offset leaves the initial seed available on the file.
    let previous = start_controlled(&state, &path, 8);
    for epoch in [7, 8] {
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Ordinary(epoch),
            offset,
            next_id,
            next_line,
            |_| panic!("stale or duplicate lease must not consume the seed"),
        )
        .unwrap();
    }
    assert!(!previous.load(Ordering::Relaxed));
    admit_tail_start(
        &state,
        &path,
        &TailSessionLease::Ordinary(9),
        offset,
        next_id,
        next_line,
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
