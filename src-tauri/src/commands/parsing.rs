use crate::error::AppError;
use crate::models::log_entry::LogEntry;
use crate::state::app_state::{AppState, TailSessionLease};
use crate::watcher::{
    firewall::{self, FirewallControlToken, FirewallDecodingStatus, StartAdmission},
    tail::{self, OrdinaryTailSeed, TailBatch, TailEntryAmendment},
};
use cmtraceopen_parser::{
    models::firewall::FirewallCoverage, parser::firewall_stream::FirewallRowReplacement,
};
use serde::Serialize;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Emitter, State};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailPayloadEntry {
    #[serde(flatten)]
    entry: LogEntry,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_record_id: Option<u64>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailPayload {
    pub entries: Vec<TailPayloadEntry>,
    pub amendments: Vec<TailEntryAmendment>,
    pub file_path: String,
    pub parse_errors: u32,
    pub observed_through_line: Option<u32>,
    pub reset: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ordinary_watch_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_control: Option<FirewallControlToken>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_replacements: Option<Vec<FirewallRowReplacement>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_coverage: Option<FirewallCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_decoding: Option<FirewallDecodingStatus>,
}
impl TailPayload {
    pub(crate) fn ordinary(path: String, epoch: u64, batch: TailBatch, first_id: u64) -> Self {
        Self {
            entries: batch
                .entries
                .into_iter()
                .map(|entry| TailPayloadEntry {
                    source_record_id: Some(entry.id - first_id),
                    entry,
                })
                .collect(),
            amendments: batch.amendments,
            file_path: path,
            parse_errors: batch.parse_errors,
            observed_through_line: batch.observed_through_line,
            reset: batch.reset,
            ordinary_watch_epoch: Some(epoch),
            firewall_control: None,
            firewall_replacements: None,
            firewall_coverage: None,
            firewall_decoding: None,
        }
    }

    pub(crate) fn firewall(
        path: String,
        control: FirewallControlToken,
        batch: firewall::FirewallBatch,
    ) -> Self {
        Self {
            entries: batch
                .entries
                .into_iter()
                .map(|entry| TailPayloadEntry {
                    entry,
                    source_record_id: None,
                })
                .collect(),
            amendments: vec![],
            file_path: path,
            parse_errors: batch.coverage.parse_errors(),
            observed_through_line: Some(batch.observed_through_line),
            reset: batch.reset,
            ordinary_watch_epoch: None,
            firewall_control: Some(control),
            firewall_replacements: Some(batch.replacements),
            firewall_coverage: Some(batch.coverage),
            firewall_decoding: Some(batch.decoding),
        }
    }
}

fn tail_lease(
    state: &AppState,
    firewall_control: Option<FirewallControlToken>,
    ordinary_watch_epoch: Option<u64>,
) -> Result<TailSessionLease, AppError> {
    match (firewall_control, ordinary_watch_epoch) {
        (Some(control), None) if state.issued_tail_watch_epoch(control.watch_epoch) => {
            Ok(TailSessionLease::Firewall(control))
        }
        (None, Some(epoch)) if state.issued_tail_watch_epoch(epoch) => {
            Ok(TailSessionLease::Ordinary(epoch))
        }
        _ => Err(AppError::InvalidInput(
            "Expected exactly one valid tail watcher token".into(),
        )),
    }
}

enum TailLaunch {
    Ordinary(tail::TailStart, u64),
    Firewall(FirewallControlToken),
}
#[derive(Clone, Copy)]
enum TailControl {
    Stop,
    Pause,
    Resume,
}

/// Lock order is accepted sources, prepared sources, then tail sessions.
/// Admission and owner replacement are atomic. Workers are never joined here.
fn admit_tail_start(
    state: &AppState,
    path: &Path,
    lease: &TailSessionLease,
    ordinary_tail_seed: Option<&str>,
    launch: impl FnOnce(TailLaunch) -> Result<tail::TailSession, crate::error::AppError>,
) -> Result<(), crate::error::AppError> {
    let mut files = state
        .open_files
        .lock()
        .map_err(|e| AppError::State(e.to_string()))?;
    let mut pending = state
        .prepared_firewall_sources
        .lock()
        .map_err(|e| AppError::State(e.to_string()))?;
    let mut sessions = state
        .tail_sessions
        .lock()
        .map_err(|e| crate::error::AppError::State(e.to_string()))?;
    if sessions
        .get(path)
        .is_some_and(|slot| lease.epoch() <= slot.watch_high_water)
    {
        return Ok(());
    }
    let mut next_firewall = None;
    let start = match lease {
        TailSessionLease::Firewall(control) => {
            if ordinary_tail_seed.is_some() {
                return Err(AppError::InvalidInput(
                    "A firewall watcher cannot use an ordinary tail seed".into(),
                ));
            }
            let mut opened = files
                .get(path)
                .filter(|opened| {
                    opened
                        .firewall
                        .as_ref()
                        .is_some_and(|owner| owner.session_id == control.source_session_id)
                })
                .or_else(|| {
                    pending
                        .get(&control.source_session_id)
                        .filter(|prepared| prepared.file.path == path)
                        .map(|prepared| &prepared.file)
                })
                .cloned()
                .ok_or_else(|| {
                    AppError::InvalidInput("Unknown Firewall parse for this path".into())
                })?;
            let owner = opened.firewall.as_mut().expect("prepared Firewall owner");
            if owner.start(Some(control)) != StartAdmission::Started {
                return Ok(());
            }
            next_firewall = Some(opened);
            TailLaunch::Firewall(control.clone())
        }
        TailSessionLease::Ordinary(epoch) => {
            let encoded = ordinary_tail_seed.ok_or_else(|| {
                AppError::InvalidInput(
                    "An ordinary watcher requires its accepted parse seed".into(),
                )
            })?;
            TailLaunch::Ordinary(OrdinaryTailSeed::decode_for_path(encoded, path)?, *epoch)
        }
    };
    let slot = sessions.entry(path.to_path_buf()).or_default();
    slot.watch_high_water = lease.epoch();
    let session = launch(start)?;
    if let Some(opened) = next_firewall {
        let owner = opened.firewall.as_ref().expect("admitted Firewall owner");
        pending.remove(&owner.session_id);
        files.insert(path.to_path_buf(), opened);
    } else {
        files.remove(path);
    }
    if let Some((_, old)) = slot.active.replace((lease.clone(), session)) {
        old.stop();
    }
    Ok(())
}
fn control_tail(
    state: &AppState,
    path: &Path,
    lease: &TailSessionLease,
    action: TailControl,
) -> Result<(), crate::error::AppError> {
    let mut files = state
        .open_files
        .lock()
        .map_err(|e| crate::error::AppError::State(e.to_string()))?;
    let firewall_admitted = if let TailSessionLease::Firewall(control) = lease {
        files
            .get_mut(path)
            .and_then(|opened| opened.firewall.as_mut())
            .is_some_and(|owner| match action {
                TailControl::Stop => owner.stop(Some(control)),
                TailControl::Pause => owner.set_paused(Some(control), true),
                TailControl::Resume => owner.set_paused(Some(control), false),
            })
    } else {
        false
    };
    if matches!(lease, TailSessionLease::Firewall(_))
        && !firewall_admitted
        && !matches!(action, TailControl::Stop)
    {
        return Ok(());
    }
    let prepared_stop = match (action, lease) {
        (TailControl::Stop, TailSessionLease::Firewall(control)) if !firewall_admitted => state
            .prepared_firewall_sources
            .lock()
            .map_err(|e| AppError::State(e.to_string()))?
            .get(&control.source_session_id)
            .is_some_and(|prepared| prepared.file.path == path),
        _ => false,
    };
    let mut sessions = state
        .tail_sessions
        .lock()
        .map_err(|e| crate::error::AppError::State(e.to_string()))?;
    let cancel_pending_start = matches!(action, TailControl::Stop)
        && (firewall_admitted || prepared_stop || matches!(lease, TailSessionLease::Ordinary(_)));
    let slot = if cancel_pending_start {
        let slot = sessions.entry(path.to_path_buf()).or_default();
        slot.watch_high_water = slot.watch_high_water.max(lease.epoch());
        slot
    } else {
        let Some(slot) = sessions.get_mut(path) else {
            return Ok(());
        };
        slot
    };
    let Some((owner, worker)) = slot.active.as_ref() else {
        return Ok(());
    };
    // Stop can retire its own worker after a newer source replaces the parse
    // metadata. Only a current firewall owner can cancel its earlier epochs.
    let retiring_firewall = firewall_admitted
        && matches!(
            (action, owner, lease),
            (TailControl::Stop, TailSessionLease::Firewall(active), TailSessionLease::Firewall(stop))
                if active.source_session_id == stop.source_session_id
                    && active.watch_epoch <= stop.watch_epoch
        );
    if owner != lease && !retiring_firewall {
        return Ok(());
    }
    match action {
        TailControl::Stop => {
            if let Some((_, worker)) = slot.active.take() {
                worker.stop();
            }
        }
        TailControl::Pause | TailControl::Resume => {
            worker.set_paused(matches!(action, TailControl::Pause));
        }
    }
    Ok(())
}

// The native process outlives a WebView reload, as can its tail workers.
#[tauri::command]
pub fn allocate_tail_watch_epoch(state: State<'_, AppState>) -> Result<u64, AppError> {
    state.allocate_tail_watch_epoch()
}

#[tauri::command]
pub fn start_tail(
    path: String,
    firewall_control: Option<FirewallControlToken>,
    ordinary_watch_epoch: Option<u64>,
    ordinary_tail_seed: Option<String>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), crate::error::AppError> {
    let lease = tail_lease(&state, firewall_control, ordinary_watch_epoch)?;
    let path_buf = PathBuf::from(&path);
    admit_tail_start(
        &state,
        &path_buf,
        &lease,
        ordinary_tail_seed.as_deref(),
        |launch| match launch {
            TailLaunch::Firewall(control) => {
                firewall::start_session(path_buf.clone(), control, app)
            }
            TailLaunch::Ordinary(start, epoch) => {
                tail::start_tail_session(path_buf.clone(), start, move |batch, first_id| {
                    let payload = TailPayload::ordinary(path.clone(), epoch, batch, first_id);
                    if let Err(error) = app.emit("tail-new-entries", &payload) {
                        log::error!("Failed to emit tail entries: {error}");
                    }
                })
            }
        },
    )
}
#[tauri::command]
pub fn stop_tail(
    path: String,
    firewall_control: Option<FirewallControlToken>,
    ordinary_watch_epoch: Option<u64>,
    state: State<'_, AppState>,
) -> Result<(), crate::error::AppError> {
    let lease = tail_lease(&state, firewall_control, ordinary_watch_epoch)?;
    control_tail(&state, Path::new(&path), &lease, TailControl::Stop)
}
#[tauri::command]
pub fn pause_tail(
    path: String,
    firewall_control: Option<FirewallControlToken>,
    ordinary_watch_epoch: Option<u64>,
    state: State<'_, AppState>,
) -> Result<(), crate::error::AppError> {
    let lease = tail_lease(&state, firewall_control, ordinary_watch_epoch)?;
    control_tail(&state, Path::new(&path), &lease, TailControl::Pause)
}
#[tauri::command]
pub fn resume_tail(
    path: String,
    firewall_control: Option<FirewallControlToken>,
    ordinary_watch_epoch: Option<u64>,
    state: State<'_, AppState>,
) -> Result<(), crate::error::AppError> {
    let lease = tail_lease(&state, firewall_control, ordinary_watch_epoch)?;
    control_tail(&state, Path::new(&path), &lease, TailControl::Resume)
}

#[cfg(test)]
#[path = "tests/ordinary_tail_admission.rs"]
mod ordinary_tail_admission_tests;

#[cfg(test)]
mod firewall_control_tests {
    use super::*;
    use crate::commands::file_ops::open_log_file_impl;
    use crate::state::app_state::OpenFile;
    use crate::watcher::firewall::*;
    fn state() -> (AppState, tempfile::TempDir, PathBuf, FirewallControlToken) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic.log");
        std::fs::write(&path, "#Software: Microsoft Windows Firewall\n").unwrap();
        let a = crate::parser::parse_file_with_artifacts(path.to_str().unwrap()).unwrap();
        let owner = FirewallOwner::new(a.firewall.unwrap(), a.identity);
        let token = FirewallControlToken {
            source_session_id: owner.session_id.clone(),
            watch_epoch: 2,
        };
        let state = AppState::new(vec![]);
        state.open_files.lock().unwrap().insert(
            path.clone(),
            OpenFile {
                path: path.clone(),
                parser_selection: a.selection,
                initial_logical_record: None,
                byte_offset: a.result.byte_offset,
                file_identity: a.identity,
                firewall: Some(owner),
            },
        );
        (state, dir, path, token)
    }

    fn prepare(state: &AppState, path: &Path) -> FirewallControlToken {
        let parsed = open_log_file_impl(path.to_str().unwrap(), state, true).unwrap();
        FirewallControlToken {
            source_session_id: parsed.firewall_session_id.unwrap(),
            watch_epoch: state.allocate_tail_watch_epoch().unwrap(),
        }
    }

    fn start_probe(
        state: &AppState,
        path: &Path,
        token: &FirewallControlToken,
    ) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        let (worker, stopped) = tail::TailSession::controlled();
        admit_tail_start(
            state,
            path,
            &TailSessionLease::Firewall(token.clone()),
            None,
            |start| {
                assert!(matches!(start, TailLaunch::Firewall(control) if control == *token));
                Ok(worker)
            },
        )
        .unwrap();
        stopped
    }

    #[test]
    fn prepared_firewall_admission_checks_path_epoch_and_launch_before_replacing() {
        let (_, dir, path, _) = state();
        let state = AppState::new(vec![]);
        let current = prepare(&state, &path);
        let worker = start_probe(&state, &path, &current);
        let delayed = prepare(&state, &path);
        let failed = prepare(&state, &path);
        let wrong_path = dir.path().join("unrelated.log");
        let attempted = TailSessionLease::Firewall(failed);
        assert!(
            admit_tail_start(&state, &wrong_path, &attempted, None, |_| {
                panic!("a checkpoint cannot be moved to another path")
            })
            .is_err()
        );
        assert!(admit_tail_start(&state, &path, &attempted, None, |_| {
            Err(AppError::State("synthetic watcher failure".into()))
        })
        .is_err());
        assert!(!worker.load(std::sync::atomic::Ordering::Relaxed));
        assert!(state.open_files.lock().unwrap()[&path]
            .firewall
            .as_ref()
            .unwrap()
            .request(&current)
            .is_some());

        let admitted = prepare(&state, &path);
        let replacement = start_probe(&state, &path, &admitted);
        assert!(worker.load(std::sync::atomic::Ordering::Relaxed));
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Firewall(delayed),
            None,
            |_| panic!("a delayed epoch cannot replace the newer worker"),
        )
        .unwrap();
        assert!(!replacement.load(std::sync::atomic::Ordering::Relaxed));
        assert!(state.open_files.lock().unwrap()[&path]
            .firewall
            .as_ref()
            .unwrap()
            .request(&admitted)
            .is_some());
    }

    #[test]
    fn stopping_a_prepared_firewall_epoch_keeps_the_current_watch() {
        let (_, _dir, path, _) = state();
        let state = AppState::new(vec![]);
        let current = prepare(&state, &path);
        let stopped = start_probe(&state, &path, &current);
        let cancelled = TailSessionLease::Firewall(prepare(&state, &path));
        control_tail(&state, &path, &cancelled, TailControl::Stop).unwrap();
        admit_tail_start(&state, &path, &cancelled, None, |_| {
            panic!("a cancelled staged epoch cannot start")
        })
        .unwrap();
        assert!(!stopped.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn cached_firewall_restart_keeps_the_advanced_checkpoint_after_a_discarded_parse() {
        use std::io::Write;

        let (_, _dir, path, _) = state();
        let state = AppState::new(vec![]);
        let current = prepare(&state, &path);
        let _worker = start_probe(&state, &path, &current);
        let request = state.open_files.lock().unwrap()[&path]
            .firewall
            .as_ref()
            .unwrap()
            .request(&current)
            .unwrap();
        let original_offset = request.checkpoint.decoder.raw_offset();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"#Time Format: Local\n")
            .unwrap();
        assert!(commit_current(
            &state,
            &path,
            &current,
            request.revision,
            read_candidate(&request, &path),
            |_| {}
        )
        .unwrap());
        let advanced_offset = state.open_files.lock().unwrap()[&path].byte_offset;
        assert!(advanced_offset > original_offset);
        control_tail(
            &state,
            &path,
            &TailSessionLease::Firewall(current.clone()),
            TailControl::Stop,
        )
        .unwrap();

        let _discarded = prepare(&state, &path);
        let resumed = FirewallControlToken {
            watch_epoch: state.allocate_tail_watch_epoch().unwrap(),
            ..current
        };
        let _resumed = start_probe(&state, &path, &resumed);
        let files = state.open_files.lock().unwrap();
        let request = files[&path]
            .firewall
            .as_ref()
            .unwrap()
            .request(&resumed)
            .unwrap();
        assert_eq!(request.checkpoint.decoder.raw_offset(), advanced_offset);
    }
    #[test]
    fn firewall_command_admission_precedes_worker_replacement() {
        let (state, _dir, path, current) = state();
        let older = TailSessionLease::Firewall(FirewallControlToken {
            watch_epoch: 1,
            ..current.clone()
        });
        let current = TailSessionLease::Firewall(current);
        let ordinary = TailSessionLease::Ordinary(3);
        let mut stop = None;
        admit_tail_start(&state, &path, &current, None, |launch| {
            assert!(matches!(launch, TailLaunch::Firewall(_)));
            let (session, flag) = tail::TailSession::controlled();
            stop = Some(flag);
            Ok(session)
        })
        .unwrap();
        assert!(admit_tail_start(&state, &path, &ordinary, None, |_| {
            panic!("an ordinary start must provide a matching seed")
        })
        .is_err());
        for token in [&older, &current] {
            admit_tail_start(&state, &path, token, None, |_| panic!("must not launch")).unwrap();
        }
        assert!(!stop
            .as_ref()
            .unwrap()
            .load(std::sync::atomic::Ordering::Relaxed));
        control_tail(&state, &path, &ordinary, TailControl::Stop).unwrap();
        control_tail(&state, &path, &older, TailControl::Stop).unwrap();
        assert!(!stop
            .as_ref()
            .unwrap()
            .load(std::sync::atomic::Ordering::Relaxed));
        control_tail(&state, &path, &current, TailControl::Stop).unwrap();
        assert!(stop.unwrap().load(std::sync::atomic::Ordering::Relaxed));
        admit_tail_start(&state, &path, &current, None, |_| panic!("cancelled epoch")).unwrap();
    }
    #[test]
    fn delayed_ordinary_start_does_not_replace_a_newer_firewall_worker() {
        let (state, _dir, path, _) = state();
        std::fs::write(&path, "earlier ordinary log\n").unwrap();
        let ordinary = open_log_file_impl(path.to_str().unwrap(), &state, true).unwrap();
        let earlier = state.allocate_tail_watch_epoch().unwrap();
        std::fs::write(&path, "#Software: Microsoft Windows Firewall\n").unwrap();
        let parsed = open_log_file_impl(path.to_str().unwrap(), &state, true).unwrap();
        let firewall = TailSessionLease::Firewall(FirewallControlToken {
            source_session_id: parsed.firewall_session_id.unwrap(),
            watch_epoch: state.allocate_tail_watch_epoch().unwrap(),
        });
        let (worker, stopped) = tail::TailSession::controlled();
        admit_tail_start(&state, &path, &firewall, None, |_| Ok(worker)).unwrap();
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Ordinary(earlier),
            ordinary.ordinary_tail_seed.as_deref(),
            |_| panic!("an older ordinary start must not replace the firewall worker"),
        )
        .unwrap();
        control_tail(
            &state,
            &path,
            &TailSessionLease::Ordinary(earlier),
            TailControl::Stop,
        )
        .unwrap();
        assert!(!stopped.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn unaccepted_parse_preserves_the_live_firewall_watch() {
        let (state, _dir, path, current) = state();
        let (worker, stopped) = tail::TailSession::controlled();
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Firewall(current.clone()),
            None,
            |_| Ok(worker),
        )
        .unwrap();

        let candidate = open_log_file_impl(path.to_str().unwrap(), &state, true).unwrap();
        assert_ne!(
            candidate.firewall_session_id.as_deref(),
            Some(current.source_session_id.as_str()),
        );
        let files = state.open_files.lock().unwrap();
        let owner = files.get(&path).unwrap().firewall.as_ref().unwrap();
        assert!(owner.request(&current).is_some());
        assert!(!stopped.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn cancelling_a_newer_firewall_start_fences_pending_ordinary_and_firewall_starts() {
        let (state, _dir, path, firewall) = state();
        let earlier = state.allocate_tail_watch_epoch().unwrap();
        assert_eq!(
            state.allocate_tail_watch_epoch().unwrap(),
            firewall.watch_epoch
        );
        let latest = TailSessionLease::Firewall(firewall);
        control_tail(&state, &path, &latest, TailControl::Stop).unwrap();

        for older in [TailSessionLease::Ordinary(earlier), latest] {
            admit_tail_start(&state, &path, &older, None, |_| {
                panic!("a cancelled or older start must stay retired")
            })
            .unwrap();
        }
    }

    #[test]
    fn firewall_late_control_cannot_touch_reopened_ordinary_source() {
        let (state, _dir, path, old) = state();
        let old = TailSessionLease::Firewall(old);
        let (firewall, stopped_firewall) = tail::TailSession::controlled();
        admit_tail_start(&state, &path, &old, None, |_| Ok(firewall)).unwrap();
        std::fs::write(&path, "ordinary replacement\n").unwrap();
        let replacement = open_log_file_impl(path.to_str().unwrap(), &state, true).unwrap();
        // The matching firewall worker can still retire after its parse is replaced.
        control_tail(&state, &path, &old, TailControl::Stop).unwrap();
        assert!(stopped_firewall.load(std::sync::atomic::Ordering::Relaxed));
        let (session, stopped) = tail::TailSession::controlled();
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Ordinary(3),
            replacement.ordinary_tail_seed.as_deref(),
            |_| Ok(session),
        )
        .unwrap();
        control_tail(&state, &path, &old, TailControl::Stop).unwrap();
        assert!(!stopped.load(std::sync::atomic::Ordering::Relaxed));
        admit_tail_start(&state, &path, &old, None, |_| panic!("old source")).unwrap();
    }
}
