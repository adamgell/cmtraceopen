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
    ordinary_tail_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ordinary_tail_seed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replay_from_start: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replaced_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retired_source: Option<RetiredSourcePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_control: Option<FirewallControlToken>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_replacements: Option<Vec<FirewallRowReplacement>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_coverage: Option<FirewallCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_decoding: Option<FirewallDecodingStatus>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RetiredSourcePath {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_batch: Option<RetiredTailPayload>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RetiredTailPayload {
    entries: Vec<TailPayloadEntry>,
    amendments: Vec<TailEntryAmendment>,
    observed_through_line: Option<u32>,
    parse_errors: u32,
    read_incomplete: bool,
}

fn ordinary_payload_entries(entries: Vec<LogEntry>, first_id: u64) -> Vec<TailPayloadEntry> {
    entries
        .into_iter()
        .map(|entry| TailPayloadEntry {
            source_record_id: Some(entry.id - first_id),
            entry,
        })
        .collect()
}

impl TailPayload {
    pub(crate) fn ordinary(path: String, epoch: u64, batch: TailBatch, first_id: u64) -> Self {
        #[cfg(windows)]
        let final_batch = batch.retired_final_batch.map(|retired| RetiredTailPayload {
            entries: ordinary_payload_entries(retired.batch.entries, retired.first_id),
            amendments: retired.batch.amendments,
            observed_through_line: retired.batch.observed_through_line,
            parse_errors: retired.batch.parse_errors,
            read_incomplete: retired.read_incomplete,
        });
        #[cfg(windows)]
        let retired_source = batch
            .retired_source
            .as_ref()
            .and_then(|source| source.path().to_str())
            .map(|path| RetiredSourcePath {
                path: path.to_owned(),
                final_batch,
            });
        #[cfg(not(windows))]
        let retired_source = None;
        Self {
            entries: ordinary_payload_entries(batch.entries, first_id),
            amendments: batch.amendments,
            file_path: path,
            parse_errors: batch.parse_errors,
            observed_through_line: batch.observed_through_line,
            reset: batch.reset,
            ordinary_watch_epoch: Some(epoch),
            ordinary_tail_sequence: batch.sequence,
            ordinary_tail_seed: batch.ordinary_tail_seed,
            replay_from_start: batch.replay_from_start.then_some(true),
            source_identity: batch.source_identity.map(|identity| identity.wire_token()),
            replaced_identity: batch
                .replaced_identity
                .map(|identity| identity.wire_token()),
            retired_source,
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
            ordinary_tail_sequence: None,
            ordinary_tail_seed: None,
            replay_from_start: None,
            source_identity: None,
            replaced_identity: None,
            retired_source: None,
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

/// Lock order is always open_files then tail_sessions. No worker joins occur
/// under either lock. Admission and replacement are one atomic operation.
fn admit_tail_start(
    state: &AppState,
    path: &Path,
    lease: &TailSessionLease,
    ordinary_tail_seed: Option<&str>,
    launch: impl FnOnce(TailLaunch) -> Result<tail::TailSession, crate::error::AppError>,
) -> Result<(), crate::error::AppError> {
    let mut files = if matches!(lease, TailSessionLease::Firewall(_)) {
        Some(
            state
                .open_files
                .lock()
                .map_err(|e| AppError::State(e.to_string()))?,
        )
    } else {
        None
    };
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
    let mut owner = files
        .as_mut()
        .and_then(|files| files.get_mut(path))
        .and_then(|opened| opened.firewall.as_mut());
    let start = match lease {
        TailSessionLease::Firewall(control) => {
            if ordinary_tail_seed.is_some() {
                return Err(AppError::InvalidInput(
                    "A firewall watcher cannot use an ordinary tail seed".into(),
                ));
            }
            let Some(owner) = owner.as_deref_mut() else {
                return Ok(());
            };
            if owner.start(Some(control)) != StartAdmission::Started {
                return Ok(());
            }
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
    let session = match launch(start) {
        Ok(session) => session,
        Err(error) => {
            if let TailSessionLease::Ordinary(epoch) = lease {
                // Fence older starts, but let this failed launch be retried.
                // Stop raises the watermark again if the caller cancels.
                slot.watch_high_water = epoch.saturating_sub(1);
            } else if let (TailSessionLease::Firewall(control), Some(owner)) = (lease, owner) {
                owner.stop(Some(control));
            }
            return Err(error);
        }
    };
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
    let mut sessions = state
        .tail_sessions
        .lock()
        .map_err(|e| crate::error::AppError::State(e.to_string()))?;
    let cancel_pending_start = matches!(action, TailControl::Stop)
        && (firewall_admitted || matches!(lease, TailSessionLease::Ordinary(_)));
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
    replay_from_start: Option<bool>,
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
            TailLaunch::Ordinary(mut start, epoch) => {
                start.replay_from_start |= replay_from_start.unwrap_or(false);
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

#[cfg(all(test, windows))]
#[path = "tests/ordinary_tail_rollover.rs"]
mod ordinary_tail_rollover_tests;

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
                prefix_sha256: a.prefix_sha256,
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
        let ordinary = open_log_file_impl(path.to_str().unwrap(), &state).unwrap();
        let earlier = state.allocate_tail_watch_epoch().unwrap();
        std::fs::write(&path, "#Software: Microsoft Windows Firewall\n").unwrap();
        let parsed = open_log_file_impl(path.to_str().unwrap(), &state).unwrap();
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
        let replacement = open_log_file_impl(path.to_str().unwrap(), &state).unwrap();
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
