use crate::error::AppError;
use crate::models::log_entry::{LogEntry, LogFormat, ParserKind};
use crate::state::app_state::{AppState, TailSessionLease};
use crate::watcher::{
    firewall::{self, FirewallControlToken, FirewallDecodingStatus, StartAdmission},
    tail::{self, TailEntryAmendment},
};
use cmtraceopen_parser::{
    models::firewall::FirewallCoverage, parser::firewall_stream::FirewallRowReplacement,
};
use serde::Serialize;
use std::path::{Path, PathBuf};
use tauri::{AppHandle, Emitter, State};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TailPayload {
    pub entries: Vec<LogEntry>,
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
    pub(crate) fn firewall(
        path: String,
        control: FirewallControlToken,
        batch: firewall::FirewallBatch,
    ) -> Self {
        Self {
            entries: batch.entries,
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
        (Some(control), None) => Ok(TailSessionLease::Firewall(control)),
        (None, Some(epoch)) if state.issued_ordinary_watch_epoch(epoch) => {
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
    byte_offset: u64,
    next_id: u64,
    next_line: u32,
    launch: impl FnOnce(TailLaunch) -> Result<tail::TailSession, crate::error::AppError>,
) -> Result<(), crate::error::AppError> {
    let mut files = state
        .open_files
        .lock()
        .map_err(|e| crate::error::AppError::State(e.to_string()))?;
    let mut sessions = state
        .tail_sessions
        .lock()
        .map_err(|e| crate::error::AppError::State(e.to_string()))?;
    if let TailSessionLease::Ordinary(epoch) = lease {
        if sessions
            .get(path)
            .is_some_and(|slot| *epoch <= slot.ordinary_high_water)
        {
            return Ok(());
        }
    }
    let opened = files.get_mut(path).ok_or_else(|| {
        crate::error::AppError::InvalidInput(format!("file is not open: {}", path.display()))
    })?;
    let slot = sessions.entry(path.to_path_buf()).or_default();
    let start = match lease {
        TailSessionLease::Firewall(control) => {
            let Some(owner) = opened.firewall.as_mut() else {
                return Ok(());
            };
            if owner.start(Some(control)) != StartAdmission::Started {
                return Ok(());
            }
            TailLaunch::Firewall(control.clone())
        }
        TailSessionLease::Ordinary(epoch) => {
            if opened.firewall.is_some() {
                return Ok(());
            }
            if opened.parser_selection.parser == ParserKind::WindowsFirewall {
                return Err(crate::error::AppError::State(
                    "Firewall continuation is unavailable; reopen the source".into(),
                ));
            }
            slot.ordinary_high_water = *epoch;
            TailLaunch::Ordinary(
                tail::TailStart {
                    byte_offset,
                    next_id,
                    next_line,
                    parser_selection: opened.parser_selection.clone(),
                    file_identity: opened.file_identity,
                    initial_logical_record: (opened.byte_offset == byte_offset)
                        .then(|| opened.initial_logical_record.take())
                        .flatten(),
                },
                *epoch,
            )
        }
    };
    let session = match launch(start) {
        Ok(session) => session,
        Err(error) => {
            if let (TailSessionLease::Firewall(control), Some(owner)) =
                (lease, opened.firewall.as_mut())
            {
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
    let slot = if let (TailControl::Stop, TailSessionLease::Ordinary(epoch)) = (action, lease) {
        let slot = sessions.entry(path.to_path_buf()).or_default();
        slot.ordinary_high_water = slot.ordinary_high_water.max(*epoch);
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
pub fn allocate_ordinary_watch_epoch(state: State<'_, AppState>) -> Result<u64, AppError> {
    state.allocate_ordinary_watch_epoch()
}

// Tauri injects app/state; retain the ordinary IPC arguments alongside the firewall token.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub fn start_tail(
    path: String,
    _format: LogFormat,
    byte_offset: u64,
    next_id: u64,
    next_line: u32,
    firewall_control: Option<FirewallControlToken>,
    ordinary_watch_epoch: Option<u64>,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), crate::error::AppError> {
    let lease = tail_lease(&state, firewall_control, ordinary_watch_epoch)?;
    let path_buf = PathBuf::from(&path);
    admit_tail_start(
        &state,
        &path_buf,
        &lease,
        byte_offset,
        next_id,
        next_line,
        |launch| match launch {
            TailLaunch::Firewall(control) => {
                firewall::start_session(path_buf.clone(), control, app)
            }
            TailLaunch::Ordinary(start, epoch) => {
                tail::start_tail_session(path_buf.clone(), start, move |batch| {
                    let payload = TailPayload {
                        entries: batch.entries,
                        amendments: batch.amendments,
                        file_path: path.clone(),
                        parse_errors: batch.parse_errors,
                        observed_through_line: batch.observed_through_line,
                        reset: batch.reset,
                        ordinary_watch_epoch: Some(epoch),
                        firewall_control: None,
                        firewall_replacements: None,
                        firewall_coverage: None,
                        firewall_decoding: None,
                    };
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
    #[test]
    fn firewall_command_admission_precedes_worker_replacement() {
        let (state, _dir, path, current) = state();
        let older = TailSessionLease::Firewall(FirewallControlToken {
            watch_epoch: 1,
            ..current.clone()
        });
        let current = TailSessionLease::Firewall(current);
        let ordinary = TailSessionLease::Ordinary(2);
        let mut stop = None;
        admit_tail_start(&state, &path, &current, 999, 999, 999, |launch| {
            assert!(matches!(launch, TailLaunch::Firewall(_)));
            let (session, flag) = tail::TailSession::controlled();
            stop = Some(flag);
            Ok(session)
        })
        .unwrap();
        for token in [&ordinary, &older, &current] {
            admit_tail_start(&state, &path, token, 999, 999, 999, |_| {
                panic!("must not launch")
            })
            .unwrap();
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
        admit_tail_start(&state, &path, &current, 0, 0, 0, |_| {
            panic!("cancelled epoch")
        })
        .unwrap();
    }
    #[test]
    fn firewall_late_control_cannot_touch_reopened_ordinary_source() {
        let (state, _dir, path, old) = state();
        let old = TailSessionLease::Firewall(old);
        let (firewall, stopped_firewall) = tail::TailSession::controlled();
        admit_tail_start(&state, &path, &old, 0, 0, 1, |_| Ok(firewall)).unwrap();
        {
            let mut files = state.open_files.lock().unwrap();
            let opened = files.get_mut(&path).unwrap();
            opened.firewall = None;
            opened.parser_selection = crate::parser::ResolvedParser::plain_text();
        }
        // The matching firewall worker can still retire after its parse is replaced.
        control_tail(&state, &path, &old, TailControl::Stop).unwrap();
        assert!(stopped_firewall.load(std::sync::atomic::Ordering::Relaxed));
        let (session, stopped) = tail::TailSession::controlled();
        admit_tail_start(
            &state,
            &path,
            &TailSessionLease::Ordinary(1),
            0,
            0,
            1,
            |_| Ok(session),
        )
        .unwrap();
        control_tail(&state, &path, &old, TailControl::Stop).unwrap();
        assert!(!stopped.load(std::sync::atomic::Ordering::Relaxed));
        admit_tail_start(&state, &path, &old, 0, 0, 0, |_| panic!("old source")).unwrap();
    }
}
