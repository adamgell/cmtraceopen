use super::comparison_projection::ComparisonProjection;
#[cfg(target_os = "windows")]
use super::comparison_projection::QueryBatch;
#[cfg(any(target_os = "windows", test))]
use super::models::ChannelEnabledState;
#[cfg(not(target_os = "windows"))]
use super::models::EvtxLiveMode;
use super::models::{
    EvtxChannelInfo, EvtxClearResult, EvtxClearStatus, EvtxCoverageGap, EvtxCoverageGapKind,
    EvtxParseResult, EvtxTailStatus, MAX_SAFE_EVENT_RECORD_ID,
};
use super::parser::{self, EventLogSourceManifest};
use crate::state::app_state::{AppState, EventLogQueryCancel};
use serde::Serialize;
use std::collections::HashMap;
#[cfg(target_os = "windows")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
#[cfg(target_os = "windows")]
use tauri::Emitter;
use tauri::{AppHandle, Manager};

#[cfg(target_os = "windows")]
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvtxQueryProgress {
    request_id: String,
    channel: String,
    fetched: usize,
}

/// A batch of records on its way to the frontend before the query has finished.
///
/// One channel can be most of a scan: a reply that waits for the channel to finish leaves an
/// operator watching an empty list for the duration of the scan. Batches are emitted as they are
/// read instead.
///
/// `sequence` numbers the batches for one channel from zero. The receiver uses it to notice a batch
/// it never got: an event channel offers no delivery guarantee, and events that quietly failed to
/// arrive would look exactly like events that do not exist. `request_id` prevents a late batch from
/// a superseded local/remote source query being merged into the current view.
#[cfg(target_os = "windows")]
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvtxRecordBatch<R> {
    request_id: String,
    channel: String,
    sequence: usize,
    records: Vec<R>,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvtxRecordStreamComplete {
    channel: String,
    request_id: String,
    sequence_count: usize,
    total_records: usize,
}

/// A query can still report every stream boundary when an event emission failed.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvtxQueryResult {
    #[serde(flatten)]
    result: EvtxParseResult,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    undelivered_terminals: Vec<EvtxRecordStreamComplete>,
}

const MAX_QUERY_CHANNELS: usize = 256;
const MAX_QUERY_CHANNEL_NAME_CHARS: usize = 32_767;
const MAX_REQUEST_ID_CHARS: usize = 128;

// Diagnosis is a presentation boundary: keep enough input for useful analysis while making the
// amount of CPU and memory work independent of an arbitrarily large frontend payload.
pub(crate) const MAX_DIAGNOSIS_EVENT_RECORDS: usize = 25_000;
pub(crate) const MAX_DIAGNOSIS_ARCHIVE_TEXT_RECORDS: usize = 25_000;
pub(crate) const MAX_DIAGNOSIS_TEXT_ENTRIES: usize = 25_000;
pub(crate) const MAX_DIAGNOSIS_TIMELINE_EDGES: usize = 25_000;

fn validate_query_channels(channels: &[String]) -> Result<(), String> {
    if channels.is_empty() {
        return Err("at least one event log channel is required".to_string());
    }
    if channels.len() > MAX_QUERY_CHANNELS {
        return Err(format!(
            "event log queries support at most {MAX_QUERY_CHANNELS} channels"
        ));
    }
    for channel in channels {
        if channel.trim().is_empty() {
            return Err("event log channel names must not be empty".to_string());
        }
        if channel.chars().count() > MAX_QUERY_CHANNEL_NAME_CHARS {
            return Err(format!(
                "event log channel names must be at most {MAX_QUERY_CHANNEL_NAME_CHARS} characters"
            ));
        }
        if channel.chars().any(char::is_control) {
            return Err("event log channel names must not contain control characters".to_string());
        }
    }
    Ok(())
}
fn validate_request_id(request_id: &str) -> Result<(), String> {
    if request_id.trim().is_empty() {
        return Err("event log request IDs must not be empty".to_string());
    }
    if request_id.chars().count() > MAX_REQUEST_ID_CHARS {
        return Err(format!(
            "event log request IDs must be at most {MAX_REQUEST_ID_CHARS} characters"
        ));
    }
    if request_id.chars().any(char::is_control) {
        return Err("event log request IDs must not contain control characters".to_string());
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct QueryAggregation {
    remote: bool,
    records: Vec<super::models::EvtxRecord>,
    parse_errors: u32,
    error_messages: Vec<String>,
    coverage_gaps: Vec<EvtxCoverageGap>,
    undelivered_terminals: Vec<EvtxRecordStreamComplete>,
}

#[cfg(any(target_os = "windows", test))]
impl QueryAggregation {
    fn absorb_channel(
        &mut self,
        channel: &str,
        coverage_source: &str,
        outcome: Result<
            (super::live::ChannelScan, ChannelEnabledState),
            super::query_failure::ChannelQueryError,
        >,
        terminal_emit: Result<(), (EvtxRecordStreamComplete, String)>,
    ) -> (usize, ChannelEnabledState) {
        let summary = match outcome {
            Ok((scan, enabled_state)) => {
                let summary = (scan.delivered, enabled_state);
                self.absorb_scan(channel, coverage_source, scan);
                summary
            }
            Err(error) => {
                log::warn!(
                    "event=evtx_channel_query_error channel=\"{}\" error=\"{}\"",
                    channel,
                    error
                );
                self.absorb_failure(channel, coverage_source, error);
                (0, ChannelEnabledState::Unknown)
            }
        };
        // A failed notification cannot change what the service read or refused.
        if let Err((terminal, error)) = terminal_emit {
            self.undelivered_terminals.push(terminal);
            log::warn!("{error}");
            self.absorb_failure(channel, coverage_source, error.into());
        }
        summary
    }

    fn finish(mut self, channels: Vec<EvtxChannelInfo>, total_records: u64) -> EvtxQueryResult {
        self.records.sort_by_key(|record| record.timestamp_epoch);
        EvtxQueryResult {
            result: EvtxParseResult {
                records: self.records,
                channels,
                total_records,
                parse_errors: self.parse_errors,
                error_messages: self.error_messages,
                coverage_gaps: self.coverage_gaps,
                coverage: Vec::new(),
                archive_members: Vec::new(),
            },
            undelivered_terminals: self.undelivered_terminals,
        }
    }

    fn absorb_scan(
        &mut self,
        channel: &str,
        coverage_source: &str,
        scan: super::live::ChannelScan,
    ) {
        // Record-conversion gaps also account for reads that produced no usable records.
        let entirely_unread = scan.is_entirely_unread();
        self.parse_errors = self.parse_errors.saturating_add(scan.gaps.len() as u32);
        for gap in scan
            .gaps
            .iter()
            .map(|gap| gap.to_coverage(coverage_source, channel, entirely_unread))
            .chain(scan.provider_gaps)
        {
            self.error_messages
                .push(super::live::format_coverage_gap(&gap));
            self.coverage_gaps.push(gap);
        }
        if scan.cancelled {
            // A deliberately stopped read is a partial read and must say so with the count the
            // operator already saw. Reported under its own kind so the frontend can tell a stop
            // from a failure and leave the channel available for a fresh Load.
            let reason = format!(
                "operator stopped the load after {} events were fetched (the channel may hold more)",
                scan.delivered
            );
            self.error_messages
                .push(format!("{coverage_source}: {reason}"));
            self.coverage_gaps.push(EvtxCoverageGap::new(
                coverage_source.to_string(),
                EvtxCoverageGapKind::Cancelled,
                reason,
            ));
        }
        self.records.extend(scan.records);
    }

    /// Records a query or delivery failure. Only a native query error with a Windows code
    /// establishes that the channel itself was unread.
    fn absorb_failure(
        &mut self,
        channel: &str,
        coverage_source: &str,
        failure: super::query_failure::ChannelQueryError,
    ) {
        let kind = failure.coverage_kind(self.remote, EvtxCoverageGapKind::File);
        self.error_messages
            .push(format!("{coverage_source}: {}", failure.message));
        let mut coverage = EvtxCoverageGap::new(coverage_source, kind, failure.message);
        if failure.code.is_some() {
            coverage.unread_channel = Some(channel.to_string());
        }
        self.coverage_gaps.push(coverage);
        self.parse_errors = self.parse_errors.saturating_add(1);
    }
}

/// Expands folder, wildcard, archive, and VSS selections before parsing.
#[tauri::command]
pub fn evtx_expand_sources(
    sources: Vec<parser::EventLogSourceSelection>,
) -> Result<EventLogSourceManifest, String> {
    parser::build_source_manifest_for_selections(&sources)
}

#[tauri::command]
pub async fn evtx_parse_files(
    paths: Vec<String>,
    state: tauri::State<'_, AppState>,
) -> Result<EvtxParseResult, String> {
    let maps = state.event_maps.clone();
    let providers = state.provider_store.clone();
    tokio::task::spawn_blocking(move || {
        let manifest = parser::build_source_manifest(&paths)?;
        parser::parse_evtx_manifest(&manifest, &maps, &providers)
    })
    .await
    .map_err(|e| format!("Task join error: {}", e))?
}

/// Parses an already-expanded manifest without rebuilding it from paths.
#[tauri::command]
pub async fn evtx_parse_manifest(
    manifest: EventLogSourceManifest,
    state: tauri::State<'_, AppState>,
) -> Result<EvtxParseResult, String> {
    let maps = state.event_maps.clone();
    let providers = state.provider_store.clone();
    tokio::task::spawn_blocking(move || parser::parse_evtx_manifest(&manifest, &maps, &providers))
        .await
        .map_err(|e| format!("Task join error: {}", e))?
}

#[tauri::command]
pub async fn evtx_enumerate_channels() -> Result<Vec<EvtxChannelInfo>, String> {
    #[cfg(target_os = "windows")]
    {
        tokio::task::spawn_blocking(super::live::enumerate_channels)
            .await
            .map_err(|e| format!("Task join error: {}", e))?
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Live event log queries are only available on Windows.".to_string())
    }
}

#[tauri::command]
pub async fn evtx_enumerate_remote_channels(
    machine: String,
) -> Result<Vec<EvtxChannelInfo>, super::query_failure::RemoteEnumerationFailure> {
    #[cfg(target_os = "windows")]
    let result =
        tokio::task::spawn_blocking(move || super::live::enumerate_remote_channels(&machine))
            .await
            .unwrap_or_else(|error| Err(format!("Task join error: {error}").into()));
    #[cfg(not(target_os = "windows"))]
    let result = super::live::enumerate_remote_channels(&machine);
    result.map_err(super::query_failure::ChannelQueryError::into_remote_enumeration_failure)
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
fn query_source_channel(
    remote_machine: Option<&str>,
    channel: &str,
    filter: &cmtraceopen_parser::event_query::EventQueryFilter,
    maps: &cmtraceopen_parser::eventmap::MapRegistry,
    providers: &std::sync::RwLock<super::provider_db::ProviderStore>,
    max_events: Option<u64>,
    is_cancelled: &AtomicBool,
    comparison_projection: Option<&ComparisonProjection>,
    on_progress: impl Fn(usize, Option<usize>),
    on_batch: impl FnMut(&mut QueryBatch) -> Result<(), String>,
) -> Result<(super::live::ChannelScan, ChannelEnabledState), super::query_failure::ChannelQueryError>
{
    if is_cancelled.load(Ordering::Relaxed) {
        return Ok((
            super::live::ChannelScan {
                records: Vec::new(),
                delivered: 0,
                gaps: Vec::new(),
                provider_gaps: Vec::new(),
                cancelled: true,
            },
            ChannelEnabledState::Unknown,
        ));
    }

    match remote_machine {
        Some(machine) => super::live::query_remote_channel_streamed(
            machine,
            channel,
            filter,
            maps,
            providers,
            max_events,
            is_cancelled,
            comparison_projection,
            on_progress,
            on_batch,
        ),
        None => super::live::query_channel_streamed(
            channel,
            filter,
            maps,
            providers,
            max_events,
            is_cancelled,
            comparison_projection,
            on_progress,
            on_batch,
        ),
    }
}
#[allow(clippy::too_many_arguments)]
async fn query_channels_impl(
    channels: Vec<String>,
    max_events: Option<u64>,
    filter: Option<cmtraceopen_parser::event_query::EventQueryFilter>,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
    remote_machine: Option<String>,
    request_id: String,
    comparison_projection: Option<ComparisonProjection>,
) -> Result<EvtxQueryResult, String> {
    validate_query_channels(&channels)?;
    validate_request_id(&request_id)?;

    #[cfg(target_os = "windows")]
    {
        let registry = state.event_maps.clone();
        let providers = state.provider_store.clone();
        let cancel = {
            let window = comparison_projection.as_ref().map(|_| webview.window());
            let owner = window.as_ref().map(|host| (host.label(), webview.label()));
            let mut registry = state
                .event_log_query_cancels
                .lock()
                .map_err(|_| "event log cancel registry lock was poisoned".to_string())?;
            acquire_query_worker(&mut registry, &request_id, owner)?
        };
        let app = webview.app_handle().clone();
        let cancels = state.event_log_query_cancels.clone();
        let cleanup_request_id = request_id.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            use rayon::prelude::*;

            let maps = registry
                .read()
                .map_err(|_| "map registry lock was poisoned".to_string())?;
            let query_filter = filter.unwrap_or_default();
            let source_type = remote_machine
                .as_ref()
                .map(|machine| super::models::ChannelSourceType::Remote {
                    machine: machine.clone(),
                })
                .unwrap_or(super::models::ChannelSourceType::Live);

            let per_channel: Vec<_> = channels
                .par_iter()
                .map(|channel| {
                    let app_ref = &app;
                    let batch_request_id = request_id.clone();
                    let ch_name = channel.clone();
                    let batch_channel = channel.clone();
                    let mut sequence = 0usize;
                    let outcome = query_source_channel(
                        remote_machine.as_deref(),
                        channel,
                        &query_filter,
                        &maps,
                        &providers,
                        max_events,
                        &cancel.flag,
                        comparison_projection.as_ref(),
                        |fetched, _| {
                            let _ = app_ref.emit(
                                "evtx-query-progress",
                                EvtxQueryProgress {
                                    request_id: batch_request_id.clone(),
                                    channel: ch_name.clone(),
                                    fetched,
                                },
                            );
                        },
                        |batch| {
                            if batch.counts.is_empty() && batch.records.is_empty() {
                                return Ok(());
                            }
                            let emitted = if !batch.counts.is_empty() {
                                app_ref.emit(
                                    "evtx-comparison-record-batch",
                                    EvtxRecordBatch {
                                        request_id: batch_request_id.clone(),
                                        channel: batch_channel.clone(),
                                        sequence,
                                        records: std::mem::take(&mut batch.counts),
                                    },
                                )
                            } else if let Some(projection) = &comparison_projection {
                                let records = std::mem::take(&mut batch.records);
                                app_ref.emit(
                                    "evtx-comparison-record-batch",
                                    EvtxRecordBatch {
                                        request_id: batch_request_id.clone(),
                                        channel: batch_channel.clone(),
                                        sequence,
                                        records: records.iter().map(|record| projection.record(record)).collect(),
                                    },
                                )
                            } else {
                                app_ref.emit(
                                    "evtx-record-batch",
                                    EvtxRecordBatch {
                                        request_id: batch_request_id.clone(),
                                        channel: batch_channel.clone(),
                                        sequence,
                                        records: std::mem::take(&mut batch.records),
                                    },
                                )
                            };
                            emitted.map_err(|error| {
                                format!(
                                    "event=evtx_batch_emit_failed channel=\"{batch_channel}\" \
                                     sequence={sequence} error=\"{error}\""
                                )
                            })?;
                            sequence += 1;
                            Ok(())
                        },
                    );
                    let sequence_count = sequence;
                    let total_records = outcome.as_ref().map_or(0, |(scan, _)| scan.delivered);
                    let terminal = EvtxRecordStreamComplete {
                        channel: batch_channel.clone(),
                        request_id: batch_request_id,
                        sequence_count,
                        total_records,
                    };
                    let terminal_emit = app_ref
                        .emit("evtx-record-stream-complete", &terminal)
                        .map_err(|error| {
                            let message = format!(
                                "event=evtx_stream_complete_emit_failed channel=\"{batch_channel}\" \
                                 error=\"{error}\""
                            );
                            (terminal, message)
                        });
                    (channel.clone(), outcome, terminal_emit)
                })
                .collect();

            let mut aggregation = QueryAggregation {
                remote: remote_machine.is_some(),
                ..QueryAggregation::default()
            };
            let mut channel_infos = Vec::new();
            let mut streamed = 0usize;

            for (channel, outcome, terminal_emit) in per_channel {
                let coverage_source = remote_machine
                    .as_deref()
                    .map(|machine| format!("{machine}/{channel}"))
                    .unwrap_or_else(|| channel.clone());
                let (delivered, enabled_state) =
                    aggregation.absorb_channel(&channel, &coverage_source, outcome, terminal_emit);
                streamed += delivered;
                channel_infos.push(EvtxChannelInfo {
                    name: channel,
                    event_count: delivered as u64,
                    source_type: source_type.clone(),
                    enabled_state,
                });
            }

            Ok(aggregation.finish(channel_infos, streamed as u64))
        })
        .await
        .map_err(|error| format!("Task join error: {error}"));
        if let Ok(mut registry) = cancels.lock() {
            release_query_cancel(&mut registry, &cleanup_request_id);
        }
        outcome?
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (
            channels,
            max_events,
            filter,
            webview,
            state,
            remote_machine,
            request_id,
            comparison_projection,
        );
        Err("Live event log queries are only available on Windows.".to_string())
    }
}

#[tauri::command]
pub async fn evtx_query_channels(
    channels: Vec<String>,
    max_events: Option<u64>,
    filter: Option<cmtraceopen_parser::event_query::EventQueryFilter>,
    request_id: String,
    comparison_projection: Option<ComparisonProjection>,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EvtxQueryResult, String> {
    query_channels_impl(
        channels,
        max_events,
        filter,
        webview,
        state,
        None,
        request_id,
        comparison_projection,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn evtx_query_remote_channels(
    machine: String,
    channels: Vec<String>,
    max_events: Option<u64>,
    filter: Option<cmtraceopen_parser::event_query::EventQueryFilter>,
    request_id: String,
    comparison_projection: Option<ComparisonProjection>,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EvtxQueryResult, String> {
    #[cfg(target_os = "windows")]
    let machine = super::live::normalize_remote_machine_name(&machine)?;
    query_channels_impl(
        channels,
        max_events,
        filter,
        webview,
        state,
        Some(machine),
        request_id,
        comparison_projection,
    )
    .await
}

/// Stop current and future channel reads in an active query group. An unknown or finished request
/// remains a no-op.
#[tauri::command]
pub fn evtx_cancel_channel_query(
    request_id: String,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    validate_request_id(&request_id)?;
    let window = webview.window();
    let registry = state
        .event_log_query_cancels
        .lock()
        .map_err(|_| "event log cancel registry lock was poisoned".to_string())?;
    cancel_registered_query(&registry, &request_id, window.label(), webview.label())
}

fn cancel_registered_query(
    registry: &HashMap<String, Arc<EventLogQueryCancel>>,
    request_id: &str,
    window: &str,
    webview: &str,
) -> Result<(), String> {
    if let Some(entry) = registry.get(request_id) {
        if entry.owner.is_some() && !query_owner_matches(entry, window, Some(webview)) {
            return Err("event log query belongs to another caller".to_string());
        }
        entry.flag.store(true, Ordering::Relaxed);
    }
    Ok(())
}

/// Keep a cancellation flag for a group before dispatching its first channel query.
#[tauri::command]
pub fn evtx_register_channel_query(
    request_id: String,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    set_query_registration(&state, &webview, request_id, true)
}

/// Release the caller's registration. In-flight queries keep the flag until they settle.
#[tauri::command]
pub fn evtx_release_channel_query(
    request_id: String,
    webview: tauri::Webview,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    set_query_registration(&state, &webview, request_id, false)
}

fn set_query_registration(
    state: &AppState,
    webview: &tauri::Webview,
    request_id: String,
    registered: bool,
) -> Result<(), String> {
    validate_request_id(&request_id)?;
    let window = webview.window();
    let mut registry = state
        .event_log_query_cancels
        .lock()
        .map_err(|_| "event log cancel registry lock was poisoned".to_string())?;
    if registry
        .get(&request_id)
        .is_some_and(|entry| !query_owner_matches(entry, window.label(), Some(webview.label())))
    {
        return Err("event log query belongs to another caller".to_string());
    }
    if registered {
        register_owned_query(&mut registry, &request_id, window.label(), webview.label());
    } else {
        release_query_registration(&mut registry, &request_id);
    }
    Ok(())
}

fn query_owner_matches(entry: &EventLogQueryCancel, window: &str, webview: Option<&str>) -> bool {
    entry
        .owner
        .as_ref()
        .is_some_and(|(host, view)| host == window && webview.is_none_or(|label| label == view))
}

fn register_owned_query(
    registry: &mut HashMap<String, Arc<EventLogQueryCancel>>,
    request_id: &str,
    window: &str,
    webview: &str,
) {
    registry.entry(request_id.to_owned()).or_insert_with(|| {
        Arc::new(EventLogQueryCancel {
            owner: Some((window.to_owned(), webview.to_owned())),
            registered: std::sync::atomic::AtomicBool::new(true),
            ..Default::default()
        })
    });
}

fn release_query_registration(
    registry: &mut HashMap<String, Arc<EventLogQueryCancel>>,
    request_id: &str,
) {
    if let Some(entry) = registry.get(request_id) {
        entry.registered.store(false, Ordering::Relaxed);
        if entry.in_flight.load(Ordering::Relaxed) == 0 {
            registry.remove(request_id);
        }
    }
}

pub(crate) fn retire_query_owner(state: &AppState, window: &str, webview: Option<&str>) {
    match state.event_log_query_cancels.lock() {
        Ok(mut registry) => retire_registered_queries(&mut registry, window, webview),
        Err(_) => log::error!("event log cancel registry lock was poisoned during teardown"),
    }
}

fn retire_registered_queries(
    registry: &mut HashMap<String, Arc<EventLogQueryCancel>>,
    window: &str,
    webview: Option<&str>,
) {
    registry.retain(|_, entry| {
        if !entry.registered.load(Ordering::Relaxed) || !query_owner_matches(entry, window, webview)
        {
            return true;
        }
        entry.flag.store(true, Ordering::Relaxed);
        entry.registered.store(false, Ordering::Relaxed);
        entry.in_flight.load(Ordering::Relaxed) != 0
    });
}

/// Check and acquire under the same registry lock so teardown cannot race a delayed worker.
#[cfg(any(target_os = "windows", test))]
fn acquire_query_worker(
    registry: &mut HashMap<String, Arc<EventLogQueryCancel>>,
    request_id: &str,
    comparison_owner: Option<(&str, &str)>,
) -> Result<Arc<EventLogQueryCancel>, String> {
    if let Some((window, webview)) = comparison_owner {
        let registered = registry.get(request_id).is_some_and(|entry| {
            entry.registered.load(Ordering::Relaxed)
                && query_owner_matches(entry, window, Some(webview))
        });
        if !registered {
            return Err("event log comparison is not registered for this webview".to_string());
        }
    } else if registry
        .get(request_id)
        .is_some_and(|entry| entry.owner.is_some())
    {
        return Err("event log query belongs to a comparison".to_string());
    }
    Ok(acquire_query_cancel(registry, request_id))
}

/// Joins or starts the shared cancel entry for `request_id`.
///
/// The frontend issues one query invoke per channel under a shared request id, so later invokes
/// must take the existing entry rather than replace it: a replace would swap the flag out from
/// under an in-flight read.
#[cfg(any(target_os = "windows", test))]
fn acquire_query_cancel(
    registry: &mut HashMap<String, Arc<EventLogQueryCancel>>,
    request_id: &str,
) -> Arc<EventLogQueryCancel> {
    match registry.get(request_id) {
        Some(existing) => {
            existing.in_flight.fetch_add(1, Ordering::Relaxed);
            existing.clone()
        }
        None => {
            let entry = Arc::new(EventLogQueryCancel::default());
            entry.in_flight.store(1, Ordering::Relaxed);
            registry.insert(request_id.to_string(), entry.clone());
            entry
        }
    }
}

/// Release one read. A registered group can still dispatch later channels.
#[cfg(any(target_os = "windows", test))]
fn release_query_cancel(
    registry: &mut HashMap<String, Arc<EventLogQueryCancel>>,
    request_id: &str,
) -> bool {
    let Some(entry) = registry.get(request_id) else {
        return true;
    };
    // fetch_sub returns the previous count: 1 means this settle was the last.
    if entry.in_flight.fetch_sub(1, Ordering::Relaxed) == 1
        && !entry.registered.load(Ordering::Relaxed)
    {
        registry.remove(request_id);
        true
    } else {
        false
    }
}

/// Start a live tail for one channel. Windows prefers EvtSubscribe and reports polling only when
/// the service does not expose subscription support.
#[tauri::command]
pub async fn evtx_start_tail(
    channel: String,
    request_id: String,
    filter: Option<cmtraceopen_parser::event_query::EventQueryFilter>,
    remote_machine: Option<String>,
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<EvtxTailStatus, String> {
    validate_request_id(&request_id)?;

    #[cfg(target_os = "windows")]
    {
        let remote_machine = remote_machine
            .as_deref()
            .map(super::live::normalize_remote_machine_name)
            .transpose()?;
        let maps = state.event_maps.clone();
        let providers = state.provider_store.clone();
        let query_filter = filter.unwrap_or_default();
        tokio::task::spawn_blocking(move || {
            super::live::start_channel_tail(
                app,
                request_id,
                channel,
                query_filter,
                maps,
                providers,
                remote_machine,
            )
        })
        .await
        .map_err(|error| format!("Task join error: {error}"))?
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (filter, remote_machine, app, state);
        Ok(EvtxTailStatus {
            coverage_gaps: vec![EvtxCoverageGap::new(
                &channel,
                EvtxCoverageGapKind::Unsupported,
                "Live event log tails are only available on Windows.",
            )],
            request_id,
            channel,
            mode: EvtxLiveMode::Unsupported,
            active: false,
            next_sequence: 0,
        })
    }
}

/// Stop a live tail and release any subscription or polling worker.
#[tauri::command]
pub async fn evtx_stop_tail(request_id: String, channel: String) -> Result<EvtxTailStatus, String> {
    validate_request_id(&request_id)?;

    #[cfg(target_os = "windows")]
    {
        let request_for_task = request_id.clone();
        let channel_for_task = channel.clone();
        tokio::task::spawn_blocking(move || {
            super::live::stop_channel_tail(&request_for_task, &channel_for_task)
        })
        .await
        .map_err(|error| format!("Task join error: {error}"))?
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(EvtxTailStatus {
            coverage_gaps: vec![EvtxCoverageGap::new(
                &channel,
                EvtxCoverageGapKind::Unsupported,
                "Live event log tails are only available on Windows.",
            )],
            request_id,
            channel,
            mode: EvtxLiveMode::Unsupported,
            active: false,
            next_sequence: 0,
        })
    }
}

/// Clear one live channel after an explicit frontend confirmation. The backend repeats the
/// confirmation guard and requires the existing process to be elevated before EvtClearLog.
#[tauri::command]
pub async fn evtx_clear_channel(
    channel: String,
    confirmed: bool,
    remote_machine: Option<String>,
) -> Result<EvtxClearResult, String> {
    if !confirmed {
        return Ok(EvtxClearResult {
            channel,
            result: EvtxClearStatus::Cancelled,
        });
    }
    #[cfg(target_os = "windows")]
    {
        let remote_machine = remote_machine
            .as_deref()
            .map(super::live::normalize_remote_machine_name)
            .transpose()?;
        let result = tokio::task::spawn_blocking(move || {
            super::live::clear_channel(&channel, confirmed, remote_machine.as_deref())
        })
        .await
        .map_err(|error| format!("Task join error: {error}"))?;
        Ok(result)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = remote_machine;
        Ok(EvtxClearResult {
            channel,
            result: EvtxClearStatus::Unsupported {
                detail: "Clearing event channels is only available on Windows.".to_string(),
            },
        })
    }
}

/// Loads EvtxECmd `.map` files from `directory` into the application's registry.
///
/// Returns what loaded, what was superseded, and what failed, so an operator can see why an event
/// type is not being mapped rather than being left guessing.
#[tauri::command]
pub async fn evtx_load_event_maps(
    directory: String,
    state: tauri::State<'_, AppState>,
) -> Result<super::maps::MapLoadOutcome, String> {
    let path = std::path::PathBuf::from(&directory);
    let maps = state.event_maps.clone();
    tokio::task::spawn_blocking(move || {
        // Read from disk first, then swap. Holding the write lock across the read would block
        // every in-flight parse for as long as the directory takes to load.
        let (registry, outcome) = super::maps::load_maps_from_dir(&path)?;
        *maps
            .write()
            .map_err(|_| "map registry lock was poisoned".to_string())? = registry;
        Ok(outcome)
    })
    .await
    .map_err(|error| format!("map load task failed: {error}"))?
}

/// Number of maps currently in effect.
#[tauri::command]
pub async fn evtx_loaded_map_count(state: tauri::State<'_, AppState>) -> Result<u64, String> {
    Ok(state
        .event_maps
        .read()
        .map_err(|_| "map registry lock was poisoned".to_string())?
        .len() as u64)
}

/// Registers every provider database in `directory` for description rendering.
///
/// Returns a summary per database so an operator can see what coverage was actually gained rather
/// than assuming a directory full of files worked.
#[tauri::command]
pub async fn evtx_load_provider_databases(
    directory: String,
    state: tauri::State<'_, AppState>,
) -> Result<super::provider_db::ProviderDbLoadOutcome, String> {
    let path = std::path::PathBuf::from(&directory);
    let providers = state.provider_store.clone();
    tokio::task::spawn_blocking(
        move || -> Result<super::provider_db::ProviderDbLoadOutcome, String> {
            // Scanned into a fresh store first, then swapped, so the write lock is held for the
            // assignment rather than for the whole directory walk. Any parse in flight would
            // otherwise block on its read guard for as long as opening every database takes. Same
            // rule the map registry follows above.
            let mut loaded = super::provider_db::ProviderStore::default();
            let info = loaded.load_directory(&path)?;
            *providers
                .write()
                .map_err(|_| "provider store lock was poisoned".to_string())? = loaded;
            Ok(info)
        },
    )
    .await
    .map_err(|error| format!("provider database load task failed: {error}"))?
}

/// Provider databases currently registered.
#[tauri::command]
pub async fn evtx_provider_databases(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<super::provider_db::ProviderDbInfo>, String> {
    Ok(state
        .provider_store
        .read()
        .map_err(|_| "provider store lock was poisoned".to_string())?
        .registered())
}

/// Imports one provider database into the active renderer registry.
#[tauri::command]
pub async fn evtx_import_provider_database(
    path: String,
    state: tauri::State<'_, AppState>,
) -> Result<super::provider_db::ProviderDbLoadOutcome, String> {
    let path = std::path::PathBuf::from(path);
    let providers = state.provider_store.clone();
    tokio::task::spawn_blocking(move || {
        let mut loaded = super::provider_db::ProviderStore::default();
        let outcome = loaded.load_database(&path)?;
        *providers
            .write()
            .map_err(|_| "provider store lock was poisoned".to_string())? = loaded;
        Ok(outcome)
    })
    .await
    .map_err(|error| format!("provider database import task failed: {error}"))?
}

/// Exports a provider database without reconstructing or dropping canonical ProviderDetails
/// columns.
#[tauri::command]
pub async fn evtx_export_provider_database(
    source: String,
    destination: String,
) -> Result<super::provider_db::ProviderDbInfo, String> {
    let source = std::path::PathBuf::from(source);
    let destination = std::path::PathBuf::from(destination);
    tokio::task::spawn_blocking(move || {
        super::provider_db::export_provider_database(&source, &destination)
    })
    .await
    .map_err(|error| format!("provider database export task failed: {error}"))?
}

/// Loads a curated provider database bundled with the application.
///
/// When no real Windows capture has been checked in, the command reports that prerequisite instead
/// of fabricating a small database and making packaged coverage look complete.
#[tauri::command]
pub async fn evtx_load_packaged_provider_databases(
    app: AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<super::provider_db::ProviderDbLoadOutcome, String> {
    let resource_dir = app
        .path()
        .resource_dir()
        .map_err(|error| format!("cannot locate packaged resources: {error}"))?;
    let directory = super::provider_db::packaged_provider_directory(&resource_dir)?;
    let providers = state.provider_store.clone();
    tokio::task::spawn_blocking(move || {
        let mut loaded = super::provider_db::ProviderStore::default();
        let outcome = loaded.load_directory(&directory)?;
        *providers
            .write()
            .map_err(|_| "provider store lock was poisoned".to_string())? = loaded;
        Ok(outcome)
    })
    .await
    .map_err(|error| format!("packaged provider database load task failed: {error}"))?
}

/// Calls the provider-capture seam. The Windows traversal itself lives in the provider-capture
/// lane; this command stays a real IPC entry point in every build.
#[tauri::command]
pub async fn evtx_capture_provider_databases(
    db_path: String,
    _state: tauri::State<'_, AppState>,
) -> Result<(), super::capture::CaptureError> {
    let path = std::path::PathBuf::from(db_path);
    tokio::task::spawn_blocking(move || super::capture::capture_providers_to_db(&path))
        .await
        .map_err(|error| super::capture::CaptureError {
            kind: super::capture::CaptureErrorKind::Traversal,
            message: format!("provider capture task failed: {error}"),
            failures: Vec::new(),
        })?
}
const MAX_DIAGNOSIS_RAW_XML_BYTES: usize = 256 * 1024;
const MAX_DIAGNOSIS_STRING_BYTES: usize = 256 * 1024;
const MAX_DIAGNOSIS_EVENT_DATA_FIELDS: usize = 4_096;
const MAX_DIAGNOSIS_EVENT_DATA_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIAGNOSIS_NESTED_ITEMS: usize = 4_096;
const MAX_DIAGNOSIS_TOTAL_INPUT_BYTES: usize = 64 * 1024 * 1024;

fn bounded_diagnosis_string(
    value: &str,
    label: &str,
    max_bytes: usize,
    total_bytes: &mut usize,
) -> Result<(), String> {
    if value.len() > max_bytes {
        return Err(format!(
            "{label} exceeds the {max_bytes}-byte diagnosis limit"
        ));
    }
    *total_bytes = total_bytes.saturating_add(value.len());
    if *total_bytes > MAX_DIAGNOSIS_TOTAL_INPUT_BYTES {
        return Err(format!(
            "diagnosis input exceeds the {MAX_DIAGNOSIS_TOTAL_INPUT_BYTES}-byte limit"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) enum DiagnosisRecordIdentity {
    Valid { id: u64, text: Option<String> },
    Malformed { detail: String },
}

pub(crate) fn diagnosis_record_identity(
    record: &super::models::EvtxRecord,
) -> DiagnosisRecordIdentity {
    match record.event_record_id_text.as_deref() {
        Some(value) if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) => {
            DiagnosisRecordIdentity::Malformed {
                detail: "EventRecordID text must be a non-empty decimal value".to_string(),
            }
        }
        Some(value) => match value.parse::<u64>() {
            Ok(parsed)
                if record.event_record_id <= MAX_SAFE_EVENT_RECORD_ID
                    && parsed != record.event_record_id =>
            {
                DiagnosisRecordIdentity::Malformed {
                    detail: "EventRecordID text conflicts with the numeric identity".to_string(),
                }
            }
            Ok(parsed) => DiagnosisRecordIdentity::Valid {
                id: parsed,
                text: Some(value.to_string()),
            },
            Err(_) => DiagnosisRecordIdentity::Malformed {
                detail: "EventRecordID text is outside the u64 range".to_string(),
            },
        },
        None if record.event_record_id > MAX_SAFE_EVENT_RECORD_ID => {
            DiagnosisRecordIdentity::Malformed {
                detail:
                    "EventRecordID exceeds JavaScript safe integer precision without exact text"
                        .to_string(),
            }
        }
        None => DiagnosisRecordIdentity::Valid {
            id: record.event_record_id,
            text: None,
        },
    }
}

pub(crate) fn diagnosis_identity_finding(
    detail: String,
) -> cmtraceopen_parser::diagnosis::DiagnosisFinding {
    cmtraceopen_parser::diagnosis::finding_for_coverage(
        "event-record-identity",
        cmtraceopen_parser::diagnosis::CoverageState::Malformed,
        detail,
    )
}

pub(crate) fn validate_diagnosis_record(
    record: &super::models::EvtxRecord,
    total_bytes: &mut usize,
) -> Result<DiagnosisRecordIdentity, String> {
    if let Some(value) = record.event_record_id_text.as_deref() {
        bounded_diagnosis_string(value, "EventRecordID text", 32, total_bytes)?;
    }
    let identity = diagnosis_record_identity(record);
    for (label, value) in [
        ("timestamp", record.timestamp.as_str()),
        ("provider", record.provider.as_str()),
        ("channel", record.channel.as_str()),
        ("computer", record.computer.as_str()),
        ("message", record.message.as_str()),
        ("sourceLabel", record.source_label.as_str()),
        (
            "activityId",
            record.activity_id.as_deref().unwrap_or_default(),
        ),
        (
            "relatedActivityId",
            record.related_activity_id.as_deref().unwrap_or_default(),
        ),
        (
            "sessionId",
            record.session_id.as_deref().unwrap_or_default(),
        ),
        ("deviceId", record.device_id.as_deref().unwrap_or_default()),
        ("userId", record.user_id.as_deref().unwrap_or_default()),
        (
            "processStartTime",
            record.process_start_time.as_deref().unwrap_or_default(),
        ),
        ("userSid", record.user_sid.as_deref().unwrap_or_default()),
        ("keywords", record.keywords.as_deref().unwrap_or_default()),
    ] {
        bounded_diagnosis_string(value, label, MAX_DIAGNOSIS_STRING_BYTES, total_bytes)?;
    }
    bounded_diagnosis_string(
        &record.raw_xml,
        "rawXml",
        MAX_DIAGNOSIS_RAW_XML_BYTES,
        total_bytes,
    )?;
    let insertions = record.insertion_strings.as_deref().unwrap_or_default();
    if record.event_data.len().saturating_add(insertions.len()) > MAX_DIAGNOSIS_EVENT_DATA_FIELDS {
        return Err(format!(
            "eventData and insertionStrings exceed the {MAX_DIAGNOSIS_EVENT_DATA_FIELDS}-field diagnosis limit"
        ));
    }
    let mut event_data_bytes = 0usize;
    for field in &record.event_data {
        bounded_diagnosis_string(
            &field.name,
            "eventData field name",
            MAX_DIAGNOSIS_STRING_BYTES,
            &mut event_data_bytes,
        )?;
        bounded_diagnosis_string(
            &field.value,
            "eventData field value",
            MAX_DIAGNOSIS_STRING_BYTES,
            &mut event_data_bytes,
        )?;
    }
    for value in insertions {
        bounded_diagnosis_string(
            value,
            "insertionStrings value",
            MAX_DIAGNOSIS_STRING_BYTES,
            &mut event_data_bytes,
        )?;
    }
    if event_data_bytes > MAX_DIAGNOSIS_EVENT_DATA_BYTES {
        return Err(format!(
            "eventData and insertionStrings exceed the {MAX_DIAGNOSIS_EVENT_DATA_BYTES}-byte diagnosis limit"
        ));
    }
    *total_bytes = total_bytes.saturating_add(event_data_bytes);
    if *total_bytes > MAX_DIAGNOSIS_TOTAL_INPUT_BYTES {
        return Err(format!(
            "diagnosis input exceeds the {MAX_DIAGNOSIS_TOTAL_INPUT_BYTES}-byte limit"
        ));
    }
    if record.mapped.len() > MAX_DIAGNOSIS_NESTED_ITEMS {
        return Err(format!(
            "mapped columns exceed the {MAX_DIAGNOSIS_NESTED_ITEMS}-item diagnosis limit"
        ));
    }
    for mapped in &record.mapped {
        bounded_diagnosis_string(
            &mapped.property,
            "mapped property",
            MAX_DIAGNOSIS_STRING_BYTES,
            total_bytes,
        )?;
        bounded_diagnosis_string(
            &mapped.text,
            "mapped text",
            MAX_DIAGNOSIS_STRING_BYTES,
            total_bytes,
        )?;
    }
    Ok(identity)
}
pub(crate) fn validate_diagnosis_log_entry(
    entry: &cmtraceopen_parser::models::log_entry::LogEntry,
    total_bytes: &mut usize,
) -> Result<(), String> {
    if entry.id > MAX_SAFE_EVENT_RECORD_ID {
        return Err(
            "log entry ID exceeds JavaScript safe integer precision without exact text".to_string(),
        );
    }
    for (label, value) in [
        ("log message", entry.message.as_str()),
        ("log filePath", entry.file_path.as_str()),
        (
            "log component",
            entry.component.as_deref().unwrap_or_default(),
        ),
        (
            "log timestampDisplay",
            entry.timestamp_display.as_deref().unwrap_or_default(),
        ),
        (
            "log threadDisplay",
            entry.thread_display.as_deref().unwrap_or_default(),
        ),
        (
            "log sourceFile",
            entry.source_file.as_deref().unwrap_or_default(),
        ),
        (
            "log ipAddress",
            entry.ip_address.as_deref().unwrap_or_default(),
        ),
        (
            "log hostName",
            entry.host_name.as_deref().unwrap_or_default(),
        ),
        (
            "log macAddress",
            entry.mac_address.as_deref().unwrap_or_default(),
        ),
        (
            "log resultCode",
            entry.result_code.as_deref().unwrap_or_default(),
        ),
        ("log gleCode", entry.gle_code.as_deref().unwrap_or_default()),
        (
            "log setupPhase",
            entry.setup_phase.as_deref().unwrap_or_default(),
        ),
        (
            "log operationName",
            entry.operation_name.as_deref().unwrap_or_default(),
        ),
        (
            "log httpMethod",
            entry.http_method.as_deref().unwrap_or_default(),
        ),
        ("log uriStem", entry.uri_stem.as_deref().unwrap_or_default()),
        (
            "log uriQuery",
            entry.uri_query.as_deref().unwrap_or_default(),
        ),
        (
            "log clientIp",
            entry.client_ip.as_deref().unwrap_or_default(),
        ),
        (
            "log serverIp",
            entry.server_ip.as_deref().unwrap_or_default(),
        ),
        (
            "log userAgent",
            entry.user_agent.as_deref().unwrap_or_default(),
        ),
        (
            "log username",
            entry.username.as_deref().unwrap_or_default(),
        ),
        (
            "log queryName",
            entry.query_name.as_deref().unwrap_or_default(),
        ),
        (
            "log queryType",
            entry.query_type.as_deref().unwrap_or_default(),
        ),
        (
            "log responseCode",
            entry.response_code.as_deref().unwrap_or_default(),
        ),
        (
            "log dnsDirection",
            entry.dns_direction.as_deref().unwrap_or_default(),
        ),
        (
            "log dnsProtocol",
            entry.dns_protocol.as_deref().unwrap_or_default(),
        ),
        (
            "log sourceIp",
            entry.source_ip.as_deref().unwrap_or_default(),
        ),
        (
            "log dnsFlags",
            entry.dns_flags.as_deref().unwrap_or_default(),
        ),
        (
            "log zoneName",
            entry.zone_name.as_deref().unwrap_or_default(),
        ),
        (
            "log sectionName",
            entry.section_name.as_deref().unwrap_or_default(),
        ),
        (
            "log sectionColor",
            entry.section_color.as_deref().unwrap_or_default(),
        ),
        (
            "log iteration",
            entry.iteration.as_deref().unwrap_or_default(),
        ),
    ] {
        bounded_diagnosis_string(value, label, MAX_DIAGNOSIS_STRING_BYTES, total_bytes)?;
    }
    if entry.error_code_spans.len() > MAX_DIAGNOSIS_NESTED_ITEMS {
        return Err(format!(
            "log errorCodeSpans exceed the {MAX_DIAGNOSIS_NESTED_ITEMS}-item diagnosis limit"
        ));
    }
    for span in &entry.error_code_spans {
        for (label, value) in [
            ("log error code hex", &span.code_hex),
            ("log error code decimal", &span.code_decimal),
            ("log error description", &span.description),
            ("log error category", &span.category),
        ] {
            bounded_diagnosis_string(value, label, MAX_DIAGNOSIS_STRING_BYTES, total_bytes)?;
        }
    }
    if let Some(tags) = &entry.tags {
        if tags.len() > MAX_DIAGNOSIS_NESTED_ITEMS {
            return Err(format!(
                "log tags exceed the {MAX_DIAGNOSIS_NESTED_ITEMS}-item diagnosis limit"
            ));
        }
        for tag in tags {
            bounded_diagnosis_string(tag, "log tag", MAX_DIAGNOSIS_STRING_BYTES, total_bytes)?;
        }
    }
    Ok(())
}

fn remote_coverage_suffix<'a>(source: &'a str, machine: &str) -> Option<&'a str> {
    // The qualifier comes from the normalized remote route. Local channels and archive paths
    // also contain slashes, so only an explicit, matching qualifier authorizes masking.
    if machine.is_empty()
        || machine.trim() != machine
        || machine.contains(['/', '\\'])
        || machine.chars().any(char::is_control)
    {
        return None;
    }
    let suffix = source.strip_prefix(machine)?;
    if suffix.is_empty()
        || suffix
            .strip_prefix('/')
            .is_some_and(|channel| !channel.trim().is_empty())
    {
        Some(suffix)
    } else {
        None
    }
}

pub(crate) fn validate_diagnosis_coverage_gaps(
    coverage_gaps: &[EvtxCoverageGap],
) -> Result<(), String> {
    if coverage_gaps.len() > MAX_DIAGNOSIS_NESTED_ITEMS {
        return Err(format!(
            "diagnosis coverage gaps exceed the {MAX_DIAGNOSIS_NESTED_ITEMS}-item limit"
        ));
    }
    let mut total_bytes = 0usize;
    for gap in coverage_gaps {
        let exact_event_record_id = if let Some(value) = gap.event_record_id_text.as_deref() {
            bounded_diagnosis_string(value, "coverage event ID text", 20, &mut total_bytes)?;
            let parsed = value.parse::<u64>().map_err(|_| {
                "coverage event ID text must be a canonical unsigned decimal value".to_string()
            })?;
            if parsed.to_string() != value {
                return Err(
                    "coverage event ID text must be a canonical unsigned decimal value".to_string(),
                );
            }
            if gap
                .event_record_id
                .is_some_and(|numeric| numeric <= MAX_SAFE_EVENT_RECORD_ID && numeric != parsed)
            {
                return Err(
                    "coverage event ID text conflicts with the numeric identity".to_string()
                );
            }
            Some(parsed)
        } else {
            None
        };
        if exact_event_record_id.is_none()
            && gap
                .event_record_id
                .is_some_and(|value| value > MAX_SAFE_EVENT_RECORD_ID)
        {
            return Err(
                "coverage event ID exceeds JavaScript safe integer precision without exact text"
                    .to_string(),
            );
        }
        if gap.source.trim().is_empty() {
            return Err("coverage source must not be empty".to_string());
        }
        if gap.reason.trim().is_empty() {
            return Err("coverage reason must not be empty".to_string());
        }
        if gap.kind == EvtxCoverageGapKind::TailPollingFallback {
            return Err(
                "successful live tail polling fallback is not a diagnosis coverage gap".to_string(),
            );
        }
        if gap.kind == EvtxCoverageGapKind::TailDiagnosticsCoalesced {
            if gap.tail_diagnostics_count().is_none()
                || gap.chunk_id.is_some()
                || gap.event_record_id.is_some()
                || gap.event_record_id_text.is_some()
                || gap.provider_message.is_some()
                || gap.unread_channel.is_some()
                || gap.tail_sequence.is_some()
                || gap.tail_last_sequence.is_some()
            {
                return Err("live tail coverage summary must carry only a positive omission count for its source".to_string());
            }
        } else if gap.coalesced_count.is_some() {
            return Err("only live tail coverage summaries may carry omission counts".to_string());
        }
        let is_delivery = matches!(
            gap.kind,
            EvtxCoverageGapKind::TailDelivery | EvtxCoverageGapKind::TailReceiptMissing
        );
        if gap.tail_watch_generation.is_some_and(|generation| {
            !is_delivery || generation == 0 || generation > MAX_SAFE_EVENT_RECORD_ID
        }) {
            return Err("invalid live tail coverage watch generation".to_string());
        }
        if gap
            .tail_sequence
            .is_some_and(|sequence| !is_delivery || sequence > MAX_SAFE_EVENT_RECORD_ID)
            || gap.tail_last_sequence.is_some_and(|last| {
                last > MAX_SAFE_EVENT_RECORD_ID
                    || gap.tail_sequence.is_none_or(|first| last <= first)
            })
            || gap.tail_excluded_records.is_some_and(|count| {
                gap.kind != EvtxCoverageGapKind::TailDelivery
                    || gap.tail_sequence.is_none()
                    || gap.tail_last_sequence.is_some()
                    || gap.tail_watch_generation.is_none()
                    || count == 0
                    || count > MAX_SAFE_EVENT_RECORD_ID
            })
            || (gap.kind == EvtxCoverageGapKind::TailReceiptMissing && gap.tail_sequence.is_none())
        {
            return Err("invalid live tail coverage sequence".to_string());
        }
        bounded_diagnosis_string(
            &gap.source,
            "coverage source",
            MAX_DIAGNOSIS_STRING_BYTES,
            &mut total_bytes,
        )?;
        bounded_diagnosis_string(
            &gap.reason,
            "coverage reason",
            MAX_DIAGNOSIS_STRING_BYTES,
            &mut total_bytes,
        )?;
        if let Some(machine) = gap.remote_machine.as_deref() {
            bounded_diagnosis_string(
                machine,
                "coverage remote machine",
                MAX_DIAGNOSIS_STRING_BYTES,
                &mut total_bytes,
            )?;
            if remote_coverage_suffix(&gap.source, machine).is_none() {
                return Err("coverage remote machine must qualify the live source".to_string());
            }
        }
        if let Some(unread_channel) = gap.unread_channel.as_deref() {
            bounded_diagnosis_string(
                unread_channel,
                "coverage unread channel",
                MAX_DIAGNOSIS_STRING_BYTES,
                &mut total_bytes,
            )?;
        }
        if let Some(coalesced_count) = gap.coalesced_count.as_deref() {
            bounded_diagnosis_string(
                coalesced_count,
                "coverage coalesced count",
                MAX_DIAGNOSIS_STRING_BYTES,
                &mut total_bytes,
            )?;
        }
        if let Some(provider_message) = gap.provider_message.as_deref() {
            bounded_diagnosis_string(
                &provider_message.provider,
                "coverage provider",
                MAX_DIAGNOSIS_STRING_BYTES,
                &mut total_bytes,
            )?;
        }
    }
    Ok(())
}

/// Normalized diagnosis input extracted from one validated native event record.
pub(crate) struct DiagnosisEventInput {
    pub(crate) entry: cmtraceopen_parser::intune::apps::windows::ime::models::EventLogEntry,
    pub(crate) event_data: Vec<String>,
    pub(crate) raw_xml: String,
    pub(crate) record_id_text: Option<String>,
}

/// Consumes one validated native event record into parser-owned incremental diagnosis input.
pub(crate) fn diagnosis_event_input(
    record: super::models::EvtxRecord,
    identity: &DiagnosisRecordIdentity,
) -> Result<DiagnosisEventInput, Box<cmtraceopen_parser::diagnosis::DiagnosisFinding>> {
    let (event_record_id, event_record_id_text) = match identity {
        DiagnosisRecordIdentity::Valid { id, text } => (*id, text.clone()),
        DiagnosisRecordIdentity::Malformed { detail } => {
            return Err(Box::new(diagnosis_identity_finding(detail.clone())));
        }
    };
    let severity = match record.level {
        super::models::EvtxLevel::Critical => {
            cmtraceopen_parser::intune::apps::windows::ime::models::EventLogSeverity::Critical
        }
        super::models::EvtxLevel::Error => {
            cmtraceopen_parser::intune::apps::windows::ime::models::EventLogSeverity::Error
        }
        super::models::EvtxLevel::Warning => {
            cmtraceopen_parser::intune::apps::windows::ime::models::EventLogSeverity::Warning
        }
        super::models::EvtxLevel::Information => {
            cmtraceopen_parser::intune::apps::windows::ime::models::EventLogSeverity::Information
        }
        super::models::EvtxLevel::Verbose => {
            cmtraceopen_parser::intune::apps::windows::ime::models::EventLogSeverity::Verbose
        }
    };
    let channel =
        cmtraceopen_parser::intune::apps::windows::ime::models::EventLogChannel::from_channel_string(&record.channel);
    let entry = cmtraceopen_parser::intune::apps::windows::ime::models::EventLogEntry {
        id: event_record_id,
        channel,
        channel_display: record.channel,
        provider: record.provider,
        event_id: record.event_id,
        severity,
        timestamp: record.timestamp,
        computer: Some(record.computer),
        message: record.message,
        correlation_activity_id: record.activity_id,
        source_file: record.source_label,
    };
    let relevant = !matches!(
        cmtraceopen_parser::diagnosis::event_family(&entry),
        cmtraceopen_parser::diagnosis::EventFamily::Other
    );
    let event_data = if relevant {
        record
            .event_data
            .into_iter()
            .map(|field| format!("{}={}", field.name, field.value))
            .collect()
    } else {
        Vec::new()
    };
    let raw_xml = if relevant {
        record.raw_xml
    } else {
        String::new()
    };
    Ok(DiagnosisEventInput {
        entry,
        event_data,
        raw_xml,
        record_id_text: event_record_id_text,
    })
}

fn redact_remote_coverage_reason(reason: String, machine: &str, token: &str) -> String {
    use cmtraceopen_parser::diagnosis::{
        may_label_sensitive_event_field, redact_event_message, remote_refusal_code_range,
    };

    let is_name_character =
        |character: char| character.is_alphanumeric() || matches!(character, '-' | '_');
    let host = super::live::remote_host_key(machine);
    let mut reason = reason;
    // Only field-name collisions need credential masking before the alias pass.
    // Otherwise a generic identity rule can split a whole remote alias.
    if may_label_sensitive_event_field(host) {
        let body = reason
            .strip_prefix("live tail unavailable (")
            .unwrap_or(&reason)
            .strip_prefix("cannot open remote session to ")
            .and_then(|text| text.split_once(": "))
            .filter(|(endpoint, _)| {
                super::live::remote_host_key(endpoint).eq_ignore_ascii_case(host)
            })
            .map_or(reason.as_str(), |(_, detail)| detail);
        let start = reason.len() - body.len();
        let end = remote_refusal_code_range(&reason)
            .and_then(|slot| reason[..slot.start].strip_suffix(", error "))
            .filter(|prefix| prefix.len() >= start)
            .map_or(reason.len(), str::len);
        let masked = redact_event_message(&reason[start..end]);
        reason.replace_range(start..end, &masked);
    }
    let machine = host.to_ascii_lowercase();
    let matching_reason = reason.to_ascii_lowercase();
    let refusal_code = remote_refusal_code_range(&reason);
    let mut redacted = String::new();
    let mut copied_until = 0;
    for (start, matched) in matching_reason.match_indices(machine.as_str()) {
        let end = start + matched.len();
        let follows_name = reason[..start]
            .chars()
            .next_back()
            .is_some_and(|character| is_name_character(character) || character == '.');
        let tail = &reason[end..];
        let precedes_name = tail
            .strip_prefix('.')
            .unwrap_or(tail)
            .chars()
            .next()
            .is_some_and(is_name_character);
        if follows_name || precedes_name {
            continue;
        }
        // A numeric host may match the refusal code as well as the endpoint.
        if refusal_code == Some(start..end) {
            continue;
        }
        redacted.push_str(&reason[copied_until..start]);
        redacted.push_str(token);
        copied_until = end;
    }
    if copied_until == 0 {
        return reason;
    }
    redacted.push_str(&reason[copied_until..]);
    redacted
}

pub(crate) fn diagnosis_finding_for_gap(
    gap: EvtxCoverageGap,
) -> cmtraceopen_parser::diagnosis::DiagnosisFinding {
    let event_record_id = gap
        .event_record_id_text
        .clone()
        .or_else(|| gap.event_record_id.map(|value| value.to_string()));
    let loss = match gap.kind {
        EvtxCoverageGapKind::TailReceiptMissing => Some("received"),
        EvtxCoverageGapKind::TailDelivery => Some("delivered"),
        _ => None,
    };
    let generated_detail = match (loss, gap.tail_sequence, gap.tail_last_sequence) {
        (Some(action), Some(first), Some(last)) => Some(format!(
            "live tail batches {first}–{last} were not {action}"
        )),
        (Some(action), Some(sequence), None) => Some(match gap.tail_excluded_records {
            Some(count) => format!(
                "live tail batch {sequence} arrived after retirement ({count} records excluded)"
            ),
            None => format!("live tail batch {sequence} was not {action}"),
        }),
        _ => gap
            .tail_diagnostics_count()
            .map(|count| format!("{count} additional live tail diagnostics were coalesced")),
    };
    let (source, reason) = match gap.remote_machine.as_deref().and_then(|machine| {
        remote_coverage_suffix(&gap.source, machine).map(|suffix| (machine, suffix))
    }) {
        Some((machine, suffix)) => {
            use cmtraceopen_parser::diagnosis::REDACTED_REMOTE_HOST;

            // Typed coordinates are numeric evidence even when the alias is a number.
            let reason = generated_detail.unwrap_or_else(|| {
                redact_remote_coverage_reason(gap.reason, machine, REDACTED_REMOTE_HOST)
            });
            (format!("{REDACTED_REMOTE_HOST}{suffix}"), reason)
        }
        None => (gap.source, generated_detail.unwrap_or(gap.reason)),
    };
    let detail = match (gap.chunk_id, event_record_id) {
        (Some(chunk_id), Some(event_record_id)) => {
            format!("{reason} (chunk {chunk_id}, event record {event_record_id})")
        }
        (Some(chunk_id), None) => format!("{reason} (chunk {chunk_id})"),
        (None, Some(event_record_id)) => format!("{reason} (event record {event_record_id})"),
        (None, None) => reason,
    };
    let mut finding = cmtraceopen_parser::diagnosis::finding_for_coverage(
        source,
        diagnosis_coverage_state(gap.kind),
        detail,
    );
    // Ordinary coverage IDs join the source and reason with colons. Neither
    // may collide with a generated diagnostic, even without a watch ID.
    if gap.kind == EvtxCoverageGapKind::TailDiagnosticsCoalesced
        || (loss.is_some() && gap.tail_sequence.is_some())
    {
        finding.finding_id.insert_str(0, "live-tail-");
        finding.coverage_gaps[0].id.insert_str(0, "live-tail-");
    }
    if let Some(generation) = gap.tail_watch_generation {
        // Keep this opaque ID component intact through the display redaction pass.
        let scope = format!("[tailwatch:{generation:016x}]/");
        finding.finding_id.insert_str(0, &scope);
        finding.coverage_gaps[0].id.insert_str(0, &scope);
    }
    finding
}

/// The finding for the coverage gap the caller supplied at `ordinal`. The row carries the ordinal
/// (`input_indices`), so the caller can join it back to its own gap after the display projection
/// has rewritten the row's text.
pub(crate) fn diagnosis_finding_for_input_gap(
    ordinal: usize,
    gap: EvtxCoverageGap,
) -> cmtraceopen_parser::diagnosis::DiagnosisFinding {
    let mut finding = diagnosis_finding_for_gap(gap);
    // Callers supply at most MAX_DIAGNOSIS_NESTED_ITEMS gaps (validate_diagnosis_coverage_gaps).
    let ordinal = u32::try_from(ordinal).unwrap_or(u32::MAX);
    for gap in &mut finding.coverage_gaps {
        gap.input_indices = vec![ordinal];
    }
    finding
}

pub(crate) fn evtx_log_entry(
    record: super::models::EvtxRecord,
) -> cmtraceopen_parser::models::log_entry::LogEntry {
    let event_record_id = record
        .event_record_id_text
        .as_deref()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(record.event_record_id);
    let line_number = u32::try_from(event_record_id).unwrap_or(u32::MAX);
    cmtraceopen_parser::models::log_entry::LogEntry {
        id: event_record_id,
        line_number,
        message: record.message,
        component: Some(record.provider),
        timestamp: record.timestamp_epoch,
        timestamp_display: Some(record.timestamp),
        severity: match record.level {
            super::models::EvtxLevel::Critical | super::models::EvtxLevel::Error => {
                cmtraceopen_parser::models::log_entry::Severity::Error
            }
            super::models::EvtxLevel::Warning => {
                cmtraceopen_parser::models::log_entry::Severity::Warning
            }
            super::models::EvtxLevel::Information | super::models::EvtxLevel::Verbose => {
                cmtraceopen_parser::models::log_entry::Severity::Info
            }
        },
        thread: record.thread_id,
        source_file: Some(record.source_label.clone()),
        file_path: record.source_label,
        ..Default::default()
    }
}

pub(crate) fn append_diagnosis_cap_finding(
    findings: &mut Vec<cmtraceopen_parser::diagnosis::DiagnosisFinding>,
    source: &str,
    omitted: usize,
    cap: usize,
    item_kind: &str,
) {
    if omitted > 0 {
        findings.push(cmtraceopen_parser::diagnosis::finding_for_coverage(
            source,
            cmtraceopen_parser::diagnosis::CoverageState::Capped,
            format!("{omitted} {item_kind} omitted after the diagnosis cap of {cap}."),
        ));
    }
}

pub(crate) fn timeline_coverage_state(
    reason: &str,
) -> cmtraceopen_parser::diagnosis::CoverageState {
    match cmtraceopen_parser::unified_timeline::coverage_state(reason) {
        cmtraceopen_parser::unified_timeline::TimelineCoverageState::Skipped => {
            cmtraceopen_parser::diagnosis::CoverageState::Skipped
        }
        cmtraceopen_parser::unified_timeline::TimelineCoverageState::Absent => {
            cmtraceopen_parser::diagnosis::CoverageState::Absent
        }
        cmtraceopen_parser::unified_timeline::TimelineCoverageState::Malformed => {
            cmtraceopen_parser::diagnosis::CoverageState::Malformed
        }
        cmtraceopen_parser::unified_timeline::TimelineCoverageState::Capped => {
            cmtraceopen_parser::diagnosis::CoverageState::Capped
        }
        cmtraceopen_parser::unified_timeline::TimelineCoverageState::Unsupported => {
            cmtraceopen_parser::diagnosis::CoverageState::Unsupported
        }
        cmtraceopen_parser::unified_timeline::TimelineCoverageState::Unknown => {
            cmtraceopen_parser::diagnosis::CoverageState::Unknown
        }
        _ => cmtraceopen_parser::diagnosis::CoverageState::Unknown,
    }
}

pub(crate) fn diagnosis_coverage_state(
    kind: EvtxCoverageGapKind,
) -> cmtraceopen_parser::diagnosis::CoverageState {
    match kind {
        EvtxCoverageGapKind::Unsupported
        | EvtxCoverageGapKind::WildcardUnsupported
        | EvtxCoverageGapKind::TailStart => {
            cmtraceopen_parser::diagnosis::CoverageState::Unsupported
        }
        EvtxCoverageGapKind::TailPollingFallback => {
            cmtraceopen_parser::diagnosis::CoverageState::Covered
        }
        EvtxCoverageGapKind::AccessDenied | EvtxCoverageGapKind::WildcardAccessDenied => {
            cmtraceopen_parser::diagnosis::CoverageState::AccessDenied
        }
        EvtxCoverageGapKind::Missing
        | EvtxCoverageGapKind::UnmatchedWildcard
        | EvtxCoverageGapKind::Empty => cmtraceopen_parser::diagnosis::CoverageState::Absent,
        EvtxCoverageGapKind::LimitReached
        | EvtxCoverageGapKind::Limit
        | EvtxCoverageGapKind::TailDiagnosticsCoalesced
        | EvtxCoverageGapKind::TailDelivery
        | EvtxCoverageGapKind::TailReceiptMissing => {
            cmtraceopen_parser::diagnosis::CoverageState::Capped
        }
        EvtxCoverageGapKind::InvalidPattern => {
            cmtraceopen_parser::diagnosis::CoverageState::Malformed
        }
        EvtxCoverageGapKind::File
        | EvtxCoverageGapKind::Chunk
        | EvtxCoverageGapKind::Record
        | EvtxCoverageGapKind::Xml
        | EvtxCoverageGapKind::TailStop => {
            cmtraceopen_parser::diagnosis::CoverageState::ParseFailed
        }
        EvtxCoverageGapKind::Provider => {
            cmtraceopen_parser::diagnosis::CoverageState::ProviderDescriptionUnavailable
        }
        // A stop is a deliberate bound the operator applied, so the events beyond it are not shown
        // the same way a capped read hides them. It is not a failure and not an absence.
        EvtxCoverageGapKind::Cancelled => cmtraceopen_parser::diagnosis::CoverageState::Capped,
    }
}

#[cfg(test)]
mod tests {
    mod terminal_delivery;

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "requires an unelevated Windows token that is refused Security"]
    fn zero_record_security_query_reports_access_denied() {
        use cmtraceopen_parser::{event_query::EventQueryFilter, eventmap::MapRegistry};
        use std::sync::RwLock;

        assert!(
            matches!(crate::elevation::relaunch::is_process_elevated(), Ok(false)),
            "the querying process must have a verified unelevated Windows token"
        );
        let channel = "Security";
        let result = super::super::live::query_channel_filtered(
            channel,
            &EventQueryFilter::default(),
            &MapRegistry::new(),
            &RwLock::new(super::super::provider_db::ProviderStore::default()),
            // EvtQuery and its status inspection still run. EvtNext is never called.
            Some(0),
        );
        let mut aggregation = super::QueryAggregation::default();
        let code = match result {
            Ok(scan) => {
                aggregation.absorb_scan(channel, channel, scan);
                None
            }
            Err(error) => {
                let code = error.code;
                aggregation.absorb_failure(channel, channel, error);
                code
            }
        };
        let refused = aggregation.coverage_gaps.iter().any(|gap| {
            gap.source == channel
                && gap.kind == super::EvtxCoverageGapKind::AccessDenied
                && gap.unread_channel.as_deref() == Some(channel)
        });
        let records = aggregation.records.len();
        println!(
            "{}",
            serde_json::json!({
                "channel": channel,
                "elevated": false,
                "accessDenied": refused,
                "recordCount": records,
                "win32Code": code
            })
        );
        assert_eq!(records, 0);
        assert!(
            refused,
            "the zero-record Security query did not show refusal"
        );
    }

    #[test]
    fn concurrent_channel_invokes_share_one_cancel_flag_until_the_last_settles() {
        // The frontend sends one query per channel under one request id. The first invoke starts
        // the entry, later ones reuse it, and the entry survives until the final release — so a
        // stop can reach every in-flight channel and cannot orphan a worker between settles.
        let mut registry = std::collections::HashMap::new();
        let first = super::acquire_query_cancel(&mut registry, "req-1");
        let second = super::acquire_query_cancel(&mut registry, "req-1");
        let third = super::acquire_query_cancel(&mut registry, "req-1");

        assert_eq!(registry.len(), 1);
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        assert!(std::sync::Arc::ptr_eq(&second, &third));

        first.flag.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(third.flag.load(std::sync::atomic::Ordering::Relaxed));

        assert!(!super::release_query_cancel(&mut registry, "req-1"));
        assert!(!super::release_query_cancel(&mut registry, "req-1"));
        assert_eq!(registry.len(), 1);
        assert!(super::release_query_cancel(&mut registry, "req-1"));
        assert!(registry.is_empty());

        // A cancel for a settled request is a no-op, not a fresh entry.
        assert!(super::release_query_cancel(&mut registry, "req-1"));
        assert!(registry.is_empty());
    }

    #[test]
    fn cancel_for_an_unknown_request_does_not_create_state() {
        let registry = std::collections::HashMap::new();
        super::cancel_registered_query(&registry, "nobody", "main", "events").unwrap();
        assert!(registry.is_empty());
    }

    #[test]
    fn a_registered_query_remembers_cancel_before_the_first_worker() {
        use std::sync::atomic::Ordering;

        let mut registry = std::collections::HashMap::new();
        super::register_owned_query(&mut registry, "req", "main", "events");
        super::register_owned_query(&mut registry, "req", "main", "events");
        super::cancel_registered_query(&registry, "req", "main", "events").unwrap();

        let worker = super::acquire_query_cancel(&mut registry, "req");
        assert!(worker.flag.load(Ordering::Relaxed));
        super::release_query_registration(&mut registry, "req");
        super::release_query_registration(&mut registry, "req");
        assert_eq!(worker.in_flight.load(Ordering::Relaxed), 1);
        assert!(registry.contains_key("req"));
        assert!(super::release_query_cancel(&mut registry, "req"));
        assert!(registry.is_empty());
    }

    #[test]
    fn a_registered_query_keeps_its_flag_between_workers() {
        use std::sync::{atomic::Ordering, Arc};

        let mut registry = std::collections::HashMap::new();
        super::register_owned_query(&mut registry, "req", "main", "events");
        let first = super::acquire_query_cancel(&mut registry, "req");
        assert!(!super::release_query_cancel(&mut registry, "req"));

        super::cancel_registered_query(&registry, "req", "main", "events").unwrap();
        let second = super::acquire_query_cancel(&mut registry, "req");
        assert!(Arc::ptr_eq(&first, &second));
        assert!(second.flag.load(Ordering::Relaxed));
        assert!(!super::release_query_cancel(&mut registry, "req"));
        super::release_query_registration(&mut registry, "req");
        assert!(registry.is_empty());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn a_cancelled_channel_never_opens_a_remote_session() {
        use crate::event_log::provider_db::ProviderStore;
        use cmtraceopen_parser::{event_query::EventQueryFilter, eventmap::MapRegistry};
        use std::sync::{atomic::AtomicBool, RwLock};

        let (scan, enabled_state) = super::query_source_channel(
            Some(""),
            "Application",
            &EventQueryFilter::default(),
            &MapRegistry::new(),
            &RwLock::new(ProviderStore::default()),
            None,
            &AtomicBool::new(true),
            None,
            |_, _| panic!("cancelled scan reported progress"),
            |_| panic!("cancelled scan emitted a batch"),
        )
        .expect("the cancelled scan must return before validating or opening the remote target");
        assert_eq!(enabled_state, super::ChannelEnabledState::Unknown);
        assert!(scan.cancelled);
        assert_eq!(scan.delivered, 0);
    }

    #[test]
    fn cancelled_scan_reports_the_stop_without_claiming_a_full_read() {
        // A stop is a deliberate bound the operator applied. The scan still carries what it
        // fetched, and the aggregation must say the read was stopped rather than letting the
        // partial result read as the whole channel or as a failure to read it.
        let record = diagnosis_record(super::super::models::EvtxOriginKind::Event, "raw fallback");
        let mut aggregation = super::QueryAggregation::default();
        aggregation.absorb_scan(
            "Security",
            "Security",
            super::super::live::ChannelScan {
                records: vec![record],
                delivered: 42,
                gaps: Vec::new(),
                provider_gaps: Vec::new(),
                cancelled: true,
            },
        );

        assert_eq!(aggregation.records.len(), 1);
        assert_eq!(aggregation.parse_errors, 0);
        assert_eq!(aggregation.coverage_gaps.len(), 1);
        assert_eq!(
            aggregation.coverage_gaps[0].kind,
            super::super::models::EvtxCoverageGapKind::Cancelled
        );
        assert_eq!(
            aggregation.error_messages,
            vec![
                "Security: operator stopped the load after 42 events were fetched (the channel may hold more)"
                    .to_string()
            ]
        );
        assert_eq!(
            super::diagnosis_coverage_state(aggregation.coverage_gaps[0].kind),
            cmtraceopen_parser::diagnosis::CoverageState::Capped
        );
    }

    #[test]
    fn provider_gaps_do_not_count_as_record_loss_but_record_gaps_do() {
        let record = diagnosis_record(super::super::models::EvtxOriginKind::Event, "raw fallback");
        let provider_gap = super::super::live::provider_message_gap(
            "remote-host/ForwardedEvents",
            "Example.Provider",
            super::super::models::ProviderMessageStage::FormatMessage,
            15027,
        );
        let mut aggregation = super::QueryAggregation::default();
        aggregation.absorb_scan(
            "ForwardedEvents",
            "remote-host/ForwardedEvents",
            super::super::live::ChannelScan {
                records: vec![record],
                delivered: 1,
                gaps: Vec::new(),
                provider_gaps: vec![provider_gap.clone()],
                cancelled: false,
            },
        );

        assert_eq!(aggregation.records.len(), 1);
        assert_eq!(aggregation.parse_errors, 0);
        assert_eq!(aggregation.coverage_gaps, vec![provider_gap]);
        let provider_diagnostic =
            "remote-host/ForwardedEvents: provider message for Example.Provider could not be \
             rendered at EvtFormatMessage (Windows error 15027); raw event data is shown instead"
                .to_string();
        assert_eq!(
            aggregation.error_messages,
            vec![provider_diagnostic.clone()]
        );

        aggregation.absorb_scan(
            "ForwardedEvents",
            "remote-host/ForwardedEvents",
            super::super::live::ChannelScan {
                records: Vec::new(),
                delivered: 0,
                gaps: vec![super::super::live::ScanGap::record(
                    "remote-host/ForwardedEvents: one event could not be read and is missing"
                        .to_string(),
                )],
                provider_gaps: Vec::new(),
                cancelled: false,
            },
        );

        assert_eq!(aggregation.parse_errors, 1);
        assert_eq!(
            aggregation.error_messages,
            vec![
                provider_diagnostic,
                "remote-host/ForwardedEvents: one event could not be read and is missing"
                    .to_string()
            ]
        );
        assert_eq!(
            aggregation.coverage_gaps[1].kind,
            super::super::models::EvtxCoverageGapKind::Record
        );
    }

    /// Runs one channel query status through the scan and the aggregation, as a live load does.
    fn absorb_query_status(
        coverage_source: &str,
        path: &str,
        status: u32,
    ) -> super::QueryAggregation {
        let mut scan = super::super::live::ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };
        super::super::live::append_query_status_gaps(
            false,
            &mut scan,
            &super::super::live::QueryStatusInspection::Available(vec![
                super::super::live::QueryPathStatus {
                    path: path.to_string(),
                    status,
                },
            ]),
        );
        let mut aggregation = super::QueryAggregation::default();
        aggregation.absorb_scan(coverage_source, coverage_source, scan);
        aggregation
    }

    #[test]
    fn a_channel_the_service_refuses_is_reported_as_access_denied() {
        // An unelevated live load of Security gets one of these two from the service. Filing it as
        // a record gap hides the one fix the operator has: reading it elevated.
        for (code, error_text) in [
            (5, "Windows error 5: Access is denied"),
            (
                1314,
                "Windows error 1314: A required privilege is not held by the client",
            ),
        ] {
            let aggregation = absorb_query_status("Security", "Security", code);

            assert_eq!(aggregation.coverage_gaps.len(), 1, "code {code}");
            let gap = &aggregation.coverage_gaps[0];
            assert_eq!(
                gap.kind,
                super::super::models::EvtxCoverageGapKind::AccessDenied,
                "code {code}"
            );
            assert_eq!(gap.source, "Security");
            assert!(
                gap.reason.contains(error_text),
                "the detail keeps the service's error text: {}",
                gap.reason
            );
            // The frontend drops the legacy string only when it equals the formatted gap, so the
            // two must stay identical or a regex-classified duplicate comes back.
            assert_eq!(
                aggregation.error_messages,
                vec![format!("{}: {}", gap.source, gap.reason)]
            );
            assert_eq!(aggregation.parse_errors, 1);
            assert_eq!(
                super::diagnosis_coverage_state(gap.kind),
                cmtraceopen_parser::diagnosis::CoverageState::AccessDenied
            );
        }
    }

    #[test]
    fn a_remote_channel_the_service_refuses_is_reported_as_access_denied() {
        let aggregation = absorb_query_status("HOST-A/Security", "HOST-A/Security", 5);

        assert_eq!(aggregation.coverage_gaps.len(), 1);
        assert_eq!(
            aggregation.coverage_gaps[0].kind,
            super::super::models::EvtxCoverageGapKind::AccessDenied
        );
        assert_eq!(aggregation.coverage_gaps[0].source, "HOST-A/Security");
    }

    #[test]
    fn a_channel_query_failure_that_is_not_a_refusal_stays_a_record_gap() {
        let aggregation = absorb_query_status("Application", "Application", 15007);

        assert_eq!(aggregation.coverage_gaps.len(), 1);
        let gap = &aggregation.coverage_gaps[0];
        assert_eq!(gap.kind, super::super::models::EvtxCoverageGapKind::Record);
        assert_eq!(
            gap.reason,
            "the Event Log service reported a channel query failure (Windows error 15007)"
        );
    }

    #[test]
    fn credential_refusal_preserves_the_requested_channel_and_scope() {
        use super::super::query_failure::ChannelQueryError;
        use super::EvtxCoverageGapKind::{AccessDenied, File};

        for (remote, channel, expected) in [
            (false, "fixture/Security", File),
            (true, "Security", AccessDenied),
        ] {
            let mut aggregation = super::QueryAggregation {
                remote,
                ..Default::default()
            };
            let failure = ChannelQueryError::win32(1326, "lecture refusée".into());
            aggregation.absorb_channel(channel, "fixture/Security", Err(failure), Ok(()));
            let result = aggregation.finish(Vec::new(), 0).result;
            assert_eq!(result.parse_errors, 1);
            assert_eq!(result.coverage_gaps.len(), 1);
            let gap = &result.coverage_gaps[0];
            assert_eq!(gap.kind, expected);
            assert_eq!(gap.unread_channel.as_deref(), Some(channel));
            assert_eq!(gap.source, "fixture/Security");
            assert_eq!(gap.reason, "lecture refusée");
        }
    }

    #[test]
    fn a_channel_the_service_will_not_open_is_reported_as_access_denied() {
        // EvtQuery itself can refuse the channel, so no scan exists at all. The refusal is the
        // channel's gap and must keep its kind and the service's text.
        for code in [5, 1314] {
            let mut aggregation = super::QueryAggregation::default();
            aggregation.absorb_failure(
                "Security",
                "Security",
                super::super::query_failure::ChannelQueryError::win32(
                    code,
                    "EvtQuery(Security): Access is denied.".to_string(),
                ),
            );

            assert_eq!(aggregation.coverage_gaps.len(), 1, "code {code}");
            let gap = &aggregation.coverage_gaps[0];
            assert_eq!(
                gap.kind,
                super::super::models::EvtxCoverageGapKind::AccessDenied,
                "code {code}"
            );
            assert_eq!(gap.source, "Security");
            assert_eq!(gap.reason, "EvtQuery(Security): Access is denied.");
            assert_eq!(
                aggregation.error_messages,
                vec![format!("{}: {}", gap.source, gap.reason)]
            );
            assert_eq!(aggregation.parse_errors, 1);
        }
    }

    #[test]
    fn a_channel_that_cannot_be_opened_for_another_reason_stays_a_file_gap() {
        for failure in [
            super::super::query_failure::ChannelQueryError::win32(
                15007,
                "EvtQuery(Missing): The specified channel could not be found.".to_string(),
            ),
            super::super::query_failure::ChannelQueryError::from(
                "cannot compile event query for Missing: too many event IDs".to_string(),
            ),
        ] {
            let mut aggregation = super::QueryAggregation::default();
            aggregation.absorb_failure("Missing", "Missing", failure.clone());

            let gap = &aggregation.coverage_gaps[0];
            assert_eq!(gap.source, "Missing");
            assert_eq!(gap.kind, super::super::models::EvtxCoverageGapKind::File);
            assert_eq!(gap.reason, failure.message);
            assert_eq!(gap.unread_channel.is_some(), failure.code.is_some());
            assert_eq!(
                aggregation.error_messages,
                vec![format!("Missing: {}", failure.message)]
            );
        }
    }

    fn scan_with(
        delivered: usize,
        gaps: Vec<super::super::live::ScanGap>,
    ) -> super::super::live::ChannelScan {
        super::super::live::ChannelScan {
            records: Vec::new(),
            delivered,
            gaps,
            provider_gaps: Vec::new(),
            cancelled: false,
        }
    }

    #[test]
    fn a_channel_the_service_refused_outright_has_an_unknown_configuration() {
        // No configuration evidence was available for the refused channel.
        for status in [5, 1314, 15007] {
            let mut scan = scan_with(0, Vec::new());
            super::super::live::append_query_status_gaps(
                false,
                &mut scan,
                &super::super::live::QueryStatusInspection::Available(vec![
                    super::super::live::QueryPathStatus {
                        path: "Security".to_string(),
                        status,
                    },
                ]),
            );

            let mut aggregation = super::QueryAggregation::default();
            let (_, state) = aggregation.absorb_channel(
                "Security",
                "Security",
                Ok((scan, super::ChannelEnabledState::Unknown)),
                Ok(()),
            );
            assert_eq!(
                state,
                super::ChannelEnabledState::Unknown,
                "status {status}"
            );
        }
    }

    #[test]
    fn native_read_failure_names_only_the_unread_channel() {
        use super::super::live::{decode_query_path_status_list, QueryStatusInspection, ScanGap};
        use super::super::query_failure::ChannelQueryError;

        let source = "HOST-A/Microsoft-Windows-Example/Operational";
        let channel = "Microsoft-Windows-Example/Operational";
        let mut unread = scan_with(0, Vec::new());
        let statuses = decode_query_path_status_list(
            vec![
                "HOST-B/Microsoft-Windows-Example/Operational".to_string(),
                channel.to_string(),
            ],
            vec![5, 15007],
            source,
            Some("HOST-A"),
        )
        .unwrap();
        assert!(decode_query_path_status_list(
            vec![String::new()],
            vec![5],
            source,
            Some("HOST-A")
        )
        .is_err());
        super::super::live::append_query_status_gaps(
            true,
            &mut unread,
            &QueryStatusInspection::Available(statuses),
        );
        let mut aggregation = super::QueryAggregation::default();
        aggregation.absorb_scan(channel, source, unread);
        assert_eq!(aggregation.coverage_gaps[0].unread_channel, None);
        assert_eq!(
            aggregation.coverage_gaps[1].unread_channel.as_deref(),
            Some(channel)
        );
        assert_eq!(
            serde_json::to_value(&aggregation.coverage_gaps[1]).unwrap()["unreadChannel"],
            channel
        );

        let reason = format!("{source}: The Event Log service stopped reading");
        let scan = scan_with(
            1,
            vec![ScanGap::read_stopped(
                ChannelQueryError::win32(5, reason),
                source,
                true,
            )],
        );
        aggregation.absorb_scan(channel, source, scan);
        assert_eq!(aggregation.coverage_gaps[2].unread_channel, None);

        aggregation.absorb_failure(
            channel,
            source,
            ChannelQueryError::win32(15007, "channel not found".to_string()),
        );
        assert_eq!(
            aggregation.coverage_gaps[3].unread_channel.as_deref(),
            Some(channel)
        );
        aggregation.absorb_failure(
            channel,
            source,
            ChannelQueryError::from("batch emit failed".to_string()),
        );
        assert_eq!(aggregation.coverage_gaps[4].unread_channel, None);
        assert!(serde_json::to_value(&aggregation.coverage_gaps[4])
            .unwrap()
            .get("unreadChannel")
            .is_none());
    }

    #[test]
    fn a_read_preserves_the_probed_configuration_and_coverage() {
        use super::ChannelEnabledState::{Disabled, Enabled, Unknown};

        let refused_partway = super::super::live::ScanGap {
            kind: super::super::models::EvtxCoverageGapKind::AccessDenied,
            read_failure_path: Some("Security".to_string()),
            status_inspection_failed: false,
            message: "Security: stopped after 3 events, the channel could not be read further"
                .to_string(),
            coalesced_count: 0,
        };
        let unparsable = super::super::live::ScanGap::record(
            "Application: 1 events could not be read and are missing from this view".to_string(),
        );
        let mut disabled = scan_with(1, vec![unparsable]);
        disabled.records.push(diagnosis_record(
            super::super::models::EvtxOriginKind::Event,
            "raw fallback",
        ));
        for (scan, channel, configured) in [
            (scan_with(0, Vec::new()), "Application", Enabled),
            (scan_with(3, vec![refused_partway]), "Security", Unknown),
            (disabled, "Application", Disabled),
        ] {
            let delivered = scan.delivered;
            let records = scan.records.len();
            let gaps = scan.gaps.len();
            let mut aggregation = super::QueryAggregation::default();
            assert_eq!(
                aggregation.absorb_channel(channel, channel, Ok((scan, configured)), Ok(())),
                (delivered, configured)
            );
            assert_eq!(aggregation.records.len(), records);
            assert_eq!(aggregation.coverage_gaps.len(), gaps);
        }
    }

    #[test]
    fn a_remote_refusal_reaches_the_gap_with_its_machine_and_channel() {
        // The service names the path without the machine. The decoder qualifies it, and the gap
        // the aggregation files must carry both and keep the refusal's kind.
        let statuses = super::super::live::decode_query_path_status_list(
            vec!["Security".to_string()],
            vec![5],
            "HOST-A/Security",
            Some("HOST-A"),
        )
        .expect("one path and one status decode");
        let mut scan = scan_with(0, Vec::new());
        super::super::live::append_query_status_gaps(
            true,
            &mut scan,
            &super::super::live::QueryStatusInspection::Available(statuses),
        );
        let mut aggregation = super::QueryAggregation::default();
        aggregation.absorb_scan("Security", "HOST-A/Security", scan);

        assert_eq!(aggregation.coverage_gaps.len(), 1);
        let gap = &aggregation.coverage_gaps[0];
        assert_eq!(gap.source, "HOST-A/Security");
        assert_eq!(
            gap.kind,
            super::super::models::EvtxCoverageGapKind::AccessDenied
        );
        assert_eq!(
            gap.reason,
            "the Event Log service refused the channel query (Windows error 5: Access is denied)"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn a_real_windows_error_reports_its_refusal_through_both_paths() {
        // Built from a real Error, as the live sites build theirs, so the Win32 code extraction
        // that decides accessDenied runs in a test rather than only in code no test reaches.
        use super::super::models::EvtxCoverageGapKind;
        use windows::core::Error;
        use windows::Win32::Foundation::WIN32_ERROR;

        for (code, unqueried_kind, stopped_kind) in [
            (
                5,
                EvtxCoverageGapKind::AccessDenied,
                EvtxCoverageGapKind::AccessDenied,
            ),
            (
                1314,
                EvtxCoverageGapKind::AccessDenied,
                EvtxCoverageGapKind::AccessDenied,
            ),
            (
                15007,
                EvtxCoverageGapKind::File,
                EvtxCoverageGapKind::Record,
            ),
        ] {
            let error = Error::from_hresult(WIN32_ERROR(code).to_hresult());

            let failure = super::super::live::channel_query_error(
                &error,
                "EvtQuery(Security): refused".to_string(),
            );
            assert_eq!(failure.code, Some(code));
            let mut aggregation = super::QueryAggregation::default();
            aggregation.absorb_failure("Security", "Security", failure);
            assert_eq!(
                aggregation.coverage_gaps[0].kind, unqueried_kind,
                "code {code}"
            );

            let stopped = super::super::live::ScanGap::read_stopped(
                super::super::live::channel_query_error(
                    &error,
                    "Security: stopped after 3 events".to_string(),
                ),
                "Security",
                false,
            );
            assert_eq!(stopped.kind, stopped_kind, "code {code}");
        }
    }

    fn diagnosis_record(
        origin_kind: super::super::models::EvtxOriginKind,
        message: &str,
    ) -> super::super::models::EvtxRecord {
        super::super::models::EvtxRecord {
            id: 1,
            event_record_id: 1,
            event_record_id_text: Some("1".into()),
            file_header_record_id_text: None,
            timestamp: "2026-08-18T12:00:00Z".into(),
            timestamp_epoch: Some(1_755_523_200_000),
            provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into(),
            channel: "Application".into(),
            event_channel: None,
            computer_missing: false,
            provider_missing: false,
            event_descriptor_missing: false,
            event_id: 75,
            event_id_missing: false,
            level: super::super::models::EvtxLevel::Information,
            computer: "WIN-TEST".into(),
            message: message.into(),
            event_data: Vec::new(),
            insertion_strings: None,
            raw_xml: String::new(),
            source_label: "Application.evtx".into(),
            origin_kind,
            task: None,
            opcode: None,
            process_id: None,
            activity_id: None,
            related_activity_id: None,
            session_id: None,
            device_id: None,
            user_id: None,
            process_start_time: None,
            thread_id: None,
            user_sid: None,
            keywords: None,
            mapped: Vec::new(),
        }
    }

    #[test]
    fn insertion_strings_obey_diagnosis_budgets() {
        let base = diagnosis_record(super::super::models::EvtxOriginKind::Event, "ordinary");
        for insertions in [
            vec![String::new(); super::MAX_DIAGNOSIS_EVENT_DATA_FIELDS + 1],
            vec!["x".repeat(super::MAX_DIAGNOSIS_STRING_BYTES + 1)],
            vec!["x".repeat(super::MAX_DIAGNOSIS_STRING_BYTES); 17],
        ] {
            let mut wire = serde_json::to_value(&base).unwrap();
            wire["insertionStrings"] = serde_json::json!(insertions);
            let record = serde_json::from_value(wire).unwrap();
            assert!(super::validate_diagnosis_record(&record, &mut 0).is_err());
        }
        let mut combined = base.clone();
        combined.insertion_strings =
            Some(vec![String::new(); super::MAX_DIAGNOSIS_EVENT_DATA_FIELDS]);
        combined.event_data.push(super::super::models::EvtxField {
            name: "Field".into(),
            value: "x".into(),
        });
        assert!(super::validate_diagnosis_record(&combined, &mut 0).is_err());
        combined.insertion_strings = Some(vec!["x".repeat(super::MAX_DIAGNOSIS_STRING_BYTES); 16]);
        assert!(super::validate_diagnosis_record(&combined, &mut 0).is_err());
        let mut base_bytes = 0;
        super::validate_diagnosis_record(&base, &mut base_bytes).unwrap();
        let mut wire = serde_json::to_value(&base).unwrap();
        wire["insertionStrings"] = serde_json::json!(["alpha", "", "gamma"]);
        let record = serde_json::from_value(wire).unwrap();
        let mut bytes = 0;
        super::validate_diagnosis_record(&record, &mut bytes).unwrap();
        assert_eq!(bytes, base_bytes + 10);
        let mut nearly_full = super::MAX_DIAGNOSIS_TOTAL_INPUT_BYTES - base_bytes;
        assert!(super::validate_diagnosis_record(&record, &mut nearly_full).is_err());
    }

    #[test]
    fn remote_publication_accepts_host_only_enumeration_denial() {
        let mut gap = super::EvtxCoverageGap::new(
            "LAB-TEST",
            super::EvtxCoverageGapKind::AccessDenied,
            "Access denied on LAB-TEST",
        );
        gap.remote_machine = Some("LAB-TEST".into());
        super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
        let finding = super::diagnosis_finding_for_gap(gap);
        assert_eq!(finding.coverage_gaps[0].source, "[redacted]");
        assert!(!serde_json::to_string(&finding)
            .unwrap()
            .contains("LAB-TEST"));
    }

    #[test]
    fn remote_publication_masks_diagnosis_alias_distinct_from_computer() {
        use cmtraceopen_parser::diagnosis::{
            adapt_event_entry, redacted_display_projection, summarize_cross_source,
        };
        let mut record = diagnosis_record(super::super::models::EvtxOriginKind::Event, "");
        record.source_label = "Remote: LAB-ALIAS".into();
        record.computer = "LAB-NODE".into();
        let identity = super::diagnosis_record_identity(&record);
        let input = super::diagnosis_event_input(record, &identity).unwrap();
        let summary = redacted_display_projection(summarize_cross_source(
            vec![adapt_event_entry(input.entry)],
            Vec::new(),
            Vec::new(),
        ));
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("LAB-ALIAS"));
        assert!(!json.contains("LAB-NODE"));
        assert!(json.contains("Remote: [redacted]"));
    }

    #[test]
    fn diagnosis_classifies_correlation_budget_gaps_as_capped() {
        assert_eq!(
            super::timeline_coverage_state("correlation relation budget of 25000 was reached"),
            cmtraceopen_parser::diagnosis::CoverageState::Capped
        );
    }
    #[test]
    fn diagnosis_keeps_matching_delivery_losses_from_different_watches() {
        use cmtraceopen_parser::diagnosis::{redacted_display_projection, summarize_cross_source};

        let mut first = super::EvtxCoverageGap::new(
            "LAB-A/Application",
            super::EvtxCoverageGapKind::TailDelivery,
            "live tail batch 0 was not delivered",
        );
        first.remote_machine = Some("LAB-A".into());
        first.tail_sequence = Some(0);
        first.tail_watch_generation = Some(1);
        let mut second = first.clone();
        second.tail_watch_generation = Some(2);
        super::validate_diagnosis_coverage_gaps(&[first.clone(), second.clone()]).unwrap();

        let summary = redacted_display_projection(summarize_cross_source(
            Vec::new(),
            vec![
                super::diagnosis_finding_for_gap(first),
                super::diagnosis_finding_for_gap(second),
            ],
            Vec::new(),
        ));
        assert_eq!(summary.coverage_gaps.len(), 2);
        assert_eq!(
            summary.coverage_gaps[0].source,
            summary.coverage_gaps[1].source
        );
        assert_eq!(
            summary.coverage_gaps[0].detail,
            summary.coverage_gaps[1].detail
        );
        assert_ne!(summary.coverage_gaps[0].id, summary.coverage_gaps[1].id);
        assert_ne!(
            summary.findings[0].finding_id,
            summary.findings[1].finding_id
        );
        assert!(!serde_json::to_string(&summary).unwrap().contains("LAB-A"));
    }

    #[test]
    fn diagnosis_validates_typed_tail_metadata() {
        let mut summary =
            super::EvtxCoverageGap::tail_diagnostics_summary("fixture/Security", u128::MAX);
        summary.reason = "Localized display text".to_string();
        super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&summary))
            .expect("an exact u128 count is independent of display wording");

        for invalid in [
            None,
            Some("0"),
            Some("01"),
            Some("340282366920938463463374607431768211456"),
        ] {
            let mut invalid_summary = summary.clone();
            invalid_summary.coalesced_count = invalid.map(str::to_string);
            assert!(super::validate_diagnosis_coverage_gaps(&[invalid_summary]).is_err());
        }

        let mut ordinary = summary.clone();
        ordinary.kind = super::EvtxCoverageGapKind::Record;
        assert!(super::validate_diagnosis_coverage_gaps(&[ordinary]).is_err());

        let mut missing = super::EvtxCoverageGap::new(
            "fixture/Security",
            super::EvtxCoverageGapKind::TailReceiptMissing,
            "Live tail batches 4–6 were not received",
        );
        assert!(super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&missing)).is_err());
        missing.tail_sequence = Some(4);
        missing.tail_last_sequence = Some(6);
        missing.tail_watch_generation = Some(1);
        super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&missing))
            .expect("a structured inferred receipt range is valid Diagnosis input");
        for generation in [0, super::MAX_SAFE_EVENT_RECORD_ID + 1] {
            let mut invalid = missing.clone();
            invalid.tail_watch_generation = Some(generation);
            assert!(super::validate_diagnosis_coverage_gaps(&[invalid]).is_err());
        }
        let mut invalid_summary = summary.clone();
        invalid_summary.tail_watch_generation = Some(1);
        assert!(super::validate_diagnosis_coverage_gaps(&[invalid_summary]).is_err());
        missing.tail_last_sequence = Some(super::MAX_SAFE_EVENT_RECORD_ID + 1);
        assert!(super::validate_diagnosis_coverage_gaps(&[missing]).is_err());

        let fallback = super::EvtxCoverageGap::new(
            "fixture/Security",
            super::EvtxCoverageGapKind::TailPollingFallback,
            "polling is active",
        );
        assert!(super::validate_diagnosis_coverage_gaps(&[fallback]).is_err());
    }

    #[test]
    fn diagnosis_rejects_empty_and_whitespace_coverage_identity_fields() {
        for (source, reason, field) in [
            ("", "missing reason", "source"),
            ("   ", "missing reason", "source"),
            ("\t\n", "missing reason", "source"),
            ("source", "", "reason"),
            ("source", "   ", "reason"),
            ("source", "\r\t", "reason"),
        ] {
            let gap = super::super::models::EvtxCoverageGap::new(
                source,
                super::super::models::EvtxCoverageGapKind::Missing,
                reason,
            );
            let error = super::validate_diagnosis_coverage_gaps(&[gap])
                .expect_err("blank coverage identity fields must be rejected");
            assert!(
                error.contains(field),
                "validation error should identify the blank {field}: {error}"
            );
        }
    }

    #[test]
    fn diagnosis_rejects_oversized_provider_message_identity() {
        let mut gap = super::super::models::EvtxCoverageGap::new(
            "Application",
            super::super::models::EvtxCoverageGapKind::Provider,
            "provider description unavailable",
        );
        gap.provider_message = Some(Box::new(super::super::models::ProviderMessageCoverage {
            provider: "x".repeat(super::MAX_DIAGNOSIS_STRING_BYTES + 1),
            stage: super::super::models::ProviderMessageStage::FormatMessage,
            error_code: 15_027,
        }));

        let error = super::validate_diagnosis_coverage_gaps(&[gap])
            .expect_err("oversized provider identity must be rejected");

        assert!(error.contains("coverage provider"));
        assert!(error.contains("diagnosis limit"));
    }

    #[test]
    fn diagnosis_bounds_unread_channel_identity() {
        let mut gap = super::super::models::EvtxCoverageGap::new(
            "Application",
            super::super::models::EvtxCoverageGapKind::AccessDenied,
            "access denied",
        );
        gap.unread_channel = Some("x".repeat(super::MAX_DIAGNOSIS_STRING_BYTES));
        super::validate_diagnosis_coverage_gaps(&[gap.clone()])
            .expect("the exact per-string limit is accepted");
        gap.unread_channel.as_mut().unwrap().push('x');
        let error = super::validate_diagnosis_coverage_gaps(&[gap])
            .expect_err("oversized unread channel identity must be rejected");
        assert!(error.contains("coverage unread channel"));
    }

    #[test]
    fn diagnosis_counts_unread_channels_toward_total_input() {
        let mut gap = super::super::models::EvtxCoverageGap::new(
            "Application",
            super::super::models::EvtxCoverageGapKind::AccessDenied,
            "access denied",
        );
        gap.unread_channel = Some("x".repeat(super::MAX_DIAGNOSIS_STRING_BYTES));
        let gap_count = super::MAX_DIAGNOSIS_TOTAL_INPUT_BYTES / super::MAX_DIAGNOSIS_STRING_BYTES;
        let gaps = vec![gap; gap_count];
        super::validate_diagnosis_coverage_gaps(&gaps[..gap_count - 1])
            .expect("coverage below the aggregate byte limit is accepted");
        let error = super::validate_diagnosis_coverage_gaps(&gaps)
            .expect_err("unread channels must count toward the aggregate byte limit");
        assert!(error.contains("diagnosis input exceeds"));
    }

    #[test]
    fn diagnosis_rejects_noncanonical_or_oversized_coverage_event_id_text() {
        for value in ["00042".to_string(), "9".repeat(256 * 1024)] {
            let mut gap = super::super::models::EvtxCoverageGap::new(
                "Application",
                super::super::models::EvtxCoverageGapKind::Record,
                "record unavailable",
            );
            gap.event_record_id_text = Some(value);

            let error = super::validate_diagnosis_coverage_gaps(&[gap])
                .expect_err("untrusted coverage identity text must be bounded and canonical");

            assert!(error.contains("coverage event ID text"));
        }
    }

    #[test]
    fn diagnosis_validates_the_remote_coverage_qualifier() {
        let kind = super::EvtxCoverageGapKind::TailDelivery;
        let machine = "LAB-TAIL-A";
        let mut gap = super::EvtxCoverageGap::new(
            "LAB-TAIL-A/Microsoft-Windows-AAD/Operational",
            kind,
            "live tail delivery failed",
        );
        gap.remote_machine = Some(machine.into());
        super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();

        for (machine, source) in [
            ("", "/Security"),
            (" LAB-TAIL-A", " LAB-TAIL-A/Security"),
            ("LAB-TAIL-A", "lab-tail-a/Security"),
            ("LAB-TAIL-A", "LAB-TAIL-AB/Security"),
            ("LAB-TAIL-A", "LAB-TAIL-A/"),
            ("LAB-TAIL-A/Other", "LAB-TAIL-A/Other/Security"),
            ("\\LAB-TAIL-A", "\\LAB-TAIL-A/Security"),
            ("LAB\nTAIL-A", "LAB\nTAIL-A/Security"),
        ] {
            gap.remote_machine = Some(machine.into());
            gap.source = source.into();
            assert!(super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).is_err());
        }

        gap.remote_machine = Some("x".repeat(super::MAX_DIAGNOSIS_STRING_BYTES + 1));
        gap.source = format!("{}/Security", gap.remote_machine.as_deref().unwrap());
        assert!(super::validate_diagnosis_coverage_gaps(&[gap]).is_err());
    }

    #[test]
    fn diagnosis_keeps_a_count_equal_to_the_remote_machine_name() {
        let mut gap = super::EvtxCoverageGap::tail_diagnostics_summary("18/Security", 18);
        gap.remote_machine = Some("18".into());
        super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();

        let finding = super::diagnosis_finding_for_gap(gap);
        assert_eq!(
            finding.summary,
            "18 additional live tail diagnostics were coalesced"
        );
        assert_eq!(
            finding.coverage_gaps[0].detail,
            "18 additional live tail diagnostics were coalesced"
        );
        assert_ne!(finding.coverage_gaps[0].source, "18/Security");
    }

    #[test]
    fn diagnosis_masks_an_ascii_case_variant_at_the_end_of_a_sentence() {
        let machine = "LAB-TAIL-A";
        let mut gap = super::EvtxCoverageGap::new(
            "LAB-TAIL-A/Security",
            super::EvtxCoverageGapKind::AccessDenied,
            "Could not reach lab-tail-a. LAB-TAIL-AX and LAB-TAIL-A.example are separate.",
        );
        gap.remote_machine = Some(machine.into());
        super::validate_diagnosis_coverage_gaps(std::slice::from_ref(&gap)).unwrap();
        let finding = super::diagnosis_finding_for_gap(gap);
        assert_eq!(
            finding.summary,
            "Could not reach [redacted]. LAB-TAIL-AX and LAB-TAIL-A.example are separate."
        );
    }

    #[test]
    fn diagnosis_accepts_exact_text_for_unsafe_coverage_event_id() {
        let exact = "9007199254740993";
        let mut gap = super::super::models::EvtxCoverageGap::new(
            "Application",
            super::super::models::EvtxCoverageGapKind::Provider,
            "provider description unavailable",
        );
        // The JavaScript numeric transport can be rounded; exact text is authoritative above the
        // safe-integer boundary.
        gap.event_record_id = Some(9_007_199_254_740_992);
        gap.event_record_id_text = Some(exact.to_string());

        super::validate_diagnosis_coverage_gaps(&[gap.clone()]).unwrap();
        let finding = super::diagnosis_finding_for_gap(gap);

        assert!(finding.summary.contains(exact));
    }

    #[test]
    fn diagnosis_classifies_timeline_coverage_reasons() {
        let cases = [
            (
                "conflicting explicit identity aliases for activityId",
                cmtraceopen_parser::diagnosis::CoverageState::Skipped,
            ),
            (
                "process start identity was present but its timestamp was invalid",
                cmtraceopen_parser::diagnosis::CoverageState::Malformed,
            ),
            (
                "process start identity was unavailable for a nonzero process id",
                cmtraceopen_parser::diagnosis::CoverageState::Absent,
            ),
            (
                "process start identity requires a nonzero process id",
                cmtraceopen_parser::diagnosis::CoverageState::Absent,
            ),
            (
                "multiple exact identity candidates remain: event-2, event-3",
                cmtraceopen_parser::diagnosis::CoverageState::Skipped,
            ),
            (
                "no explicit identity keys were present; timestamp-only correlation is not causal",
                cmtraceopen_parser::diagnosis::CoverageState::Skipped,
            ),
            (
                "only secondary identity was present; correlation remains low confidence",
                cmtraceopen_parser::diagnosis::CoverageState::Skipped,
            ),
            (
                "machine identity unavailable; exact correlation is restricted",
                cmtraceopen_parser::diagnosis::CoverageState::Absent,
            ),
            (
                "exact activityid identity group exceeds the 256-member correlation limit",
                cmtraceopen_parser::diagnosis::CoverageState::Capped,
            ),
            (
                "secondary process identity group exceeds the 256-member correlation limit",
                cmtraceopen_parser::diagnosis::CoverageState::Capped,
            ),
            (
                "correlation relation budget of 25000 was reached",
                cmtraceopen_parser::diagnosis::CoverageState::Capped,
            ),
            (
                "unrecognized correlation note",
                cmtraceopen_parser::diagnosis::CoverageState::Unsupported,
            ),
        ];

        for (reason, expected) in cases {
            assert_eq!(super::timeline_coverage_state(reason), expected, "{reason}");
        }
    }

    #[test]
    fn diagnosis_timeline_coverage_precedence_prefers_conflicts() {
        assert_eq!(
            super::timeline_coverage_state(
                "conflicting explicit identity aliases for invalid processStartTime"
            ),
            cmtraceopen_parser::diagnosis::CoverageState::Skipped
        );
    }

    #[test]
    fn command_contract_rejects_placeholder_successes() {
        let source = include_str!("commands.rs");
        let guarded_surface = source
            .split("fn command_contract_rejects_placeholder_successes()")
            .next()
            .expect("guard test function name must exist");
        let normalized = guarded_surface.split_whitespace().collect::<String>();
        let forbidden = [
            ["Ok(", "vec![]", ")"].concat(),
            ["Ok(", "Vec::new()", ")"].concat(),
            ["Ok(", "0", ")"].concat(),
        ];

        for pattern in forbidden {
            assert!(
                !normalized.contains(pattern.as_str()),
                "event-log command surface contains placeholder success: {pattern}"
            );
        }
    }

    #[test]
    fn command_contract_allows_struct_field_initializers_when_not_returned_as_placeholders() {
        let normalized =
            "EvtxParseResult{coverage:Vec::new(),archive_members:vec![],total_records:0}";

        for pattern in [
            ["Ok(", "vec![]", ")"].concat(),
            ["Ok(", "Vec::new()", ")"].concat(),
            ["Ok(", "0", ")"].concat(),
        ] {
            assert!(
                !normalized.contains(pattern.as_str()),
                "field initializer was misclassified as placeholder success: {pattern}"
            );
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn remote_enumeration_is_explicitly_unsupported_outside_windows() {
        let result = tauri::async_runtime::block_on(super::evtx_enumerate_remote_channels(
            "lab-host".to_string(),
        ));
        let failure = result.expect_err("remote enumeration must be unsupported");
        assert_eq!(failure.kind, super::EvtxCoverageGapKind::Record);
        assert_eq!(
            failure.reason,
            "Remote event log queries are only available on Windows."
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn remote_channel_clear_reports_structured_unsupported_result() {
        let result = tauri::async_runtime::block_on(super::evtx_clear_channel(
            "Application".to_string(),
            true,
            Some("remote-host".to_string()),
        ))
        .expect("portable clear command should return a structured result");
        assert_eq!(result.channel, "Application");
        assert!(matches!(
            result.result,
            super::super::models::EvtxClearStatus::Unsupported { .. }
        ));
    }

    #[test]
    fn channel_clear_never_runs_without_confirmation() {
        let result = tauri::async_runtime::block_on(super::evtx_clear_channel(
            "Application".to_string(),
            false,
            Some("remote-host".to_string()),
        ))
        .expect("cancelled clear should be a result, not an IPC failure");
        assert!(matches!(
            result.result,
            super::super::models::EvtxClearStatus::Cancelled
        ));
    }

    #[test]
    fn query_boundary_rejects_empty_or_controlled_channels() {
        let empty = vec!["   ".to_string()];
        assert!(super::validate_query_channels(&empty)
            .expect_err("blank channel names must be rejected")
            .contains("must not be empty"));

        let controlled = vec!["Application\n".to_string()];
        assert!(super::validate_query_channels(&controlled)
            .expect_err("control characters must be rejected")
            .contains("control characters"));
    }

    #[test]
    fn query_boundary_rejects_excessive_channel_fanout() {
        let channels = (0..=super::MAX_QUERY_CHANNELS)
            .map(|index| format!("Channel-{index}"))
            .collect::<Vec<_>>();
        assert!(super::validate_query_channels(&channels)
            .expect_err("excessive channel fanout must be rejected")
            .contains("at most"));
    }
    #[test]
    fn request_boundary_rejects_unbounded_request_ids() {
        assert!(super::validate_request_id("")
            .expect_err("empty request IDs must be rejected")
            .contains("must not be empty"));
        assert!(super::validate_request_id("request\nid")
            .expect_err("control characters must be rejected")
            .contains("control characters"));
        let oversized = "r".repeat(super::MAX_REQUEST_ID_CHARS + 1);
        assert!(super::validate_request_id(&oversized)
            .expect_err("oversized request IDs must be rejected")
            .contains("at most"));
    }
}
