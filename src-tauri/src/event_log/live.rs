#[cfg(target_os = "windows")]
use std::collections::HashMap;
#[cfg(any(target_os = "windows", test))]
use std::collections::{HashSet, VecDeque};
#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "windows")]
use std::hash::{Hash, Hasher};

#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(target_os = "windows")]
use std::sync::{Arc, LazyLock, Mutex};
#[cfg(target_os = "windows")]
use std::thread;
#[cfg(target_os = "windows")]
use std::time::Duration;

#[cfg(target_os = "windows")]
use super::comparison_projection::{ComparisonProjection, QueryBatch};
#[cfg(any(target_os = "windows", test))]
use super::event_node::{extract_event_data, extract_system_fields, parse_event_xml};
use super::models::{
    ChannelEnabledState, EvtxChannelInfo, EvtxCoverageGap, EvtxCoverageGapKind, EvtxRecord,
};
#[cfg(target_os = "windows")]
use super::models::{ChannelSourceType, EvtxClearResult, EvtxClearStatus};
// Only the Windows-only provider-message recovery path and its tests name this type, so it is
// imported under the same gate: importing it unconditionally warns on macOS and Linux builds.
#[cfg(any(target_os = "windows", test))]
use super::models::EvtxField;
#[cfg(any(target_os = "windows", test))]
use super::models::{
    EvtxLiveMode, EvtxTailBatch, EvtxTailStatus, ProviderMessageCoverage, ProviderMessageStage,
};
#[cfg(any(target_os = "windows", test))]
use super::parser::DescriptionOutcome;
use super::provider_db::ProviderStore;
use super::query_failure::ChannelQueryError;
#[cfg(any(target_os = "windows", test))]
use super::query_failure::{
    channel_failure_kind, is_access_refusal, is_remote_credential_refusal, live_access_refused,
};
#[cfg(target_os = "windows")]
use cmtraceopen_parser::event_query::build_query;
use cmtraceopen_parser::event_query::EventQueryFilter;
use cmtraceopen_parser::eventmap::MapRegistry;

#[cfg(target_os = "windows")]
use tauri::{AppHandle, Emitter};

#[cfg(target_os = "windows")]
use windows::core::PWSTR;
#[cfg(target_os = "windows")]
use windows::core::{Error, HSTRING, PCWSTR};
#[cfg(target_os = "windows")]
use windows::Win32::System::EventLog::{
    EvtChannelConfigEnabled, EvtClearLog, EvtClose, EvtFormatMessage, EvtFormatMessageEvent,
    EvtGetChannelConfigProperty, EvtGetQueryInfo, EvtNext, EvtOpenChannelConfig,
    EvtOpenPublisherMetadata, EvtOpenSession, EvtQuery, EvtQueryChannelPath, EvtQueryNames,
    EvtQueryReverseDirection, EvtQueryStatuses, EvtQueryTolerateQueryErrors, EvtRender,
    EvtRenderEventXml, EvtRpcLogin, EvtRpcLoginAuthDefault, EvtSubscribe,
    EvtSubscribeActionDeliver, EvtSubscribeActionError, EvtSubscribeToFutureEvents,
    EvtSubscribeTolerateQueryErrors, EvtVarTypeBoolean, EVT_HANDLE, EVT_RPC_LOGIN,
    EVT_SUBSCRIBE_CALLBACK, EVT_SUBSCRIBE_NOTIFY_ACTION,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::EventLog::{
    EvtVarTypeString, EvtVarTypeUInt32, EVT_VARIANT, EVT_VARIANT_TYPE_ARRAY,
};

/// Event handles fetched per `EvtNext` call.
///
/// Each call is a round trip to the Event Log service, so this is the dominant cost of a scan.
/// FullEventLogView hardcodes 1, paying one round trip per event. The API accepts up to 1024;
/// 256 keeps the per-call array modest while cutting round trips by that factor.
#[cfg(any(target_os = "windows", test))]
const EVENT_FETCH_BATCH: usize = 256;

/// Cancellation flag for callers that never cancel. The non-streamed query helpers and the
/// example scanner read this, so their loops never stop early while the streaming path used by
/// the application hands each request its own flag.
#[cfg(target_os = "windows")]
static NEVER_CANCELLED: AtomicBool = AtomicBool::new(false);

/// Smallest batch to fall back to before treating the channel as unreadable.
///
/// Some channels reject a 256-handle request with `RPC_S_INVALID_BOUND`. Measuring a full scan
/// found one doing exactly that, and the loop's response was to stop reading and return what it
/// already had as a complete result. Halving down to this floor reads the channel instead.
#[cfg(target_os = "windows")]
const MIN_FETCH_BATCH: usize = 8;

/// What one channel yielded, including why anything is missing from it.
///
/// The records used to be returned on their own, which left no way to say "this channel was read,
/// but not all of it". A partial read then reported as a complete one: the caller saw `Ok`, counted
/// the events, and showed a channel that looked fully loaded. Events that were never fetched are
/// indistinguishable on screen from events that do not exist.
#[derive(Default)]
pub struct ChannelScan {
    /// Records the caller did not take. Empty for a caller that streamed every batch away.
    pub records: Vec<EvtxRecord>,
    /// Records in successfully accepted batches, including rows drained by a streaming caller.
    ///
    /// Separate from `records.len()` because a streaming caller empties that vector as it goes.
    /// Reporting the length instead would tell the frontend a fully read channel held no events,
    /// which is the same wrong answer as a channel that failed.
    pub delivered: usize,
    /// What is missing and why. Empty means the channel was read whole.
    pub gaps: Vec<ScanGap>,
    /// Description failures for records that were still delivered successfully.
    pub provider_gaps: Vec<EvtxCoverageGap>,
    /// True when the read stopped because the operator cancelled the request. The records and
    /// counts still describe what was fetched; the channel as a whole was deliberately not read.
    pub cancelled: bool,
}

impl ChannelScan {
    #[cfg(any(target_os = "windows", test))]
    fn deliver_batch(
        &mut self,
        mut batch: super::comparison_projection::QueryBatch,
        provider_gaps: Vec<EvtxCoverageGap>,
        on_progress: impl Fn(usize, Option<usize>),
        mut on_batch: impl FnMut(&mut super::comparison_projection::QueryBatch) -> Result<(), String>,
    ) -> bool {
        // Streaming consumers can drain either vector before reporting a failure.
        let count = batch.len();
        if on_batch(&mut batch).is_err() {
            push_bounded_scan_gap(
                &mut self.gaps,
                ScanGap::record(format!(
                    "Event batch delivery failed after {} delivered events. The channel may hold more.",
                    self.delivered
                )),
            );
            return false;
        }
        self.provider_gaps.extend(provider_gaps);
        self.delivered += count;
        self.records.append(&mut batch.records);
        on_progress(self.delivered, None);
        true
    }

    #[cfg(any(target_os = "windows", test))]
    fn finish_comparison_retention(
        &mut self,
        channel: &str,
        from: Option<&str>,
        stop_requested: bool,
        oldest_retained: impl FnOnce() -> Option<String>,
    ) {
        let Some(from) = from else { return };
        if self.cancelled || stop_requested {
            self.cancelled = true;
            return;
        }
        let unread = self.is_entirely_unread()
            && self.gaps.iter().any(|gap| {
                gap.read_failure_path
                    .as_deref()
                    .is_some_and(|path| path.eq_ignore_ascii_case(channel))
            });
        if !unread {
            let oldest = oldest_retained();
            self.note_comparison_retention(channel, from, oldest.as_deref());
        }
    }

    pub fn is_entirely_unread(&self) -> bool {
        self.delivered == 0
            && !self.cancelled
            && self.gaps.iter().all(|gap| gap.read_failure_path.is_some())
    }
    #[cfg(any(target_os = "windows", test))]
    fn with_configuration(
        self,
        stop_requested: bool,
        probe: impl FnOnce() -> ChannelEnabledState,
    ) -> (Self, ChannelEnabledState) {
        let state = if self.cancelled || stop_requested {
            ChannelEnabledState::Unknown
        } else {
            probe()
        };
        (self, state)
    }

    /// Mark the start of a comparison as unverified unless the retained log reaches it.
    /// A younger log alone cannot distinguish inactivity from discarded history.
    pub fn note_comparison_retention(&mut self, channel: &str, from: &str, oldest: Option<&str>) {
        let start = from.parse::<jiff::Timestamp>().ok();
        let first = oldest
            .and_then(|time| time.parse::<jiff::Timestamp>().ok())
            .filter(|time| time.as_millisecond() > 0);
        let reason = match (start, first) {
            (Some(start), Some(first)) if first <= start => return,
            (Some(_), Some(_)) => "the oldest retained event is newer than the comparison start",
            _ => "the oldest retained event time could not be verified",
        };
        push_bounded_scan_gap(
            &mut self.gaps,
            ScanGap::record(format!(
                "{channel}: {reason}. Earlier events may be missing."
            )),
        );
    }
}

#[cfg(target_os = "windows")]
fn oldest_retained_time(session: Option<EVT_HANDLE>, channel: &HSTRING) -> Option<String> {
    use windows::Win32::System::EventLog::EvtQueryForwardDirection;

    // Use the same session and channel, independently of all comparison filters.
    let query = OwnedEvtHandle::new(unsafe {
        EvtQuery(
            session,
            channel,
            &HSTRING::from("*"),
            EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
        )
        .ok()?
    });
    let mut handles = [0isize];
    let mut returned = 0;
    unsafe { EvtNext(query.raw(), &mut handles, 1_000, 0, &mut returned) }.ok()?;
    if returned != 1 {
        return None;
    }
    let event = OwnedEvtHandle::new(EVT_HANDLE(handles[0]));
    let xml = render_event_xml(event.raw()).ok()?;
    let parsed = parse_event_xml(&xml).ok()?;
    extract_system_fields(&parsed).time_created
}

/// One reason part of a channel is missing from a scan, with the coverage kind it reports.
///
/// The kind is decided where the Windows error code is still in hand. Recovering it later from the
/// message would mean matching localized text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanGap {
    pub kind: EvtxCoverageGapKind,
    /// Exact qualified path for a failure reported by the Windows Event Log service.
    pub read_failure_path: Option<String>,
    /// Operator-facing explanation, prefixed with the channel path it describes.
    pub message: String,
    pub coalesced_count: u128,
}

impl ScanGap {
    /// Records the channel holds that this view does not show.
    pub fn record(message: String) -> Self {
        Self {
            kind: EvtxCoverageGapKind::Record,
            read_failure_path: None,
            message,
            coalesced_count: 0,
        }
    }

    /// A read the service stopped partway. A refusal reports as one; any other failure, or one
    /// without a code, is a record gap.
    #[cfg(any(target_os = "windows", test))]
    pub fn read_stopped(failure: ChannelQueryError, source: &str, remote: bool) -> Self {
        Self {
            kind: failure.coverage_kind(remote, EvtxCoverageGapKind::Record),
            read_failure_path: failure.code.map(|_| source.to_string()),
            message: failure.message,
            coalesced_count: 0,
        }
    }

    pub fn to_coverage(
        &self,
        source: &str,
        channel: &str,
        entirely_unread: bool,
    ) -> EvtxCoverageGap {
        let reported_source = self.read_failure_path.as_deref().unwrap_or(source);
        let reason = self
            .message
            .strip_prefix(&format!("{reported_source}: "))
            .unwrap_or(&self.message);
        let mut coverage = EvtxCoverageGap::new(reported_source, self.kind, reason);
        if entirely_unread
            && self
                .read_failure_path
                .as_deref()
                .is_some_and(|path| path.eq_ignore_ascii_case(source))
        {
            coverage.unread_channel = Some(channel.to_string());
        }
        coverage
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct QueryPathStatus {
    pub(super) path: String,
    pub(super) status: u32,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum QueryStatusInspection {
    Available(Vec<QueryPathStatus>),
    Unavailable { path: String, detail: String },
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn append_query_status_gaps(
    remote: bool,
    scan: &mut ChannelScan,
    inspection: &QueryStatusInspection,
) {
    match inspection {
        QueryStatusInspection::Available(statuses) => {
            for status in statuses.iter().filter(|status| status.status != 0) {
                push_bounded_scan_gap(
                    &mut scan.gaps,
                    ScanGap {
                        kind: channel_failure_kind(
                            status.status,
                            remote,
                            EvtxCoverageGapKind::Record,
                        ),
                        read_failure_path: Some(status.path.clone()),
                        message: format!(
                            "{}: the Event Log service {}",
                            status.path,
                            describe_query_status(status.status)
                        ),
                        coalesced_count: 0,
                    },
                );
            }
        }
        // Not a refusal of the channel, whatever code the inspection failed with: the query ran,
        // and only its per-path status could not be read back.
        QueryStatusInspection::Unavailable { path, detail } => {
            push_bounded_scan_gap(
                &mut scan.gaps,
                ScanGap::record(format!(
                    "{path}: query status could not be inspected after EvtQuery; channel completeness is unknown ({detail})"
                )),
            );
        }
    }
}

#[cfg(any(target_os = "windows", test))]
fn describe_query_status(status: u32) -> String {
    match status {
        5 => "refused the channel query (Windows error 5: Access is denied)".to_string(),
        1314 => "refused the channel query (Windows error 1314: A required privilege is not held by the client)".to_string(),
        code => format!("reported a channel query failure (Windows error {code})"),
    }
}

#[cfg(target_os = "windows")]
const EVT_VARIANT_ARRAY_TYPE_MASK: u32 = EVT_VARIANT_TYPE_ARRAY;

// Bound query metadata independently of the Intune event XML acquisition limit.
// Event Log queries are also compiled without the intune-diagnostics feature.
#[cfg(any(target_os = "windows", test))]
const MAX_QUERY_INFO_VARIANT_BYTES: usize = 512 * 1024;

#[cfg(any(target_os = "windows", test))]
fn next_query_info_buffer_len(current_bytes: usize, required_bytes: u32) -> Result<usize, String> {
    let required_bytes = required_bytes as usize;
    if required_bytes > MAX_QUERY_INFO_VARIANT_BYTES {
        return Err(format!(
            "EvtGetQueryInfo returned a {required_bytes}-byte property buffer, exceeding the {MAX_QUERY_INFO_VARIANT_BYTES}-byte Event Log size limit"
        ));
    }
    let next_bytes = required_bytes
        .max(current_bytes.saturating_mul(2))
        .min(MAX_QUERY_INFO_VARIANT_BYTES);
    if next_bytes <= current_bytes {
        return Err(format!(
            "EvtGetQueryInfo could not grow its property buffer within the {MAX_QUERY_INFO_VARIANT_BYTES}-byte Event Log size limit"
        ));
    }
    Ok(next_bytes)
}

#[cfg(target_os = "windows")]
fn query_info_variant(
    query_handle: EVT_HANDLE,
    property_id: windows::Win32::System::EventLog::EVT_QUERY_PROPERTY_ID,
) -> Result<Vec<u8>, Error> {
    let mut buffer = vec![0u8; std::mem::size_of::<EVT_VARIANT>()];
    loop {
        let mut used = 0u32;
        let result = unsafe {
            EvtGetQueryInfo(
                query_handle,
                property_id,
                buffer.len() as u32,
                Some(buffer.as_mut_ptr().cast::<EVT_VARIANT>()),
                &mut used,
            )
        };
        match result {
            Ok(()) => {
                buffer.truncate(used as usize);
                return Ok(buffer);
            }
            Err(error) if is_insufficient_buffer(&error) && used > buffer.len() as u32 => {
                let next_len = next_query_info_buffer_len(buffer.len(), used)
                    .map_err(|detail| Error::new(error.code(), detail))?;
                buffer.resize(next_len, 0);
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(target_os = "windows")]
fn inspect_query_statuses(
    query_handle: EVT_HANDLE,
    coverage_channel: &str,
    remote_machine: Option<&str>,
    remote: bool,
) -> QueryStatusInspection {
    let names = match query_info_variant(query_handle, EvtQueryNames) {
        Ok(buffer) => buffer,
        Err(error) => {
            return QueryStatusInspection::Unavailable {
                path: coverage_channel.to_string(),
                detail: format_source_error("EvtGetQueryInfo(EvtQueryNames)", &error, remote),
            };
        }
    };
    let statuses = match query_info_variant(query_handle, EvtQueryStatuses) {
        Ok(buffer) => buffer,
        Err(error) => {
            return QueryStatusInspection::Unavailable {
                path: coverage_channel.to_string(),
                detail: format_source_error("EvtGetQueryInfo(EvtQueryStatuses)", &error, remote),
            };
        }
    };
    match decode_query_path_statuses(&names, &statuses, coverage_channel, remote_machine) {
        Ok(statuses) => QueryStatusInspection::Available(statuses),
        Err(detail) => QueryStatusInspection::Unavailable {
            path: coverage_channel.to_string(),
            detail,
        },
    }
}

#[cfg(target_os = "windows")]
fn decode_query_path_statuses(
    names_buffer: &[u8],
    statuses_buffer: &[u8],
    coverage_channel: &str,
    remote_machine: Option<&str>,
) -> Result<Vec<QueryPathStatus>, String> {
    let names = unsafe { decode_query_name_array(names_buffer)? };
    let statuses = unsafe { decode_query_status_array(statuses_buffer)? };
    decode_query_path_status_list(names, statuses, coverage_channel, remote_machine)
}

#[cfg(any(target_os = "windows", test))]
pub(super) fn decode_query_path_status_list(
    names: Vec<String>,
    statuses: Vec<u32>,
    coverage_channel: &str,
    remote_machine: Option<&str>,
) -> Result<Vec<QueryPathStatus>, String> {
    if names.len() != statuses.len() {
        return Err(format!(
            "EvtGetQueryInfo returned {} query paths but {} statuses",
            names.len(),
            statuses.len()
        ));
    }
    if names.is_empty() {
        return Err(
            "EvtGetQueryInfo returned no query paths or statuses; channel completeness is unknown"
                .to_string(),
        );
    }
    if names.iter().any(|path| path.trim().is_empty()) {
        return Err(
            "EvtGetQueryInfo returned an empty query path; channel completeness is unknown"
                .to_string(),
        );
    }
    Ok(names
        .into_iter()
        .zip(statuses)
        .map(|(path, status)| QueryPathStatus {
            path: qualify_query_status_path(&path, coverage_channel, remote_machine),
            status,
        })
        .collect())
}

#[cfg(target_os = "windows")]
unsafe fn decode_query_name_array(buffer: &[u8]) -> Result<Vec<String>, String> {
    let variant = first_query_info_variant(buffer)?;
    let expected = (EvtVarTypeString.0 as u32) | EVT_VARIANT_ARRAY_TYPE_MASK;
    if variant.Type != expected {
        return Err(format!(
            "EvtGetQueryInfo(EvtQueryNames) returned unexpected variant type {}",
            variant.Type
        ));
    }
    let count = variant.Count as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    let names = variant.Anonymous.StringArr;
    if names.is_null() {
        return Err("EvtGetQueryInfo(EvtQueryNames) returned a null string array".to_string());
    }
    Ok(std::slice::from_raw_parts(names, count)
        .iter()
        .map(|value| pwstr_to_string(*value))
        .collect())
}

#[cfg(target_os = "windows")]
unsafe fn decode_query_status_array(buffer: &[u8]) -> Result<Vec<u32>, String> {
    let variant = first_query_info_variant(buffer)?;
    let expected = (EvtVarTypeUInt32.0 as u32) | EVT_VARIANT_ARRAY_TYPE_MASK;
    if variant.Type != expected {
        return Err(format!(
            "EvtGetQueryInfo(EvtQueryStatuses) returned unexpected variant type {}",
            variant.Type
        ));
    }
    let count = variant.Count as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    let statuses = variant.Anonymous.UInt32Arr;
    if statuses.is_null() {
        return Err("EvtGetQueryInfo(EvtQueryStatuses) returned a null status array".to_string());
    }
    Ok(std::slice::from_raw_parts(statuses, count).to_vec())
}

#[cfg(target_os = "windows")]
unsafe fn first_query_info_variant(buffer: &[u8]) -> Result<&EVT_VARIANT, String> {
    if buffer.len() < std::mem::size_of::<EVT_VARIANT>() {
        return Err("EvtGetQueryInfo returned an undersized property buffer".to_string());
    }
    Ok(&*(buffer.as_ptr().cast::<EVT_VARIANT>()))
}

pub(super) fn remote_host_key(machine: &str) -> &str {
    machine
        .strip_suffix('.')
        .filter(|name| name.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '-' | '_')))
        .unwrap_or(machine)
}

#[cfg(any(target_os = "windows", test))]
fn qualify_query_status_path(
    path: &str,
    coverage_channel: &str,
    remote_machine: Option<&str>,
) -> String {
    let path = path.trim();
    if let Some(machine) = remote_machine {
        let prefix = format!("{machine}/");
        let requested = coverage_channel.strip_prefix(&prefix);
        // A bare channel can itself contain a slash.
        if requested.is_some_and(|channel| path.eq_ignore_ascii_case(channel)) {
            return coverage_channel.to_string();
        }
        let channel = match path.split_once('/') {
            Some((host, channel))
                if remote_host_key(host).eq_ignore_ascii_case(remote_host_key(machine)) =>
            {
                channel
            }
            Some(_) => return path.to_string(),
            None => path,
        };
        if requested.is_some_and(|name| channel.eq_ignore_ascii_case(name)) {
            return coverage_channel.to_string();
        }
        return format!("{prefix}{channel}");
    } else if path.eq_ignore_ascii_case(coverage_channel) {
        return coverage_channel.to_string();
    }
    path.to_string()
}

#[cfg(target_os = "windows")]
fn pwstr_to_string(value: PWSTR) -> String {
    let raw = value.0;
    if raw.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *raw.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(raw, len))
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NativeProviderFailure {
    stage: ProviderMessageStage,
    error_code: u32,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Default)]
struct MessageRenderOutcome {
    message: Option<String>,
    provider_gaps: Vec<EvtxCoverageGap>,
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
struct TailDelivery {
    record: EvtxRecord,
    provider_gaps: Vec<EvtxCoverageGap>,
}

#[cfg(any(target_os = "windows", test))]
impl TailDelivery {
    fn into_pending_parts(self) -> (EvtxRecord, Vec<EvtxCoverageGap>) {
        (self.record, self.provider_gaps)
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
struct PollingTailProjection {
    records: Vec<EvtxRecord>,
    coverage_gaps: Vec<EvtxCoverageGap>,
}

#[cfg(any(target_os = "windows", test))]
impl PollingTailProjection {
    fn is_empty(&self) -> bool {
        self.records.is_empty() && self.coverage_gaps.is_empty()
    }

    fn into_batch(self, request_id: &str, channel: &str, sequence: u64) -> EvtxTailBatch {
        EvtxTailBatch {
            request_id: request_id.to_string(),
            channel: channel.to_string(),
            sequence,
            mode: EvtxLiveMode::Polling,
            records: self.records,
            coverage_gaps: self.coverage_gaps,
        }
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ProviderGapKey {
    Native(String, ProviderMessageStage),
    Other(String, EvtxCoverageGapKind, String),
}

/// Distinct provider failures remembered for one active tail.
///
/// A tail can remain active indefinitely. Keeping four times the 256-entry delivery diagnostic
/// budget suppresses recurring provider noise across batches without letting that lifetime turn
/// the deduplication index into an unbounded cache.
#[cfg(any(target_os = "windows", test))]
const MAX_PROVIDER_GAP_DEDUP_ENTRIES: usize = 1024;

#[cfg(any(target_os = "windows", test))]
#[derive(Debug)]
struct ProviderGapDedup {
    seen: HashSet<ProviderGapKey>,
    /// Present only for persistent tails; finite scans retain every key until the scan ends.
    tail_insertion_order: Option<VecDeque<ProviderGapKey>>,
}

#[cfg(any(target_os = "windows", test))]
impl ProviderGapDedup {
    fn exact_scan() -> Self {
        Self {
            seen: HashSet::new(),
            tail_insertion_order: None,
        }
    }

    fn persistent_tail() -> Self {
        Self {
            seen: HashSet::new(),
            tail_insertion_order: Some(VecDeque::new()),
        }
    }

    fn keep(&mut self, gap: &EvtxCoverageGap) -> bool {
        let key = match &gap.provider_message {
            Some(context) => {
                ProviderGapKey::Native(context.provider.trim().to_lowercase(), context.stage)
            }
            None => ProviderGapKey::Other(gap.source.clone(), gap.kind, gap.reason.clone()),
        };
        if !self.seen.insert(key.clone()) {
            return false;
        }
        if let Some(insertion_order) = &mut self.tail_insertion_order {
            insertion_order.push_back(key);
            if self.seen.len() > MAX_PROVIDER_GAP_DEDUP_ENTRIES {
                let oldest = insertion_order
                    .pop_front()
                    .expect("a newly inserted provider gap has an insertion-order entry");
                self.seen.remove(&oldest);
            }
        }
        true
    }
}

#[cfg(any(target_os = "windows", test))]
fn project_tail_delivery(
    record: EvtxRecord,
    provider_gaps: Vec<EvtxCoverageGap>,
    dedup: &mut ProviderGapDedup,
) -> TailDelivery {
    TailDelivery {
        record,
        provider_gaps: provider_gaps
            .into_iter()
            .filter(|gap| dedup.keep(gap))
            .collect(),
    }
}

#[cfg(any(target_os = "windows", test))]
fn project_polling_tail_scan(
    channel: &str,
    source: &str,
    scan: ChannelScan,
    dedup: &mut ProviderGapDedup,
) -> PollingTailProjection {
    let entirely_unread = scan.is_entirely_unread();
    let mut coverage_gaps = Vec::new();
    for gap in scan.gaps {
        let coverage = if gap.coalesced_count > 0 {
            EvtxCoverageGap::tail_diagnostics_summary(source, gap.coalesced_count)
        } else {
            gap.to_coverage(source, channel, entirely_unread)
        };
        push_bounded_tail_coverage_gap(&mut coverage_gaps, coverage, source);
    }
    for gap in scan.provider_gaps.into_iter().filter(|gap| dedup.keep(gap)) {
        push_bounded_tail_coverage_gap(&mut coverage_gaps, gap, source);
    }
    PollingTailProjection {
        records: scan.records,
        coverage_gaps,
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn provider_message_gap(
    source: &str,
    provider: &str,
    stage: ProviderMessageStage,
    error_code: u32,
) -> EvtxCoverageGap {
    let reason = format!(
        "provider message for {provider} could not be rendered at {} (Windows error \
         {error_code}); raw event data is shown instead",
        stage.api_name()
    );
    let mut gap = EvtxCoverageGap::new(source, EvtxCoverageGapKind::Provider, reason);
    gap.provider_message = Some(Box::new(ProviderMessageCoverage {
        provider: provider.to_string(),
        stage,
        error_code,
    }));
    gap
}

#[cfg(any(target_os = "windows", test))]
fn provider_database_gap(source: &str, provider: &str, error: String) -> EvtxCoverageGap {
    EvtxCoverageGap::new(
        source,
        EvtxCoverageGapKind::Provider,
        format!(
            "provider database lookup failed for {provider}: {error}; native message formatting \
             was attempted"
        ),
    )
}

#[cfg(any(target_os = "windows", test))]
fn provider_database_channel<'a>(
    system_channel: Option<&'a str>,
    queried_channel: &'a str,
) -> &'a str {
    system_channel.unwrap_or(queried_channel)
}

#[cfg(any(target_os = "windows", test))]
fn select_provider_message(
    described: Result<Option<DescriptionOutcome>, String>,
    source: &str,
    provider: &str,
    native: impl FnOnce() -> Result<Option<String>, NativeProviderFailure>,
) -> MessageRenderOutcome {
    let mut provider_gaps = match described {
        Ok(Some(DescriptionOutcome::Rendered(message))) => {
            return MessageRenderOutcome {
                message: Some(message),
                provider_gaps: Vec::new(),
            };
        }
        Err(error) => vec![provider_database_gap(source, provider, error)],
        Ok(None)
        | Ok(Some(DescriptionOutcome::MissingInsertions(_)))
        | Ok(Some(DescriptionOutcome::ChannelMetadataUnavailable { .. })) => Vec::new(),
    };
    let message = match native() {
        Ok(message) => message,
        Err(failure) => {
            provider_gaps.push(provider_message_gap(
                source,
                provider,
                failure.stage,
                failure.error_code,
            ));
            None
        }
    };
    MessageRenderOutcome {
        message,
        provider_gaps,
    }
}

/// Uses the event's own longest data value when Windows cannot open metadata for an
/// unregistered publisher. Some Windows components write complete human-readable descriptions
/// into Application event data under ad-hoc source names. In that case the description is present
/// in the event itself, so reporting it as unavailable is both noisy and inaccurate.
#[cfg(any(target_os = "windows", test))]
fn recover_unregistered_provider_message(outcome: &mut MessageRenderOutcome, fields: &[EvtxField]) {
    if outcome.message.is_some() {
        return;
    }
    let has_unregistered_publisher_failure = outcome.provider_gaps.iter().any(|gap| {
        gap.provider_message.as_deref().is_some_and(|failure| {
            failure.stage == ProviderMessageStage::OpenPublisherMetadata && failure.error_code == 2
        })
    });
    if !has_unregistered_publisher_failure {
        return;
    }
    let Some(message) = fields
        .iter()
        .map(|field| field.value.trim())
        .filter(|value| !value.is_empty())
        .max_by_key(|value| value.chars().count())
    else {
        return;
    };

    outcome.message = Some(message.to_string());
    outcome.provider_gaps.retain(|gap| {
        !gap.provider_message.as_deref().is_some_and(|failure| {
            failure.stage == ProviderMessageStage::OpenPublisherMetadata && failure.error_code == 2
        })
    });
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn format_coverage_gap(gap: &EvtxCoverageGap) -> String {
    format!("{}: {}", gap.source, gap.reason)
}

// ── RAII handle wrapper ─────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
struct OwnedEvtHandle(EVT_HANDLE);

#[cfg(target_os = "windows")]
impl OwnedEvtHandle {
    fn new(handle: EVT_HANDLE) -> Self {
        Self(handle)
    }
    fn raw(&self) -> EVT_HANDLE {
        self.0
    }
}

#[cfg(target_os = "windows")]
impl Drop for OwnedEvtHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}
#[cfg(target_os = "windows")]
pub fn normalize_remote_machine_name(machine: &str) -> Result<String, String> {
    let normalized = machine.trim().trim_start_matches('\\').to_string();
    if normalized.is_empty()
        || normalized.contains('/')
        || normalized.contains('\\')
        || normalized.contains('\0')
        || normalized.chars().any(char::is_control)
    {
        return Err("remote machine name must be a hostname or UNC computer name".to_string());
    }
    Ok(normalized)
}
#[cfg(target_os = "windows")]
fn remote_login(server: &mut [u16]) -> EVT_RPC_LOGIN {
    EVT_RPC_LOGIN {
        Server: PWSTR::from_raw(server.as_mut_ptr()),
        // Null credentials deliberately select the current Windows logon token. User-entered
        // passwords and tokens never cross this API boundary or enter persisted settings.
        User: PWSTR::null(),
        Domain: PWSTR::null(),
        Password: PWSTR::null(),
        Flags: EvtRpcLoginAuthDefault.0,
    }
}

#[cfg(target_os = "windows")]
fn open_remote_session(machine: &str) -> Result<(OwnedEvtHandle, String), ChannelQueryError> {
    let machine = normalize_remote_machine_name(machine)?;
    let mut server: Vec<u16> = machine.encode_utf16().chain(std::iter::once(0)).collect();
    let login = remote_login(&mut server);
    let session = unsafe {
        EvtOpenSession(
            EvtRpcLogin,
            &login as *const EVT_RPC_LOGIN as *const c_void,
            None,
            None,
        )
    }
    .map_err(|error| {
        channel_query_error(
            &error,
            format_remote_error(&format!("cannot open remote session to {machine}"), &error),
        )
    })?;
    Ok((OwnedEvtHandle::new(session), machine))
}

// ── Public API ──────────────────────────────────────────────────────────────

/// Enumerate all registered Windows Event Log channels on the local system.
#[cfg(target_os = "windows")]
pub fn enumerate_channels() -> Result<Vec<EvtxChannelInfo>, String> {
    enumerate_channels_for_session(None, ChannelSourceType::Live).map_err(|error| error.message)
}

/// Enumerate channels from a remote computer using the current Windows credentials.
#[cfg(target_os = "windows")]
pub fn enumerate_remote_channels(machine: &str) -> Result<Vec<EvtxChannelInfo>, ChannelQueryError> {
    let (session, machine) = open_remote_session(machine)?;
    enumerate_channels_for_session(Some(session.raw()), ChannelSourceType::Remote { machine })
}

/// What the service reports about `channel`'s configuration, or `Unknown` when it will not say.
///
/// The rule fails open. Only the service reporting a channel as switched off removes it from the
/// bulk paths; a configuration that cannot be opened or read says nothing about the channel, and
/// reading that silence as "switched off" would hide a readable channel's events from the view.
///
/// Enumeration and streamed queries use the source machine's session to read its configuration.
#[cfg(target_os = "windows")]
fn channel_enabled_state(session: Option<EVT_HANDLE>, channel: &str) -> ChannelEnabledState {
    let path = HSTRING::from(channel);
    let Ok(config) = (unsafe { EvtOpenChannelConfig(session, &path, 0) }) else {
        return ChannelEnabledState::Unknown;
    };
    let config = OwnedEvtHandle::new(config);

    let mut variant = EVT_VARIANT::default();
    let mut used = 0u32;
    let read = unsafe {
        EvtGetChannelConfigProperty(
            config.raw(),
            EvtChannelConfigEnabled,
            0,
            std::mem::size_of::<EVT_VARIANT>() as u32,
            Some(&mut variant),
            &mut used,
        )
    };
    if read.is_err() {
        return ChannelEnabledState::Unknown;
    }

    // The variant says what it carries, and it has to be asked. Reading the union without checking
    // would take an unset property (`EvtVarTypeNull`, zeroed) as `false`, i.e. as switched off:
    // the one answer that must never be invented.
    if variant.Type != EvtVarTypeBoolean.0 as u32 {
        return ChannelEnabledState::Unknown;
    }
    if unsafe { variant.Anonymous.BooleanVal.as_bool() } {
        ChannelEnabledState::Enabled
    } else {
        ChannelEnabledState::Disabled
    }
}

#[cfg(target_os = "windows")]
fn enumerate_channels_for_session(
    session: Option<EVT_HANDLE>,
    source_type: ChannelSourceType,
) -> Result<Vec<EvtxChannelInfo>, ChannelQueryError> {
    // Use raw wevtapi.dll FFI — the high-level windows crate wrapper may not
    // pass NULL correctly for the local-computer session handle.
    #[link(name = "wevtapi")]
    extern "system" {
        fn EvtOpenChannelEnum(session: isize, flags: u32) -> isize;
        fn EvtNextChannelPath(
            channelenum: isize,
            channelpathbuffersize: u32,
            channelpathbuffer: *mut u16,
            channelpathbufferused: *mut u32,
        ) -> i32;
    }

    let raw_handle = unsafe { EvtOpenChannelEnum(session.map(|h| h.0).unwrap_or(0), 0) };
    if raw_handle == 0 {
        let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        return Err(ChannelQueryError::win32(
            error,
            format_channel_code("EvtOpenChannelEnum", error, session.is_some()),
        ));
    }
    let enum_handle = OwnedEvtHandle::new(EVT_HANDLE(raw_handle));

    let mut channels = Vec::new();
    let mut buffer = vec![0u16; 512];

    loop {
        let mut used = 0u32;
        let ok = unsafe {
            EvtNextChannelPath(
                enum_handle.raw().0,
                buffer.len() as u32,
                buffer.as_mut_ptr(),
                &mut used,
            )
        };

        if ok != 0 {
            let len = used.saturating_sub(1) as usize;
            let name = String::from_utf16_lossy(&buffer[..len]);
            let enabled_state = channel_enabled_state(session, &name);
            channels.push(EvtxChannelInfo {
                name,
                event_count: 0,
                source_type: source_type.clone(),
                enabled_state,
            });
        } else {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if err == 259 {
                // ERROR_NO_MORE_ITEMS — done
                break;
            } else if err == 122 {
                // ERROR_INSUFFICIENT_BUFFER — resize and retry
                buffer.resize(used as usize, 0);
            } else {
                return Err(ChannelQueryError::win32(
                    err,
                    format_channel_code("EvtNextChannelPath", err, session.is_some()),
                ));
            }
        }
    }

    channels.sort_by_key(|c| c.name.to_lowercase());
    Ok(channels)
}

/// Query events from a live Windows Event Log channel.
///
/// Returns newest events first. `None` means no cap, which is what every caller in the application
/// passes; there is no default limit, and the comment claiming a default of 1000 described a
/// behaviour this function has not had. A cap that is documented but absent is worse than either,
/// because it invites callers to rely on a bound nothing enforces.
#[cfg(target_os = "windows")]
pub fn query_channel(
    channel: &str,
    maps: &MapRegistry,
    providers: &std::sync::RwLock<ProviderStore>,
    max_events: Option<u64>,
) -> Result<ChannelScan, ChannelQueryError> {
    query_channel_with_progress(channel, maps, providers, max_events, |_, _| {})
}

/// Queries a channel with server-side filtering.
///
/// The filter is compiled to XPath and evaluated by the service, so events that do not match are
/// never fetched, rendered, or transferred.
#[cfg(target_os = "windows")]
pub fn query_channel_filtered(
    channel: &str,
    filter: &EventQueryFilter,
    maps: &MapRegistry,
    providers: &std::sync::RwLock<ProviderStore>,
    max_events: Option<u64>,
) -> Result<ChannelScan, ChannelQueryError> {
    query_channel_inner(
        channel,
        filter,
        maps,
        providers,
        max_events,
        None,
        "Live",
        &NEVER_CANCELLED,
        None,
        |_, _| {},
        |_| Ok(()),
    )
}

/// Query with a progress callback: `on_progress(fetched_so_far, total_estimate)`.
#[cfg(target_os = "windows")]
pub fn query_channel_with_progress(
    channel: &str,
    maps: &MapRegistry,
    providers: &std::sync::RwLock<ProviderStore>,
    max_events: Option<u64>,
    on_progress: impl Fn(usize, Option<usize>),
) -> Result<ChannelScan, ChannelQueryError> {
    query_channel_inner(
        channel,
        &EventQueryFilter::default(),
        maps,
        providers,
        max_events,
        None,
        "Live",
        &NEVER_CANCELLED,
        None,
        on_progress,
        |_| Ok(()),
    )
}

/// Queries a channel with server-side filtering, reporting progress as events arrive.
#[cfg(target_os = "windows")]
pub fn query_channel_filtered_with_progress(
    channel: &str,
    filter: &EventQueryFilter,
    maps: &MapRegistry,
    providers: &std::sync::RwLock<ProviderStore>,
    max_events: Option<u64>,
    on_progress: impl Fn(usize, Option<usize>),
) -> Result<ChannelScan, ChannelQueryError> {
    query_channel_inner(
        channel,
        filter,
        maps,
        providers,
        max_events,
        None,
        "Live",
        &NEVER_CANCELLED,
        None,
        on_progress,
        |_| Ok(()),
    )
}

/// Queries a channel, delivering each batch of records as it is read.
///
/// The callback takes streamed rows from each batch. Ordinary rows it leaves behind are
/// returned in the [`ChannelScan`]. Compact comparison rows are only streamed. A callback
/// error stops the fetch and returns the partial scan with a record gap.
#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
pub(super) fn query_channel_streamed(
    channel: &str,
    filter: &EventQueryFilter,
    maps: &MapRegistry,
    providers: &std::sync::RwLock<ProviderStore>,
    max_events: Option<u64>,
    is_cancelled: &AtomicBool,
    comparison_projection: Option<&ComparisonProjection>,
    on_progress: impl Fn(usize, Option<usize>),
    on_batch: impl FnMut(&mut QueryBatch) -> Result<(), String>,
) -> Result<(ChannelScan, ChannelEnabledState), ChannelQueryError> {
    let mut delivery_failed = false;
    let mut on_batch = on_batch;
    let scan = query_channel_inner(
        channel,
        filter,
        maps,
        providers,
        max_events,
        None,
        "Live",
        is_cancelled,
        comparison_projection,
        on_progress,
        |batch| {
            let outcome = on_batch(batch);
            delivery_failed = outcome.is_err();
            outcome
        },
    )?;
    Ok(scan.with_configuration(
        delivery_failed || is_cancelled.load(Ordering::Relaxed),
        || channel_enabled_state(None, channel),
    ))
}

/// Queries one channel from a remote computer using the current Windows credentials.
#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
pub(super) fn query_remote_channel_streamed(
    machine: &str,
    channel: &str,
    filter: &EventQueryFilter,
    maps: &MapRegistry,
    providers: &std::sync::RwLock<ProviderStore>,
    max_events: Option<u64>,
    is_cancelled: &AtomicBool,
    comparison_projection: Option<&ComparisonProjection>,
    on_progress: impl Fn(usize, Option<usize>),
    on_batch: impl FnMut(&mut QueryBatch) -> Result<(), String>,
) -> Result<(ChannelScan, ChannelEnabledState), ChannelQueryError> {
    let (session, machine) = open_remote_session(machine)?;
    let source_label = format!("Remote: {machine}");
    let mut delivery_failed = false;
    let mut on_batch = on_batch;
    let scan = query_channel_inner(
        channel,
        filter,
        maps,
        providers,
        max_events,
        Some(session.raw()),
        &source_label,
        is_cancelled,
        comparison_projection,
        on_progress,
        |batch| {
            let outcome = on_batch(batch);
            delivery_failed = outcome.is_err();
            outcome
        },
    )?;
    Ok(scan.with_configuration(
        delivery_failed || is_cancelled.load(Ordering::Relaxed),
        || channel_enabled_state(Some(session.raw()), channel),
    ))
}

/// Reads a channel, handing each fetched batch to `on_batch` as it is built.
///
/// Ordinary records left in the batch are accumulated into the returned [`ChannelScan`].
/// The comparison command drains its compact rows through the same callback. A callback
/// error stops the fetch and returns the partial scan with a record gap.
///
/// The distinction matters because one channel dominates a scan. On a measured seven-day scan,
/// Security was 286,401 of 404,769 events and 191.8 seconds of 267, so a caller waiting for this
/// function to return waits three minutes with nothing to show.
#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
fn query_channel_inner(
    channel: &str,
    filter: &EventQueryFilter,
    maps: &MapRegistry,
    providers: &std::sync::RwLock<ProviderStore>,
    max_events: Option<u64>,
    session: Option<EVT_HANDLE>,
    source_label: &str,
    is_cancelled: &AtomicBool,
    comparison_projection: Option<&ComparisonProjection>,
    on_progress: impl Fn(usize, Option<usize>),
    mut on_batch: impl FnMut(&mut QueryBatch) -> Result<(), String>,
) -> Result<ChannelScan, ChannelQueryError> {
    let remote = session.is_some();
    let coverage_channel = live_channel_source(channel, source_label.strip_prefix("Remote: "));
    let limit = max_events.map(|n| n as usize).unwrap_or(usize::MAX);
    let channel_hstring = HSTRING::from(channel);
    // A filter that cannot be expressed is refused here rather than silently degraded to "*",
    // which would return everything and look like the filter simply matched a lot.
    let compiled = build_query(filter)
        .map_err(|error| format!("cannot compile event query for {coverage_channel}: {error}"))?;
    let query_string = HSTRING::from(compiled.as_str());
    let query_handle = unsafe {
        EvtQuery(
            session,
            &channel_hstring,
            &query_string,
            // TolerateQueryErrors keeps a scan alive when one part of a query cannot be evaluated,
            // for example a provider that is not registered on this machine. Without it a single
            // bad element aborts the whole channel and the result silently looks empty.
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0 | EvtQueryTolerateQueryErrors.0,
        )
    }
    .map_err(|e| {
        channel_query_error(
            &e,
            format_source_error(&format!("EvtQuery({coverage_channel})"), &e, remote),
        )
    })?;
    let query_handle = OwnedEvtHandle::new(query_handle);
    log::info!("event=evtx_live_query channel=\"{channel}\" limit={limit}");

    let mut scan = ChannelScan::default();
    let mut publisher_metadata = HashMap::<String, PublisherMetadata>::new();
    let mut unparsable = 0usize;
    let mut unrenderable = 0usize;
    let mut first_render_error = None;
    let mut message_failures = 0usize;
    let mut provider_gap_dedup = ProviderGapDedup::exact_scan();
    let mut batch = EVENT_FETCH_BATCH;
    let query_statuses = inspect_query_statuses(
        query_handle.raw(),
        &coverage_channel,
        source_label.strip_prefix("Remote: "),
        remote,
    );
    let mut delivery_failed = false;
    while scan.delivered < limit {
        if is_cancelled.load(Ordering::Relaxed) {
            scan.cancelled = true;
            log::info!(
                "event=evtx_live_query_cancelled channel=\"{channel}\" records={} \
                 reason=\"the operator stopped the load\"",
                scan.delivered
            );
            break;
        }
        let mut raw_handles = [0isize; EVENT_FETCH_BATCH];
        let mut returned = 0u32;

        let fetched = unsafe {
            EvtNext(
                query_handle.raw(),
                &mut raw_handles[..batch],
                0,
                0,
                &mut returned,
            )
        };

        if let Err(error) = fetched {
            // How to respond is decided in `super::fetch`, where it is tested on every platform.
            // Everything else in this loop is Windows-only, so a rule encoded here is a rule CI
            // cannot check on any runner.
            match super::fetch::classify_fetch_failure(win32_code(&error), batch, MIN_FETCH_BATCH) {
                super::fetch::FetchFailure::Exhausted => break,
                super::fetch::FetchFailure::RetryWith(smaller) => {
                    batch = smaller;
                    log::info!(
                        "event=evtx_batch_reduced channel=\"{channel}\" batch={batch} \
                         reason=\"the service rejected the previous batch size\""
                    );
                    continue;
                }
                super::fetch::FetchFailure::Truncated => {
                    // Recorded as a gap, not only logged. The records already read are still
                    // returned because they are real, but the channel must not be presented as
                    // complete when the rest of it was never fetched.
                    log::warn!(
                        "event=evtx_next_failed channel=\"{channel}\" batch={batch} \
                         w32={} code=0x{:08x}",
                        win32_code(&error),
                        error.code().0 as u32
                    );
                    // A refusal partway through is still a refusal, so it reports as one; the
                    // message keeps how much of the channel was read before it.
                    push_bounded_scan_gap(
                        &mut scan.gaps,
                        ScanGap::read_stopped(
                            channel_query_error(
                                &error,
                                format!(
                                    "{coverage_channel}: stopped after {} events, the channel could not be read further ({})",
                                    scan.delivered,
                                    format_source_error("EvtNext", &error, remote),
                                ),
                            ),
                            &coverage_channel,
                            remote,
                        ),
                    );
                    break;
                }
            }
        }

        if returned == 0 {
            break;
        }

        // Built per fetch rather than appended straight to `records`, so the caller can take each
        // batch as it is produced. A caller that takes them holds nothing here, which is what keeps
        // a channel the size of Security from occupying its whole result set before anything is
        // shown.
        let mut batch_records = QueryBatch::default();
        let mut batch_provider_gaps = Vec::new();

        for raw_handle in raw_handles.into_iter().take(returned as usize) {
            if scan.delivered + batch_records.len() >= limit {
                // Close remaining handles we won't use
                unsafe {
                    let _ = EvtClose(EVT_HANDLE(raw_handle));
                }
                continue;
            }

            let event_handle = OwnedEvtHandle::new(EVT_HANDLE(raw_handle));
            // A handle that fails to render is counted, not fatal. Propagating it here returned
            // Err for the whole channel and threw away every record already read, which the caller
            // then reported as a channel with no events.
            let xml = match render_event_xml(event_handle.raw()) {
                Ok(xml) => xml,
                Err(error) => {
                    unrenderable += 1;
                    let detail = format_source_error("EvtRender", &error, remote);
                    if unrenderable == 1 {
                        first_render_error = Some(detail.clone());
                        log::warn!(
                            "event=evtx_render_failed channel=\"{channel}\" error=\"{}\"",
                            detail
                        );
                    }
                    continue;
                }
            };

            // Parsed once here and handed to the record builder. The provider has to be known
            // before the record exists, because it names the publisher whose message template the
            // service is asked to render, and parsing a second time to learn the rest would double
            // the cost of the hottest loop in this view.
            let parsed = match parse_event_xml(&xml) {
                Ok(parsed) => parsed,
                Err(error) => {
                    unparsable += 1;
                    if unparsable == 1 {
                        // Sliced by character rather than by byte. A byte cut that lands inside a
                        // multi-byte character panics, and this XML carries account names and paths
                        // that are routinely not ASCII.
                        let prefix: String = xml.chars().take(300).collect();
                        log::warn!(
                            "event=evtx_parse_failed channel=\"{channel}\" error=\"{error}\" xml_prefix=\"{prefix}\""
                        );
                    }
                    continue;
                }
            };
            batch_records.push_event(
                comparison_projection,
                &parsed,
                channel,
                |system, event_fields| {
                    // Only attempted when the event named a provider. Asking the service for the metadata
                    // of a publisher the event never named would fail once per event and cache the failure
                    // under a name no provider has.
                    let mut message_outcome = match system.provider.as_deref() {
                        Some(provider) => {
                            let provider_channel =
                                provider_database_channel(system.channel.as_deref(), channel);
                            let described = providers
                                .read()
                                .map_err(|_| "provider store lock was poisoned".to_string())
                                .and_then(|store| {
                                    super::parser::describe_event(
                                        &store,
                                        provider,
                                        provider_channel,
                                        system.event_id.unwrap_or(0),
                                        system.version,
                                        &event_fields.insertions,
                                    )
                                });
                            select_provider_message(described, &coverage_channel, provider, || {
                                format_event_message(
                                    event_handle.raw(),
                                    provider,
                                    session,
                                    &mut publisher_metadata,
                                )
                            })
                        }
                        None => MessageRenderOutcome::default(),
                    };
                    recover_unregistered_provider_message(
                        &mut message_outcome,
                        &event_fields.fields,
                    );
                    for gap in message_outcome.provider_gaps.iter() {
                        message_failures += 1;
                        if provider_gap_dedup.keep(gap) {
                            batch_provider_gaps.push(gap.clone());
                        }
                    }
                    message_outcome.message
                },
                |system, event_fields, rendered_message| {
                    let mut record = super::rendered::record_from_parts(
                        &parsed,
                        system,
                        event_fields,
                        &xml,
                        channel,
                        maps,
                        rendered_message,
                    );
                    record.source_label = source_label.to_string();
                    record
                },
            );
        }

        let prior_gaps = scan.provider_gaps.len();
        if !scan.deliver_batch(
            batch_records,
            batch_provider_gaps,
            &on_progress,
            &mut on_batch,
        ) {
            delivery_failed = true;
            break;
        }
        for gap in &scan.provider_gaps[prior_gaps..] {
            log::warn!(
                "event=evtx_provider_message_gap channel=\"{channel}\" diagnostic=\"{}\"",
                gap.reason
            );
        }
    }

    if unparsable > 0 {
        // Counted and reported rather than passed over. Events that never arrived look exactly like
        // evidence that the thing being investigated did not happen.
        log::warn!("event=evtx_live_query_gap channel=\"{channel}\" unparsable={unparsable}");
        push_bounded_scan_gap(
            &mut scan.gaps,
            ScanGap::record(format!(
                "{coverage_channel}: {unparsable} events could not be read and are missing from this view"
            )),
        );
    }
    if unrenderable > 0 {
        log::warn!("event=evtx_live_query_gap channel=\"{channel}\" unrenderable={unrenderable}");
        // Per-event failures counted together under the first one's text. One code does not
        // describe them all, and the channel itself was read, so they stay record gaps.
        push_bounded_scan_gap(
            &mut scan.gaps,
            ScanGap::record(format!(
                "{coverage_channel}: {unrenderable} events could not be rendered and are missing \
                 from this view ({})",
                first_render_error.unwrap_or_else(|| "EvtRender failed".to_string())
            )),
        );
    }
    if message_failures > 0 {
        log::warn!(
            "event=evtx_live_query_gap channel=\"{channel}\" message_failures={message_failures}"
        );
    }
    append_query_status_gaps(remote, &mut scan, &query_statuses);
    if comparison_projection.is_some() && !delivery_failed {
        let from = match &filter.time {
            Some(cmtraceopen_parser::event_query::TimeWindow::Between {
                from: Some(from), ..
            }) => Some(from.as_str()),
            _ => None,
        };
        scan.finish_comparison_retention(
            &coverage_channel,
            from,
            is_cancelled.load(Ordering::Relaxed),
            || oldest_retained_time(session, &channel_hstring),
        );
    }
    log::info!(
        "event=evtx_live_query_done channel=\"{channel}\" records={} unparsable={unparsable} unrenderable={unrenderable} record_gaps={} provider_gaps={}",
        scan.delivered,
        scan.gaps.len(),
        scan.provider_gaps.len()
    );
    Ok(scan)
}

#[cfg(target_os = "windows")]
const POLL_INTERVAL: Duration = Duration::from_millis(750);

#[cfg(target_os = "windows")]
const SUBSCRIPTION_FLUSH_INTERVAL: Duration = Duration::from_millis(100);

const MAX_TAIL_COVERAGE_GAPS: usize = 256;
const TAIL_COVERAGE_SUMMARY_PREFIX: &str = "<live tail coverage>: ";
const TAIL_COVERAGE_SUMMARY_SUFFIX: &str = " additional live tail diagnostics were coalesced";

#[cfg(any(target_os = "windows", test))]
fn push_bounded_tail_coverage_gap(
    gaps: &mut Vec<EvtxCoverageGap>,
    gap: EvtxCoverageGap,
    source: &str,
) {
    push_bounded_gap(
        gaps,
        gap,
        |gap| gap.tail_diagnostics_count().unwrap_or(0),
        |count| EvtxCoverageGap::tail_diagnostics_summary(source, count),
        |incoming, kept| {
            incoming.kind == EvtxCoverageGapKind::AccessDenied
                && matches!(
                    kept.kind,
                    EvtxCoverageGapKind::Provider | EvtxCoverageGapKind::Xml
                )
        },
    );
}

/// Bounds a scan's gaps by the same rule as a tail's. The summary entry stands for gaps of any
/// kind, so it claims no particular one and reports as a record gap.
fn push_bounded_scan_gap(gaps: &mut Vec<ScanGap>, gap: ScanGap) {
    push_bounded_gap(
        gaps,
        gap,
        |gap| gap.coalesced_count,
        |count| {
            let mut summary = ScanGap::record(format!(
                "{TAIL_COVERAGE_SUMMARY_PREFIX}{count}{TAIL_COVERAGE_SUMMARY_SUFFIX}"
            ));
            summary.coalesced_count = count;
            summary
        },
        |_, _| false,
    );
}

/// Appends `gap`, coalescing everything past [`MAX_TAIL_COVERAGE_GAPS`] into one trailing summary.
fn push_bounded_gap<T>(
    gaps: &mut Vec<T>,
    gap: T,
    coalesced_count: fn(&T) -> u128,
    summary: impl FnOnce(u128) -> T,
    displaces: impl Fn(&T, &T) -> bool,
) {
    let mut omitted = gaps.last().map_or(0, coalesced_count);
    if omitted > 0 {
        gaps.pop();
    }
    let incoming_count = coalesced_count(&gap);
    if incoming_count == 0 && gaps.len() < MAX_TAIL_COVERAGE_GAPS - 1 {
        gaps.push(gap);
    } else {
        omitted = omitted.saturating_add(incoming_count.max(1));
        if let Some(index) = gaps.iter().rposition(|kept| displaces(&gap, kept)) {
            gaps.remove(index);
            gaps.push(gap);
        }
    }
    while gaps.len() > MAX_TAIL_COVERAGE_GAPS - 1 {
        let dropped = gaps.pop().expect("coverage exceeded its concrete limit");
        omitted = omitted.saturating_add(coalesced_count(&dropped).max(1));
    }
    if omitted > 0 {
        gaps.push(summary(omitted));
    }
}

#[cfg(any(target_os = "windows", test))]
#[derive(Default)]
struct PendingTailBatch {
    records: Vec<EvtxRecord>,
    coverage_gaps: Vec<EvtxCoverageGap>,
}

#[cfg(any(target_os = "windows", test))]
impl PendingTailBatch {
    fn is_full(&self) -> bool {
        self.records.len() >= EVENT_FETCH_BATCH
    }

    fn is_ready(&self) -> bool {
        self.is_full()
    }

    fn push_rendered(
        &mut self,
        record: EvtxRecord,
        gaps: Vec<EvtxCoverageGap>,
        source: &str,
    ) -> bool {
        self.records.push(record);
        for gap in gaps {
            push_bounded_tail_coverage_gap(&mut self.coverage_gaps, gap, source);
        }
        self.is_ready()
    }

    fn take(&mut self) -> (Vec<EvtxRecord>, Vec<EvtxCoverageGap>) {
        (
            std::mem::take(&mut self.records),
            std::mem::take(&mut self.coverage_gaps),
        )
    }
}

#[cfg(target_os = "windows")]
struct TailBatcher {
    app: AppHandle,
    request_id: String,
    channel: String,
    coverage_source: String,
    sequence: Arc<AtomicU64>,
    coverage_gaps: Arc<Mutex<Vec<EvtxCoverageGap>>>,
    pending: Mutex<PendingTailBatch>,
    emission: Mutex<()>,
}

#[cfg(target_os = "windows")]
impl TailBatcher {
    fn push_rendered(&self, record: EvtxRecord, gaps: Vec<EvtxCoverageGap>) {
        loop {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if pending.is_full() {
                drop(pending);
                self.flush();
                continue;
            }
            let should_flush = pending.push_rendered(record, gaps, &self.coverage_source);
            drop(pending);
            if should_flush {
                self.flush();
            }
            return;
        }
    }

    fn push_gap(&self, kind: EvtxCoverageGapKind, reason: String) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let gap = EvtxCoverageGap::new(&self.coverage_source, kind, reason);
        push_bounded_tail_coverage_gap(&mut pending.coverage_gaps, gap, &self.coverage_source);
    }

    fn flush(&self) {
        let _emission = self
            .emission
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some((records, gaps, sequence)) = ({
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if pending.records.is_empty() && pending.coverage_gaps.is_empty() {
                None
            } else {
                let (records, gaps) = pending.take();
                let sequence = self.sequence.fetch_add(1, Ordering::AcqRel);
                Some((records, gaps, sequence))
            }
        }) else {
            return;
        };
        emit_tail_event(
            &self.app,
            self.coverage_gaps.as_ref(),
            &self.coverage_source,
            EvtxTailBatch {
                request_id: self.request_id.clone(),
                channel: self.channel.clone(),
                sequence,
                mode: EvtxLiveMode::Subscription,
                records,
                coverage_gaps: gaps,
            },
        );
    }
}

#[cfg(target_os = "windows")]
fn subscription_flush_worker(
    batcher: Arc<TailBatcher>,
    stop: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            thread::sleep(SUBSCRIPTION_FLUSH_INTERVAL);
            batcher.flush();
        }
        // EvtClose waits for callbacks already in flight. Flush anything they queued before the
        // worker exits so stopping a tail does not silently discard rendered records.
        batcher.flush();
    })
}

#[cfg(target_os = "windows")]
struct TailContext {
    channel: String,
    source_label: String,
    session: Option<EVT_HANDLE>,
    maps: Arc<std::sync::RwLock<MapRegistry>>,
    providers: Arc<std::sync::RwLock<ProviderStore>>,
    batcher: Arc<TailBatcher>,
    publisher_metadata: Mutex<HashMap<String, PublisherMetadata>>,
    provider_gap_dedup: Mutex<ProviderGapDedup>,
}

#[cfg(target_os = "windows")]
struct ActiveTail {
    request_id: String,
    channel: String,
    mode: EvtxLiveMode,
    stop: Arc<AtomicBool>,
    sequence: Arc<AtomicU64>,
    coverage_gaps: Arc<Mutex<Vec<EvtxCoverageGap>>>,
    subscription: Option<OwnedEvtHandle>,
    context: Option<Box<TailContext>>,
    session: Option<OwnedEvtHandle>,
    worker: Option<thread::JoinHandle<()>>,
}

#[cfg(target_os = "windows")]
impl Drop for ActiveTail {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // EvtClose waits for callbacks that are already in flight. Keeping the context boxed until
        // after this point prevents a late service callback from dereferencing freed state.
        self.subscription.take();
        if let Some(context) = self.context.as_ref() {
            context.batcher.flush();
        }
        self.context.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        // A polling worker borrows the raw handle owned by this tail. Close the session only after
        // the stop flag has been observed and the worker has exited.
        self.session.take();
    }
}
#[cfg(all(test, target_os = "windows"))]
#[path = "tests/stop_retry.rs"]
mod stop_retry;

#[cfg(target_os = "windows")]
#[derive(Default)]
struct TailRegistry {
    active: HashMap<String, ActiveTail>,
    // Only completed stops can be replayed. A retry consumes its receipt.
    stopped: VecDeque<(String, HashMap<String, EvtxTailStatus>)>,
}

#[cfg(target_os = "windows")]
impl TailRegistry {
    fn take_receipt(&mut self, key: &str) -> Option<EvtxTailStatus> {
        let index = self
            .stopped
            .iter()
            .position(|(_, replies)| replies.contains_key(key))?;
        let replies = &mut self.stopped[index].1;
        let status = replies.remove(key);
        if replies.is_empty() {
            self.stopped.remove(index);
        }
        status
    }

    fn insert(&mut self, key: String, tail: ActiveTail) {
        self.take_receipt(&key);
        self.active.insert(key, tail);
    }

    fn remember_stop(&mut self, key: String, status: &EvtxTailStatus) {
        // One frontend request stops every loaded channel in parallel. Even a
        // large channel list must not evict the first reply of that same Stop.
        const MAX_STOP_REQUESTS: usize = 128;
        if self.active.contains_key(&key) {
            return;
        }
        if let Some((_, replies)) = self
            .stopped
            .iter_mut()
            .find(|(id, _)| id == &status.request_id)
        {
            replies.entry(key).or_insert_with(|| status.clone());
            return;
        }
        if self.stopped.len() == MAX_STOP_REQUESTS {
            self.stopped.pop_front();
        }
        self.stopped.push_back((
            status.request_id.clone(),
            HashMap::from([(key, status.clone())]),
        ));
    }
}

#[cfg(target_os = "windows")]
fn active_tails() -> &'static Mutex<TailRegistry> {
    static REGISTRY: LazyLock<Mutex<TailRegistry>> = LazyLock::new(Mutex::default);
    &REGISTRY
}
#[cfg(target_os = "windows")]
fn has_pending_tail_coverage(stored: &Mutex<Vec<EvtxCoverageGap>>) -> bool {
    !stored
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty()
}

#[cfg(target_os = "windows")]
fn append_tail_coverage(
    gaps: &mut Vec<EvtxCoverageGap>,
    pending: Vec<EvtxCoverageGap>,
    source: &str,
) {
    if pending.is_empty() {
        return;
    }
    // Deduplicate concrete messages, but count every incoming summary.
    for gap in std::mem::take(gaps).into_iter().chain(pending) {
        if gap.tail_diagnostics_count().is_some() || !gaps.contains(&gap) {
            push_bounded_tail_coverage_gap(gaps, gap, source);
        }
    }
}

#[cfg(target_os = "windows")]
fn deliver_tail_batch<E: std::fmt::Display>(
    stored_gaps: &Mutex<Vec<EvtxCoverageGap>>,
    source: &str,
    mut batch: EvtxTailBatch,
    emit: impl FnOnce(&EvtxTailBatch) -> Result<(), E>,
) {
    // Subscription flushes serialize delivery, and polling has one delivery worker per tail.
    let pending = std::mem::take(
        &mut *stored_gaps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    append_tail_coverage(&mut batch.coverage_gaps, pending, source);
    if let Err(error) = emit(&batch) {
        let sequence = batch.sequence;
        let channel = batch.channel;
        let mut delivery_gap = EvtxCoverageGap::new(
            source,
            EvtxCoverageGapKind::TailDelivery,
            format!("live tail batch {sequence} was not delivered ({error})"),
        );
        delivery_gap.tail_sequence = Some(sequence);
        append_tail_coverage(&mut batch.coverage_gaps, vec![delivery_gap], source);
        *stored_gaps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = batch.coverage_gaps;
        log::warn!(
            "event=evtx_tail_batch_dropped channel=\"{}\" sequence={} error=\"{}\"",
            channel,
            sequence,
            error
        );
    }
}

#[cfg(target_os = "windows")]
fn emit_tail_event(
    app: &AppHandle,
    stored_gaps: &Mutex<Vec<EvtxCoverageGap>>,
    source: &str,
    batch: EvtxTailBatch,
) {
    deliver_tail_batch(stored_gaps, source, batch, |batch| {
        app.emit("evtx-tail-batch", batch)
    });
}

#[cfg(any(target_os = "windows", test))]
struct TailRenderState<'a, Metadata> {
    channel: &'a str,
    source_label: &'a str,
    maps: &'a std::sync::RwLock<MapRegistry>,
    providers: &'a std::sync::RwLock<ProviderStore>,
    publisher_metadata: &'a std::sync::Mutex<Metadata>,
    provider_gap_dedup: &'a std::sync::Mutex<ProviderGapDedup>,
}

#[cfg(any(target_os = "windows", test))]
fn render_tail_xml<Metadata>(
    xml: &str,
    state: TailRenderState<'_, Metadata>,
    native: impl FnOnce(&mut Metadata, &str) -> Result<Option<String>, NativeProviderFailure>,
) -> Result<TailDelivery, String> {
    let TailRenderState {
        channel,
        source_label,
        maps,
        providers,
        publisher_metadata,
        provider_gap_dedup,
    } = state;
    let parsed =
        parse_event_xml(xml).map_err(|error| format!("event XML could not be parsed: {error}"))?;
    let system = extract_system_fields(&parsed);
    let event_fields = extract_event_data(&parsed);
    let mut message_outcome = match system.provider.as_deref() {
        Some(provider) => {
            let coverage_source = source_label
                .strip_prefix("Remote: ")
                .map(|machine| format!("{machine}/{channel}"))
                .unwrap_or_else(|| channel.to_string());
            let provider_channel = provider_database_channel(system.channel.as_deref(), channel);
            let described = providers
                .read()
                .map_err(|_| "provider store lock was poisoned".to_string())
                .and_then(|store| {
                    super::parser::describe_event(
                        &store,
                        provider,
                        provider_channel,
                        system.event_id.unwrap_or(0),
                        system.version,
                        &event_fields.insertions,
                    )
                });
            let outcome = select_provider_message(described, &coverage_source, provider, || {
                let mut metadata = publisher_metadata
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                native(&mut metadata, provider)
            });
            outcome
        }
        None => MessageRenderOutcome::default(),
    };
    recover_unregistered_provider_message(&mut message_outcome, &event_fields.fields);
    let mut record = {
        let maps = maps
            .read()
            .map_err(|_| "event map registry lock was poisoned".to_string())?;
        super::rendered::record_from_parts(
            &parsed,
            system,
            event_fields,
            xml,
            channel,
            &maps,
            message_outcome.message.as_deref(),
        )
    };
    record.source_label = source_label.to_string();
    let mut dedup = provider_gap_dedup
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(project_tail_delivery(
        record,
        message_outcome.provider_gaps,
        &mut dedup,
    ))
}

#[cfg(target_os = "windows")]
fn render_tail_event(context: &TailContext, event: EVT_HANDLE) -> Result<TailDelivery, String> {
    let xml = render_event_xml(event)
        .map_err(|error| format_source_error("EvtRender", &error, context.session.is_some()))?;
    render_tail_xml(
        &xml,
        TailRenderState {
            channel: &context.channel,
            source_label: &context.source_label,
            maps: &context.maps,
            providers: &context.providers,
            publisher_metadata: &context.publisher_metadata,
            provider_gap_dedup: &context.provider_gap_dedup,
        },
        |metadata, provider| format_event_message(event, provider, context.session, metadata),
    )
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn evt_subscribe_callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    user_context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    if user_context.is_null() {
        return 1;
    }
    let context = &*(user_context as *const TailContext);
    if action == EvtSubscribeActionDeliver {
        let result = render_tail_event(context, event);
        unsafe {
            let _ = EvtClose(event);
        }
        match result {
            Ok(delivery) => {
                let (record, gaps) = delivery.into_pending_parts();
                context.batcher.push_rendered(record, gaps);
            }
            Err(error) => context.batcher.push_gap(EvtxCoverageGapKind::Xml, error),
        }
    } else if action == EvtSubscribeActionError {
        // The event argument of this callback action contains a Win32 status.
        let code = event.0 as u32;
        context.batcher.push_gap(
            channel_failure_kind(
                code,
                context.session.is_some(),
                EvtxCoverageGapKind::TailDelivery,
            ),
            "subscription callback reported an error".to_string(),
        );
    }
    0
}

#[cfg(target_os = "windows")]
fn subscription_unavailable(error: &Error) -> bool {
    // These are platform/service capability failures. Access denied and missing channels are
    // returned to the operator instead of silently changing acquisition semantics.
    matches!(win32_code(error), 1 | 50 | 120 | 127)
}

#[cfg(target_os = "windows")]
fn clear_error_status(channel: &str, error: &Error, remote: bool) -> EvtxClearResult {
    let detail = format_source_error("EvtClearLog", error, remote);
    if live_access_refused(win32_code(error), remote) {
        EvtxClearResult {
            channel: channel.to_string(),
            result: EvtxClearStatus::Denied { detail },
        }
    } else {
        EvtxClearResult {
            channel: channel.to_string(),
            result: EvtxClearStatus::Unavailable { detail },
        }
    }
}

/// A remote clear whose session could not be opened. Classified by the session's Windows code, not
/// by its message; a failure without a code, such as an invalid machine name, is unavailable.
#[cfg(target_os = "windows")]
fn clear_remote_session_error(channel: &str, error: ChannelQueryError) -> EvtxClearResult {
    let denied = error
        .code
        .is_some_and(|code| live_access_refused(code, true));
    let detail = error.message;
    let result = if denied {
        EvtxClearStatus::Denied { detail }
    } else {
        EvtxClearStatus::Unavailable { detail }
    };
    EvtxClearResult {
        channel: channel.to_string(),
        result,
    }
}
/// Identity used by polling tails to reject a record already emitted by an earlier poll.
///
/// The numeric field is a transport convenience, not a complete identity: it loses precision in
/// JavaScript for large IDs and maps an absent EventRecordID to zero. Keep the lossless text and a
/// bounded fingerprint of the event payload so distinct missing-ID records remain visible.
#[cfg(target_os = "windows")]
fn polling_record_identity(record: &EvtxRecord) -> (String, u64) {
    let id_text = record
        .event_record_id_text
        .clone()
        .unwrap_or_else(|| record.event_record_id.to_string());
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    if record.raw_xml.is_empty() {
        record.timestamp.hash(&mut hasher);
        record.timestamp_epoch.hash(&mut hasher);
        record.provider.hash(&mut hasher);
        record.channel.hash(&mut hasher);
        record.event_id.hash(&mut hasher);
        format!("{:?}", record.level).hash(&mut hasher);
        record.computer.hash(&mut hasher);
        record.message.hash(&mut hasher);
        record.source_label.hash(&mut hasher);
        record.task.hash(&mut hasher);
        record.opcode.hash(&mut hasher);
        record.process_id.hash(&mut hasher);
        record.thread_id.hash(&mut hasher);
        record.user_sid.hash(&mut hasher);
        record.keywords.hash(&mut hasher);
        for field in &record.event_data {
            field.name.hash(&mut hasher);
            field.value.hash(&mut hasher);
        }
    } else {
        record.raw_xml.hash(&mut hasher);
    }
    (id_text, hasher.finish())
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
fn start_polling_tail(
    app: AppHandle,
    request_id: String,
    channel: String,
    filter: EventQueryFilter,
    maps: Arc<std::sync::RwLock<MapRegistry>>,
    providers: Arc<std::sync::RwLock<ProviderStore>>,
    remote_session: Option<(OwnedEvtHandle, String)>,
    fallback_gap: String,
) -> Result<EvtxTailStatus, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let sequence = Arc::new(AtomicU64::new(0));
    let coverage_gaps = Arc::new(Mutex::new(Vec::new()));
    let worker_stop = Arc::clone(&stop);
    let worker_sequence = Arc::clone(&sequence);
    let worker_coverage_gaps = Arc::clone(&coverage_gaps);
    let worker_providers = Arc::clone(&providers);
    let worker_request = request_id.clone();
    let worker_channel = channel.clone();
    let coverage_source = live_channel_source(
        &channel,
        remote_session.as_ref().map(|(_, machine)| machine.as_str()),
    );
    let fallback_gap = EvtxCoverageGap::new(
        &coverage_source,
        EvtxCoverageGapKind::TailPollingFallback,
        fallback_gap,
    );
    let worker_fallback_gap = fallback_gap.clone();
    let worker_session = remote_session
        .as_ref()
        .map(|(session, _machine)| session.raw());
    let worker_source_label = remote_session
        .as_ref()
        .map(|(_session, machine)| format!("Remote: {machine}"))
        .unwrap_or_else(|| "Live".to_string());
    let worker = thread::spawn(move || {
        let mut seen = HashSet::<(String, u64)>::new();
        let mut seen_order = VecDeque::<(String, u64)>::new();
        let mut provider_gap_dedup = ProviderGapDedup::persistent_tail();
        let mut first_poll = true;
        while !worker_stop.load(Ordering::Acquire) {
            let outcome = query_channel_inner(
                &worker_channel,
                &filter,
                &maps.read().unwrap_or_else(|poisoned| poisoned.into_inner()),
                &worker_providers,
                Some(EVENT_FETCH_BATCH as u64),
                worker_session,
                &worker_source_label,
                &NEVER_CANCELLED,
                None,
                |_, _| {},
                |_| Ok(()),
            );

            match outcome {
                Ok(mut scan) => {
                    let saturated = scan.delivered >= EVENT_FETCH_BATCH;
                    scan.records.retain(|record| {
                        let identity = polling_record_identity(record);
                        if seen.insert(identity.clone()) {
                            seen_order.push_back(identity);
                            true
                        } else {
                            false
                        }
                    });
                    if seen.len() > 8192 {
                        for _ in 0..4096 {
                            let Some(identity) = seen_order.pop_front() else {
                                break;
                            };
                            seen.remove(&identity);
                        }
                    }
                    let mut projected = project_polling_tail_scan(
                        &worker_channel,
                        &coverage_source,
                        scan,
                        &mut provider_gap_dedup,
                    );
                    if saturated {
                        push_bounded_tail_coverage_gap(
                            &mut projected.coverage_gaps,
                            EvtxCoverageGap::new(
                                &coverage_source,
                                EvtxCoverageGapKind::LimitReached,
                                format!(
                                    "the polling window returned its full {EVENT_FETCH_BATCH}-record \
                                     batch; events written between polls may be missing"
                                ),
                            ),
                            &coverage_source,
                        );
                    }
                    if first_poll {
                        push_bounded_tail_coverage_gap(
                            &mut projected.coverage_gaps,
                            worker_fallback_gap.clone(),
                            &coverage_source,
                        );
                    }
                    first_poll = false;
                    if !projected.is_empty() || has_pending_tail_coverage(&worker_coverage_gaps) {
                        let sequence_number = worker_sequence.fetch_add(1, Ordering::AcqRel);
                        emit_tail_event(
                            &app,
                            worker_coverage_gaps.as_ref(),
                            &coverage_source,
                            projected.into_batch(&worker_request, &worker_channel, sequence_number),
                        );
                    }
                }
                Err(error) => {
                    let sequence_number = worker_sequence.fetch_add(1, Ordering::AcqRel);
                    let mut gap = EvtxCoverageGap::new(
                        &coverage_source,
                        error.coverage_kind(worker_session.is_some(), EvtxCoverageGapKind::File),
                        error.message,
                    );
                    if error.code.is_some() {
                        gap.unread_channel = Some(worker_channel.clone());
                    }
                    emit_tail_event(
                        &app,
                        worker_coverage_gaps.as_ref(),
                        &coverage_source,
                        EvtxTailBatch {
                            request_id: worker_request.clone(),
                            channel: worker_channel.clone(),
                            sequence: sequence_number,
                            mode: EvtxLiveMode::Polling,
                            records: Vec::new(),
                            coverage_gaps: vec![gap],
                        },
                    );
                }
            }
            let mut waited = Duration::ZERO;
            while waited < POLL_INTERVAL && !worker_stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(50));
                waited += Duration::from_millis(50);
            }
        }
        log::debug!(
            "event=evtx_tail_polling_stopped request_id=\"{}\" channel=\"{}\"",
            worker_request,
            worker_channel
        );
    });

    let status = EvtxTailStatus {
        request_id: request_id.clone(),
        channel: channel.clone(),
        mode: EvtxLiveMode::Polling,
        active: true,
        next_sequence: 0,
        coverage_gaps: vec![fallback_gap],
    };
    active_tails()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            tail_key(&request_id, &channel),
            ActiveTail {
                request_id,
                channel,
                mode: EvtxLiveMode::Polling,
                stop,
                sequence,
                coverage_gaps,
                subscription: None,
                context: None,
                session: remote_session.map(|(session, _machine)| session),
                worker: Some(worker),
            },
        );
    Ok(status)
}

#[cfg(any(target_os = "windows", test))]
fn unavailable_tail_start(
    request_id: String,
    channel: String,
    source: &str,
    remote: bool,
    failure: ChannelQueryError,
) -> EvtxTailStatus {
    let kind = failure.coverage_kind(remote, EvtxCoverageGapKind::TailStart);
    let mut gap = EvtxCoverageGap::new(
        source,
        kind,
        format!("live tail unavailable ({})", failure.message),
    );
    if kind == EvtxCoverageGapKind::AccessDenied {
        gap.unread_channel = Some(channel.clone());
    }
    EvtxTailStatus {
        request_id,
        channel,
        mode: EvtxLiveMode::Unsupported,
        active: false,
        next_sequence: 0,
        coverage_gaps: vec![gap],
    }
}

/// Start a push subscription, falling back to polling only when the service does not expose
/// EvtSubscribe on this Windows build.
#[cfg(target_os = "windows")]
pub fn start_channel_tail(
    app: AppHandle,
    request_id: String,
    channel: String,
    filter: EventQueryFilter,
    maps: Arc<std::sync::RwLock<MapRegistry>>,
    providers: Arc<std::sync::RwLock<ProviderStore>>,
    remote_machine: Option<String>,
) -> Result<EvtxTailStatus, String> {
    let _ = stop_channel_tail(&request_id, &channel);
    let fallback_app = app.clone();
    let fallback_maps = maps.clone();
    let fallback_providers = providers.clone();
    let remote_session = match remote_machine
        .as_deref()
        .map(open_remote_session)
        .transpose()
    {
        Ok(session) => session,
        Err(failure) => {
            let source = live_channel_source(&channel, remote_machine.as_deref());
            return Ok(unavailable_tail_start(
                request_id, channel, &source, true, failure,
            ));
        }
    };
    let remote = remote_session.is_some();
    let session_handle = remote_session.as_ref().map(|(session, _)| session.raw());
    let source_label = remote_session
        .as_ref()
        .map(|(_, machine)| format!("Remote: {machine}"))
        .unwrap_or_else(|| "Live".to_string());
    let coverage_source = live_channel_source(&channel, source_label.strip_prefix("Remote: "));
    let compiled = match build_query(&filter) {
        Ok(compiled) => compiled,
        Err(error) => {
            let failure = ChannelQueryError::from(format!(
                "cannot compile event query for {channel}: {error}"
            ));
            return Ok(unavailable_tail_start(
                request_id,
                channel,
                &coverage_source,
                remote,
                failure,
            ));
        }
    };
    let channel_hstring = HSTRING::from(channel.as_str());
    let query_hstring = HSTRING::from(compiled.as_str());
    let sequence = Arc::new(AtomicU64::new(0));
    let coverage_gaps = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let batcher = Arc::new(TailBatcher {
        app,
        request_id: request_id.clone(),
        channel: channel.clone(),
        coverage_source: coverage_source.clone(),
        sequence: Arc::clone(&sequence),
        coverage_gaps: Arc::clone(&coverage_gaps),
        pending: Mutex::new(PendingTailBatch::default()),
        emission: Mutex::new(()),
    });
    let context = Box::new(TailContext {
        channel: channel.clone(),
        source_label,
        session: session_handle,
        maps,
        providers,
        batcher: Arc::clone(&batcher),
        publisher_metadata: Mutex::new(HashMap::new()),
        provider_gap_dedup: Mutex::new(ProviderGapDedup::persistent_tail()),
    });
    let context_ptr = (&*context) as *const TailContext as *const c_void;
    let callback: EVT_SUBSCRIBE_CALLBACK = Some(evt_subscribe_callback);
    let subscription = unsafe {
        EvtSubscribe(
            session_handle,
            None,
            &channel_hstring,
            &query_hstring,
            None,
            Some(context_ptr),
            callback,
            EvtSubscribeToFutureEvents.0 | EvtSubscribeTolerateQueryErrors.0,
        )
    };
    match subscription {
        Ok(handle) => {
            let handle = OwnedEvtHandle::new(handle);
            let worker = subscription_flush_worker(Arc::clone(&batcher), Arc::clone(&stop));
            let status = EvtxTailStatus {
                request_id: request_id.clone(),
                channel: channel.clone(),
                mode: EvtxLiveMode::Subscription,
                active: true,
                next_sequence: 0,
                coverage_gaps: Vec::new(),
            };
            active_tails()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(
                    tail_key(&request_id, &channel),
                    ActiveTail {
                        request_id,
                        channel,
                        mode: EvtxLiveMode::Subscription,
                        stop,
                        sequence,
                        coverage_gaps,
                        subscription: Some(handle),
                        context: Some(context),
                        session: remote_session.map(|(session, _)| session),
                        worker: Some(worker),
                    },
                );
            Ok(status)
        }
        Err(error) if subscription_unavailable(&error) => {
            let fallback_gap = format!(
                "EvtSubscribe unavailable; polling fallback is active ({})",
                format_source_error("EvtSubscribe", &error, remote),
            );
            drop(context);
            start_polling_tail(
                fallback_app,
                request_id,
                channel,
                filter,
                fallback_maps,
                fallback_providers,
                remote_session,
                fallback_gap,
            )
        }
        Err(error) => {
            drop(context);
            let failure =
                channel_query_error(&error, format_source_error("EvtSubscribe", &error, remote));
            Ok(unavailable_tail_start(
                request_id,
                channel,
                &coverage_source,
                remote,
                failure,
            ))
        }
    }
}

/// Stop a tail and synchronously release its subscription/session resources.
#[cfg(target_os = "windows")]
pub fn stop_channel_tail(request_id: &str, channel: &str) -> Result<EvtxTailStatus, String> {
    let key = tail_key(request_id, channel);
    let tail = {
        let mut registry = active_tails()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(tail) = registry.active.remove(&key) else {
            return registry.take_receipt(&key).ok_or_else(|| {
                format!("live tail {channel} for request {request_id} was not found")
            });
        };
        tail
    };
    let status_request_id = tail.request_id.clone();
    let status_channel = tail.channel.clone();
    let status_mode = tail.mode;
    let sequence = Arc::clone(&tail.sequence);
    let stored_gaps = Arc::clone(&tail.coverage_gaps);
    drop(tail);
    let next_sequence = sequence.load(Ordering::Acquire);
    let coverage_gaps = stored_gaps
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let status = EvtxTailStatus {
        request_id: status_request_id,
        channel: status_channel,
        mode: status_mode,
        active: false,
        next_sequence,
        coverage_gaps,
    };
    // Record the final counters only after the subscription or worker is gone.
    active_tails()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remember_stop(key, &status);
    Ok(status)
}
#[cfg(target_os = "windows")]
fn live_channel_source(channel: &str, remote_machine: Option<&str>) -> String {
    match remote_machine {
        Some(machine) => format!("{machine}/{channel}"),
        None => channel.to_string(),
    }
}

#[cfg(target_os = "windows")]
fn tail_key(request_id: &str, channel: &str) -> String {
    format!("{request_id}\u{0}{channel}")
}

/// Clear a live channel only from an already-elevated application process.
#[cfg(target_os = "windows")]
pub fn clear_channel(
    channel: &str,
    confirmed: bool,
    remote_machine: Option<&str>,
) -> EvtxClearResult {
    if !confirmed {
        return EvtxClearResult {
            channel: channel.to_string(),
            result: EvtxClearStatus::Cancelled,
        };
    }
    let elevation = crate::elevation::current_elevation_state();
    if !elevation.platform_supported {
        return EvtxClearResult {
            channel: channel.to_string(),
            result: EvtxClearStatus::Unsupported {
                detail: elevation
                    .detail
                    .unwrap_or_else(|| "channel clearing is only available on Windows".to_string()),
            },
        };
    }
    if !elevation.is_elevated {
        return EvtxClearResult {
            channel: channel.to_string(),
            result: EvtxClearStatus::Denied {
                detail: "clearing an event channel requires the application to run elevated"
                    .to_string(),
            },
        };
    }

    // A remote request must own a valid RPC session before EvtClearLog is reached. In particular,
    // never fall through to the local `None` session when opening the requested target fails.
    let remote_session = match remote_machine {
        Some(machine) => match open_remote_session(machine) {
            Ok((session, _normalized_machine)) => Some(session),
            Err(error) => return clear_remote_session_error(channel, error),
        },
        None => None,
    };
    let session_handle = remote_session.as_ref().map(OwnedEvtHandle::raw);
    let channel_hstring = HSTRING::from(channel);
    let remote = remote_machine.is_some();
    let result = unsafe { EvtClearLog(session_handle, &channel_hstring, PCWSTR::null(), 0) };
    let result = match result {
        Ok(()) => EvtxClearResult {
            channel: channel.to_string(),
            result: EvtxClearStatus::Cleared,
        },
        Err(error) => clear_error_status(channel, &error, remote),
    };
    // Re-probe after the operation. The clear path must not claim that an elevation transition
    // happened or leave the frontend believing the process changed privilege.
    let after = crate::elevation::current_elevation_state();
    if elevation.is_elevated != after.is_elevated {
        log::warn!(
            "event=evtx_clear_elevation_changed channel=\"{}\" before={} after={}",
            channel,
            elevation.is_elevated,
            after.is_elevated
        );
    }
    result
}

// ── Non-Windows stubs ───────────────────────────────────────────────────────

#[cfg(not(target_os = "windows"))]
pub fn enumerate_channels() -> Result<Vec<EvtxChannelInfo>, String> {
    Err("Live event log queries are only available on Windows.".to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn enumerate_remote_channels(
    _machine: &str,
) -> Result<Vec<EvtxChannelInfo>, ChannelQueryError> {
    Err("Remote event log queries are only available on Windows."
        .to_string()
        .into())
}

#[cfg(not(target_os = "windows"))]
pub fn query_channel_with_progress(
    _channel: &str,
    _maps: &MapRegistry,
    _providers: &std::sync::RwLock<ProviderStore>,
    _max_events: Option<u64>,
    _on_progress: impl Fn(usize, Option<usize>),
) -> Result<ChannelScan, ChannelQueryError> {
    Err("Live event log queries are only available on Windows."
        .to_string()
        .into())
}

#[cfg(not(target_os = "windows"))]
pub fn query_channel(
    _channel: &str,
    _maps: &MapRegistry,
    _providers: &std::sync::RwLock<ProviderStore>,
    _max_events: Option<u64>,
) -> Result<ChannelScan, ChannelQueryError> {
    Err("Live event log queries are only available on Windows."
        .to_string()
        .into())
}

#[cfg(not(target_os = "windows"))]
pub fn query_channel_filtered(
    _channel: &str,
    _filter: &EventQueryFilter,
    _maps: &MapRegistry,
    _providers: &std::sync::RwLock<ProviderStore>,
    _max_events: Option<u64>,
) -> Result<ChannelScan, ChannelQueryError> {
    Err("Live event log queries are only available on Windows."
        .to_string()
        .into())
}

#[cfg(not(target_os = "windows"))]
pub fn query_channel_filtered_with_progress(
    _channel: &str,
    _filter: &EventQueryFilter,
    _maps: &MapRegistry,
    _providers: &std::sync::RwLock<ProviderStore>,
    _max_events: Option<u64>,
    _on_progress: impl Fn(usize, Option<usize>),
) -> Result<ChannelScan, ChannelQueryError> {
    Err("Live event log queries are only available on Windows."
        .to_string()
        .into())
}
#[cfg(not(target_os = "windows"))]
pub fn query_channel_streamed(
    _channel: &str,
    _filter: &EventQueryFilter,
    _maps: &MapRegistry,
    _providers: &std::sync::RwLock<ProviderStore>,
    _max_events: Option<u64>,
    _on_progress: impl Fn(usize, Option<usize>),
    _on_batch: impl FnMut(&mut Vec<EvtxRecord>) -> Result<(), String>,
) -> Result<(ChannelScan, ChannelEnabledState), ChannelQueryError> {
    Err("Live event log queries are only available on Windows."
        .to_string()
        .into())
}

#[cfg(not(target_os = "windows"))]
#[allow(clippy::too_many_arguments)]
pub fn query_remote_channel_streamed(
    _machine: &str,
    _channel: &str,
    _filter: &EventQueryFilter,
    _maps: &MapRegistry,
    _providers: &std::sync::RwLock<ProviderStore>,
    _max_events: Option<u64>,
    _on_progress: impl Fn(usize, Option<usize>),
    _on_batch: impl FnMut(&mut Vec<EvtxRecord>) -> Result<(), String>,
) -> Result<(ChannelScan, ChannelEnabledState), ChannelQueryError> {
    Err("Remote event log queries are only available on Windows."
        .to_string()
        .into())
}
// ── Win32 helpers (Windows only) ────────────────────────────────────────────

#[cfg(target_os = "windows")]
fn render_event_xml(event_handle: EVT_HANDLE) -> Result<String, Error> {
    let mut buffer_used = 0u32;

    let mut property_count = 0u32;
    let mut buffer = vec![0u16; 4096];

    loop {
        match unsafe {
            EvtRender(
                None,
                event_handle,
                EvtRenderEventXml.0,
                (buffer.len() * std::mem::size_of::<u16>()) as u32,
                Some(buffer.as_mut_ptr() as *mut c_void),
                &mut buffer_used,
                &mut property_count,
            )
        } {
            Ok(()) => {
                let utf16_len =
                    (buffer_used as usize / std::mem::size_of::<u16>()).saturating_sub(1);
                return Ok(String::from_utf16_lossy(&buffer[..utf16_len]));
            }
            Err(e) if is_insufficient_buffer(&e) => {
                let next_len =
                    (buffer_used as usize / std::mem::size_of::<u16>()).max(buffer.len() * 2);
                buffer.resize(next_len, 0);
            }
            Err(e) => {
                return Err(e);
            }
        }
    }
}

#[cfg(target_os = "windows")]
enum PublisherMetadata {
    Open(OwnedEvtHandle),
    Failed(NativeProviderFailure),
}

#[cfg(target_os = "windows")]
fn format_event_message(
    event_handle: EVT_HANDLE,
    provider_name: &str,
    session: Option<EVT_HANDLE>,
    cache: &mut HashMap<String, PublisherMetadata>,
) -> Result<Option<String>, NativeProviderFailure> {
    if !cache.contains_key(provider_name) {
        let provider = HSTRING::from(provider_name);
        let metadata =
            match unsafe { EvtOpenPublisherMetadata(session, &provider, PCWSTR::null(), 0, 0) } {
                Ok(handle) => PublisherMetadata::Open(OwnedEvtHandle::new(handle)),
                Err(error) => {
                    let failure = publisher_metadata_failure(&error);
                    cache.insert(
                        provider_name.to_string(),
                        PublisherMetadata::Failed(failure),
                    );
                    return Err(failure);
                }
            };
        cache.insert(provider_name.to_string(), metadata);
    }

    let metadata = match cache.get(provider_name) {
        Some(PublisherMetadata::Open(metadata)) => metadata,
        Some(PublisherMetadata::Failed(failure)) => return Err(*failure),
        None => unreachable!("publisher metadata cache insertion failed"),
    };
    let mut buffer_used = 0u32;
    let mut buffer = vec![0u16; 2048];

    loop {
        match unsafe {
            EvtFormatMessage(
                Some(metadata.raw()),
                Some(event_handle),
                0,
                None,
                EvtFormatMessageEvent.0,
                Some(buffer.as_mut_slice()),
                &mut buffer_used,
            )
        } {
            Ok(()) => {
                let utf16_len = buffer_used.saturating_sub(1) as usize;
                let rendered = String::from_utf16_lossy(&buffer[..utf16_len])
                    .trim()
                    .to_string();
                return Ok((!rendered.is_empty()).then_some(rendered));
            }
            Err(e) if is_insufficient_buffer(&e) => {
                buffer.resize(buffer_used.max(buffer.len() as u32 * 2) as usize, 0);
            }
            Err(error) => {
                return Err(event_message_failure(&error));
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn publisher_metadata_failure(error: &Error) -> NativeProviderFailure {
    NativeProviderFailure {
        stage: ProviderMessageStage::OpenPublisherMetadata,
        error_code: win32_code(error),
    }
}

#[cfg(target_os = "windows")]
fn event_message_failure(error: &Error) -> NativeProviderFailure {
    NativeProviderFailure {
        stage: ProviderMessageStage::FormatMessage,
        error_code: win32_code(error),
    }
}

// ── Error helpers ───────────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
fn format_error(context: &str, error: &Error) -> String {
    let msg = error.message();
    if msg.trim().is_empty() {
        format!("{context}: Windows error 0x{:08x}", error.code().0 as u32)
    } else {
        format!("{context}: {}", msg.trim())
    }
}
#[cfg(target_os = "windows")]
fn format_remote_error(context: &str, error: &Error) -> String {
    let code = win32_code(error);
    let message = error.message();
    let detail = if message.trim().is_empty() {
        format!("Windows error 0x{:08x}", error.code().0 as u32)
    } else {
        message.trim().to_string()
    };
    format!(
        "{context}: {} ({detail}, error {code})",
        remote_error_kind(code)
    )
}

#[cfg(target_os = "windows")]
fn format_source_error(context: &str, error: &Error, remote: bool) -> String {
    if remote {
        format_remote_error(context, error)
    } else {
        format_error(context, error)
    }
}

#[cfg(target_os = "windows")]
fn format_remote_code(context: &str, code: u32) -> String {
    format!("{context}: {} (error {code})", remote_error_kind(code))
}

#[cfg(target_os = "windows")]
fn format_channel_code(context: &str, code: u32, remote: bool) -> String {
    if remote {
        format_remote_code(context, code)
    } else {
        format!("{context}: Windows error {code}")
    }
}

#[cfg(any(target_os = "windows", test))]
fn remote_error_kind(code: u32) -> &'static str {
    match code {
        code if is_remote_credential_refusal(code) => "credentials rejected",
        // ERROR_ACCESS_DENIED and ERROR_PRIVILEGE_NOT_HELD.
        code if is_access_refusal(code) => "access denied",
        // Network/path failures indicate an unavailable computer or Event Log service, not an
        // empty channel and not proof that the caller lacks permission.
        3 | 53 | 64 | 67 | 121 | 1231 | 1232 | 1237 | 1722 | 1723 | 1727 => {
            "remote source unavailable"
        }
        _ => "remote source query failed",
    }
}

/// A failed Event Log call as a [`ChannelQueryError`], keeping its Win32 code beside `message`.
///
/// Every failed call whose `Error` can report `accessDenied` builds its error here, so the code
/// that decides the kind is extracted in one place, and a Windows test drives it with a real
/// `Error`. Per-path query statuses already arrive as plain codes and do not pass through it.
#[cfg(target_os = "windows")]
pub(super) fn channel_query_error(error: &Error, message: String) -> ChannelQueryError {
    ChannelQueryError::win32(win32_code(error), message)
}

/// Extract the Win32 error code from an HRESULT or raw error code.
#[cfg(target_os = "windows")]
fn win32_code(error: &Error) -> u32 {
    (error.code().0 & 0xFFFF) as u32
}

#[cfg(target_os = "windows")]
fn is_insufficient_buffer(error: &Error) -> bool {
    win32_code(error) == 122
}

// `ERROR_NO_MORE_ITEMS` and `RPC_S_INVALID_BOUND` are recognised in `super::fetch`, which owns the
// decision they feed and is tested on every platform rather than only on this one.

#[cfg(test)]
#[path = "tests/remote_refusal.rs"]
mod remote_refusal;
#[cfg(test)]
#[path = "tests/stream_delivery.rs"]
mod stream_delivery;

#[cfg(test)]
mod portable_tests {
    use std::cell::Cell;
    #[cfg(target_os = "windows")]
    use std::slice;

    use super::super::models::{
        EvtxCoverageGapKind, EvtxLevel, EvtxOriginKind, ProviderMessageStage,
    };
    use super::super::parser::DescriptionOutcome;
    use super::*;
    #[cfg(target_os = "windows")]
    use windows::Win32::System::EventLog::EVT_VARIANT_0;

    #[cfg(target_os = "windows")]
    struct QueryNameArrayBuffer {
        bytes: Vec<u8>,
        _names: Vec<Vec<u16>>,
        _pointers: Vec<PWSTR>,
    }

    #[cfg(target_os = "windows")]
    impl QueryNameArrayBuffer {
        fn new(names: &[&str], variant_type: u32) -> Self {
            let mut encoded = names
                .iter()
                .map(|name| name.encode_utf16().chain(Some(0)).collect::<Vec<u16>>())
                .collect::<Vec<_>>();
            let mut pointers = encoded
                .iter_mut()
                .map(|name| PWSTR(name.as_mut_ptr()))
                .collect::<Vec<_>>();
            let variant = EVT_VARIANT {
                Anonymous: EVT_VARIANT_0 {
                    StringArr: pointers.as_mut_ptr(),
                },
                Count: names.len() as u32,
                Type: variant_type,
            };
            let bytes = unsafe {
                slice::from_raw_parts(
                    (&variant as *const EVT_VARIANT).cast::<u8>(),
                    std::mem::size_of::<EVT_VARIANT>(),
                )
            }
            .to_vec();
            Self {
                bytes,
                _names: encoded,
                _pointers: pointers,
            }
        }
    }

    #[cfg(target_os = "windows")]
    struct QueryStatusArrayBuffer {
        bytes: Vec<u8>,
        _statuses: Vec<u32>,
    }

    #[cfg(target_os = "windows")]
    impl QueryStatusArrayBuffer {
        fn new(statuses: &[u32], variant_type: u32) -> Self {
            let mut values = statuses.to_vec();
            let variant = EVT_VARIANT {
                Anonymous: EVT_VARIANT_0 {
                    UInt32Arr: values.as_mut_ptr(),
                },
                Count: statuses.len() as u32,
                Type: variant_type,
            };
            let bytes = unsafe {
                slice::from_raw_parts(
                    (&variant as *const EVT_VARIANT).cast::<u8>(),
                    std::mem::size_of::<EVT_VARIANT>(),
                )
            }
            .to_vec();
            Self {
                bytes,
                _statuses: values,
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn query_name_array_variant_type() -> u32 {
        (EvtVarTypeString.0 as u32) | EVT_VARIANT_ARRAY_TYPE_MASK
    }

    #[cfg(target_os = "windows")]
    fn query_status_array_variant_type() -> u32 {
        (EvtVarTypeUInt32.0 as u32) | EVT_VARIANT_ARRAY_TYPE_MASK
    }

    #[cfg(target_os = "windows")]
    fn inspect_decoded_query_statuses(
        names_buffer: &[u8],
        statuses_buffer: &[u8],
        coverage_channel: &str,
        remote_machine: Option<&str>,
    ) -> QueryStatusInspection {
        match decode_query_path_statuses(
            names_buffer,
            statuses_buffer,
            coverage_channel,
            remote_machine,
        ) {
            Ok(statuses) => QueryStatusInspection::Available(statuses),
            Err(detail) => QueryStatusInspection::Unavailable {
                path: coverage_channel.to_string(),
                detail,
            },
        }
    }

    fn inspect_query_status_list(
        names: Vec<String>,
        statuses: Vec<u32>,
        coverage_channel: &str,
        remote_machine: Option<&str>,
    ) -> QueryStatusInspection {
        match decode_query_path_status_list(names, statuses, coverage_channel, remote_machine) {
            Ok(statuses) => QueryStatusInspection::Available(statuses),
            Err(detail) => QueryStatusInspection::Unavailable {
                path: coverage_channel.to_string(),
                detail,
            },
        }
    }

    #[test]
    fn provider_gap_preserves_remote_source_stage_code_and_stable_text() {
        let gap = provider_message_gap(
            "remote-host/ForwardedEvents",
            "Example.Provider",
            ProviderMessageStage::OpenPublisherMetadata,
            2,
        );

        assert_eq!(gap.source, "remote-host/ForwardedEvents");
        assert_eq!(gap.kind, EvtxCoverageGapKind::Provider);
        assert_eq!(
            *gap.provider_message.expect("typed provider context"),
            super::super::models::ProviderMessageCoverage {
                provider: "Example.Provider".to_string(),
                stage: ProviderMessageStage::OpenPublisherMetadata,
                error_code: 2,
            }
        );
        assert_eq!(
            gap.reason,
            "provider message for Example.Provider could not be rendered at \
             EvtOpenPublisherMetadata (Windows error 2); raw event data is shown instead"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn query_status_decoder_accepts_equally_sized_name_and_status_arrays() {
        let names = QueryNameArrayBuffer::new(
            &["Security", "Application", "ForwardedEvents"],
            query_name_array_variant_type(),
        );
        let statuses =
            QueryStatusArrayBuffer::new(&[0, 5, 1314], query_status_array_variant_type());

        let inspection = inspect_decoded_query_statuses(
            &names.bytes,
            &statuses.bytes,
            "Application",
            Some("HOST-A"),
        );

        assert_eq!(
            inspection,
            QueryStatusInspection::Available(vec![
                QueryPathStatus {
                    path: "HOST-A/Security".to_string(),
                    status: 0,
                },
                QueryPathStatus {
                    path: "HOST-A/Application".to_string(),
                    status: 5,
                },
                QueryPathStatus {
                    path: "HOST-A/ForwardedEvents".to_string(),
                    status: 1314,
                },
            ])
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn query_status_decoder_rejects_mismatched_name_and_status_counts() {
        let names = QueryNameArrayBuffer::new(
            &["Security", "Application"],
            query_name_array_variant_type(),
        );
        let statuses = QueryStatusArrayBuffer::new(&[0], query_status_array_variant_type());

        let inspection =
            inspect_decoded_query_statuses(&names.bytes, &statuses.bytes, "Security", None);

        assert_eq!(
            inspection,
            QueryStatusInspection::Unavailable {
                path: "Security".to_string(),
                detail: "EvtGetQueryInfo returned 2 query paths but 1 statuses".to_string(),
            }
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn query_status_decoder_rejects_unexpected_name_variant_type() {
        let names = QueryNameArrayBuffer::new(&["Security"], query_status_array_variant_type());
        let statuses = QueryStatusArrayBuffer::new(&[0], query_status_array_variant_type());

        let inspection =
            inspect_decoded_query_statuses(&names.bytes, &statuses.bytes, "Security", None);

        assert_eq!(
            inspection,
            QueryStatusInspection::Unavailable {
                path: "Security".to_string(),
                detail: format!(
                    "EvtGetQueryInfo(EvtQueryNames) returned unexpected variant type {}",
                    query_status_array_variant_type()
                ),
            }
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn query_status_decoder_rejects_unexpected_status_variant_type() {
        let names = QueryNameArrayBuffer::new(&["Security"], query_name_array_variant_type());
        let statuses = QueryStatusArrayBuffer::new(&[0], query_name_array_variant_type());

        let inspection =
            inspect_decoded_query_statuses(&names.bytes, &statuses.bytes, "Security", None);

        assert_eq!(
            inspection,
            QueryStatusInspection::Unavailable {
                path: "Security".to_string(),
                detail: format!(
                    "EvtGetQueryInfo(EvtQueryStatuses) returned unexpected variant type {}",
                    query_name_array_variant_type()
                ),
            }
        );
    }

    #[test]
    fn query_status_decoder_rejects_names_without_statuses() {
        let inspection =
            inspect_query_status_list(vec!["Security".to_string()], Vec::new(), "Security", None);

        assert_eq!(
            inspection,
            QueryStatusInspection::Unavailable {
                path: "Security".to_string(),
                detail: "EvtGetQueryInfo returned 1 query paths but 0 statuses".to_string(),
            }
        );
    }

    #[test]
    fn query_status_decoder_rejects_statuses_without_names() {
        let inspection = inspect_query_status_list(Vec::new(), vec![5], "Security", Some("HOST-A"));

        assert_eq!(
            inspection,
            QueryStatusInspection::Unavailable {
                path: "Security".to_string(),
                detail: "EvtGetQueryInfo returned 0 query paths but 1 statuses".to_string(),
            }
        );
    }

    #[test]
    fn query_info_buffer_limit_rejects_oversized_service_claims_before_resize() {
        let error = next_query_info_buffer_len(
            std::mem::size_of::<u32>(),
            u32::try_from(MAX_QUERY_INFO_VARIANT_BYTES + 1).expect("oversized test value fits"),
        )
        .expect_err("oversized query-info buffers must be rejected");

        assert!(error.contains(&format!(
            "{}-byte Event Log size limit",
            MAX_QUERY_INFO_VARIANT_BYTES
        )));
        assert!(error.contains(&(MAX_QUERY_INFO_VARIANT_BYTES + 1).to_string()));
    }

    #[test]
    fn forwarded_event_uses_its_own_system_channel_for_provider_database_selection() {
        assert_eq!(
            provider_database_channel(Some("Original/Operational"), "ForwardedEvents"),
            "Original/Operational"
        );
        assert_eq!(
            provider_database_channel(None, "Application"),
            "Application"
        );
    }

    #[test]
    fn provider_message_context_serializes_as_typed_camel_case_wire_data() {
        let gap = provider_message_gap(
            "Application",
            "Example.Provider",
            ProviderMessageStage::FormatMessage,
            15027,
        );
        let json = serde_json::to_value(&gap).expect("provider gap serializes");

        assert_eq!(json["providerMessage"]["provider"], "Example.Provider");
        assert_eq!(json["providerMessage"]["stage"], "formatMessage");
        assert_eq!(json["providerMessage"]["errorCode"], 15027);
        assert!(serde_json::to_value(EvtxCoverageGap::new(
            "offline.evtx",
            EvtxCoverageGapKind::Provider,
            "offline provider description unavailable",
        ))
        .expect("offline gap serializes")
        .get("providerMessage")
        .is_none());
    }

    #[test]
    fn complete_database_description_wins_without_calling_native() {
        let native_calls = Cell::new(0);
        let outcome = select_provider_message(
            Ok(Some(DescriptionOutcome::Rendered(
                "database message".to_string(),
            ))),
            "Application",
            "Example.Provider",
            || {
                native_calls.set(native_calls.get() + 1);
                Ok(Some("native message".to_string()))
            },
        );

        assert_eq!(outcome.message.as_deref(), Some("database message"));
        assert!(outcome.provider_gaps.is_empty());
        assert_eq!(native_calls.get(), 0);
    }

    #[test]
    fn database_miss_falls_through_to_native_without_warning() {
        let native_calls = Cell::new(0);
        let outcome = select_provider_message(Ok(None), "Application", "Example.Provider", || {
            native_calls.set(native_calls.get() + 1);
            Ok(Some("native message".to_string()))
        });

        assert_eq!(outcome.message.as_deref(), Some("native message"));
        assert!(outcome.provider_gaps.is_empty());
        assert_eq!(native_calls.get(), 1);
    }

    #[test]
    fn incomplete_database_description_is_healed_by_native_success() {
        let outcome = select_provider_message(
            Ok(Some(DescriptionOutcome::MissingInsertions(vec![2]))),
            "Application",
            "Example.Provider",
            || Ok(Some("native message".to_string())),
        );

        assert_eq!(outcome.message.as_deref(), Some("native message"));
        assert!(outcome.provider_gaps.is_empty());
    }

    #[test]
    fn database_lookup_error_stays_visible_while_native_is_attempted() {
        let native_calls = Cell::new(0);
        let outcome = select_provider_message(
            Err("provider database payload is corrupt".to_string()),
            "Application",
            "Example.Provider",
            || {
                native_calls.set(native_calls.get() + 1);
                Ok(Some("native message".to_string()))
            },
        );

        assert_eq!(outcome.message.as_deref(), Some("native message"));
        assert_eq!(native_calls.get(), 1);
        assert_eq!(outcome.provider_gaps.len(), 1);
        assert_eq!(outcome.provider_gaps[0].kind, EvtxCoverageGapKind::Provider);
        assert!(outcome.provider_gaps[0].provider_message.is_none());
        assert!(outcome.provider_gaps[0]
            .reason
            .contains("provider database lookup failed for Example.Provider"));
    }

    #[test]
    fn native_description_failure_projects_record_and_typed_diagnostic_to_tail_queue() {
        let outcome = select_provider_message(Ok(None), "Application", "Example.Provider", || {
            Err(NativeProviderFailure {
                stage: ProviderMessageStage::FormatMessage,
                error_code: 15027,
            })
        });
        let mut dedup = ProviderGapDedup::persistent_tail();
        let projected = project_tail_delivery(
            test_record("raw fallback"),
            outcome.provider_gaps,
            &mut dedup,
        );

        assert_eq!(projected.record.message, "raw fallback");
        assert_eq!(projected.provider_gaps.len(), 1);
        assert_eq!(
            projected.provider_gaps[0]
                .provider_message
                .as_ref()
                .map(|context| (context.stage, context.error_code)),
            Some((ProviderMessageStage::FormatMessage, 15027))
        );
        let (queued_record, queued_gaps) = projected.into_pending_parts();
        assert_eq!(queued_record.message, "raw fallback");
        assert_eq!(queued_gaps[0].kind, EvtxCoverageGapKind::Provider);
        assert_eq!(
            format_coverage_gap(&queued_gaps[0]),
            "Application: provider message for Example.Provider could not be rendered at \
             EvtFormatMessage (Windows error 15027); raw event data is shown instead"
        );
    }

    #[test]
    fn unregistered_windows_source_uses_its_embedded_human_description() {
        let mut outcome = select_provider_message(
            Ok(None),
            "Application",
            "Microsoft-Windows-AppXDeploymentServer/Operational",
            || {
                Err(NativeProviderFailure {
                    stage: ProviderMessageStage::OpenPublisherMetadata,
                    error_code: 2,
                })
            },
        );
        let fields = vec![
            EvtxField {
                name: "Data1".into(),
                value: "MSIXDeployment".into(),
            },
            EvtxField {
                name: "Data2".into(),
                value: "DeleteMachineFolder".into(),
            },
            EvtxField {
                name: "Data3".into(),
                value: "Package cleanup completed and the machine folder was removed.".into(),
            },
        ];

        recover_unregistered_provider_message(&mut outcome, &fields);

        assert_eq!(
            outcome.message.as_deref(),
            Some("Package cleanup completed and the machine folder was removed.")
        );
        assert!(outcome.provider_gaps.is_empty());
    }

    #[test]
    fn missing_provider_metadata_without_event_data_remains_a_gap() {
        let mut outcome = select_provider_message(Ok(None), "Application", "Empty.Source", || {
            Err(NativeProviderFailure {
                stage: ProviderMessageStage::OpenPublisherMetadata,
                error_code: 2,
            })
        });

        recover_unregistered_provider_message(&mut outcome, &[]);

        assert!(outcome.message.is_none());
        assert_eq!(outcome.provider_gaps.len(), 1);
    }

    #[test]
    fn poisoned_optional_metadata_still_projects_parsed_record_and_native_diagnostic() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Example.Provider'/>
    <EventID>7</EventID>
    <Level>4</Level>
    <TimeCreated SystemTime='2026-08-11T12:00:00.000000000Z'/>
    <EventRecordID>4242</EventRecordID>
    <Channel>Application</Channel>
    <Computer>HOST-A</Computer>
  </System>
  <EventData><Data Name='Payload'>raw fallback</Data></EventData>
</Event>"#;
        let maps = std::sync::RwLock::new(MapRegistry::new());
        let providers = std::sync::RwLock::new(ProviderStore::default());
        let metadata = std::sync::Mutex::new(());
        let dedup = std::sync::Mutex::new(ProviderGapDedup::persistent_tail());
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = metadata.lock().expect("metadata lock starts healthy");
            panic!("poison optional publisher metadata");
        }));
        assert!(poisoned.is_err());
        assert!(metadata.is_poisoned());

        let delivery = render_tail_xml(
            xml,
            TailRenderState {
                channel: "Application",
                source_label: "Live",
                maps: &maps,
                providers: &providers,
                publisher_metadata: &metadata,
                provider_gap_dedup: &dedup,
            },
            |_, _| {
                Err(NativeProviderFailure {
                    stage: ProviderMessageStage::FormatMessage,
                    error_code: 15027,
                })
            },
        )
        .expect("optional renderer state must not discard a parsed record");
        let (record, diagnostics) = delivery.into_pending_parts();

        assert_eq!(record.event_record_id, 4242);
        assert_eq!(record.provider, "Example.Provider");
        assert_eq!(record.message, "Payload: raw fallback");
        assert_eq!(record.source_label, "Live");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            format_coverage_gap(&diagnostics[0]),
            "Application: provider message for Example.Provider could not be rendered at \
             EvtFormatMessage (Windows error 15027); raw event data is shown instead"
        );
    }

    #[test]
    fn polling_scan_projects_record_and_provider_gap_into_tail_batch() {
        let gap = provider_message_gap(
            "Application",
            "Example.Provider",
            ProviderMessageStage::OpenPublisherMetadata,
            15002,
        );
        let scan = ChannelScan {
            records: vec![test_record("raw fallback")],
            delivered: 1,
            gaps: Vec::new(),
            provider_gaps: vec![gap.clone()],
            cancelled: false,
        };
        let mut dedup = ProviderGapDedup::persistent_tail();

        let projected = project_polling_tail_scan("Application", "Application", scan, &mut dedup);
        assert!(!projected.is_empty());
        let batch = projected.into_batch("tail-request", "Application", 7);

        assert_eq!(batch.request_id, "tail-request");
        assert_eq!(batch.channel, "Application");
        assert_eq!(batch.sequence, 7);
        assert_eq!(batch.mode, super::super::models::EvtxLiveMode::Polling);
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].message, "raw fallback");
        assert_eq!(batch.coverage_gaps, vec![gap]);
    }

    #[test]
    fn provider_gap_dedup_normalizes_provider_and_keeps_stages_distinct() {
        let mut dedup = ProviderGapDedup::persistent_tail();
        let first = provider_message_gap(
            "Application",
            "Example.Provider",
            ProviderMessageStage::OpenPublisherMetadata,
            2,
        );
        let repeated = provider_message_gap(
            "Application",
            " example.provider ",
            ProviderMessageStage::OpenPublisherMetadata,
            15002,
        );
        let distinct_stage = provider_message_gap(
            "Application",
            "EXAMPLE.PROVIDER",
            ProviderMessageStage::FormatMessage,
            2,
        );

        assert!(dedup.keep(&first));
        assert_eq!(dedup.seen.len(), 1);
        assert_eq!(
            dedup.tail_insertion_order.as_ref().map(VecDeque::len),
            Some(1)
        );
        assert!(!dedup.keep(&repeated));
        assert_eq!(dedup.seen.len(), 1);
        assert_eq!(
            dedup.tail_insertion_order.as_ref().map(VecDeque::len),
            Some(1)
        );
        assert!(dedup.keep(&distinct_stage));
        assert_eq!(dedup.seen.len(), 2);
        assert_eq!(
            dedup.tail_insertion_order.as_ref().map(VecDeque::len),
            Some(2)
        );
    }

    #[test]
    fn finite_scan_dedup_rejects_first_key_after_tail_cap_plus_one_distinct_keys() {
        let mut dedup = ProviderGapDedup::exact_scan();
        let first = provider_message_gap(
            "Application",
            "Example.Provider.0",
            ProviderMessageStage::FormatMessage,
            15027,
        );
        assert!(dedup.keep(&first));
        for index in 1..=MAX_PROVIDER_GAP_DEDUP_ENTRIES {
            let gap = provider_message_gap(
                "Application",
                &format!("Example.Provider.{index}"),
                ProviderMessageStage::FormatMessage,
                15027,
            );
            assert!(dedup.keep(&gap));
        }

        assert!(!dedup.keep(&first));
        assert_eq!(dedup.seen.len(), MAX_PROVIDER_GAP_DEDUP_ENTRIES + 1);
    }

    #[test]
    fn provider_gap_dedup_evicts_oldest_entry_at_hard_bound() {
        let mut dedup = ProviderGapDedup::persistent_tail();
        for index in 0..=1024 {
            let gap = provider_message_gap(
                "Application",
                &format!("Example.Provider.{index}"),
                ProviderMessageStage::FormatMessage,
                15027,
            );
            assert!(dedup.keep(&gap));
        }

        assert_eq!(dedup.seen.len(), 1024);
        assert_eq!(
            dedup.tail_insertion_order.as_ref().map(VecDeque::len),
            Some(1024)
        );
        assert!(dedup.keep(&provider_message_gap(
            "Application",
            "Example.Provider.0",
            ProviderMessageStage::FormatMessage,
            15027,
        )));
        assert!(!dedup.keep(&provider_message_gap(
            "Application",
            "Example.Provider.1024",
            ProviderMessageStage::FormatMessage,
            15027,
        )));
        assert_eq!(dedup.seen.len(), 1024);
        assert_eq!(
            dedup.tail_insertion_order.as_ref().map(VecDeque::len),
            Some(1024)
        );
    }

    #[test]
    fn subscription_batch_keeps_boundary_record_and_provider_diagnostic_together() {
        let mut pending = PendingTailBatch::default();
        for _ in 0..EVENT_FETCH_BATCH - 1 {
            assert!(!pending.push_rendered(test_record("raw fallback"), Vec::new(), "Application"));
        }
        let gap = provider_message_gap(
            "Application",
            "Example.Provider",
            ProviderMessageStage::FormatMessage,
            15027,
        );

        assert!(pending.push_rendered(
            test_record("raw fallback"),
            vec![gap.clone()],
            "Application"
        ));
        let (records, gaps) = pending.take();

        assert_eq!(records.len(), EVENT_FETCH_BATCH);
        assert_eq!(gaps, vec![gap]);
    }

    #[test]
    fn tolerated_access_failure_becomes_a_channel_coverage_gap() {
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Available(vec![QueryPathStatus {
                path: "Security".to_string(),
                status: 5,
            }]),
        );

        assert_eq!(scan.records.len(), 0);
        assert!(
            scan.gaps.iter().any(|gap| {
                gap.kind == EvtxCoverageGapKind::AccessDenied
                    && gap.message.contains("Security")
                    && gap.message.contains("Windows error 5")
            }),
            "tolerated access-denied query status must stay visible as access-denied coverage"
        );
        let (scan, state) = scan.with_configuration(false, || ChannelEnabledState::Unknown);
        assert_eq!(state, ChannelEnabledState::Unknown);
        let (scan, state) = scan.with_configuration(false, || ChannelEnabledState::Disabled);
        assert_eq!(state, ChannelEnabledState::Disabled);
        let (mut scan, state) = scan.with_configuration(true, || panic!("probe after Stop"));
        assert_eq!(state, ChannelEnabledState::Unknown);
        scan.cancelled = true;
        let (scan, state) = scan.with_configuration(false, || panic!("probe after cancellation"));
        assert_eq!(state, ChannelEnabledState::Unknown);
        assert!(scan
            .gaps
            .iter()
            .any(|gap| gap.message.contains("Windows error 5")));
    }

    #[test]
    fn multiple_query_path_statuses_only_report_failed_paths() {
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Available(vec![
                QueryPathStatus {
                    path: "Application".to_string(),
                    status: 0,
                },
                QueryPathStatus {
                    path: "Security".to_string(),
                    status: 5,
                },
                QueryPathStatus {
                    path: "System".to_string(),
                    status: 1314,
                },
            ]),
        );

        assert_eq!(
            scan.gaps,
            vec![
                ScanGap {
                    kind: EvtxCoverageGapKind::AccessDenied,
                    read_failure_path: Some("Security".to_string()),
                    message: "Security: the Event Log service refused the channel query (Windows error 5: Access is denied)".to_string(),
                    coalesced_count: 0,
                },
                ScanGap {
                    kind: EvtxCoverageGapKind::AccessDenied,
                    read_failure_path: Some("System".to_string()),
                    message: "System: the Event Log service refused the channel query (Windows error 1314: A required privilege is not held by the client)".to_string(),
                    coalesced_count: 0,
                },
            ]
        );
    }

    #[test]
    fn readable_empty_channel_stays_gap_free() {
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Available(vec![QueryPathStatus {
                path: "Application".to_string(),
                status: 0,
            }]),
        );

        assert_eq!(scan.records.len(), 0);
        assert!(scan.gaps.is_empty());
    }

    #[test]
    fn query_status_inspection_failure_does_not_claim_completeness() {
        let mut scan = ChannelScan {
            records: vec![test_record("kept record")],
            delivered: 1,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Unavailable {
                path: "Application".to_string(),
                detail: "EvtGetQueryInfo(EvtQueryStatuses): Windows error 122".to_string(),
            },
        );

        assert_eq!(scan.records.len(), 1);
        assert!(
            scan.gaps.iter().any(|gap| {
                gap.kind == EvtxCoverageGapKind::Record
                    && gap.message.contains("Application")
                    && gap.message.contains("query status")
                    && gap.message.contains("Windows error 122")
            }),
            "missing query-status inspection must become explicit coverage uncertainty"
        );
    }

    #[test]
    fn query_names_inspection_failure_keeps_delivered_records() {
        let mut scan = ChannelScan {
            records: vec![test_record("kept record")],
            delivered: 1,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Unavailable {
                path: "Application".to_string(),
                detail: "EvtGetQueryInfo(EvtQueryNames): Windows error 122".to_string(),
            },
        );

        assert_eq!(scan.records.len(), 1);
        assert_eq!(scan.records[0].message, "kept record");
        assert_eq!(
            scan.gaps,
            vec![ScanGap::record(
                "Application: query status could not be inspected after EvtQuery; channel completeness is unknown (EvtGetQueryInfo(EvtQueryNames): Windows error 122)".to_string(),
            )]
        );
    }

    #[test]
    fn partial_evidence_keeps_delivered_records_alongside_gap() {
        let mut scan = ChannelScan {
            records: vec![test_record("kept record")],
            delivered: 1,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Available(vec![QueryPathStatus {
                path: "Security".to_string(),
                status: 5,
            }]),
        );

        assert_eq!(scan.records.len(), 1);
        assert_eq!(scan.records[0].message, "kept record");
        assert!(!scan.gaps.is_empty());
    }

    #[test]
    fn empty_query_status_decode_becomes_unavailable_and_keeps_delivered_records() {
        let inspection =
            match decode_query_path_status_list(Vec::new(), Vec::new(), "Application", None) {
                Ok(statuses) => QueryStatusInspection::Available(statuses),
                Err(detail) => QueryStatusInspection::Unavailable {
                    path: "Application".to_string(),
                    detail,
                },
            };
        let mut scan = ChannelScan {
            records: vec![test_record("kept record")],
            delivered: 1,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(false, &mut scan, &inspection);

        assert_eq!(scan.records.len(), 1);
        assert_eq!(scan.records[0].message, "kept record");
        assert!(matches!(
            inspection,
            QueryStatusInspection::Unavailable { .. }
        ));
        assert!(
            scan.gaps.iter().any(|gap| {
                gap.message.contains("Application")
                    && gap.message.contains("channel completeness is unknown")
                    && gap
                        .message
                        .contains("EvtGetQueryInfo returned no query paths or statuses")
            }),
            "empty query-status data must stay visible as unknown completeness"
        );
    }

    #[test]
    fn status_inspection_failure_adds_only_one_generic_gap() {
        let mut scan = ChannelScan {
            records: vec![test_record("kept record")],
            delivered: 1,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Unavailable {
                path: "Security".to_string(),
                detail: "EvtGetQueryInfo(EvtQueryStatuses): Windows error 5".to_string(),
            },
        );

        assert_eq!(scan.records.len(), 1);
        // The inspection failed with error 5, but the channel query itself ran: this is unknown
        // completeness, a record gap, and never an access-denied claim about the channel.
        assert_eq!(
            scan.gaps,
            vec![ScanGap::record(
                "Security: query status could not be inspected after EvtQuery; channel completeness is unknown (EvtGetQueryInfo(EvtQueryStatuses): Windows error 5)".to_string(),
            )]
        );
        assert!(
            !scan.gaps[0].message.contains("refused the channel query"),
            "inspection failures must not fabricate a second access-denied gap"
        );
    }

    #[test]
    fn remote_status_root_dot_keeps_channel_ownership() {
        for (machine, reported) in [
            ("LAB-TAIL-A.example.", "lab-tail-a.example"),
            ("LAB-TAIL-A.example", "lab-tail-a.example."),
        ] {
            let source = format!("{machine}/Microsoft-Windows-Example/Operational");
            let qualify = |path: &str| qualify_query_status_path(path, &source, Some(machine));
            let bare = "microsoft-windows-example/OPERATIONAL";
            assert_eq!(qualify(bare), source);
            let other = "lab-tail-a.example.other/System";
            assert_eq!(qualify(other), other);
            assert_eq!(qualify(&format!("{reported}/{bare}")), source);
            assert_eq!(
                qualify(&format!("{reported}/System")),
                format!("{machine}/System")
            );
        }
    }

    #[test]
    fn query_status_paths_preserve_the_requested_source_spelling() {
        let source = "HOST-A/Microsoft-Windows-Example/Operational";
        for path in [
            "microsoft-windows-example/OPERATIONAL",
            "host-a/microsoft-windows-example/OPERATIONAL",
        ] {
            assert_eq!(
                qualify_query_status_path(path, source, Some("HOST-A")),
                source
            );
        }
        assert_eq!(
            qualify_query_status_path("security", "HOST-A/Security", Some("HOST-A")),
            "HOST-A/Security"
        );
        assert_eq!(
            qualify_query_status_path("security", "Security", None),
            "Security"
        );
        for other in [
            "HOST-B/Microsoft-Windows-Example/Operational",
            "HOST-A/System",
        ] {
            assert_eq!(
                qualify_query_status_path(other, source, Some("HOST-A")),
                other
            );
        }
    }

    #[test]
    fn remote_query_status_gap_uses_machine_and_channel_label() {
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };

        append_query_status_gaps(
            true,
            &mut scan,
            &QueryStatusInspection::Available(vec![QueryPathStatus {
                path: "HOST-A/Security".to_string(),
                status: 5,
            }]),
        );

        assert!(
            scan.gaps.iter().any(|gap| {
                gap.kind == EvtxCoverageGapKind::AccessDenied
                    && gap.message.contains("HOST-A/Security")
                    && !gap.message.contains(": Security")
            }),
            "remote gaps must identify machine/channel and keep the refusal's kind"
        );
    }

    #[test]
    fn polling_tail_keeps_a_refused_channel_visible() {
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };
        append_query_status_gaps(
            false,
            &mut scan,
            &QueryStatusInspection::Available(vec![QueryPathStatus {
                path: "Security".to_string(),
                status: 5,
            }]),
        );

        let projected = project_polling_tail_scan(
            "Security",
            "Security",
            scan,
            &mut ProviderGapDedup::persistent_tail(),
        );

        let [gap] = projected.coverage_gaps.as_slice() else {
            panic!("expected a single refused channel");
        };
        assert_eq!(gap.kind, EvtxCoverageGapKind::AccessDenied);
        assert_eq!(gap.unread_channel.as_deref(), Some("Security"));
        assert_eq!(
            format_coverage_gap(gap),
            "Security: the Event Log service refused the channel query (Windows error 5: Access is denied)"
        );
    }

    #[test]
    fn tail_start_refusal_returns_an_inactive_typed_status() {
        for (remote, code, denied) in [
            (false, 5, true),
            (false, 1314, true),
            (true, 5, true),
            (true, 1314, true),
            (true, 1326, true),
            (true, 86, true),
            (true, 1327, true),
            (true, 1385, true),
            (false, 1326, false),
            (true, 1722, false),
            (true, 15007, false),
        ] {
            let source = if remote {
                "fixture/Security"
            } else {
                "Security"
            };
            let status = unavailable_tail_start(
                "request".to_string(),
                "Security".to_string(),
                source,
                remote,
                ChannelQueryError::win32(code, "lecture refusée".to_string()),
            );
            assert!(!status.active);
            assert_eq!(status.next_sequence, 0);
            let [gap] = status.coverage_gaps.as_slice() else {
                panic!("expected one start failure for code {code}");
            };
            assert_eq!(gap.source, source);
            assert_eq!(gap.reason, "live tail unavailable (lecture refusée)");
            if denied {
                assert_eq!(gap.kind, EvtxCoverageGapKind::AccessDenied, "code {code}");
                assert_eq!(gap.unread_channel.as_deref(), Some("Security"));
            } else {
                assert_eq!(gap.kind, EvtxCoverageGapKind::TailStart, "code {code}");
                assert_eq!(gap.unread_channel, None);
            }
        }
    }

    #[test]
    fn polling_refusals_preserve_typed_wire_coverage_without_matching_the_message() {
        for status in [5, 1314] {
            let mut scan = ChannelScan {
                records: Vec::new(),
                delivered: 0,
                gaps: Vec::new(),
                provider_gaps: Vec::new(),
                cancelled: false,
            };
            append_query_status_gaps(
                true,
                &mut scan,
                &QueryStatusInspection::Available(vec![QueryPathStatus {
                    path: "fixture/Security".to_string(),
                    status,
                }]),
            );
            scan.gaps[0].message = "fixture/Security: Lecture refusée".to_string();
            let projected = project_polling_tail_scan(
                "Security",
                "fixture/Security",
                scan,
                &mut ProviderGapDedup::persistent_tail(),
            );
            let wire = serde_json::to_value(projected.into_batch("request", "Security", 0))
                .expect("serialize polling batch");
            let gap = &wire["coverageGaps"][0];
            assert_eq!(gap["kind"], "accessDenied");
            assert_eq!(gap["source"], "fixture/Security");
            assert_eq!(gap["unreadChannel"], "Security");
            assert_eq!(gap["reason"], "Lecture refusée");
        }
    }

    #[test]
    fn polling_tail_keeps_the_count_a_full_scan_coalesced() {
        // The scan is bounded by the tail's own rule, so its summary already carries the true
        // count. Bounding it a second time would replace that count with 1.
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };
        for index in 0..MAX_TAIL_COVERAGE_GAPS + 5 {
            push_bounded_scan_gap(&mut scan.gaps, ScanGap::record(format!("gap-{index}")));
        }

        let projected = project_polling_tail_scan(
            "Application",
            "Application",
            scan,
            &mut ProviderGapDedup::persistent_tail(),
        );

        assert_eq!(projected.coverage_gaps.len(), MAX_TAIL_COVERAGE_GAPS);
        assert_eq!(projected.coverage_gaps[0].reason, "gap-0");
        assert_eq!(
            projected.coverage_gaps.last(),
            Some(&EvtxCoverageGap::tail_diagnostics_summary("Application", 6))
        );
    }

    #[test]
    fn scan_gaps_share_the_tail_bound_and_keep_the_kinds_that_fit() {
        let summary = |omitted: usize| {
            format!("{TAIL_COVERAGE_SUMMARY_PREFIX}{omitted}{TAIL_COVERAGE_SUMMARY_SUFFIX}")
        };
        let mut gaps = vec![ScanGap {
            kind: EvtxCoverageGapKind::AccessDenied,
            read_failure_path: Some("Security".to_string()),
            message: "Security: refused".to_string(),
            coalesced_count: 0,
        }];
        for index in 1..MAX_TAIL_COVERAGE_GAPS {
            push_bounded_scan_gap(&mut gaps, ScanGap::record(format!("gap-{index}")));
        }

        assert_eq!(gaps.len(), MAX_TAIL_COVERAGE_GAPS);
        assert_eq!(gaps[0].kind, EvtxCoverageGapKind::AccessDenied);
        assert_eq!(
            gaps.last()
                .map(|gap| (gap.message.clone(), gap.coalesced_count)),
            Some((summary(1), 1))
        );

        push_bounded_scan_gap(
            &mut gaps,
            ScanGap {
                kind: EvtxCoverageGapKind::AccessDenied,
                read_failure_path: Some("Security".to_string()),
                message: "overflow".to_string(),
                coalesced_count: 0,
            },
        );
        assert_eq!(gaps.len(), MAX_TAIL_COVERAGE_GAPS);
        assert_eq!(
            gaps.last()
                .map(|gap| (gap.message.clone(), gap.coalesced_count)),
            Some((summary(2), 2))
        );

        let mut tail = Vec::new();
        for index in 0..=MAX_TAIL_COVERAGE_GAPS {
            let gap = EvtxCoverageGap::new(
                "Application",
                EvtxCoverageGapKind::Record,
                format!("gap-{index}"),
            );
            push_bounded_tail_coverage_gap(&mut tail, gap, "Application");
        }
        assert_eq!(tail.len(), MAX_TAIL_COVERAGE_GAPS);
        assert_eq!(tail[0].reason, "gap-0");
        assert_eq!(
            tail.last(),
            Some(&EvtxCoverageGap::tail_diagnostics_summary("Application", 2))
        );
    }

    #[test]
    fn remote_errors_distinguish_access_and_credential_refusals() {
        for code in [5, 1314] {
            assert_eq!(remote_error_kind(code), "access denied", "code {code}");
        }
        for code in [1326, 86, 1327, 1385] {
            assert_eq!(
                remote_error_kind(code),
                "credentials rejected",
                "code {code}"
            );
        }
        assert_eq!(remote_error_kind(53), "remote source unavailable");
        assert_eq!(remote_error_kind(15007), "remote source query failed");
    }

    #[test]
    fn a_refused_clear_is_denied_whether_local_or_remote() {
        // The same refusals the query paths report as access denied: running elevated, or with
        // other rights, is what changes the outcome.
        for code in [5, 1314] {
            assert!(live_access_refused(code, false), "local code {code}");
            assert!(live_access_refused(code, true), "remote code {code}");
        }
    }

    #[test]
    fn rejected_credentials_deny_only_a_remote_clear() {
        for code in [1326, 86, 1327, 1385] {
            assert!(live_access_refused(code, true), "remote code {code}");
            assert!(!live_access_refused(code, false), "local code {code}");
        }
    }

    #[test]
    fn any_other_clear_failure_is_unavailable() {
        for code in [2, 53, 1722, 15007] {
            assert!(!live_access_refused(code, false), "local code {code}");
            assert!(!live_access_refused(code, true), "remote code {code}");
        }
    }

    #[test]
    fn a_read_stopped_by_a_refusal_reports_access_denied() {
        for code in [5, 1314] {
            let gap = ScanGap::read_stopped(
                ChannelQueryError::win32(code, "Security: stopped after 3 events".to_string()),
                "Security",
                false,
            );
            assert_eq!(gap.kind, EvtxCoverageGapKind::AccessDenied, "code {code}");
            assert_eq!(gap.message, "Security: stopped after 3 events");
        }
        for failure in [
            ChannelQueryError::win32(15007, "Security: stopped after 3 events".to_string()),
            ChannelQueryError::from("Security: stopped after 3 events".to_string()),
        ] {
            assert_eq!(
                ScanGap::read_stopped(failure, "Security", false).kind,
                EvtxCoverageGapKind::Record
            );
        }
    }

    pub(super) fn test_record(message: &str) -> EvtxRecord {
        EvtxRecord {
            id: 0,
            event_record_id: 7,
            event_record_id_text: Some("7".to_string()),
            timestamp: String::new(),
            timestamp_epoch: None,
            provider: "Example.Provider".to_string(),
            channel: "Application".to_string(),
            event_id: 7,
            level: EvtxLevel::Information,
            computer: "HOST".to_string(),
            message: message.to_string(),
            event_data: Vec::new(),
            insertion_strings: None,
            raw_xml: "<Event/>".to_string(),
            source_label: "Live".to_string(),
            origin_kind: EvtxOriginKind::Event,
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
}

#[cfg(test)]
#[cfg(target_os = "windows")]
mod tests {
    use super::*;
    use windows::core::HRESULT;

    #[test]
    fn live_query_application() {
        let channels = enumerate_channels().expect("enumerate should work");
        println!("Total channels: {}", channels.len());
        let has_app = channels.iter().any(|c| c.name == "Application");
        println!("Has Application channel: {has_app}");

        let providers = std::sync::RwLock::new(ProviderStore::default());
        let records = query_channel("Application", &MapRegistry::new(), &providers, Some(3))
            .expect("query should work")
            .records;
        println!("Application records: {}", records.len());
        for (i, r) in records.iter().enumerate() {
            println!("--- Record {i} ---");
            println!(
                "  EventID: {}, Provider: {}, Level: {:?}",
                r.event_id, r.provider, r.level
            );
            println!("  Timestamp: {}", r.timestamp);
            println!("  Message: {}", &r.message[..r.message.len().min(100)]);
            println!("  XML prefix: {}", &r.raw_xml[..r.raw_xml.len().min(300)]);
        }
    }
    #[test]
    fn remote_render_and_metadata_errors_preserve_source_taxonomy() {
        assert!(format_remote_code("EvtRender", 5).contains("access denied"));
        assert!(format_remote_code("EvtOpenPublisherMetadata", 53)
            .contains("remote source unavailable"));
    }
    #[test]
    fn cached_publisher_metadata_failure_is_reused_without_rpc() {
        let mut cache = HashMap::from([(
            "provider".to_string(),
            PublisherMetadata::Failed(NativeProviderFailure {
                stage: ProviderMessageStage::OpenPublisherMetadata,
                error_code: 5,
            }),
        )]);
        let error = format_event_message(EVT_HANDLE(0), "provider", None, &mut cache)
            .expect_err("cached metadata failure must remain an error");
        assert_eq!(error.stage, ProviderMessageStage::OpenPublisherMetadata);
        assert_eq!(error.error_code, 5);
        assert_eq!(cache.len(), 1);
    }
    #[test]
    fn native_error_codes_keep_the_api_stage_that_produced_them() {
        for code in [2, 15002] {
            let failure =
                publisher_metadata_failure(&Error::from_hresult(HRESULT::from_win32(code)));
            assert_eq!(failure.stage, ProviderMessageStage::OpenPublisherMetadata);
            assert_eq!(failure.error_code, code);
        }
        for code in [2, 15027] {
            let failure = event_message_failure(&Error::from_hresult(HRESULT::from_win32(code)));
            assert_eq!(failure.stage, ProviderMessageStage::FormatMessage);
            assert_eq!(failure.error_code, code);
        }
    }
    #[test]
    fn stopping_an_unknown_tail_returns_an_error() {
        let error = stop_channel_tail("missing-request", "Application")
            .expect_err("missing tails must not report a clean stop");
        assert!(error.contains("was not found"));
    }
    fn tail_test_gap(reason: impl Into<String>) -> EvtxCoverageGap {
        EvtxCoverageGap::new("Application", EvtxCoverageGapKind::Record, reason)
    }

    fn tail_test_batch(sequence: u64, coverage_gaps: Vec<EvtxCoverageGap>) -> EvtxTailBatch {
        EvtxTailBatch {
            request_id: "tail-request".into(),
            channel: "Application".into(),
            sequence,
            mode: EvtxLiveMode::Polling,
            records: Vec::new(),
            coverage_gaps,
        }
    }

    #[test]
    fn tail_delivery_gaps_are_replayed_and_cleared() {
        let stored = Mutex::new(vec![
            tail_test_gap("previous gap"),
            tail_test_gap("current gap"),
        ]);
        let batch = tail_test_batch(0, vec![tail_test_gap("current gap")]);
        deliver_tail_batch(&stored, "Application", batch, |attempt| {
            assert_eq!(
                attempt.coverage_gaps,
                [tail_test_gap("current gap"), tail_test_gap("previous gap")]
            );
            Err("test emit failure")
        });
        assert!(has_pending_tail_coverage(&stored));
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(1, Vec::new()),
            |replay| {
                assert_eq!(replay.request_id, "tail-request");
                assert_eq!(replay.channel, "Application");
                assert_eq!(replay.sequence, 1);
                assert!(replay.records.is_empty());
                assert_eq!(replay.coverage_gaps.len(), 3);
                assert_eq!(
                    replay.coverage_gaps[..2],
                    [tail_test_gap("current gap"), tail_test_gap("previous gap")]
                );
                let loss = &replay.coverage_gaps[2];
                assert_eq!(loss.kind, EvtxCoverageGapKind::TailDelivery);
                assert_eq!(loss.tail_sequence, Some(0));
                assert_eq!(
                    loss.reason,
                    "live tail batch 0 was not delivered (test emit failure)"
                );
                Ok::<_, &str>(())
            },
        );
        assert!(!has_pending_tail_coverage(&stored));
    }

    #[test]
    fn failed_tail_delivery_replays_coalesced_gap_count() {
        let stored = Mutex::new(Vec::new());
        let mut gaps = (0..255)
            .map(|index| tail_test_gap(format!("gap-{index}")))
            .collect::<Vec<_>>();
        let coalesced = 9_007_199_254_740_993u128;
        gaps.push(EvtxCoverageGap::tail_diagnostics_summary(
            "Application",
            coalesced,
        ));
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(0, gaps.clone()),
            |_| Err("test emit failure"),
        );
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(1, Vec::new()),
            |replay| {
                assert_eq!(replay.coverage_gaps.len(), 256);
                assert_eq!(replay.coverage_gaps[..255], gaps[..255]);
                assert_eq!(
                    replay.coverage_gaps[255].tail_diagnostics_count(),
                    Some(coalesced + 1)
                );
                Err("test emit failure")
            },
        );
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(2, Vec::new()),
            |replay| {
                assert_eq!(replay.coverage_gaps.len(), 256);
                assert_eq!(replay.coverage_gaps[..255], gaps[..255]);
                assert_eq!(
                    replay.coverage_gaps[255].tail_diagnostics_count(),
                    Some(coalesced + 2)
                );
                Ok::<_, &str>(())
            },
        );
        assert!(!has_pending_tail_coverage(&stored));
    }

    #[test]
    fn failed_polling_refusal_remains_typed_in_stop_payload() {
        let source = "fixture/Security";
        let stored = Mutex::new(Vec::new());
        let mut scan = ChannelScan {
            records: Vec::new(),
            delivered: 0,
            gaps: Vec::new(),
            provider_gaps: Vec::new(),
            cancelled: false,
        };
        append_query_status_gaps(
            true,
            &mut scan,
            &QueryStatusInspection::Available(vec![QueryPathStatus {
                path: source.to_string(),
                status: 1314,
            }]),
        );
        let projected = project_polling_tail_scan(
            "Security",
            source,
            scan,
            &mut ProviderGapDedup::persistent_tail(),
        );
        let batch = projected.into_batch("request", "Security", 4);
        deliver_tail_batch(&stored, source, batch, |_| Err("disconnected"));

        let wire = serde_json::to_value(EvtxTailStatus {
            request_id: "request".to_string(),
            channel: "Security".to_string(),
            mode: EvtxLiveMode::Polling,
            active: false,
            next_sequence: 5,
            coverage_gaps: stored.into_inner().expect("stored Stop coverage"),
        })
        .expect("serialize Stop response");
        let gaps = wire["coverageGaps"]
            .as_array()
            .expect("typed Stop coverage");
        assert_eq!(gaps.len(), 2);
        assert_eq!(gaps[0]["kind"], "accessDenied");
        assert_eq!(gaps[0]["source"], source);
        assert_eq!(gaps[0]["unreadChannel"], "Security");
        assert_eq!(gaps[1]["kind"], "tailDelivery");
        assert_eq!(gaps[1]["source"], source);
        assert_eq!(gaps[1]["tailSequence"], 4);
    }

    #[test]
    fn replay_adds_both_summary_counts_and_new_overflow() {
        let mut fresh = (0..255)
            .map(|index| tail_test_gap(format!("fresh-{index}")))
            .collect::<Vec<_>>();
        let summary = EvtxCoverageGap::tail_diagnostics_summary("Application", 3);
        let mut pending = fresh.clone();
        pending[254] = tail_test_gap("pending-only");
        fresh.insert(0, summary.clone());
        pending.insert(5, summary);

        let stored = Mutex::new(pending);
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(0, fresh.clone()),
            |batch| {
                assert_eq!(batch.coverage_gaps.len(), 256);
                assert_eq!(batch.coverage_gaps[..255], fresh[1..]);
                assert_eq!(batch.coverage_gaps[255].tail_diagnostics_count(), Some(7));
                Err("test emit failure")
            },
        );
        let stop_gaps = stored.lock().expect("stored Stop coverage").clone();
        assert_eq!(stop_gaps.len(), 256);
        assert_eq!(stop_gaps[..255], fresh[1..]);
        assert_eq!(stop_gaps[255].tail_diagnostics_count(), Some(8));
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(1, Vec::new()),
            |replay| {
                assert_eq!(replay.coverage_gaps, stop_gaps);
                Ok::<_, &str>(())
            },
        );
        assert!(!has_pending_tail_coverage(&stored));
    }

    #[test]
    fn repeated_gaps_keep_their_summary_through_two_failed_deliveries() {
        let stored = Mutex::new(Vec::new());
        let mut repeated = vec![tail_test_gap("repeated diagnostic"); 255];
        repeated.push(EvtxCoverageGap::tail_diagnostics_summary("Application", 7));
        deliver_tail_batch(&stored, "Application", tail_test_batch(0, repeated), |_| {
            Err("test emit failure")
        });
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(1, Vec::new()),
            |_| Err("test emit failure"),
        );
        assert_eq!(
            stored
                .lock()
                .expect("stored coverage")
                .last()
                .and_then(EvtxCoverageGap::tail_diagnostics_count),
            Some(7)
        );

        let fresh = (0..255)
            .map(|index| tail_test_gap(format!("fresh-{index}")))
            .collect::<Vec<_>>();
        deliver_tail_batch(
            &stored,
            "Application",
            tail_test_batch(2, fresh.clone()),
            |replay| {
                assert_eq!(replay.coverage_gaps.len(), 256);
                assert_eq!(replay.coverage_gaps[..255], fresh);
                assert_eq!(replay.coverage_gaps[255].tail_diagnostics_count(), Some(10));
                Ok::<_, &str>(())
            },
        );
        assert!(!has_pending_tail_coverage(&stored));
    }

    #[test]
    fn remote_machine_names_reject_control_characters() {
        assert!(normalize_remote_machine_name("host\0suffix").is_err());
        assert!(normalize_remote_machine_name("host\nsuffix").is_err());
        assert_eq!(normalize_remote_machine_name(r"\\host").unwrap(), "host");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn subscription_coverage_gaps_are_bounded_and_coalesced() {
        let mut gaps = Vec::new();
        for index in 0..MAX_TAIL_COVERAGE_GAPS {
            push_bounded_tail_coverage_gap(
                &mut gaps,
                tail_test_gap(format!("gap-{index}")),
                "Application",
            );
        }

        assert_eq!(gaps.len(), MAX_TAIL_COVERAGE_GAPS);
        assert_eq!(gaps[0], tail_test_gap("gap-0"));
        assert_eq!(
            gaps.last()
                .and_then(EvtxCoverageGap::tail_diagnostics_count),
            Some(1)
        );

        push_bounded_tail_coverage_gap(&mut gaps, tail_test_gap("overflow"), "Application");
        assert_eq!(
            gaps.last()
                .and_then(EvtxCoverageGap::tail_diagnostics_count),
            Some(2)
        );
        let mut full = (0..MAX_TAIL_COVERAGE_GAPS)
            .map(|index| tail_test_gap(format!("raw-{index}")))
            .collect();
        push_bounded_tail_coverage_gap(&mut full, tail_test_gap("raw-overflow"), "Application");
        assert_eq!(
            full.last()
                .and_then(EvtxCoverageGap::tail_diagnostics_count),
            Some(2)
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn subscription_pending_batch_is_bounded_and_drains_at_fetch_limit() {
        let mut pending = PendingTailBatch::default();
        for event_record_id in 0..EVENT_FETCH_BATCH {
            assert!(!pending.is_full());
            let should_flush = pending.push_rendered(
                identity_test_record(event_record_id as u64, None, "<Event/>"),
                Vec::new(),
                "Application",
            );
            assert_eq!(should_flush, event_record_id + 1 == EVENT_FETCH_BATCH);
        }

        assert!(pending.is_ready());
        let (records, gaps) = pending.take();
        assert_eq!(records.len(), EVENT_FETCH_BATCH);
        assert!(gaps.is_empty());
        assert!(pending.records.is_empty());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn subscription_pending_record_is_retried_after_batch_drain() {
        let mut pending = PendingTailBatch::default();
        for event_record_id in 0..EVENT_FETCH_BATCH {
            assert!(!pending.is_full());
            pending.push_rendered(
                identity_test_record(event_record_id as u64, None, "<Event/>"),
                Vec::new(),
                "Application",
            );
        }

        assert!(pending.is_full());
        let next_record = identity_test_record(EVENT_FETCH_BATCH as u64, None, "<Event/>");
        let (records, gaps) = pending.take();
        assert_eq!(records.len(), EVENT_FETCH_BATCH);
        assert!(gaps.is_empty());
        assert!(!pending.is_full());
        assert!(!pending.push_rendered(next_record, Vec::new(), "Application"));
        assert_eq!(pending.records.len(), 1);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn polling_identity_keeps_lossless_large_id_text() {
        let mut first =
            identity_test_record(u64::MAX, Some(u64::MAX.to_string()), "<Event>A</Event>");
        let mut second = first.clone();
        second.event_record_id_text = Some("18446744073709551616".to_string());
        assert_ne!(
            polling_record_identity(&first),
            polling_record_identity(&second)
        );
        first.event_record_id_text = None;
        second.event_record_id_text = None;
        assert_eq!(
            polling_record_identity(&first),
            polling_record_identity(&second)
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn polling_identity_keeps_distinct_missing_id_xml_records() {
        let first = identity_test_record(0, Some("0".to_string()), "<Event>A</Event>");
        let second = identity_test_record(0, Some("0".to_string()), "<Event>B</Event>");
        assert_ne!(
            polling_record_identity(&first),
            polling_record_identity(&second)
        );
    }

    #[cfg(target_os = "windows")]
    fn identity_test_record(
        event_record_id: u64,
        event_record_id_text: Option<String>,
        raw_xml: &str,
    ) -> EvtxRecord {
        EvtxRecord {
            id: 0,
            event_record_id,
            event_record_id_text,
            timestamp: String::new(),
            timestamp_epoch: None,
            provider: String::new(),
            channel: String::new(),
            event_id: 0,
            level: super::super::models::EvtxLevel::Information,
            computer: String::new(),
            message: String::new(),
            event_data: Vec::new(),
            insertion_strings: None,
            raw_xml: raw_xml.to_string(),
            source_label: String::new(),
            origin_kind: super::super::models::EvtxOriginKind::Event,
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
}
#[cfg(all(test, target_os = "windows"))]
mod live_service_tests {
    //! Exercises the live path against the machine's own Event Log service.
    //!
    //! Ignored by default because it needs a real service with real events, which CI runners and
    //! developer machines cannot be relied on to have. Run deliberately on a Windows host:
    //!
    //! ```text
    //! cargo test --lib event_log::live::live_service_tests -- --ignored --nocapture
    //! ```
    //!
    //! These exist because every assumption in this file that was checked only by reasoning turned
    //! out to be wrong at least once. Compilation proves nothing about whether the service accepts
    //! what we send it.

    use super::*;
    // Only the assertions need the level type; the query path itself no longer builds records, so
    // importing it at module scope would warn in a non-test build.
    use super::super::models::EvtxLevel;
    // Named by the eligibility assertions below; the probe's own import is private to this module.
    use super::super::models::ChannelEnabledState;
    use cmtraceopen_parser::event_query::{EventQueryFilter, TimeWindow};

    const CHANNEL: &str = "Application";

    /// A registry local to the call, replacing what used to be an implicit process global. These
    /// tests are about the query reaching the service, not about mapping.
    fn no_maps() -> MapRegistry {
        MapRegistry::new()
    }

    fn no_providers() -> std::sync::RwLock<ProviderStore> {
        std::sync::RwLock::new(ProviderStore::default())
    }

    #[test]
    #[ignore = "requires a live Windows Event Log service with events"]
    fn an_unfiltered_query_returns_records() {
        let scan =
            query_channel(CHANNEL, &no_maps(), &no_providers(), Some(50)).expect("query succeeds");
        let records = scan.records;
        assert!(
            !records.is_empty(),
            "Application channel should have events"
        );
        let first = &records[0];
        assert!(!first.provider.is_empty(), "provider should be populated");
        assert_eq!(first.channel, CHANNEL);
        assert!(first.event_id > 0);
    }

    #[test]
    #[ignore = "requires a live Windows Event Log service with events"]
    fn a_time_filter_is_applied_by_the_service_and_narrows_the_result() {
        // The narrow window is queried first. Running the wide one first leaves a gap in which a
        // newly written event lands inside the one-hour result and outside the thirty-day one
        // already collected, failing the assertion for a reason that has nothing to do with
        // filtering. Querying narrow first makes any new event land in the wide result, which is
        // the direction the assertion tolerates.
        let narrow = query_channel_filtered(
            CHANNEL,
            &EventQueryFilter {
                time: Some(TimeWindow::Last {
                    milliseconds: 60 * 60 * 1000,
                }),
                ..Default::default()
            },
            &no_maps(),
            &no_providers(),
            None,
        )
        .expect("1 hour query succeeds")
        .records;

        let wide = query_channel_filtered(
            CHANNEL,
            &EventQueryFilter {
                time: Some(TimeWindow::Last {
                    milliseconds: 30 * 24 * 60 * 60 * 1000,
                }),
                ..Default::default()
            },
            &no_maps(),
            &no_providers(),
            None,
        )
        .expect("30 day query succeeds")
        .records;

        assert!(
            narrow.len() <= wide.len(),
            "a narrower window cannot return more events: {} vs {}",
            narrow.len(),
            wide.len()
        );
    }

    #[test]
    #[ignore = "requires a live Windows Event Log service with events"]
    fn a_level_filter_returns_only_that_level() {
        // Level 2 is Error. If the predicate were dropped or malformed the service would either
        // reject the query or return everything, and both show up here.
        let records = query_channel_filtered(
            CHANNEL,
            &EventQueryFilter {
                levels: vec![2],
                ..Default::default()
            },
            &no_maps(),
            &no_providers(),
            Some(200),
        )
        .expect("level query succeeds")
        .records;

        for record in &records {
            assert_eq!(
                record.level,
                EvtxLevel::Error,
                "level filter must be applied by the service, got {:?}",
                record.level
            );
        }
    }

    #[test]
    #[ignore = "requires a live Windows Event Log service with events"]
    fn an_impossible_filter_returns_nothing_rather_than_everything() {
        // A malformed predicate that the service ignores would show up as a full result set.
        let records = query_channel_filtered(
            CHANNEL,
            &EventQueryFilter {
                event_ids: vec![cmtraceopen_parser::event_query::EventIdSelector::Single {
                    id: 999_999,
                }],
                ..Default::default()
            },
            &no_maps(),
            &no_providers(),
            Some(50),
        )
        .expect("query succeeds")
        .records;

        assert!(
            records.is_empty(),
            "event id 999999 should match nothing, got {}",
            records.len()
        );
    }

    #[test]
    #[ignore = "requires a live Windows Event Log service with events"]
    fn system_fields_are_populated_from_real_events() {
        let records = query_channel_filtered(
            CHANNEL,
            &EventQueryFilter::default(),
            &no_maps(),
            &no_providers(),
            Some(200),
        )
        .expect("query succeeds")
        .records;

        assert!(!records.is_empty());
        assert!(
            records.iter().any(|r| r.process_id.is_some()),
            "at least one real event should carry Execution/@ProcessID"
        );
        assert!(
            records.iter().any(|r| r.keywords.is_some()),
            "at least one real event should carry Keywords"
        );
    }
    #[test]
    fn remote_login_uses_the_current_windows_credentials() {
        let mut server: Vec<u16> = "lab-host"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let login = remote_login(&mut server);

        assert!(!login.Server.0.is_null());
        assert!(login.User.0.is_null());
        assert!(login.Domain.0.is_null());
        assert!(login.Password.0.is_null());
        assert_eq!(login.Flags, EvtRpcLoginAuthDefault.0);
    }

    #[test]
    fn remote_errors_keep_credentials_access_and_availability_distinct() {
        assert_eq!(remote_error_kind(1326), "credentials rejected");
        assert_eq!(remote_error_kind(5), "access denied");
        assert_eq!(remote_error_kind(53), "remote source unavailable");
    }

    #[test]
    #[ignore = "requires a reachable Windows Event Log source"]
    fn a_remote_session_can_enumerate_and_query_a_channel() {
        let machine = std::env::var("CMTRACE_REMOTE_MACHINE")
            .expect("set CMTRACE_REMOTE_MACHINE for the Windows remote-source scenario");
        let normalized = normalize_remote_machine_name(&machine).expect("valid remote machine");
        let channels = enumerate_remote_channels(&machine).expect("remote enumeration succeeds");
        assert!(
            channels.iter().any(|channel| channel.name == CHANNEL),
            "remote source should expose {CHANNEL}"
        );
        assert!(
            channels.iter().all(|channel| {
                channel.source_type
                    == ChannelSourceType::Remote {
                        machine: normalized.clone(),
                    }
            }),
            "remote channels must retain normalized machine provenance"
        );
        let mut received = Vec::new();
        let (scan, _) = query_remote_channel_streamed(
            &machine,
            CHANNEL,
            &EventQueryFilter::default(),
            &no_maps(),
            &no_providers(),
            Some(10),
            &NEVER_CANCELLED,
            None,
            |_, _| {},
            |batch| {
                received.append(&mut batch.records);
                Ok(())
            },
        )
        .expect("remote query succeeds");
        let records = if received.is_empty() {
            scan.records
        } else {
            received
        };
        if records.is_empty() {
            assert_eq!(scan.delivered, 0, "empty remote channels must be explicit");
        } else {
            assert!(records
                .iter()
                .all(|record| record.source_label == format!("Remote: {normalized}")));
        }
    }

    #[test]
    #[ignore = "requires a reachable Windows source and intentionally invalid credentials"]
    fn remote_credential_failure_is_not_reported_as_an_empty_channel() {
        let machine = std::env::var("CMTRACE_REMOTE_DENIED_MACHINE")
            .expect("set CMTRACE_REMOTE_DENIED_MACHINE for the Windows credential scenario");
        let failure = enumerate_remote_channels(&machine)
            .expect_err("remote access should fail")
            .into_remote_enumeration_failure();
        assert_eq!(failure.kind, EvtxCoverageGapKind::AccessDenied);
        assert!(
            failure.reason.contains("credentials rejected")
                || failure.reason.contains("access denied"),
            "remote denial must retain the native credential/access classification: {failure:?}"
        );
        assert!(!failure.reason.contains("0 events"));
    }

    #[ignore = "requires a reachable Windows Event Log source"]
    #[test]
    fn remote_session_and_event_handles_are_closed_at_scope_end() {
        let machine = std::env::var("CMTRACE_REMOTE_MACHINE")
            .expect("set CMTRACE_REMOTE_MACHINE for the Windows cleanup scenario");
        let normalized = normalize_remote_machine_name(&machine).expect("valid remote machine");
        for _attempt in 0..3 {
            let mut received = Vec::new();
            let (scan, _) = query_remote_channel_streamed(
                &machine,
                CHANNEL,
                &EventQueryFilter::default(),
                &no_maps(),
                &no_providers(),
                Some(10),
                &NEVER_CANCELLED,
                None,
                |_, _| {},
                |batch| {
                    received.append(&mut batch.records);
                    Ok(())
                },
            )
            .expect("remote query succeeds");
            let records = if received.is_empty() {
                scan.records
            } else {
                received
            };
            assert!(
                scan.delivered >= records.len(),
                "streamed delivery count must include every returned record"
            );
            if records.is_empty() {
                assert_eq!(scan.delivered, 0);
            } else {
                assert!(records
                    .iter()
                    .all(|record| record.source_label == format!("Remote: {normalized}")));
            }

            let (session, opened_machine) = open_remote_session(&machine).expect("session reopens");
            assert_eq!(opened_machine, normalized);
            assert_ne!(session.raw().0, 0);
            drop(session);
        }
        // Repeated successful queries and session opens exercise the RAII guards: a leaked session,
        // query, event, or publisher-metadata handle would eventually exhaust the Event Log RPC
        // resource quota rather than pass this loop.
    }

    #[test]
    #[ignore = "requires a live Windows Event Log service"]
    fn a_channel_whose_configuration_cannot_be_read_is_not_reported_as_switched_off() {
        // The rule fails open. A configuration the service will not open, or will not answer for,
        // must never come back as `Disabled`: that is the state that drops a channel from the
        // selection and from the initial load, so conflating the two would hide the events of a
        // channel that is merely awkward to interrogate -- the failure this workspace exists to
        // prevent, one level up.
        assert_eq!(
            channel_enabled_state(None, CHANNEL),
            ChannelEnabledState::Enabled,
            "the Application log is recording on any machine with an Event Log service"
        );
        assert_eq!(
            channel_enabled_state(None, "NoSuchChannelOnThisMachine/Debug"),
            ChannelEnabledState::Unknown,
            "a channel the service cannot describe is unknown, never switched off"
        );
    }

    #[test]
    #[ignore = "requires a live Windows Event Log service"]
    fn disabled_channels_are_identified_among_the_enumerated_ones() {
        // Disabled channels are what filled the coverage banner, so the probe has to identify at
        // least one. The assertion is deliberately not `disabled < channels.len()`: that also holds
        // when the probe answers `Enabled` for every channel, which is how the first attempt at
        // this went unnoticed. Analytic and Debug channels ship switched off, so every machine with
        // an Event Log service carries some.
        let channels = enumerate_channels().expect("enumerate should work");
        assert!(!channels.is_empty(), "no channels enumerated");
        let disabled = channels
            .iter()
            .filter(|channel| channel.enabled_state == ChannelEnabledState::Disabled)
            .count();
        let unknown = channels
            .iter()
            .filter(|channel| channel.enabled_state == ChannelEnabledState::Unknown)
            .count();
        println!(
            "{disabled} of {} enumerated channels are switched off, {unknown} could not be \
             determined",
            channels.len()
        );
        assert!(disabled > 0, "no switched-off channels were detected");
    }
}
