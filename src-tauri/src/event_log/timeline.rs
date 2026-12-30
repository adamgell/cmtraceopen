//! Placing Windows events onto the unified timeline.
//!
//! The merge itself lives in `cmtraceopen_parser::unified_timeline`, which is pure and knows
//! nothing about where items came from. This is the event-side adapter: it converts an
//! [`EvtxRecord`] into a timeline item, or reports why it cannot be placed.
//!
//! The log side needs no adapter because `LogEntry` already lives in the parser crate.

use cmtraceopen_parser::models::log_entry::LogEntry;
use cmtraceopen_parser::unified_timeline::{
    bundle_from_source, correlate_origins_with_prior_gaps, event_copy_key, event_copy_priority,
    event_origin_base_id, event_record_fields, event_record_reuse_gap, from_log_entry,
    has_reused_event_record_numbers, is_transport_projected, merge_projected, origin_sort_cmp,
    retained_omissions, timeline_rows, LogInput, TimelineCorrelationEdge, TimelineCoverageGap,
    TimelineItem, TimelineOmission, TimelineOrigin, TimelineSeverity, UnifiedTimeline,
    UnplacedItem, MAX_TIMELINE_CORRELATION_ORIGINS, REUSED_EVENT_RECORD_ID,
    TRANSPORT_PROJECTED_EVENT,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use super::event_node::extract_event_identity;
use super::models::{EvtxLevel, EvtxOriginKind, EvtxRecord};

const TIMELINE_CORRELATION_PROJECTION_SOURCE: &str = "timeline-correlation-projection";
pub(crate) use cmtraceopen_parser::unified_timeline::MAX_TIMELINE_MESSAGE_BYTES;
const MAX_TIMELINE_MESSAGE_PREVIEW_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_SERIALIZED_TIMELINE_ITEM_BYTES: usize = 128 * 1024;
const MAX_TIMELINE_IDENTITY_TEXT_BYTES: usize = 256;
const MAX_TIMELINE_IDENTITY_CONFLICTS: usize = 4;
pub(crate) const TIMELINE_ITEM_PROJECTION_SOURCE: &str = "timeline-item-projection";
pub(crate) const TIMELINE_MESSAGE_PROJECTION_SOURCE: &str = "timeline-message-projection";
///
/// `EvtxRecord` stores a decoded level rather than the raw `System/Level` value, so this maps the
/// decoded form. Information is the resting state, matching how the decoder treats a level it does
/// not recognise.
///
pub(super) fn severity_of(level: EvtxLevel) -> TimelineSeverity {
    match level {
        EvtxLevel::Critical => TimelineSeverity::Critical,
        EvtxLevel::Error => TimelineSeverity::Error,
        EvtxLevel::Warning => TimelineSeverity::Warning,
        EvtxLevel::Verbose => TimelineSeverity::Verbose,
        EvtxLevel::Information => TimelineSeverity::Info,
    }
}

fn compact_text_digest(value: &str) -> String {
    compact_digest(value, false)
}

fn compact_digest(value: &str, fold_ascii: bool) -> String {
    let mut first = 2_166_136_261_u32;
    let mut second = first ^ 0x9e37_79b9;
    for mut byte in value.bytes() {
        if fold_ascii {
            byte.make_ascii_lowercase();
        }
        first = (first ^ u32::from(byte)).wrapping_mul(16_777_619);
        second = (second ^ u32::from(byte ^ 0xa5)).wrapping_mul(16_777_619);
    }
    format!("{first:08x}{second:08x}")
}

fn compact_timeline_text(value: &str, max_bytes: usize) -> (String, bool) {
    if value.len() <= max_bytes {
        return (value.to_string(), false);
    }
    let suffix = format!(
        "...[{} bytes; digest={}]",
        value.len(),
        compact_text_digest(value)
    );
    let prefix_budget = max_bytes.saturating_sub(suffix.len());
    let mut prefix_end = prefix_budget.min(value.len());
    while prefix_end > 0 && !value.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    (format!("{}{}", &value[..prefix_end], suffix), true)
}

// Use the same UTF-8 boundary and digest as boundUtf8WithDigest in the
// browser. A projected peer still disproves uniqueness of a complete pair.
fn compact_timeline_identity(value: &mut String) -> bool {
    compact_identity_field(value, false)
}

fn compact_correlation_identity(value: &mut String) -> bool {
    compact_identity_field(value, true)
}

fn compact_identity_field(value: &mut String, fold_ascii: bool) -> bool {
    if value.len() <= MAX_TIMELINE_IDENTITY_TEXT_BYTES {
        return false;
    }
    let text = if fold_ascii {
        value.trim().trim_end_matches('.')
    } else {
        value.as_str()
    };
    if text.len() <= MAX_TIMELINE_IDENTITY_TEXT_BYTES {
        *value = text.to_owned();
        return true;
    }
    let suffix = format!("…[truncated:{}]", compact_digest(text, fold_ascii));
    let mut end = MAX_TIMELINE_IDENTITY_TEXT_BYTES - suffix.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    // Release the original allocation when the session retains this row.
    *value = format!("{}{}", &text[..end], suffix);
    true
}

fn compact_timeline_origin(origin: &mut TimelineOrigin) -> bool {
    let mut changed = false;
    match origin {
        TimelineOrigin::Log {
            file,
            component,
            source,
            machine,
            bundle,
            ..
        } => {
            for value in [file, source] {
                changed |= compact_timeline_identity(value);
            }
            changed |= component.as_mut().is_some_and(compact_timeline_identity);
            changed |= machine.as_mut().is_some_and(compact_correlation_identity);
            changed |= bundle.as_mut().is_some_and(compact_timeline_identity);
        }
        TimelineOrigin::Event {
            stable_id,
            source,
            hidden_windows_case,
            machine,
            bundle,
            channel,
            provider,
            activity_id,
            related_activity_id,
            session_id,
            device_id,
            user_id,
            process_start_time,
            identity_conflicts,
            compacted_identities,
            record_id_text,
            ..
        } => {
            changed |= compact_event_stable_id(stable_id);
            let fold_source =
                cmtraceopen_parser::unified_timeline::source_uses_windows_case(source);
            if compact_identity_field(source, fold_source) {
                *hidden_windows_case = fold_source
                    && !cmtraceopen_parser::unified_timeline::source_uses_windows_case(source);
                changed = true;
            }
            for value in [channel, provider] {
                changed |= compact_correlation_identity(value);
            }
            for (value, shortened) in [
                (machine, &mut compacted_identities.machine),
                (activity_id, &mut compacted_identities.activity_id),
                (
                    related_activity_id,
                    &mut compacted_identities.related_activity_id,
                ),
                (session_id, &mut compacted_identities.session_id),
                (device_id, &mut compacted_identities.device_id),
                (user_id, &mut compacted_identities.user_id),
            ] {
                let Some(value) = value else {
                    continue;
                };
                if value.len() > MAX_TIMELINE_IDENTITY_TEXT_BYTES {
                    *shortened =
                        value.trim().trim_end_matches('.').len() > MAX_TIMELINE_IDENTITY_TEXT_BYTES;
                    changed |= compact_correlation_identity(value);
                }
            }
            for value in [bundle, process_start_time, record_id_text] {
                changed |= value.as_mut().is_some_and(compact_timeline_identity);
            }
            if identity_conflicts.len() > MAX_TIMELINE_IDENTITY_CONFLICTS {
                // Enrollment conflicts govern clipboard masking even after compaction.
                // Preserve one of each marker outside the ordinary four-field budget.
                let original_len = identity_conflicts.len();
                let mut enrollment = false;
                let mut projected = false;
                let mut reused = false;
                let mut source_conflicts = 0;
                identity_conflicts.retain(|field| match field.as_str() {
                    "enrollmentId" => !std::mem::replace(&mut enrollment, true),
                    TRANSPORT_PROJECTED_EVENT => !std::mem::replace(&mut projected, true),
                    REUSED_EVENT_RECORD_ID => !std::mem::replace(&mut reused, true),
                    _ => {
                        source_conflicts += 1;
                        source_conflicts <= MAX_TIMELINE_IDENTITY_CONFLICTS
                    }
                });
                changed |= identity_conflicts.len() != original_len;
            }
            for conflict in identity_conflicts {
                changed |= compact_timeline_identity(conflict);
            }
        }
        _ => {}
    }
    changed
}

fn compact_timeline_item(item: &mut TimelineItem) -> bool {
    let (message, message_changed) =
        compact_timeline_text(&item.message, MAX_TIMELINE_MESSAGE_BYTES);
    if message_changed {
        item.message = message;
    }
    let origin_changed = compact_timeline_origin(&mut item.origin);
    message_changed || origin_changed
}

fn compact_unplaced_item(item: &mut UnplacedItem) -> bool {
    compact_timeline_origin(&mut item.origin) || item.message_compacted
}
fn missing_record_digest(record: &EvtxRecord) -> String {
    let mut first = 2_166_136_261_u32;
    let mut second = first ^ 0x9e37_79b9;
    let mut feed = |bytes: &[u8]| {
        for &byte in bytes {
            first = (first ^ u32::from(byte)).wrapping_mul(16_777_619);
            second = (second ^ u32::from(byte ^ 0xa5)).wrapping_mul(16_777_619);
        }
    };
    if let Some(epoch) = record.timestamp_epoch {
        feed(epoch.to_string().as_bytes());
    }
    feed(b"|");
    if !record.event_id_missing {
        feed(record.event_id.to_string().as_bytes());
    }
    feed(b"|");
    feed(record.provider.as_bytes());
    feed(b"|");
    feed(record.message.as_bytes());
    feed(b"|");
    feed(record.raw_xml.as_bytes());
    format!("{first:08x}{second:08x}")
}

fn record_id_text(record: &EvtxRecord) -> Option<String> {
    let value = record.event_record_id_text.as_deref()?.trim();
    (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.to_string())
}

fn usable_record_id_text(record: &EvtxRecord) -> Option<String> {
    record_id_text(record).filter(|value| value.bytes().any(|byte| byte != b'0'))
}

fn record_id(record: &EvtxRecord) -> Option<u64> {
    record
        .event_record_id_text
        .as_deref()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value != 0)
        .or_else(|| (record.event_record_id != 0).then_some(record.event_record_id))
}

fn stable_event_id(record: &EvtxRecord) -> String {
    let source = format!(
        "source{}:{}",
        record.source_label.len(),
        record.source_label
    );
    let channel = format!("channel{}:{}", record.channel.len(), record.channel);
    let machine = record.computer.trim();
    let machine = format!("machine{}:{}", machine.len(), machine);
    let identity = format!("{source}|{machine}|{channel}");
    if let Some(event_record_id) = usable_record_id_text(record) {
        return format!(
            "{identity}|record{}",
            event_record_id.trim_start_matches('0')
        );
    }
    if let Some(event_record_id) = record_id(record) {
        return format!("{identity}|record{event_record_id}");
    }
    format!("{identity}|missing{}", missing_record_digest(record))
}

fn stable_event_id_with_occurrence(record: &EvtxRecord, occurrence: usize) -> String {
    let base = stable_event_id(record);
    if usable_record_id_text(record).is_some() || record_id(record).is_some() {
        return base;
    }
    format!("{}-{occurrence}", stable_missing_event_base(record))
}

fn stable_missing_event_base(record: &EvtxRecord) -> String {
    compact_timeline_text(
        &stable_event_id(record),
        MAX_TIMELINE_IDENTITY_TEXT_BYTES.saturating_sub(32),
    )
    .0
}

fn compact_event_stable_id(stable_id: &mut String) -> bool {
    // Leave room for an occurrence suffix without changing the existing base on append.
    let limit = if event_origin_base_id(stable_id) == stable_id {
        MAX_TIMELINE_IDENTITY_TEXT_BYTES.saturating_sub(32)
    } else {
        MAX_TIMELINE_IDENTITY_TEXT_BYTES
    };
    if stable_id.len() <= limit {
        return false;
    }
    *stable_id = compact_timeline_text(stable_id, limit).0;
    true
}
fn normalized_identity(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn identity_conflicts_for(record: &EvtxRecord) -> Vec<String> {
    let identity = extract_event_identity(&record.event_data);
    let mut conflicts = identity.conflicts;
    for (label, normalized_value, data_value) in [
        (
            "activityId",
            normalized_identity(record.activity_id.as_deref()),
            identity.activity_id.as_deref(),
        ),
        (
            "relatedActivityId",
            normalized_identity(record.related_activity_id.as_deref()),
            identity.related_activity_id.as_deref(),
        ),
    ] {
        if let (Some(normalized_value), Some(data_value)) = (normalized_value, data_value) {
            if !normalized_value.eq_ignore_ascii_case(data_value.trim())
                && !conflicts.iter().any(|existing| existing == label)
            {
                conflicts.push(label.to_string());
            }
        }
    }
    conflicts
}

fn normalized_provenance(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "unknown" | "n/a" | "na" | "none" | "null" | "not available" | "not_applicable"
        )
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn machine_of(value: &str) -> Option<String> {
    normalized_provenance(value)
}

fn component_of(provider: &str) -> Option<String> {
    normalized_provenance(provider)
}

struct ObservationWriter(Sha256);

impl std::io::Write for ObservationWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn observation_digest(record: &EvtxRecord) -> serde_json::Result<[u8; 32]> {
    // The grid index and mapped columns are mutable. Use one lossless record number
    // and all original evidence, including fields absent from the timeline preview.
    let EvtxRecord {
        id: _,
        mapped: _,
        event_record_id: _,
        event_record_id_text: _,
        file_header_record_id_text: _,
        timestamp,
        timestamp_epoch,
        provider,
        provider_missing,
        channel,
        event_channel,
        computer_missing,
        event_descriptor_missing,
        event_id,
        event_id_missing,
        level,
        computer,
        message,
        event_data,
        insertion_strings,
        raw_xml,
        source_label,
        origin_kind,
        task,
        opcode,
        process_id,
        activity_id,
        related_activity_id,
        session_id,
        device_id,
        user_id,
        process_start_time,
        thread_id,
        user_sid,
        keywords,
    } = record;
    let number = if let Some(value) = usable_record_id_text(record) {
        value.trim_start_matches('0').to_owned()
    } else if record.event_record_id != 0 {
        record.event_record_id.to_string()
    } else {
        // Only the private observation digest uses the file position for unnumbered events.
        let state = if record_id_text(record).is_some() {
            "zero"
        } else {
            "missing"
        };
        match &record.file_header_record_id_text {
            Some(header) => format!("{state}|file-header:{header}"),
            None => state.to_owned(),
        }
    };
    let fields = (
        (
            number,
            timestamp,
            timestamp_epoch,
            (!*provider_missing).then_some(provider),
            channel,
            event_channel,
            computer_missing,
            event_descriptor_missing,
            (!*event_id_missing).then_some(*event_id),
            level,
            computer,
            event_data,
            insertion_strings,
            source_label,
            origin_kind,
        ),
        (
            task,
            opcode,
            process_id,
            activity_id,
            related_activity_id,
            session_id,
            device_id,
            user_id,
            process_start_time,
            thread_id,
            user_sid,
            keywords,
        ),
    );
    let mut writer = ObservationWriter(Sha256::new());
    serde_json::to_writer(&mut writer, &fields)?;
    for text in [message, raw_xml] {
        writer.0.update((text.len() as u64).to_le_bytes());
        writer.0.update(text.as_bytes());
    }
    Ok(writer.0.finalize().into())
}

fn origin_of(record: &EvtxRecord, input_ordinal: usize) -> TimelineOrigin {
    if record.origin_kind == EvtxOriginKind::Log {
        return TimelineOrigin::Log {
            file: record.source_label.clone(),
            component: component_of(&record.provider),
            line: u32::try_from(record.event_record_id).unwrap_or(u32::MAX),
            source: record.source_label.clone(),
            machine: machine_of(&record.computer),
            bundle: bundle_from_source(&record.source_label),
            record_id: record.event_record_id,
        };
    }

    let mut identity_conflicts = identity_conflicts_for(record);
    let enrollment_id = super::event_node::extract_enrollment_id(
        &record.event_data,
        &record.raw_xml,
        &mut identity_conflicts,
    );
    let observation_digest = match observation_digest(record) {
        Ok(digest) => Some(digest),
        Err(_) => {
            // Keep the row as a possible competitor without trusting a partial digest.
            identity_conflicts.insert(0, TRANSPORT_PROJECTED_EVENT.to_owned());
            None
        }
    };
    TimelineOrigin::Event {
        stable_id: stable_event_id_with_occurrence(record, 0),
        input_ordinal: Some(input_ordinal),
        source: record.source_label.clone(),
        hidden_windows_case: false,
        machine: if record.computer_missing {
            None
        } else {
            machine_of(&record.computer)
        },
        bundle: bundle_from_source(&record.source_label),
        channel: record.channel.clone(),
        provider: record.provider.clone(),
        provider_missing: record.provider_missing,
        process_id: record.process_id,
        activity_id: normalized_identity(record.activity_id.as_deref()),
        related_activity_id: normalized_identity(record.related_activity_id.as_deref()),
        session_id: record.session_id.clone(),
        device_id: record.device_id.clone(),
        enrollment_id,
        user_id: record.user_id.clone().or_else(|| record.user_sid.clone()),
        process_start_time: record.process_start_time.clone(),
        identity_conflicts,
        event_id: record.event_id,
        event_id_missing: record.event_id_missing,
        record_id: record.event_record_id,
        record_id_text: record_id_text(record),
        compacted_identities: Default::default(),
        observation_digest,
        duplicate_of: None,
    }
}

fn parsed_timestamp_epoch(record: &EvtxRecord) -> Option<i64> {
    if record.origin_kind == EvtxOriginKind::Log || record.timestamp_epoch.is_some() {
        return record.timestamp_epoch;
    }
    crate::parser::windows_event_millis(record.timestamp.trim())
}

#[cfg(test)]
pub(crate) fn from_event(record: &EvtxRecord) -> Result<TimelineItem, Box<UnplacedItem>> {
    from_event_with_timestamp(record, origin_of(record, 0), parsed_timestamp_epoch(record))
}

pub(super) fn masked_event_summary(record: &EvtxRecord) -> std::borrow::Cow<'_, str> {
    let mut fields = record.event_data.iter();
    cmtraceopen_parser::diagnosis::mask_clipped_event_summary(&record.message, |_| {
        fields.next().map(|f| (f.name.as_str(), f.value.as_str()))
    })
}

fn from_event_with_timestamp(
    record: &EvtxRecord,
    origin: TimelineOrigin,
    timestamp_ms: Option<i64>,
) -> Result<TimelineItem, Box<UnplacedItem>> {
    let Some(timestamp_ms) = timestamp_ms else {
        return Err(Box::new(UnplacedItem::missing_timestamp(
            origin,
            &masked_event_summary(record),
        )));
    };

    Ok(TimelineItem {
        timestamp_ms,
        severity: severity_of(record.level),
        message: compact_timeline_text(&record.message, MAX_TIMELINE_MESSAGE_BYTES).0,
        message_projected: false,
        omission: None,
        log_input: None,
        origin,
    })
}

#[derive(Default)]
struct EventOccurrence {
    index: usize,
    repeated: bool,
    restored_overlap: bool,
}

fn event_occurrences<'a>(
    origins: impl Iterator<Item = (&'a TimelineOrigin, Option<&'a TimelineItem>)> + Clone,
    retained_len: usize,
) -> Vec<EventOccurrence> {
    // Borrow the IDs during planning so large input retains no second owned copy of every ID.
    let mut by_id = HashMap::new();
    let mut mixed_bases = std::collections::HashSet::new();
    for (origin, placement) in origins.clone() {
        if let TimelineOrigin::Event {
            stable_id,
            observation_digest,
            ..
        } = origin
        {
            let (first, first_origin, first_placement, reused, _) = by_id
                .entry(event_origin_base_id(stable_id))
                .or_insert((None, None::<&TimelineOrigin>, None, false, 0));
            if is_transport_projected(origin) {
                continue;
            }
            if let Some(known) = placement {
                *reused |= known.conflicts_with_retained(first_placement);
            }
            // Compare public evidence before overlap projection hides a restored row.
            if let Some(previous) = *first_origin {
                if matches!(previous, TimelineOrigin::Event { observation_digest: prior, .. }
                    if prior.is_some() != observation_digest.is_some())
                {
                    mixed_bases.insert(event_origin_base_id(stable_id));
                }
                if !*reused && (first.is_none() || observation_digest.is_none()) {
                    *reused = event_record_fields(previous) != event_record_fields(origin);
                }
            } else {
                *first_origin = Some(origin);
            }
            if let Some(digest) = observation_digest {
                *reused |= *first.get_or_insert(digest) != digest;
            }
        }
    }
    let mut native_placements = HashMap::new();
    if !mixed_bases.is_empty() {
        for (origin, placement) in origins.clone() {
            if let TimelineOrigin::Event {
                stable_id,
                observation_digest: Some(_),
                ..
            } = origin
            {
                let base = event_origin_base_id(stable_id);
                if mixed_bases.contains(base) && !is_transport_projected(origin) {
                    native_placements
                        .entry((base, event_record_fields(origin)))
                        .or_insert_with(HashMap::new)
                        .entry(placement.map(|item| (item.timestamp_ms, item.severity)))
                        .or_insert_with(std::collections::HashSet::new)
                        .insert(placement.and_then(TimelineItem::retained_message));
                }
            }
        }
    }
    let mut occupied = std::collections::HashSet::new();
    origins
        .enumerate()
        .map(|(position, (origin, placement))| {
            let TimelineOrigin::Event {
                stable_id,
                observation_digest,
                ..
            } = origin
            else {
                return EventOccurrence::default();
            };
            let base = event_origin_base_id(stable_id);
            let (first, _, _, reused, next) =
                by_id.get_mut(base).expect("event occurrence was counted");
            if position < retained_len {
                // The row count covers dense suffixes. A selection can leave holes.
                if let Some(suffix) = stable_id[base.len()..]
                    .strip_prefix('-')
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|suffix| *suffix > *next)
                {
                    occupied.insert((base, suffix));
                }
            } else {
                while occupied.remove(&(base, *next)) {
                    *next += 1;
                }
            }
            let index = *next;
            *next += 1;
            EventOccurrence {
                index,
                // Restored-only rows remain visible to the reuse detector. Adding a
                // marker here would drop their occurrence suffixes from the sort key.
                repeated: first.is_some() && *reused,
                restored_overlap: first.is_some()
                    && observation_digest.is_none()
                    && native_placements
                        .get(&(base, event_record_fields(origin)))
                        .is_some_and(|placements| {
                            let Some(item) = placement else { return true };
                            placements.contains_key(&None)
                                || placements
                                    .get(&Some((item.timestamp_ms, item.severity)))
                                    .is_some_and(|messages| {
                                        item.message_projected
                                            || messages.contains(&None)
                                            || messages.contains(&item.retained_message())
                                    })
                        }),
            }
        })
        .collect()
}

fn apply_event_occurrence(
    origin: &mut TimelineOrigin,
    occurrence: EventOccurrence,
    assign_id: bool,
) {
    let TimelineOrigin::Event {
        stable_id,
        record_id,
        record_id_text,
        identity_conflicts,
        ..
    } = origin
    else {
        return;
    };
    let base = event_origin_base_id(stable_id);
    if assign_id && (base != stable_id || occurrence.index > 0) {
        *stable_id = format!("{base}-{}", occurrence.index);
    }
    if occurrence.restored_overlap
        && !identity_conflicts
            .iter()
            .any(|field| field == TRANSPORT_PROJECTED_EVENT)
    {
        identity_conflicts.push(TRANSPORT_PROJECTED_EVENT.to_owned());
    }
    let numbered = *record_id != 0
        || record_id_text.as_deref().is_some_and(|text| {
            text.bytes().all(|byte| byte.is_ascii_digit()) && text.bytes().any(|byte| byte != b'0')
        });
    if occurrence.repeated
        && numbered
        && !identity_conflicts
            .iter()
            .any(|field| field == REUSED_EVENT_RECORD_ID)
    {
        identity_conflicts.push(REUSED_EVENT_RECORD_ID.to_owned());
    }
}

fn carries_meaningful_correlation_identity(origin: &TimelineOrigin) -> bool {
    match origin {
        TimelineOrigin::Log { .. } => false,
        TimelineOrigin::Event {
            activity_id,
            related_activity_id,
            session_id,
            device_id,
            enrollment_id,
            user_id,
            process_start_time,
            identity_conflicts,
            ..
        } => {
            activity_id.is_some()
                || related_activity_id.is_some()
                || session_id.is_some()
                || device_id.is_some()
                || enrollment_id.is_some()
                || user_id.is_some()
                || process_start_time.is_some()
                || identity_conflicts
                    .iter()
                    .any(|field| field != REUSED_EVENT_RECORD_ID)
        }
        // Future origin variants are conservatively admitted to the bounded projection so they
        // cannot silently lose correlation semantics.
        _ => true,
    }
}

struct CorrelationOriginProjection<'a> {
    origins: Vec<&'a TimelineOrigin>,
    relevant_origin_count: usize,
}

impl CorrelationOriginProjection<'_> {
    fn omitted_origin_count(&self) -> usize {
        self.relevant_origin_count
            .saturating_sub(self.origins.len())
    }
}

fn select_correlation_origins<'a>(
    origins: impl IntoIterator<Item = &'a TimelineOrigin>,
    limit: usize,
) -> CorrelationOriginProjection<'a> {
    let mut projection = CorrelationOriginProjection {
        origins: Vec::with_capacity(limit.min(1_024)),
        relevant_origin_count: 0,
    };
    for origin in origins {
        if !carries_meaningful_correlation_identity(origin) {
            continue;
        }
        projection.relevant_origin_count += 1;
        if projection.origins.len() < limit {
            projection.origins.push(origin);
        }
    }
    projection
}

/// Recomputes correlation from the bounded set of origins carrying cross-record identity.
///
/// Provider/channel/record identity alone is unique row provenance, not a cross-record
/// correlation candidate. Skipping those ordinary origins is neutral and keeps an all-channel
/// timeline from materializing hundreds of thousands of owned correlation observations.
fn refresh_correlations_with_limit(
    timeline: &mut UnifiedTimeline,
    limit: usize,
    prior_gaps: &[&TimelineCoverageGap],
) {
    let all_origins = || {
        timeline
            .items
            .iter()
            .map(|item| &item.origin)
            .chain(timeline.unplaced.iter().map(|item| &item.origin))
    };
    // A restored selection can contain copies without their original. Reserve
    // one representative before applying the correlation input limit.
    let mut restored_copies = HashMap::new();
    for origin in all_origins() {
        if let TimelineOrigin::Event {
            stable_id,
            observation_digest: None,
            duplicate_of: Some(_),
            ..
        } = origin
        {
            let best = restored_copies
                .entry(event_copy_key(origin))
                .or_insert((origin, stable_id));
            if event_copy_priority(origin) > event_copy_priority(best.0) {
                *best = (origin, stable_id);
            }
        }
    }
    if !restored_copies.is_empty() {
        for origin in all_origins() {
            if matches!(
                origin,
                TimelineOrigin::Event {
                    duplicate_of: None,
                    ..
                }
            ) {
                restored_copies.remove(&event_copy_key(origin));
            }
        }
    }
    let origins = || {
        all_origins().filter(|&origin| match origin {
            TimelineOrigin::Event {
                stable_id,
                observation_digest,
                duplicate_of: Some(_),
                ..
            } => {
                observation_digest.is_none()
                    && restored_copies
                        .get(&event_copy_key(origin))
                        .map(|(_, id)| *id)
                        == Some(stable_id)
            }
            _ => true,
        })
    };
    let complete = || origins().filter(|origin| !is_transport_projected(origin));
    let projection = select_correlation_origins(complete(), limit);
    let omitted_origin_count = projection.omitted_origin_count();
    let retained_origin_count = projection.origins.len();
    let relevant_origin_count = projection.relevant_origin_count;
    let omitted_origins = complete()
        .filter(|origin| carries_meaningful_correlation_identity(origin))
        .skip(retained_origin_count)
        .take(omitted_origin_count)
        .chain(origins().filter(|origin| is_transport_projected(origin)));
    let (edges, mut gaps, omission_witnesses) = correlate_origins_with_prior_gaps(
        projection.origins,
        omitted_origins,
        prior_gaps,
        timeline_rows(&timeline.items, &timeline.unplaced),
    );
    let reuse_gap = event_record_reuse_gap();
    if !gaps.contains(&reuse_gap) && has_reused_event_record_numbers(origins()) {
        gaps.push(reuse_gap);
    }
    if omitted_origin_count > 0 {
        gaps.push(cmtraceopen_parser::unified_timeline::TimelineCoverageGap {
            source: TIMELINE_CORRELATION_PROJECTION_SOURCE.to_string(),
            reason: format!(
                "correlation input limit reached; {omitted_origin_count} of {relevant_origin_count} meaningfully correlatable timeline origins were omitted after retaining {retained_origin_count}"
            ),
        });
    }
    // Keep only a small reason on each surviving row. The display budget and
    // active projection can both fill independently on successive appends.
    let mut warnings = HashMap::<_, TimelineOmission>::new();
    for gap in prior_gaps
        .iter()
        .copied()
        .chain(gaps.iter())
        .chain(&omission_witnesses)
    {
        if let Some(reason) = TimelineOmission::from_reason(&gap.reason) {
            warnings
                .entry(gap.source.as_str())
                .and_modify(|saved| *saved = (*saved).min(reason))
                .or_insert(reason);
        }
    }
    drop(restored_copies);
    if !warnings.is_empty() {
        // Expand the representative's warning only to equivalent rows. The
        // same duplicate_of ID can occur on different restored activities.
        let reasons: Vec<_> = {
            let mut groups = HashMap::<_, TimelineOmission>::new();
            for origin in all_origins() {
                let TimelineOrigin::Event { stable_id, .. } = origin else {
                    continue;
                };
                if let Some(&reason) = warnings.get(stable_id.as_str()) {
                    groups
                        .entry(event_copy_key(origin))
                        .and_modify(|saved| *saved = (*saved).min(reason))
                        .or_insert(reason);
                }
            }
            all_origins()
                .map(|origin| groups.get(&event_copy_key(origin)).copied())
                .collect()
        };
        let rows = timeline
            .items
            .iter_mut()
            .map(|row| &mut row.omission)
            .chain(timeline.unplaced.iter_mut().map(|row| &mut row.omission));
        for (row, reason) in rows.zip(reasons) {
            *row = reason.into_iter().chain(*row).min();
        }
    }
    timeline.edges = edges;
    timeline.coverage_gaps = gaps;
}

enum PendingEventItem {
    Placed(TimelineItem),
    Unplaced(UnplacedItem),
}

struct PendingEvent {
    sort_timestamp: Option<i64>,
    sort_severity: TimelineSeverity,
    transport_projected: bool,
    item: PendingEventItem,
}

impl PendingEvent {
    #[cfg(test)]
    fn message(&self) -> &str {
        match &self.item {
            PendingEventItem::Placed(item) => &item.message,
            PendingEventItem::Unplaced(item) => &item.message,
        }
    }

    fn message_projected(&self) -> bool {
        match &self.item {
            PendingEventItem::Placed(item) => item.message_projected,
            PendingEventItem::Unplaced(item) => item.message_projected,
        }
    }

    fn origin(&self) -> &TimelineOrigin {
        match &self.item {
            PendingEventItem::Placed(item) => &item.origin,
            PendingEventItem::Unplaced(item) => &item.origin,
        }
    }

    fn digest(&self) -> Option<&[u8; 32]> {
        match self.origin() {
            TimelineOrigin::Event {
                observation_digest, ..
            } => observation_digest.as_ref(),
            _ => None,
        }
    }

    fn origin_mut(&mut self) -> &mut TimelineOrigin {
        match &mut self.item {
            PendingEventItem::Placed(item) => &mut item.origin,
            PendingEventItem::Unplaced(item) => &mut item.origin,
        }
    }
}

/// Incremental, compact input for a timeline that is sorted and correlated exactly once.
///
/// Event records can arrive over several bounded IPC calls. The builder immediately projects each
/// record to the fields the timeline needs and does not retain raw XML or EventData. Event
/// occurrence suffixes are assigned only after all chunks have arrived, preserving the same stable
/// identities as a one-shot build regardless of chunk boundaries.
pub(crate) struct TimelineBuilder {
    input_record_count: usize,
    input_entry_count: usize,
    log_placed: Vec<TimelineItem>,
    log_unplaced: Vec<UnplacedItem>,
    events: Vec<PendingEvent>,
    placed_event_count: usize,
    placed_log_count: usize,
    unplaced_count: usize,
    bounded_projection_item_count: usize,
    message_preview_byte_limit: usize,
    retained_message_preview_bytes: usize,
    projected_message_count: usize,
    projected_message_original_bytes: usize,
    projected_message_bytes: usize,
}

impl Default for TimelineBuilder {
    fn default() -> Self {
        Self {
            input_record_count: 0,
            input_entry_count: 0,
            log_placed: Vec::new(),
            log_unplaced: Vec::new(),
            events: Vec::new(),
            placed_event_count: 0,
            placed_log_count: 0,
            unplaced_count: 0,
            bounded_projection_item_count: 0,
            message_preview_byte_limit: MAX_TIMELINE_MESSAGE_PREVIEW_BYTES,
            retained_message_preview_bytes: 0,
            projected_message_count: 0,
            projected_message_original_bytes: 0,
            projected_message_bytes: 0,
        }
    }
}

impl TimelineBuilder {
    fn message_placeholder(
        &mut self,
        preview_bytes: usize,
        original_bytes: usize,
        digest_text: &str,
    ) -> Option<String> {
        let retained = self
            .retained_message_preview_bytes
            .saturating_add(preview_bytes);
        if retained <= self.message_preview_byte_limit {
            self.retained_message_preview_bytes = retained;
            return None;
        }
        let projected = format!(
            "Message available in event grid/log view [{} bytes; digest={}]",
            original_bytes,
            compact_text_digest(digest_text),
        );
        self.projected_message_count += 1;
        self.projected_message_original_bytes = self
            .projected_message_original_bytes
            .saturating_add(original_bytes);
        self.projected_message_bytes = self.projected_message_bytes.saturating_add(projected.len());
        Some(projected)
    }

    fn retain_or_project_message(
        &mut self,
        item: &mut TimelineItem,
        original_message: &str,
        message_omitted: bool,
    ) {
        if message_omitted {
            item.message_projected = true;
            return;
        }
        if let Some(placeholder) =
            self.message_placeholder(item.message.len(), original_message.len(), original_message)
        {
            item.message = placeholder;
            item.message_projected = true;
        }
    }

    fn retain_unplaced_message(
        &mut self,
        item: &mut UnplacedItem,
        original_bytes: usize,
        message_omitted: bool,
    ) {
        if message_omitted {
            item.message_projected = true;
            return;
        }
        if let Some(placeholder) =
            self.message_placeholder(item.message.len(), original_bytes, &item.message)
        {
            item.message = placeholder;
            item.message_projected = true;
        }
    }

    pub(crate) fn push_log_entry(&mut self, entry: &LogEntry) {
        self.push_analysis_log_entry(entry, false);
    }

    pub(crate) fn push_analysis_log_entry(&mut self, entry: &LogEntry, message_omitted: bool) {
        let ordinal = self.input_entry_count;
        self.input_entry_count += 1;
        match from_log_entry(entry) {
            Ok(mut item) => {
                item.log_input = Some(LogInput::Entry { ordinal });
                if compact_timeline_item(&mut item) {
                    self.bounded_projection_item_count += 1;
                }
                self.retain_or_project_message(&mut item, &entry.message, message_omitted);
                self.placed_log_count += 1;
                self.log_placed.push(item);
            }
            Err(mut item) => {
                item.log_input = Some(LogInput::Entry { ordinal });
                if compact_unplaced_item(&mut item) {
                    self.bounded_projection_item_count += 1;
                }
                self.unplaced_count += 1;
                self.retain_unplaced_message(&mut item, entry.message.len(), message_omitted);
                self.log_unplaced.push(*item);
            }
        }
    }

    pub(crate) fn push_event_record(&mut self, record: &EvtxRecord) {
        self.push_analysis_record(record, false, false, None);
    }

    /// Returns the zero-based position in the submitted records, before timeline sorting.
    pub(crate) fn push_analysis_record(
        &mut self,
        record: &EvtxRecord,
        projected: bool,
        message_omitted: bool,
        projected_enrollment_id: Option<&str>,
    ) -> usize {
        use cmtraceopen_parser::unified_timeline::normalize_machine_identity;

        let input_record_index = self.input_record_count;
        let mut origin = origin_of(record, input_record_index);
        self.input_record_count += 1;
        let needs_projection = projected || is_transport_projected(&origin);
        let transport_projected = match &mut origin {
            TimelineOrigin::Event {
                identity_conflicts,
                enrollment_id,
                machine,
                ..
            } if needs_projection => {
                // Keep the projection marker separate from source conflicts.
                identity_conflicts.retain(|field| field != TRANSPORT_PROJECTED_EVENT);
                // Projected peers only challenge uniqueness on a known machine.
                if projected {
                    *enrollment_id = projected_enrollment_id
                        .filter(|_| normalize_machine_identity(machine.as_deref()).is_some())
                        .map(str::to_owned);
                }
                true
            }
            _ => false,
        };
        let origin_was_compacted = compact_timeline_origin(&mut origin);
        let parsed_timestamp = parsed_timestamp_epoch(record);
        let sort_severity = severity_of(record.level);
        let message_was_compacted = record.message.len() > MAX_TIMELINE_MESSAGE_BYTES;
        let item = match from_event_with_timestamp(record, origin, parsed_timestamp) {
            Ok(mut item) => {
                let item_was_compacted = compact_timeline_item(&mut item);
                if origin_was_compacted || message_was_compacted || item_was_compacted {
                    self.bounded_projection_item_count += 1;
                }
                self.retain_or_project_message(&mut item, &record.message, message_omitted);
                match record.origin_kind {
                    EvtxOriginKind::Event => self.placed_event_count += 1,
                    EvtxOriginKind::Log => {
                        item.log_input = Some(LogInput::Record {
                            ordinal: input_record_index,
                        });
                        self.placed_log_count += 1;
                    }
                }
                PendingEventItem::Placed(item)
            }
            Err(mut item) => {
                if record.origin_kind == EvtxOriginKind::Log {
                    item.log_input = Some(LogInput::Record {
                        ordinal: input_record_index,
                    });
                }
                let item_was_compacted = compact_unplaced_item(&mut item);
                if origin_was_compacted || item_was_compacted {
                    self.bounded_projection_item_count += 1;
                }
                self.unplaced_count += 1;
                self.retain_unplaced_message(&mut item, record.message.len(), message_omitted);
                PendingEventItem::Unplaced(*item)
            }
        };
        self.events.push(PendingEvent {
            sort_timestamp: parsed_timestamp,
            sort_severity,
            transport_projected,
            item,
        });
        input_record_index
    }

    pub(crate) fn counts(&self) -> (usize, usize, usize) {
        (
            self.placed_event_count,
            self.placed_log_count,
            self.unplaced_count,
        )
    }

    pub(crate) fn finish(self) -> UnifiedTimeline {
        self.finish_with_prior_gaps(&[], &[])
    }

    fn finish_with_prior_gaps(
        mut self,
        prior: &[TimelineCoverageGap],
        prior_edges: &[TimelineCorrelationEdge],
    ) -> UnifiedTimeline {
        // Preview budget pressure must not change navigation suffixes.
        self.events.sort_by(|left, right| {
            let order = left
                .sort_timestamp
                .cmp(&right.sort_timestamp)
                .then_with(|| origin_sort_cmp(left.origin(), right.origin()));
            // Archive logs have no original or copy to prioritize.
            if matches!(left.origin(), TimelineOrigin::Log { .. }) {
                return order;
            }
            order
                .then_with(|| left.sort_severity.cmp(&right.sort_severity))
                .then_with(|| left.digest().cmp(&right.digest()))
                .then_with(|| left.transport_projected.cmp(&right.transport_projected))
                .then_with(|| left.message_projected().cmp(&right.message_projected()))
        });
        // A transport projection can order rows but cannot prove observation identity.
        for event in &mut self.events {
            if !event.transport_projected {
                continue;
            }
            if let TimelineOrigin::Event {
                observation_digest,
                identity_conflicts,
                ..
            } = event.origin_mut()
            {
                *observation_digest = None;
                identity_conflicts.insert(0, TRANSPORT_PROJECTED_EVENT.to_owned());
            }
        }
        let mut placed = self.log_placed;
        let mut unplaced = self.log_unplaced;
        let rows = placed
            .iter()
            .map(|item| (&item.origin, item.omission, Some(item)))
            .chain(
                unplaced
                    .iter()
                    .map(|item| (&item.origin, item.omission, None)),
            )
            .filter(|(origin, _, _)| matches!(origin, TimelineOrigin::Event { .. }));
        let omissions = retained_omissions(
            rows.clone().map(|(origin, omission, _)| (origin, omission)),
            prior,
            prior_edges,
        );
        let retained = rows.map(|(origin, _, time)| (origin, time));
        let prior_gaps: Vec<_> = omissions.iter().collect();
        let retained_len = retained.clone().count();
        let pending = self.events.iter().map(|event| match &event.item {
            PendingEventItem::Placed(item) => (&item.origin, Some(item)),
            PendingEventItem::Unplaced(item) => (&item.origin, None),
        });
        let mut occurrences = event_occurrences(retained.chain(pending), retained_len).into_iter();
        // Display sorting can put a new copy ahead of the retained original.
        // Reserve originals first, then surviving copies, then new observations.
        let mut seen = HashMap::new();
        let mut copies = Vec::new();
        for (origin, occurrence) in placed
            .iter_mut()
            .map(|item| &mut item.origin)
            .chain(unplaced.iter_mut().map(|item| &mut item.origin))
            .filter(|origin| matches!(origin, TimelineOrigin::Event { .. }))
            .zip(&mut occurrences)
        {
            apply_event_occurrence(origin, occurrence, false);
            match origin {
                TimelineOrigin::Event {
                    observation_digest: Some(_),
                    duplicate_of: Some(_),
                    ..
                } => copies.push(origin),
                TimelineOrigin::Event {
                    stable_id,
                    observation_digest: Some(digest),
                    ..
                } => {
                    seen.insert(&*digest, stable_id.as_str());
                }
                _ => {}
            }
        }
        for (pending, occurrence) in self.events.iter_mut().zip(occurrences) {
            apply_event_occurrence(pending.origin_mut(), occurrence, true);
        }
        copies.sort_unstable_by(|left, right| {
            event_copy_priority(right).cmp(&event_copy_priority(left))
        });
        for origin in copies
            .into_iter()
            .chain(self.events.iter_mut().map(PendingEvent::origin_mut))
        {
            if let TimelineOrigin::Event {
                stable_id,
                observation_digest: Some(digest),
                duplicate_of,
                ..
            } = origin
            {
                let first = seen.entry(&*digest).or_insert(stable_id.as_str());
                *duplicate_of = (*first != stable_id.as_str()).then(|| (*first).to_owned());
            }
        }
        drop(seen);

        for pending in self.events {
            match pending.item {
                PendingEventItem::Placed(item) => placed.push(item),
                PendingEventItem::Unplaced(item) => unplaced.push(item),
            }
        }

        let mut timeline = merge_projected(
            placed,
            unplaced,
            self.input_record_count,
            self.input_entry_count,
        );
        refresh_correlations_with_limit(
            &mut timeline,
            MAX_TIMELINE_CORRELATION_ORIGINS,
            &prior_gaps,
        );
        timeline.projection = cmtraceopen_parser::unified_timeline::TimelineProjection {
            compacted_items: self.bounded_projection_item_count,
            projected_messages: self.projected_message_count,
            original_bytes: self.projected_message_original_bytes,
            retained_bytes: self.retained_message_preview_bytes,
            placeholder_bytes: self.projected_message_bytes,
        };
        if self.bounded_projection_item_count > 0 {
            timeline.coverage_gaps.push(
                cmtraceopen_parser::unified_timeline::TimelineCoverageGap {
                    source: TIMELINE_ITEM_PROJECTION_SOURCE.to_string(),
                    reason: format!(
                        "timeline item projection limit reached; {} timeline items had oversized list-view fields compacted while full records remained available in the event grid",
                        self.bounded_projection_item_count
                    ),
                },
            );
        }
        if self.projected_message_count > 0 {
            timeline.coverage_gaps.push(
                cmtraceopen_parser::unified_timeline::TimelineCoverageGap {
                    source: TIMELINE_MESSAGE_PROJECTION_SOURCE.to_string(),
                    reason: format!(
                        "timeline message preview budget reached; {} messages totaling {} original bytes were projected to {} bytes after retaining {} preview bytes within the {}-byte budget",
                        self.projected_message_count,
                        self.projected_message_original_bytes,
                        self.projected_message_bytes,
                        self.retained_message_preview_bytes,
                        self.message_preview_byte_limit,
                    ),
                },
            );
        }
        timeline
    }

    #[cfg(test)]
    fn retained_message_bytes(&self) -> usize {
        self.events.iter().map(|event| event.message().len()).sum()
    }

    #[cfg(test)]
    fn retained_sort_metadata_bytes(&self) -> usize {
        self.events.len()
            * (std::mem::size_of::<Option<i64>>()
                + std::mem::size_of::<TimelineSeverity>()
                + std::mem::size_of::<bool>())
    }

    #[cfg(test)]
    fn retained_message_preview_bytes(&self) -> usize {
        self.retained_message_preview_bytes
    }
}

/// Builds one timeline from parsed log entries and events.
pub fn build(entries: &[LogEntry], records: &[EvtxRecord]) -> UnifiedTimeline {
    let mut builder = TimelineBuilder::default();
    for entry in entries {
        builder.push_log_entry(entry);
    }
    for record in records {
        builder.push_event_record(record);
    }
    builder.finish()
}

/// Appends new log and event records while preserving existing placed and unplaced items.
///
/// Preserve both input counts from [`build`] when filtering or merging a selection.
pub fn append(timeline: &mut UnifiedTimeline, entries: &[LogEntry], records: &[EvtxRecord]) {
    timeline.clear_invalid_input_positions();
    let prior_counts = timeline.projection;
    let retained: usize = timeline
        .items
        .iter()
        .filter(|item| !item.message_projected)
        .map(|item| item.message.len())
        .chain(
            timeline
                .unplaced
                .iter()
                .filter(|item| !item.message_projected)
                .map(|item| item.message.len()),
        )
        .sum();
    let mut builder = TimelineBuilder {
        input_record_count: timeline.input_record_count,
        input_entry_count: timeline.input_entry_count,
        retained_message_preview_bytes: retained.min(MAX_TIMELINE_MESSAGE_PREVIEW_BYTES),
        bounded_projection_item_count: prior_counts.compacted_items,
        projected_message_count: prior_counts.projected_messages,
        projected_message_original_bytes: prior_counts.original_bytes,
        projected_message_bytes: prior_counts.placeholder_bytes,
        log_placed: std::mem::take(&mut timeline.items),
        log_unplaced: std::mem::take(&mut timeline.unplaced),
        ..TimelineBuilder::default()
    };
    for entry in entries {
        builder.push_log_entry(entry);
    }
    for record in records {
        builder.push_event_record(record);
    }

    let mut prior = std::mem::take(&mut timeline.coverage_gaps);
    // Replace only gaps whose native counts are carried into this build.
    for (source, count) in [
        (
            TIMELINE_ITEM_PROJECTION_SOURCE,
            prior_counts.compacted_items,
        ),
        (
            TIMELINE_MESSAGE_PROJECTION_SOURCE,
            prior_counts.projected_messages,
        ),
    ] {
        if count > 0 {
            if let Some(index) = prior.iter().position(|gap| gap.source == source) {
                prior.remove(index);
            }
        }
    }
    let mut rebuilt = builder.finish_with_prior_gaps(&prior, &timeline.edges);
    if entries.is_empty() && records.is_empty() {
        rebuilt.preserve_log_order = timeline.preserve_log_order;
    }
    *timeline = rebuilt;
    timeline
        .coverage_gaps
        .extend(prior.into_iter().filter(|gap| {
            matches!(
                gap.source.as_str(),
                TIMELINE_ITEM_PROJECTION_SOURCE
                    | TIMELINE_MESSAGE_PROJECTION_SOURCE
                    | "timeline-transport-projection"
                    | "event-record-identity"
            )
        }));
}

#[cfg(test)]
mod tests {
    mod timeline_projection;

    use super::*;
    use cmtraceopen_parser::unified_timeline::UnplacedReason;
    fn record(
        timestamp_epoch: impl Into<Option<i64>>,
        message: &str,
        level: EvtxLevel,
    ) -> EvtxRecord {
        EvtxRecord {
            id: 0,
            // Distinct from event_id below, so a test cannot pass while reading the wrong one.
            event_record_id: 1234,
            event_record_id_text: None,
            file_header_record_id_text: None,
            timestamp: String::new(),
            timestamp_epoch: timestamp_epoch.into(),
            provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider"
                .to_string(),
            channel: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin"
                .to_string(),
            event_channel: None,
            computer_missing: false,
            provider_missing: false,
            event_descriptor_missing: false,
            event_id: 76,
            event_id_missing: false,
            level,
            computer: "TESTHOST-01".to_string(),
            message: message.to_string(),
            event_data: Vec::new(),
            insertion_strings: None,
            raw_xml: String::new(),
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

    fn entry(timestamp: Option<i64>, message: &str) -> LogEntry {
        LogEntry {
            line_number: 12,
            message: message.to_string(),
            component: Some("IME".to_string()),
            timestamp,
            file_path: "C:/logs/IntuneManagementExtension.log".to_string(),
            ..LogEntry::default()
        }
    }

    #[test]
    fn log_origin_normalizes_placeholder_components() {
        for (provider, expected) in [
            ("", None),
            ("   ", None),
            ("UNKNOWN", None),
            ("unknown", None),
            ("N/A", None),
            ("not available", None),
            ("NOT_APPLICABLE", None),
            ("  ImeCore  ", Some("ImeCore")),
        ] {
            let mut source = record(1, "log", EvtxLevel::Information);
            source.origin_kind = EvtxOriginKind::Log;
            source.provider = provider.to_string();

            match origin_of(&source, 0) {
                TimelineOrigin::Log { component, .. } => {
                    assert_eq!(component.as_deref(), expected, "provider={provider:?}");
                }
                other => panic!("expected log origin, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_event_and_the_log_lines_around_it_interleave() {
        // The case the whole feature exists for.
        let timeline = build(
            &[
                entry(Some(1_000), "Checking enrollment"),
                entry(Some(3_000), "Token request rejected"),
            ],
            &[record(2_000, "MDM enroll failed", EvtxLevel::Error)],
        );

        let messages: Vec<&str> = timeline.items.iter().map(|i| i.message.as_str()).collect();
        assert_eq!(
            messages,
            vec![
                "Checking enrollment",
                "MDM enroll failed",
                "Token request rejected"
            ]
        );
        assert!(timeline.is_complete());
    }

    #[test]
    fn an_event_with_no_parsed_timestamp_is_unplaced_rather_than_dated_to_1970() {
        // Epoch zero would put it at the far left of every timeline and imply it happened first.
        let timeline = build(&[], &[record(None, "undated", EvtxLevel::Error)]);
        assert!(timeline.items.is_empty());
        assert_eq!(timeline.unplaced.len(), 1);
        assert_eq!(
            timeline.unplaced[0].reason,
            UnplacedReason::MissingTimestamp
        );
    }

    #[test]
    fn epoch_zero_with_valid_timestamp_is_placed() {
        let mut event = record(0, "epoch", EvtxLevel::Information);
        event.timestamp = "1970-01-01T00:00:00.000Z".to_string();
        let timeline = build(&[], &[event]);
        assert_eq!(timeline.items.len(), 1);
        assert!(timeline.unplaced.is_empty());
        assert_eq!(timeline.items[0].timestamp_ms, 0);
    }

    #[test]
    fn missing_epoch_uses_valid_windows_timestamp_for_placement_and_order() {
        let mut text_timestamp = record(None, "text timestamp", EvtxLevel::Information);
        text_timestamp.timestamp = "2026-08-09T12:00:00.000Z".to_string();
        let earlier = record(2_000, "earlier", EvtxLevel::Information);

        let timeline = build(&[], &[text_timestamp, earlier]);

        assert_eq!(
            timeline
                .items
                .iter()
                .map(|item| item.message.as_str())
                .collect::<Vec<_>>(),
            vec!["earlier", "text timestamp"]
        );
        assert_eq!(timeline.items[1].timestamp_ms, 1_786_276_800_000);
    }

    #[test]
    fn an_unplaced_event_still_identifies_itself() {
        let timeline = build(&[], &[record(None, "undated", EvtxLevel::Error)]);
        match &timeline.unplaced[0].origin {
            TimelineOrigin::Event {
                channel,
                event_id,
                record_id,
                ..
            } => {
                assert!(channel.contains("DeviceManagement"));
                // Distinct values, so mapping event_id to record_id or the reverse fails here.
                assert_eq!(*event_id, 76);
                assert_eq!(*record_id, 1234);
            }
            other => panic!("expected an event origin, got {other:?}"),
        }
    }

    #[test]
    fn unplaced_items_from_both_sides_are_collected_together() {
        let timeline = build(
            &[entry(None, "continuation line")],
            &[record(None, "undated event", EvtxLevel::Information)],
        );
        assert_eq!(timeline.unplaced.len(), 2);
        assert!(!timeline.is_complete());
    }

    #[test]
    fn every_level_maps_without_panicking() {
        // Every arm asserted, not just the two ends. The loop previously only checked the
        // timestamp, which is independent of the level, so a wrong arm for Warning, Error or
        // Information passed.
        for (level, expected) in [
            (EvtxLevel::Critical, TimelineSeverity::Critical),
            (EvtxLevel::Error, TimelineSeverity::Error),
            (EvtxLevel::Warning, TimelineSeverity::Warning),
            (EvtxLevel::Information, TimelineSeverity::Info),
            (EvtxLevel::Verbose, TimelineSeverity::Verbose),
        ] {
            let item = from_event(&record(1, "x", level)).expect("placed");
            assert_eq!(item.timestamp_ms, 1);
            assert_eq!(
                item.severity, expected,
                "{level:?} must map to {expected:?}"
            );
            assert_eq!(severity_of(level), expected);
        }
    }

    #[test]
    fn an_empty_build_is_complete_and_empty() {
        let timeline = build(&[], &[]);
        assert!(timeline.items.is_empty());
        assert!(timeline.is_complete());
        assert_eq!(timeline.span_ms(), None);
    }
    #[test]
    fn event_origin_preserves_source_machine_process_and_activity() {
        let mut source = record(1, "x", EvtxLevel::Information);
        source.source_label = "/ProgramData/CmtraceOpen/Evidence/CMTRACE-20260822-120000-HOST-fedcba9876543210fedcba9876543210/evidence/event-logs/Application.evtx".to_string();
        source.computer = "HOST-A".to_string();
        source.process_id = Some(4321);
        source.activity_id = Some(" {1234} ".to_string());
        source.related_activity_id = Some("{5678}".to_string());
        source.raw_xml = "<malformed".to_string();

        match &from_event(&source).expect("placed").origin {
            TimelineOrigin::Event {
                source,
                machine,
                bundle,
                process_id,
                activity_id,
                related_activity_id,
                ..
            } => {
                assert_eq!(source, "/ProgramData/CmtraceOpen/Evidence/CMTRACE-20260822-120000-HOST-fedcba9876543210fedcba9876543210/evidence/event-logs/Application.evtx");
                assert_eq!(machine.as_deref(), Some("HOST-A"));
                assert_eq!(
                    bundle.as_deref(),
                    Some("CMTRACE-20260822-120000-HOST-fedcba9876543210fedcba9876543210")
                );
                assert_eq!(*process_id, Some(4321));
                assert_eq!(activity_id.as_deref(), Some("{1234}"));
                assert_eq!(related_activity_id.as_deref(), Some("{5678}"));
            }
            other => panic!("expected event origin, got {other:?}"),
        }
    }

    #[test]
    fn remote_source_label_and_machine_are_preserved_in_timeline_origin() {
        let mut source = record(1, "remote event", EvtxLevel::Information);
        source.source_label = "Remote: HOST-B".to_string();
        source.computer = "HOST-B".to_string();
        let expected_stable = format!(
            "source14:Remote: HOST-B|machine6:HOST-B|channel{}:{}|record1234",
            source.channel.len(),
            source.channel
        );
        match &from_event(&source).expect("placed").origin {
            TimelineOrigin::Event {
                source,
                machine: _,
                stable_id,
                ..
            } => {
                assert_eq!(source, "Remote: HOST-B");
                assert_eq!(stable_id, &expected_stable);
            }
            other => panic!("expected event origin, got {other:?}"),
        }
    }

    #[test]
    fn missing_record_ids_and_delimiter_like_sources_keep_distinct_stable_keys() {
        let mut first = record(1, "secret-token", EvtxLevel::Information);
        first.event_record_id = 0;
        first.source_label = "a/b#c".to_string();
        first.channel = "d/e#f".to_string();
        first.message = "secret-token".repeat(100);
        first.raw_xml =
            "<Event><System><EventRecordID>0</EventRecordID></System></Event>".repeat(100);

        let mut second = first.clone();
        second.message = "other-secret".repeat(100);
        second.raw_xml =
            "<Event><System><EventRecordID>0</EventRecordID><Level>2</Level></System></Event>"
                .repeat(100);

        let timeline = build(&[], &[first, second]);
        let ids: Vec<_> = timeline
            .items
            .iter()
            .map(|item| match &item.origin {
                TimelineOrigin::Event { stable_id, .. } => stable_id.clone(),
                other => panic!("expected event origin, got {other:?}"),
            })
            .collect();

        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        assert!(ids[0].starts_with("source5:a/b#c|machine11:TESTHOST-01|channel5:d/e#f|missing"));
        assert!(ids.iter().all(|id| id.len() < 128));
        assert!(ids.iter().all(|id| !id.contains("secret")));
    }

    #[test]
    fn forwarded_events_from_different_original_channels_are_not_copies() {
        let mut first = record(1_000, "same", EvtxLevel::Information);
        first.channel = "ForwardedEvents".into();
        first.event_channel = Some("System".into());
        let mut second = first.clone();
        second.event_channel = Some("Security".into());
        let timeline = build(&[], &[first, second]);
        assert_eq!(timeline.items.len(), 2);
        assert!(timeline.items.iter().all(|item| matches!(
            &item.origin,
            TimelineOrigin::Event {
                observation_digest: Some(_),
                duplicate_of: None,
                ..
            }
        )));
    }

    #[test]
    fn identical_missing_ids_get_deterministic_occurrence_suffixes() {
        let mut event = record(1_000, "same", EvtxLevel::Information);
        event.event_record_id = 0;
        let timeline = build(&[], &[event.clone(), event]);
        let ids: Vec<_> = timeline
            .items
            .iter()
            .map(|item| match &item.origin {
                TimelineOrigin::Event { stable_id, .. } => stable_id.clone(),
                other => panic!("expected event origin, got {other:?}"),
            })
            .collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        assert!(ids[0].ends_with("-0") || ids[0].ends_with("-1"));
        assert!(ids[1].ends_with("-0") || ids[1].ends_with("-1"));
    }

    #[test]
    fn chunked_builder_matches_one_shot_order_and_missing_identities() {
        let mut later = record(3_000, "same", EvtxLevel::Information);
        later.event_record_id = 0;
        let mut earlier = later.clone();
        earlier.timestamp_epoch = Some(1_000);
        let mut middle = later.clone();
        middle.timestamp_epoch = Some(2_000);
        let records = vec![later, earlier, middle];
        let entries = vec![entry(Some(1_500), "log")];

        let expected = build(&entries, &records);
        let mut builder = TimelineBuilder::default();
        builder.push_event_record(&records[0]);
        builder.push_log_entry(&entries[0]);
        builder.push_event_record(&records[1]);
        builder.push_event_record(&records[2]);

        assert_eq!(builder.finish(), expected);
    }

    #[test]
    fn restored_append_counts_trailing_archive_text_but_not_standalone_logs() {
        let event = record(1_000, "same event", EvtxLevel::Information);
        let mut text = event.clone();
        text.origin_kind = EvtxOriginKind::Log;
        let built = build(&[entry(Some(1_500), "log")], &[event.clone(), text]);
        let mut restored = serde_json::from_value(serde_json::to_value(built).unwrap()).unwrap();
        append(&mut restored, &[], &[event]);
        let ordinals: Vec<_> = restored
            .items
            .iter()
            .filter_map(|row| match &row.origin {
                TimelineOrigin::Event { input_ordinal, .. } => *input_ordinal,
                _ => None,
            })
            .collect();
        assert_eq!(ordinals, [0, 2]);
    }

    #[test]
    fn chunked_builder_retains_one_large_message_copy_and_compact_sort_metadata() {
        let message = "large-message".repeat(15_000);
        let event = record(1_000, &message, EvtxLevel::Information);
        let mut builder = TimelineBuilder::default();

        builder.push_event_record(&event);

        assert!(builder.retained_message_bytes() <= MAX_TIMELINE_MESSAGE_BYTES);
        assert!(builder.retained_message_bytes() < message.len());
        assert!(
            builder.retained_sort_metadata_bytes() < 4_096,
            "sort metadata must not contain another full message"
        );
        let timeline = builder.finish();
        assert_eq!(timeline.items.len(), 1);
        assert!(timeline.items[0].message.len() <= MAX_TIMELINE_MESSAGE_BYTES);
        assert!(timeline.items[0].message.contains("digest="));
    }

    #[test]
    fn oversized_identity_fields_are_compacted_below_the_single_item_budget() {
        let huge = "\u{0001}".repeat(256 * 1024);
        let mut event = record(1_000, &huge, EvtxLevel::Information);
        event.source_label = huge.clone();
        event.channel = huge.clone();
        event.provider = huge.clone();
        event.computer = huge.clone();
        event.activity_id = Some(huge.clone());
        event.related_activity_id = Some(huge.clone());
        event.session_id = Some(huge.clone());
        event.device_id = Some(huge.clone());
        event.user_id = Some(huge.clone());
        event.process_start_time = Some(huge);

        let timeline = build(&[], &[event]);

        assert!(
            serde_json::to_vec(&timeline.items[0]).unwrap().len()
                <= MAX_SERIALIZED_TIMELINE_ITEM_BYTES
        );
        const {
            assert!(MAX_SERIALIZED_TIMELINE_ITEM_BYTES * 30 <= 4 * 1024 * 1024);
        }
        assert_eq!(
            timeline
                .coverage_gaps
                .iter()
                .filter(|gap| gap.source == TIMELINE_ITEM_PROJECTION_SOURCE)
                .count(),
            1
        );
    }

    #[test]
    fn four_hundred_thousand_provider_only_origins_skip_correlation_neutrally() {
        let event = record(1_000, "ordinary", EvtxLevel::Information);
        let origin = origin_of(&event, 0);

        let projection = select_correlation_origins(
            (0..400_000).map(|_| &origin),
            MAX_TIMELINE_CORRELATION_ORIGINS,
        );

        assert_eq!(projection.relevant_origin_count, 0);
        assert_eq!(projection.origins.len(), 0);
        assert_eq!(projection.omitted_origin_count(), 0);
    }

    #[test]
    fn epic_all_channel_volume_retains_rows_with_bounded_message_previews() {
        const RECORD_COUNT: usize = 404_769;
        let message = "x".repeat(MAX_TIMELINE_MESSAGE_BYTES);
        let mut event = record(1, &message, EvtxLevel::Information);
        let mut builder = TimelineBuilder::default();

        for index in 0..RECORD_COUNT {
            let record_id = index as u64 + 1;
            event.timestamp_epoch = Some(index as i64 + 1);
            event.event_record_id = record_id;
            event.event_record_id_text = Some(record_id.to_string());
            builder.push_event_record(&event);
        }

        assert_eq!(builder.counts(), (RECORD_COUNT, 0, 0));
        assert!(builder.retained_message_preview_bytes() <= MAX_TIMELINE_MESSAGE_PREVIEW_BYTES);
        assert!(builder.projected_message_count > 0);
        assert!(builder.retained_sort_metadata_bytes() < RECORD_COUNT * 64);
        let projected_count = builder.projected_message_count;
        let projected_original_bytes = builder.projected_message_original_bytes;
        let projected_bytes = builder.projected_message_bytes;
        let retained_preview_bytes = builder.retained_message_preview_bytes;

        let timeline = builder.finish();

        assert_eq!(timeline.items.len(), RECORD_COUNT);
        let message_gap = timeline
            .coverage_gaps
            .iter()
            .filter(|gap| gap.source == TIMELINE_MESSAGE_PROJECTION_SOURCE)
            .collect::<Vec<_>>();
        assert_eq!(message_gap.len(), 1);
        assert_eq!(
            message_gap[0].reason,
            format!(
                "timeline message preview budget reached; {projected_count} messages totaling {projected_original_bytes} original bytes were projected to {projected_bytes} bytes after retaining {retained_preview_bytes} preview bytes within the {MAX_TIMELINE_MESSAGE_PREVIEW_BYTES}-byte budget"
            )
        );
    }

    #[test]
    fn same_timestamp_volume_uses_fixed_origin_sort_metadata() {
        const RECORD_COUNT: usize = 50_000;
        let mut event = record(1_000, "ordinary", EvtxLevel::Information);
        let mut builder = TimelineBuilder::default();

        for index in (0..RECORD_COUNT).rev() {
            let record_id = index as u64 + 1;
            event.event_record_id = record_id;
            event.event_record_id_text = Some(record_id.to_string());
            builder.push_event_record(&event);
        }

        assert_eq!(builder.counts(), (RECORD_COUNT, 0, 0));
        assert!(builder.retained_sort_metadata_bytes() < RECORD_COUNT * 64);

        let timeline = builder.finish();
        assert_eq!(timeline.items.len(), RECORD_COUNT);
        assert!(timeline.items.windows(2).all(|pair| {
            origin_sort_cmp(&pair[0].origin, &pair[1].origin) != std::cmp::Ordering::Greater
        }));
    }

    #[test]
    fn genuinely_correlatable_overflow_is_one_exact_grouped_gap() {
        use cmtraceopen_parser::unified_timeline::{
            origin_id, TimelineCorrelationCoverageState, TimelineCorrelationStrength,
        };

        let records = (1..=3)
            .map(|id| {
                let mut event = record(id, "correlatable", EvtxLevel::Information);
                event.event_record_id = id as u64;
                event.event_record_id_text = Some(id.to_string());
                event.activity_id = Some("{shared-activity}".to_string());
                event
            })
            .collect::<Vec<_>>();
        let mut timeline = build(&[], &records);

        refresh_correlations_with_limit(&mut timeline, 2, &[]);

        assert_eq!(timeline.edges.len(), 1);
        let edge = &timeline.edges[0];
        assert_eq!(edge.strength, TimelineCorrelationStrength::Ambiguous);
        assert_eq!(edge.coverage.state, TimelineCorrelationCoverageState::Gap);
        let gap = edge
            .coverage
            .gap
            .as_ref()
            .expect("the edge has incomplete coverage");
        assert!(gap.reason.contains("correlation input limit"));
        assert!(gap.source == edge.from_id || edge.to_id.as_ref() == Some(&gap.source));
        assert!(!edge
            .candidate_ids
            .contains(&origin_id(&timeline.items[2].origin)));

        let projection_gap = timeline
            .coverage_gaps
            .iter()
            .find(|gap| gap.source == TIMELINE_CORRELATION_PROJECTION_SOURCE)
            .expect("one grouped correlation projection gap");
        assert_eq!(
            projection_gap.reason,
            "correlation input limit reached; 1 of 3 meaningfully correlatable timeline origins were omitted after retaining 2"
        );
        assert_eq!(
            timeline
                .coverage_gaps
                .iter()
                .filter(|gap| gap.source == TIMELINE_CORRELATION_PROJECTION_SOURCE)
                .count(),
            1
        );
    }

    #[test]
    fn unrelated_overflow_does_not_weaken_an_exact_same_machine_pair() {
        use cmtraceopen_parser::unified_timeline::{
            TimelineCorrelationCoverageState, TimelineCorrelationStrength,
        };

        let mut first = record(1, "first", EvtxLevel::Information);
        first.event_record_id = 1;
        first.computer = "HOST-A".into();
        first.activity_id = Some("{shared-activity}".into());
        let mut second = first.clone();
        second.timestamp_epoch = Some(2);
        second.event_record_id = 2;

        for (machine, activity_id) in [
            ("HOST-B", "{shared-activity}"),
            ("HOST-A", "{other-activity}"),
            ("Unknown", "{shared-activity}"),
        ] {
            let mut omitted = first.clone();
            omitted.timestamp_epoch = Some(3);
            omitted.event_record_id = 3;
            omitted.computer = machine.into();
            omitted.activity_id = Some(activity_id.into());
            let mut timeline = build(&[], &[first.clone(), second.clone(), omitted]);

            refresh_correlations_with_limit(&mut timeline, 2, &[]);

            assert_eq!(timeline.edges.len(), 1, "{machine} {activity_id}");
            assert_eq!(
                timeline.edges[0].strength,
                TimelineCorrelationStrength::Exact
            );
            assert_eq!(
                timeline.edges[0].coverage.state,
                TimelineCorrelationCoverageState::Covered
            );
        }
    }

    #[test]
    fn appending_identical_missing_id_keeps_occurrence_identity_distinct() {
        let mut event = record(1_000, "same", EvtxLevel::Information);
        event.event_record_id = 0;
        let mut timeline = build(&[], &[event.clone()]);
        append(&mut timeline, &[], &[event]);
        let ids: Vec<_> = timeline
            .items
            .iter()
            .map(|item| match &item.origin {
                TimelineOrigin::Event { stable_id, .. } => stable_id.clone(),
                other => panic!("expected event origin, got {other:?}"),
            })
            .collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        assert!(ids.iter().any(|id| id.ends_with("-0")));
        assert!(ids.iter().any(|id| id.ends_with("-1")), "{ids:?}");
    }

    #[test]
    fn same_basename_sources_with_reused_event_record_ids_keep_distinct_keys() {
        let mut first = record(1_000, "first source", EvtxLevel::Information);
        first.id = 101;
        first.source_label = "C:\\evidence\\folder-a\\capture.evtx".to_string();
        first.computer = "HOST-A".to_string();

        let mut second = record(1_000, "second source", EvtxLevel::Information);
        second.id = 202;
        second.source_label = "D:\\evidence\\folder-b\\capture.evtx".to_string();
        second.computer = "HOST-B".to_string();

        let timeline = build(&[], &[first, second]);
        let origins: Vec<_> = timeline
            .items
            .iter()
            .map(|item| match &item.origin {
                TimelineOrigin::Event {
                    stable_id,
                    source,
                    machine,
                    record_id,
                    ..
                } => (
                    stable_id.to_string(),
                    source.clone(),
                    machine.clone(),
                    *record_id,
                ),
                other => panic!("expected event origin, got {other:?}"),
            })
            .collect();

        assert_eq!(
            origins,
            vec![
                (
                    r"source33:C:\evidence\folder-a\capture.evtx|machine6:HOST-A|channel72:Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin|record1234".to_string(),
                    r"C:\evidence\folder-a\capture.evtx".to_string(),
                    Some("HOST-A".to_string()),
                    1234,
                ),
                (
                    r"source33:D:\evidence\folder-b\capture.evtx|machine6:HOST-B|channel72:Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin|record1234".to_string(),
                    r"D:\evidence\folder-b\capture.evtx".to_string(),
                    Some("HOST-B".to_string()),
                    1234,
                ),
            ]
        );
    }

    #[test]
    fn lossless_event_record_id_text_controls_stable_identity() {
        let mut event = record(1_000, "exact", EvtxLevel::Information);
        event.event_record_id = 9_007_199_254_740_992;
        event.event_record_id_text = Some("9007199254740993".to_string());

        let timeline = build(&[], &[event]);
        let stable_id = match &timeline.items[0].origin {
            TimelineOrigin::Event { stable_id, .. } => stable_id,
            other => panic!("expected event origin, got {other:?}"),
        };
        assert!(stable_id.ends_with("|record9007199254740993"));
    }

    #[test]
    fn equal_timestamp_events_have_deterministic_order_across_input_permutations() {
        let mut first = record(1_000, "first", EvtxLevel::Information);
        first.event_record_id = 20;
        let mut second = record(1_000, "second", EvtxLevel::Information);
        second.event_record_id = 10;

        let one = build(&[], &[first.clone(), second.clone()]);
        let two = build(&[], &[second, first]);
        let messages_one: Vec<_> = one.items.iter().map(|item| item.message.as_str()).collect();
        let messages_two: Vec<_> = two.items.iter().map(|item| item.message.as_str()).collect();
        assert_eq!(messages_one, vec!["second", "first"]);
        assert_eq!(messages_one, messages_two);
    }

    #[test]
    fn reused_event_record_numbers_keep_distinct_timeline_rows_and_independent_edges() {
        use cmtraceopen_parser::unified_timeline::{origin_id, TimelineCorrelationKeyKind};

        let mut first = record(1_000, "first record", EvtxLevel::Information);
        first.activity_id = Some("{first-activity}".into());
        let mut second = record(2_000, "second record", EvtxLevel::Information);
        second.event_record_id_text = Some("0001234".into());
        second.activity_id = Some("{second-activity}".into());
        let mut related = record(3_000, "related to first", EvtxLevel::Information);
        related.event_record_id += 1;
        related.activity_id = first.activity_id.clone();

        let expected = build(&[], &[first.clone(), second.clone(), related.clone()]);
        let ids = expected
            .items
            .iter()
            .map(|item| origin_id(&item.origin))
            .collect::<Vec<_>>();
        assert_eq!(expected.items.len(), 3);
        assert_ne!(
            ids[0], ids[1],
            "the two source rows need distinct navigation IDs"
        );
        assert_eq!(expected.edges.len(), 1);
        assert_eq!(
            expected.edges[0].key.kind,
            TimelineCorrelationKeyKind::ActivityId
        );
        assert_eq!(expected.edges[0].from_id, ids[0]);
        assert_eq!(expected.edges[0].to_id.as_deref(), Some(ids[2].as_str()));
        assert!(expected.coverage_gaps.contains(&event_record_reuse_gap()));
        assert!(
            matches!(&expected.items[1].origin, TimelineOrigin::Event { record_id_text, .. }
            if record_id_text.as_deref() == Some("0001234"))
        );

        let mut builder = TimelineBuilder::default();
        for event in [&related, &second, &first] {
            builder.push_event_record(event);
        }
        let mut reversed = expected.clone();
        for (position, item) in reversed.items.iter_mut().enumerate() {
            let TimelineOrigin::Event { input_ordinal, .. } = &mut item.origin else {
                panic!("expected an event");
            };
            assert_eq!(*input_ordinal, Some(position));
            *input_ordinal = Some(2 - position);
        }
        assert_eq!(builder.finish(), reversed);

        let mut appended = build(&[], std::slice::from_ref(&first));
        append(&mut appended, &[], &[second.clone(), related]);
        assert_eq!(appended, expected);

        let mut earlier_appended = build(&[], &[second]);
        let retained_id = origin_id(&earlier_appended.items[0].origin);
        append(&mut earlier_appended, &[], &[first]);
        assert_eq!(origin_id(&earlier_appended.items[1].origin), retained_id);
        assert_ne!(origin_id(&earlier_appended.items[0].origin), retained_id);
        assert!(earlier_appended.edges.is_empty());
    }

    #[test]
    fn normalized_machine_aliases_report_record_reuse_outside_the_projection() {
        use cmtraceopen_parser::unified_timeline::origin_id;

        let first = record(1_000, "first record", EvtxLevel::Information);
        let mut second = record(2_000, "second record", EvtxLevel::Information);
        second.computer = first.computer.to_ascii_lowercase();
        second.event_record_id_text = Some("0001234".into());

        let timeline = build(&[], &[first, second]);
        assert_eq!(timeline.items.len(), 2);
        assert_ne!(
            origin_id(&timeline.items[0].origin),
            origin_id(&timeline.items[1].origin)
        );
        assert!(timeline.edges.is_empty());
        assert!(timeline.coverage_gaps.contains(&event_record_reuse_gap()));
    }

    #[test]
    fn normalized_machine_aliases_do_not_make_reused_record_numbers_exact_evidence() {
        let mut first = record(1_000, "first record", EvtxLevel::Information);
        first.activity_id = Some("{first-activity}".into());
        let mut second = record(2_000, "second record", EvtxLevel::Information);
        second.computer = first.computer.to_ascii_lowercase();
        second.activity_id = Some("{second-activity}".into());

        let timeline = build(&[], &[first, second]);

        assert_eq!(timeline.items.len(), 2);
        assert!(timeline.edges.is_empty(), "{:?}", timeline.edges);
        assert!(timeline.coverage_gaps.contains(&event_record_reuse_gap()));
    }

    #[test]
    fn appending_an_earlier_event_keeps_existing_source_record_identity() {
        let mut existing = record(2_000, "existing", EvtxLevel::Information);
        existing.id = 0;
        existing.source_label = "Live".to_string();
        existing.channel = "Security".to_string();

        let mut earlier = record(1_000, "earlier", EvtxLevel::Information);
        earlier.id = 99;
        earlier.event_record_id = 5678;
        earlier.source_label = "Live".to_string();
        earlier.channel = "Security".to_string();

        let mut timeline = build(&[], &[existing]);
        append(&mut timeline, &[], &[earlier]);
        let ids: Vec<_> = timeline
            .items
            .iter()
            .map(|item| match &item.origin {
                TimelineOrigin::Event { stable_id, .. } => stable_id.clone(),
                other => panic!("expected event origin, got {other:?}"),
            })
            .collect();

        assert_eq!(
            ids,
            vec![
                "source4:Live|machine11:TESTHOST-01|channel8:Security|record5678".to_string(),
                "source4:Live|machine11:TESTHOST-01|channel8:Security|record1234".to_string(),
            ]
        );
    }

    #[test]
    fn related_activity_does_not_masquerade_as_activity() {
        let mut source = record(1, "x", EvtxLevel::Information);
        source.related_activity_id = Some("{5678}".to_string());
        let item = from_event(&source).expect("placed");
        match item.origin {
            TimelineOrigin::Event {
                activity_id,
                related_activity_id,
                ..
            } => {
                assert_eq!(activity_id, None);
                assert_eq!(related_activity_id.as_deref(), Some("{5678}"));
            }
            other => panic!("expected event origin, got {other:?}"),
        }
    }
    #[test]
    fn blank_normalized_activity_id_does_not_reparse_raw_xml() {
        let mut source = record(1, "x", EvtxLevel::Information);
        source.activity_id = Some("  ".to_string());
        source.raw_xml =
            r#"<Event><System><Correlation ActivityID="{from-xml}"/></System></Event>"#.to_string();
        let item = from_event(&source).expect("placed");
        match item.origin {
            TimelineOrigin::Event { activity_id, .. } => assert_eq!(activity_id, None),
            other => panic!("expected event origin, got {other:?}"),
        }
    }

    #[test]
    fn normalized_system_identity_reports_event_data_conflicts() {
        let mut source = record(1, "x", EvtxLevel::Information);
        source.activity_id = Some("{system}".to_string());
        source.event_data.push(super::super::models::EvtxField {
            name: "ActivityID".to_string(),
            value: "{payload}".to_string(),
        });
        source.raw_xml = "<malformed".to_string();

        match from_event(&source).expect("placed").origin {
            TimelineOrigin::Event {
                activity_id,
                identity_conflicts,
                ..
            } => {
                assert_eq!(activity_id.as_deref(), Some("{system}"));
                assert_eq!(identity_conflicts, vec!["activityId"]);
            }
            other => panic!("expected event origin, got {other:?}"),
        }
    }
    #[test]
    fn backend_activity_ids_are_trimmed_before_timeline_correlation() {
        let mut source = record(1, "x", EvtxLevel::Information);
        source.activity_id = Some("  {from-backend}  ".to_string());
        let item = from_event(&source).expect("placed");
        match item.origin {
            TimelineOrigin::Event { activity_id, .. } => {
                assert_eq!(activity_id.as_deref(), Some("{from-backend}"));
            }
            other => panic!("expected event origin, got {other:?}"),
        }
    }

    #[test]
    fn build_populates_exact_activity_edge_and_coverage_state() {
        let mut first = record(1_000, "first", EvtxLevel::Information);
        first.event_record_id = 1;
        first.event_record_id_text = Some("1".into());
        first.activity_id = Some("{activity}".into());
        let mut second = record(2_000, "second", EvtxLevel::Error);
        second.event_record_id = 2;
        second.event_record_id_text = Some("2".into());
        second.activity_id = Some("{activity}".into());

        let timeline = build(&[], &[first, second]);
        assert_eq!(timeline.edges.len(), 1);
        assert_eq!(
            timeline.edges[0].key.kind,
            cmtraceopen_parser::unified_timeline::TimelineCorrelationKeyKind::ActivityId
        );
        assert_eq!(
            timeline.edges[0].strength,
            cmtraceopen_parser::unified_timeline::TimelineCorrelationStrength::Exact
        );
        assert_eq!(
            timeline.edges[0].coverage.state,
            cmtraceopen_parser::unified_timeline::TimelineCorrelationCoverageState::Covered
        );
    }

    #[test]
    fn bounded_projection_preserves_exact_user_identity_correlation() {
        let mut first = record(1_000, "first", EvtxLevel::Information);
        first.event_record_id = 1;
        first.event_record_id_text = Some("1".into());
        first.user_id = Some("user-identity".into());
        let mut second = record(2_000, "second", EvtxLevel::Information);
        second.event_record_id = 2;
        second.event_record_id_text = Some("2".into());
        second.user_id = Some("user-identity".into());

        let timeline = build(&[], &[first, second]);

        assert!(timeline.edges.iter().any(|edge| {
            edge.key.kind
                == cmtraceopen_parser::unified_timeline::TimelineCorrelationKeyKind::UserId
        }));
    }

    #[test]
    fn unknown_computer_is_rendered_as_absent_machine_provenance() {
        let mut source = record(1, "x", EvtxLevel::Information);
        source.computer = "Unknown".to_string();
        let item = from_event(&source).expect("placed");
        match item.origin {
            TimelineOrigin::Event { machine, .. } => assert_eq!(machine, None),
            other => panic!("expected event origin, got {other:?}"),
        }
    }

    #[test]
    fn equal_time_collisions_preserve_message_order_and_existing_navigation() {
        let existing = record(5_000, "existing", EvtxLevel::Information);
        let appended = record(5_000, "appended", EvtxLevel::Information);
        let full = build(&[], &[existing.clone(), appended.clone()]);

        let mut split = build(&[], &[existing]);
        let retained_id = cmtraceopen_parser::unified_timeline::origin_id(&split.items[0].origin);
        append(&mut split, &[], &[appended]);

        let full_messages = full
            .items
            .iter()
            .map(|item| item.message.as_str())
            .collect::<Vec<_>>();
        let messages: Vec<_> = split
            .items
            .iter()
            .map(|item| item.message.as_str())
            .collect();
        assert_eq!(messages, vec!["appended", "existing"]);
        assert_eq!(messages, full_messages);
        assert_eq!(split.coverage_gaps, full.coverage_gaps);
        assert_eq!(
            cmtraceopen_parser::unified_timeline::origin_id(&split.items[1].origin),
            retained_id
        );
    }

    #[test]
    fn cross_source_equal_time_order_matches_full_build_and_append_history() {
        let event = record(5_000, "event", EvtxLevel::Information);
        let log = entry(Some(5_000), "log");
        let full = build(std::slice::from_ref(&log), std::slice::from_ref(&event));

        let mut appended = build(&[], &[]);
        append(&mut appended, &[log], &[]);
        append(&mut appended, &[], &[event]);

        let full_messages: Vec<_> = full
            .items
            .iter()
            .map(|item| item.message.as_str())
            .collect();
        let appended_messages: Vec<_> = appended
            .items
            .iter()
            .map(|item| item.message.as_str())
            .collect();
        assert_eq!(full_messages, appended_messages);
        assert_eq!(full_messages, vec!["event", "log"]);
    }
    #[test]
    fn append_reconciles_new_events_without_dropping_unplaced_records() {
        let mut timeline = build(&[], &[record(2_000, "second", EvtxLevel::Information)]);
        append(
            &mut timeline,
            &[],
            &[
                record(1_000, "first", EvtxLevel::Information),
                record(None, "undated", EvtxLevel::Warning),
            ],
        );

        let messages: Vec<&str> = timeline
            .items
            .iter()
            .map(|item| item.message.as_str())
            .collect();
        assert_eq!(messages, vec!["first", "second"]);
        assert_eq!(timeline.unplaced.len(), 1);
        assert!(!timeline.is_complete());
    }
}
