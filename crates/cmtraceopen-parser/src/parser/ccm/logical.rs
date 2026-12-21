use regex::Regex;

use crate::models::log_entry::{LogEntry, LogFormat, Severity};
use crate::parser::ccm::{format_thread_display, severity_from_type_field};
use crate::parser::severity::detect_severity_from_text;
use std::sync::OnceLock;

const UNPARSED_IME_TAG: &str = "cmtrace:unparsed-ime-record";

const RECORD_START: &str = "<![LOG[";
const ATTRS_START: &str = "]LOG]!><";

// Keep initial parsing and incremental framing on the same allocation boundary.
const MAX_IME_RECORD_BYTES: usize = 1024 * 1024;

fn bounded_prefix(text: &str, limit: usize) -> usize {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    // Never mistake a cap boundary for the CR half of a physical CRLF.
    if end == MAX_IME_RECORD_BYTES && text[..end].ends_with('\r') {
        end -= 1;
    }
    end
}

enum RecordBoundary {
    Complete(usize),
    Interrupted(usize),
    Capped(usize),
    Incomplete,
}

fn attributes_end(text: &str, start: usize) -> Option<usize> {
    let mut quoted = false;
    for (relative, byte) in text.as_bytes()[start..].iter().enumerate() {
        match byte {
            b'"' => quoted = !quoted,
            b'>' if !quoted => return Some(start + relative + 1),
            _ => {}
        }
    }
    None
}

fn valid_attributes(attrs: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*(?:[A-Za-z0-9_]+="[^"]*"\s*)*$"#).unwrap())
        .is_match(attrs)
}

fn valid_attributes_end(text: &str, start: usize) -> Option<usize> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*(?:[A-Za-z0-9_]+="[^"]*"\s*)*>"#).unwrap())
        .find(&text[start..])
        .map(|matched| start + matched.end())
}

fn record_boundary(text: &str, record_start: usize) -> RecordBoundary {
    let limit = record_start + bounded_prefix(&text[record_start..], MAX_IME_RECORD_BYTES);
    let bounded = &text[..limit];
    let message_start = record_start + RECORD_START.len();
    if message_start > limit {
        return RecordBoundary::Incomplete;
    }
    if let Some(relative_attrs) = bounded[message_start..].find(ATTRS_START) {
        let attrs_start = message_start + relative_attrs + ATTRS_START.len();
        let outer_end = attributes_end(bounded, attrs_start);
        // A well-formed quoted value owns literal record markers inside it.
        if let Some(end) = outer_end {
            if valid_attributes(&bounded[attrs_start..end - 1])
                || !bounded[attrs_start..end].contains(RECORD_START)
            {
                return RecordBoundary::Complete(end);
            }
        }
        // An interrupted attribute must not swallow a subsequent independently
        // valid record. Search disjoint message ranges to keep malformed input
        // with many openers linear rather than repeatedly scanning its suffix.
        let mut starts = bounded[attrs_start..]
            .match_indices(RECORD_START)
            .peekable();
        while let Some((relative, _)) = starts.next() {
            let next = attrs_start + relative;
            let message = next + RECORD_START.len();
            let message_end = starts
                .peek()
                .map_or(limit, |(offset, _)| attrs_start + offset);
            let Some(attrs) = bounded[message..message_end].find(ATTRS_START) else {
                continue;
            };
            let attrs = message + attrs + ATTRS_START.len();
            if let Some(end) = valid_attributes_end(bounded, attrs) {
                let values = &bounded[attrs..end - 1];
                let parsed = parse_attributes(values);
                if parse_timestamp_fields(parsed.date, parsed.time)
                    .wall
                    .is_some()
                {
                    return RecordBoundary::Interrupted(next);
                }
            }
        }
    }
    if text.len() - record_start >= MAX_IME_RECORD_BYTES {
        RecordBoundary::Capped(limit)
    } else {
        RecordBoundary::Incomplete
    }
}

/// Complete IME prefix safe to publish during an incremental read. Interrupted
/// attributes and the following record stay together until that record closes,
/// so a read boundary cannot publish its opener as an orphaned fragment.
pub fn complete_ime_prefix_len(text: &str) -> usize {
    let mut cursor = 0;
    let mut search_cursor = 0;
    loop {
        let Some(relative_start) = text[search_cursor..].find(RECORD_START) else {
            let tail = &text[cursor..];
            let mut consumed = tail.rfind('\n').map_or(0, |index| index + 1);
            while tail.len() - consumed >= MAX_IME_RECORD_BYTES {
                consumed += bounded_prefix(&tail[consumed..], MAX_IME_RECORD_BYTES);
            }
            return cursor + consumed;
        };
        let record_start = search_cursor + relative_start;
        match record_boundary(text, record_start) {
            RecordBoundary::Complete(end) | RecordBoundary::Capped(end) => {
                cursor = end;
                search_cursor = end;
            }
            RecordBoundary::Interrupted(next) => search_cursor = next,
            RecordBoundary::Incomplete => {
                // A late incomplete opener must not pin an arbitrarily large
                // unmatched prefix in the incremental buffer.
                return if text.len() - cursor >= MAX_IME_RECORD_BYTES {
                    record_start
                } else {
                    cursor
                };
            }
        }
    }
}

/// A parsed IME log line with extracted timestamp and message.
#[derive(Debug, Clone)]
pub struct ImeLine {
    pub line_number: u32,
    pub timestamp: Option<String>,
    pub timestamp_utc: Option<String>,
    pub message: String,
    pub component: Option<String>,
    /// CCM `thread=` attribute. Consumers that correlate a sequence of records
    /// belonging to one operation need this to avoid joining interleaved work.
    pub thread: Option<u32>,
    /// Source offset in minutes, present only when the record embedded one.
    /// Otherwise, dated IME records use the parsing machine's local clock
    /// rules. An unplaceable clock keeps its display without a UTC instant.
    pub timezone_offset: Option<i32>,
}

impl ImeLine {
    /// A repeated civil time has display text but no instant. Never let a
    /// downstream timeline silently interpret that display as a UTC clock.
    pub(crate) fn evidence_timestamp(&self) -> Option<&str> {
        if let Some(utc) = self.timestamp_utc.as_deref() {
            return Some(utc);
        }
        let display = self.timestamp.as_deref()?;
        let text = crate::timestamp::truncate_fraction_to_nanoseconds(display);
        for format in ["%m-%d-%Y %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
            if let Ok(wall) = jiff::civil::DateTime::strptime(format, text.as_ref()) {
                crate::parser::local_wall_clock_millis(wall)?;
                break;
            }
        }
        Some(display)
    }
}

fn ime_record_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"<!\[LOG\[(?P<msg>[\s\S]*?)\]LOG\]!><(?P<attrs>(?:[^">]|"[^"]*")*)>"#)
            .expect("IME record regex must compile")
    })
}

/// Regex for simple timestamped log lines (fallback format):
/// YYYY-MM-DD HH:MM:SS.fff message
fn simple_ts_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"^(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}[\.\d]*)\s+(?P<msg>.+)$"#)
            .expect("IME fallback timestamp regex must compile")
    })
}

#[derive(Debug, Clone)]
struct ParsedImeRecord {
    line: ImeLine,
    timestamp_millis: Option<i64>,
    severity: Severity,
    thread_display: Option<String>,
    source_file: Option<String>,
    format: LogFormat,
    is_fragment: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct ParsedImeAttrs<'a> {
    component: Option<&'a str>,
    source_file: Option<&'a str>,
    thread: Option<u32>,
    type_value: Option<u32>,
    date: Option<&'a str>,
    time: Option<&'a str>,
}

/// Parse IME log content into structured logical records.
pub fn parse_ime_content(content: &str) -> Vec<ImeLine> {
    let parsed = parse_ime_records(content, usize::MAX);
    parsed.entries.into_iter().map(|entry| entry.line).collect()
}

/// Parse at most `limit` entries — framed records and fragments both count
/// toward the bound — stopping entry production there.
///
/// The scan frames one entry past the bound so the caller can distinguish
/// "exactly `limit` entries" from "entries past the bound existed", then
/// discards the sentinel; the returned bool reports the latter. Record
/// framing, fragment collection, and the fallback line parser all stop at the
/// bound, so a pathologically large artifact costs bounded per-entry work and
/// allocation instead of being fully parsed and truncated afterwards.
///
/// What is *not* bounded: the newline index built for exact line numbers
/// ([`build_line_starts`]) performs one O(bytes) scan over the whole input
/// before framing starts, so the bound caps entry materialization, not that
/// single linear pass.
pub fn parse_ime_content_bounded(content: &str, limit: usize) -> (Vec<ImeLine>, bool) {
    let parsed = parse_ime_records(content, limit.saturating_add(1));
    let mut lines: Vec<ImeLine> = parsed.entries.into_iter().map(|entry| entry.line).collect();
    let truncated = lines.len() > limit;
    lines.truncate(limit);
    (lines, truncated)
}

/// Parse IME log content into shared log entries while preserving logical records.
pub fn parse_ime_entries(content: &str, file_path: &str) -> (Vec<LogEntry>, u32) {
    let parsed = parse_ime_records(content, usize::MAX);
    let entries = parsed
        .entries
        .into_iter()
        .enumerate()
        .map(|(id, entry)| LogEntry {
            id: id as u64,
            line_number: entry.line.line_number,
            message: entry.line.message,
            component: entry.line.component,
            timestamp: entry.timestamp_millis,
            timestamp_display: entry.line.timestamp.map(|mut text| {
                if let (LogFormat::Ccm, Some(dot)) = (&entry.format, text.find('.')) {
                    text.truncate(dot + 4);
                }
                text
            }),
            severity: entry.severity,
            thread: entry.line.thread,
            thread_display: entry.thread_display,
            source_file: entry.source_file,
            format: entry.format,
            file_path: file_path.to_string(),
            timezone_offset: entry.line.timezone_offset,
            error_code_spans: Vec::new(),
            ip_address: None,
            host_name: None,
            mac_address: None,
            result_code: None,
            gle_code: None,
            setup_phase: None,
            operation_name: None,
            http_method: None,
            uri_stem: None,
            uri_query: None,
            status_code: None,
            sub_status: None,
            time_taken_ms: None,
            client_ip: None,
            server_ip: None,
            user_agent: None,
            server_port: None,
            username: None,
            win32_status: None,
            query_name: None,
            query_type: None,
            response_code: None,
            dns_direction: None,
            dns_protocol: None,
            source_ip: None,
            dns_flags: None,
            dns_event_id: None,
            zone_name: None,
            firewall: None,
            entry_kind: None,
            whatif: None,
            section_name: None,
            section_color: None,
            iteration: None,
            tags: entry
                .is_fragment
                .then(|| vec![UNPARSED_IME_TAG.to_string()]),
        })
        .collect();

    // Post-process: extract [Subsystem] prefix from message into source_file
    // when the CCM file="" attribute is empty (common in IME logs).
    let entries = enrich_subsystem_source(entries);

    (entries, parsed.parse_errors)
}

/// Extract `[SubSystem]` prefix from IME log messages and populate `source_file`
/// when it is empty. This surfaces the sub-component in the "Source" column.
///
/// Examples:
/// - `[Win32App] Starting app check in` → source_file = "Win32App"
/// - `[Win32App][Win32AppDownloadExecutor] Execution completed` → source_file = "Win32App"
/// - `[PowerShell] Script parameters tamper validation` → source_file = "PowerShell"
fn enrich_subsystem_source(mut entries: Vec<LogEntry>) -> Vec<LogEntry> {
    for entry in &mut entries {
        if entry
            .tags
            .as_ref()
            .is_some_and(|tags| tags.iter().any(|tag| tag == UNPARSED_IME_TAG))
            || entry.source_file.is_some()
        {
            continue;
        }
        if let Some(subsystem) = extract_subsystem_prefix(&entry.message) {
            entry.source_file = Some(subsystem);
        }
    }
    entries
}

/// Extract the first `[Name]` prefix from a message string.
/// Returns the name without brackets, or None if no prefix found.
fn extract_subsystem_prefix(message: &str) -> Option<String> {
    let msg = message.trim_start();
    if !msg.starts_with('[') {
        return None;
    }
    let end = msg.find(']')?;
    let name = &msg[1..end];
    // Skip if it looks like a GUID or timestamp rather than a subsystem name
    if name.contains('-') && name.len() > 20 {
        return None;
    }
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

struct ParsedImeChunk {
    entries: Vec<ParsedImeRecord>,
    parse_errors: u32,
}

/// `max_entries` bounds every entry-producing path — framed records,
/// fragments, and fallback lines all count — so a caller with a cap pays
/// bounded per-entry work; pass `usize::MAX` for an unbounded parse. The
/// [`build_line_starts`] newline index below is the one deliberate exception:
/// it scans the full input once (O(bytes)) so every produced entry carries an
/// exact line number.
fn parse_ime_records(content: &str, max_entries: usize) -> ParsedImeChunk {
    let line_starts = build_line_starts(content);
    let mut entries = Vec::with_capacity(line_starts.len().min(max_entries));
    let mut parse_errors = 0u32;
    let mut cursor = 0usize;
    let mut search_cursor = 0usize;
    let mut matched_any = false;

    while let Some(relative_start) = content[search_cursor..].find(RECORD_START) {
        if entries.len() >= max_entries {
            break;
        }
        let record_start = search_cursor + relative_start;
        let record_end = match record_boundary(content, record_start) {
            RecordBoundary::Complete(end) => end,
            RecordBoundary::Interrupted(next) => {
                search_cursor = next;
                continue;
            }
            RecordBoundary::Capped(end) => {
                push_unmatched_segment(
                    &content[cursor..end],
                    cursor,
                    &line_starts,
                    &mut entries,
                    &mut parse_errors,
                    max_entries,
                );
                cursor = end;
                search_cursor = end;
                matched_any = true;
                continue;
            }
            RecordBoundary::Incomplete => break,
        };

        push_unmatched_segment(
            &content[cursor..record_start],
            cursor,
            &line_starts,
            &mut entries,
            &mut parse_errors,
            max_entries,
        );

        if entries.len() >= max_entries {
            break;
        }
        let framed = &content[record_start..record_end];
        if let Some(record) = ime_record_re()
            .captures(framed)
            .and_then(|caps| parse_record(&caps, record_start, &line_starts))
        {
            entries.push(record);
        } else {
            push_unmatched_segment(
                framed,
                record_start,
                &line_starts,
                &mut entries,
                &mut parse_errors,
                max_entries,
            );
        }

        cursor = record_end;
        search_cursor = record_end;
        matched_any = true;
    }

    push_unmatched_segment(
        &content[cursor..],
        cursor,
        &line_starts,
        &mut entries,
        &mut parse_errors,
        max_entries,
    );

    if matched_any {
        ParsedImeChunk {
            entries,
            parse_errors,
        }
    } else {
        parse_fallback_lines(content, max_entries)
    }
}

fn parse_record(
    caps: &regex::Captures<'_>,
    offset: usize,
    line_starts: &[usize],
) -> Option<ParsedImeRecord> {
    let message = caps.name("msg")?.as_str().to_string();
    let attrs = parse_attributes(caps.name("attrs")?.as_str());
    let component = attrs
        .component
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let source_file = attrs
        .source_file
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    let thread = attrs.thread;
    let thread_display = thread.map(format_thread_display);
    let severity = severity_from_type_field(attrs.type_value, &message);
    let clock = parse_timestamp_fields(attrs.date, attrs.time);
    let timestamp_millis = clock.wall.and_then(|wall| match clock.offset {
        Some(minutes) => Some(super::naive_to_utc_millis(wall, Some(minutes))),
        None => crate::parser::local_wall_clock_millis(wall),
    });
    let timestamp_utc = timestamp_millis
        .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
        .map(|instant| format!("{instant:.3}"));

    Some(ParsedImeRecord {
        line: ImeLine {
            line_number: line_number_for_offset(line_starts, offset),
            timestamp: clock.display,
            timestamp_utc,
            message,
            component,
            thread,
            timezone_offset: clock.offset,
        },
        timestamp_millis,
        severity,
        thread_display,
        source_file,
        format: LogFormat::Ccm,
        is_fragment: false,
    })
}

fn parse_attributes(attrs: &str) -> ParsedImeAttrs<'_> {
    let bytes = attrs.as_bytes();
    let mut index = 0usize;
    let mut parsed = ParsedImeAttrs::default();

    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }

        let key_start = index;
        while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
        {
            index += 1;
        }

        if key_start == index {
            index += 1;
            continue;
        }

        if index + 1 >= bytes.len() || bytes[index] != b'=' || bytes[index + 1] != b'"' {
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            continue;
        }

        let key = &attrs[key_start..index];
        index += 2;

        let value_start = index;
        while index < bytes.len() && bytes[index] != b'"' {
            index += 1;
        }

        if index >= bytes.len() {
            break;
        }

        let value = &attrs[value_start..index];
        match_attribute(&mut parsed, key, value);
        index += 1;
    }

    parsed
}

#[derive(Default)]
struct ImeClock {
    wall: Option<jiff::civil::DateTime>,
    display: Option<String>,
    offset: Option<i32>,
}

fn parse_timestamp_fields(date: Option<&str>, time: Option<&str>) -> ImeClock {
    let Some((month, day, year)) = date.and_then(parse_date) else {
        return ImeClock::default();
    };
    let Some((hour, minute, second, fraction, offset)) = time.and_then(parse_time) else {
        return ImeClock::default();
    };
    let Some(millis) = truncate_fraction_to_millis(fraction) else {
        return ImeClock::default();
    };
    // Rotated-record identity uses the source clock, including sub-millisecond digits.
    let remainder = fraction.get(3..).unwrap_or_default().trim_end_matches('0');
    let wall = crate::parser::civil_date(year, month, day)
        .and_then(|date| crate::parser::civil_time(date, hour, minute, second, millis));
    ImeClock {
        wall,
        display: Some(format!(
            "{month:02}-{day:02}-{year:04} {hour:02}:{minute:02}:{second:02}.{millis:03}{remainder}"
        )),
        offset,
    }
}

fn parse_fallback_timestamp_utc(value: &str) -> Option<String> {
    let parsing_text = crate::timestamp::truncate_fraction_to_nanoseconds(value);
    let naive =
        jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S%.f", parsing_text.as_ref()).ok()?;
    let millis = crate::parser::local_wall_clock_millis(naive)?;
    let instant = jiff::Timestamp::from_millisecond(millis).ok()?;
    if crate::parser::has_leap_second(value) {
        return Some(format!(
            "{}60.{:03}Z",
            instant.strftime("%Y-%m-%dT%H:%M:"),
            naive.millisecond()
        ));
    }
    Some(format!("{instant:.3}"))
}

fn parse_date(date: &str) -> Option<(u32, u32, i32)> {
    let (month, remainder) = date.split_once('-')?;
    let (day, year) = remainder.split_once('-')?;
    Some((
        parse_ascii_u32(month)?,
        parse_ascii_u32(day)?,
        parse_ascii_i32(year)?,
    ))
}

fn parse_time(time: &str) -> Option<(u32, u32, u32, &str, Option<i32>)> {
    let timezone_start = find_timezone_start(time);
    let (time_value, timezone_value) = match timezone_start {
        Some(index) => (&time[..index], Some(&time[index..])),
        None => (time, None),
    };
    let (hour, remainder) = time_value.split_once(':')?;
    let (minute, second_and_fraction) = remainder.split_once(':')?;
    let (second, fraction) = second_and_fraction
        .split_once('.')
        .map_or((second_and_fraction, ""), |(seconds, fraction)| {
            (seconds, fraction)
        });
    Some((
        parse_ascii_u32(hour)?,
        parse_ascii_u32(minute)?,
        parse_ascii_u32(second)?,
        fraction,
        match timezone_value {
            Some(value) => Some(parse_timezone_offset(value)?),
            None => None,
        },
    ))
}

fn parse_timezone_offset(value: &str) -> Option<i32> {
    if value.eq_ignore_ascii_case("z") {
        return Some(0);
    }

    if value.contains(':') {
        let sign = if value.starts_with('-') { -1 } else { 1 };
        let trimmed = value.trim_start_matches(['+', '-']);
        let (hours, minutes) = trimmed.split_once(':')?;
        let hours = parse_ascii_i32(hours)?;
        let minutes = parse_ascii_i32(minutes)?;
        if !(0..24).contains(&hours) || !(0..60).contains(&minutes) {
            return None;
        }
        return Some(sign * (hours * 60 + minutes));
    }

    parse_ascii_i32(value)
}

fn match_attribute<'a>(parsed: &mut ParsedImeAttrs<'a>, key: &str, value: &'a str) {
    if key.eq_ignore_ascii_case("component") {
        parsed.component = Some(value);
    } else if key.eq_ignore_ascii_case("file") {
        parsed.source_file = Some(value);
    } else if key.eq_ignore_ascii_case("thread") {
        parsed.thread = parse_ascii_u32(value);
    } else if key.eq_ignore_ascii_case("type") {
        parsed.type_value = parse_ascii_u32(value);
    } else if key.eq_ignore_ascii_case("date") {
        parsed.date = Some(value);
    } else if key.eq_ignore_ascii_case("time") {
        parsed.time = Some(value);
    }
}

fn find_timezone_start(time: &str) -> Option<usize> {
    let bytes = time.as_bytes();
    for (index, value) in bytes.iter().enumerate().skip(1) {
        if matches!(*value, b'+' | b'-') {
            return Some(index);
        }
    }

    None
}

fn truncate_fraction_to_millis(value: &str) -> Option<u32> {
    let mut millis = 0u32;
    let mut digits = 0u8;

    for byte in value.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }

        if digits < 3 {
            millis = (millis * 10) + u32::from(byte - b'0');
            digits += 1;
        }
    }

    while digits < 3 {
        millis *= 10;
        digits += 1;
    }

    Some(millis)
}

fn parse_ascii_u32(value: &str) -> Option<u32> {
    if value.is_empty() {
        return None;
    }

    let mut parsed = 0u32;
    for byte in value.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }

        parsed = parsed
            .checked_mul(10)?
            .checked_add(u32::from(byte - b'0'))?;
    }

    Some(parsed)
}

fn parse_ascii_i32(value: &str) -> Option<i32> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    let (sign, digits) = match bytes[0] {
        b'+' => (1i32, &value[1..]),
        b'-' => (-1i32, &value[1..]),
        _ => (1i32, value),
    };

    let parsed = parse_ascii_u32(digits)? as i32;
    parsed.checked_mul(sign)
}

fn build_line_starts(content: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (index, byte) in content.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

fn line_number_for_offset(line_starts: &[usize], offset: usize) -> u32 {
    match line_starts.binary_search(&offset) {
        Ok(index) => (index + 1) as u32,
        Err(index) => index as u32,
    }
}

fn push_unmatched_segment(
    segment: &str,
    base_offset: usize,
    line_starts: &[usize],
    entries: &mut Vec<ParsedImeRecord>,
    parse_errors: &mut u32,
    max_entries: usize,
) {
    let mut local_offset = 0usize;

    for piece in segment.split_inclusive('\n') {
        if entries.len() >= max_entries {
            return;
        }
        let line = piece.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            local_offset += piece.len();
            continue;
        }
        let mut chunk_offset = 0;
        while chunk_offset < line.len() {
            if entries.len() >= max_entries {
                return;
            }
            let chunk_end =
                chunk_offset + bounded_prefix(&line[chunk_offset..], MAX_IME_RECORD_BYTES);
            let chunk = &line[chunk_offset..chunk_end];
            entries.push(ParsedImeRecord {
                line: ImeLine {
                    line_number: line_number_for_offset(line_starts, base_offset + local_offset),
                    timestamp: None,
                    timestamp_utc: None,
                    message: chunk.to_string(),
                    component: None,
                    thread: None,
                    timezone_offset: None,
                },
                timestamp_millis: None,
                severity: Severity::Info,
                thread_display: None,
                source_file: None,
                format: LogFormat::Plain,
                is_fragment: true,
            });
            *parse_errors += 1;
            chunk_offset = chunk_end;
        }
        local_offset += piece.len();
    }
}

fn parse_fallback_lines(content: &str, max_entries: usize) -> ParsedImeChunk {
    let mut entries = Vec::new();

    for (index, line) in content.lines().enumerate() {
        if entries.len() >= max_entries {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() && line.len() < MAX_IME_RECORD_BYTES {
            continue;
        }

        if line.len() >= MAX_IME_RECORD_BYTES {
            let mut errors = 0;
            push_unmatched_segment(line, 0, &[0], &mut entries, &mut errors, max_entries);
            // All bounded fragments still belong to this physical source line.
            for entry in entries.iter_mut().rev().take(errors as usize) {
                entry.line.line_number = (index + 1) as u32;
            }
        } else if let Some(caps) = simple_ts_re().captures(trimmed) {
            let timestamp = caps.name("ts").map(|value| value.as_str().to_string());
            let timestamp_utc = timestamp.as_deref().and_then(parse_fallback_timestamp_utc);
            let timestamp_millis = timestamp_utc
                .as_deref()
                .and_then(|utc| crate::timestamp::rfc3339_millis(utc).ok());
            let message = caps
                .name("msg")
                .map(|value| value.as_str().to_string())
                .unwrap_or_default();
            entries.push(ParsedImeRecord {
                line: ImeLine {
                    line_number: (index + 1) as u32,
                    timestamp,
                    timestamp_utc,
                    message: message.clone(),
                    component: None,
                    thread: None,
                    timezone_offset: None,
                },
                timestamp_millis,
                severity: detect_severity_from_text(&message),
                thread_display: None,
                source_file: None,
                format: LogFormat::Plain,
                is_fragment: false,
            });
        } else {
            entries.push(ParsedImeRecord {
                line: ImeLine {
                    line_number: (index + 1) as u32,
                    timestamp: None,
                    timestamp_utc: None,
                    message: line.to_string(),
                    component: None,
                    thread: None,
                    timezone_offset: None,
                },
                timestamp_millis: None,
                severity: Severity::Info,
                thread_display: None,
                source_file: None,
                format: LogFormat::Plain,
                is_fragment: true,
            });
        }
    }

    ParsedImeChunk {
        parse_errors: entries.iter().filter(|entry| entry.is_fragment).count() as u32,
        entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fragment tests retain the opening/closing frame and orphan suffix shapes
    // observed in a local IME capture. Payload, metadata, identifiers and dates
    // are replaced with synthetic values; no captured source text is embedded.

    #[test]
    fn diagnostic_marker_is_serialized_without_changing_the_public_entry_kind() {
        let (fragments, _) = parse_ime_entries("unframed text", "AgentExecutor.log");
        let json = serde_json::to_value(&fragments[0]).unwrap();
        assert_eq!(json["tags"], serde_json::json!([UNPARSED_IME_TAG]));
        assert!(json.get("entryKind").is_none());
        let text = format!("<![LOG[{UNPARSED_IME_TAG}]LOG]!><component=\"Synthetic\" type=\"1\">");
        let (complete, errors) = parse_ime_entries(&text, "AgentExecutor.log");
        assert_eq!(errors, 0);
        assert_eq!(complete[0].tags, None);
    }

    #[test]
    fn timestamped_fallback_and_complete_subsystem_records_keep_their_semantics() {
        let (entries, errors) = parse_ime_entries(
            "2026-10-11 12:00:00 error: expected token <![LOG[\nordinary text",
            "AgentExecutor.log",
        );
        assert_eq!(errors, 1);
        assert_eq!(entries[0].entry_kind, None);
        assert_eq!(
            entries[0].timestamp_display.as_deref(),
            Some("2026-10-11 12:00:00")
        );
        assert_eq!(entries[0].severity, Severity::Error);
        assert_eq!(entries[0].message, "error: expected token <![LOG[");
        assert_eq!(
            entries[1].tags.as_deref(),
            Some(&[UNPARSED_IME_TAG.to_string()][..])
        );
        let (entries, errors) = parse_ime_entries(
            "<![LOG[[PowerShell] completed]LOG]!><component=\"Synthetic\" type=\"1\" file=\"\">",
            "AgentExecutor.log",
        );
        assert_eq!(errors, 0);
        assert_eq!(entries[0].source_file.as_deref(), Some("PowerShell"));
        assert_eq!(entries[0].entry_kind, None);
    }

    #[test]
    fn fragments_do_not_join_duplicate_suffixes_or_split_multiline_records() {
        let record = "<![LOG[first\r\nsecond]LOG]!><time=\"12:00:00.000+000\" date=\"10-11-2026\" component=\"Synthetic\" type=\"1\" thread=\"2\" file=\"\">";
        let suffix = "component=\"Synthetic\" type=\"3\" thread=\"2\" file=\"\">";
        let content = format!("{record}\r\n{suffix}\r\n{suffix}\r\n{record}");
        let (entries, errors) = parse_ime_entries(&content, "AgentExecutor.log");
        assert_eq!(errors, 2);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].message, "first\r\nsecond");
        assert_eq!(entries[3].message, entries[0].message);
        for (entry, line) in entries[1..3].iter().zip([3, 4]) {
            assert_eq!(entry.message, suffix);
            assert_eq!(entry.line_number, line);
            assert_eq!(
                entry.tags.as_deref(),
                Some(&[UNPARSED_IME_TAG.to_string()][..])
            );
            assert_eq!(entry.component, None);
            assert_eq!(entry.thread, None);
            assert_eq!(entry.severity, Severity::Info);
        }
        assert_eq!(entries[0].entry_kind, None);
        assert_eq!(entries[3].entry_kind, None);
    }

    #[test]
    fn unframed_ime_text_is_explicit_and_preserves_evidence() {
        let raw = "  [PowerShell] failure suffix]LOG]!><time=\"12:00:00\" component=\"AgentExecutor\" type=\"3\">  ";
        let (entries, errors) = parse_ime_entries(raw, "AgentExecutor.log");
        assert_eq!(errors, 1);
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(
            entry.tags.as_deref(),
            Some(&[UNPARSED_IME_TAG.to_string()][..])
        );
        assert_eq!(entry.message, raw);
        assert_eq!(entry.line_number, 1);
        assert_eq!(entry.component, None);
        assert_eq!(entry.timestamp_display, None);
        assert_eq!(entry.thread, None);
        assert_eq!(entry.source_file, None);
        assert_eq!(entry.severity, Severity::Info);
    }

    #[test]
    fn interrupted_attributes_do_not_consume_the_following_record() {
        // Sanitized from local AgentExecutor.log: a complete record appears
        // inside an unfinished attribute block in the raw source bytes.
        for partial in [
            r#"<![LOG[Interrupted]LOG]!><time="23:42:01.2534753" date="4-7-2026" component="#,
            r#"<![LOG[Interrupted]LOG]!><time="23:45:24.3531572" date="4-7-2026" component="AgentExecutor" cont"#,
        ] {
            let intact = r#"<![LOG[Recovered]LOG]!><time="23:42:01.2570860" date="4-7-2026" component="AgentExecutor" context="" type="1" thread="7" file="">"#;
            let content = format!("{partial}{intact}\n");
            let (entries, errors) = parse_ime_entries(&content, "AgentExecutor.log");
            assert_eq!(entries.len(), 2);
            assert_eq!(errors, 1);
            assert_eq!(entries[0].format, LogFormat::Plain);
            assert_eq!(entries[0].message, partial);
            assert_eq!(entries[0].timestamp, None);
            assert_eq!(entries[1].message, "Recovered");
            assert_eq!(entries[1].component.as_deref(), Some("AgentExecutor"));
            assert_eq!(entries[1].thread, Some(7));
            assert_eq!(entries[1].line_number, 1);
            assert_eq!(
                entries[1].timestamp_display.as_deref(),
                Some("04-07-2026 23:42:01.257")
            );
        }
    }

    #[test]
    fn oversized_complete_record_remains_bounded_raw_evidence() {
        let giant = format!(
            "<![LOG[{}]LOG]!><time=\"23:42:01.253\" date=\"4-7-2026\" component=\"AgentExecutor\">",
            "界".repeat(MAX_IME_RECORD_BYTES)
        );
        let intact = r#"<![LOG[Recovered]LOG]!><time="23:42:01.257" date="4-7-2026" component="AgentExecutor">"#;
        let content = format!("{giant}{intact}\n");
        let (entries, errors) = parse_ime_entries(&content, "AgentExecutor.log");
        assert_eq!(errors as usize, entries.len() - 1);
        assert_eq!(entries.last().unwrap().message, "Recovered");
        let raw: String = entries[..entries.len() - 1]
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(raw, giant);
        assert!(entries[..entries.len() - 1]
            .iter()
            .all(|entry| entry.message.len() <= MAX_IME_RECORD_BYTES && entry.tags.is_some()));
    }

    #[test]
    fn pending_bound_also_flushes_unmatched_prefix_before_incomplete_opener() {
        let prefix = "x".repeat(MAX_IME_RECORD_BYTES * 2);
        let suffix = "<![LOG[unfinished";
        let text = format!("{prefix}{suffix}");
        let cutoff = complete_ime_prefix_len(&text);
        assert!(text.len() - cutoff <= MAX_IME_RECORD_BYTES);
        assert_eq!(&text[cutoff..], suffix);
        let (published, _) = parse_ime_entries(&text[..cutoff], "AgentExecutor.log");
        let raw: String = published
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(raw, prefix);
        assert_eq!(format!("{raw}{}", &text[cutoff..]), text);
    }

    #[test]
    fn bounded_raw_chunks_preserve_whitespace_payloads_and_utf8() {
        for payload in [
            " ".repeat(MAX_IME_RECORD_BYTES * 2),
            "界".repeat(MAX_IME_RECORD_BYTES),
        ] {
            let text = format!("<![LOG[{payload}");
            let (entries, errors) = parse_ime_entries(&text, "AgentExecutor.log");
            assert_eq!(errors as usize, entries.len());
            assert!(entries
                .iter()
                .all(|entry| entry.message.len() <= MAX_IME_RECORD_BYTES));
            assert_eq!(
                entries
                    .iter()
                    .map(|entry| entry.message.as_str())
                    .collect::<String>(),
                text
            );
            let cutoff = complete_ime_prefix_len(&text);
            assert!(text.len() - cutoff < MAX_IME_RECORD_BYTES);
        }
    }

    #[test]
    fn unterminated_quoted_attribute_recovers_the_following_record() {
        let partial = r#"<![LOG[Interrupted]LOG]!><time="23:42:01.2534753" date="4-7-2026" component="unfinished"#;
        let intact = r#"<![LOG[Recovered]LOG]!><time="23:42:01.2570860" date="4-7-2026" component="AgentExecutor" context="literal <![LOG[example]LOG]!><> tail" type="1" thread="7" file="">"#;
        let content = format!("{partial}{intact}\n");
        let (entries, errors) = parse_ime_entries(&content, "AgentExecutor.log");
        assert_eq!(errors, 1);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].message, partial);
        assert_eq!(entries[0].format, LogFormat::Plain);
        assert_eq!(entries[1].message, "Recovered");
        assert_eq!(entries[1].component.as_deref(), Some("AgentExecutor"));
        assert_eq!(entries[1].thread, Some(7));
        assert_eq!(complete_ime_prefix_len(&content), content.len());
    }

    #[test]
    fn quoted_delimiters_and_message_openers_remain_literal() {
        let content = r#"<![LOG[Literal <![LOG[ in message]LOG]!><time="23:42:01.2570860" date="4-7-2026" component="AgentExecutor" context="a > b <![LOG[ literal <![LOG[example]LOG]!><> tail" type="1" thread="7" file="source>name">"#;
        let (entries, errors) = parse_ime_entries(content, "AgentExecutor.log");
        assert_eq!(errors, 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].message, "Literal <![LOG[ in message");
        assert_eq!(entries[0].thread, Some(7));
        assert_eq!(entries[0].source_file.as_deref(), Some("source>name"));
        assert_eq!(complete_ime_prefix_len(content), content.len());
    }

    #[test]
    fn recovered_record_counts_toward_the_bounded_parse_limit() {
        let content = concat!(
            "<![LOG[Interrupted]LOG]!><time=\"23:42:01.2534753\" date=\"4-7-2026\" component=",
            "<![LOG[Recovered]LOG]!><time=\"23:42:01.2570860\" date=\"4-7-2026\" component=\"AgentExecutor\" context=\"\" type=\"1\" thread=\"7\" file=\"\">\n"
        );
        let (entries, truncated) = parse_ime_content_bounded(content, 1);
        assert_eq!(entries.len(), 1);
        assert!(truncated);
        assert_eq!(entries[0].component, None);
        let (entries, truncated) = parse_ime_content_bounded(content, 2);
        assert_eq!(entries.len(), 2);
        assert!(!truncated);
        assert_eq!(entries[1].message, "Recovered");
    }

    #[test]
    fn test_parse_ime_content_preserves_logical_record_start_lines() {
        let content = concat!(
            "<![LOG[First record]LOG]!><time=\"11:16:37.3093207\" date=\"3-12-2026\" component=\"HealthScripts\" context=\"\" type=\"1\" thread=\"50\" file=\"\">\n",
            "<![LOG[Second line one\n",
            "Second line two]LOG]!><time=\"11:16:42.3322734\" date=\"3-12-2026\" component=\"HealthScripts\" context=\"\" type=\"3\" thread=\"50\" file=\"\">\n",
            "<![LOG[Third record]LOG]!><time=\"11:16:43.0000000\" date=\"3-12-2026\" component=\"HealthScripts\" context=\"\" type=\"1\" thread=\"50\" file=\"\">"
        );

        let lines = parse_ime_content(content);
        let expected_utc = parse_fallback_timestamp_utc("2026-03-12 11:16:37.309");

        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].line_number, 1);
        assert_eq!(lines[1].line_number, 2);
        assert_eq!(lines[2].line_number, 4);
        assert_eq!(lines[1].message, "Second line one\nSecond line two");
        assert_eq!(lines[0].timestamp_utc, expected_utc);
    }

    #[test]
    fn bounded_parsing_stops_at_the_limit_and_reports_the_remainder() {
        let record = |index: usize| {
            format!(
                "<![LOG[Record {index}]LOG]!><time=\"11:16:37.000\" date=\"3-12-2026\" \
                 component=\"Win32App\" context=\"\" type=\"1\" thread=\"50\" file=\"\">\n"
            )
        };
        let content: String = (1..=5).map(record).collect();

        let (bounded, truncated) = parse_ime_content_bounded(&content, 3);
        assert_eq!(bounded.len(), 3);
        assert!(
            truncated,
            "records past the bound existed and were not read"
        );

        let (all, truncated) = parse_ime_content_bounded(&content, 5);
        assert_eq!(all.len(), 5);
        assert!(
            !truncated,
            "an exactly-at-the-limit artifact is not truncated"
        );

        // The bounded prefix is the same records the unbounded parse yields.
        let unbounded = parse_ime_content(&content);
        for (bounded_line, unbounded_line) in bounded.iter().zip(&unbounded) {
            assert_eq!(bounded_line.message, unbounded_line.message);
            assert_eq!(bounded_line.line_number, unbounded_line.line_number);
        }
    }

    #[test]
    fn bounded_parsing_bounds_the_fallback_and_fragment_paths_too() {
        // No CCM record frames here, so the fallback line parser runs; it must
        // honor the same bound.
        let fallback: String = (1..=4)
            .map(|index| format!("2026-03-12 11:16:37.000 plain line {index}\n"))
            .collect();
        let (lines, truncated) = parse_ime_content_bounded(&fallback, 2);
        assert_eq!(lines.len(), 2);
        assert!(truncated);

        // A single huge unmatched segment between records must stop pushing
        // fragments once the bound is reached.
        let mut mixed = String::from(
            "<![LOG[framed]LOG]!><time=\"11:16:37.000\" date=\"3-12-2026\" \
             component=\"Win32App\" context=\"\" type=\"1\" thread=\"50\" file=\"\">\n",
        );
        for index in 0..10 {
            mixed.push_str(&format!("orphan tail {index}\n"));
        }
        let (lines, truncated) = parse_ime_content_bounded(&mixed, 4);
        assert_eq!(lines.len(), 4);
        assert!(truncated);
    }

    #[test]
    fn test_parse_ime_entries_preserves_truncated_tail_as_plain_text() {
        let content = concat!(
            "<![LOG[Client Health evaluation starts.]LOG]!><time=\"23:00:10.6893636\" date=\"11-12-2025\" component=\"ClientHealth\" context=\"\" type=\"1\" thread=\"1\" file=\"\">\n",
            "\n",
            "<![LOG[OnStart, public cloud env.]LOG]!><time=\"23:00:11.4573058\" date=\"11-12-2025\" component=\"ClientHealth\" context=\"\" type=\"1\" thread=\"1\" file=\"\">\n",
            "<![LOG[Set MdmDeviceCertificate : 3788C1E384FDCB3F173A3222CB4191883A94224E]LOG]!><time=\"23:00"
        );

        let (entries, parse_errors) = parse_ime_entries(content, "ClientHealth.log");

        assert_eq!(parse_errors, 1);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].line_number, 1);
        assert_eq!(entries[1].line_number, 3);
        assert_eq!(entries[2].line_number, 4);
        assert_eq!(entries[2].format, LogFormat::Plain);
        assert!(entries[2].message.contains("Set MdmDeviceCertificate"));
    }

    #[test]
    fn test_parse_ime_entries_parses_attributes_without_regex_map_overhead() {
        let content = "<![LOG[Case-insensitive attribute parse]LOG]!><THREAD=\"50\" TYPE=\"3\" context=\"\" COMPONENT=\"HealthScripts\" DATE=\"3-12-2026\" TIME=\"11:16:42.3322734\" FILE=\"script.ps1\">";

        let (entries, parse_errors) = parse_ime_entries(content, "HealthScripts.log");

        assert_eq!(parse_errors, 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].component.as_deref(), Some("HealthScripts"));
        assert_eq!(entries[0].thread, Some(50));
        assert_eq!(entries[0].source_file.as_deref(), Some("script.ps1"));
        assert_eq!(entries[0].severity, Severity::Error);
        assert_eq!(
            entries[0].timestamp_display.as_deref(),
            Some("03-12-2026 11:16:42.332")
        );
    }

    #[test]
    fn test_parse_ime_content_normalizes_timezone_offset_to_utc() {
        let content = "<![LOG[Timezone aware]LOG]!><time=\"08:06:34.590-060\" date=\"09-02-2016\" component=\"ContentTransferManager\" context=\"\" type=\"1\" thread=\"3692\" file=\"datatransfer.cpp\">";

        let lines = parse_ime_content(content);

        assert_eq!(lines.len(), 1);
        assert_eq!(
            lines[0].timestamp_utc.as_deref(),
            Some("2016-09-02T09:06:34.590Z")
        );
    }

    #[test]
    fn extreme_source_offset_uses_utc() {
        let content = r#"<![LOG[EMS Agent Started]LOG]!><time="10:00:00.000+99999" date="1-1-2024" component="IntuneManagementExtension" context="" type="1" thread="1" file="">"#;
        let lines = parse_ime_content(content);
        assert_eq!(
            lines[0].timestamp_utc.as_deref(),
            Some("2024-01-01T10:00:00.000Z")
        );
    }

    #[test]
    fn dated_ime_records_share_the_wall_clock_epoch() {
        for (month, day, hour, minute) in [
            (1, 15, 12, 34),
            (7, 15, 12, 34),
            (3, 29, 1, 30),
            (3, 29, 1, 45),
            (10, 25, 1, 30),
        ] {
            let record = format!(
                r#"<![LOG[EMS Agent Started]LOG]!><time="{hour:02}:{minute:02}:00.123" date="{month}-{day}-2026" component="IntuneManagementExtension" context="" type="1" thread="1" file="">"#
            );
            let wall = crate::parser::civil_time(
                crate::parser::civil_date(2026, month, day).unwrap(),
                hour,
                minute,
                0,
                123,
            )
            .unwrap();
            let epoch = crate::parser::local_wall_clock_millis(wall);
            let utc =
                epoch.map(|ms| format!("{:.3}", jiff::Timestamp::from_millisecond(ms).unwrap()));
            let (entries, errors) = parse_ime_entries(&record, "IntuneManagementExtension.log");
            let lines = parse_ime_content(&record);
            assert_eq!(errors, 0);
            assert_eq!(entries[0].timestamp, epoch);
            assert_eq!(lines[0].timestamp_utc, utc);
            assert_eq!(entries[0].timezone_offset, None);
            assert_eq!(lines[0].timezone_offset, None);
        }
    }
}
