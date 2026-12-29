use std::fs;
use std::io::BufReader;
use std::path::Path;

use cmtraceopen_parser::timestamp::EvidenceTimestamp;
use jiff::{
    civil::{Date, Time},
    tz::Offset,
    SignedDuration, Timestamp,
};
use regex::Regex;

use crate::error::AppError;
use crate::jamf::models::{
    JamfPolicyEvent, JamfPolicyLogResult, JamfPolicyResult, JamfPolicyTrigger,
};
use crate::jamf::time::local_naive_to_utc;

// Line shape (verified from real JAMF Pro 11 host):
//   Wed Apr 29 13:23:04 MAC-EXAMPLE0001 jamf[92532]: Executing Policy Google Chrome Installer
//
// Captures: month, day, time(HH:MM:SS), pid, message.
// The year is not present; we infer it from the file's modified time and
// fix Dec→Jan rollover after parsing.
fn line_regex() -> &'static Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?P<dow>\w{3})\s+(?P<mon>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+jamf\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$",
        )
        .expect("static regex must compile")
    })
}

pub fn parse_policy_log_impl(path: &Path) -> Result<JamfPolicyLogResult, AppError> {
    let file = fs::File::open(path).map_err(AppError::Io)?;
    let reference_year = reference_year_for(path);

    let mut reader = BufReader::new(file);
    let mut events: Vec<JamfPolicyEvent> = Vec::new();
    let mut pids: Vec<u32> = Vec::new();
    let mut total_lines = 0usize;
    let mut unparsed = 0usize;

    crate::jamf::text::for_each_line(&mut reader, |offset, line| {
        total_lines += 1;
        match parse_line(line, offset, reference_year) {
            Some((ev, pid)) => {
                events.push(ev);
                pids.push(pid);
            }
            None => unparsed += 1,
        }
    })?;

    fix_year_wrap(&mut events);
    // After the year fix, so durations are computed from final timestamps.
    compute_durations(&mut events, &pids);

    Ok(JamfPolicyLogResult {
        events,
        total_lines,
        unparsed_lines: unparsed,
        source_path: path.to_string_lossy().into_owned(),
    })
}

fn reference_year_for(path: &Path) -> i16 {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| Timestamp::from_second(d.as_secs().try_into().ok()?).ok())
        .unwrap_or_else(Timestamp::now)
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .year()
}

/// Returns the event plus the emitting `jamf` PID, which is not part of the
/// wire type but identifies the invocation an event belongs to.
fn parse_line(line: &str, offset: u64, year: i16) -> Option<(JamfPolicyEvent, u32)> {
    let caps = line_regex().captures(line)?;
    let mon = month_to_num(caps.name("mon")?.as_str())?;
    let day: i8 = caps.name("day")?.as_str().parse().ok()?;
    let clock = caps.name("time")?.as_str();
    let time = Time::strptime("%H:%M:%S", clock).ok()?;
    let date = Date::new(year, mon, day).ok()?;
    let dt = date.to_datetime(time);
    let ts = EvidenceTimestamp::new(
        local_naive_to_utc(dt)?,
        cmtraceopen_parser::timestamp::clock_has_leap_second(clock),
    )?;
    let pid: u32 = caps.name("pid")?.as_str().parse().ok()?;

    let msg = caps.name("msg")?.as_str();
    let (trigger, policy_id, policy_name, result) = classify(msg);

    Some((
        JamfPolicyEvent {
            timestamp: ts,
            trigger,
            policy_id,
            policy_name,
            result,
            duration_ms: None,
            raw_line_offset: offset,
            raw_line: line.to_string(),
        },
        pid,
    ))
}

/// Fills in `duration_ms` for each `Executing Policy` event.
///
/// jamf.log has no policy-completion marker, but each `jamf` invocation runs
/// under one PID and a check-in may execute several policies in sequence. So a
/// policy's elapsed time is measured from its `Executing Policy` line to the
/// next policy started by the same PID, or — for the last one — to that
/// invocation's final line.
///
/// This is the invocation's own elapsed time, not a figure JAMF reports: work
/// that trails the final policy (inventory submission, launchd cleanup) lands in
/// that policy's total. It is an upper bound, which is the useful direction for
/// "what is making check-ins slow".
fn compute_durations(events: &mut [JamfPolicyEvent], pids: &[u32]) {
    debug_assert_eq!(events.len(), pids.len());

    // Computed up front so the scan can borrow `events` immutably.
    let mut durations: Vec<Option<u64>> = vec![None; events.len()];

    for (i, (event, pid)) in events.iter().zip(pids).enumerate() {
        if !is_policy_execution(event) {
            continue;
        }
        let start = event.timestamp;

        let mut end = None;
        for (later, later_pid) in events.iter().zip(pids).skip(i + 1) {
            if later_pid != pid {
                // Another invocation's line: syslog interleaves concurrent jamf
                // processes, so this does not end the run.
                continue;
            }
            // PIDs are recycled. Without a bound, a policy could be paired with
            // an unrelated invocation weeks later and report a duration of days.
            if later.timestamp.duration_since(start) > MAX_INVOCATION {
                break;
            }
            end = Some(later.timestamp);
            if is_policy_execution(later) {
                // The next policy in this run bounds the current one.
                break;
            }
        }

        durations[i] = end.and_then(|e| e.duration_since(start).as_millis().try_into().ok());
    }

    for (event, duration) in events.iter_mut().zip(durations) {
        event.duration_ms = duration;
    }
}

/// Longest span attributed to one `jamf` invocation. Policies do legitimately
/// run for a long time — an hour-plus inventory run appears in real logs — but
/// beyond this a shared PID is far likelier to be a recycled one than a single
/// process still working.
const MAX_INVOCATION: SignedDuration = SignedDuration::from_hours(12);

fn is_policy_execution(event: &JamfPolicyEvent) -> bool {
    matches!(&event.trigger, JamfPolicyTrigger::Other(kind) if kind == "execute")
}

fn month_to_num(s: &str) -> Option<i8> {
    Some(match s {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn classify(
    msg: &str,
) -> (
    JamfPolicyTrigger,
    Option<String>,
    Option<String>,
    JamfPolicyResult,
) {
    if let Some(t) = check_in_trigger(msg) {
        return (t, None, None, JamfPolicyResult::Unknown);
    }
    if let Some(rest) = msg.strip_prefix("Checking for policy ID ") {
        // rest looks like: "332..." (literal "332" followed by trailing ellipsis)
        let id = rest
            .trim_end_matches('.')
            .trim_end_matches("...")
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_string();
        if !id.is_empty() {
            return (
                JamfPolicyTrigger::PolicyId(id.clone()),
                Some(id),
                None,
                JamfPolicyResult::Unknown,
            );
        }
    }
    if let Some(name) = msg.strip_prefix("Executing Policy ") {
        return (
            JamfPolicyTrigger::Other("execute".to_string()),
            None,
            Some(name.to_string()),
            JamfPolicyResult::InProgress,
        );
    }
    // Package install lines are the record of what a policy actually delivered —
    // "Installing Zscaler-osx-4.5.2.312-installer.pkg..." followed by
    // "Successfully installed ...". Classifying them as generic info buried the
    // one line that confirms the install worked.
    if let Some(pkg) = msg.strip_prefix("Successfully installed ") {
        return (
            JamfPolicyTrigger::Other("install".to_string()),
            None,
            Some(pkg.trim_end_matches('.').to_string()),
            JamfPolicyResult::Success,
        );
    }
    if let Some(pkg) = msg.strip_prefix("Installing ") {
        return (
            JamfPolicyTrigger::Other("install".to_string()),
            None,
            Some(
                pkg.trim_end_matches("...")
                    .trim_end_matches('.')
                    .to_string(),
            ),
            JamfPolicyResult::InProgress,
        );
    }
    if let Some(rest) = msg.strip_prefix("Failed to install ") {
        return (
            JamfPolicyTrigger::Other("install".to_string()),
            None,
            None,
            JamfPolicyResult::Failure(format!("Failed to install {rest}")),
        );
    }
    if let Some(rest) = msg.strip_prefix("Error running ") {
        return (
            JamfPolicyTrigger::Other("error".to_string()),
            None,
            None,
            JamfPolicyResult::Failure(format!("Error running {rest}")),
        );
    }
    // Real logs show this when a check-in fires off the corporate network:
    // "Could not connect to the JSS. Looking for cached policies...". The
    // check-in still proceeds from cache, but a run of these is exactly what
    // "why is this Mac not getting policies" looks like, so it must not be
    // buried as generic info.
    if msg.starts_with("Could not connect to the JSS") {
        return (
            JamfPolicyTrigger::Other("connectivity".to_string()),
            None,
            None,
            JamfPolicyResult::Failure(msg.to_string()),
        );
    }
    if msg.starts_with("No patch policies were found") {
        return (
            JamfPolicyTrigger::Other("patch-check".to_string()),
            None,
            None,
            JamfPolicyResult::Success,
        );
    }
    if msg.starts_with("Checking for patches") {
        return (
            JamfPolicyTrigger::Other("patch-check".to_string()),
            None,
            None,
            JamfPolicyResult::InProgress,
        );
    }

    (
        JamfPolicyTrigger::Other("info".to_string()),
        None,
        None,
        JamfPolicyResult::Unknown,
    )
}

fn check_in_trigger(msg: &str) -> Option<JamfPolicyTrigger> {
    let prefix = "Checking for policies triggered by \"";
    let rest = msg.strip_prefix(prefix)?;
    let close = rest.find('"')?;
    let trigger_label = &rest[..close];
    Some(match trigger_label {
        "recurring check-in" => JamfPolicyTrigger::RecurringCheckIn,
        "startup" => JamfPolicyTrigger::Startup,
        "login" => JamfPolicyTrigger::Login,
        "logout" => JamfPolicyTrigger::Logout,
        "manual" | "Custom" => JamfPolicyTrigger::Manual,
        other => JamfPolicyTrigger::Event(other.to_string()),
    })
}

fn fix_year_wrap(events: &mut [JamfPolicyEvent]) {
    if events.len() < 2 {
        return;
    }
    for i in (0..events.len() - 1).rev() {
        if events[i].timestamp > events[i + 1].timestamp {
            let prior = events[i].timestamp;
            let civil = Offset::UTC.to_datetime(prior.instant());
            if let Ok(date) = Date::new(civil.year() - 1, civil.month(), civil.day()) {
                if let Some(timestamp) = Offset::UTC
                    .to_timestamp(date.to_datetime(civil.time()))
                    .ok()
                    .and_then(|timestamp| EvidenceTimestamp::new(timestamp, prior.is_leap_second()))
                {
                    events[i].timestamp = timestamp;
                }
            }
        }
    }
}

#[test]
fn keeps_leap_marker_from_the_log_clock() {
    let timestamp = parse_line("Sat Dec 31 23:59:60 TEST jamf[42]: example", 0, 2016)
        .unwrap()
        .0
        .timestamp;
    assert!(timestamp.is_leap_second());
    assert!(timestamp.to_string().ends_with(":60Z"));
}
