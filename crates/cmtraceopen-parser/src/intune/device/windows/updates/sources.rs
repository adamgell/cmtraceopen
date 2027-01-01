//! Classification of normalized inputs into typed policy and update observations.
//!
//! Every function here answers one question: *which chain does this record
//! belong to, and what does it say?* Nothing in this file reduces or concludes.
//!
//! The chain a record belongs to is decided by its **provider**, never by which
//! list a caller put it in. `Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider`
//! records are policy delivery. `Microsoft-Windows-WindowsUpdateClient` records
//! are update execution. A record from anywhere else is counted as unclassified
//! rather than being forced into one of the two.
//!
//! # Extending the event tables
//!
//! [`WU_CLIENT_EVENTS`] and [`MDM_EVENTS`] are the ids this build maps. An id
//! outside them is *not* dropped: it is counted in
//! [`super::models::UpdateInputCoverage`], so "this build does not understand
//! this event" stays distinguishable from "nothing happened". Adapter keys can
//! describe an unmapped client id when the record has no template version.
//! An explicit version must be supported for that particular event id.

use std::sync::OnceLock;

use regex::Regex;

use crate::intune::evidence::{
    IntuneErrorCode, IntuneNamedValue, IntuneObservationContext, IntuneRegistryProvenance,
    IntuneSourceKind,
};
use crate::intune::normalized::{
    NormalizedEventLevel, NormalizedSettingOutcome, NormalizedSettingReport, NormalizedWindowsEvent,
};
use crate::models::log_entry::{LogEntry, Severity};
use crate::parser::{cbs, dism, reporting_events};

use super::models::{
    PolicyObservation, PolicySignal, SupplementalLogKind, UpdateKey, UpdateObservation,
    UpdateOutcome, UpdatePhase, UpdateRegistryFact, UpdateSource, UpdateSupplementalLog,
    UpdateWorkloadOwner,
};

// ── Provider identity ───────────────────────────────────────────────────────

/// MDM policy delivery: assignment receipt, CSP application, CSP failure.
pub const MDM_DIAGNOSTICS_PROVIDER: &str =
    "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";

/// Windows Update client: scan, download, install, restart.
pub const WINDOWS_UPDATE_CLIENT_PROVIDER: &str = "Microsoft-Windows-WindowsUpdateClient";

// ── Documented named-data keys ──────────────────────────────────────────────
//
// These are the `EventData` element names the Windows Update client emits, plus
// a small set of keys a native adapter may supply when it decoded something this
// build's tables do not cover. Reading them out of `named_data` rather than
// widening `NormalizedWindowsEvent` is the extension path documented in
// `crate::intune::normalized`.

/// Update GUID, as `Microsoft-Windows-WindowsUpdateClient` names it.
///
/// Microsoft's own note applies: this is the UpdateId, and it is routinely
/// confused with the revision id in log text. It is kept separate from
/// [`NAMED_UPDATE_REVISION`] for that reason.
pub const NAMED_UPDATE_GUID: &str = "updateGuid";
/// Update revision number, as the update client names it.
pub const NAMED_UPDATE_REVISION: &str = "updateRevisionNumber";
/// Human-readable update title, as the update client names it.
pub const NAMED_UPDATE_TITLE: &str = "updateTitle";
/// Failure code, as the update client names it (`win:HexInt32`).
pub const NAMED_ERROR_CODE: &str = "errorCode";
/// Update service GUID, as the update client names it. This is the single most
/// load-bearing field in the leaf: it is what the client *actually scanned*.
///
/// Among the mapped templates, only version 1 of events 19, 20, 25 and 26
/// carries this field. Its absence is normal.
pub const NAMED_SERVICE_GUID: &str = "serviceGuid";
/// Number of updates a successful detection found, as event 26 names it.
pub const NAMED_UPDATE_COUNT: &str = "updateCount";
/// KB identifiers, when the adapter extracted them.
pub const NAMED_KB_ARTICLE_IDS: &str = "kbArticleIds";

/// Adapter-supplied phase, used only for event ids this build does not map.
pub const NAMED_ADAPTER_PHASE: &str = "cmtraceUpdatePhase";
/// Adapter-supplied outcome, used only for event ids this build does not map.
pub const NAMED_ADAPTER_OUTCOME: &str = "cmtraceUpdateOutcome";
/// Adapter-supplied deferral reason, e.g. an active-hours or deadline hold.
pub const NAMED_DEFERRAL_REASON: &str = "cmtraceDeferralReason";
/// Set by an adapter when a CSP rejected a value the build does not support.
/// The normalized setting-report contract has no `Unsupported` outcome, and
/// inventing one here would fork a shared type for a single leaf.
pub const NAMED_UNSUPPORTED_VALUE: &str = "cmtraceUnsupportedValue";
/// Policy id that won a CSP conflict, when the source reported one.
pub const NAMED_WINNING_POLICY_ID: &str = "cmtraceWinningPolicyId";
/// CSP node URI carried on an MDM event.
pub const NAMED_NODE_URI: &str = "cmtraceNodeUri";

// ── Well-known update service ids ───────────────────────────────────────────

/// `serviceGuid` values and the source each identifies.
///
/// Matched case-insensitively and with braces optional, because the same id is
/// written both ways across the event payload, the registry, and the update log.
///
/// Microsoft's caveat on this table is load-bearing and is encoded in how the
/// results are used: a service id "identifies a client abstraction, not any
/// specific service in the cloud", so `9482F4B4` does *not* prove the device
/// reached the public Windows Update endpoint rather than a WUfB-managed one.
/// That is why [`UpdateSource::WindowsUpdate`] and
/// [`UpdateSource::WindowsUpdateForBusiness`] are treated as satisfying each
/// other when an expectation is checked. Only `3DA21691` reliably means a
/// managed server (WSUS or Configuration Manager).
const UPDATE_SERVICE_IDS: [(&str, UpdateSource); 6] = [
    (
        "9482f4b4-e343-43b6-b170-9a65bc822c77",
        UpdateSource::WindowsUpdate,
    ),
    (
        "7971f918-a847-4430-9279-4a52d1efe18d",
        UpdateSource::MicrosoftUpdate,
    ),
    (
        "855e8a7c-ecb4-4ca3-b045-1dfa50104289",
        UpdateSource::MicrosoftStore,
    ),
    (
        "117cab2d-82b1-4b5a-a08c-4d62dbee7782",
        UpdateSource::MicrosoftStore,
    ),
    (
        "8b24b027-1dee-babb-9a95-3517dfb9c552",
        UpdateSource::MicrosoftStore,
    ),
    ("3da21691-e39d-4da6-8a4b-b43877bcb1b7", UpdateSource::Wsus),
];

/// An all-zero GUID identifies neither a service nor an activity.
pub(super) fn nonzero_guid_body(raw: &str) -> Option<&str> {
    guid_body(raw).filter(|id| *id != "00000000-0000-0000-0000-000000000000")
}

/// Resolve a service GUID to the source it identifies.
///
/// An unrecognized id round-trips as [`UpdateSource::Unknown`] rather than being
/// discarded: the raw id is the only thing a human has to work from when
/// Microsoft adds a service.
pub fn source_for_service_id(raw: &str) -> Option<UpdateSource> {
    let raw = raw.trim();
    let id = nonzero_guid_body(raw)?;
    UPDATE_SERVICE_IDS
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(id))
        .map(|(_, source)| source.clone())
        .or_else(|| Some(UpdateSource::Unknown(raw.to_owned())))
}

#[derive(Clone, Copy)]
pub(super) enum ServiceGuidIssue {
    Malformed,
    Conflict,
}
pub(super) fn client_service_source(
    event: &NormalizedWindowsEvent,
) -> Result<Option<UpdateSource>, ServiceGuidIssue> {
    if !matches!(
        (event.event_version, event.event_id),
        (None | Some(1), 19 | 20 | 25 | 26)
    ) {
        return Ok(None);
    }

    let mut found: Option<(&str, &str)> = None;
    let mut malformed = false;
    for raw in event
        .named_data
        .iter()
        .filter(|value| value.name.eq_ignore_ascii_case(NAMED_SERVICE_GUID))
        .map(|value| value.value.trim())
    {
        let Some(id) = nonzero_guid_body(raw) else {
            malformed = true;
            continue;
        };
        if let Some((first, chosen)) = found {
            if !first.eq_ignore_ascii_case(id) {
                return Err(ServiceGuidIssue::Conflict);
            }
            // Equivalent GUIDs retain a captured spelling independent of field order.
            found = Some((first, chosen.min(raw)));
        } else {
            found = Some((id, raw));
        }
    }
    if malformed {
        return Err(ServiceGuidIssue::Malformed);
    }
    Ok(found.and_then(|(_, raw)| source_for_service_id(raw)))
}

// ── Event tables ────────────────────────────────────────────────────────────

/// `Microsoft-Windows-WindowsUpdateClient/Operational` ids this build maps.
///
/// Taken from the provider's own ETW manifest, restricted to ids whose meaning
/// is unambiguous. An id left out of this table is counted as unmapped rather
/// than guessed at, because a wrong phase attribution here produces exactly the
/// conflation issue #365 exists to prevent. Notably absent:
///
/// * **6** — no such event exists in the manifest, despite being widely cited.
/// * **27** (`WindowsUpdateAgentStateChange`) — no template and no documented
///   meaning, so there is nothing to map it to.
/// * **23/24** (uninstall) — a different operation from the install chain.
const WU_CLIENT_EVENTS: [(u32, UpdatePhase, UpdateOutcome); 13] = [
    // Cannot reach the update service, so detection cannot proceed.
    (16, UpdatePhase::Scan, UpdateOutcome::Failed),
    // "Installation ready": the updates are downloaded and awaiting install.
    (17, UpdatePhase::Download, UpdateOutcome::Succeeded),
    (18, UpdatePhase::Download, UpdateOutcome::Succeeded),
    (19, UpdatePhase::Install, UpdateOutcome::Succeeded),
    (20, UpdatePhase::Install, UpdateOutcome::Failed),
    (21, UpdatePhase::Reboot, UpdateOutcome::Pending),
    (22, UpdatePhase::Reboot, UpdateOutcome::Pending),
    // "Failed to check for updates with error": the detect pass itself failed.
    (25, UpdatePhase::Scan, UpdateOutcome::Failed),
    // "Successfully found N updates". N is read separately; see
    // `classify_update_client_event`, where a count of zero becomes an
    // applicability statement rather than a scan statement.
    (26, UpdatePhase::Scan, UpdateOutcome::Succeeded),
    (31, UpdatePhase::Download, UpdateOutcome::Failed),
    (41, UpdatePhase::Download, UpdateOutcome::Succeeded),
    (43, UpdatePhase::Install, UpdateOutcome::Started),
    (44, UpdatePhase::Download, UpdateOutcome::Started),
];

/// What one MDM diagnostics event id says about policy delivery.
///
/// 400 and 404 are both `MDM ConfigurationManager: Command failure status`; they
/// differ only in how the command type is encoded. 813 and 814 are
/// `MDM PolicyManager: Set policy int` and `Set policy string`. The provider's
/// manifest names every symbol generically (`task_0NNN`), so this table is the
/// only place the meanings exist.
const MDM_EVENTS: [(u32, PolicySignal); 4] = [
    (400, PolicySignal::DeliveryFailed),
    (404, PolicySignal::DeliveryFailed),
    (813, PolicySignal::Applied),
    (814, PolicySignal::Applied),
];

fn wu_client_event(event_id: u32) -> Option<(UpdatePhase, UpdateOutcome)> {
    WU_CLIENT_EVENTS
        .iter()
        .find(|(id, _, _)| *id == event_id)
        .map(|(_, phase, outcome)| (*phase, *outcome))
}

fn mdm_event(event_id: u32) -> Option<PolicySignal> {
    MDM_EVENTS
        .iter()
        .find(|(id, _)| *id == event_id)
        .map(|(_, signal)| *signal)
}

// ── Registry locations ──────────────────────────────────────────────────────

/// Registry key that redirects a device to a WSUS server, and that also holds
/// the four `SetPolicyDrivenUpdateSourceFor*` scan-source values.
pub const WSUS_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
/// Registry key holding the Automatic Updates client switch, including
/// `UseWUServer`, which is what actually activates the WSUS redirection above.
pub const WSUS_AU_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
/// PolicyManager area where Intune lands the effective Update CSP values.
///
/// Microsoft is explicit that this is the *only* hive Intune writes for update
/// rings, which is what makes it the authoritative policy-delivery location.
pub const POLICY_MANAGER_UPDATE_KEY: &str =
    r"SOFTWARE\Microsoft\PolicyManager\current\device\Update";

/// Value name that points at a WSUS server.
pub const WSUS_SERVER_VALUE: &str = "WUServer";
/// Value name that turns the WSUS redirection on. Absent or `0` means the device
/// scans Windows Update, not WSUS.
pub const USE_WU_SERVER_VALUE: &str = "UseWUServer";
/// Endpoint required for a policy-driven WSUS selection. A public selection
/// needs no endpoint, and the endpoint alone does not select WSUS.
pub const UPDATE_SERVICE_URL_VALUE: &str = "UpdateServiceUrl";

/// Update-for-Business value names that select a policy-driven scan source.
///
/// Documented semantics: `0` selects Windows Update, `1` (the default) selects
/// Windows Server Update Services.
pub(super) const POLICY_DRIVEN_SOURCE_VALUES: [&str; 4] = [
    "SetPolicyDrivenUpdateSourceForQualityUpdates",
    "SetPolicyDrivenUpdateSourceForFeatureUpdates",
    "SetPolicyDrivenUpdateSourceForDriverUpdates",
    "SetPolicyDrivenUpdateSourceForOtherUpdates",
];

// ── Regexes ─────────────────────────────────────────────────────────────────

fn kb_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"(?i)\bKB\s*(\d{6,8})\b").unwrap())
}

pub(super) fn guid_body(raw: &str) -> Option<&str> {
    static CELL: OnceLock<Regex> = OnceLock::new();
    let pattern = CELL.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap()
    });
    let raw = raw.trim();
    let id = raw
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .unwrap_or(raw);
    pattern.is_match(id).then_some(id)
}

pub(super) fn valid_windows_build(value: &str) -> bool {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"^[0-9]{1,5}(?:\.[0-9]{1,5})?$").unwrap())
        .is_match(value)
}

fn hresult_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"(?i)\b0x[0-9a-f]{8}\b").unwrap())
}

fn deferral_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)\b(active hours|deadline|deferral|deferred|paused|postponed)\b").unwrap()
    })
}

fn reboot_pending_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)\b(restart required|reboot required|reboot pending|pending restart)\b")
            .unwrap()
    })
}

// ── Named-data helpers ──────────────────────────────────────────────────────

/// Case-insensitive lookup, because adapters and the raw EventData disagree on
/// casing more often than they agree.
pub fn named(values: &[IntuneNamedValue], key: &str) -> Option<String> {
    values
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(key))
        .map(|entry| entry.value.clone())
}

fn update_counts(
    values: &[IntuneNamedValue],
) -> impl Iterator<Item = Result<u64, std::num::ParseIntError>> + '_ {
    values
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case(NAMED_UPDATE_COUNT))
        .map(|field| field.value.trim().parse::<u64>())
}

/// Event 26 establishes a count only when all supplied values agree numerically.
pub(super) fn agreed_update_count(values: &[IntuneNamedValue]) -> Option<u64> {
    let mut counts = update_counts(values);
    let first = counts.next()?.ok()?;
    counts.all(|count| count == Ok(first)).then_some(first)
}

/// Different positive counts still agree that the scan found updates.
pub(super) fn all_update_counts_positive(values: &[IntuneNamedValue]) -> bool {
    let mut counts = update_counts(values).peekable();
    counts.peek().is_some() && counts.all(|count| count.is_ok_and(|n| n > 0))
}

/// Build an error code from a raw token, keeping every form it was seen in.
pub fn error_code(raw: &str) -> Option<IntuneErrorCode> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (decimal, hex) =
        if let Some(stripped) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            match u32::from_str_radix(stripped, 16) {
                Ok(value) => (Some(value as i32 as i64), Some(format!("0x{value:08X}"))),
                Err(_) => (None, None),
            }
        } else {
            match raw.parse::<i64>() {
                Ok(value) => (Some(value), Some(format!("0x{:08X}", value as i32 as u32))),
                Err(_) => (None, None),
            }
        };
    Some(IntuneErrorCode {
        raw: raw.to_owned(),
        decimal,
        hex,
    })
}

// Err means an error was reported but the fields disagree on its code.
fn named_error(values: &[IntuneNamedValue], names: &[&str]) -> Result<Option<IntuneErrorCode>, ()> {
    let mut codes = values
        .iter()
        .filter(|field| {
            names
                .iter()
                .any(|name| field.name.eq_ignore_ascii_case(name))
        })
        .filter_map(|field| error_code(&field.value));
    let Some(mut chosen) = codes.next() else {
        return Ok(None);
    };
    for other in codes {
        if chosen.raw == other.raw {
            continue;
        }
        if checked_error_hex(&chosen).ok_or(())? != checked_error_hex(&other).ok_or(())? {
            return Err(());
        }
        if other.raw < chosen.raw {
            chosen = other;
        }
    }
    Ok(Some(chosen))
}

/// A supplied hex field must independently represent a Windows error code.
pub(super) fn checked_error_hex(code: &IntuneErrorCode) -> Option<&str> {
    let hex = code.hex.as_deref()?;
    let digits = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X"))?;
    if !(1..=8).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let number = u32::from_str_radix(digits, 16).ok()?;
    if code
        .decimal
        .is_some_and(|n| n != i64::from(number) && n != i64::from(number as i32))
    {
        return None;
    }
    Some(hex)
}

/// The revision number a named value states, or nothing when it states none.
///
/// A revision is a number, so a value that is not one is not a revision: it would
/// otherwise reach the update key and the finding ids built from its label, where
/// `KB123.alpha` reads as a version that does not exist. Leading zeros are folded
/// for the same reason `normalize_guid` folds casing -- one revision written two
/// ways is one identity.
pub(super) fn parse_revision(value: &str) -> Option<u32> {
    value.trim().parse().ok()
}

fn normalize_revision(value: &str) -> Option<String> {
    parse_revision(value).map(|number| number.to_string())
}

// A malformed single field can leave a weaker key. Conflicting copies
// cannot establish which update this observation belongs to.
fn agreed_field(
    named_data: &[IntuneNamedValue],
    name: &str,
    normalize: fn(&str) -> Option<String>,
) -> Result<Option<String>, ()> {
    let mut values = named_data
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case(name));
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let normalized = normalize(&first.value);
    for other in values {
        // Repeating identical malformed revision text supplies no revision.
        if name == NAMED_UPDATE_REVISION && other.value == first.value {
            continue;
        }
        if normalized.is_none() || normalize(&other.value) != normalized {
            return Err(());
        }
    }
    Ok(normalized)
}

/// A conflicting article cannot establish a transaction. An independent
/// GUID and revision may still contradict a success for that exact update.
pub(super) fn failure_identity(failure: &UpdateObservation) -> Option<UpdateKey> {
    let named_data = &failure.named_data;
    if failure.key.is_identified() {
        if failure.key.update_id.is_some() {
            return Some(failure.key.clone());
        }
        // Without a GUID, only an explicit article and revision can block a success.
        // A nil placeholder leaves the explicit article and revision usable.
        if failure.key.revision.is_none()
            || named_data.iter().any(|field| {
                field.name.eq_ignore_ascii_case(NAMED_UPDATE_GUID)
                    && guid_body(&field.value) != Some("00000000-0000-0000-0000-000000000000")
            })
        {
            return None;
        }
        agreed_field(named_data, NAMED_KB_ARTICLE_IDS, first_kb).ok()??;
        return Some(failure.key.clone());
    }
    let (Ok(Some(update_id)), Ok(Some(revision))) = (
        agreed_field(named_data, NAMED_UPDATE_GUID, normalize_guid),
        agreed_field(named_data, NAMED_UPDATE_REVISION, normalize_revision),
    ) else {
        return None;
    };
    Some(UpdateKey {
        update_id: Some(update_id),
        kb_article: None,
        revision: Some(revision),
    })
}

/// Read the update GUID only from `updateGuid`. A message can name an
/// unrelated activity or service GUID, but can still supply a KB article.
pub fn update_key_from(named_data: &[IntuneNamedValue], text: Option<&str>) -> UpdateKey {
    let (Ok(update_id), Ok(kb_article), Ok(revision)) = (
        agreed_field(named_data, NAMED_UPDATE_GUID, normalize_guid),
        agreed_field(named_data, NAMED_KB_ARTICLE_IDS, first_kb),
        agreed_field(named_data, NAMED_UPDATE_REVISION, normalize_revision),
    ) else {
        return UpdateKey::default();
    };
    // The adapter can supply several articles in one field. The first KB
    // alone cannot identify a single revision if the list names another.
    if let Some(article) = &kb_article {
        for field in named_data
            .iter()
            .filter(|field| field.name.eq_ignore_ascii_case(NAMED_KB_ARTICLE_IDS))
        {
            if kb_re()
                .captures_iter(&field.value)
                .skip(1)
                .any(|caps| caps[1] != article[2..])
            {
                return UpdateKey::default();
            }
        }
    }
    let kb_article = match kb_article {
        Some(article) => Some(article),
        None => {
            let titles = named_data
                .iter()
                .filter(|field| field.name.eq_ignore_ascii_case(NAMED_UPDATE_TITLE))
                .map(|field| field.value.as_str());
            match agreed_article(titles) {
                Ok(Some(article)) => Some(article),
                // Ambiguous prose cannot supply an article or invalidate a named GUID.
                Ok(None) => text.and_then(prose_article),
                Err(()) => return UpdateKey::default(),
            }
        }
    };
    UpdateKey {
        update_id,
        kb_article,
        revision,
    }
}

/// Canonical form of a supplied update id, or `None` when it is not a GUID.
///
/// Sources write the same id both ways, so the canonical form is lowercase and
/// brace-wrapped: a key that differs only in punctuation would fail to join
/// itself.
///
/// The value arrives from the adapter, which reads it out of a record's named
/// data. A value that is not GUID-shaped cannot identify an update: accepting it
/// made one arbitrary string a correlation key for every record that happened to
/// carry the same string. The original value remains in the record's named data.
fn normalize_guid(raw: &str) -> Option<String> {
    Some(format!(
        "{{{}}}",
        nonzero_guid_body(raw)?.to_ascii_lowercase()
    ))
}

fn first_kb(text: &str) -> Option<String> {
    kb_re().captures(text).map(|caps| format!("KB{}", &caps[1]))
}

// A package name can contradict a standalone KB, but cannot supply one.
fn prose_article(text: &str) -> Option<String> {
    static PACKAGE: OnceLock<Regex> = OnceLock::new();
    let article = agreed_article([text]).ok()??;
    let package =
        PACKAGE.get_or_init(|| Regex::new(r"(?i)\bPackage_for_KB([0-9]{6,8})\b").unwrap());
    package
        .captures_iter(text)
        .all(|caps| caps[1] == article[2..])
        .then_some(article)
}

fn agreed_article<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<Option<String>, ()> {
    let mut articles = texts
        .into_iter()
        .flat_map(|text| kb_re().captures_iter(text));
    let Some(first) = articles.next() else {
        return Ok(None);
    };
    if articles.any(|caps| caps[1] != first[1]) {
        return Err(());
    }
    Ok(Some(format!("KB{}", &first[1])))
}

// ── Policy chain classification ─────────────────────────────────────────────

/// Whether a CSP node URI or setting id is about Windows Update.
///
/// Deliberately narrow. A device receives hundreds of policy nodes, and treating
/// an unrelated node as update policy would let an unrelated delivery failure be
/// reported as an update-policy failure.
pub fn is_update_policy_node(node: &str) -> bool {
    let lowered = node.trim().to_ascii_lowercase();
    // `Area` on MDM PolicyManager events 813/814 is the bare word "Update".
    lowered == "update"
        || lowered.starts_with("update/")
        || lowered.contains("/update/")
        || lowered.ends_with("/update")
        || lowered.contains("windowsupdate")
        || lowered.contains("area=update")
}

/// Classify one MDM diagnostics event into a policy observation.
///
/// Returns `None` when the event is not about update policy, so an unrelated CSP
/// failure never lands in this chain.
pub fn classify_mdm_event(event: &NormalizedWindowsEvent) -> Option<PolicyObservation> {
    read_mdm_event(event).ok().flatten()
}

fn read_mdm_event(
    event: &NormalizedWindowsEvent,
) -> Result<Option<PolicyObservation>, EventClassification> {
    // The MDM table models the base templates. Check the version before
    // interpreting template-specific Message and HexInt fields.
    let signal = match event.event_version {
        None | Some(0) => mdm_event(event.event_id),
        _ => None,
    }
    .ok_or(EventClassification::UnmappedEventId(event.event_id))?;
    // Command templates supply a URI in Message5. PolicyManager supplies an area
    // in Message2 and may carry a setting value in Message5.
    let (uris, areas): (&[&str], &[&str]) = match event.event_id {
        400 | 404 => (
            &[NAMED_NODE_URI, "NodeUri", "CSPURI", "Message5"],
            &["Area"],
        ),
        _ => (
            &[NAMED_NODE_URI, "NodeUri", "CSPURI"],
            &["Area", "Message2"],
        ),
    };
    let mut node = None;
    for keys in [uris, areas] {
        let mut values = event
            .named_data
            .iter()
            .filter(|field| keys.iter().any(|key| field.name.eq_ignore_ascii_case(key)))
            .map(|field| field.value.as_str())
            .filter(|value| !value.trim().is_empty());
        let Some(mut chosen) = values.next() else {
            continue;
        };
        for other in values {
            if !chosen.trim().eq_ignore_ascii_case(other.trim()) {
                return Err(EventClassification::ConflictingMdmFields);
            }
            chosen = chosen.min(other);
        }
        if let Some(uri) = node.as_deref() {
            // An area and a URI describe the same scope at different levels.
            if is_update_policy_node(uri) != is_update_policy_node(chosen) {
                return Err(EventClassification::ConflictingMdmFields);
            }
        } else {
            node = Some(chosen.to_owned());
        }
    }

    // Rendered text can mention Windows Update while reporting another CSP's failure.
    if !node.as_deref().is_some_and(is_update_policy_node) {
        return Ok(None);
    }

    // HexInt1 holds the HRESULT on 400/404 and the setting value on 813.
    let error_fields: &[&str] = match event.event_id {
        400 | 404 => &["Result", NAMED_ERROR_CODE, "HexInt1"],
        _ => &["Result", NAMED_ERROR_CODE],
    };
    let (reported_error, error) = match named_error(&event.named_data, error_fields) {
        Ok(Some(code)) => (true, Some(code)),
        Err(()) => (true, None),
        Ok(None) => {
            let code = event
                .message
                .as_deref()
                .and_then(|message| hresult_re().find(message))
                .and_then(|found| error_code(found.as_str()));
            (code.is_some(), code)
        }
    };

    // An id mapped as Applied that nonetheless carries an error and an error
    // level is a failure. Trusting the id alone would report a delivery failure
    // as a successful application.
    let signal = match signal {
        PolicySignal::Applied
            if reported_error
                && matches!(
                    event.level,
                    NormalizedEventLevel::Error | NormalizedEventLevel::Critical
                ) =>
        {
            PolicySignal::DeliveryFailed
        }
        other => other,
    };

    Ok(Some(PolicyObservation {
        context: event.context.clone(),
        signal,
        setting_uri: node,
        setting_id: match event.event_id {
            813 | 814 => named(&event.named_data, "Message1"),
            _ => None,
        },
        // `Message1` on 400/404 is the configuration source id (the enrollment
        // GUID); `Message3` on 813/814 is the enrollment id requesting the merge.
        policy_id: named(&event.named_data, "EnrollmentID").or_else(|| match event.event_id {
            400 | 404 => named(&event.named_data, "Message1"),
            813 | 814 => agreed_field(&event.named_data, "Message3", |value| {
                Some(value.to_owned())
            })
            .ok()
            .flatten(),
            _ => None,
        }),
        value: named(&event.named_data, "Value").or_else(|| match event.event_id {
            814 => named(&event.named_data, "Message5"),
            813 => named(&event.named_data, "HexInt1"),
            _ => None,
        }),
        error,
        event_id: Some(event.event_id),
        source: None,
        named_data: event.named_data.clone(),
    }))
}

/// Classify one setting-report row into a policy observation.
pub fn classify_setting_report(report: &NormalizedSettingReport) -> Option<PolicyObservation> {
    let node = report
        .setting_uri
        .as_deref()
        .or(report.setting_id.as_deref())?;
    if !is_update_policy_node(node) {
        return None;
    }

    let unsupported = agreed_field(&report.named_data, NAMED_UNSUPPORTED_VALUE, |value| {
        Some(value.trim().to_ascii_lowercase())
    });
    let disputed_application =
        report.outcome == NormalizedSettingOutcome::Applied && unsupported.is_err();
    let signal = match unsupported {
        // Disputed markers cannot erase a typed failure or conflict.
        Err(())
            if !matches!(
                report.outcome,
                NormalizedSettingOutcome::Failed | NormalizedSettingOutcome::Conflict
            ) =>
        {
            PolicySignal::Informational
        }
        Ok(Some(value)) if value == "true" => PolicySignal::UnsupportedValue,
        _ => match report.outcome {
            NormalizedSettingOutcome::Applied => PolicySignal::Applied,
            NormalizedSettingOutcome::Pending => PolicySignal::Pending,
            NormalizedSettingOutcome::Failed => PolicySignal::DeliveryFailed,
            NormalizedSettingOutcome::Conflict => PolicySignal::Conflict,
            NormalizedSettingOutcome::Superseded => PolicySignal::Superseded,
            NormalizedSettingOutcome::NotApplicable | NormalizedSettingOutcome::Unknown => {
                PolicySignal::Informational
            }
        },
    };

    Some(PolicyObservation {
        context: report.context.clone(),
        signal,
        setting_uri: report.setting_uri.clone(),
        setting_id: report.setting_id.clone(),
        policy_id: report.policy_id.clone(),
        value: report.value.clone(),
        error: report.error.clone(),
        event_id: None,
        source: match report.value.as_deref() {
            Some(value) if !disputed_application && signal != PolicySignal::UnsupportedValue => {
                source_hint_from_value(node, value)
            }
            _ => None,
        },
        named_data: report.named_data.clone(),
    })
}

pub(super) fn machine_registry(
    context: &IntuneObservationContext,
) -> Option<&IntuneRegistryProvenance> {
    if context.provenance.source_kind != IntuneSourceKind::Registry {
        return None;
    }
    let registry = context.provenance.registry.as_ref()?;
    (registry.hive.eq_ignore_ascii_case("HKLM")
        || registry.hive.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE"))
    .then_some(registry)
}

/// Identify a source selector independently of whether its value is usable.
pub(super) fn registry_selector(registry: &IntuneRegistryProvenance) -> Option<(&str, &str)> {
    let key = registry.key.trim_start_matches('\\');
    let name = registry.value_name.as_deref()?;
    let switch = key.eq_ignore_ascii_case(WSUS_AU_POLICY_KEY)
        && name.eq_ignore_ascii_case(USE_WU_SERVER_VALUE);
    let driven = (key.eq_ignore_ascii_case(WSUS_POLICY_KEY)
        || key.eq_ignore_ascii_case(POLICY_MANAGER_UPDATE_KEY))
        && POLICY_DRIVEN_SOURCE_VALUES
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(name));
    let endpoint = key.eq_ignore_ascii_case(POLICY_MANAGER_UPDATE_KEY)
        && name.eq_ignore_ascii_case(UPDATE_SERVICE_URL_VALUE);
    (switch || driven || endpoint).then_some((key, name))
}

fn has_service_host(value: &str) -> bool {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"(?i)^https?://(?:[a-z0-9][a-z0-9.-]*|\[[0-9a-f:.]+\])(?::[0-9]+)?(?:[/?#]\S*)?$",
        )
        .unwrap()
    })
    .is_match(value)
}

/// Classify one registry fact into a policy observation.
///
/// Only the values that decide the effective update source are modeled. Others
/// are retained by the caller as context but make no claim.
pub fn classify_registry_fact(fact: &UpdateRegistryFact) -> Option<PolicyObservation> {
    let registry = machine_registry(&fact.context)?;
    let key = registry.key.trim_start_matches('\\');
    let value_name = registry.value_name.as_deref().unwrap_or_default();
    let value = fact.value.as_deref().unwrap_or_default();

    let source = if key.eq_ignore_ascii_case(WSUS_POLICY_KEY)
        && value_name.eq_ignore_ascii_case(WSUS_SERVER_VALUE)
        && !value.trim().is_empty()
    {
        Some(UpdateSource::Wsus)
    } else if let Some((_, name)) = registry_selector(registry) {
        match value.trim() {
            endpoint if name.eq_ignore_ascii_case(UPDATE_SERVICE_URL_VALUE) => {
                has_service_host(endpoint).then_some(UpdateSource::Wsus)
            }
            // The AU switch and the per-class selectors use the same encoding.
            // `UseWUServer=0` leaves any configured WSUS server URL inert.
            "0" => Some(UpdateSource::WindowsUpdateForBusiness),
            "1" => Some(UpdateSource::Wsus),
            _ => None,
        }
    } else {
        None
    }?;

    Some(PolicyObservation {
        context: fact.context.clone(),
        signal: PolicySignal::EffectiveSource,
        setting_uri: Some(format!("{}\\{}", registry.key, value_name)),
        setting_id: Some(value_name.to_owned()),
        policy_id: None,
        value: fact.value.clone(),
        error: None,
        event_id: None,
        source: Some(source),
        named_data: fact.named_data.clone(),
    })
}

pub(super) fn is_source_selector(node: &str) -> bool {
    let Some((parent, name)) = node.trim().rsplit_once('/') else {
        return false;
    };
    parent
        .rsplit('/')
        .next()
        .is_some_and(|area| area.eq_ignore_ascii_case("Update"))
        && POLICY_DRIVEN_SOURCE_VALUES
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(name))
}

/// Interpret a policy *value* as an update source, for the CSP nodes where the
/// value is itself the source selector.
fn source_hint_from_value(node: &str, value: &str) -> Option<UpdateSource> {
    if !is_source_selector(node) {
        return None;
    }
    match value.trim() {
        "0" => Some(UpdateSource::WindowsUpdateForBusiness),
        "1" => Some(UpdateSource::Wsus),
        _ => None,
    }
}

/// Named co-management facts establish ownership only when all readings agree.
pub fn workload_owner_from(named_data: &[IntuneNamedValue]) -> Option<UpdateWorkloadOwner> {
    let mut owners = named_data
        .iter()
        .filter(|field| {
            field
                .name
                .eq_ignore_ascii_case("coManagementUpdateWorkloadOwner")
        })
        .map(
            |field| match field.value.trim().to_ascii_lowercase().as_str() {
                "intune" => UpdateWorkloadOwner::Intune,
                "configurationmanager" | "sccm" | "configmgr" => {
                    UpdateWorkloadOwner::ConfigurationManager
                }
                "notcomanaged" => UpdateWorkloadOwner::NotCoManaged,
                _ => UpdateWorkloadOwner::Unknown(field.value.clone()),
            },
        );
    let first = owners.next()?;
    owners.all(|owner| owner == first).then_some(first)
}

// ── Update chain classification ─────────────────────────────────────────────

/// Outcome of classifying one event that is not from a modeled provider.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventClassification {
    /// A policy-chain reading, routed to the policy chain.
    Policy(Box<PolicyObservation>),
    /// An update-chain reading, routed to the update chain.
    Update(Box<UpdateObservation>),
    /// A known MDM template has contradictory fields for the same policy node.
    ConflictingMdmFields,
    /// A modeled provider whose event id or template version is unmapped.
    UnmappedEventId(u32),
    /// A provider this leaf does not model at all.
    UnknownProvider(String),
    /// A modeled provider and id, but the record is not about update policy.
    OutOfScope,
}

/// Route one normalized event to its chain.
pub fn classify_event(event: &NormalizedWindowsEvent) -> EventClassification {
    if event
        .provider
        .eq_ignore_ascii_case(WINDOWS_UPDATE_CLIENT_PROVIDER)
    {
        return match classify_update_client_event(event) {
            Some(observation) => EventClassification::Update(Box::new(observation)),
            None => EventClassification::UnmappedEventId(event.event_id),
        };
    }

    if event
        .provider
        .eq_ignore_ascii_case(MDM_DIAGNOSTICS_PROVIDER)
    {
        return match read_mdm_event(event) {
            Ok(Some(observation)) => EventClassification::Policy(Box::new(observation)),
            Ok(None) => EventClassification::OutOfScope,
            Err(reason) => reason,
        };
    }

    EventClassification::UnknownProvider(event.provider.clone())
}

/// Classify one `Microsoft-Windows-WindowsUpdateClient` event.
///
/// Unsupported templates return `None` so the caller records a coverage gap.
pub fn classify_update_client_event(event: &NormalizedWindowsEvent) -> Option<UpdateObservation> {
    // Every mapped id has version 0. Only the listed ids also have version 1.
    // https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-WindowsUpdateClient.xml
    let mapped = wu_client_event(event.event_id);
    let (mut phase, mut outcome) = match event.event_version {
        None => mapped.or_else(|| adapter_phase(&event.named_data))?,
        Some(0) => mapped?,
        Some(1) if matches!(event.event_id, 19 | 20 | 25 | 26 | 31 | 41 | 43 | 44) => mapped?,
        _ => return None,
    };

    // Event 26 reports how many updates a successful detection found. Zero is
    // the *only* first-party signal that nothing was applicable, and it is an
    // applicability statement, not a scan-health statement: the scan itself
    // succeeded.
    if event.event_id == 26 && agreed_update_count(&event.named_data) == Some(0) {
        phase = UpdatePhase::Applicability;
        outcome = UpdateOutcome::NotApplicable;
    }

    let error = named_error(&event.named_data, &[NAMED_ERROR_CODE])
        .ok()
        .flatten();

    // Active hours can postpone a required restart without clearing the requirement.
    let outcome = if phase != UpdatePhase::Reboot
        && matches!(outcome, UpdateOutcome::Pending | UpdateOutcome::Started)
        && event.named_data.iter().any(|field| {
            field.name.eq_ignore_ascii_case(NAMED_DEFERRAL_REASON) && !field.value.trim().is_empty()
        }) {
        UpdateOutcome::Deferred
    } else {
        outcome
    };

    Some(UpdateObservation {
        context: event.context.clone(),
        phase,
        outcome,
        key: update_key_from(&event.named_data, event.message.as_deref()),
        error,
        activity_id: event.activity_id.clone(),
        event_id: Some(event.event_id),
        source: client_service_source(event).ok().flatten(),
        title: named(&event.named_data, NAMED_UPDATE_TITLE),
        supplemental: None,
        named_data: event.named_data.clone(),
    })
}

/// Read an adapter-supplied phase/outcome pair for an unmapped event id.
fn adapter_phase(named_data: &[IntuneNamedValue]) -> Option<(UpdatePhase, UpdateOutcome)> {
    let field = |name| {
        agreed_field(named_data, name, |raw| {
            Some(raw.trim().to_ascii_lowercase())
        })
    };
    let phase = match field(NAMED_ADAPTER_PHASE) {
        Ok(value) => value?,
        Err(())
            if named_data.iter().any(|entry| {
                entry.name.eq_ignore_ascii_case(NAMED_ADAPTER_PHASE)
                    && entry.value.trim().eq_ignore_ascii_case("scan")
            }) =>
        {
            return Some((UpdatePhase::Scan, UpdateOutcome::Unknown))
        }
        Err(()) => return None,
    };
    let phase = match phase.as_str() {
        "scan" => UpdatePhase::Scan,
        "applicability" => UpdatePhase::Applicability,
        "download" => UpdatePhase::Download,
        "install" => UpdatePhase::Install,
        "reboot" => UpdatePhase::Reboot,
        "reporting" => UpdatePhase::Reporting,
        _ => return None,
    };
    let outcome = match field(NAMED_ADAPTER_OUTCOME)
        .ok()
        .flatten()
        .unwrap_or_default()
        .as_str()
    {
        "started" => UpdateOutcome::Started,
        "succeeded" => UpdateOutcome::Succeeded,
        "failed" => UpdateOutcome::Failed,
        "deferred" => UpdateOutcome::Deferred,
        "notapplicable" => UpdateOutcome::NotApplicable,
        "pending" => UpdateOutcome::Pending,
        _ => UpdateOutcome::Unknown,
    };
    Some((phase, outcome))
}

// ── Supplemental formats ────────────────────────────────────────────────────

/// One supplemental log, reduced to corroborating observations plus its parse
/// error count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SupplementalReading {
    pub observations: Vec<UpdateObservation>,
    pub parse_errors: u32,
}

/// Parse a supplemental log with the crate's existing generic parser for that
/// format and lift anything update-shaped into corroborating observations.
///
/// The generic parsers are consumed, never modified: they are shared with the
/// desktop viewer and with SCCM analysis, and forking their grammar here would
/// leave two versions of the same format to keep in step.
pub fn read_supplemental(log: &UpdateSupplementalLog) -> SupplementalReading {
    let lines: Vec<&str> = log.content.lines().collect();
    let path = log
        .context
        .provenance
        .file_path
        .clone()
        .unwrap_or_else(|| log.context.provenance.source_artifact_id.clone());

    let (entries, parse_errors) = match log.kind {
        SupplementalLogKind::ReportingEvents => reporting_events::parse_lines(&lines, &path),
        SupplementalLogKind::Cbs => cbs::parse_lines(&lines, &path),
        SupplementalLogKind::Dism => dism::parse_lines(&lines, &path),
        // A `Get-WindowsUpdateLog` export and any unrecognized supplemental
        // format are scanned as text: they carry no framing this crate models,
        // and inventing one would be a second, untested grammar.
        _ => (Vec::new(), 0),
    };

    let observations = if entries.is_empty() {
        lines
            .iter()
            .enumerate()
            .filter_map(|(index, line)| {
                supplemental_observation_from_text(log, line, (index + 1) as u64, None)
            })
            .collect()
    } else {
        entries
            .iter()
            .filter_map(|entry| supplemental_observation_from_entry(log, entry))
            .collect()
    };

    SupplementalReading {
        observations,
        parse_errors,
    }
}

fn supplemental_observation_from_entry(
    log: &UpdateSupplementalLog,
    entry: &LogEntry,
) -> Option<UpdateObservation> {
    let severity = match entry.severity {
        Severity::Error => Some(UpdateOutcome::Failed),
        Severity::Success => Some(UpdateOutcome::Succeeded),
        _ => None,
    };
    supplemental_observation_from_text(log, &entry.message, u64::from(entry.line_number), severity)
}

/// Lift one supplemental line into an observation only when all KB mentions
/// agree on one article. A missing or conflicting article leaves the line
/// unattributed.
///
/// Two deliberate restrictions:
///
/// * A line with no update identity is dropped. A CBS error line naming no KB
///   cannot be attributed to any update, and attaching it to whichever update
///   happens to be in flight is exactly the time-only correlation issue #365
///   forbids.
/// * Only the **KB** is read out of free text, never a GUID. Supplemental
///   formats put several unrelated GUIDs on one line — `ReportingEvents.log`
///   leads with a per-record GUID that is not the UpdateId — so treating the
///   first GUID as an update identity invents a key that then fails to join the
///   real transaction, or worse, joins the wrong one.
fn supplemental_observation_from_text(
    log: &UpdateSupplementalLog,
    text: &str,
    line_number: u64,
    severity_outcome: Option<UpdateOutcome>,
) -> Option<UpdateObservation> {
    let kb_article = prose_article(text)?;
    let key = UpdateKey {
        update_id: None,
        kb_article: Some(kb_article),
        revision: None,
    };

    // A line that names a deferral is not reporting a failure, whatever its
    // severity: a held update and a broken one need opposite responses.
    let default_outcome = if mentions_deferral(text) {
        UpdateOutcome::Deferred
    } else {
        severity_outcome.unwrap_or(UpdateOutcome::Unknown)
    };

    let lowered = text.to_ascii_lowercase();
    let (phase, outcome) = if reboot_pending_re().is_match(text) {
        (UpdatePhase::Reboot, UpdateOutcome::Pending)
    } else if lowered.contains("install") {
        (UpdatePhase::Install, default_outcome)
    } else if lowered.contains("download") {
        (UpdatePhase::Download, default_outcome)
    } else {
        (UpdatePhase::Reporting, default_outcome)
    };

    let mut context = log.context.clone();
    context.provenance.line_number = Some(line_number);
    // A corroborating line is a distinct citation from the file as a whole, so
    // it gets its own evidence id. Reusing the file's id would make several
    // different lines indistinguishable in a finding.
    context.evidence_ref.evidence_id =
        format!("{}#{line_number}", log.context.evidence_ref.evidence_id);

    Some(UpdateObservation {
        context,
        phase,
        outcome,
        key,
        error: hresult_re()
            .find(text)
            .and_then(|found| error_code(found.as_str())),
        activity_id: None,
        event_id: None,
        source: None,
        title: None,
        supplemental: Some(log.kind.clone()),
        named_data: Vec::new(),
    })
}

/// Whether a supplemental line describes a deferral rather than a failure.
pub fn mentions_deferral(text: &str) -> bool {
    deferral_re().is_match(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intune::evidence::{
        IntuneAccessState, IntuneEvidenceRef, IntuneObservationContext, IntuneParseState,
        IntuneProvenance, IntuneSensitivity, IntuneSourceKind,
    };

    fn context(id: &str, artifact: &str) -> IntuneObservationContext {
        IntuneObservationContext {
            evidence_ref: IntuneEvidenceRef {
                evidence_id: id.to_owned(),
                source_artifact_id: artifact.to_owned(),
            },
            provenance: IntuneProvenance {
                source_kind: IntuneSourceKind::EventLog,
                source_artifact_id: artifact.to_owned(),
                file_path: None,
                line_number: None,
                record_number: None,
                registry: None,
                event: None,
            },
            source_timestamp: None,
            observed_at_utc: "2026-07-31T00:00:00Z".to_owned(),
            sensitivity: IntuneSensitivity::Public,
            parse_state: IntuneParseState::Parsed,
            access_state: IntuneAccessState::Available,
        }
    }

    fn event(
        provider: &str,
        event_id: u32,
        named_data: Vec<IntuneNamedValue>,
    ) -> NormalizedWindowsEvent {
        NormalizedWindowsEvent {
            context: context("e1", "a1"),
            channel: format!("{provider}/Operational"),
            provider: provider.to_owned(),
            event_id,
            level: NormalizedEventLevel::Information,
            task: None,
            keywords: None,
            record_id: None,
            activity_id: None,
            event_version: None,
            named_data,
            message: None,
        }
    }

    fn value(name: &str, value: &str) -> IntuneNamedValue {
        IntuneNamedValue {
            name: name.to_owned(),
            value: value.to_owned(),
        }
    }

    /// A revision that is not a number is not a revision.
    /// The policy-driven source is decided the same way under PolicyManager.
    ///
    /// The CSP writes the same policy the group policy does -- 0 selects Windows
    /// Update, 1 selects WSUS -- so a PolicyManager value of 0 is a statement
    /// about the effective source, not merely an applied setting.
    #[test]
    fn a_policy_manager_scan_source_value_is_an_effective_source() {
        let fact = serde_json::from_str::<UpdateRegistryFact>(&FACT.replace(
            "PLACEHOLDER_KEY",
            &POLICY_MANAGER_UPDATE_KEY.replace('\\', "\\\\"),
        ))
        .expect("the corpus fact deserializes");

        let observation = classify_registry_fact(&fact).expect("the value is classified");

        assert_eq!(observation.signal, PolicySignal::EffectiveSource);
        assert_eq!(
            observation.source,
            Some(UpdateSource::WindowsUpdateForBusiness)
        );
    }

    /// A registry fact from the corpus, with its key left for the test to place.
    const FACT: &str = r#"{"context":{"evidenceRef":{"evidenceId":"reg-scan-source","sourceArtifactId":"policy-registry"},"provenance":{"sourceKind":"registry","sourceArtifactId":"policy-registry","filePath":null,"lineNumber":null,"recordNumber":null,"registry":{"hive":"HKEY_LOCAL_MACHINE","key":"PLACEHOLDER_KEY","valueName":"SetPolicyDrivenUpdateSourceForQualityUpdates"},"event":null},"sourceTimestamp":{"rawText":"2026-07-31T00:40:00Z","originalOffset":null,"normalizedUtc":"2026-07-31T00:40:00Z","kind":"utc"},"observedAtUtc":"2026-07-31T03:00:00Z","sensitivity":"public","parseState":"parsed","accessState":"available"},"value":"0","namedData":[]}"#;

    #[test]
    fn a_named_revision_that_is_not_a_number_is_not_kept() {
        let key = update_key_from(
            &[IntuneNamedValue {
                name: NAMED_UPDATE_REVISION.to_owned(),
                value: "alpha".to_owned(),
            }],
            None,
        );

        assert_eq!(key.revision, None);
        assert_eq!(key.label(), "unidentified");
    }

    /// One revision written two ways is one identity.
    #[test]
    fn a_named_revision_is_folded_to_its_number() {
        let key = update_key_from(
            &[
                IntuneNamedValue {
                    name: NAMED_KB_ARTICLE_IDS.to_owned(),
                    value: "KB123456".to_owned(),
                },
                IntuneNamedValue {
                    name: NAMED_UPDATE_REVISION.to_owned(),
                    value: "001".to_owned(),
                },
            ],
            None,
        );

        assert_eq!(key.revision.as_deref(), Some("1"));
        assert_eq!(key.label(), "KB123456.1");
    }

    #[test]
    fn an_unknown_provider_never_lands_in_either_chain() {
        let classified = classify_event(&event("Microsoft-Windows-Kernel-General", 12, vec![]));
        assert!(matches!(
            classified,
            EventClassification::UnknownProvider(_)
        ));
    }

    #[test]
    fn an_unmapped_update_client_id_is_counted_not_dropped() {
        let classified = classify_event(&event(WINDOWS_UPDATE_CLIENT_PROVIDER, 9999, vec![]));
        assert_eq!(classified, EventClassification::UnmappedEventId(9999));
    }

    #[test]
    fn an_adapter_supplied_phase_rescues_an_unmapped_id() {
        let classified = classify_event(&event(
            WINDOWS_UPDATE_CLIENT_PROVIDER,
            9999,
            vec![
                value(NAMED_ADAPTER_PHASE, "scan"),
                value(NAMED_ADAPTER_OUTCOME, "succeeded"),
                value(NAMED_UPDATE_GUID, "{AAAAAAAA-0000-0000-0000-000000000001}"),
            ],
        ));
        match classified {
            EventClassification::Update(observation) => {
                assert_eq!(observation.phase, UpdatePhase::Scan);
                assert_eq!(observation.outcome, UpdateOutcome::Succeeded);
            }
            other => panic!("expected an update observation, got {other:?}"),
        }
    }

    #[test]
    fn a_supplied_update_id_that_is_not_a_guid_is_not_an_identifier() {
        let unshaped = classify_update_client_event(&event(
            WINDOWS_UPDATE_CLIENT_PROVIDER,
            19,
            vec![value(NAMED_UPDATE_GUID, "not-a-guid")],
        ))
        .expect("event 19 is a mapped update-client event");
        assert!(
            unshaped.key.update_id.is_none(),
            "a value that is not GUID-shaped cannot identify an update"
        );

        // The same value in the shape the client writes still becomes the key.
        let shaped = classify_update_client_event(&event(
            WINDOWS_UPDATE_CLIENT_PROVIDER,
            19,
            vec![value(
                NAMED_UPDATE_GUID,
                "{AAAAAAAA-0000-0000-0000-000000000001}",
            )],
        ))
        .expect("event 19 is a mapped update-client event");
        assert_eq!(
            shaped.key.update_id.as_deref(),
            Some("{aaaaaaaa-0000-0000-0000-000000000001}")
        );
    }

    #[test]
    fn service_ids_resolve_to_their_source() {
        assert_eq!(
            source_for_service_id("{3DA21691-E39D-4da6-8A4B-B43877BCB1B7}"),
            Some(UpdateSource::Wsus)
        );
        assert_eq!(
            source_for_service_id("9482f4b4-e343-43b6-b170-9a65bc822c77"),
            Some(UpdateSource::WindowsUpdate)
        );
        assert_eq!(
            source_for_service_id("{00000000-0000-0000-0000-000000000009}"),
            Some(UpdateSource::Unknown(
                "{00000000-0000-0000-0000-000000000009}".to_owned()
            ))
        );
    }

    #[test]
    fn a_non_update_csp_failure_is_out_of_scope_for_this_leaf() {
        let mut mdm = event(
            MDM_DIAGNOSTICS_PROVIDER,
            404,
            vec![value("CSPURI", "./Device/Vendor/MSFT/BitLocker")],
        );
        mdm.level = NormalizedEventLevel::Error;
        assert_eq!(classify_event(&mdm), EventClassification::OutOfScope);
    }

    #[test]
    fn an_update_csp_failure_lands_in_the_policy_chain() {
        let mut mdm = event(
            MDM_DIAGNOSTICS_PROVIDER,
            404,
            vec![
                value(
                    "CSPURI",
                    "./Device/Vendor/MSFT/Policy/Config/Update/DeferQualityUpdatesPeriodInDays",
                ),
                value("Result", "0x82B00003"),
            ],
        );
        mdm.level = NormalizedEventLevel::Error;
        match classify_event(&mdm) {
            EventClassification::Policy(observation) => {
                assert_eq!(observation.signal, PolicySignal::DeliveryFailed);
                assert_eq!(
                    observation.error.as_ref().map(|code| code.raw.as_str()),
                    Some("0x82B00003")
                );
            }
            other => panic!("expected a policy observation, got {other:?}"),
        }
    }

    #[test]
    fn error_codes_keep_every_form_they_were_seen_in() {
        let code = error_code("0x80240022").expect("hex parses");
        assert_eq!(code.raw, "0x80240022");
        assert_eq!(code.hex.as_deref(), Some("0x80240022"));
        assert_eq!(code.decimal, Some(-2145124318));
    }

    #[test]
    fn a_supplemental_line_without_an_update_identity_is_not_attributed() {
        let log = UpdateSupplementalLog {
            context: context("cbs", "cbs-artifact"),
            kind: SupplementalLogKind::Cbs,
            content: "2026-07-31 00:00:00, Error CSI Cannot repair file\n".to_owned(),
        };
        assert!(read_supplemental(&log).observations.is_empty());
    }
}
