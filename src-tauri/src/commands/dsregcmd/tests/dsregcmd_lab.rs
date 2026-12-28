//! Uses local captures only. Keep both input files outside the checkout or in its ignored Logs/.
//! Before setting either path, verify that both captures came from the same device and cover
//! the same registration failure. Set CMTRACE_DSREGCMD_STATUS_FIXTURE to UTF-8 or BOM-marked
//! UTF-16 dsregcmd /status text, and CMTRACE_DSREGCMD_EVTX_FIXTURE to the matching .evtx export.
//! Leaving both variables unset deliberately skips replay. Partial or empty configuration is
//! inconclusive.
//!
//! cargo test --locked -p cmtrace-open -j 2 --lib --no-default-features --features dsregcmd,collector local_bundle_error_code_report -- --nocapture --test-threads=2
//!
//! The offline EVTX parser builds messages from EventData or UserData fields. Windows provider
//! message rendering is outside this replay. The counts describe only the supplied export and
//! the code forms this parser exposes. Each class counts once per unlinked entry-diagnostic pair
//! when a labeled number equals one of that diagnostic's codes.
//! On Windows the temporary bundle lives under the current user's local application data.

use std::collections::HashSet;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::{env, fmt, fs};

use regex::Regex;

use super::super::{analyze_dsregcmd_blocking, DsregcmdExportExpectation, ARTIFACT_EVENT_LOGS};
use super::dsregcmd_test_env_lock;
use crate::dsregcmd::DsregcmdAnalysisResult;
use crate::intune::apps::windows::ime::models::{
    EventLogAnalysisSource, EventLogCorrelationKind, EventLogEntry,
};
use crate::intune::evtx_parser::{build_event_log_analysis, parse_evtx_file};

static LAB_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(?:hresult|(?:(?:client|server|join)[\s_-]*)?",
        r"(?:error|result|status)(?:[\s_-]*code)?|failed(?:\s+with)?)",
        r"(?:\s*[:=]\s*|\s+)[(\[]?\s*(0x[0-9a-f]+|[+-]?[0-9]+)",
    ))
    .unwrap()
});

fn hex_value(token: &str) -> Option<u32> {
    let digits = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))?;
    if digits.len() <= 8 {
        u32::from_str_radix(digits, 16).ok()
    } else {
        None
    }
}

#[derive(Clone, Copy)]
enum CodeForm {
    Hexadecimal,
    SignedDecimal,
    UnsignedDecimal,
}

fn code_forms(message: &str) -> Vec<(u32, CodeForm)> {
    LAB_CODE
        .captures_iter(message)
        .filter_map(|capture| {
            let hit = capture.get(1)?;
            let after = &message[hit.end()..];
            // Exclude prefixes of longer identifiers, dotted names and fractional numbers.
            if after
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '+' | '/' | '\\'))
                || after
                    .strip_prefix('.')
                    .and_then(|suffix| suffix.chars().next())
                    .is_some_and(char::is_alphanumeric)
            {
                return None;
            }

            let token = hit.as_str();
            if let Some(value) = hex_value(token) {
                return Some((value, CodeForm::Hexadecimal));
            }
            let (value, form) = if token.starts_with('-') {
                (token.parse::<i32>().ok()? as u32, CodeForm::SignedDecimal)
            } else {
                (token.parse::<u32>().ok()?, CodeForm::UnsignedDecimal)
            };
            (value & 0x8000_0000 != 0).then_some((value, form))
        })
        .collect()
}

#[derive(Default)]
struct CodeReport {
    coded_diagnostic_count: usize,
    severity_entry_count: usize,
    comparable_entry_count: usize,
    comparable_pair_count: usize,
    linked_pair_count: usize,
    unlinked_forms: [usize; 3],
}

impl fmt::Display for CodeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [hexadecimal, signed_decimal, unsigned_decimal] = self.unlinked_forms;
        write!(
            f,
            concat!(
                "coded diagnostics: {}\n",
                "critical, error, or warning events: {}\n",
                "comparable events: {}\n",
                "comparable entry-diagnostic pairs: {}\n",
                "linked entry-diagnostic pairs: {}\n",
                "unlinked hexadecimal pairs: {}\n",
                "unlinked signed decimal pairs: {}\n",
                "unlinked unsigned decimal pairs: {}",
            ),
            self.coded_diagnostic_count,
            self.severity_entry_count,
            self.comparable_entry_count,
            self.comparable_pair_count,
            self.linked_pair_count,
            hexadecimal,
            signed_decimal,
            unsigned_decimal,
        )
    }
}

const MISSING_DIAGNOSTICS: &str = "inconclusive: no coded DSRegCmd diagnostics";
const MISSING_SEVERITY: &str = "inconclusive: no Critical, Error, or Warning events";
const MISSING_COMPARISON: &str = "inconclusive: no scoped event exposes a diagnostic code";

fn code_report(result: &DsregcmdAnalysisResult) -> Result<CodeReport, &'static str> {
    let coded: Vec<_> = result
        .diagnostics
        .iter()
        .filter_map(|diagnostic| {
            let codes: HashSet<_> = diagnostic
                .related_error_codes
                .iter()
                .filter_map(|code| hex_value(code))
                .collect();
            (!codes.is_empty()).then_some((diagnostic.id.as_str(), codes))
        })
        .collect();
    if coded.is_empty() {
        return Err(MISSING_DIAGNOSTICS);
    }

    let events = result
        .event_log_analysis
        .as_ref()
        .ok_or("inconclusive: the bundle reader returned no event analysis")?;
    let linked_pairs: HashSet<_> = events
        .correlation_links
        .iter()
        .filter(|link| link.correlation_kind == EventLogCorrelationKind::ErrorCodeMatch)
        .filter_map(|link| {
            Some((
                link.event_log_entry_id,
                link.linked_diagnostic_id.as_deref()?,
            ))
        })
        .collect();

    let mut report = CodeReport {
        coded_diagnostic_count: coded.len(),
        ..CodeReport::default()
    };
    for entry in &events.entries {
        if !entry.severity.is_error_or_warning() {
            continue;
        }
        report.severity_entry_count += 1;
        let forms = code_forms(&entry.message);
        let pairs_before_entry = report.comparable_pair_count;
        for (diagnostic, codes) in &coded {
            if linked_pairs.contains(&(entry.id, *diagnostic)) {
                report.linked_pair_count += 1;
                report.comparable_pair_count += 1;
                continue;
            }
            let mut pair_forms = [false; 3];
            for &(value, form) in &forms {
                if codes.contains(&value) {
                    pair_forms[form as usize] = true;
                }
            }
            if pair_forms.contains(&true) {
                report.comparable_pair_count += 1;
                for (count, present) in report.unlinked_forms.iter_mut().zip(pair_forms) {
                    *count += usize::from(present);
                }
            }
        }
        if report.comparable_pair_count > pairs_before_entry {
            report.comparable_entry_count += 1;
        }
    }
    if report.severity_entry_count == 0 {
        return Err(MISSING_SEVERITY);
    }
    if report.comparable_entry_count == 0 {
        return Err(MISSING_COMPARISON);
    }
    Ok(report)
}

fn analyze_bundle(
    status: &str,
    entries: Vec<EventLogEntry>,
) -> Result<DsregcmdAnalysisResult, &'static str> {
    let analysis = build_event_log_analysis(entries, 1, EventLogAnalysisSource::Bundle, None)
        .ok_or("inconclusive: no usable EVTX records")?;
    let mut temp = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.permissions(fs::Permissions::from_mode(0o700));
    }
    temp.prefix("cmtrace-dsregcmd-lab-");
    #[cfg(windows)]
    let bundle = temp.tempdir_in(
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or("the Windows local application data directory is unavailable")?,
    );
    #[cfg(not(windows))]
    let bundle = temp.tempdir();
    let bundle = bundle.map_err(|_| "could not create the temporary DSRegCmd bundle")?;
    let result = (|| {
        let path = bundle.path().join(ARTIFACT_EVENT_LOGS);
        let parent = path.parent().ok_or("missing bundle evidence directory")?;
        fs::create_dir_all(parent).map_err(|_| "could not create the event evidence directory")?;
        let file =
            fs::File::create(&path).map_err(|_| "could not create the event evidence file")?;
        serde_json::to_writer(file, &analysis).map_err(|_| "could not write the event evidence")?;

        let bundle_path = bundle.path().to_str().ok_or("unsupported temporary path")?;
        let _guard = dsregcmd_test_env_lock()
            .lock()
            .map_err(|_| "could not lock the DSRegCmd test environment")?;
        analyze_dsregcmd_blocking(status, Some(bundle_path))
            .map_err(|_| "DSRegCmd bundle analysis failed")
    })();
    bundle
        .close()
        .map_err(|_| "could not remove the temporary DSRegCmd bundle")?;
    result
}

type CapturePaths = (PathBuf, PathBuf);

fn capture_paths(
    status: Option<OsString>,
    evtx: Option<OsString>,
) -> Result<Option<CapturePaths>, &'static str> {
    match (status, evtx) {
        (None, None) => Ok(None),
        (Some(status), Some(evtx)) if !status.is_empty() && !evtx.is_empty() => {
            Ok(Some((PathBuf::from(status), PathBuf::from(evtx))))
        }
        _ => Err("inconclusive: both capture variables must be set to nonempty paths"),
    }
}

#[test]
fn local_bundle_error_code_report() {
    let Some((status_path, evtx_path)) = capture_paths(
        env::var_os("CMTRACE_DSREGCMD_STATUS_FIXTURE"),
        env::var_os("CMTRACE_DSREGCMD_EVTX_FIXTURE"),
    )
    .unwrap_or_else(|reason| panic!("{reason}")) else {
        eprintln!("SKIP: both DSRegCmd capture variables are unset");
        return;
    };
    // The native offline parser logs paths and underlying parse errors when logging is enabled.
    assert!(
        log::max_level() == log::LevelFilter::Off,
        "the private DSRegCmd bundle test requires application logging to be disabled"
    );
    let status_bytes =
        fs::read(status_path).unwrap_or_else(|_| panic!("could not read the status capture"));
    let (status, _, malformed) = encoding_rs::UTF_8.decode(&status_bytes);
    assert!(
        !malformed,
        "status capture is not valid UTF-8 or BOM-marked UTF-16"
    );
    let entries = parse_evtx_file(&evtx_path, 0)
        .unwrap_or_else(|_| panic!("could not open or parse the EVTX export"));
    let result = analyze_bundle(&status, entries).unwrap_or_else(|reason| panic!("{reason}"));
    let report = code_report(&result).unwrap_or_else(|reason| panic!("{reason}"));

    println!("{report}");
}

use super::DSREGCMD_SAMPLE;
use crate::intune::apps::windows::ime::models::{EventLogChannel, EventLogSeverity};

fn synthetic_entry(severity: EventLogSeverity, message: &str) -> EventLogEntry {
    // Same event shape as bundle_analysis_links_event_log_entries_to_diagnostics_on_load.
    EventLogEntry {
        id: 0,
        channel: EventLogChannel::SystemLog,
        channel_display: "System".into(),
        provider: "Synthetic".into(),
        event_id: 100,
        severity,
        timestamp: "2026-01-01T00:00:00.000Z".into(),
        computer: None,
        message: message.into(),
        correlation_activity_id: None,
        source_file: "System.evtx".into(),
    }
}

#[test]
fn prefixed_hex_code_requires_a_whole_token() {
    use cmtraceopen_parser::error_db::lookup::contains_code_token;

    let code = "0x801c03f2";
    for text in [
        "-0x801c03f2",
        "+0x801c03f2",
        "example.0x801c03f2",
        "0x801c03f2.example.test",
    ] {
        assert!(!contains_code_token(text, code), "{text}");
    }
    assert!(contains_code_token("status: 0x801c03f2.", code));
    assert!(contains_code_token(
        "0x801c03f2.example.test; status [0x801c03f2].",
        code
    ));
}

#[test]
fn synthetic_bundle_report_classifies_only_code_forms() {
    use EventLogSeverity::{Critical, Error, Information, Warning};

    let result = analyze_bundle(
        DSREGCMD_SAMPLE,
        vec![
            synthetic_entry(Error, "Join pending, status [0X801C03F2]."),
            synthetic_entry(Warning, "Join pending, status 2149319666."),
            synthetic_entry(Error, "Join pending, status [-2145647630]."),
            synthetic_entry(
                Error,
                "Join pending, status 0x80070005; ErrorCode: 2147942405; ErrorCode: 0x5.",
            ),
            synthetic_entry(
                Warning,
                "Join pending, status 0x801c03f21; x0x801c03f2; 0x801c03f2_ext; \
                 S-1-5-2149319666; AccountId: 2971234567; ErrorCode: 4294967296; \
                 RegistrationInstanceKey: 0x89ABCDEF; RegistrationInstanceKey: 2149319666; \
                 Status: 0x801c03f2.example.test; Status: 2149319666.1.",
            ),
            synthetic_entry(Information, "Join pending, status 0x80070002."),
            synthetic_entry(Critical, "Join pending, status 0x80070003."),
        ],
    )
    .expect("analyze synthetic event evidence");
    let report = code_report(&result).expect("compare synthetic event evidence");
    let coded_count = result
        .diagnostics
        .iter()
        .filter(|diagnostic| !diagnostic.related_error_codes.is_empty())
        .count();
    assert_eq!(
        report.to_string(),
        format!(
            concat!(
                "coded diagnostics: {}\n",
                "critical, error, or warning events: 6\n",
                "comparable events: 3\n",
                "comparable entry-diagnostic pairs: 3\n",
                "linked entry-diagnostic pairs: 1\n",
                "unlinked hexadecimal pairs: 0\n",
                "unlinked signed decimal pairs: 1\n",
                "unlinked unsigned decimal pairs: 1",
            ),
            coded_count,
        )
    );
}

#[test]
fn synthetic_bundle_report_keeps_unlinked_code_for_another_diagnostic() {
    let result = analyze_bundle(
        DSREGCMD_SAMPLE,
        vec![synthetic_entry(
            EventLogSeverity::Error,
            "Join pending, status 0x801c03f2; ErrorCode: 2149318689; ErrorCode: 02149318689.",
        )],
    )
    .expect("analyze synthetic event evidence");
    let report = code_report(&result).expect("compare synthetic event evidence");
    assert_eq!(report.linked_pair_count, 1);
    assert_eq!(report.comparable_entry_count, 1);
    assert_eq!(report.comparable_pair_count, 2);
    assert_eq!(report.unlinked_forms, [0, 0, 1]);
}

#[test]
fn synthetic_bundle_report_excludes_unrelated_numeric_values() {
    let result = analyze_bundle(
        DSREGCMD_SAMPLE,
        vec![
            synthetic_entry(EventLogSeverity::Error, "Join pending, status 0x801c03f2."),
            synthetic_entry(
                EventLogSeverity::Warning,
                "Join pending, status 0x89ABCDEF; ErrorCode: 2971234567.",
            ),
        ],
    )
    .expect("analyze synthetic event evidence");
    let report = code_report(&result).expect("compare synthetic event evidence");
    assert_eq!(report.comparable_entry_count, 1);
    assert_eq!(report.comparable_pair_count, 1);
    assert_eq!(report.unlinked_forms, [0, 0, 0]);
}

#[test]
fn synthetic_bundle_report_includes_critical_events() {
    let result = analyze_bundle(
        DSREGCMD_SAMPLE,
        vec![synthetic_entry(
            EventLogSeverity::Critical,
            "Join pending, status 0x801c03f2.",
        )],
    )
    .expect("analyze synthetic event evidence");
    let report = code_report(&result).expect("compare synthetic Critical event evidence");
    assert_eq!(report.severity_entry_count, 1);
    assert_eq!(report.comparable_entry_count, 1);
    assert_eq!(report.comparable_pair_count, 1);
    assert_eq!(report.linked_pair_count, 1);
}

fn check_status_collision_export(
    status: &str,
    computer: &str,
    check: impl Fn(&DsregcmdAnalysisResult),
) {
    let bundle = super::build_shareable_export_fixture();
    let path = super::super::DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/");
    fs::write(bundle.path().join(path), status).unwrap();
    check_bundle_collision_export(&bundle, computer, check);
}

fn check_registry_root(
    file: &str,
    key: &str,
    field: &str,
    value: &str,
    other: &str,
    extract: impl Fn(crate::dsregcmd::DsregcmdBundleEvidence) -> Option<String>,
) {
    let bundle = super::build_shareable_export_fixture();
    let path = format!("evidence/registry/{file}");
    let root = format!("[{key}]\n\"{field}\"=\"{value}\"\n");
    let child = format!("[{key}\\Backup]\n\"{field}\"=\"{other}\"\n");
    for (rows, expected) in [
        (root.clone(), Some(value)),
        (child.clone(), None),
        (format!("{root}\n{child}"), Some(value)),
        (format!("{child}\n{root}"), Some(value)),
    ] {
        let text = format!("Windows Registry Editor Version 5.00\n\n{rows}");
        fs::write(bundle.path().join(&path), &text).unwrap();
        let disk = {
            let _guard = dsregcmd_test_env_lock().lock().unwrap();
            super::super::load_bundle_registry_evidence(bundle.path())
        };
        let memory = crate::dsregcmd::registry::parse_bundle_registry_evidence(|name| {
            (name == path).then_some(text.as_str())
        });
        assert_eq!(extract(disk).as_deref(), expected, "disk reader");
        assert_eq!(extract(memory).as_deref(), expected, "export reader");
    }
}

#[test]
fn synthetic_export_proxy_ignores_internet_settings_descendants() {
    check_registry_root(
        "proxy-internet-settings.reg",
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyServer",
        "proxy.example:8080",
        "backup.example:8888",
        |e| e.proxy_evidence?.proxy_server,
    );
}

#[test]
fn synthetic_export_os_ignores_current_version_descendants() {
    check_registry_root(
        "os-version.reg",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuild",
        "22631",
        "17763",
        |e| e.os_version?.current_build,
    );
}

const PIN_PROVIDERS_PATH: &str = "evidence/registry/policymanager-providers.reg";
const PIN_PROVIDER_VOTES: &str = r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager\Providers\{11111111-1111-1111-1111-111111111111}\default\Device\PassportForWork\Policies]
"EnablePinRecovery"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager\Providers\{22222222-2222-2222-2222-222222222222}\default\Device\PassportForWork\Policies]
"EnablePinRecovery"=dword:00000000
"#;

#[test]
fn synthetic_pin_provider_conflict_is_distinct_from_absence() {
    let pin = |text: &str| {
        crate::dsregcmd::registry::parse_bundle_registry_evidence(|path| {
            (path == PIN_PROVIDERS_PATH).then_some(text)
        })
        .policy_evidence
        .pin_recovery_enabled
    };
    let agreed = pin(&PIN_PROVIDER_VOTES.replace("dword:00000000", "dword:00000001"));
    assert_eq!(agreed.provider_value, Some(true));
    let absent = pin(&PIN_PROVIDER_VOTES.replace("PassportForWork", "SomeOtherPolicy"));
    let disputed = pin(PIN_PROVIDER_VOTES);
    assert_eq!(disputed.provider_value, None);
    assert_eq!(disputed.display_value, None);
    assert!(disputed.note.is_some());
    assert_ne!(disputed.note, absent.note);
}

#[test]
fn synthetic_export_refuses_lost_pin_recovery_policy() {
    let bundle = super::build_shareable_export_fixture();
    fs::write(
        bundle
            .path()
            .join("evidence/registry/policymanager-device.reg"),
        r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager\Current\Device\PassportForWork\Policies]
"EnablePinRecovery"=dword:00000001
"#,
    )
    .unwrap();
    check_bundle_collision_export(&bundle, "PASSPORTFORWORK", |result| {
        assert_eq!(
            result.policy_evidence.pin_recovery_enabled.display_value,
            Some(true)
        );
    });
}

#[test]
fn synthetic_transfer_preserves_nested_key_sign_result_or_refuses() {
    let bundle = super::build_shareable_export_fixture();
    let nested = super::super::DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/");
    let top = super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE;
    fs::write(
        bundle.path().join(&nested),
        "AzureAdJoined : YES\nKeySignTest : PASSED\n",
    )
    .unwrap();
    let verify = |root: &str, stage: &str| {
        let text = fs::read_to_string(PathBuf::from(root).join(&nested)).unwrap();
        let result = {
            let _guard = dsregcmd_test_env_lock().lock().unwrap();
            analyze_dsregcmd_blocking(&text, Some(root)).unwrap()
        };
        assert_eq!(
            result.facts.post_join_diagnostics.key_sign_test.as_deref(),
            Some("PASSED"),
            "{stage}"
        );
    };
    fs::write(
        bundle.path().join(top),
        "AzureAdJoined : YES\nDomainName : UNRELATED\n",
    )
    .unwrap();
    let control = tempfile::tempdir().unwrap();
    verify(
        &export_fixture(&bundle, &control).unwrap().bundle_path,
        "control",
    );

    fs::write(
        bundle.path().join(top),
        "AzureAdJoined : YES\nDomainName : PASSED\n",
    )
    .unwrap();
    verify(bundle.path().to_str().unwrap(), "original capture");
    let (_, observed) = observe_fixture(bundle.path());
    check_transfer(&bundle, &observed, |root| {
        verify(root, "reopened collision");
        let masked = fs::read_to_string(PathBuf::from(root).join(top)).unwrap();
        assert!(masked.contains("DomainName : [tenant:"));
        assert!(!masked.to_ascii_uppercase().contains("PASSED"));
    });
}

#[test]
fn synthetic_pin_provider_conflict_blocks_lower_priority_machine_policy() {
    let bundle = super::build_shareable_export_fixture();
    let pin =
        || crate::dsregcmd::registry::load_whfb_policy_evidence(bundle.path()).pin_recovery_enabled;
    fs::write(
        bundle
            .path()
            .join("evidence/registry/hklm-microsoft-policies.reg"),
        r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Policies\PassportForWork]
"EnablePinRecovery"=dword:00000001
"#,
    )
    .unwrap();
    assert_eq!(pin().display_value, Some(true));
    fs::write(bundle.path().join(PIN_PROVIDERS_PATH), PIN_PROVIDER_VOTES).unwrap();
    assert_eq!(pin().display_value, None);
}

#[test]
fn synthetic_pin_provider_conflict_keeps_current_policy_visible() {
    let bundle = super::build_shareable_export_fixture();
    fs::write(
        bundle
            .path()
            .join("evidence/registry/policymanager-device.reg"),
        r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager\Current\Device\PassportForWork\Policies]
"EnablePinRecovery"=dword:00000001
"#,
    )
    .unwrap();
    fs::write(bundle.path().join(PIN_PROVIDERS_PATH), PIN_PROVIDER_VOTES).unwrap();
    let pin =
        crate::dsregcmd::registry::load_whfb_policy_evidence(bundle.path()).pin_recovery_enabled;
    assert_eq!(pin.current_value, Some(true));
    assert_eq!(pin.display_value, Some(true));
    assert_eq!(pin.provider_value, None);
    assert!(
        pin.note.is_some(),
        "the provider dispute must remain visible"
    );
}

#[test]
fn synthetic_pin_provider_conflict_cannot_disappear_during_export() {
    let bundle = super::build_shareable_export_fixture();
    fs::write(bundle.path().join(PIN_PROVIDERS_PATH), PIN_PROVIDER_VOTES).unwrap();
    check_bundle_collision_export(&bundle, "PASSPORTFORWORK", |result| {
        let pin = &result.policy_evidence.pin_recovery_enabled;
        assert_eq!(pin.provider_value, None);
        assert_eq!(pin.display_value, None);
    });
}

#[test]
fn synthetic_export_refuses_displaced_detail_in_additional_top_level_status() {
    let bundle = super::build_shareable_export_fixture();
    let top = super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE;
    fs::write(
        bundle.path().join(top),
        "AzureAdJoined : NO\nAD Connectivity Test : FAIL HELPDESK-LAPTOP01 [0x54b]\n",
    )
    .unwrap();
    check_collision_at(&bundle, super::EXPORT_COMPUTER, top, |result| {
        assert!(result.diagnostics.iter().any(|d| {
            d.id == "ad-connectivity-failed" && d.evidence.iter().any(|s| s == "Detail: 0x54b")
        }));
    });
}

pub(super) fn observe_fixture(
    root: &std::path::Path,
) -> (DsregcmdAnalysisResult, DsregcmdExportExpectation) {
    let files = super::super::read_bundle_text_artifacts(root).unwrap();
    let (status, _, _) = super::super::read_export_bundle(&files).unwrap();
    let result = {
        let _guard = dsregcmd_test_env_lock().lock().unwrap();
        analyze_dsregcmd_blocking(&status.text, Some(root.to_str().unwrap())).unwrap()
    };
    let expected = DsregcmdExportExpectation {
        raw_input: status.text.clone(),
        evidence_file_path: root
            .join(&status.relative_path)
            .to_str()
            .unwrap()
            .to_owned(),
        result: serde_json::to_value(&result).unwrap(),
    };
    (result, expected)
}

fn export_observed(
    bundle: &tempfile::TempDir,
    destination: &std::path::Path,
    expected: &DsregcmdExportExpectation,
) -> Result<super::super::DsregcmdShareableBundle, crate::error::AppError> {
    let _guard = dsregcmd_test_env_lock().lock().unwrap();
    super::export_dsregcmd_shareable_bundle_blocking(
        bundle.path().to_str().unwrap(),
        destination.to_str().unwrap(),
        expected,
    )
}

fn export_fixture(
    bundle: &tempfile::TempDir,
    destination: &tempfile::TempDir,
) -> Result<super::super::DsregcmdShareableBundle, crate::error::AppError> {
    let (_, expected) = observe_fixture(bundle.path());
    export_observed(bundle, destination.path(), &expected)
}

#[test]
fn synthetic_export_allows_domain_matching_only_static_network_advice() {
    let bundle = super::build_bundle_with_registry_artifact(
        b"Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\n",
    );
    let path = super::super::DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/");
    let status = "AzureAdJoined : YES\nDomainName : NETWORK\n";
    fs::write(bundle.path().join(&path), status).unwrap();
    let finding = |text: &str, root: &str| {
        let result = {
            let _guard = dsregcmd_test_env_lock().lock().unwrap();
            analyze_dsregcmd_blocking(text, Some(root)).unwrap()
        };
        let d = result
            .diagnostics
            .into_iter()
            .find(|d| d.id == "missing-tenant")
            .expect("missing tenant finding");
        (d.category, d.severity, d.evidence, d.related_error_codes)
    };
    let before = finding(status, bundle.path().to_str().unwrap());
    let destination = tempfile::tempdir().unwrap();
    let out = export_fixture(&bundle, &destination).expect("static advice can change");
    let masked = fs::read_to_string(PathBuf::from(&out.bundle_path).join(&path)).unwrap();
    assert!(masked.contains("DomainName : [tenant:"));
    assert!(!masked.to_ascii_uppercase().contains("NETWORK"));
    assert_eq!(finding(&masked, &out.bundle_path), before);
    assert_eq!(
        fs::read_to_string(bundle.path().join(path)).unwrap(),
        status
    );
}

// Directory entries retain their spelling even when lookup ignores case.
fn capture_files(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut paths = Vec::new();
    super::collect_files_for_test(root, &mut paths);
    paths
        .into_iter()
        .map(|path| {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            (name, fs::read(path).unwrap())
        })
        .collect()
}

fn check_transfer(
    bundle: &tempfile::TempDir,
    observed: &DsregcmdExportExpectation,
    verify: impl FnOnce(&str),
) {
    let before = capture_files(bundle.path());
    let destination = tempfile::tempdir().unwrap();
    let result = export_observed(bundle, destination.path(), observed);
    assert!(capture_files(bundle.path()) == before, "capture changed");
    match result {
        Ok(out) => verify(&out.bundle_path),
        Err(error) => {
            assert!(matches!(error, crate::error::AppError::InvalidInput(_)));
            assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
        }
    }
}

fn portable_evidence_fixture() -> tempfile::TempDir {
    let bundle = super::build_shareable_export_fixture();
    fs::write(
        bundle
            .path()
            .join("evidence/registry/proxy-internet-settings.reg"),
        r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]
"ProxyEnable"=dword:00000001
"#,
    )
    .unwrap();
    bundle
}

#[test]
fn synthetic_transfer_sibling_cannot_override_registry_directory_spelling() {
    let bundle = portable_evidence_fixture();
    let proxy = "evidence/registry/proxy-internet-settings.reg";
    let dir = bundle.path().join("evidence/registry");
    fs::write(dir.join("00-notes.txt"), "notes").unwrap();
    let control = tempfile::tempdir().unwrap();
    let (_, observed) = observe_fixture(bundle.path());
    let out =
        export_observed(&bundle, control.path(), &observed).expect("canonical registry exports");
    let expected = capture_files(std::path::Path::new(&out.bundle_path));
    assert!(expected.contains_key(proxy));

    // Force the directory entry to change case even on case-insensitive disks.
    let staging = dir.with_file_name("staging");
    fs::rename(&dir, &staging).unwrap();
    fs::rename(staging, dir.with_file_name("REGISTRY")).unwrap();
    assert!(capture_files(bundle.path()).contains_key("evidence/REGISTRY/00-notes.txt"));
    check_transfer(&bundle, &observed, |root| {
        let actual = capture_files(std::path::Path::new(root));
        assert!(actual.contains_key(proxy), "missing exact path {proxy}");
        assert_eq!(actual[proxy], expected[proxy]);
        assert!(actual
            .keys()
            .any(|p| p.eq_ignore_ascii_case("evidence/registry/00-notes.txt")));
    });
}

fn check_portable_evidence_name(relative: &str) {
    let bundle = portable_evidence_fixture();
    let control = tempfile::tempdir().unwrap();
    let (_, observed) = observe_fixture(bundle.path());
    let out =
        export_observed(&bundle, control.path(), &observed).expect("canonical evidence exports");
    let expected = capture_files(std::path::Path::new(&out.bundle_path));
    assert!(expected.contains_key(relative));

    let file = bundle.path().join(relative);
    let upper = file.with_file_name(file.file_name().unwrap().to_ascii_uppercase());
    let bytes = fs::read(&file).unwrap();
    fs::remove_file(file).unwrap();
    fs::write(upper, bytes).unwrap();
    check_transfer(&bundle, &observed, |root| {
        let actual = capture_files(std::path::Path::new(root));
        assert!(
            actual.contains_key(relative),
            "missing exact path {relative}"
        );
        assert!(
            actual == expected,
            "source casing changed the projected bundle"
        );
    });
}

#[test]
fn synthetic_transfer_uses_portable_proxy_path() {
    check_portable_evidence_name("evidence/registry/proxy-internet-settings.reg");
}

#[test]
fn synthetic_transfer_uses_portable_event_path() {
    check_portable_evidence_name(ARTIFACT_EVENT_LOGS);
}

#[cfg(windows)]
#[test]
fn synthetic_shareable_publication_accepts_direct_uppercase_status_only_when_matched() {
    use super::super::{
        load_dsregcmd_source, DsregcmdPathSourceKind, DSREGCMD_TOP_LEVEL_FALLBACK_FILE,
    };

    let bundle = tempfile::tempdir().unwrap();
    let root = bundle.path();
    fs::write(root.join(super::super::MANIFEST_FILE), "{}").unwrap();
    let canonical = root.join(DSREGCMD_TOP_LEVEL_FALLBACK_FILE);
    let selected = root.join(DSREGCMD_TOP_LEVEL_FALLBACK_FILE.to_ascii_uppercase());
    let status = "AzureAdJoined : NO\nDomainJoined : NO\n";
    fs::write(&selected, status).unwrap();
    let case_insensitive = canonical.try_exists().unwrap();
    if !case_insensitive {
        // Identical text in a distinct file must not establish a bundle match.
        fs::write(&canonical, status).unwrap();
    }

    let path = selected.to_str().unwrap();
    let loaded = load_dsregcmd_source(DsregcmdPathSourceKind::File, path.to_owned()).unwrap();
    assert_eq!(loaded.resolved_path.as_deref(), Some(path));
    assert_eq!(loaded.input, status);
    if !case_insensitive {
        assert!(loaded.bundle_path.is_none());
        return;
    }

    assert_eq!(loaded.bundle_path.as_deref(), root.to_str());
    let result = {
        let _guard = dsregcmd_test_env_lock().lock().unwrap();
        analyze_dsregcmd_blocking(&loaded.input, loaded.bundle_path.as_deref()).unwrap()
    };
    let expected = DsregcmdExportExpectation {
        raw_input: loaded.input,
        evidence_file_path: loaded.evidence_file_path.unwrap(),
        result: serde_json::to_value(result).unwrap(),
    };
    let destination = tempfile::tempdir().unwrap();
    let exported = export_observed(&bundle, destination.path(), &expected)
        .expect("direct selection resolves to the reader's fallback status");
    assert!(PathBuf::from(exported.bundle_path)
        .join(DSREGCMD_TOP_LEVEL_FALLBACK_FILE)
        .is_file());
}

#[test]
fn synthetic_export_status_name_must_resolve_on_disk() {
    let bundle = super::build_shareable_export_fixture();
    let path = super::super::DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/");
    let canonical = bundle.path().join(&path);
    let alternate = canonical.with_file_name("DSREGCMD-STATUS.TXT");
    let control = tempfile::tempdir().unwrap();
    let (_, observed) = observe_fixture(bundle.path());
    export_observed(&bundle, control.path(), &observed).expect("canonical status resolves");
    let status = fs::read(&canonical).unwrap();
    fs::remove_file(&canonical).unwrap();
    fs::write(&alternate, &status).unwrap();
    let case_insensitive = canonical.try_exists().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let result = export_observed(&bundle, destination.path(), &observed);
    if case_insensitive {
        let exported = result.expect("the native reader can resolve this filename");
        assert!(PathBuf::from(exported.bundle_path).join(path).is_file());
    } else {
        assert!(matches!(
            result,
            Err(crate::error::AppError::InvalidInput(_))
        ));
        assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
    }
    assert!(fs::read(alternate).unwrap() == status);
}

fn check_bundle_collision_export(
    bundle: &tempfile::TempDir,
    computer: &str,
    check: impl Fn(&DsregcmdAnalysisResult),
) {
    let status = super::super::DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/");
    check_collision_at(bundle, computer, &status, check);
}

fn check_collision_at(
    bundle: &tempfile::TempDir,
    computer: &str,
    status_path: &str,
    check: impl Fn(&DsregcmdAnalysisResult),
) {
    let root = bundle.path().to_str().unwrap();
    let verify = |path: &str| {
        let status = fs::read_to_string(PathBuf::from(path).join(status_path)).unwrap();
        let analysis = {
            let _guard = dsregcmd_test_env_lock().lock().unwrap();
            analyze_dsregcmd_blocking(&status, Some(path)).expect("analyze the assembled bundle")
        };
        check(&analysis);
    };
    let export = |destination: &tempfile::TempDir| export_fixture(bundle, destination);

    let events_path = bundle.path().join(ARTIFACT_EVENT_LOGS);
    let mut events: serde_json::Value =
        serde_json::from_slice(&fs::read(&events_path).unwrap()).unwrap();
    events["entries"][0]["computer"] = "HELPDESK-LAPTOP02.corp.contoso.com".into();
    super::write_bundle_json(&events_path, &events);

    // The same status exports successfully before changing only the event computer.
    let control = tempfile::tempdir().unwrap();
    let exported = export(&control).expect("export with an unrelated hostname");
    verify(&exported.bundle_path);

    events["entries"][0]["computer"] = computer.into();
    super::write_bundle_json(&events_path, &events);
    verify(root);

    let snapshot = || {
        let mut paths = Vec::new();
        super::collect_files_for_test(bundle.path(), &mut paths);
        paths.sort();
        paths
            .into_iter()
            .map(|path| (fs::read(&path).unwrap(), path))
            .collect::<Vec<_>>()
    };
    let before = snapshot();
    let destination = tempfile::tempdir().unwrap();
    let error = match export(&destination) {
        Err(error) => error,
        Ok(exported) => {
            verify(&exported.bundle_path);
            panic!("expected refusal of a diagnosis-changing collision");
        }
    };
    assert!(matches!(&error, crate::error::AppError::InvalidInput(_)));
    assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
    assert!(snapshot() == before, "the raw capture changed");

    let display = error.to_string();
    let payload = tauri::ipc::InvokeError::from(error).0;
    for message in [display, payload.to_string()] {
        let message = message.to_ascii_lowercase();
        assert!(!message.contains(&computer.to_ascii_lowercase()));
        for path in [bundle.path(), destination.path()] {
            let private_name = path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_ascii_lowercase();
            assert!(!message.contains(&private_name));
        }
    }
}

#[test]
fn synthetic_status_collision_refuses_lost_ad_connectivity_failure() {
    check_status_collision_export(
        "AzureAdJoined : NO\nAD Connectivity Test : FAIL [0x54b]\n",
        "FAIL.corp.contoso.com",
        |raw| {
            assert!(raw
                .diagnostics
                .iter()
                .any(|d| d.id == "ad-connectivity-failed"));
        },
    );
}

#[test]
fn synthetic_status_collision_refuses_displaced_ad_connectivity_detail() {
    check_status_collision_export(
        "AzureAdJoined : NO\nAD Connectivity Test : FAIL HELPDESK-LAPTOP01 [0x54b]\n",
        super::EXPORT_COMPUTER,
        |result| {
            let finding = result
                .diagnostics
                .iter()
                .find(|d| d.id == "ad-connectivity-failed")
                .expect("the AD connectivity failure survives");
            assert!(finding.evidence.iter().any(|line| line == "Detail: 0x54b"));
        },
    );
}

#[test]
fn synthetic_status_collision_refuses_invented_device_auth_failure() {
    check_status_collision_export(
        "AzureAdJoined : YES\nDeviceAuthStatus : SUCCESS\n",
        "SUCCESS.corp.contoso.com",
        |raw| {
            assert!(raw.facts.device_details.device_auth_status.is_some());
            assert!(!raw.diagnostics.iter().any(|d| d.id == "device-auth-failed"));
        },
    );
}

#[test]
fn synthetic_bundle_collision_refuses_lost_proxy_configuration() {
    let bundle = super::build_shareable_export_fixture();
    fs::write(
        bundle
            .path()
            .join("evidence/registry/proxy-internet-settings.reg"),
        r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]
"ProxyEnable"=dword:00000001
"#,
    )
    .unwrap();
    check_bundle_collision_export(&bundle, "PROXYENABLE", |result| {
        assert!(result
            .diagnostics
            .iter()
            .any(|d| d.id == "proxy-configured"));
    });
}

#[test]
fn synthetic_bundle_collision_preserves_device_login() {
    let bundle = super::build_shareable_export_fixture();
    let endpoint = crate::dsregcmd::DsregcmdConnectivityResult {
        endpoint: "https://device.login.microsoftonline.com".into(),
        reachable: false,
        timestamp: "2026-09-18T00:00:00Z".into(),
        ..Default::default()
    };
    super::write_bundle_json(
        &bundle.path().join(super::super::ARTIFACT_ENDPOINT_TESTS),
        &[endpoint],
    );
    check_bundle_collision_export(&bundle, "DEVICE", |result| {
        let has_finding = |id: &str| result.diagnostics.iter().any(|d| d.id == id);
        assert!(has_finding("endpoint-unreachable-device-login"));
        assert!(!has_finding("endpoint-unreachable-login"));
    });
}

#[test]
fn synthetic_bundle_collision_refuses_lost_seamless_sso_failure() {
    let bundle = super::build_shareable_export_fixture();
    let endpoint = crate::dsregcmd::DsregcmdConnectivityResult {
        endpoint: "https://autologon.microsoftazuread-sso.com".into(),
        reachable: false,
        timestamp: "2026-09-18T00:00:00Z".into(),
        ..Default::default()
    };
    super::write_bundle_json(
        &bundle.path().join(super::super::ARTIFACT_ENDPOINT_TESTS),
        &[endpoint],
    );
    check_bundle_collision_export(&bundle, "AUTOLOGON", |result| {
        assert!(result
            .diagnostics
            .iter()
            .any(|d| d.id == "seamless-sso-unreachable"));
    });
}

#[test]
fn synthetic_shareable_publication_refuses_existing_manifest() {
    let output = tempfile::tempdir().unwrap();
    let manifest = output.path().join(super::super::MANIFEST_FILE);
    fs::write(&manifest, "{}").unwrap();
    let sibling = output.path().join("unrelated.txt");
    fs::write(&sibling, "keep").unwrap();
    let artifact = crate::dsregcmd::DsregcmdBundleArtifact {
        relative_path: super::super::DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/"),
        text: "AzureAdJoined : NO\n".into(),
    };

    let result = super::super::write_shareable_bundle(output.path(), &[artifact]);

    assert_eq!(fs::read_to_string(manifest).unwrap(), "{}");
    assert_eq!(fs::read_to_string(sibling).unwrap(), "keep");
    assert!(result.is_err(), "expected a manifest collision to fail");
    assert!(!output.path().join("manifest.pending").try_exists().unwrap());
    assert!(!output.path().join("evidence").try_exists().unwrap());
}

#[cfg(target_os = "linux")]
#[test]
fn synthetic_shareable_publication_nonunicode_alias() {
    use std::os::unix::{ffi::OsStringExt, fs::symlink};

    let bundle = super::build_shareable_export_fixture();
    let parent = tempfile::tempdir().unwrap();
    let destination = parent.path().join(OsString::from_vec(vec![0xff]));
    fs::create_dir(&destination).unwrap();
    let alias = parent.path().join("export");
    symlink(&destination, &alias).unwrap();
    assert!(alias.canonicalize().unwrap().to_str().is_none());

    let (_, observed) = observe_fixture(bundle.path());
    let result = export_observed(&bundle, &alias, &observed);
    assert!(matches!(
        result,
        Err(crate::error::AppError::InvalidInput(_))
    ));
    assert!(fs::read_dir(destination).unwrap().next().is_none());
}

#[test]
fn synthetic_shareable_publication_returns_a_resolvable_sibling_path() {
    let bundle = super::build_shareable_export_fixture();
    let destination = tempfile::tempdir().unwrap();
    let child = destination.path().join("child");
    fs::create_dir(&child).unwrap();
    let (_, observed) = observe_fixture(bundle.path());
    let result = export_observed(&bundle, &child.join(".."), &observed);
    let exported = result.expect("export to an existing sibling destination");
    let returned = PathBuf::from(exported.bundle_path);
    let root = super::super::resolve_canonical_bundle_root_from_folder_path(&returned)
        .expect("the returned path must reopen without caller normalization");
    assert_eq!(
        root.parent().unwrap().canonicalize().unwrap(),
        destination.path().canonicalize().unwrap()
    );
}

#[test]
fn synthetic_shareable_publication_refuses_displaced_analyzed_status() {
    let bundle = tempfile::tempdir().unwrap();
    let root = bundle.path();
    fs::write(root.join(super::super::MANIFEST_FILE), "{}").unwrap();
    fs::write(
        root.join(super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE),
        "AzureAdJoined : NO\nDomainJoined : NO\n",
    )
    .unwrap();
    let (displayed, observed) = observe_fixture(root);
    assert_eq!(
        PathBuf::from(&observed.evidence_file_path),
        root.join(super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE)
    );
    assert_eq!(displayed.facts.join_state.azure_ad_joined, Some(false));

    // While the destination picker is open, a nested status takes priority.
    let nested = root.join(super::super::DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/"));
    fs::create_dir_all(nested.parent().unwrap()).unwrap();
    fs::write(nested, "AzureAdJoined : YES\nDomainJoined : NO\n").unwrap();
    let before = capture_files(root);
    let destination = tempfile::tempdir().unwrap();
    let result = export_observed(&bundle, destination.path(), &observed);
    assert!(
        capture_files(root) == before,
        "the original capture changed"
    );
    if let Ok(exported) = &result {
        let (reopened, _) = observe_fixture(std::path::Path::new(&exported.bundle_path));
        assert_eq!(reopened.facts.join_state.azure_ad_joined, Some(true));
        panic!("published AzureAdJoined YES while the displayed analysis said NO");
    }
    assert!(matches!(
        result,
        Err(crate::error::AppError::InvalidInput(_))
    ));
    assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
}

#[test]
fn synthetic_shareable_publication_refuses_changed_evidence_with_same_status() {
    let bundle = portable_evidence_fixture();
    let root = bundle.path();
    let (displayed, observed) = observe_fixture(root);
    assert!(displayed.proxy_evidence.is_some());
    fs::remove_file(root.join("evidence/registry/proxy-internet-settings.reg")).unwrap();
    let (updated, current) = observe_fixture(root);
    assert!(updated.proxy_evidence.is_none());
    assert_eq!(observed.raw_input, current.raw_input);
    assert_eq!(observed.evidence_file_path, current.evidence_file_path);
    let before = capture_files(root);
    let destination = tempfile::tempdir().unwrap();
    assert!(matches!(
        export_observed(&bundle, destination.path(), &observed),
        Err(crate::error::AppError::InvalidInput(_))
    ));
    assert_eq!(fs::read_dir(destination.path()).unwrap().count(), 0);
    assert!(
        capture_files(root) == before,
        "the original capture changed"
    );
    export_observed(&bundle, destination.path(), &current)
        .expect("a fresh analysis can export the updated evidence");
}

#[test]
fn synthetic_shareable_publication_accepts_unchanged_capture_across_freshness_thresholds() {
    let bundle = tempfile::tempdir().unwrap();
    let root = bundle.path();
    fs::write(root.join(super::super::MANIFEST_FILE), "{}").unwrap();
    let status = root.join(super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE);
    // The parser's fixed recent-interactive capture, evaluated on both sides of 15 minutes.
    let capture = concat!(
        "AzureAdJoined : YES\nDomainJoined : YES\nAzureAdPrt : YES\n",
        "AzureAdPrtUpdateTime : 2026-03-10 10:30:00.000 UTC\n",
        "Client Time : 2026-03-10 10:30:00.000 UTC\n",
        "User Context : UN-ELEVATED User\nSessionIsNotRemote : YES\n",
    );
    fs::write(&status, capture).unwrap();
    let evidence = {
        let _guard = dsregcmd_test_env_lock().lock().unwrap();
        super::super::load_bundle_evidence(root.to_str().unwrap())
    };
    let captured: jiff::Timestamp = "2026-03-10T10:30:00Z".parse().unwrap();
    let before = capture_files(root);
    for (minutes, confidence) in [(15, "high"), (16, "medium"), (1441, "low")] {
        let evaluated = captured + jiff::SignedDuration::from_secs(minutes * 60);
        let displayed =
            crate::dsregcmd::analyze_text_with_evidence(capture, evidence.clone(), evaluated)
                .unwrap();
        let expected = DsregcmdExportExpectation {
            raw_input: capture.into(),
            evidence_file_path: status.to_str().unwrap().to_owned(),
            result: serde_json::to_value(displayed).unwrap(),
        };
        assert_eq!(expected.result["derived"]["captureConfidence"], confidence);
        let destination = tempfile::tempdir().unwrap();
        let exported = export_observed(&bundle, destination.path(), &expected)
            .expect("elapsed time alone must not invalidate the displayed analysis");
        assert!(PathBuf::from(exported.bundle_path)
            .join(super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE)
            .is_file());
        assert!(
            capture_files(root) == before,
            "the original capture changed"
        );
    }
}

#[test]
fn synthetic_shareable_publication_accepts_whole_prt_age_from_javascript() {
    let bundle = tempfile::tempdir().unwrap();
    let root = bundle.path();
    fs::write(root.join(super::super::MANIFEST_FILE), "{}").unwrap();
    fs::write(
        root.join(super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE),
        concat!(
            "AzureAdJoined : YES\nAzureAdPrt : YES\n",
            "AzureAdPrtUpdateTime : 2025-03-10 09:30:00.000 UTC\n",
            "Client Time : 2025-03-10 10:30:00.000 UTC\n",
        ),
    )
    .unwrap();
    let (displayed, mut expected) = observe_fixture(root);
    assert_eq!(displayed.derived.prt_age_hours, Some(1.0));

    // JSON.stringify sends a whole-valued age without the fractional part.
    expected.result["derived"]["prtAgeHours"] = serde_json::json!(1);
    let accepted = tempfile::tempdir().unwrap();
    export_observed(&bundle, accepted.path(), &expected)
        .expect("same PRT age after the JavaScript round trip");

    expected.result["derived"]["prtAgeHours"] = serde_json::json!(2);
    let refused = tempfile::tempdir().unwrap();
    assert!(matches!(
        export_observed(&bundle, refused.path(), &expected),
        Err(crate::error::AppError::InvalidInput(_))
    ));
    assert_eq!(fs::read_dir(refused.path()).unwrap().count(), 0);
}

#[test]
fn synthetic_shareable_publication_does_not_invent_a_live_source() {
    let bundle = super::build_shareable_export_fixture();
    fs::write(bundle.path().join(super::super::MANIFEST_FILE), "{}").unwrap();
    let destination = tempfile::tempdir().unwrap();
    let exported = export_fixture(&bundle, &destination).expect("export imported evidence");
    let path = PathBuf::from(exported.bundle_path).join(super::super::MANIFEST_FILE);
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest["manifestPath"], super::super::MANIFEST_FILE);
    assert_eq!(manifest["projection"], "dsregcmd-redacted");
    assert_ne!(manifest["source"], "live-dsregcmd-capture");
}

#[test]
fn synthetic_shareable_export_refuses_existing_projected_artifact() {
    let output = tempfile::tempdir().expect("create export folder");
    let artifact = crate::dsregcmd::DsregcmdBundleArtifact {
        relative_path: super::super::DSREGCMD_TOP_LEVEL_FALLBACK_FILE.into(),
        text: "replacement".into(),
    };
    let path = output.path().join(&artifact.relative_path);
    fs::write(&path, "first evidence").expect("seed projected artifact");

    let result = super::super::write_shareable_bundle(output.path(), &[artifact]);

    assert!(result.is_err(), "expected an artifact collision to fail");
    assert!(!output.path().join(super::super::MANIFEST_FILE).exists());
    assert_eq!(
        fs::read_to_string(path).expect("read original artifact"),
        "first evidence"
    );
}

#[test]
fn synthetic_shareable_write_error_keeps_private_paths_out() {
    let parent = tempfile::tempdir().unwrap();
    let destination = parent.path().join("private-destination-645");
    let artifact = crate::dsregcmd::DsregcmdBundleArtifact {
        relative_path: "private-artifact-645.txt".into(),
        text: String::new(),
    };
    fs::create_dir_all(destination.join(&artifact.relative_path)).unwrap();

    let error = super::super::write_shareable_bundle(&destination, &[artifact])
        .expect_err("a directory occupies the projected artifact path");
    assert!(matches!(&error, crate::error::AppError::Internal(_)));
    let display = error.to_string();
    let payload = tauri::ipc::InvokeError::from(error).0;
    for message in [display, payload.to_string()] {
        assert!(!message.contains("private-destination-645"));
        assert!(!message.contains("private-artifact-645.txt"));
    }
}

#[test]
fn synthetic_capture_configuration_requires_two_nonempty_paths_or_both_unset() {
    assert!(matches!(capture_paths(None, None), Ok(None)));
    assert!(capture_paths(Some("status".into()), None).is_err());
    assert!(capture_paths(None, Some("events".into())).is_err());
    assert!(capture_paths(Some("".into()), Some("".into())).is_err());
    assert!(capture_paths(Some("".into()), Some("events".into())).is_err());
    assert!(matches!(
        capture_paths(Some("status".into()), Some("events".into())),
        Ok(Some(_))
    ));
}

#[test]
fn synthetic_bundle_report_requires_comparable_evidence() {
    let mut result = analyze_bundle(
        DSREGCMD_SAMPLE,
        vec![synthetic_entry(
            EventLogSeverity::Information,
            "Join pending, status 0x801c03f2.",
        )],
    )
    .expect("analyze synthetic event evidence");
    assert_eq!(code_report(&result).err(), Some(MISSING_SEVERITY));

    let entry = &mut result.event_log_analysis.as_mut().unwrap().entries[0];
    entry.severity = EventLogSeverity::Warning;
    entry.message = "Join pending, status 0x80070005; RegistrationInstanceKey: 2149319666.".into();
    assert_eq!(code_report(&result).err(), Some(MISSING_COMPARISON));

    let entry = &mut result.event_log_analysis.as_mut().unwrap().entries[0];
    entry.message = "Join pending, status 2149319666.".into();
    let report = code_report(&result).expect("a comparable decimal form can have zero links");
    assert_eq!(report.linked_pair_count, 0);
    assert_eq!(report.comparable_pair_count, 1);
    assert_eq!(report.unlinked_forms, [0, 0, 1]);

    for diagnostic in &mut result.diagnostics {
        diagnostic.related_error_codes.clear();
    }
    assert_eq!(code_report(&result).err(), Some(MISSING_DIAGNOSTICS));
}
