#[cfg(target_os = "windows")]
use crate::dsregcmd::connectivity;
use crate::dsregcmd::{registry, DsregcmdAnalysisResult};

use serde::{Deserialize, Serialize};
#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "windows")]
use std::fs::{self, File};
#[cfg(target_os = "windows")]
use std::os::windows::ffi::OsStrExt;
#[cfg(target_os = "windows")]
use std::os::windows::io::AsRawHandle;
use std::path::Path;
#[cfg(target_os = "windows")]
use std::path::PathBuf;
#[cfg(target_os = "windows")]
use std::ptr::{null, null_mut};
#[cfg(any(target_os = "windows", debug_assertions, test))]
use std::time::Duration;
#[cfg(target_os = "windows")]
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DsregcmdCaptureResult {
    pub input: String,
    pub bundle_path: Option<String>,
    pub evidence_file_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DsregcmdPathSourceKind {
    File,
    Folder,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DsregcmdResolvedSource {
    pub input: String,
    pub bundle_path: Option<String>,
    pub resolved_path: Option<String>,
    pub evidence_file_path: Option<String>,
}

#[tauri::command]
pub async fn analyze_dsregcmd(
    input: String,
    bundle_path: Option<String>,
) -> Result<DsregcmdAnalysisResult, crate::error::AppError> {
    // The whole analysis path is blocking work: plain-text parsing is CPU
    // bound and the bundle path performs synchronous filesystem walks plus
    // connectivity and SCP probes. Run it on the blocking pool so the
    // command thread stays free for every other IPC call while the analysis
    // is in flight (issue #627).
    tokio::task::spawn_blocking(move || analyze_dsregcmd_blocking(&input, bundle_path.as_deref()))
        .await
        .map_err(|join_error| {
            crate::error::AppError::Internal(format!(
                "DsRegCmd analysis worker failed: {}",
                join_error
            ))
        })?
}

fn analyze_dsregcmd_blocking(
    input: &str,
    bundle_path: Option<&str>,
) -> Result<DsregcmdAnalysisResult, crate::error::AppError> {
    log::info!(
        "event=dsregcmd_analysis_start input_chars={} input_lines={}",
        input.len(),
        input.lines().count()
    );

    // The evidence is read here because this crate owns the I/O; the assembly
    // and the projection happen in the parser crate, so the value that leaves
    // this command is the published one and neither the workspace nor a file it
    // writes can obtain an unprojected analysis to copy (issue #556).
    //
    // The readers behind `load_bundle_evidence` are also what the responsiveness
    // measurement slows down, so each of them keeps its own simulated-I/O hook
    // (issue #627).
    let evidence = bundle_path.map(load_bundle_evidence).unwrap_or_default();

    let result =
        crate::dsregcmd::analyze_text_with_evidence(input, evidence, jiff::Timestamp::now())?;

    log::info!(
        "event=dsregcmd_analysis_complete diagnostics_count={} join_type={:?}",
        result.diagnostics.len(),
        result.derived.join_type
    );

    Ok(result)
}

/// Read every evidence artifact a capture bundle holds.
///
/// Each artifact has its own reader, and each reader is slowed down on its own
/// by [`simulate_bundle_io_delay`], so the responsiveness measurement can
/// attribute a stall to a named reader rather than to "the bundle path".
fn load_bundle_evidence(bundle_path: &str) -> crate::dsregcmd::DsregcmdBundleEvidence {
    let bundle = Path::new(bundle_path);

    simulate_bundle_io_delay("bundle-policy-evidence");
    let policy_evidence = registry::load_whfb_policy_evidence(bundle);
    simulate_bundle_io_delay("bundle-os-version-evidence");
    let os_version = registry::load_os_version_evidence(bundle);
    simulate_bundle_io_delay("bundle-proxy-evidence");
    let proxy_evidence = registry::load_proxy_evidence(bundle);
    simulate_bundle_io_delay("bundle-enrollment-evidence");
    let enrollment_evidence = registry::load_enrollment_evidence(bundle);
    simulate_bundle_io_delay("bundle-active-evidence");
    let active_evidence = load_active_evidence_from_bundle(bundle);
    simulate_bundle_io_delay("bundle-scheduled-task-evidence");
    let scheduled_task_evidence = load_scheduled_task_evidence_from_bundle(bundle);
    simulate_bundle_io_delay("bundle-event-log-analysis");
    let event_log_analysis = load_event_log_from_bundle(bundle);

    crate::dsregcmd::DsregcmdBundleEvidence {
        policy_evidence,
        os_version,
        proxy_evidence,
        enrollment_evidence,
        active_evidence,
        scheduled_task_evidence,
        event_log_analysis,
    }
}

/// Project raw `dsregcmd /status` text for an egress path that holds the
/// capture itself rather than an analysis of it.
///
/// The workspace's "copy status text" clipboard path is the one place this lane
/// publishes the capture text, and the frontend has to hold that text to display
/// it and to hand it back for analysis, so it cannot be handed a projected copy
/// to publish instead. Masking at the clipboard call site would be the per-lane
/// hygiene rule issue #556 rejects; the workspace asks for the projection here
/// instead, and the projection itself is the crate's.
#[tauri::command]
pub fn redact_dsregcmd_status_text(input: String) -> String {
    crate::dsregcmd::redacted_status_text(&input)
}

/// How many simulated I/O stages have started.
///
/// A count is what makes a responsiveness assertion about *the moment*: a task
/// created during one stage has to complete before the next begins, which a thread
/// asleep inside a stage cannot allow.
#[cfg(test)]
static SIMULATED_BUNDLE_IO_STAGES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// A gate a test can hold the next simulated stage open with.
///
/// A sleep models slow storage but not *observable* slow storage: a test inside the
/// same runtime cannot ask anything while the thread is asleep in it. A gate lets the
/// assertion happen while the stage is still running.
#[cfg(test)]
static SIMULATED_BUNDLE_IO_GATE: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>> =
    std::sync::Mutex::new(None);

/// Read by the responsiveness test, so they exist for tests only.
#[cfg(test)]
fn simulated_bundle_io_stages_entered() -> usize {
    SIMULATED_BUNDLE_IO_STAGES.load(std::sync::atomic::Ordering::SeqCst)
}

/// Hold the next simulated stage until the returned sender fires.
#[cfg(test)]
fn hold_next_simulated_bundle_io_stage() -> std::sync::mpsc::Sender<()> {
    let (release, hold) = std::sync::mpsc::channel();
    *SIMULATED_BUNDLE_IO_GATE.lock().expect("lock the gate") = Some(hold);
    release
}

#[cfg(any(debug_assertions, test))]
fn simulate_bundle_io_delay(stage: &str) {
    let delay_ms = std::env::var("CMTRACE_SIMULATE_BUNDLE_IO_MS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .unwrap_or(0);

    if delay_ms == 0 {
        return;
    }

    // A test synchronization point: a stage being *in progress* is the moment the
    // assertion about responsiveness is about, and a counter is the smallest way to
    // observe it from outside.
    #[cfg(test)]
    {
        SIMULATED_BUNDLE_IO_STAGES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

        // A held stage waits for the test rather than for the clock. Taken under the
        // env guard, which every bundle analysis in this module holds, so the stage a
        // test gates is the stage its own analysis entered.
        let held = SIMULATED_BUNDLE_IO_GATE
            .lock()
            .ok()
            .and_then(|mut gate| gate.take());
        if let Some(hold) = held {
            hold.recv_timeout(Duration::from_secs(30))
                .expect("release the simulated I/O stage within 30s");
        }
    }

    log::debug!(
        "event=dsregcmd_simulated_bundle_io stage={} delay_ms={}",
        stage,
        delay_ms
    );
    std::thread::sleep(Duration::from_millis(delay_ms));
}

#[cfg(not(any(debug_assertions, test)))]
fn simulate_bundle_io_delay(_stage: &str) {}

fn load_active_evidence_from_bundle(
    bundle_path: &Path,
) -> Option<crate::dsregcmd::DsregcmdActiveEvidence> {
    let connectivity_dir = bundle_path.join("evidence").join("connectivity");

    let tests_path = connectivity_dir.join("endpoint-tests.json");
    let scp_path = connectivity_dir.join("scp-query.json");

    let connectivity_tests: Vec<crate::dsregcmd::DsregcmdConnectivityResult> =
        match std::fs::read_to_string(&tests_path) {
            Ok(json) => match serde_json::from_str(&json) {
                Ok(tests) => tests,
                Err(error) => {
                    log::warn!(
                        "event=dsregcmd_connectivity_tests_parse_failed path={} error={}",
                        ARTIFACT_ENDPOINT_TESTS,
                        error
                    );
                    Vec::new()
                }
            },
            Err(_) => Vec::new(),
        };

    let scp_query: Option<crate::dsregcmd::DsregcmdScpQueryResult> =
        match std::fs::read_to_string(&scp_path) {
            Ok(json) => match serde_json::from_str(&json) {
                Ok(query) => Some(query),
                Err(error) => {
                    log::warn!(
                        "event=dsregcmd_scp_query_parse_failed path={} error={}",
                        ARTIFACT_SCP_QUERY,
                        error
                    );
                    None
                }
            },
            Err(_) => None,
        };

    if connectivity_tests.is_empty() && scp_query.is_none() {
        return None;
    }

    Some(crate::dsregcmd::DsregcmdActiveEvidence {
        connectivity_tests,
        scp_query,
    })
}

fn load_event_log_from_bundle(
    bundle_path: &Path,
) -> Option<crate::intune::apps::windows::ime::models::EventLogAnalysis> {
    let path = bundle_path
        .join("evidence")
        .join("event-logs")
        .join("dsregcmd-events.json");
    match std::fs::read_to_string(&path) {
        Ok(json) => match serde_json::from_str(&json) {
            Ok(analysis) => Some(analysis),
            Err(error) => {
                log::warn!(
                    "event=dsregcmd_event_log_parse_failed path={} error={}",
                    ARTIFACT_EVENT_LOGS,
                    error
                );
                None
            }
        },
        Err(_) => None,
    }
}

fn load_scheduled_task_evidence_from_bundle(
    bundle_path: &Path,
) -> Option<crate::dsregcmd::DsregcmdScheduledTaskEvidence> {
    let path = bundle_path
        .join("evidence")
        .join("scheduled-tasks")
        .join("enterprise-mgmt-tasks.json");
    match std::fs::read_to_string(&path) {
        Ok(json) => match serde_json::from_str(&json) {
            Ok(evidence) => Some(evidence),
            Err(error) => {
                log::warn!(
                    "event=dsregcmd_scheduled_tasks_parse_failed path={} error={}",
                    ARTIFACT_SCHEDULED_TASKS,
                    error
                );
                None
            }
        },
        Err(_) => None,
    }
}

#[tauri::command]
pub async fn capture_dsregcmd() -> Result<DsregcmdCaptureResult, crate::error::AppError> {
    // Live capture shells out to dsregcmd.exe and then stages the bundle,
    // which exports registry evidence, runs live connectivity and SCP
    // diagnostics, collects event logs, and shells out again for scheduled
    // tasks. It is the same blocking class as the bundle analysis readers,
    // so it moves off the command thread alongside them (issue #627).
    tokio::task::spawn_blocking(capture_dsregcmd_impl)
        .await
        .map_err(|join_error| {
            crate::error::AppError::Internal(format!(
                "DsRegCmd capture worker failed: {}",
                join_error
            ))
        })?
}

#[tauri::command]
pub fn load_dsregcmd_source(
    kind: DsregcmdPathSourceKind,
    path: String,
) -> Result<DsregcmdResolvedSource, crate::error::AppError> {
    load_dsregcmd_source_impl(kind, Path::new(&path))
}

#[cfg(target_os = "windows")]
fn capture_dsregcmd_impl() -> Result<DsregcmdCaptureResult, crate::error::AppError> {
    log::info!("event=dsregcmd_capture_start platform=windows");

    cleanup_old_capture_bundles();

    let dsregcmd_path = resolve_system32_binary("dsregcmd.exe")?;
    verify_dsregcmd_signature(&dsregcmd_path)?;

    let output = crate::process_util::hidden_command(&dsregcmd_path)
        .arg("/status")
        .output()
        .map_err(|error| {
            crate::error::AppError::Internal(format!(
                "Failed to execute '{}' /status: {}",
                dsregcmd_path.display(),
                error
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let exit_code = output.status.code().unwrap_or_default();
        return Err(crate::error::AppError::Internal(if stderr.is_empty() {
            format!("dsregcmd.exe /status failed with exit code {}", exit_code)
        } else {
            format!(
                "dsregcmd.exe /status failed with exit code {}: {}",
                exit_code, stderr
            )
        }));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let capture_bundle = stage_live_capture_bundle(&stdout)?;

    log::info!(
        "event=dsregcmd_capture_complete platform=windows stdout_chars={} stdout_lines={} bundle_path={}",
        stdout.len(),
        stdout.lines().count(),
        capture_bundle.bundle_path.display()
    );

    Ok(DsregcmdCaptureResult {
        input: stdout,
        bundle_path: Some(capture_bundle.bundle_path.to_string_lossy().to_string()),
        evidence_file_path: Some(
            capture_bundle
                .evidence_file_path
                .to_string_lossy()
                .to_string(),
        ),
    })
}

#[cfg(not(target_os = "windows"))]
fn capture_dsregcmd_impl() -> Result<DsregcmdCaptureResult, crate::error::AppError> {
    Err(crate::error::AppError::PlatformUnsupported(
        "dsregcmd capture is only supported on Windows.".to_string(),
    ))
}

#[cfg(target_os = "windows")]
fn load_dsregcmd_source_impl(
    kind: DsregcmdPathSourceKind,
    path: &Path,
) -> Result<DsregcmdResolvedSource, crate::error::AppError> {
    match kind {
        DsregcmdPathSourceKind::File => {
            let input = fs::read_to_string(path).map_err(|error| {
                crate::error::AppError::Internal(format!(
                    "Failed to read the dsregcmd file '{}': {}",
                    path.display(),
                    error
                ))
            })?;
            let bundle_path = resolve_bundle_root_from_file_path(path)
                .map(|value| value.to_string_lossy().to_string());
            Ok(DsregcmdResolvedSource {
                input,
                bundle_path,
                resolved_path: Some(path.to_string_lossy().to_string()),
                evidence_file_path: Some(path.to_string_lossy().to_string()),
            })
        }
        DsregcmdPathSourceKind::Folder => {
            let (bundle_path, evidence_file_path) = resolve_folder_bundle_evidence(path)?;
            let input = fs::read_to_string(&evidence_file_path).map_err(|error| {
                crate::error::AppError::Internal(format!(
                    "Failed to read the dsregcmd evidence file '{}': {}",
                    evidence_file_path.display(),
                    error
                ))
            })?;
            Ok(DsregcmdResolvedSource {
                input,
                bundle_path: Some(bundle_path.to_string_lossy().to_string()),
                resolved_path: Some(evidence_file_path.to_string_lossy().to_string()),
                evidence_file_path: Some(evidence_file_path.to_string_lossy().to_string()),
            })
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn load_dsregcmd_source_impl(
    _kind: DsregcmdPathSourceKind,
    _path: &Path,
) -> Result<DsregcmdResolvedSource, crate::error::AppError> {
    Err(crate::error::AppError::PlatformUnsupported(
        "dsregcmd source loading is only supported on Windows.".to_string(),
    ))
}

#[cfg(target_os = "windows")]
struct LiveCaptureBundle {
    bundle_path: PathBuf,
    evidence_file_path: PathBuf,
}

#[cfg(target_os = "windows")]
struct RegistryExportSpec {
    key_path: &'static str,
    file_name: &'static str,
}

#[cfg(target_os = "windows")]
const LIVE_CAPTURE_REGISTRY_EXPORTS: &[RegistryExportSpec] = &[
    RegistryExportSpec {
        key_path: r"HKLM\SOFTWARE\Microsoft\PolicyManager\Current\Device",
        file_name: "policymanager-device.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\SOFTWARE\Microsoft\PolicyManager\Providers",
        file_name: "policymanager-providers.reg",
    },
    RegistryExportSpec {
        key_path: r"HKCU\Software\Policies",
        file_name: "hkcu-policies.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\Software\Policies",
        file_name: "hklm-policies.reg",
    },
    RegistryExportSpec {
        key_path: r"HKCU\Software\Microsoft\Policies",
        file_name: "hkcu-microsoft-policies.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\Software\Microsoft\Policies",
        file_name: "hklm-microsoft-policies.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo",
        file_name: "cdj-joininfo.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ\AAD",
        file_name: "cdj-aad.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        file_name: "os-version.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc\Parameters\Connections",
        file_name: "proxy-connections.reg",
    },
    RegistryExportSpec {
        key_path: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        file_name: "proxy-internet-settings.reg",
    },
    RegistryExportSpec {
        key_path: r"HKLM\SOFTWARE\Microsoft\Enrollments",
        file_name: "enrollments.reg",
    },
];

#[cfg(target_os = "windows")]
const DSREGCMD_EVIDENCE_RELATIVE_PATH: [&str; 3] =
    ["evidence", "command-output", "dsregcmd-status.txt"];
#[cfg(target_os = "windows")]
const DSREGCMD_TOP_LEVEL_FALLBACK_FILE: &str = "dsregcmd-status.txt";
#[cfg(target_os = "windows")]
const MANIFEST_FILE: &str = "manifest.json";
#[cfg(target_os = "windows")]
const EVIDENCE_FOLDER_NAME: &str = "evidence";
#[cfg(target_os = "windows")]
const COMMAND_OUTPUT_FOLDER_NAME: &str = "command-output";

// The bundle-relative name each evidence reader logs when its artifact does not
// parse. Not the path it was read from: `tauri_plugin_log` persists these
// warnings in the OS application log directory, so an absolute path there
// carries the user profile component of whoever ran the capture, and an
// application log attached to a support case would expose it.
const ARTIFACT_ENDPOINT_TESTS: &str = "evidence/connectivity/endpoint-tests.json";
const ARTIFACT_SCP_QUERY: &str = "evidence/connectivity/scp-query.json";
const ARTIFACT_EVENT_LOGS: &str = "evidence/event-logs/dsregcmd-events.json";
const ARTIFACT_SCHEDULED_TASKS: &str = "evidence/scheduled-tasks/enterprise-mgmt-tasks.json";

/// Stage the live capture into its bundle.
///
/// The bundle is this lane's working store, not its export: it lives under the
/// OS temp root (`create_capture_bundle_root`), and every file in it is an input
/// the analyzer reads back — the captured `dsregcmd /status` text through
/// `load_dsregcmd_source`, the connectivity, SCP and event-log evidence through
/// `load_bundle_evidence`, and the same command output again through the ESP
/// lane's bundle reader. It is written as captured for exactly that reason:
/// masking it here would change what those readers conclude rather than what
/// anyone publishes (a projected `User Identity` cannot fire
/// `builtin-admin-cannot-join`, a projected SCP domain cannot be compared with
/// the tenant the capture reports, and a projected device id changes the ESP
/// identity fingerprint). The projection belongs at the boundary that publishes
/// a value, which for this lane is `analyze_text_with_evidence` and
/// `redacted_status_text`. The folder is not private, though: its path is handed
/// to the frontend, the sidebar renders it, and a support engineer can open or
/// archive it — so any path that hands this bundle, or a file in it, to a user
/// or another machine must project that content first, and the residual gap is
/// recorded in the pull request rather than implied away here.
#[cfg(target_os = "windows")]
fn stage_live_capture_bundle(stdout: &str) -> Result<LiveCaptureBundle, crate::error::AppError> {
    let bundle_path = create_capture_bundle_root()?;
    let evidence_command_output = bundle_path.join("evidence").join("command-output");
    let evidence_registry = bundle_path.join("evidence").join("registry");
    fs::create_dir_all(&evidence_command_output).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to create the live capture command-output folder '{}': {}",
            evidence_command_output.display(),
            error
        ))
    })?;
    fs::create_dir_all(&evidence_registry).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to create the live capture registry folder '{}': {}",
            evidence_registry.display(),
            error
        ))
    })?;

    let evidence_file_path = evidence_command_output.join("dsregcmd-status.txt");
    fs::write(&evidence_file_path, stdout).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to write the live dsregcmd capture to '{}': {}",
            evidence_file_path.display(),
            error
        ))
    })?;

    let manifest_path = bundle_path.join("manifest.json");
    fs::write(
        &manifest_path,
        "{\n  \"manifestPath\": \"manifest.json\",\n  \"source\": \"live-dsregcmd-capture\"\n}\n",
    )
    .map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to write the live capture manifest '{}': {}",
            manifest_path.display(),
            error
        ))
    })?;

    simulate_bundle_io_delay("capture-registry-export");
    export_live_registry_evidence(&evidence_registry);

    // Phase 3: Active diagnostics (connectivity + SCP)
    let evidence_connectivity = bundle_path.join("evidence").join("connectivity");
    fs::create_dir_all(&evidence_connectivity).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to create the live capture's connectivity evidence directory '{}': {}",
            evidence_connectivity.display(),
            error
        ))
    })?;
    simulate_bundle_io_delay("capture-active-diagnostics");
    let active_evidence = connectivity::run_active_diagnostics();
    write_evidence_json(
        &evidence_connectivity.join("endpoint-tests.json"),
        &active_evidence.connectivity_tests,
    )?;
    if let Some(ref scp) = active_evidence.scp_query {
        write_evidence_json(&evidence_connectivity.join("scp-query.json"), scp)?;
    }

    // Phase 4: Event log collection
    simulate_bundle_io_delay("capture-event-log-collection");
    let event_log_analysis = crate::dsregcmd::event_logs::collect_dsregcmd_event_logs();
    if let Some(ref analysis) = event_log_analysis {
        let evidence_event_logs = bundle_path.join("evidence").join("event-logs");
        fs::create_dir_all(&evidence_event_logs).map_err(|error| {
            crate::error::AppError::Internal(format!(
                "Failed to create the live capture's event-log evidence directory '{}': {}",
                evidence_event_logs.display(),
                error
            ))
        })?;
        write_evidence_json(&evidence_event_logs.join("dsregcmd-events.json"), analysis)?;
    }

    // Phase 5: Scheduled task evidence (EnterpriseMgmt GUIDs), written only for
    // an assessable capture.
    simulate_bundle_io_delay("capture-scheduled-task-evidence");
    write_scheduled_task_evidence(&bundle_path, collect_enterprise_mgmt_task_guids().as_ref())?;

    Ok(LiveCaptureBundle {
        bundle_path,
        evidence_file_path,
    })
}

/// Serialize and write one evidence value, propagating either failure so an
/// incomplete capture is not reported as successful. The manifest write above
/// already propagates its own failure.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn write_evidence_json<T: serde::Serialize>(
    path: &std::path::Path,
    value: &T,
) -> Result<(), crate::error::AppError> {
    let json = serde_json::to_string_pretty(value).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to serialize the live capture evidence '{}': {}",
            path.display(),
            error
        ))
    })?;
    std::fs::write(path, json).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to write the live capture evidence '{}': {}",
            path.display(),
            error
        ))
    })
}

/// Write the EnterpriseMgmt task evidence of a live capture, and return
/// whether it was written.
///
/// Only an assessable capture (`Some`, see `classify_enterprise_mgmt_tasks`) is
/// written, and its list may be empty. A missing, failed or unrecognized query
/// (`None`) writes nothing, so the bundle reads it as not collected rather than
/// as "no tasks".
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn write_scheduled_task_evidence(
    bundle_path: &Path,
    evidence: Option<&crate::dsregcmd::DsregcmdScheduledTaskEvidence>,
) -> Result<bool, crate::error::AppError> {
    let Some(evidence) = evidence else {
        return Ok(false);
    };
    let directory = bundle_path.join("evidence").join("scheduled-tasks");
    std::fs::create_dir_all(&directory).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to create the live capture's scheduled-task evidence directory '{}': {}",
            directory.display(),
            error
        ))
    })?;
    write_evidence_json(&directory.join("enterprise-mgmt-tasks.json"), evidence)?;
    Ok(true)
}

#[cfg(target_os = "windows")]
fn resolve_bundle_root_from_file_path(path: &Path) -> Option<PathBuf> {
    let mut candidate = path.parent();

    while let Some(directory) = candidate {
        if directory.join(MANIFEST_FILE).is_file() {
            return Some(directory.to_path_buf());
        }

        candidate = directory.parent();
    }

    None
}

#[cfg(target_os = "windows")]
fn resolve_folder_bundle_evidence(
    folder_path: &Path,
) -> Result<(PathBuf, PathBuf), crate::error::AppError> {
    let bundle_root = resolve_canonical_bundle_root_from_folder_path(folder_path).ok_or_else(|| {
        crate::error::AppError::InvalidInput("Selected folder is not a supported dsregcmd evidence bundle location. Choose the bundle root, the bundle's evidence folder, or the bundle's command-output folder.".to_string())
    })?;

    let evidence_file_path = DSREGCMD_EVIDENCE_RELATIVE_PATH
        .iter()
        .fold(bundle_root.clone(), |path, segment| path.join(segment));
    if evidence_file_path.is_file() {
        return Ok((bundle_root, evidence_file_path));
    }

    let top_level_path = bundle_root.join(DSREGCMD_TOP_LEVEL_FALLBACK_FILE);
    if top_level_path.is_file() {
        return Ok((bundle_root, top_level_path));
    }

    Err(crate::error::AppError::InvalidInput(format!(
        "Resolved bundle root does not contain dsregcmd evidence. Expected '{}' or '{}'.",
        DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/"),
        DSREGCMD_TOP_LEVEL_FALLBACK_FILE
    )))
}

#[cfg(target_os = "windows")]
fn resolve_canonical_bundle_root_from_folder_path(folder_path: &Path) -> Option<PathBuf> {
    if folder_path.join(MANIFEST_FILE).is_file() {
        return Some(folder_path.to_path_buf());
    }

    if path_ends_with_directory(folder_path, COMMAND_OUTPUT_FOLDER_NAME) {
        let bundle_root = folder_path.parent().and_then(Path::parent);
        if let Some(bundle_root) = bundle_root {
            if bundle_root.join(MANIFEST_FILE).is_file() {
                return Some(bundle_root.to_path_buf());
            }
        }
    }

    if path_ends_with_directory(folder_path, EVIDENCE_FOLDER_NAME) {
        if let Some(bundle_root) = folder_path.parent() {
            if bundle_root.join(MANIFEST_FILE).is_file() {
                return Some(bundle_root.to_path_buf());
            }
        }
    }

    let mut candidate = Some(folder_path);
    while let Some(directory) = candidate {
        if directory.join(MANIFEST_FILE).is_file() {
            return Some(directory.to_path_buf());
        }

        candidate = directory.parent();
    }

    None
}

#[cfg(target_os = "windows")]
fn path_ends_with_directory(path: &Path, directory_name: &str) -> bool {
    path.file_name()
        .and_then(|value| value.to_str())
        .map(|value| value.eq_ignore_ascii_case(directory_name))
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn create_capture_bundle_root() -> Result<PathBuf, crate::error::AppError> {
    let temp_root = std::env::temp_dir();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_millis();
    let bundle_path = temp_root.join(format!(
        "cmtraceopen-dsregcmd-capture-{}-{}",
        std::process::id(),
        timestamp
    ));
    fs::create_dir_all(&bundle_path).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to create the live capture bundle root '{}': {}",
            bundle_path.display(),
            error
        ))
    })?;
    Ok(bundle_path)
}

#[cfg(target_os = "windows")]
fn export_live_registry_evidence(registry_root: &Path) {
    let Ok(reg_path) = resolve_system32_binary("reg.exe") else {
        log::warn!(
            "event=dsregcmd_registry_export_skipped reason=reg_not_found registry_root={}",
            registry_root.display()
        );
        return;
    };

    for export in LIVE_CAPTURE_REGISTRY_EXPORTS {
        let output_path = registry_root.join(export.file_name);
        let outcome = crate::process_util::hidden_command(&reg_path)
            .args([
                "export",
                export.key_path,
                &output_path.to_string_lossy(),
                "/y",
            ])
            .output();
        settle_registry_export(export.key_path, &output_path, outcome);
    }
}

/// Keep or discard one `reg export` output file from the command's outcome,
/// and return whether it was kept.
///
/// Only a successful exit keeps the file. A non-zero exit or a failure to start
/// discards it: a failed export can leave a partial file, and a partial
/// Enrollments export would parse as "no enrollment". With the file gone, the
/// registry readers see the artifact as not collected (`None`, #883). The live
/// capture calls this for every export, so this is the whole decision and the
/// tests exercise it on every host.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn settle_registry_export(
    key_path: &str,
    output_path: &Path,
    outcome: std::io::Result<std::process::Output>,
) -> bool {
    match outcome {
        Ok(output) if output.status.success() => {
            log::info!(
                "event=dsregcmd_registry_export_complete key={} file={}",
                key_path,
                output_path.display()
            );
            true
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            log::error!(
                "event=dsregcmd_registry_export_failed key={} file={} exit_code={} stderr={}",
                key_path,
                output_path.display(),
                output.status.code().unwrap_or_default(),
                stderr
            );
            discard_failed_registry_export(output_path);
            false
        }
        Err(error) => {
            log::error!(
                "event=dsregcmd_registry_export_failed key={} file={} error={}",
                key_path,
                output_path.display(),
                error
            );
            discard_failed_registry_export(output_path);
            false
        }
    }
}

/// Remove what a failed `reg export` left behind (see `settle_registry_export`).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn discard_failed_registry_export(output_path: &Path) {
    match std::fs::remove_file(output_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => log::error!(
            "event=dsregcmd_registry_export_discard_failed file={} error={}",
            output_path.display(),
            error
        ),
    }
}

/// Query the EnterpriseMgmt scheduled tasks. `None` when `schtasks` is missing
/// or the capture is not assessable (see `classify_enterprise_mgmt_tasks`).
#[cfg(target_os = "windows")]
fn collect_enterprise_mgmt_task_guids() -> Option<crate::dsregcmd::DsregcmdScheduledTaskEvidence> {
    let schtasks_path = match resolve_system32_binary("schtasks.exe") {
        Ok(p) => p,
        Err(e) => {
            log::warn!("event=dsregcmd_schtasks_skipped reason={e}");
            return None;
        }
    };

    classify_enterprise_mgmt_tasks(
        crate::process_util::hidden_command(&schtasks_path)
            .args([
                "/query",
                "/TN",
                r"\Microsoft\Windows\EnterpriseMgmt",
                "/FO",
                "LIST",
            ])
            .output(),
    )
}

/// Classify one `schtasks /query /TN \Microsoft\Windows\EnterpriseMgmt /FO LIST`
/// run (reducer-contract ruling 2 on #924, decision 5).
///
/// The capture is assessable only when `schtasks` started, exited 0, and its
/// output references the EnterpriseMgmt path. A spawn error, a non-zero exit
/// (whatever it printed) and empty or unrecognized output are `None`, logged,
/// and the live capture writes no task evidence for them. The Windows capture
/// only runs the process; this is the whole decision, and the tests exercise
/// it on every host.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn classify_enterprise_mgmt_tasks(
    outcome: std::io::Result<std::process::Output>,
) -> Option<crate::dsregcmd::DsregcmdScheduledTaskEvidence> {
    let output = match outcome {
        Ok(output) => output,
        Err(e) => {
            log::error!("event=dsregcmd_schtasks_failed error={e}");
            return None;
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        log::error!(
            "event=dsregcmd_schtasks_failed exit_code={} stderr={}",
            output.status.code().unwrap_or_default(),
            stderr
        );
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let Some(enterprise_mgmt_guids) = parse_enterprise_mgmt_task_guids(&stdout) else {
        log::warn!(
            "event=dsregcmd_schtasks_unrecognized stdout_chars={} stdout_lines={}",
            stdout.len(),
            stdout.lines().count()
        );
        return None;
    };

    log::info!(
        "event=dsregcmd_schtasks_complete guid_count={}",
        enterprise_mgmt_guids.len()
    );

    Some(crate::dsregcmd::DsregcmdScheduledTaskEvidence {
        enterprise_mgmt_guids,
    })
}

/// The enrollment GUIDs in the output of
/// `schtasks /query /TN \Microsoft\Windows\EnterpriseMgmt /FO LIST` that exited 0.
///
/// Windows files each enrollment's tasks under a folder named after the
/// enrollment GUID: `\Microsoft\Windows\EnterpriseMgmt\<GUID>\<task>`. No field
/// label is read, because `schtasks` prints its labels in the display language.
/// Every line is scanned for the path component right after `EnterpriseMgmt`,
/// braced or not, so a folder line and the task lines under it name one GUID
/// once. A GUID deeper in the path, or a non-GUID component there, is not an
/// enrollment folder. Each GUID is kept as written, once, comparing without
/// braces or case.
///
/// `None` means the output is not assessable: it is empty, or no line
/// references the EnterpriseMgmt path, so what it says is unknown. `Some(list)`
/// means the query was read; the list is empty when it named no GUID folder.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_enterprise_mgmt_task_guids(stdout: &str) -> Option<Vec<String>> {
    let mut references_enterprise_mgmt = false;
    let mut seen = std::collections::HashSet::new();
    let mut guids = Vec::new();
    for line in stdout.lines() {
        let mut components = line.trim().split('\\').map(str::trim);
        if !components
            .by_ref()
            .any(|component| component.eq_ignore_ascii_case("EnterpriseMgmt"))
        {
            continue;
        }
        references_enterprise_mgmt = true;
        let Some(folder) = components.next() else {
            continue;
        };
        let Some(bare) = crate::dsregcmd::extended::unbraced_guid(folder) else {
            continue;
        };
        if seen.insert(bare.to_ascii_lowercase()) {
            guids.push(folder.to_string());
        }
    }
    references_enterprise_mgmt.then_some(guids)
}

#[cfg(target_os = "windows")]
fn cleanup_old_capture_bundles() {
    let temp_root = std::env::temp_dir();
    let Ok(entries) = fs::read_dir(&temp_root) else {
        return;
    };

    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(24 * 60 * 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !file_name.starts_with("cmtraceopen-dsregcmd-capture-") {
            continue;
        }

        let is_old = entry
            .metadata()
            .ok()
            .and_then(|metadata| metadata.modified().ok())
            .map(|modified| modified <= cutoff)
            .unwrap_or(false);

        if is_old {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

#[cfg(target_os = "windows")]
fn resolve_system32_binary(file_name: &str) -> Result<PathBuf, crate::error::AppError> {
    let Some(windir) = std::env::var_os("WINDIR") else {
        return Err(crate::error::AppError::Internal(
            "WINDIR is not set; could not resolve the Windows system path.".to_string(),
        ));
    };

    let path = PathBuf::from(windir).join("System32").join(file_name);
    if !path.is_file() {
        return Err(crate::error::AppError::Internal(format!(
            "Expected Windows system binary was not found at '{}'.",
            path.display()
        )));
    }

    Ok(path)
}

#[cfg(target_os = "windows")]
fn verify_dsregcmd_signature(dsregcmd_path: &Path) -> Result<(), crate::error::AppError> {
    let mut wide_path = dsregcmd_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();

    let mut file_info = WinTrustFileInfo {
        cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_mut_ptr(),
        h_file: 0,
        pg_known_subject: null(),
    };

    // WTD_REVOKE_NONE: no revocation network check. Acceptable for a local
    // signed system binary; keeps verification offline and deterministic.
    let mut trust_data = WinTrustData {
        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
        p_policy_callback_data: null_mut(),
        p_sip_client_data: null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        anonymous: WinTrustDataChoice {
            p_file: &mut file_info,
        },
        dw_state_action: WTD_STATEACTION_IGNORE,
        h_wvtstate_data: 0,
        pwsz_url_reference: null(),
        dw_prov_flags: 0,
        dw_ui_context: 0,
        p_signature_settings: null_mut(),
    };

    let status = unsafe {
        WinVerifyTrust(
            null_mut(),
            &WINTRUST_ACTION_GENERIC_VERIFY_V2,
            &mut trust_data as *mut _ as *mut c_void,
        )
    };

    if status == 0 {
        return Ok(());
    }

    if status as u32 == TRUST_E_NOSIGNATURE && verify_catalog_signature(dsregcmd_path)? {
        log::info!(
            "event=dsregcmd_signature_verification_fallback method=catalog status=valid path={}",
            dsregcmd_path.display()
        );
        return Ok(());
    }

    Err(crate::error::AppError::Internal(format!(
        "Refusing to execute '{}': expected a valid Authenticode signature but WinVerifyTrust returned {}.",
        dsregcmd_path.display(),
        format_winverifytrust_status(status)
    )))
}

#[cfg(target_os = "windows")]
fn verify_catalog_signature(dsregcmd_path: &Path) -> Result<bool, crate::error::AppError> {
    let file = File::open(dsregcmd_path).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to open '{}' for catalog signature verification: {}",
            dsregcmd_path.display(),
            error
        ))
    })?;
    let file_handle = file.as_raw_handle() as isize;

    let mut cat_admin_handle = 0isize;
    let acquired =
        unsafe { CryptCATAdminAcquireContext(&mut cat_admin_handle, &DRIVER_ACTION_VERIFY, 0) };
    if acquired == 0 {
        return Err(crate::error::AppError::Internal(format!(
            "Failed to acquire a catalog admin context for '{}': {}",
            dsregcmd_path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let cat_admin = CatalogAdminHandle(cat_admin_handle);

    let mut hash_len = 0u32;
    let hash_size_status =
        unsafe { CryptCATAdminCalcHashFromFileHandle(file_handle, &mut hash_len, null_mut(), 0) };
    if hash_size_status == 0 && hash_len == 0 {
        return Err(crate::error::AppError::Internal(format!(
            "Failed to determine the catalog hash size for '{}': {}",
            dsregcmd_path.display(),
            std::io::Error::last_os_error()
        )));
    }

    let mut hash = vec![0u8; hash_len as usize];
    let hash_status = unsafe {
        CryptCATAdminCalcHashFromFileHandle(file_handle, &mut hash_len, hash.as_mut_ptr(), 0)
    };
    if hash_status == 0 {
        return Err(crate::error::AppError::Internal(format!(
            "Failed to calculate the catalog hash for '{}': {}",
            dsregcmd_path.display(),
            std::io::Error::last_os_error()
        )));
    }
    hash.truncate(hash_len as usize);

    let mut previous_catalog_context = 0isize;
    let catalog_context = unsafe {
        CryptCATAdminEnumCatalogFromHash(
            cat_admin.0,
            hash.as_ptr(),
            hash_len,
            0,
            &mut previous_catalog_context,
        )
    };
    if catalog_context == 0 {
        return Ok(false);
    }
    let catalog = CatalogContextHandle {
        admin_handle: cat_admin.0,
        catalog_handle: catalog_context,
    };

    let mut catalog_info = CatalogInfo {
        cb_struct: std::mem::size_of::<CatalogInfo>() as u32,
        wsz_catalog_file: [0; 260],
    };
    let catalog_info_status =
        unsafe { CryptCATCatalogInfoFromContext(catalog.catalog_handle, &mut catalog_info, 0) };
    if catalog_info_status == 0 {
        return Err(crate::error::AppError::Internal(format!(
            "Failed to read catalog metadata for '{}': {}",
            dsregcmd_path.display(),
            std::io::Error::last_os_error()
        )));
    }

    let member_tag = hex_encode_wide(&hash);
    let member_path = dsregcmd_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<u16>>();

    let mut catalog_trust_info = WinTrustCatalogInfo {
        cb_struct: std::mem::size_of::<WinTrustCatalogInfo>() as u32,
        dw_catalog_version: 0,
        pcwsz_catalog_file_path: catalog_info.wsz_catalog_file.as_ptr(),
        pcwsz_member_tag: member_tag.as_ptr(),
        pcwsz_member_file_path: member_path.as_ptr(),
        h_member_file: file_handle,
        pb_calculated_file_hash: hash.as_mut_ptr(),
        cb_calculated_file_hash: hash_len,
        pc_catalog_context: null_mut(),
        h_cat_admin: cat_admin.0,
    };

    let mut trust_data = WinTrustData {
        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
        p_policy_callback_data: null_mut(),
        p_sip_client_data: null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_CATALOG,
        anonymous: WinTrustDataChoice {
            p_catalog: &mut catalog_trust_info,
        },
        dw_state_action: WTD_STATEACTION_IGNORE,
        h_wvtstate_data: 0,
        pwsz_url_reference: null(),
        dw_prov_flags: 0,
        dw_ui_context: 0,
        p_signature_settings: null_mut(),
    };

    let status = unsafe {
        WinVerifyTrust(
            null_mut(),
            &WINTRUST_ACTION_GENERIC_VERIFY_V2,
            &mut trust_data as *mut _ as *mut c_void,
        )
    };

    Ok(status == 0)
}

#[cfg(target_os = "windows")]
fn hex_encode_wide(bytes: &[u8]) -> Vec<u16> {
    let mut wide = Vec::with_capacity((bytes.len() * 2) + 1);
    for byte in bytes {
        let upper = byte >> 4;
        let lower = byte & 0x0F;
        wide.push(nibble_to_hex(upper) as u16);
        wide.push(nibble_to_hex(lower) as u16);
    }
    wide.push(0);
    wide
}

#[cfg(target_os = "windows")]
const fn nibble_to_hex(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'A' + (nibble - 10),
    }
}

#[cfg(target_os = "windows")]
fn format_winverifytrust_status(status: i32) -> String {
    match status as u32 {
        0x800B0100 => "0x800B0100 (TRUST_E_NOSIGNATURE)".to_string(),
        0x800B0101 => "0x800B0101 (CERT_E_EXPIRED)".to_string(),
        0x800B0109 => "0x800B0109 (CERT_E_UNTRUSTEDROOT)".to_string(),
        0x80096010 => "0x80096010 (TRUST_E_BAD_DIGEST)".to_string(),
        code => format!("0x{code:08X}"),
    }
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *mut u16,
    h_file: isize,
    pg_known_subject: *const Guid,
}

#[cfg(target_os = "windows")]
#[repr(C)]
union WinTrustDataChoice {
    p_file: *mut WinTrustFileInfo,
    p_catalog: *mut WinTrustCatalogInfo,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    anonymous: WinTrustDataChoice,
    dw_state_action: u32,
    h_wvtstate_data: isize,
    pwsz_url_reference: *const u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct WinTrustCatalogInfo {
    cb_struct: u32,
    dw_catalog_version: u32,
    pcwsz_catalog_file_path: *const u16,
    pcwsz_member_tag: *const u16,
    pcwsz_member_file_path: *const u16,
    h_member_file: isize,
    pb_calculated_file_hash: *mut u8,
    cb_calculated_file_hash: u32,
    pc_catalog_context: *mut c_void,
    h_cat_admin: isize,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

#[cfg(target_os = "windows")]
struct CatalogAdminHandle(isize);

#[cfg(target_os = "windows")]
impl Drop for CatalogAdminHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
struct CatalogContextHandle {
    admin_handle: isize,
    catalog_handle: isize,
}

#[cfg(target_os = "windows")]
impl Drop for CatalogContextHandle {
    fn drop(&mut self) {
        if self.catalog_handle != 0 {
            unsafe {
                CryptCATAdminReleaseCatalogContext(self.admin_handle, self.catalog_handle, 0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00AAC56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

#[cfg(target_os = "windows")]
const WTD_UI_NONE: u32 = 2;
#[cfg(target_os = "windows")]
const WTD_REVOKE_NONE: u32 = 0;
#[cfg(target_os = "windows")]
const WTD_CHOICE_FILE: u32 = 1;
#[cfg(target_os = "windows")]
const WTD_CHOICE_CATALOG: u32 = 2;
#[cfg(target_os = "windows")]
const WTD_STATEACTION_IGNORE: u32 = 0;
#[cfg(target_os = "windows")]
const TRUST_E_NOSIGNATURE: u32 = 0x800B0100;

#[cfg(target_os = "windows")]
const DRIVER_ACTION_VERIFY: Guid = Guid {
    data1: 0xF750E6C3,
    data2: 0x38EE,
    data3: 0x11D1,
    data4: [0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

#[cfg(target_os = "windows")]
#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: *mut c_void, pg_action_id: *const Guid, p_wvt_data: *mut c_void)
        -> i32;
    fn CryptCATAdminAcquireContext(
        ph_cat_admin: *mut isize,
        pg_subsystem: *const Guid,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminCalcHashFromFileHandle(
        h_file: isize,
        pcb_hash: *mut u32,
        pb_hash: *mut u8,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminEnumCatalogFromHash(
        h_cat_admin: isize,
        pb_hash: *const u8,
        cb_hash: u32,
        dw_flags: u32,
        ph_prev_cat_info: *mut isize,
    ) -> isize;
    fn CryptCATCatalogInfoFromContext(
        h_cat_info: isize,
        ps_cat_info: *mut CatalogInfo,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminReleaseCatalogContext(
        h_cat_admin: isize,
        h_cat_info: isize,
        dw_flags: u32,
    ) -> i32;
    fn CryptCATAdminReleaseContext(h_cat_admin: isize, dw_flags: u32) -> i32;
}

#[cfg(test)]
mod tests {
    /// #760: a write that cannot succeed must report it, not return a bundle.
    #[cfg(target_os = "windows")]
    #[test]
    fn an_evidence_write_that_fails_is_an_error_rather_than_a_quiet_bundle() {
        let directory = tempfile::tempdir().expect("temp dir");
        // A directory where the file belongs: the write cannot succeed.
        let occupied = directory.path().join("dsregcmd-events.json");
        std::fs::create_dir(&occupied).expect("occupy the evidence path");

        let error = write_evidence_json(&occupied, &serde_json::json!({ "a": 1 }))
            .expect_err("writing over a directory must fail rather than be discarded");

        let message = format!("{error}");
        assert!(
            message.contains("dsregcmd-events.json"),
            "the error must name the file it could not write: {message}"
        );
        assert!(
            message.contains("Failed to write the live capture evidence"),
            "the error must say what failed: {message}"
        );
    }

    use super::analyze_dsregcmd;
    #[cfg(not(target_os = "windows"))]
    use super::capture_dsregcmd;
    // The Windows-only test below drives this helper directly rather than
    // through a capture, which is the point of it: the write has to fail
    // without a live dsregcmd run to set one up.
    #[cfg(target_os = "windows")]
    use super::write_evidence_json;
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const DSREGCMD_SAMPLE: &str = r#"
+----------------------------------------------------------------------+
| Device State                                                         |
+----------------------------------------------------------------------+
 AzureAdJoined : YES
 DomainJoined = NO
 WorkplaceJoined : NO
 EnterpriseJoined : NO
 TenantId : 11111111-2222-3333-4444-555555555555
 DeviceId : abcdefab-1111-2222-3333-abcdefabcdef
 TenantName : Contoso
 MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc
 dmComplianceUrl : https://portal.manage.microsoft.com/Compliance
 AzureAdPrt : YES
 AzureAdPrtUpdateTime : 2025-03-10 10:00:00.000 UTC
 Previous Prt Attempt : 2025-03-10 09:55:00.000 UTC
 Attempt Status : 0xc000006d
 HTTP status : 401
 User Context : SYSTEM
 SessionIsNotRemote : NO
 AD Connectivity Test : PASS
 DRS Discovery Test : FAIL [0x801c0021]
 Client ErrorCode : 0x801c03f2
 KeySignTest : PASSED
 AadRecoveryEnabled : NO
 DeviceCertificateValidity : [ 2025-03-01 00:00:00.000 UTC -- 2025-03-20 00:00:00.000 UTC ]
"#;

    static DSREGCMD_TEST_ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    fn dsregcmd_test_env_lock() -> &'static Mutex<()> {
        DSREGCMD_TEST_ENV_LOCK.get_or_init(|| Mutex::new(()))
    }

    struct SimulatedBundleIoEnvGuard;

    impl SimulatedBundleIoEnvGuard {
        fn set(delay_ms: u64) -> Self {
            std::env::set_var("CMTRACE_SIMULATE_BUNDLE_IO_MS", delay_ms.to_string());
            Self
        }
    }

    impl Drop for SimulatedBundleIoEnvGuard {
        fn drop(&mut self) {
            std::env::remove_var("CMTRACE_SIMULATE_BUNDLE_IO_MS");
        }
    }

    fn write_bundle_json<T: serde::Serialize>(path: &Path, value: &T) {
        let json = serde_json::to_string_pretty(value).expect("serialize bundle fixture");
        std::fs::write(path, json).expect("write bundle fixture");
    }

    fn build_dsregcmd_bundle_fixture() -> tempfile::TempDir {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command_output_dir = temp_dir.path().join("evidence").join("command-output");
        let registry_dir = temp_dir.path().join("evidence").join("registry");
        let connectivity_dir = temp_dir.path().join("evidence").join("connectivity");
        let event_logs_dir = temp_dir.path().join("evidence").join("event-logs");
        let scheduled_tasks_dir = temp_dir.path().join("evidence").join("scheduled-tasks");

        std::fs::create_dir_all(&command_output_dir).expect("create command output dir");
        std::fs::create_dir_all(&registry_dir).expect("create registry dir");
        std::fs::create_dir_all(&connectivity_dir).expect("create connectivity dir");
        std::fs::create_dir_all(&event_logs_dir).expect("create event logs dir");
        std::fs::create_dir_all(&scheduled_tasks_dir).expect("create scheduled tasks dir");

        std::fs::write(
            temp_dir.path().join("manifest.json"),
            "{\n  \"manifestPath\": \"manifest.json\"\n}\n",
        )
        .expect("write manifest");
        std::fs::write(
            command_output_dir.join("dsregcmd-status.txt"),
            DSREGCMD_SAMPLE,
        )
        .expect("write dsregcmd status sample");

        std::fs::write(
            registry_dir.join("policymanager-device.reg"),
            r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager\Current\Device\PassportForWork\Policies]
    "UsePassportForWork"=dword:00000001
    "DisablePostLogonProvisioning"=dword:00000000
    "EnablePinRecovery"=dword:00000001
"#,
        )
        .expect("write current registry sample");
        std::fs::write(
            registry_dir.join("policymanager-providers.reg"),
            r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager\Providers\{11111111-1111-1111-1111-111111111111}\default\Device\PassportForWork\Policies]
    "UsePassportForWork"=dword:00000001
    "DisablePostLogonProvisioning"=dword:00000000
"#,
        )
        .expect("write provider registry sample");
        std::fs::write(
            registry_dir.join("os-version.reg"),
            r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion]
    "CurrentBuild"="22631"
    "DisplayVersion"="23H2"
    "ProductName"="Windows 11 Enterprise"
    "UBR"=dword:00000FA0
    "EditionID"="Enterprise"
"#,
        )
        .expect("write os version sample");
        std::fs::write(
            registry_dir.join("proxy-internet-settings.reg"),
            r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings]
    "ProxyEnable"=dword:00000001
    "ProxyServer"="http://proxy.contoso.com:8080"
    "ProxyOverride"="*.contoso.com;localhost"
    "AutoConfigURL"="http://wpad.contoso.com/wpad.dat"
"#,
        )
        .expect("write proxy sample");
        std::fs::write(
            registry_dir.join("enrollments.reg"),
            r#"Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments]

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Enrollments\{11111111-2222-3333-4444-555555555555}]
    "UPN"="user@contoso.com"
    "ProviderID"="MS DM Server"
    "EnrollmentState"=dword:00000001
"#,
        )
        .expect("write enrollment sample");

        let connectivity_tests = vec![crate::dsregcmd::DsregcmdConnectivityResult {
            endpoint: "https://enterpriseregistration.windows.net".to_string(),
            reachable: true,
            status_code: Some(200),
            latency_ms: Some(42),
            error_message: None,
            timestamp: "2026-09-18T00:00:00Z".to_string(),
        }];
        write_bundle_json(
            &connectivity_dir.join("endpoint-tests.json"),
            &connectivity_tests,
        );
        write_bundle_json(
            &connectivity_dir.join("scp-query.json"),
            &crate::dsregcmd::DsregcmdScpQueryResult {
                scp_found: true,
                tenant_domain: Some("contoso.com".to_string()),
                azuread_id: Some("11111111-2222-3333-4444-555555555555".to_string()),
                keywords: vec!["azureADId:11111111-2222-3333-4444-555555555555".to_string()],
                domain_controller: Some("dc1.contoso.com".to_string()),
                error: None,
            },
        );
        write_bundle_json(
            &scheduled_tasks_dir.join("enterprise-mgmt-tasks.json"),
            &crate::dsregcmd::DsregcmdScheduledTaskEvidence {
                enterprise_mgmt_guids: vec!["{11111111-2222-3333-4444-555555555555}".to_string()],
            },
        );
        write_bundle_json(
            &event_logs_dir.join("dsregcmd-events.json"),
            &crate::intune::apps::windows::ime::models::EventLogAnalysis::default(),
        );

        temp_dir
    }

    fn wait_for_test_condition(
        timeout: Duration,
        ready: impl Fn() -> bool,
        worker_finished: impl Fn() -> bool,
    ) -> Result<(), &'static str> {
        let deadline = Instant::now() + timeout;
        loop {
            if ready() {
                return Ok(());
            }
            if worker_finished() {
                return Err("worker finished before the simulated I/O stage started");
            }
            if Instant::now() >= deadline {
                return Err("test condition was not reached before the deadline");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn simulated_bundle_io_hook_signals_in_test_builds() {
        let _env_guard = dsregcmd_test_env_lock()
            .lock()
            .expect("lock dsregcmd env guard");
        let _simulated_io = SimulatedBundleIoEnvGuard::set(1);
        super::SIMULATED_BUNDLE_IO_STAGES.store(0, std::sync::atomic::Ordering::SeqCst);
        let release = super::hold_next_simulated_bundle_io_stage();
        release.send(()).expect("release test stage");
        super::simulate_bundle_io_delay("test-build");
        assert_eq!(super::simulated_bundle_io_stages_entered(), 1);
    }

    /// #883: an unreadable Enrollments export is a coverage gap. It must not
    /// surface as "zero enrollments" and trigger `enrollment-missing-on-joined`.
    #[test]
    fn an_unreadable_enrollments_export_does_not_raise_enrollment_missing_on_joined() {
        let _env_guard = dsregcmd_test_env_lock()
            .lock()
            .expect("lock dsregcmd env guard");
        let status = "\n AzureAdJoined : YES\n DomainJoined : NO\n TenantId : 11111111-2222-3333-4444-555555555555\n DeviceId : abcdefab-1111-2222-3333-abcdefabcdef\n";
        let analyze = |export: &[u8]| {
            let temp_dir = tempfile::tempdir().expect("create temp dir");
            let registry_dir = temp_dir.path().join("evidence").join("registry");
            std::fs::create_dir_all(&registry_dir).expect("create registry dir");
            std::fs::write(registry_dir.join("enrollments.reg"), export).expect("write export");
            let evidence =
                super::load_bundle_evidence(temp_dir.path().to_str().expect("utf8 path"));
            crate::dsregcmd::analyze_text_with_evidence(status, evidence, jiff::Timestamp::now())
                .expect("analysis succeeds")
        };
        let missing = |result: &crate::dsregcmd::DsregcmdAnalysisResult| {
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "enrollment-missing-on-joined")
        };

        let unreadable = analyze(b"");
        assert!(unreadable.enrollment_evidence.is_none());
        assert!(!missing(&unreadable));

        // A genuine header-only export with no enrollment subkeys is still
        // negative evidence.
        let genuine = analyze(
            b"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\r\n",
        );
        assert_eq!(
            genuine
                .enrollment_evidence
                .as_ref()
                .map(|e| e.enrollment_count),
            Some(0)
        );
        assert!(missing(&genuine));
    }

    /// End to end through `load_bundle_evidence` with a status that shows MDM
    /// URLs. The URLs never decide enrollment: an export that was not read
    /// leaves `mdm_enrolled` unknown, and a read root-only export with no task
    /// evidence is the registry negative.
    #[test]
    fn enrollments_export_end_to_end_with_mdm_urls_shown() {
        let _env_guard = dsregcmd_test_env_lock()
            .lock()
            .expect("lock dsregcmd env guard");
        let status = "\n AzureAdJoined : YES\n DomainJoined : NO\n TenantId : 11111111-2222-3333-4444-555555555555\n DeviceId : abcdefab-1111-2222-3333-abcdefabcdef\n MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc\n MdmComplianceUrl : https://portal.manage.microsoft.com/?portalAction=Compliance\n";
        let analyze = |export: Option<&[u8]>, unreadable: bool| {
            let temp_dir = tempfile::tempdir().expect("create temp dir");
            let registry_dir = temp_dir.path().join("evidence").join("registry");
            std::fs::create_dir_all(&registry_dir).expect("create registry dir");
            let file = registry_dir.join("enrollments.reg");
            if let Some(bytes) = export {
                std::fs::write(&file, bytes).expect("write export");
            }
            #[cfg(unix)]
            if unreadable {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000))
                    .expect("remove permissions");
            }
            #[cfg(not(unix))]
            let _ = unreadable;
            let evidence =
                super::load_bundle_evidence(temp_dir.path().to_str().expect("utf8 path"));
            crate::dsregcmd::analyze_text_with_evidence(status, evidence, jiff::Timestamp::now())
                .expect("analysis succeeds")
        };
        let missing = |result: &crate::dsregcmd::DsregcmdAnalysisResult| {
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "enrollment-missing-on-joined")
        };
        let root_only: &[u8] = b"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\r\n";

        let mut not_read = vec![
            ("missing", analyze(None, false)),
            ("empty", analyze(Some(b""), false)),
            (
                "undecodable",
                analyze(Some(&[0x80, 0x81, 0x9D, 0xFF, 0x00, 0xC3]), false),
            ),
        ];
        // A privileged runner can still read a 0o000 file, which is not a gap.
        let probe = tempfile::NamedTempFile::new().expect("probe file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(probe.path(), std::fs::Permissions::from_mode(0o000))
                .expect("remove probe permissions");
        }
        if std::fs::read(probe.path()).is_err() {
            not_read.push(("unreadable", analyze(Some(root_only), true)));
        }
        for (name, result) in &not_read {
            assert_eq!(result.derived.mdm_urls_present, Some(true), "{name}");
            assert!(result.enrollment_evidence.is_none(), "{name}");
            assert_eq!(result.derived.mdm_enrolled, None, "{name}");
            assert!(!missing(result), "{name}");
        }

        let read_empty = analyze(Some(root_only), false);
        assert_eq!(read_empty.derived.mdm_urls_present, Some(true));
        assert!(read_empty.scheduled_task_evidence.is_none());
        assert_eq!(read_empty.derived.mdm_enrolled, Some(false));
        assert!(missing(&read_empty));
    }

    /// Synthetic `schtasks /query /FO LIST` lines. The repository holds no
    /// captured output of this command, so the line shape and the folder
    /// naming are not anchored to a real device (Windows-lab item). The parse
    /// reads no label, so the labels here only show that none is needed.
    fn task_list(task_names: &[&str]) -> String {
        let mut lines = vec![
            String::new(),
            r"Folder: \Microsoft\Windows\EnterpriseMgmt".to_string(),
            "HostName:                             DEVICE01".to_string(),
        ];
        for task_name in task_names {
            lines.push(format!("TaskName:                             {task_name}"));
            lines.push("Status:                               Ready".to_string());
        }
        lines.join("\r\n")
    }

    #[test]
    fn enterprise_mgmt_task_guids_accept_unbraced_folder_names() {
        let stdout = task_list(&[
            r"\Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\Schedule #1 created by enrollment client",
            r"\Microsoft\Windows\EnterpriseMgmt\{CCCCCCCC-4444-5555-6666-DDDDDDDDDDDD}\Schedule #1 created by enrollment client",
        ]);

        assert_eq!(
            super::parse_enterprise_mgmt_task_guids(&stdout),
            Some(vec![
                "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB".to_string(),
                "{CCCCCCCC-4444-5555-6666-DDDDDDDDDDDD}".to_string(),
            ])
        );
    }

    #[test]
    fn enterprise_mgmt_task_guids_dedupe_on_canonical_form() {
        let stdout = task_list(&[
            r"\Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\Schedule #1 created by enrollment client",
            r"\Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\Schedule #3 created by enrollment client",
            r"\Microsoft\Windows\EnterpriseMgmt\{aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb}\PushLaunch",
            r"\Microsoft\Windows\EnterpriseMgmt\aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb\Login Schedule created by enrollment client",
        ]);

        assert_eq!(
            super::parse_enterprise_mgmt_task_guids(&stdout),
            Some(vec!["AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB".to_string()])
        );
    }

    #[test]
    fn enterprise_mgmt_task_guids_folder_and_task_lines_dedupe_to_one_guid() {
        let stdout = [
            r"Folder: \Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB",
            "HostName:      DEVICE01",
            r"TaskName:      \Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\Schedule #1 created by enrollment client",
            r"TaskName:      \Microsoft\Windows\EnterpriseMgmt\aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb\Schedule #2 created by enrollment client",
        ]
        .join("\r\n");

        assert_eq!(
            super::parse_enterprise_mgmt_task_guids(&stdout),
            Some(vec!["AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB".to_string()])
        );
    }

    /// `schtasks` prints its field labels in the display language. No label
    /// may decide the result; only the path does.
    #[test]
    fn enterprise_mgmt_task_guids_localized_labels_are_recognized() {
        let german = [
            r"Ordner: \Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB",
            "Hostname:                             GERAET01",
            r"Aufgabenname:                         \Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\Schedule #1 created by enrollment client",
            "Status:                               Bereit",
        ]
        .join("\r\n");
        let french = [
            r"Dossier : \Microsoft\Windows\EnterpriseMgmt\CCCCCCCC-4444-5555-6666-DDDDDDDDDDDD",
            "Nom d'h\u{f4}te :                         POSTE01",
            r"Nom de la tâche :                    \Microsoft\Windows\EnterpriseMgmt\CCCCCCCC-4444-5555-6666-DDDDDDDDDDDD\Schedule #1 created by enrollment client",
            "\u{c9}tat :                               Pr\u{ea}t",
        ]
        .join("\r\n");

        assert_eq!(
            super::parse_enterprise_mgmt_task_guids(&german),
            Some(vec!["AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB".to_string()])
        );
        assert_eq!(
            super::parse_enterprise_mgmt_task_guids(&french),
            Some(vec!["CCCCCCCC-4444-5555-6666-DDDDDDDDDDDD".to_string()])
        );
    }

    #[test]
    fn enterprise_mgmt_task_guids_only_read_the_folder_right_under_enterprise_mgmt() {
        let stdout = task_list(&[
            r"\Microsoft\Windows\EnterpriseMgmt\Schedule created by enrollment client",
            r"\Microsoft\Windows\EnterpriseMgmt\NotAGuid\EEEEEEEE-7777-8888-9999-FFFFFFFFFFFF",
            r"\Microsoft\Windows\Other\11111111-2222-3333-4444-555555555555\Task",
        ]);

        assert_eq!(
            super::parse_enterprise_mgmt_task_guids(&stdout),
            Some(Vec::new())
        );
    }

    /// Output that never references the EnterpriseMgmt path says nothing we
    /// can read, so the capture is not assessable rather than "no tasks".
    #[test]
    fn enterprise_mgmt_task_guids_unrecognized_output_is_not_assessable() {
        for stdout in [
            "INFO: There are no scheduled tasks presently available at your access level.",
            "INFO: Es sind keine geplanten Tasks vorhanden.\r\nAAAAAAAA-1111-2222-3333-BBBBBBBBBBBB",
            r"TaskName: \Microsoft\Windows\Other\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\Task",
        ] {
            assert_eq!(super::parse_enterprise_mgmt_task_guids(stdout), None, "{stdout}");
        }
    }

    #[test]
    fn enterprise_mgmt_task_guids_empty_output_is_not_assessable() {
        for stdout in ["", "\r\n", "  \r\n\r\n  "] {
            assert_eq!(
                super::parse_enterprise_mgmt_task_guids(stdout),
                None,
                "{stdout:?}"
            );
        }
    }

    /// The folder was listed and holds no GUID folder: the query was read and
    /// found no enrollment tasks.
    #[test]
    fn enterprise_mgmt_task_guids_folder_without_guid_is_assessable_and_empty() {
        let stdout = "\r\nFolder: \\Microsoft\\Windows\\EnterpriseMgmt\r\nINFO: There are no scheduled tasks presently available at your access level.\r\n";

        assert_eq!(
            super::parse_enterprise_mgmt_task_guids(stdout),
            Some(Vec::new())
        );
    }

    fn schtasks_output(code: i32, stdout: &str) -> std::io::Result<std::process::Output> {
        Ok(std::process::Output {
            status: exit_status(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    }

    const GUID_TASK_LINE: &str = r"TaskName: \Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\Schedule #1 created by enrollment client";

    /// A non-zero exit is not assessable, even when stdout names a GUID folder.
    #[test]
    fn enterprise_mgmt_task_guids_non_zero_exit_is_not_assessable() {
        for code in [1, 2] {
            assert_eq!(
                super::classify_enterprise_mgmt_tasks(schtasks_output(code, GUID_TASK_LINE)),
                None,
                "exit {code}"
            );
        }
    }

    #[test]
    fn enterprise_mgmt_task_guids_spawn_error_is_not_assessable() {
        let outcome = Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "schtasks.exe could not start",
        ));
        assert_eq!(super::classify_enterprise_mgmt_tasks(outcome), None);
    }

    #[test]
    fn enterprise_mgmt_task_guids_exit_0_with_a_guid_path_is_read() {
        assert_eq!(
            super::classify_enterprise_mgmt_tasks(schtasks_output(0, GUID_TASK_LINE)),
            Some(crate::dsregcmd::DsregcmdScheduledTaskEvidence {
                enterprise_mgmt_guids: vec!["AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB".to_string()],
            })
        );
    }

    #[test]
    fn enterprise_mgmt_task_guids_exit_0_unrecognized_output_is_not_assessable() {
        for stdout in [
            "",
            "INFO: There are no scheduled tasks presently available at your access level.",
        ] {
            assert_eq!(
                super::classify_enterprise_mgmt_tasks(schtasks_output(0, stdout)),
                None,
                "{stdout:?}"
            );
        }
    }

    /// Only an assessable capture is written. Not assessable writes nothing,
    /// so the bundle reads the task evidence as not collected, never as an
    /// empty list.
    #[test]
    fn enterprise_mgmt_task_guids_are_written_only_when_assessable() {
        let assessable_empty = crate::dsregcmd::DsregcmdScheduledTaskEvidence::default();
        let assessable_one = crate::dsregcmd::DsregcmdScheduledTaskEvidence {
            enterprise_mgmt_guids: vec!["AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB".to_string()],
        };
        for evidence in [None, Some(&assessable_empty), Some(&assessable_one)] {
            let bundle = tempfile::tempdir().expect("create temp dir");

            let written = super::write_scheduled_task_evidence(bundle.path(), evidence)
                .expect("write succeeds");

            assert_eq!(written, evidence.is_some(), "{evidence:?}");
            assert_eq!(
                super::load_scheduled_task_evidence_from_bundle(bundle.path()).as_ref(),
                evidence,
                "{evidence:?}"
            );
        }
    }

    fn exit_status(code: i32) -> std::process::ExitStatus {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(code << 8)
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt;
            std::process::ExitStatus::from_raw(u32::try_from(code).expect("exit code"))
        }
    }

    fn reg_output(code: i32) -> std::io::Result<std::process::Output> {
        Ok(std::process::Output {
            status: exit_status(code),
            stdout: Vec::new(),
            stderr: b"ERROR: The system was unable to find the specified registry key or value."
                .to_vec(),
        })
    }

    /// What an interrupted export can leave: the root key header only. Left in
    /// place it would read as zero enrollments.
    fn bundle_with_partial_enrollments_export() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let registry_dir = temp_dir.path().join("evidence").join("registry");
        std::fs::create_dir_all(&registry_dir).expect("create registry dir");
        let output = registry_dir.join("enrollments.reg");
        std::fs::write(
            &output,
            "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\r\n",
        )
        .expect("write partial export");
        assert_eq!(
            super::registry::load_enrollment_evidence(temp_dir.path())
                .map(|evidence| evidence.enrollment_count),
            Some(0)
        );
        (temp_dir, output)
    }

    /// A `reg export` that exits non-zero or fails to start must leave the
    /// artifact uncollected, never a partial file that reads as "no
    /// enrollment". This is the decision the live capture makes for every
    /// export.
    #[test]
    fn enrollments_export_failed_reg_export_is_not_collected() {
        type RegRun = fn() -> std::io::Result<std::process::Output>;
        let outcomes: [(&str, RegRun); 3] = [
            ("exit 1", || reg_output(1)),
            ("exit 5", || reg_output(5)),
            ("failed to start", || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "reg.exe not found",
                ))
            }),
        ];
        for (name, outcome) in outcomes {
            let (bundle, output) = bundle_with_partial_enrollments_export();

            let kept = super::settle_registry_export(
                r"HKLM\SOFTWARE\Microsoft\Enrollments",
                &output,
                outcome(),
            );

            assert!(!kept, "{name}");
            assert!(!output.exists(), "{name}");
            assert_eq!(
                super::registry::load_enrollment_evidence(bundle.path()),
                None,
                "{name}"
            );
        }

        // A failed export that wrote nothing has nothing to discard.
        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let missing = temp_dir.path().join("enrollments.reg");
        assert!(!super::settle_registry_export(
            r"HKLM\SOFTWARE\Microsoft\Enrollments",
            &missing,
            reg_output(1),
        ));
    }

    #[test]
    fn enrollments_export_successful_reg_export_is_kept() {
        let (bundle, output) = bundle_with_partial_enrollments_export();

        let kept = super::settle_registry_export(
            r"HKLM\SOFTWARE\Microsoft\Enrollments",
            &output,
            reg_output(0),
        );

        assert!(kept);
        assert!(output.exists());
        assert_eq!(
            super::registry::load_enrollment_evidence(bundle.path())
                .map(|evidence| evidence.enrollment_count),
            Some(0)
        );
    }

    #[test]
    fn simulated_stage_wait_fails_when_worker_exits_or_panics_before_entry() {
        for panics in [false, true] {
            let worker = std::thread::spawn(move || {
                assert!(!panics, "simulated analysis failure before stage entry");
            });
            let observed =
                wait_for_test_condition(Duration::from_secs(2), || false, || worker.is_finished());
            assert_eq!(
                observed,
                Err("worker finished before the simulated I/O stage started")
            );
            assert_eq!(worker.join().is_err(), panics);
        }
    }

    #[test]
    fn simulated_stage_wait_times_out_and_releases_worker_before_join() {
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            hold.recv_timeout(Duration::from_secs(2))
                .expect("release missing-stage worker");
        });
        let observed = wait_for_test_condition(Duration::ZERO, || false, || worker.is_finished());
        let _ = release.send(());
        wait_for_test_condition(Duration::from_secs(2), || worker.is_finished(), || false)
            .expect("worker exits after release");
        worker.join().expect("join missing-stage worker");
        assert_eq!(
            observed,
            Err("test condition was not reached before the deadline")
        );
    }

    #[test]
    fn bundle_analysis_no_longer_blocks_the_command_thread_on_slow_storage() {
        let _env_guard = dsregcmd_test_env_lock()
            .lock()
            .expect("lock dsregcmd env guard");
        let _simulated_io = SimulatedBundleIoEnvGuard::set(20);
        let bundle = build_dsregcmd_bundle_fixture();

        // The runtime runs on its own OS thread so that the assertions happen
        // *outside* it. That is the whole point: a test inside a current-thread
        // runtime cannot observe anything while a synchronous analysis blocks that
        // thread, which is why three earlier versions of this assertion passed with
        // the blocking-pool seam reverted.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime");
        let handle = runtime.handle().clone();
        let (unrelated_ran, unrelated_wait) = std::sync::mpsc::channel::<()>();
        // The next simulated stage waits for this test rather than for the clock.
        let release = super::hold_next_simulated_bundle_io_stage();

        super::SIMULATED_BUNDLE_IO_STAGES.store(0, std::sync::atomic::Ordering::SeqCst);
        let analysis_started = Instant::now();
        let worker = std::thread::spawn(move || {
            runtime.block_on(async move {
                analyze_dsregcmd(
                    DSREGCMD_SAMPLE.to_string(),
                    Some(bundle.path().to_string_lossy().to_string()),
                )
                .await
                .expect("analyze dsregcmd bundle fixture")
            })
        });

        // Wait until a stage is held, then ask whether the runtime scheduled the
        // unrelated task while it was held. A runtime blocked *inside* the stage
        // cannot; one whose slow work sits on the blocking pool can.
        let stage_started = wait_for_test_condition(
            Duration::from_secs(30),
            || super::simulated_bundle_io_stages_entered() != 0,
            || worker.is_finished(),
        );
        let observed = stage_started.and_then(|()| {
            handle.spawn(async move {
                let _ = unrelated_ran.send(());
            });
            unrelated_wait
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| {
                    "the runtime did not schedule the unrelated task while the stage was held"
                })
        });
        // Release on both success and failure, before waiting for worker completion.
        let _ = release.send(());
        wait_for_test_condition(Duration::from_secs(30), || worker.is_finished(), || false)
            .expect("runtime thread exits after the simulated I/O stage is released");
        let result = worker.join().expect("join the runtime thread");
        let total_analysis_duration = analysis_started.elapsed();

        println!(
            "bundle_analysis_no_longer_blocks_the_command_thread_on_slow_storage total_analysis_ms={} stages={}",
            total_analysis_duration.as_millis(),
            super::simulated_bundle_io_stages_entered()
        );

        assert!(
            observed.is_ok(),
            "the runtime did not schedule the unrelated task while a simulated I/O stage \
             was held: {observed:?}"
        );
        assert!(result.active_evidence.is_some(), "expected active evidence");
        assert!(
            result.scheduled_task_evidence.is_some(),
            "expected scheduled task evidence"
        );
        assert!(
            result.event_log_analysis.is_some(),
            "expected event log analysis"
        );
    }

    #[test]
    fn bundle_analysis_links_event_log_entries_to_diagnostics_on_load() {
        use crate::intune::apps::windows::ime::models::{
            EventLogAnalysis, EventLogAnalysisSource, EventLogChannel, EventLogCorrelationKind,
            EventLogEntry, EventLogSeverity,
        };

        let _env_guard = dsregcmd_test_env_lock()
            .lock()
            .expect("lock dsregcmd env guard");
        let bundle = build_dsregcmd_bundle_fixture();

        // The bundle file holds no links (no app path writes any); the analyzer builds them at load.
        let entry = |id: u64, message: &str| EventLogEntry {
            id,
            channel: EventLogChannel::SystemLog,
            channel_display: "System".to_string(),
            provider: "Synthetic".to_string(),
            event_id: 100,
            severity: EventLogSeverity::Error,
            timestamp: "2026-01-01T00:00:00.000Z".to_string(),
            computer: None,
            message: message.to_string(),
            correlation_activity_id: None,
            source_file: "System.evtx".to_string(),
        };
        let old_bundle_events = EventLogAnalysis {
            source_kind: EventLogAnalysisSource::Bundle,
            entries: vec![
                entry(0, "Join pending, status 0x801c03f2."),
                entry(1, "Longer code 0x801c03f21 must not match."),
            ],
            channel_summaries: Vec::new(),
            correlation_links: Vec::new(),
            parsed_file_count: 1,
            total_entry_count: 2,
            error_entry_count: 2,
            warning_entry_count: 0,
            timestamp_bounds: None,
            live_query: None,
        };
        write_bundle_json(
            &bundle
                .path()
                .join("evidence")
                .join("event-logs")
                .join("dsregcmd-events.json"),
            &old_bundle_events,
        );

        let result = super::analyze_dsregcmd_blocking(
            DSREGCMD_SAMPLE,
            Some(bundle.path().to_string_lossy().as_ref()),
        )
        .expect("analyze dsregcmd bundle fixture");

        let diagnostic = result
            .diagnostics
            .iter()
            .find(|d| d.id == "entra-sync-pending")
            .expect("the sample's client error code fires entra-sync-pending");
        assert_eq!(diagnostic.related_error_codes, vec!["0x801c03f2"]);

        let links = &result
            .event_log_analysis
            .as_ref()
            .expect("event log analysis loaded")
            .correlation_links;
        assert_eq!(links.len(), 1, "only the exact-code entry links: {links:?}");
        assert_eq!(links[0].event_log_entry_id, 0);
        assert_eq!(
            links[0].linked_diagnostic_id.as_deref(),
            Some("entra-sync-pending")
        );
        assert_eq!(
            links[0].correlation_kind,
            EventLogCorrelationKind::ErrorCodeMatch
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn capture_command_returns_clear_error_on_unsupported_platform() {
        let error = tauri::async_runtime::block_on(capture_dsregcmd())
            .expect_err("expected unsupported platform error");
        assert!(error.to_string().contains("only supported on Windows"));
    }
    #[test]
    fn network_issue_and_endpoint_unreachable_both_fire() {
        let _env_guard = dsregcmd_test_env_lock()
            .lock()
            .expect("lock dsregcmd env guard");
        use super::analyze_dsregcmd;

        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let connectivity_dir = temp_dir.path().join("evidence").join("connectivity");
        std::fs::create_dir_all(&connectivity_dir).expect("create connectivity dir");
        std::fs::write(
            connectivity_dir.join("endpoint-tests.json"),
            r#"[{"endpoint":"https://enterpriseregistration.windows.net","reachable":false,"statusCode":null,"latencyMs":100,"errorMessage":"timeout","timestamp":"2026-01-01T00:00:00Z"}]"#,
        )
        .expect("write endpoint tests");

        let input = r#"
 AzureAdJoined : NO
 DomainJoined : YES
 AzureAdPrt : NO
 DRS Discovery Test : FAIL [0x801c0021]
 Server Message : ERROR_WINHTTP_TIMEOUT
"#;

        // The command is async since the bundle analysis moved to the blocking
        // pool (issue #627), so a test reaches it through the runtime.
        let result = tauri::async_runtime::block_on(analyze_dsregcmd(
            input.to_string(),
            Some(temp_dir.path().to_string_lossy().to_string()),
        ))
        .expect("analyze dsregcmd");

        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.id == "endpoint-unreachable-drs"),
            "endpoint-unreachable-drs should fire for the unreachable DRS endpoint"
        );
        assert!(
            result.diagnostics.iter().any(|d| d.id == "network-issue"),
            "network-issue carries the marker code from the capture text and is independent evidence"
        );
    }
}
