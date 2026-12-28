#[cfg(target_os = "windows")]
use crate::dsregcmd::connectivity;
use crate::dsregcmd::{bundle_file, plain_bundle_entry, registry, DsregcmdAnalysisResult};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
#[cfg(target_os = "windows")]
use std::ffi::c_void;
use std::fs;
#[cfg(target_os = "windows")]
use std::fs::File;
#[cfg(target_os = "windows")]
use std::os::windows::ffi::OsStrExt;
#[cfg(target_os = "windows")]
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::ptr::{null, null_mut};
#[cfg(any(target_os = "windows", debug_assertions, test))]
use std::time::Duration;
#[cfg(target_os = "windows")]
use std::time::SystemTime;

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
    let mut evidence = load_bundle_registry_evidence(bundle);
    simulate_bundle_io_delay("bundle-active-evidence");
    evidence.active_evidence = load_active_evidence_from_bundle(bundle);
    simulate_bundle_io_delay("bundle-scheduled-task-evidence");
    evidence.scheduled_task_evidence = load_scheduled_task_evidence_from_bundle(bundle);
    simulate_bundle_io_delay("bundle-event-log-analysis");
    evidence.event_log_analysis = load_event_log_from_bundle(bundle);
    evidence
}

fn load_bundle_registry_evidence(bundle: &Path) -> crate::dsregcmd::DsregcmdBundleEvidence {
    simulate_bundle_io_delay("bundle-policy-evidence");
    let policy_evidence = registry::load_whfb_policy_evidence(bundle);
    simulate_bundle_io_delay("bundle-os-version-evidence");
    let os_version = registry::load_os_version_evidence(bundle);
    simulate_bundle_io_delay("bundle-proxy-evidence");
    let proxy_evidence = registry::load_proxy_evidence(bundle);
    simulate_bundle_io_delay("bundle-enrollment-evidence");
    let enrollment_evidence = registry::load_enrollment_evidence(bundle);
    crate::dsregcmd::DsregcmdBundleEvidence {
        policy_evidence,
        os_version,
        proxy_evidence,
        enrollment_evidence,
        ..Default::default()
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

/// A capture bundle projected for hand-off.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DsregcmdShareableBundle {
    /// Where the projected bundle was written.
    pub bundle_path: String,
    /// How many files it holds, the manifest included.
    pub artifact_count: usize,
}

/// The displayed input and projected analysis for this local export request.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsregcmdExportExpectation {
    pub raw_input: String,
    pub evidence_file_path: String,
    pub result: serde_json::Value,
}

/// Write a projected copy of a capture bundle that may leave the machine.
///
/// The working bundle stays raw. It is the analyzer's own input — the captured
/// command output and every evidence file are read back by `load_bundle_evidence`
/// and by the ESP lane's bundle reader — so masking those files where they are
/// *stored* would change what those readers conclude rather than what anyone
/// publishes. This is the hand-off instead: the same files, projected once,
/// written under `destination_root` and handed back as the path a support
/// engineer can archive or attach (issue #628).
///
/// The projection belongs to the parser crate, so this asks for the
/// classification the analysis path already uses rather than declaring a second
/// list of identity fields here, and it reads the bundle layout through the same
/// constants the analysis path reads it with — a bundle this cannot resolve is
/// one the analyzer cannot read either.
#[tauri::command]
pub async fn export_dsregcmd_shareable_bundle(
    bundle_path: String,
    destination_root: String,
    expected: DsregcmdExportExpectation,
) -> Result<DsregcmdShareableBundle, crate::error::AppError> {
    // Projecting a bundle walks its tree and then reads and writes every
    // artifact, which is the same blocking class as the live capture and the
    // bundle analysis, so it moves off the command thread alongside them
    // (issue #627).
    tokio::task::spawn_blocking(move || {
        export_dsregcmd_shareable_bundle_blocking(&bundle_path, &destination_root, &expected)
    })
    .await
    .map_err(|join_error| {
        crate::error::AppError::Internal(format!(
            "DsRegCmd shareable export worker failed: {}",
            join_error
        ))
    })?
}

/// The export itself, run off the command thread.
fn export_dsregcmd_shareable_bundle_blocking(
    bundle_path: &str,
    destination_root: &str,
    expected: &DsregcmdExportExpectation,
) -> Result<DsregcmdShareableBundle, crate::error::AppError> {
    let bundle_root = resolve_canonical_bundle_root_from_folder_path(Path::new(bundle_path))
        .filter(|root| plain_bundle_entry(root).unwrap_or(false))
        .ok_or_else(|| {
            crate::error::AppError::InvalidInput(
                "Selected folder is not a supported dsregcmd evidence bundle location. Choose the bundle root, the bundle's evidence folder, or the bundle's command-output folder.".to_string(),
            )
        })?;
    let artifacts = read_bundle_text_artifacts(&bundle_root)?;
    let (status, alternate, mut evidence) = read_export_bundle(&artifacts)?;
    let stale = || {
        crate::error::AppError::InvalidInput(
            "The analyzed status or evidence changed. Analyze the bundle again before exporting."
                .into(),
        )
    };
    if Path::new(&expected.evidence_file_path) != bundle_root.join(&status.relative_path)
        || expected.raw_input != status.text
    {
        return Err(stale());
    }
    let capture_text = status.text.clone();
    let alternate = alternate.map(str::to_owned);
    // Identity fields may be masked. Enrollment keys and their state must survive reopening.
    let enrollment_states = |evidence: &crate::dsregcmd::DsregcmdEnrollmentEvidence| {
        evidence
            .enrollments
            .iter()
            .map(|entry| (entry.guid.clone(), entry.enrollment_state))
            .collect::<Vec<_>>()
    };
    let original = evidence.enrollment_evidence.as_ref().map(enrollment_states);

    let evaluated_at = jiff::Timestamp::now();
    let projected = crate::dsregcmd::redacted_bundle_artifacts(
        &capture_text,
        evidence.clone(),
        artifacts,
        evaluated_at,
    )
    .map_err(crate::error::AppError::InvalidInput)?;

    let (projected_status, projected_alternate, reopened) = read_export_bundle(&projected)?;
    let exports = projected.iter().filter(|artifact| {
        artifact
            .relative_path
            .eq_ignore_ascii_case(registry::ENROLLMENTS_PATH)
    });
    if exports.count() > 1
        || reopened.enrollment_evidence.as_ref().map(enrollment_states) != original
    {
        return Err(crate::error::AppError::InvalidInput(
            "Cannot export bundle without preserving enrollment evidence.".into(),
        ));
    }

    // Both analyses return masked findings. Compare the supporting lines and
    // regenerated event links as well as the diagnosis at the same instant.
    let changed = || {
        crate::error::AppError::InvalidInput(
            "Cannot export bundle without preserving diagnostics and supporting evidence.".into(),
        )
    };
    // Snapshot policy notes and paths are generated by the registry reader.
    // Compare its typed values before display redaction can affect that prose.
    if evidence.policy_evidence != reopened.policy_evidence {
        return Err(changed());
    }
    let analyze = |text: &str, evidence| {
        crate::dsregcmd::analyze_text_with_evidence(text, evidence, evaluated_at)
            .map_err(|_| changed())
    };
    let outcome = |result: DsregcmdAnalysisResult| {
        let links = result
            .event_log_analysis
            .map(|events| events.correlation_links);
        // A classified word can occur in generated labels and advice. Keep
        // the typed decisions, supporting lines and codes that explain them.
        let mut derived = result.derived;
        derived.join_type_label.clear();
        derived.phase_summary.clear();
        derived.capture_confidence_reason.clear();
        let findings = result
            .diagnostics
            .into_iter()
            .map(|d| {
                (
                    d.id,
                    d.severity,
                    d.category,
                    d.evidence,
                    d.related_error_codes,
                )
            })
            .collect::<Vec<_>>();
        serde_json::to_value((
            derived,
            findings,
            links,
            result.os_version,
            result.proxy_evidence,
        ))
        .map_err(|_| changed())
    };
    match (alternate, projected_alternate) {
        (None, None) => {}
        (Some(before), Some(after)) => {
            let original = analyze(&before, evidence.clone())?;
            let projected = analyze(after, reopened.clone())?;
            if outcome(original)? != outcome(projected)? {
                return Err(changed());
            }
        }
        _ => return Err(changed()),
    }
    // The disk reader builds policy paths from the bundle root, one component at a time.
    for relative in &mut evidence.policy_evidence.artifact_paths {
        let mut path = bundle_root.clone();
        path.extend(relative.split('/'));
        *relative = path.into_os_string().into_string().map_err(|_| stale())?;
    }
    let current = analyze(&capture_text, evidence)?;
    let mut snapshot = serde_json::to_value(&current).map_err(|_| stale())?;
    // JSON.stringify writes a whole PRT age as an integer.
    let age = &expected.result["derived"]["prtAgeHours"];
    if age.is_u64() && age.as_f64() == current.derived.prt_age_hours {
        snapshot["derived"]["prtAgeHours"] = age.clone();
    }
    // An unchanged interactive capture can cross a freshness threshold while
    // the destination picker is open. Normalize only the display comparison.
    for field in ["captureConfidence", "captureConfidenceReason"] {
        let displayed = &expected.result["derived"][field];
        if !displayed.is_string() || !snapshot["derived"][field].is_string() {
            return Err(stale());
        }
        snapshot["derived"][field] = displayed.clone();
    }
    if snapshot != expected.result {
        return Err(stale());
    }
    let published = analyze(&projected_status.text, reopened)?;
    if outcome(current)? != outcome(published)? {
        return Err(changed());
    }

    let canonical_destination = shareable_destination(&bundle_root, Path::new(destination_root))?;
    let bundle_path = create_shareable_bundle_folder(&canonical_destination)?;
    let shareable_root = Path::new(&bundle_path);
    let artifact_count = write_shareable_bundle(shareable_root, &projected).inspect_err(|_| {
        let _ = fs::remove_dir(shareable_root);
    })?;

    log::info!("event=dsregcmd_shareable_export_complete artifact_count={artifact_count}");

    Ok(DsregcmdShareableBundle {
        bundle_path,
        artifact_count,
    })
}

/// Reconstruct the inputs the native analyzer will read from one export snapshot.
fn read_export_bundle(
    artifacts: &[crate::dsregcmd::DsregcmdBundleArtifact],
) -> Result<
    (
        &crate::dsregcmd::DsregcmdBundleArtifact,
        Option<&str>,
        crate::dsregcmd::DsregcmdBundleEvidence,
    ),
    crate::error::AppError,
> {
    let read = |path: &str| {
        artifacts
            .iter()
            .find(|artifact| artifact.relative_path.eq_ignore_ascii_case(path))
    };
    let nested = read(&DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/"));
    let top = read(DSREGCMD_TOP_LEVEL_FALLBACK_FILE);
    let status = nested.or(top).ok_or_else(|| {
        crate::error::AppError::InvalidInput(format!(
            "Resolved bundle root does not contain dsregcmd evidence. Expected '{}' or '{}'.",
            DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/"),
            DSREGCMD_TOP_LEVEL_FALLBACK_FILE
        ))
    })?;
    let mut evidence =
        registry::parse_bundle_registry_evidence(|path| read(path).map(|a| a.text.as_str()));
    let connectivity_tests: Vec<_> =
        read_export_evidence_json(artifacts, ARTIFACT_ENDPOINT_TESTS, '[')?.unwrap_or_default();
    let scp_query = read_export_evidence_json(artifacts, ARTIFACT_SCP_QUERY, '{')?;
    if !connectivity_tests.is_empty() || scp_query.is_some() {
        evidence.active_evidence = Some(crate::dsregcmd::DsregcmdActiveEvidence {
            connectivity_tests,
            scp_query,
        });
    }
    evidence.scheduled_task_evidence =
        read_export_evidence_json(artifacts, ARTIFACT_SCHEDULED_TASKS, '{')?;
    evidence.event_log_analysis = read_export_evidence_json(artifacts, ARTIFACT_EVENT_LOGS, '{')?;
    Ok((status, nested.and(top).map(|a| a.text.as_str()), evidence))
}

fn read_export_evidence_json<T: DeserializeOwned>(
    artifacts: &[crate::dsregcmd::DsregcmdBundleArtifact],
    relative_path: &str,
    container_start: char,
) -> Result<Option<T>, crate::error::AppError> {
    let mut matching = artifacts
        .iter()
        .filter(|artifact| artifact.relative_path.eq_ignore_ascii_case(relative_path));
    let Some(artifact) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(crate::error::AppError::InvalidInput(format!(
            "The bundle contains multiple copies of JSON evidence '{relative_path}'."
        )));
    }
    let invalid_format = || {
        crate::error::AppError::InvalidInput(format!(
            "Bundle artifact '{relative_path}' does not match the expected JSON evidence format."
        ))
    };
    // Serde can read a struct from a positional array. Match the collector's
    // container shape before deserialization so export uses named fields.
    if !artifact.text.trim_start().starts_with(container_start) {
        return Err(invalid_format());
    }
    serde_json::from_str(&artifact.text)
        .map(Some)
        .map_err(|_| invalid_format())
}

/// Read every artifact under `bundle_root` as text, ordered by path so one
/// bundle always projects to the same output.
///
/// The bytes are decoded with the lane's decoder rather than read as UTF-8: a
/// real capture's registry exports are frequently UTF-16LE, and reading them as
/// UTF-8 would reject the whole export rather than decode it.
///
/// Nothing is skipped, either way. An artifact that cannot be read at all is an
/// error, because a hand-off that quietly dropped evidence would publish a
/// bundle that looks complete.
fn read_bundle_text_artifacts(
    bundle_root: &Path,
) -> Result<Vec<crate::dsregcmd::DsregcmdBundleArtifact>, crate::error::AppError> {
    let mut paths = Vec::new();
    collect_bundle_files(bundle_root, &mut paths)?;
    paths.sort();

    let mut artifacts = Vec::with_capacity(paths.len());
    let mut known_paths = vec![
        DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/"),
        DSREGCMD_TOP_LEVEL_FALLBACK_FILE.to_owned(),
        ARTIFACT_ENDPOINT_TESTS.to_owned(),
        ARTIFACT_SCP_QUERY.to_owned(),
        ARTIFACT_SCHEDULED_TASKS.to_owned(),
        ARTIFACT_EVENT_LOGS.to_owned(),
    ];
    known_paths.extend(
        LIVE_CAPTURE_REGISTRY_EXPORTS
            .iter()
            .map(|spec| format!("evidence/registry/{}", spec.file_name)),
    );
    for path in paths {
        let mut relative_path = path
            .strip_prefix(bundle_root)
            .map_err(|_| {
                crate::error::AppError::Internal("Failed to resolve a bundle-relative path.".into())
            })?
            .components()
            .map(|component| {
                component
                    .as_os_str()
                    .to_str()
                    .filter(|name| !name.contains('\\'))
                    .ok_or_else(|| {
                        crate::error::AppError::InvalidInput(
                            "A bundle artifact name cannot be represented safely.".into(),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?
            .join("/");

        // A case variant must resolve through the native reader on this disk.
        // Write the canonical spelling so the copy also opens on a sensitive volume.
        for expected in known_paths.iter().map(String::as_str) {
            if relative_path != expected && relative_path.eq_ignore_ascii_case(expected) {
                if bundle_file(bundle_root, expected).is_none() {
                    return Err(crate::error::AppError::InvalidInput(
                        "Cannot resolve a dsregcmd evidence filename in this bundle.".into(),
                    ));
                }
                relative_path = expected.to_owned();
            }
        }
        // Check whole filenames first. A sibling written earlier can establish
        // the directory spelling on a case-insensitive destination.
        let parent = relative_path.rmatch_indices('/').find_map(|(end, _)| {
            let actual = &relative_path[..=end];
            known_paths
                .iter()
                .filter_map(|known| known.get(..=end))
                .find(|&prefix| prefix != actual && prefix.eq_ignore_ascii_case(actual))
        });
        if let Some(parent) = parent {
            relative_path.replace_range(..parent.len(), parent);
        }
        let text = read_bundle_artifact_text(&path)?;

        artifacts.push(crate::dsregcmd::DsregcmdBundleArtifact {
            relative_path,
            text,
        });
    }

    Ok(artifacts)
}

/// Decode one bundle artifact's bytes into text.
///
/// A damaged UTF-16 sequence can conceal an identifier from classification.
/// Refuse it before publishing any files. A surviving NUL also indicates that
/// the decoded artifact cannot be shared as text.
fn read_bundle_artifact_text(path: &Path) -> Result<String, crate::error::AppError> {
    let bytes = fs::read(path).map_err(|_| {
        crate::error::AppError::Internal("Failed to read a capture bundle artifact.".into())
    })?;
    let requires_utf8 = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        || path
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(DSREGCMD_TOP_LEVEL_FALLBACK_FILE));
    let text = if requires_utf8 {
        String::from_utf8(bytes).ok()
    } else {
        registry::decode_reg_content(&bytes, true)
    }
    .ok_or_else(|| {
        crate::error::AppError::Internal("Failed to decode a capture bundle artifact.".into())
    })?;

    if text.contains('\0') {
        return Err(crate::error::AppError::Internal(
            "A capture bundle artifact is not text after decoding.".into(),
        ));
    }

    Ok(text)
}

fn collect_bundle_files(
    directory: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), crate::error::AppError> {
    let invalid_entry =
        || crate::error::AppError::InvalidInput("Cannot verify a capture bundle entry.".into());
    for entry in fs::read_dir(directory).map_err(|_| invalid_entry())? {
        let entry = entry.map_err(|_| invalid_entry())?;
        let path = entry.path();
        if !plain_bundle_entry(&path).unwrap_or(false) {
            return Err(invalid_entry());
        }
        let file_type = entry.file_type().map_err(|_| invalid_entry())?;
        if file_type.is_dir() {
            collect_bundle_files(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        } else {
            return Err(invalid_entry());
        }
    }
    Ok(())
}

/// Canonicalize both paths before checking that the export is outside the source.
fn shareable_destination(
    bundle_root: &Path,
    destination_root: &Path,
) -> Result<PathBuf, crate::error::AppError> {
    let bundle_root = fs::canonicalize(bundle_root).map_err(|_| {
        crate::error::AppError::InvalidInput("Could not resolve the evidence bundle folder.".into())
    })?;
    let destination_root = fs::canonicalize(destination_root).map_err(|_| {
        crate::error::AppError::InvalidInput("Choose an existing export folder.".into())
    })?;
    if !destination_root.is_dir() || destination_root.starts_with(&bundle_root) {
        return Err(crate::error::AppError::InvalidInput(
            "Choose an export folder outside the evidence bundle.".into(),
        ));
    }
    Ok(destination_root)
}

/// Allocate a fresh folder without reusing another export's destination.
fn create_shareable_bundle_folder(
    destination_root: &Path,
) -> Result<String, crate::error::AppError> {
    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).map_err(|error| {
        crate::error::AppError::Internal(format!("Could not name the shareable bundle: {error}"))
    })?;
    let folder_name = format!(
        "cmtraceopen-dsregcmd-shareable-{:016x}",
        u64::from_ne_bytes(nonce)
    );
    let bundle_path = destination_root
        .join(folder_name)
        .into_os_string()
        .into_string()
        .map_err(|_| {
            crate::error::AppError::InvalidInput("Choose a Unicode export path.".into())
        })?;

    fs::create_dir(&bundle_path).map_err(|_| {
        crate::error::AppError::Internal("Failed to create the shareable bundle folder.".into())
    })?;

    Ok(bundle_path)
}

/// Write the projected artifacts under `destination`, returning how many files
/// the bundle now holds.
///
/// The captured manifest is rewritten rather than copied, so a bundle found
/// later without its conversation says what it is: a projection of a capture
/// rather than a capture.
fn write_shareable_bundle(
    destination: &Path,
    artifacts: &[crate::dsregcmd::DsregcmdBundleArtifact],
) -> Result<usize, crate::error::AppError> {
    use std::io::Write;

    let mut files = Vec::new();
    let mut directories = std::collections::BTreeSet::new();
    let staged = artifacts.iter().try_for_each(|artifact| {
        if artifact.relative_path.eq_ignore_ascii_case(MANIFEST_FILE) {
            return Ok(());
        }

        let relative = Path::new(&artifact.relative_path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            return Err(crate::error::AppError::Internal(
                "A projected artifact path must be relative to the bundle.".into(),
            ));
        }

        // Only reuse folders created by this export.
        let parents: Vec<_> = relative
            .ancestors()
            .skip(1)
            .take_while(|path| !path.as_os_str().is_empty())
            .map(|path| destination.join(path))
            .take_while(|path| !directories.contains(path))
            .collect();
        for parent in parents.into_iter().rev() {
            fs::create_dir(&parent).map_err(|_| {
                crate::error::AppError::Internal(
                    "Failed to create the projected evidence folder.".into(),
                )
            })?;
            directories.insert(parent);
        }
        let output_path = destination.join(relative);
        fs::File::create_new(&output_path)
            .and_then(|mut file| {
                files.push(output_path);
                file.write_all(artifact.text.as_bytes())
            })
            .map_err(|_| {
                crate::error::AppError::Internal("Failed to write a projected artifact.".into())
            })
    });

    if let Err(error) = staged.and_then(|()| write_shareable_manifest(destination)) {
        for path in files {
            let _ = fs::remove_file(path);
        }
        // Reverse path order visits children before their parents.
        for path in directories.into_iter().rev() {
            let _ = fs::remove_dir(path);
        }
        return Err(error);
    }
    Ok(files.len() + 1)
}

fn write_shareable_manifest(destination: &Path) -> Result<(), crate::error::AppError> {
    use std::io::Write;

    let pending = destination.join("manifest.pending");
    let mut file = fs::File::create_new(&pending)?;
    let pending = tempfile::TempPath::try_from_path(pending)?;
    writeln!(
        file,
        "{{\n  \"manifestPath\": \"{MANIFEST_FILE}\",\n  \"projection\": \"dsregcmd-redacted\"\n}}"
    )?;
    drop(file);
    pending
        .persist_noclobber(destination.join(MANIFEST_FILE))
        .map_err(std::io::Error::from)?;
    Ok(())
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
    let read = |artifact| {
        bundle_file(bundle_path, artifact).and_then(|path| std::fs::read_to_string(path).ok())
    };

    let connectivity_tests: Vec<crate::dsregcmd::DsregcmdConnectivityResult> =
        match read(ARTIFACT_ENDPOINT_TESTS) {
            Some(json) => match serde_json::from_str(&json) {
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
            None => Vec::new(),
        };

    let scp_query: Option<crate::dsregcmd::DsregcmdScpQueryResult> = match read(ARTIFACT_SCP_QUERY)
    {
        Some(json) => match serde_json::from_str(&json) {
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
        None => None,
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
    let path = bundle_file(bundle_path, ARTIFACT_EVENT_LOGS)?;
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
    let path = bundle_file(bundle_path, ARTIFACT_SCHEDULED_TASKS)?;
    match std::fs::read_to_string(&path) {
        Ok(json) => match serde_json::from_str(&json) {
            Ok(evidence) => Some(evidence),
            Err(error) => {
                log::warn!(
                    "event=dsregcmd_scheduled_tasks_parse_failed path={} line={} column={}",
                    ARTIFACT_SCHEDULED_TASKS,
                    error.line(),
                    error.column()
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
            let resolved_path = path.to_string_lossy().into_owned();
            let (bundle_path, evidence_file_path) = match resolve_file_bundle_evidence(path) {
                Some((root, selected)) => (
                    Some(root.to_string_lossy().into_owned()),
                    selected.to_string_lossy().into_owned(),
                ),
                None => (None, resolved_path.clone()),
            };
            Ok(DsregcmdResolvedSource {
                input,
                bundle_path,
                resolved_path: Some(resolved_path),
                evidence_file_path: Some(evidence_file_path),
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

// Bundle filenames are portable. Only Windows needs the live registry key.
struct RegistryExportSpec {
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    key_path: &'static str,
    file_name: &'static str,
}

const ENROLLMENTS_EXPORT_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Enrollments";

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
        key_path: ENROLLMENTS_EXPORT_KEY,
        file_name: "enrollments.reg",
    },
];

// The bundle layout is not platform-specific. A capture is *taken* on Windows,
// but reading a bundle back is ordinary file I/O: the analysis path already
// reads one on every platform, and so does the hand-off that projects one.
const DSREGCMD_EVIDENCE_RELATIVE_PATH: [&str; 3] =
    ["evidence", "command-output", "dsregcmd-status.txt"];
const DSREGCMD_TOP_LEVEL_FALLBACK_FILE: &str = "dsregcmd-status.txt";
const MANIFEST_FILE: &str = "manifest.json";
const EVIDENCE_FOLDER_NAME: &str = "evidence";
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
    stage_reserved_capture_bundle(create_capture_bundle_root()?, stdout, collect_live_evidence)
}

#[cfg(windows)]
fn collect_live_evidence(
    bundle_path: &Path,
    evidence_registry: &Path,
) -> Result<(), crate::error::AppError> {
    simulate_bundle_io_delay("capture-registry-export");
    export_live_registry_evidence(evidence_registry)?;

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
    write_scheduled_task_evidence(bundle_path, collect_enterprise_mgmt_task_guids().as_ref())?;
    Ok(())
}

#[cfg(windows)]
fn stage_reserved_capture_bundle(
    bundle_path: PathBuf,
    stdout: &str,
    collect: impl FnOnce(&Path, &Path) -> Result<(), crate::error::AppError>,
) -> Result<LiveCaptureBundle, crate::error::AppError> {
    // Only the fresh directory exclusively reserved for this capture is ours to clean up.
    let evidence_file_path = populate_capture(&bundle_path, stdout, collect).inspect_err(|_| {
        if let Err(error) = fs::remove_dir_all(&bundle_path) {
            log::warn!("event=dsregcmd_incomplete_capture_cleanup_failed error={error}");
        }
    })?;
    Ok(LiveCaptureBundle {
        bundle_path,
        evidence_file_path,
    })
}

#[cfg(windows)]
fn populate_capture(
    bundle_path: &Path,
    stdout: &str,
    collect: impl FnOnce(&Path, &Path) -> Result<(), crate::error::AppError>,
) -> Result<PathBuf, crate::error::AppError> {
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
    collect(bundle_path, &evidence_registry)?;

    // The resolver uses manifest presence as its completion signal. Publish it atomically.
    let pending = bundle_path.join("manifest.pending");
    fs::write(
        &pending,
        "{\n  \"manifestPath\": \"manifest.json\",\n  \"source\": \"live-dsregcmd-capture\"\n}\n",
    )?;
    fs::rename(pending, bundle_path.join(MANIFEST_FILE))?;
    Ok(evidence_file_path)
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
fn resolve_file_bundle_evidence(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let (root, selected) = resolve_folder_bundle_evidence(path.parent()?).ok()?;
    (path
        .file_name()?
        .eq_ignore_ascii_case(selected.file_name()?)
        && path.canonicalize().ok()? == selected.canonicalize().ok()?)
    .then_some((root, selected))
}

#[cfg(target_os = "windows")]
fn resolve_folder_bundle_evidence(
    folder_path: &Path,
) -> Result<(PathBuf, PathBuf), crate::error::AppError> {
    let bundle_root = resolve_canonical_bundle_root_from_folder_path(folder_path).ok_or_else(|| {
        crate::error::AppError::InvalidInput("Selected folder is not a supported dsregcmd evidence bundle location. Choose the bundle root, the bundle's evidence folder, or the bundle's command-output folder.".to_string())
    })?;

    let mut evidence_file_path = bundle_root.clone();
    for segment in DSREGCMD_EVIDENCE_RELATIVE_PATH {
        evidence_file_path.push(segment);
        if !plain_bundle_entry(&evidence_file_path)? {
            break;
        }
    }
    if evidence_file_path.ends_with(DSREGCMD_TOP_LEVEL_FALLBACK_FILE)
        && evidence_file_path.is_file()
    {
        return Ok((bundle_root, evidence_file_path));
    }

    let top_level_path = bundle_root.join(DSREGCMD_TOP_LEVEL_FALLBACK_FILE);
    if plain_bundle_entry(&top_level_path)? && top_level_path.is_file() {
        return Ok((bundle_root, top_level_path));
    }

    Err(crate::error::AppError::InvalidInput(format!(
        "Resolved bundle root does not contain dsregcmd evidence. Expected '{}' or '{}'.",
        DSREGCMD_EVIDENCE_RELATIVE_PATH.join("/"),
        DSREGCMD_TOP_LEVEL_FALLBACK_FILE
    )))
}

/// Resolve the bundle root a folder selects.
///
/// Not platform-gated: reading a bundle is ordinary path inspection, and the
/// hand-off projects an existing bundle on any platform. Only *taking* a live
/// capture is Windows-specific.
fn resolve_canonical_bundle_root_from_folder_path(folder_path: &Path) -> Option<PathBuf> {
    if !folder_path.is_dir()
        || folder_path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
    let root = if folder_path.join(MANIFEST_FILE).is_file() {
        folder_path
    } else {
        let evidence = if path_ends_with_directory(folder_path, COMMAND_OUTPUT_FOLDER_NAME) {
            folder_path.parent()?
        } else {
            folder_path
        };
        if !path_ends_with_directory(evidence, EVIDENCE_FOLDER_NAME) {
            return None;
        }
        evidence.parent()?
    };
    let manifest = root.join(MANIFEST_FILE);
    (plain_bundle_entry(&manifest).ok()? && manifest.is_file()).then(|| root.to_path_buf())
}

fn path_ends_with_directory(path: &Path, directory_name: &str) -> bool {
    path.file_name()
        .and_then(|value| value.to_str())
        .map(|value| value.eq_ignore_ascii_case(directory_name))
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn create_capture_bundle_root() -> Result<PathBuf, crate::error::AppError> {
    let temp_root = std::env::temp_dir();
    let bundle_path = temp_root.join(format!(
        "cmtraceopen-dsregcmd-capture-{}",
        uuid::Uuid::new_v4()
    ));
    reserve_capture_bundle_root(bundle_path)
}

#[cfg(any(target_os = "windows", test))]
fn reserve_capture_bundle_root(
    bundle_path: std::path::PathBuf,
) -> Result<std::path::PathBuf, crate::error::AppError> {
    std::fs::create_dir(&bundle_path).map_err(|error| {
        crate::error::AppError::Internal(format!(
            "Failed to create the live capture bundle root '{}': {}",
            bundle_path.display(),
            error
        ))
    })?;
    Ok(bundle_path)
}

#[cfg(target_os = "windows")]
fn export_live_registry_evidence(registry_root: &Path) -> std::io::Result<()> {
    let Ok(reg_path) = resolve_system32_binary("reg.exe") else {
        log::warn!(
            "event=dsregcmd_registry_export_skipped reason=reg_not_found registry_root={}",
            registry_root.display()
        );
        return Ok(());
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
        settle_registry_export(export.key_path, &output_path, outcome)?;
    }
    Ok(())
}

/// Return whether the export was kept. If a failed export cannot be discarded,
/// stop capture so a partial file cannot be analyzed as registry evidence.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn settle_registry_export(
    key_path: &str,
    output_path: &Path,
    outcome: std::io::Result<std::process::Output>,
) -> std::io::Result<bool> {
    match outcome {
        // Only Enrollments treats an empty root as negative evidence. An
        // exit code alone cannot establish coverage when the exporter also
        // emitted diagnostics. Do not log the potentially identifying text.
        Ok(output)
            if key_path == ENROLLMENTS_EXPORT_KEY
                && output.status.success()
                && !output.stderr.iter().all(u8::is_ascii_whitespace) =>
        {
            log::warn!("event=dsregcmd_enrollments_export_incomplete reason=stderr");
        }
        Ok(output) if output.status.success() => {
            log::info!(
                "event=dsregcmd_registry_export_complete key={} file={}",
                key_path,
                output_path.display()
            );
            return Ok(true);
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
        }
        Err(error) => {
            log::error!(
                "event=dsregcmd_registry_export_failed key={} file={} error={}",
                key_path,
                output_path.display(),
                error
            );
        }
    }

    match std::fs::remove_file(output_path) {
        Ok(()) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => {
            log::error!(
                "event=dsregcmd_registry_export_discard_failed file={} error={}",
                output_path.display(),
                error
            );
            Err(error)
        }
    }
}

#[cfg(windows)]
const ENTERPRISE_MGMT_QUERY: &str = r#"
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
# A wildcard TaskPath with no match can throw. Filter a completed enumeration
# so a provider error still fails the query and zero matches serialize as [].
$paths = @(ScheduledTasks\Get-ScheduledTask |
    Microsoft.PowerShell.Core\Where-Object {
        # Validate before filtering. Dropping a malformed row could turn a
        # failed enumeration into false evidence of an empty task scope.
        $path = $_.TaskPath
        if ($path -isnot [string] -or $path -notmatch '\A\\(?:[^\\/\p{Cc}]+\\)*\z') {
            throw 'Invalid scheduled task path'
        }
        $path -like '\Microsoft\Windows\EnterpriseMgmt\*'
    } |
    Microsoft.PowerShell.Utility\Select-Object -ExpandProperty TaskPath -Unique)
Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $paths -Compress
"#;

/// Observe registered tasks in the immediate GUID folders under EnterpriseMgmt.
/// The inbox Task Scheduler provider reports tasks visible within this scope.
#[cfg(target_os = "windows")]
fn collect_enterprise_mgmt_task_guids() -> Option<crate::dsregcmd::DsregcmdScheduledTaskEvidence> {
    let powershell = match resolve_system32_binary(r"WindowsPowerShell\v1.0\powershell.exe") {
        Ok(path) => path,
        Err(error) => {
            log::warn!("event=dsregcmd_task_scheduler_skipped reason={error}");
            return None;
        }
    };

    classify_enterprise_mgmt_tasks(
        crate::process_util::hidden_command(&powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                ENTERPRISE_MGMT_QUERY,
            ])
            .output(),
    )
}

/// A failed process or unrecognized result is missing task evidence.
/// An explicit empty array is collected evidence from an assessed folder.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn classify_enterprise_mgmt_tasks(
    outcome: std::io::Result<std::process::Output>,
) -> Option<crate::dsregcmd::DsregcmdScheduledTaskEvidence> {
    let output = match outcome {
        Ok(output) => output,
        Err(error) => {
            log::error!("event=dsregcmd_task_scheduler_failed error={error}");
            return None;
        }
    };

    if !output.status.success() || !output.stderr.iter().all(u8::is_ascii_whitespace) {
        log::warn!(
            "event=dsregcmd_task_scheduler_unavailable exit_code={:?}",
            output.status.code()
        );
        return None;
    }

    let Some(enterprise_mgmt_guids) = parse_enterprise_mgmt_task_guids(&output.stdout) else {
        log::warn!("event=dsregcmd_task_scheduler_unrecognized_output");
        return None;
    };
    log::info!(
        "event=dsregcmd_task_scheduler_complete guid_count={}",
        enterprise_mgmt_guids.len()
    );
    Some(crate::dsregcmd::DsregcmdScheduledTaskEvidence {
        enterprise_mgmt_guids,
    })
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn parse_enterprise_mgmt_task_guids(stdout: &[u8]) -> Option<Vec<String>> {
    const PREFIX: &str = "\\Microsoft\\Windows\\EnterpriseMgmt\\";
    let paths: Vec<String> = serde_json::from_slice(stdout).ok()?;
    let mut guids = std::collections::BTreeSet::new();
    for path in &paths {
        let prefix = path.get(..PREFIX.len())?;
        if !prefix.eq_ignore_ascii_case(PREFIX) || !path.ends_with('\\') {
            return None;
        }
        let rest = &path[PREFIX.len()..];
        let Some(folder) = rest.strip_suffix('\\') else {
            continue;
        };
        if folder.contains('\\') {
            continue;
        }
        if let Some(guid) = crate::dsregcmd::extended::unbraced_guid(folder) {
            guids.insert(guid.to_ascii_lowercase());
        }
    }
    // Only an explicitly empty query establishes that no tasks were found.
    if !paths.is_empty() && guids.is_empty() {
        return None;
    }
    Some(guids.into_iter().collect())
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
    mod dsregcmd_lab;
    mod enrollment_export;

    use dsregcmd_lab::observe_fixture;

    #[cfg(windows)]
    #[test]
    fn failed_capture_is_never_selectable_as_a_bundle() {
        let parent = tempfile::tempdir().unwrap();
        let root = super::reserve_capture_bundle_root(parent.path().join("capture")).unwrap();
        let mut selectable = None;
        let result = super::stage_reserved_capture_bundle(
            root.clone(),
            DSREGCMD_SAMPLE,
            |bundle, registry| {
                let output = registry.join("enrollments.reg");
                std::fs::create_dir(&output).unwrap();
                let error = super::settle_registry_export(
                    r"HKLM\SOFTWARE\Microsoft\Enrollments",
                    &output,
                    reg_output(1),
                )
                .expect_err("a directory blocks partial export removal");
                selectable = Some(super::resolve_folder_bundle_evidence(bundle).is_ok());
                Err(error.into())
            },
        );
        assert!(result.is_err());
        assert_eq!(selectable, Some(false));
        assert!(super::resolve_folder_bundle_evidence(&root).is_err());
        assert!(
            !root.exists(),
            "the reserved capture root should be cleaned up"
        );
    }

    #[cfg(windows)]
    #[test]
    fn completed_capture_becomes_selectable_only_after_collection() {
        let parent = tempfile::tempdir().unwrap();
        let root = super::reserve_capture_bundle_root(parent.path().join("capture")).unwrap();
        let result =
            super::stage_reserved_capture_bundle(root.clone(), DSREGCMD_SAMPLE, |bundle, _| {
                assert!(super::resolve_folder_bundle_evidence(bundle).is_err());
                Ok(())
            })
            .unwrap();
        assert_eq!(
            super::resolve_folder_bundle_evidence(&root).unwrap(),
            (root, result.evidence_file_path)
        );
    }

    #[test]
    fn an_existing_capture_root_cannot_be_reserved_again() {
        let directory = tempfile::tempdir().expect("temp dir");
        let root = directory.path().join("cmtraceopen-dsregcmd-capture-test");
        assert_eq!(
            super::reserve_capture_bundle_root(root.clone()).unwrap(),
            root
        );
        let marker = root.join("owner.txt");
        std::fs::write(&marker, b"first capture").expect("write first capture marker");

        assert!(super::reserve_capture_bundle_root(root).is_err());
        assert_eq!(std::fs::read(marker).unwrap(), b"first capture");
    }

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
    use super::export_dsregcmd_shareable_bundle_blocking;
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

        // A root-only export establishes zero registry entries. Without task
        // evidence, enrollment remains unknown.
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
        assert_eq!(genuine.derived.mdm_enrolled, None);
        assert!(!missing(&genuine));
    }

    /// End to end through `load_bundle_evidence` with MDM URLs present.
    /// A root-only export supports a negative verdict only when a successful
    /// EnterpriseMgmt query found no tasks. Missing evidence leaves it unknown.
    #[test]
    fn enrollments_export_end_to_end_with_mdm_urls_shown() {
        use crate::dsregcmd::DsregcmdScheduledTaskEvidence;

        let _env_guard = dsregcmd_test_env_lock()
            .lock()
            .expect("lock dsregcmd env guard");
        let status = "\n AzureAdJoined : YES\n DomainJoined : NO\n TenantId : 11111111-2222-3333-4444-555555555555\n DeviceId : abcdefab-1111-2222-3333-abcdefabcdef\n MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc\n MdmComplianceUrl : https://portal.manage.microsoft.com/?portalAction=Compliance\n";
        let analyze_with_tasks =
            |export: Option<&[u8]>,
             unreadable: bool,
             tasks: Option<&DsregcmdScheduledTaskEvidence>| {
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
                super::write_scheduled_task_evidence(temp_dir.path(), tasks)
                    .expect("write task evidence");
                let evidence =
                    super::load_bundle_evidence(temp_dir.path().to_str().expect("utf8 path"));
                crate::dsregcmd::analyze_text_with_evidence(
                    status,
                    evidence,
                    jiff::Timestamp::now(),
                )
                .expect("analysis succeeds")
            };
        let analyze =
            |export: Option<&[u8]>, unreadable| analyze_with_tasks(export, unreadable, None);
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
        let root = std::str::from_utf8(root_only).expect("UTF-8 fixture");
        let prefix = format!("{root}[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments\\");
        let malformed_key = prefix
            .encode_utf16()
            .chain([0xD800])
            .chain("1111111-2222-3333-4444-555555555555]\r\n".encode_utf16());
        for (surrogate_label, odd_label, bom, encode) in [
            (
                "invalid UTF-16LE surrogate",
                "incomplete UTF-16LE unit",
                [0xFF, 0xFE],
                u16::to_le_bytes as fn(u16) -> [u8; 2],
            ),
            (
                "invalid UTF-16BE surrogate",
                "incomplete UTF-16BE unit",
                [0xFE, 0xFF],
                u16::to_be_bytes,
            ),
        ] {
            let invalid_surrogate: Vec<u8> = bom
                .into_iter()
                .chain(malformed_key.clone().flat_map(encode))
                .collect();
            not_read.push((surrogate_label, analyze(Some(&invalid_surrogate), false)));

            let incomplete_unit: Vec<u8> = bom
                .into_iter()
                .chain(root.encode_utf16().flat_map(encode))
                .chain([0x00])
                .collect();
            not_read.push((odd_label, analyze(Some(&incomplete_unit), false)));
        }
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
        assert_eq!(read_empty.derived.mdm_enrolled, None);
        assert_eq!(read_empty.derived.confirmed_enrollment_count, None);
        assert!(!missing(&read_empty));

        let malformed = include_bytes!("../../tests/fixtures/enterprise-mgmt-malformed-guid.json");
        let tasks = super::classify_enterprise_mgmt_tasks(native_task_output(0, malformed));
        let result = analyze_with_tasks(Some(root_only), false, tasks.as_ref());
        assert_eq!(result.derived.mdm_enrolled, None);
        assert_eq!(result.derived.confirmed_enrollment_count, None);
        assert!(!missing(&result));

        let guid = "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB";
        let matching = DsregcmdScheduledTaskEvidence {
            enterprise_mgmt_guids: vec![guid.to_owned()],
        };
        let state = "\"EnrollmentState\"=dword:00000001\r\n";
        let valid = format!("{prefix}{guid}]\r\n{state}");
        let control = analyze_with_tasks(Some(valid.as_bytes()), false, Some(&matching));
        assert_eq!(control.derived.mdm_enrolled, Some(true));
        for header in ["Windows Registry Editor Version 5.00", "REGEDIT4"] {
            let orphan = format!("{prefix}{guid}]\r\n{header}\r\n\r\n{state}");
            let result = analyze_with_tasks(Some(orphan.as_bytes()), false, Some(&matching));
            assert_eq!(result.derived.mdm_enrolled, None, "{header}");
            assert_eq!(result.derived.confirmed_enrollment_count, None);
            assert!(!missing(&result));
        }

        for child in [
            "AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB]",
            "[0123456789abcdef0123456789abcdef]",
            "0123456789abcdef]123456789abcdef",
        ] {
            let damaged = format!("{prefix}{child}]\r\n\"EnrollmentState\"=dword:00000001\r\n");
            let tasks = super::classify_enterprise_mgmt_tasks(native_task_output(0, b"[]"));
            let result = analyze_with_tasks(Some(damaged.as_bytes()), false, tasks.as_ref());
            assert_eq!(result.derived.mdm_enrolled, None);
            assert!(result.enrollment_evidence.is_none());
            assert_eq!(result.derived.confirmed_enrollment_count, None);
            assert!(!missing(&result));
        }

        for code in [0, 1] {
            let tasks = super::classify_enterprise_mgmt_tasks(native_task_output(code, b"[]"));
            let result = analyze_with_tasks(Some(root_only), false, tasks.as_ref());
            assert_eq!(result.derived.mdm_enrolled, (code == 0).then_some(false));
            assert_eq!(
                result.derived.confirmed_enrollment_count,
                (code == 0).then_some(0)
            );
            assert_eq!(missing(&result), code == 0);
        }
    }

    fn native_task_output(code: i32, stdout: &[u8]) -> std::io::Result<std::process::Output> {
        Ok(std::process::Output {
            status: exit_status(code),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        })
    }

    #[test]
    fn enterprise_mgmt_task_guids_normalize_direct_guid_folders() {
        let folders = [
            r"\Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\",
            r"\microsoft\windows\enterprisemgmt\{aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb}\",
            r"\Microsoft\Windows\EnterpriseMgmt\11111111-2222-3333-4444-555555555555\",
            r"\Microsoft\Windows\EnterpriseMgmt\ソフト\",
            r"\Microsoft\Windows\EnterpriseMgmt\{44444444-2222-3333-4444-555555555555\",
            r"\Microsoft\Windows\EnterpriseMgmt\",
            r"\Microsoft\Windows\EnterpriseMgmt\NotAGuid\aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb\",
        ];
        let stdout = serde_json::to_vec(&folders).unwrap();
        let evidence =
            super::classify_enterprise_mgmt_tasks(native_task_output(0, &stdout)).unwrap();
        assert_eq!(
            evidence.enterprise_mgmt_guids,
            [
                "11111111-2222-3333-4444-555555555555",
                "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb",
            ],
        );
    }

    #[cfg(windows)]
    mod enterprise_mgmt;

    #[test]
    fn an_observed_empty_enterprise_mgmt_folder_is_collected() {
        assert_eq!(
            super::classify_enterprise_mgmt_tasks(native_task_output(0, b"[]")),
            Some(crate::dsregcmd::DsregcmdScheduledTaskEvidence::default()),
        );
    }

    #[test]
    fn failed_or_unrecognized_task_output_is_missing_evidence() {
        let outside = [r"\Other\EnterpriseMgmt\aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb\"];
        let json = serde_json::to_vec(&outside).unwrap();
        assert!(super::classify_enterprise_mgmt_tasks(native_task_output(0, &json)).is_none());

        let malformed: &[&[u8]] = &[
            b"",
            b"Permission denied",
            br#"{"paths":[]}"#,
            b"[\"\\\\Microsoft\\\\Windows\\\\EnterpriseMgmt\\\\\x83\"]",
        ];
        for stdout in malformed {
            assert!(super::classify_enterprise_mgmt_tasks(native_task_output(0, stdout)).is_none());
        }

        assert!(super::classify_enterprise_mgmt_tasks(native_task_output(1, b"[]")).is_none());
        let mut warning = native_task_output(0, b"[]").unwrap();
        warning.stderr = b"partial listing warning".to_vec();
        assert!(super::classify_enterprise_mgmt_tasks(Ok(warning)).is_none());
        let denied = Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "task query denied",
        ));
        assert!(super::classify_enterprise_mgmt_tasks(denied).is_none());
    }

    #[test]
    fn an_imported_task_artifact_requires_an_explicit_guid_list() {
        let bundle = tempfile::tempdir().unwrap();
        let folder = bundle.path().join("evidence").join("scheduled-tasks");
        std::fs::create_dir_all(&folder).unwrap();
        let artifact = folder.join("enterprise-mgmt-tasks.json");
        for invalid in [
            "{}",
            "[[]]",
            r#"{"querySucceeded":true}"#,
            r#"{"enterpriseMgmtGuids":[]}"#,
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":"true"}"#,
        ] {
            std::fs::write(&artifact, invalid).unwrap();
            assert!(
                super::load_scheduled_task_evidence_from_bundle(bundle.path()).is_none(),
                "{invalid}"
            );
        }
        std::fs::write(
            &artifact,
            r#"{"enterpriseMgmtGuids":[],"querySucceeded":true}"#,
        )
        .unwrap();
        let observed = super::load_scheduled_task_evidence_from_bundle(bundle.path()).unwrap();
        assert!(observed.enterprise_mgmt_guids.is_empty());
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "requires an accessible EnterpriseMgmt folder on a live Windows host"]
    fn live_enterprise_mgmt_scope_is_assessable() {
        let evidence = super::collect_enterprise_mgmt_task_guids()
            .expect("EnterpriseMgmt task folder is accessible on this lab host");
        println!(
            "EnterpriseMgmt scope observed, {} GUID folders with registered tasks",
            evidence.enterprise_mgmt_guids.len()
        );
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
            stderr: Vec::new(),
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
            )
            .expect("discard partial registry export");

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
        )
        .expect("missing export needs no cleanup"));
    }

    #[test]
    fn enrollments_export_cleanup_failure_stops_capture() {
        let bundle = tempfile::tempdir().expect("create temporary bundle");
        let output = bundle.path().join("enrollments.reg");
        std::fs::create_dir(&output).expect("block file removal with a directory");
        for outcome in [reg_output(1), Err(std::io::ErrorKind::NotFound.into())] {
            let result = super::settle_registry_export(
                r"HKLM\SOFTWARE\Microsoft\Enrollments",
                &output,
                outcome,
            );
            assert!(result.is_err(), "capture must stop if cleanup failed");
            assert!(output.is_dir());
        }
    }

    #[test]
    fn enrollments_export_successful_reg_export_is_kept() {
        let (bundle, output) = bundle_with_partial_enrollments_export();

        let kept = super::settle_registry_export(
            r"HKLM\SOFTWARE\Microsoft\Enrollments",
            &output,
            reg_output(0),
        )
        .expect("keep successful registry export");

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
        assert!(result.scheduled_task_evidence.is_none());
        assert_eq!(result.masked_task_matches(), &[vec![0]]);
        assert_eq!(result.derived.confirmed_enrollment_count, Some(1));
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

    // -----------------------------------------------------------------------
    // The shareable bundle hand-off (issue #628)
    // -----------------------------------------------------------------------

    const EXPORT_TENANT_ID: &str = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
    const EXPORT_TENANT_DOMAIN: &str = "contoso.onmicrosoft.com";
    const EXPORT_ON_PREMISES_DOMAIN: &str = "corp.contoso.com";
    const EXPORT_DEVICE_ID: &str = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
    const EXPORT_THUMBPRINT: &str = "8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D";
    const EXPORT_UPN: &str = "adele.vance@contoso.onmicrosoft.com";
    const EXPORT_COMPUTER: &str = "HELPDESK-LAPTOP01.corp.contoso.com";

    /// Every identifier the hand-off has to keep out of a shareable artefact,
    /// with the class it belongs to for the failure message.
    const EXPORT_IDENTIFIERS: &[(&str, &str)] = &[
        ("tenant id", EXPORT_TENANT_ID),
        ("tenant domain", EXPORT_TENANT_DOMAIN),
        ("on-premises domain", EXPORT_ON_PREMISES_DOMAIN),
        ("device id", EXPORT_DEVICE_ID),
        ("certificate thumbprint", EXPORT_THUMBPRINT),
        ("user principal name", EXPORT_UPN),
        ("event log computer name", EXPORT_COMPUTER),
    ];

    /// Every artifact a bundle of this shape is expected to export, so a
    /// projection that quietly dropped evidence fails rather than passes on the
    /// files it happened to write.
    const EXPORT_EXPECTED_ARTIFACTS: &[&str] = &[
        "manifest.json",
        "evidence/command-output/dsregcmd-status.txt",
        "evidence/registry/cdj-joininfo.reg",
        "evidence/connectivity/scp-query.json",
        "evidence/event-logs/dsregcmd-events.json",
    ];

    /// A bundle laid out the way a live capture lays one out, with an identifier
    /// of every masked class planted in more than one artifact — including the
    /// occurrences no shaped rule reaches, such as the tenant id sitting
    /// unlabelled in a registry key path.
    fn build_shareable_export_fixture() -> tempfile::TempDir {
        use crate::intune::apps::windows::ime::models::{
            EventLogAnalysis, EventLogAnalysisSource, EventLogChannel, EventLogEntry,
            EventLogSeverity,
        };

        let temp_dir = tempfile::tempdir().expect("create temp dir");
        let command_output_dir = temp_dir.path().join("evidence").join("command-output");
        let registry_dir = temp_dir.path().join("evidence").join("registry");
        let connectivity_dir = temp_dir.path().join("evidence").join("connectivity");
        let event_logs_dir = temp_dir.path().join("evidence").join("event-logs");

        std::fs::create_dir_all(&command_output_dir).expect("create command output dir");
        std::fs::create_dir_all(&registry_dir).expect("create registry dir");
        std::fs::create_dir_all(&connectivity_dir).expect("create connectivity dir");
        std::fs::create_dir_all(&event_logs_dir).expect("create event logs dir");

        std::fs::write(
            temp_dir.path().join("manifest.json"),
            "{\n  \"manifestPath\": \"manifest.json\",\n  \"source\": \"live-dsregcmd-capture\"\n}\n",
        )
        .expect("write manifest");

        std::fs::write(
            command_output_dir.join("dsregcmd-status.txt"),
            format!(
                " AzureAdJoined : YES\n \
                 DomainJoined : YES\n \
                 TenantId : {EXPORT_TENANT_ID}\n \
                 TenantName : {EXPORT_TENANT_DOMAIN}\n \
                 DomainName : {EXPORT_ON_PREMISES_DOMAIN}\n \
                 DeviceId : {EXPORT_DEVICE_ID}\n \
                 Thumbprint : {EXPORT_THUMBPRINT}\n \
                 User Identity : {EXPORT_UPN}\n"
            ),
        )
        .expect("write dsregcmd status sample");

        std::fs::write(
            registry_dir.join("cdj-joininfo.reg"),
            format!(
                "Windows Registry Editor Version 5.00\n\n\
                 [HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo\\{EXPORT_TENANT_ID}]\n\
                 \"UserEmail\"=\"{EXPORT_UPN}\"\n\
                 \"IdpDomain\"=\"{EXPORT_TENANT_DOMAIN}\"\n"
            ),
        )
        .expect("write cloud domain join sample");

        write_bundle_json(
            &connectivity_dir.join("scp-query.json"),
            &crate::dsregcmd::DsregcmdScpQueryResult {
                scp_found: true,
                tenant_domain: Some(EXPORT_TENANT_DOMAIN.to_string()),
                azuread_id: Some(EXPORT_TENANT_ID.to_string()),
                keywords: vec![format!("azureADId:{EXPORT_TENANT_ID}")],
                domain_controller: Some(format!("dc1.{EXPORT_ON_PREMISES_DOMAIN}")),
                error: None,
            },
        );
        write_bundle_json(
            &event_logs_dir.join("dsregcmd-events.json"),
            &EventLogAnalysis {
                source_kind: EventLogAnalysisSource::Live,
                entries: vec![EventLogEntry {
                    id: 1,
                    channel: EventLogChannel::AadOperational,
                    channel_display: "AAD Operational".to_string(),
                    provider: "Microsoft-Windows-AAD".to_string(),
                    event_id: 1103,
                    severity: EventLogSeverity::Error,
                    timestamp: "2026-08-26T09:15:00Z".to_string(),
                    computer: Some(EXPORT_COMPUTER.to_string()),
                    message: format!("registration failed for {EXPORT_UPN}"),
                    correlation_activity_id: None,
                    source_file: "AAD.evtx".to_string(),
                }],
                ..Default::default()
            },
        );

        temp_dir
    }

    /// Every file in a bundle tree, read as text and joined, so one assertion
    /// covers the whole artefact instead of the file a leak was expected in.
    fn read_bundle_tree_text(root: &Path) -> String {
        let mut files = Vec::new();
        collect_files_for_test(root, &mut files);
        files.sort();
        files
            .iter()
            .map(|path| std::fs::read_to_string(path).expect("read bundle artifact"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn collect_files_for_test(directory: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(directory).expect("read bundle folder") {
            let entry = entry.expect("read bundle entry");
            let path = entry.path();
            if path.is_dir() {
                collect_files_for_test(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    /// A symlink is neither a file nor a folder as far as the bundle reader is
    /// concerned. It must not be followed, because its target can sit outside the
    /// bundle, and it must not be dropped, because the projection promises to
    /// carry every artifact. Refusing the export is the only answer that keeps
    /// both. The refusal must keep the entry name private.
    #[cfg(unix)]
    #[test]
    fn exporting_refuses_a_bundle_holding_a_non_regular_entry() {
        let bundle = build_shareable_export_fixture();
        let (_, observed) = observe_fixture(bundle.path());
        let outside = tempfile::tempdir().expect("create outside dir");
        let secret = outside.path().join("outside.txt");
        std::fs::write(&secret, "outside the bundle\n").expect("write outside file");
        std::os::unix::fs::symlink(&secret, bundle.path().join("linked.txt"))
            .expect("plant a link inside the bundle");

        let destination = tempfile::tempdir().expect("create destination dir");
        let error = match export_dsregcmd_shareable_bundle_blocking(
            &bundle.path().to_string_lossy(),
            &destination.path().to_string_lossy(),
            &observed,
        ) {
            Ok(exported) => panic!(
                "a bundle holding a link must be refused, but the export wrote {}",
                exported.bundle_path
            ),
            Err(error) => error,
        };

        let message = error.to_string();
        assert!(message.contains("Cannot verify a capture bundle entry"));
        assert!(!message.contains("linked.txt"));
        assert!(
            !message.contains("outside the bundle"),
            "the refusal must not read through the link: {message}"
        );
    }

    /// The acceptance criteria at the command layer: the artefact a support
    /// engineer would send carries none of the identifiers, it carries every
    /// artifact the bundle held, and the working copy the analyzer reads is left
    /// exactly as it was.
    #[test]
    fn exporting_writes_a_shareable_bundle_and_leaves_the_working_copy_raw() {
        let bundle = build_shareable_export_fixture();
        let raw_before = read_bundle_tree_text(bundle.path());
        for (label, marker) in EXPORT_IDENTIFIERS {
            assert!(
                raw_before.to_lowercase().contains(&marker.to_lowercase()),
                "the fixture no longer plants the {label}; the export assertion is vacuous"
            );
        }

        let destination = tempfile::tempdir().expect("create destination dir");
        let exported = export_dsregcmd_shareable_bundle_blocking(
            &bundle.path().to_string_lossy(),
            &destination.path().to_string_lossy(),
            &observe_fixture(bundle.path()).1,
        )
        .expect("export the shareable bundle");

        let shareable_root = Path::new(&exported.bundle_path);
        for expected in EXPORT_EXPECTED_ARTIFACTS {
            assert!(
                shareable_root.join(expected).is_file(),
                "the shareable bundle is missing '{expected}'"
            );
        }
        assert_eq!(
            exported.artifact_count,
            EXPORT_EXPECTED_ARTIFACTS.len(),
            "the export did not carry every artifact the bundle held"
        );

        let shareable = read_bundle_tree_text(shareable_root);
        for (label, marker) in EXPORT_IDENTIFIERS {
            assert!(
                !shareable.to_lowercase().contains(&marker.to_lowercase()),
                "the shareable bundle leaks the {label}"
            );
        }
        assert!(
            shareable.contains("\"projection\": \"dsregcmd-redacted\""),
            "the shareable bundle does not say that it is a projection: {shareable}"
        );

        assert_eq!(
            read_bundle_tree_text(bundle.path()),
            raw_before,
            "exporting rewrote the working bundle instead of projecting a copy"
        );
    }

    #[test]
    fn shareable_export_destination_is_separate_from_the_capture() {
        let capture = tempfile::tempdir().expect("create capture folder");
        let nested = capture.path().join("results");
        std::fs::create_dir(&nested).expect("create child folder");
        let output = tempfile::tempdir().expect("create sibling folder");

        for destination in [capture.path(), nested.as_path()] {
            assert!(matches!(
                super::shareable_destination(capture.path(), destination),
                Err(crate::error::AppError::InvalidInput(_))
            ));
        }
        assert_eq!(
            super::shareable_destination(capture.path(), output.path())
                .expect("accept the separate destination"),
            output.path().canonicalize().expect("canonical output path")
        );
    }

    #[test]
    fn each_shareable_export_creates_a_distinct_folder() {
        let parent = tempfile::tempdir().expect("create export destination");
        let first = super::create_shareable_bundle_folder(parent.path()).expect("first export");
        let second = super::create_shareable_bundle_folder(parent.path()).expect("second export");

        assert_ne!(first, second);
        assert!(parent.path().join(first).is_dir());
        assert!(parent.path().join(second).is_dir());
    }

    #[test]
    fn exporting_refuses_a_folder_that_is_not_a_bundle() {
        let not_a_bundle = build_shareable_export_fixture();
        let (_, observed) = observe_fixture(not_a_bundle.path());
        std::fs::remove_file(not_a_bundle.path().join(super::MANIFEST_FILE)).unwrap();
        let destination = tempfile::tempdir().expect("create destination dir");

        let error = export_dsregcmd_shareable_bundle_blocking(
            &not_a_bundle.path().to_string_lossy(),
            &destination.path().to_string_lossy(),
            &observed,
        )
        .expect_err("expected a non-bundle folder to be refused");

        assert!(
            error
                .to_string()
                .contains("not a supported dsregcmd evidence bundle"),
            "expected the bundle-location error, saw: {error}"
        );
    }

    /// A bundle with no command output classifies nothing, and an artefact
    /// written from it would look projected without being projected.
    #[test]
    fn exporting_refuses_a_bundle_with_no_command_output() {
        let bundle = build_shareable_export_fixture();
        let (_, observed) = observe_fixture(bundle.path());
        std::fs::remove_file(&observed.evidence_file_path).unwrap();
        let destination = tempfile::tempdir().expect("create destination dir");

        let error = export_dsregcmd_shareable_bundle_blocking(
            &bundle.path().to_string_lossy(),
            &destination.path().to_string_lossy(),
            &observed,
        )
        .expect_err("expected a bundle with no command output to be refused");

        assert!(
            error
                .to_string()
                .contains("does not contain dsregcmd evidence"),
            "expected the missing-evidence error, saw: {error}"
        );
    }

    #[test]
    fn exporting_refuses_known_json_evidence_with_the_wrong_type() {
        for (relative_path, invalid_json) in [
            (super::ARTIFACT_ENDPOINT_TESTS, "false"),
            (super::ARTIFACT_SCP_QUERY, "false"),
            (super::ARTIFACT_SCHEDULED_TASKS, "false"),
            (super::ARTIFACT_EVENT_LOGS, "false"),
            (super::ARTIFACT_SCHEDULED_TASKS, "[]"),
        ] {
            let bundle = build_shareable_export_fixture();
            let (_, observed) = observe_fixture(bundle.path());
            let artifact = bundle.path().join(relative_path);
            std::fs::create_dir_all(artifact.parent().expect("evidence directory"))
                .expect("create evidence directory");
            std::fs::write(artifact, invalid_json).expect("write wrong JSON type");
            let destination = tempfile::tempdir().expect("create destination");

            let error = export_dsregcmd_shareable_bundle_blocking(
                &bundle.path().to_string_lossy(),
                &destination.path().to_string_lossy(),
                &observed,
            )
            .expect_err("expected the export to refuse invalid evidence");
            assert!(matches!(&error, crate::error::AppError::InvalidInput(_)));
            assert!(error.to_string().contains(relative_path), "{error}");
            assert_eq!(
                std::fs::read_dir(destination.path())
                    .expect("read destination")
                    .count(),
                0,
            );
        }
    }

    #[test]
    fn exporting_projection_failure_creates_no_output() {
        for malformed_json in [false, true] {
            let bundle = build_shareable_export_fixture();
            let (_, observed) = observe_fixture(bundle.path());
            let (relative_path, invalid_text, expected_error) = if malformed_json {
                ("evidence/event-logs/dsregcmd-events.json", "{", "JSON")
            } else {
                // Remove the fields from the existing fixture's status capture.
                (
                    "evidence/command-output/dsregcmd-status.txt",
                    "",
                    "classification failed",
                )
            };
            std::fs::write(bundle.path().join(relative_path), invalid_text)
                .expect("invalidate projection input");
            let raw_before = read_bundle_tree_text(bundle.path());
            for existing_destination in [false, true] {
                let parent = tempfile::tempdir().expect("create destination parent");
                let destination = parent.path().join("export");
                if existing_destination {
                    std::fs::create_dir(&destination).expect("create empty destination");
                }
                let error = export_dsregcmd_shareable_bundle_blocking(
                    &bundle.path().to_string_lossy(),
                    &destination.to_string_lossy(),
                    &observed,
                )
                .expect_err("projection must fail before writing output");
                assert!(matches!(error, crate::error::AppError::InvalidInput(_)));
                let message = error.to_string();
                assert!(
                    message.contains(expected_error)
                        || (!malformed_json
                            && message.contains("The analyzed status or evidence changed.")),
                    "{error}"
                );
                if existing_destination {
                    assert_eq!(
                        std::fs::read_dir(&destination)
                            .expect("read destination")
                            .count(),
                        0
                    );
                } else {
                    assert!(
                        !destination.exists(),
                        "failed projection created its destination"
                    );
                }
                assert_eq!(read_bundle_tree_text(bundle.path()), raw_before);
            }
        }
    }

    /// A minimal bundle holding one planted registry artifact, written with the
    /// bytes supplied.
    fn build_bundle_with_registry_artifact(contents: &[u8]) -> tempfile::TempDir {
        let bundle = tempfile::tempdir().expect("create temp dir");
        let command_output_dir = bundle.path().join("evidence").join("command-output");
        let registry_dir = bundle.path().join("evidence").join("registry");
        std::fs::create_dir_all(&command_output_dir).expect("create command output dir");
        std::fs::create_dir_all(&registry_dir).expect("create registry dir");

        std::fs::write(
            bundle.path().join("manifest.json"),
            "{\n  \"manifestPath\": \"manifest.json\"\n}\n",
        )
        .expect("write manifest");
        std::fs::write(
            command_output_dir.join("dsregcmd-status.txt"),
            format!(
                " AzureAdJoined : YES\n TenantId : {EXPORT_TENANT_ID}\n TenantName : {EXPORT_TENANT_DOMAIN}\n"
            ),
        )
        .expect("write dsregcmd status sample");
        std::fs::write(registry_dir.join("enrollments.reg"), contents)
            .expect("write registry artifact");

        bundle
    }

    /// A real capture's `.reg` exports are frequently UTF-16LE, because that is
    /// what `reg.exe` writes. Reading an artifact as UTF-8 alone rejected the
    /// whole export, so the decode order is pinned here rather than assumed.
    #[test]
    fn exporting_decodes_a_utf16le_registry_artifact_rather_than_rejecting_it() {
        let reg_content = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n\
             [HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\r\n\
             \"UPN\"=\"{EXPORT_UPN}\"\r\n"
        );
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in reg_content.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }

        let bundle = build_bundle_with_registry_artifact(&utf16);
        let destination = tempfile::tempdir().expect("create destination dir");
        let exported = export_dsregcmd_shareable_bundle_blocking(
            &bundle.path().to_string_lossy(),
            &destination.path().to_string_lossy(),
            &observe_fixture(bundle.path()).1,
        )
        .expect("export a bundle whose registry artifact is UTF-16LE");

        let shareable = read_bundle_tree_text(Path::new(&exported.bundle_path));
        assert!(
            shareable.contains("Windows Registry Editor Version 5.00"),
            "the UTF-16 export was not decoded into readable text: {shareable}"
        );
        assert!(
            !shareable.contains(EXPORT_UPN),
            "the decoded artifact still leaks the enrollment user principal name: {shareable}"
        );
    }

    /// Binary content has no text representation, and shipping it as mojibake
    /// would corrupt evidence silently where failing says so.
    #[test]
    fn exporting_refuses_an_artifact_that_is_not_text() {
        let binary = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10";

        let bundle = build_bundle_with_registry_artifact(
            b"Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments]\n",
        );
        let (_, observed) = observe_fixture(bundle.path());
        std::fs::write(
            bundle.path().join("evidence/registry/enrollments.reg"),
            binary,
        )
        .unwrap();
        let destination = tempfile::tempdir().expect("create destination dir");
        let error = export_dsregcmd_shareable_bundle_blocking(
            &bundle.path().to_string_lossy(),
            &destination.path().to_string_lossy(),
            &observed,
        )
        .expect_err("expected a non-text artifact to be refused");

        assert!(
            error.to_string().contains("is not text"),
            "expected the non-text-artifact error, saw: {error}"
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
