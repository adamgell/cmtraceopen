// Pure analyzer modules live in cmtraceopen-parser::dsregcmd and are
// re-exported here so existing references to the models, the derivation
// helpers and the diagnostic-rule helpers keep resolving unchanged.
//
// The unprojected half of that lane is *not* reachable from here: the crate's
// `parser::parse_dsregcmd` and `rules::analyze_facts` are crate-internal, and
// the unprojected analysis is only obtainable through
// `analyze_text_preserving_local_values`, which is crate-internal too. This
// crate publishes through `analyze_text_with_evidence` (projected),
// `redacted_status_text` (the capture text) and `redacted_bundle_artifacts`
// (a capture bundle on its way off the machine) — ADR-004 revision 1,
// Ruling 1.
//
// `registry` stays in src-tauri because it reads `.reg` hive files from disk
// (native-only).

pub use cmtraceopen_parser::dsregcmd::{derive, extended, models, parser, rules};

// Native-only (stay in src-tauri):
//   connectivity  - uses ureq for HTTPS probes + process_util for nltest/powershell
//   event_logs    - calls into intune::eventlog_win32 and intune::evtx_parser
// Both consume crate types (DsregcmdConnectivityResult, EventLogAnalysis, etc.)
// via `crate::intune::apps::windows::ime::models::*` and `crate::dsregcmd::models::*`.
pub mod connectivity;
pub mod event_logs;

pub use cmtraceopen_parser::dsregcmd::{
    redacted_bundle_artifacts, redacted_status_text, DsregcmdActiveEvidence,
    DsregcmdAnalysisResult, DsregcmdBundleArtifact, DsregcmdBundleEvidence,
    DsregcmdConnectivityResult, DsregcmdDerived, DsregcmdDiagnosticInsight,
    DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdEvidenceSource, DsregcmdFacts,
    DsregcmdJoinType, DsregcmdOsVersionEvidence, DsregcmdPolicyEvidenceValue,
    DsregcmdProxyEvidence, DsregcmdScheduledTaskEvidence, DsregcmdScpQueryResult,
    DsregcmdWhfbPolicyEvidence,
};

pub mod registry;

pub(crate) fn plain_bundle_entry(path: &std::path::Path) -> Result<bool, crate::error::AppError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    #[cfg(windows)]
    let redirected = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    #[cfg(not(windows))]
    let redirected = metadata.is_symlink();
    if redirected {
        return Err(crate::error::AppError::InvalidInput(format!(
            "Cannot verify an unredirected dsregcmd bundle path '{}'.",
            path.display()
        )));
    }
    Ok(true)
}

/// Only accept plain entries below this capture's root, including intermediate folders.
pub(crate) fn bundle_file(root: &std::path::Path, relative: &str) -> Option<std::path::PathBuf> {
    let mut path = root.to_path_buf();
    if !plain_bundle_entry(&path).ok()? {
        return None;
    }
    for part in std::path::Path::new(relative).components() {
        let std::path::Component::Normal(name) = part else {
            return None;
        };
        path.push(name);
        if !plain_bundle_entry(&path).ok()? {
            return None;
        }
    }
    path.is_file().then_some(path)
}

/// Desktop entry point — same contract as the crate's `analyze_text` but
/// wraps the parse error into the Tauri-facing `AppError`.
///
/// `evaluated_at` is the instant the capture-freshness rules are judged against.
/// It is a parameter because the parser crate reads no clock (see #738); the
/// application boundary, which may, supplies it.
pub fn analyze_text_with_evidence(
    input: &str,
    evidence: DsregcmdBundleEvidence,
    evaluated_at: jiff::Timestamp,
) -> Result<DsregcmdAnalysisResult, crate::error::AppError> {
    cmtraceopen_parser::dsregcmd::analyze_text_with_evidence(input, evidence, evaluated_at)
        .map_err(crate::error::AppError::InvalidInput)
}
