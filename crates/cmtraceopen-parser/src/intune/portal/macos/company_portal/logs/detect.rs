//! Source-kind detection for direct Company Portal macOS application logs.
//!
//! Record structure and the process field identify candidates. The path is
//! only a hint. Competing macOS artifacts such as unified-log exports, saved
//! diagnostic reports and logs from other Intune processes are rejected.

use super::grammar::{
    declares_version, is_company_portal_process, looks_like_record_start, parse_record_head,
    split_physical_lines,
};
use super::models::{
    PortalDetection, PortalDetectionConfidence, PortalSignature, PortalSourceKind,
    COMPANY_PORTAL_LOG_DIRECTORY_HINT,
};

/// Initial sample size. A window of other agent records can precede a Portal header.
pub const DETECTION_SAMPLE_LINES: usize = 200;

/// A strict majority of record-start lines must satisfy the full grammar before
/// the artifact is treated as structurally sound.
const MIN_WELL_FORMED_RATIO: f32 = 0.5;

/// True when a caller-supplied path sits under the known Company Portal log
/// folder. A hint only — never sufficient on its own.
pub fn path_hint_matches(path: &str) -> bool {
    let normalized = path.replace('\\', "/");

    // A bare substring test also accepts sibling directories whose names merely
    // start with the hint, such as `Library/Logs/CompanyPortalBackup/`. The hint
    // can never change the source kind, but it is reported in detection
    // metadata as a signature, so it should not claim a match it does not have.
    // Require the hint to end at a path-segment boundary.
    normalized
        .match_indices(COMPANY_PORTAL_LOG_DIRECTORY_HINT)
        .any(|(start, matched)| {
            let starts_segment = start == 0 || normalized.as_bytes()[start - 1] == b'/';
            let after = &normalized[start + matched.len()..];
            starts_segment && (after.is_empty() || after.starts_with('/'))
        })
}

fn looks_like_unified_log_ndjson(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with('{')
        && trimmed.contains("\"eventMessage\"")
        && (trimmed.contains("\"processImagePath\"") || trimmed.contains("\"subsystem\""))
}

fn looks_like_diagnostic_report_header(line: &str) -> bool {
    line.trim()
        .eq_ignore_ascii_case("Company Portal Diagnostic Report")
}

/// Detect what a candidate artifact actually is.
///
/// `path_hint` is optional and only ever contributes a [`PortalSignature`]; it
/// cannot change the resulting [`PortalSourceKind`].
pub fn detect_company_portal_macos_log(text: &str, path_hint: Option<&str>) -> PortalDetection {
    let lines = split_physical_lines(text);
    let mut sample = lines.as_slice();

    // Rotation cuts a file at a byte boundary, not a record boundary, so a
    // rotated member can open with a long run of continuation lines from a
    // payload that began in the previous member. When the head window shows no
    // evidence of any kind, re-anchor the sample at the first line that looks
    // like a record start instead of declaring the whole file unrecognized and
    // dropping every record in it. This stays content-only: the re-anchor is
    // driven by the text, never by the path hint, and it only runs when the head
    // window was entirely inconclusive, so the NDJSON and diagnostic-report
    // negatives still decide from the head as before.
    let head_window_inconclusive = sample.iter().take(DETECTION_SAMPLE_LINES).all(|line| {
        !looks_like_record_start(line)
            && !looks_like_unified_log_ndjson(line)
            && !looks_like_diagnostic_report_header(line)
    });
    if head_window_inconclusive {
        if let Some(first_start) = lines.iter().position(|line| looks_like_record_start(line)) {
            sample = &lines[first_start..];
        }
    }

    let mut record_start_lines = 0u32;
    let mut record_head_lines = 0u32;
    let mut company_portal_record_lines = 0u32;
    let mut ndjson_lines = 0u32;
    let mut report_header_lines = 0u32;
    let mut has_banner = false;
    let mut sampled_lines = 0u32;

    for (index, line) in sample.iter().enumerate() {
        // Malformed starts or other agents can precede the first complete Portal head.
        if index >= DETECTION_SAMPLE_LINES
            && (record_start_lines == 0
                || company_portal_record_lines > 0
                || ndjson_lines > 0
                || report_header_lines > 0)
        {
            break;
        }
        sampled_lines += 1;
        if looks_like_record_start(line) {
            record_start_lines += 1;
        }
        match parse_record_head(line) {
            Some(head) => {
                record_head_lines += 1;
                if is_company_portal_process(&head.process) {
                    company_portal_record_lines += 1;
                    has_banner = has_banner || declares_version(&head.message);
                }
            }
            None => {
                if looks_like_unified_log_ndjson(line) {
                    ndjson_lines += 1;
                } else if looks_like_diagnostic_report_header(line) {
                    report_header_lines += 1;
                }
            }
        }
    }

    let path_hint_matched = path_hint.is_some_and(path_hint_matches);
    let mut signatures = Vec::new();
    let mut rejections = Vec::new();
    if path_hint_matched {
        signatures.push(PortalSignature::PathHint);
    }
    if record_head_lines > 0 {
        signatures.push(PortalSignature::RecordGrammar);
    }
    if company_portal_record_lines > 0 {
        signatures.push(PortalSignature::CompanyPortalProcessToken);
    }
    if has_banner {
        signatures.push(PortalSignature::VersionBanner);
    }
    if ndjson_lines > 0 {
        signatures.push(PortalSignature::UnifiedLogNdjsonShape);
    }
    if report_header_lines > 0 {
        signatures.push(PortalSignature::DiagnosticReportHeader);
    }
    signatures.sort_unstable();
    signatures.dedup();

    let (source_kind, confidence) = if company_portal_record_lines > 0 {
        let well_formed_ratio = if record_start_lines == 0 {
            1.0
        } else {
            record_head_lines as f32 / record_start_lines as f32
        };
        let confidence = if well_formed_ratio <= MIN_WELL_FORMED_RATIO {
            rejections.push(format!(
                "only {record_head_lines} of {record_start_lines} record starts satisfied the grammar"
            ));
            PortalDetectionConfidence::Low
        } else {
            PortalDetectionConfidence::Probable
        };
        (PortalSourceKind::CompanyPortalMacosAppLog, confidence)
    } else if ndjson_lines > 0 {
        rejections.push(
            "records are Apple unified-log ndjson objects, not Company Portal app-log records"
                .to_string(),
        );
        (
            PortalSourceKind::MacosUnifiedLogExport,
            PortalDetectionConfidence::Rejected,
        )
    } else if report_header_lines > 0 {
        rejections.push(
            "content is a saved Company Portal diagnostic-report summary, not a direct app log"
                .to_string(),
        );
        (
            PortalSourceKind::CompanyPortalDiagnosticReport,
            PortalDetectionConfidence::Rejected,
        )
    } else if record_head_lines > 0 {
        rejections.push(
            "records use the macOS Intune house grammar but no record declares a Company Portal process"
                .to_string(),
        );
        (
            PortalSourceKind::IntuneMacosOtherProcessLog,
            PortalDetectionConfidence::Rejected,
        )
    } else {
        rejections.push("no Company Portal record structure found".to_string());
        (
            PortalSourceKind::Unrecognized,
            PortalDetectionConfidence::Rejected,
        )
    };

    PortalDetection {
        source_kind,
        confidence,
        path_hint_matched,
        signatures,
        rejections,
        sampled_lines,
        record_start_lines,
        record_head_lines,
        company_portal_record_lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_hint_alone_never_confirms() {
        let detection = detect_company_portal_macos_log(
            "not a log at all",
            Some("/Users/x/Library/Logs/CompanyPortal/CompanyPortal.log"),
        );
        assert!(detection.path_hint_matched);
        assert_eq!(detection.source_kind, PortalSourceKind::Unrecognized);
        assert_eq!(detection.confidence, PortalDetectionConfidence::Rejected);
    }

    #[test]
    fn process_token_in_message_text_never_confirms() {
        let text = "2026-05-12 08:14:20:104 | IntuneMdmAgent | I | 300140 | SyncActivityTracer | Sync requested by CompanyPortal";
        let detection = detect_company_portal_macos_log(text, None);
        assert_eq!(
            detection.source_kind,
            PortalSourceKind::IntuneMacosOtherProcessLog
        );
        assert_eq!(detection.company_portal_record_lines, 0);
    }

    #[test]
    fn structural_process_field_is_probable_without_a_path_hint() {
        let text = "2026-05-12 08:14:20:104 | CompanyPortal | I | 261481 | AppDelegate | started";
        let detection = detect_company_portal_macos_log(text, None);
        assert_eq!(
            detection.source_kind,
            PortalSourceKind::CompanyPortalMacosAppLog
        );
        assert_eq!(detection.confidence, PortalDetectionConfidence::Probable);
        assert!(!detection.path_hint_matched);
    }
}
