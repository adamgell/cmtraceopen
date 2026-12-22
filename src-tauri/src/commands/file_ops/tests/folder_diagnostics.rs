use super::*;
#[test]
fn folder_io_kind_uses_os_evidence_independent_of_message() {
    use crate::commands::file_ops::folder_io_kind;
    use crate::models::log_entry::PathDiagnosticKind::*;
    use std::io::{Error, ErrorKind};
    for (source, expected) in [
        (ErrorKind::PermissionDenied, AccessDenied),
        (ErrorKind::NotFound, Missing),
        (ErrorKind::Unsupported, Unsupported),
        (ErrorKind::InvalidData, Other),
    ] {
        for message in ["access denied, limit reached", "Accès refusé"] {
            assert_eq!(folder_io_kind(&Error::new(source, message)), expected);
        }
    }
    #[cfg(windows)]
    for (code, expected) in [
        (5, AccessDenied),
        (1314, AccessDenied),
        (2, Missing),
        (3, Missing),
        (32, Other),
    ] {
        assert_eq!(
            folder_io_kind(&Error::from_raw_os_error(code)),
            expected,
            "OS code {code}"
        );
    }
}

#[test]
fn folder_diagnostics_prioritize_typed_limits_over_misleading_reasons() {
    let diagnostic = |path: &str, kind: &str, reason: &str| {
        serde_json::from_value::<PathDiagnostic>(serde_json::json!({
            "path": path, "kind": kind, "reason": reason
        }))
        .unwrap()
    };
    for reason in ["invalid delimiter", "truncated record"] {
        let ordinary = diagnostic("child.log", "other", reason);
        let listing = diagnostic(
            "root",
            "limitReached",
            "folder listing reached the entry limit",
        );
        let recursive = diagnostic("root", "limitReached", "Zu viele Einträge");
        let merged = merge_folder_diagnostics(
            vec![ordinary; MAX_FOLDER_LISTING_ERRORS - 1],
            vec![listing.clone(), recursive.clone()],
            std::path::Path::new("root"),
        );

        assert_eq!(merged.len(), MAX_FOLDER_LISTING_ERRORS);
        assert!(
            merged.contains(&listing),
            "lost listing summary for {reason}"
        );
        assert!(
            merged.contains(&recursive),
            "lost localized summary for {reason}"
        );
        let combined = serde_json::to_value(merged.last().unwrap()).unwrap();
        assert_eq!(combined["kind"], "limitReached");
    }
}

#[test]
fn folder_diagnostics_round_trip_required_kind() {
    for kind in [
        "accessDenied",
        "missing",
        "unsupported",
        "limitReached",
        "other",
    ] {
        let wire = serde_json::json!({"path": "child.log", "kind": kind, "reason": "説明"});
        let diagnostic: PathDiagnostic = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(diagnostic).unwrap(), wire);
    }
    let untyped = serde_json::json!({"path": "child.log", "reason": "説明"});
    assert!(serde_json::from_value::<PathDiagnostic>(untyped).is_err());
}
