use super::{
    bundle_with_partial_enrollments_export, dsregcmd_test_env_lock, reg_output, DSREGCMD_SAMPLE,
};

#[test]
fn enrollments_export_diagnostics_preserve_other_exports_and_propagate_cleanup_errors() {
    let bundle = tempfile::tempdir().unwrap();
    let file = bundle.path().join("os-version.reg");
    std::fs::write(&file, b"version evidence").unwrap();
    let diagnostic = || {
        let mut process = reg_output(0).unwrap();
        process.stderr = b"warning".to_vec();
        Ok(process)
    };
    assert!(super::super::settle_registry_export(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        &file,
        diagnostic(),
    )
    .unwrap());
    assert!(file.exists());

    let blocked = bundle.path().join("enrollments.reg");
    std::fs::create_dir(&blocked).unwrap();
    assert!(super::super::settle_registry_export(
        r"HKLM\SOFTWARE\Microsoft\Enrollments",
        &blocked,
        diagnostic(),
    )
    .is_err());
}

#[test]
fn enrollments_export_with_diagnostics_cannot_prove_an_empty_registry() {
    for (stderr, expected) in [
        (&b""[..], Some(false)),
        (b" \r\n", Some(false)),
        (b"ERROR: Access is denied.\r\n", None),
        (b"\xff\xfe\x01", None),
    ] {
        let (bundle, output) = bundle_with_partial_enrollments_export();
        let mut process = reg_output(0).unwrap();
        process.stderr = stderr.to_vec();
        super::super::settle_registry_export(
            r"HKLM\SOFTWARE\Microsoft\Enrollments",
            &output,
            Ok(process),
        )
        .unwrap();
        let tasks = crate::dsregcmd::DsregcmdScheduledTaskEvidence::default();
        super::super::write_scheduled_task_evidence(bundle.path(), Some(&tasks)).unwrap();
        let result = {
            let _guard = dsregcmd_test_env_lock().lock().unwrap();
            super::super::analyze_dsregcmd_blocking(DSREGCMD_SAMPLE, bundle.path().to_str())
        }
        .expect("analyze synthetic joined device");
        assert_eq!(result.derived.mdm_enrolled, expected, "{stderr:?}");
        assert_eq!(
            result.derived.confirmed_enrollment_count,
            expected.map(|_| 0)
        );
        assert_eq!(output.exists(), expected.is_some());
        assert_eq!(
            result
                .diagnostics
                .iter()
                .any(|finding| finding.id == "enrollment-missing-on-joined"),
            expected == Some(false)
        );
    }
}
