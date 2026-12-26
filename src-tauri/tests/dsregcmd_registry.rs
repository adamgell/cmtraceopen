#![cfg(feature = "dsregcmd")]

use app_lib::dsregcmd::registry::load_os_version_evidence;

const ROOT: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

fn load_build(body: &str) -> (Option<String>, Option<u32>) {
    let bundle = tempfile::tempdir().unwrap();
    let registry = bundle.path().join("evidence").join("registry");
    std::fs::create_dir_all(&registry).unwrap();
    std::fs::write(
        registry.join("os-version.reg"),
        format!("Windows Registry Editor Version 5.00\n\n{body}\n"),
    )
    .unwrap();
    let evidence = load_os_version_evidence(bundle.path()).unwrap();
    (evidence.current_build, evidence.ubr)
}

#[test]
fn blank_current_build_uses_current_build_number_and_preserves_zero_ubr() {
    for (primary, expected) in [("22631", "22631"), ("", "26100"), ("  \t ", "26100")] {
        let body = format!(
            r#"[{ROOT}]
"CurrentBuild"="{primary}"
"CurrentBuildNumber"="26100"
"UBR"=dword:00000000"#
        );
        assert_eq!(
            load_build(&body),
            (Some(expected.into()), Some(0)),
            "primary {primary:?}"
        );
    }
}

#[test]
fn os_build_and_ubr_belong_only_to_the_current_version_root() {
    let child = format!(
        r#"[{ROOT}\Diagnostics]
"CurrentBuild"="99999"
"UBR"=dword:00000063"#
    );
    assert_eq!(load_build(&child), (None, None));
    let root = format!(
        r#"[{ROOT}]
"CurrentBuildNumber"="26100"
"UBR"=dword:00000000"#
    );
    for body in [
        root.clone(),
        format!("{root}\n{child}"),
        format!("{child}\n{root}"),
    ] {
        assert_eq!(load_build(&body), (Some("26100".into()), Some(0)));
    }
}

#[test]
fn os_claims_require_agreement_across_machine_hive_aliases() {
    let short = ROOT
        .replace("HKEY_LOCAL_MACHINE", "HKLM")
        .to_ascii_lowercase();
    for field in ["CurrentBuild", "CurrentBuildNumber"] {
        let root = format!(
            r#"[{ROOT}]
"{field}"="26100"
"UBR"=dword:00000000"#
        );
        for (build, ubr, expected) in [
            ("26100", "00000000", (Some("26100".into()), Some(0))),
            ("22631", "00000000", (None, Some(0))),
            ("26100", "00000063", (Some("26100".into()), None)),
        ] {
            let alias = format!(
                r#"[{short}]
"{}"="{build}"
"ubr"=dword:{ubr}"#,
                field.to_ascii_lowercase()
            );
            for body in [format!("{root}\n{alias}"), format!("{alias}\n{root}")] {
                assert_eq!(load_build(&body), expected, "{body}");
            }
        }
    }
}

#[test]
fn os_claims_treat_only_valid_blank_primary_builds_as_equivalent() {
    let short = ROOT.replace("HKEY_LOCAL_MACHINE", "HKLM");
    let section = |key: &str, primary: &str| {
        format!(
            r#"[{key}]
"CurrentBuild"={primary}
"CurrentBuildNumber"="26100""#
        )
    };
    let root = section(ROOT, "\"\"");
    for (primary, expected) in [
        ("\"22631\"", None),
        ("22631", None),
        ("\" \t \"", Some("26100".into())),
    ] {
        let alias = section(&short, primary);
        for body in [format!("{root}\n{alias}"), format!("{alias}\n{root}")] {
            assert_eq!(load_build(&body).0, expected, "{body}");
        }
    }
}

#[test]
fn os_claims_ignore_unquoted_build_number_after_blank_build() {
    let body = format!(
        r#"[{ROOT}]
"CurrentBuild"=""
"CurrentBuildNumber"=26100
"UBR"=dword:00000000"#
    );
    assert_eq!(load_build(&body), (None, Some(0)));
}

#[test]
fn os_claims_stop_at_damaged_headers_and_repeated_preambles() {
    let claims_after = |line: &str| {
        load_build(&format!(
            r#"[{ROOT}]
{line}
"CurrentBuild"="99999"
"UBR"=dword:00000063"#
        ))
    };
    assert_eq!(
        claims_after(r#""ProductName"="Windows 11 [Enterprise]""#),
        (Some("99999".into()), Some(99))
    );
    let child = format!(r"{ROOT}\Diagnostics");
    for boundary in [
        format!("{child}]"),
        child.replace("HKEY", "HKE"),
        child,
        "REGEDIT4".into(),
    ] {
        assert_eq!(claims_after(&boundary), (None, None), "{boundary}");
    }
}

#[test]
fn blank_build_number_does_not_supply_a_missing_build() {
    let body = format!(
        r#"[{ROOT}]
"CurrentBuild"=""
"CurrentBuildNumber"="   "
"UBR"=dword:00000000"#
    );
    assert_eq!(load_build(&body), (None, Some(0)));
}
