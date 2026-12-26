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
fn blank_build_number_does_not_supply_a_missing_build() {
    let body = format!(
        r#"[{ROOT}]
"CurrentBuild"=""
"CurrentBuildNumber"="   "
"UBR"=dword:00000000"#
    );
    assert_eq!(load_build(&body), (None, Some(0)));
}
