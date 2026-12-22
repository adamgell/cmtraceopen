#[test]
fn task_query_distinguishes_empty_scope_from_provider_failure_without_reading_live_tasks() {
    let exe =
        super::super::resolve_system32_binary(r"WindowsPowerShell\v1.0\powershell.exe").unwrap();
    let query = super::super::ENTERPRISE_MGMT_QUERY
        .replace(r"ScheduledTasks\Get-ScheduledTask", "Read-FixtureTasks");
    assert!(!query.to_ascii_lowercase().contains("get-scheduledtask"));
    let run = |body: &str| {
        let script = format!("function Read-FixtureTasks {{ param($TaskPath) if ($TaskPath) {{ throw 'no match' }} {body} }}\n{query}");
        super::super::classify_enterprise_mgmt_tasks(
            crate::process_util::hidden_command(&exe)
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .output(),
        )
    };
    let empty = run(r"[pscustomobject]@{TaskPath='\Microsoft\Windows\Other\'}")
        .expect("completed provider enumeration must allow zero matching tasks");
    assert!(empty.enterprise_mgmt_guids.is_empty());
    assert!(run("throw 'unavailable'").is_none());
    let root = run(r"[pscustomobject]@{TaskPath='\'}").unwrap();
    assert!(root.enterprise_mgmt_guids.is_empty());
    let partial =
        run(r"[pscustomobject]@{TaskPath='\Microsoft\Windows\Other\'}; throw 'unavailable'");
    assert!(partial.is_none());
    let malformed = [
        r"[pscustomobject]@{}",
        r"[pscustomobject]@{TaskPath=$null}",
        r"[pscustomobject]@{TaskPath=''}",
        r"[pscustomobject]@{TaskPath='\Microsoft\Windows\EnterpriseMgmt'}",
        r"[pscustomobject]@{TaskPath='Microsoft\Windows\EnterpriseMgmt\'}",
        r"[pscustomobject]@{TaskPath='\Microsoft\\Windows\EnterpriseMgmt\'}",
        r"[pscustomobject]@{TaskPath='\Microsoft/Windows/EnterpriseMgmt\'}",
        r"[pscustomobject]@{TaskPath=@('\Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\')}",
    ];
    let misclassified: Vec<_> = malformed
        .iter()
        .enumerate()
        .filter_map(|(index, body)| run(body).map(|_| index))
        .collect();
    assert!(misclassified.is_empty(), "accepted cases {misclassified:?}");
    let observed = run(r"[pscustomobject]@{TaskPath='\Microsoft\Windows\EnterpriseMgmt\AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB\'}").unwrap();
    assert_eq!(
        observed.enterprise_mgmt_guids,
        ["aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"]
    );
}
