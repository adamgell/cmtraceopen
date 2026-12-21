//! Event-level tracking over the shared IME logs.
//!
//! Ownership note: `intune::apps::windows::win32` is the canonical *transaction*
//! view of Win32 app deployments and owns that behavior alone. This module keeps
//! its event/timeline surface and public API unchanged; the identifier grammar
//! it shares with the transaction analyzer (the GUID shape) is owned by
//! [`crate::intune::common::identity`], so the two cannot drift apart.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::guid_registry::GuidRegistry;
use super::models::{IntuneEvent, IntuneEventType, IntuneStatus};
use crate::intune::common::identity::{self, guid_re, GUID_PATTERN};
use crate::parser::ccm::logical::ImeLine;

fn win32_app_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
        r#"(?i)\[Win32App\].*(?:processing|executing|installing|detected|not detected|evaluating)"#,
    )
    .unwrap()
    })
}
fn win32_result_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)\[Win32App\].*(?:result|completed|success|failed|error)"#).unwrap()
    })
}
fn win32_guid_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(&format!(
            r"(?i)(?:app|application)\s+(?:id|with\s+id)[:\s]+({GUID_PATTERN})"
        ))
        .unwrap()
    })
}
/// Matches "for app <GUID>" — common in StatusReport lines where a user GUID precedes the app GUID.
fn for_app_guid_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(&format!(r"(?i)for\s+app\s+({GUID_PATTERN})")).unwrap())
}
fn winget_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)WinGetApp.*(?:processing|installing|detected|evaluating)"#).unwrap()
    })
}
fn winget_token_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r#"(?i)(?:winget|microsoft\.winget)"#).unwrap())
}
fn appworkload_download_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:download(?:ing|ed)?|delivery\s+optimization|content\s+download|bytes\s+downloaded|download\s+progress|download\s+session|content\s+retrieval)"#,
    )
    .unwrap()
})
}
fn appworkload_staging_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:staging\s+(?:file|content)|hash\s+validation|content\s+cached|cache\s+location|expanded\s+content|extract(?:ed|ing))"#,
    )
    .unwrap()
})
}
fn appworkload_hash_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:hash\s+validation|hash\s+mismatch|hash\s+check)"#).unwrap()
    })
}
fn appworkload_install_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:install(?:ing|ation)?|execution|enforcement|installer|launching\s+install|handoff\s+to\s+install|processdetectionrules|detection\s+rule)"#,
    )
    .unwrap()
})
}
fn appworkload_retry_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:retry|retrying|reattempt|will\s+retry|attempt\s+[0-9]+\s+of\s+[0-9]+)"#,
        )
        .unwrap()
    })
}
fn appworkload_stall_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:stalled|not\s+progressing|no\s+progress|timed?\s*out|timeout|hung|retry\s+exhausted)"#,
    )
    .unwrap()
})
}
fn appworkload_queue_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:queued|queueing|requesting\s+download|waiting\s+for\s+download|waiting\s+for\s+content|pending\s+download)"#,
    )
    .unwrap()
})
}
fn appworkload_failure_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:download\s+failed|failed\s+to\s+download|hash\s+validation\s+failed|hash\s+mismatch|staging\s+failed|unable\s+to\s+download|content\s+not\s+found|cancelled|aborted|retry\s+exhausted)"#,
    )
    .unwrap()
})
}
fn appworkload_success_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:download\s+completed|download\s+succeeded|staging\s+completed|content\s+cached|hash\s+validation\s+succeeded|install\s+completed|completed\s+successfully)"#,
    )
    .unwrap()
})
}
fn sidecar_script_start_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)start\s+detectionmanager\s+sidecarscriptdetectionmanager"#).unwrap()
    })
}
fn sidecar_script_complete_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)completed\s+detectionmanager\s+sidecarscriptdetectionmanager"#).unwrap()
    })
}
fn sidecar_script_mid_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)sidecarscriptdetectionmanager\s+(?:launch|process\s+id|powershell\s+exitcode|powershell\s+execution|create\s+proxy|execution\s+is\s+done|create\s+files)"#,
    )
    .unwrap()
})
}
fn sidecar_exitcode_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r#"(?i)powershell\s+exitcode:\s*([0-9]+)"#).unwrap())
}
fn policy_eval_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:assignment\s+evaluation|targeted\s+intent|applicability\s*=|\bapplicable\b|not\s+applicable|requirement\s+rule|detection\s+rule|local\s+deadline|grs\s+expired|grs\s+not\s+expired|enforcement\s+classification|will\s+not\s+be\s+enforced)"#,
    )
    .unwrap()
})
}
fn app_action_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:app\s+with\s+id:|application\s+action|managed\s+app)"#).unwrap()
    })
}
fn applicability_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(r#"(?i)(?:applicability|applicable|not\s+applicable|requirement\s+rule|detection\s+rule|will\s+not\s+be\s+enforced)"#)
        .unwrap()
})
}
fn applicability_block_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:not\s+applicable|applicability\s*(?:=|:)\s*false|will\s+not\s+be\s+enforced|requirement\s+rule.*(?:not\s+satisfied|failed|false)|assignment.*(?:not\s+applicable|not\s+targeted)|enforcement\s+classification.*not\s+applicable)"#,
    )
    .unwrap()
})
}
fn applicability_success_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:applicability\s*(?:=|:)\s*true|requirement\s+rule.*(?:passed|satisfied|true)|assignment\s+evaluation\s+completed|applicable\s*=\s*true)"#,
    )
    .unwrap()
})
}
fn policy_pending_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:local\s+deadline|grs\s+not\s+expired|scheduled|queued|pending)"#)
            .unwrap()
    })
}
fn script_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:PowerShell\s+script|script\s+execution|running\s+script)"#).unwrap()
    })
}
fn script_result_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)script.*(?:completed|exit\s+code|result|output|failed|success)"#).unwrap()
    })
}
fn agentexecutor_script_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:powershell\s+script\s+is\s+successfully\s+executed|detection\s+script|remediation\s+script|exit\s+code|script\s+(?:completed|failed|timed?\s*out|execution)|stdout|stderr)"#,
    )
    .unwrap()
})
}
fn detection_script_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:pre-)?detection\s+script\b|\bpre-detect\b"#).unwrap()
    })
}
fn remediation_script_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)\b(?:post-)?remediation\s+script\b|\bpost-detect\b|\bremediation\b"#)
            .unwrap()
    })
}
fn script_failure_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:access\s+is\s+denied|unauthorized|permission\s+denied|term\s+'.+'\s+is\s+not\s+recognized|cannot\s+find\s+path|path\s+not\s+found|file\s+not\s+found|module\s+.*\s+not\s+found|parsererror|syntax\s+error|execution\s+policy|digitally\s+signed|failed\s+to\s+execute|exception|stderr)"#,
    )
    .unwrap()
})
}
fn remediation_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:Remediation|HealthScript|proactive\s+remediation)"#).unwrap()
    })
}
fn healthscript_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:healthscript|health\s+script|detection\s+script|remediation\s+script|pre-detect|post-detect|schedule(?:d|ing)?|compliance\s+result)"#,
    )
    .unwrap()
})
}
fn esp_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:ESP|EspBody|EnrollmentStatusPage|enrollment\s+status)"#).unwrap()
    })
}
fn sync_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r#"(?i)(?:sync\s+session|check-in|SyncSession)"#).unwrap())
}
// GUID_RE imported from guid_registry
fn error_code_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:error\s*(?:code)?|exit\s*code(?:\s+of\s+the\s+script)?|hresult|hr|result|return\s*code)\s*(?:is|[=:])\s*(0x[0-9a-fA-F]+|-?[0-9]+)"#,
    )
    .unwrap()
})
}
fn exit_code_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)exit\s*code(?:\s+of\s+the\s+script)?\s*(?:is|[=:])\s*(-?[0-9]+)"#)
            .unwrap()
    })
}
fn pending_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:pending|queued|waiting|scheduled|requesting)"#).unwrap()
    })
}
fn timeout_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)(?:timed?\s*out|timeout|stalled|hung|not\s+progressing|no\s+progress)"#)
            .unwrap()
    })
}
fn compliance_true_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r#"(?i)compliance\s+result.*\bis\s+true\b"#).unwrap())
}
fn compliance_false_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r#"(?i)compliance\s+result.*\bis\s+false\b"#).unwrap())
}
fn client_health_rule_summary_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)summary:\s*rule\s+(.+?)\s+with\s+ID\s+[0-9a-f-]{36},\s*result\s*=\s*(pass|fail),\s*details\s*=\s*(.+)$"#,
    )
    .unwrap()
})
}
fn client_health_heartbeat_success_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)the client health report was sent successfully\. done\."#).unwrap()
    })
}
fn client_health_heartbeat_failure_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:failed to send heartbeat report|exception occurred while sending heartbeat report|clienthealthruleengine\]\(sendheartbeatreport\).*(?:failed|unauthorized|exception)|found webexception in aggregateexception)"#,
    )
    .unwrap()
})
}
fn client_cert_local_machine_count_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)MDM certs found in LocalMachine count:\s*([0-9]+)"#).unwrap()
    })
}
fn client_cert_failure_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:certificate.*(?:invalid|error|fail)|private key|correct oid|expired|client cert check.*exception|exception.*certificate)"#,
    )
    .unwrap()
})
}
fn device_health_app_crash_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?is)received application event.*?<Data Name="AppName">([^<]+)</Data>.*?<Data Name="ExceptionCode">([^<]+)</Data>"#,
    )
    .unwrap()
})
}
fn sensor_memory_failure_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:error getting physically installed system memory|GetPhysicallyInstalledSystemMemory failed)"#,
    )
    .unwrap()
})
}
fn win32_app_inventory_full_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r#"(?i)\[Win32AppInventory\]\s*report type is 1\b"#).unwrap())
}
fn win32_app_inventory_no_change_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r#"(?i)no change detected in win32 app inventory delta update"#).unwrap()
    })
}
fn win32_app_inventory_delta_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)computing delta inventory\.\.\.done\.\s*add count\s*=\s*([0-9]+),\s*modify count\s*=\s*([0-9]+),\s*delete count\s*=\s*([0-9]+)"#,
    )
    .unwrap()
})
}
fn success_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:success|succeeded|completed\s+successfully|installed|detected|compliant|validated|passed)"#,
    )
    .unwrap()
})
}
fn failed_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
    Regex::new(
        r#"(?i)(?:fail|error|not\s+detected|not\s+installed|non-compliant|cancelled|aborted|exception)"#,
    )
    .unwrap()
})
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImeSourceKind {
    PrimaryIme,
    AppWorkload,
    AppActionProcessor,
    AgentExecutor,
    HealthScripts,
    ClientHealth,
    ClientCertCheck,
    DeviceHealthMonitoring,
    Sensor,
    Win32AppInventory,
    Other,
}

#[derive(Debug, Default, Clone, Copy)]
struct AppWorkloadMatchFlags {
    winget_token: bool,
    winget: bool,
    download: bool,
    staging: bool,
    hash: bool,
    install: bool,
    retry: bool,
    stall: bool,
    failure: bool,
    success: bool,
    queue: bool,
    pending: bool,
    timeout: bool,
    sidecar_script_start: bool,
    sidecar_script_complete: bool,
    sidecar_script_mid: bool,
}

impl AppWorkloadMatchFlags {
    fn from_message(msg: &str) -> Self {
        Self {
            winget_token: winget_token_re().is_match(msg),
            winget: winget_re().is_match(msg),
            download: appworkload_download_re().is_match(msg),
            staging: appworkload_staging_re().is_match(msg),
            hash: appworkload_hash_re().is_match(msg),
            install: appworkload_install_re().is_match(msg),
            retry: appworkload_retry_re().is_match(msg),
            stall: appworkload_stall_re().is_match(msg),
            failure: appworkload_failure_re().is_match(msg),
            success: appworkload_success_re().is_match(msg),
            queue: appworkload_queue_re().is_match(msg),
            pending: pending_re().is_match(msg),
            timeout: timeout_re().is_match(msg),
            sidecar_script_start: sidecar_script_start_re().is_match(msg),
            sidecar_script_complete: sidecar_script_complete_re().is_match(msg),
            sidecar_script_mid: sidecar_script_mid_re().is_match(msg),
        }
    }

    fn is_candidate(self) -> bool {
        self.download
            || self.staging
            || self.install
            || self.retry
            || self.stall
            || self.winget_token
            || self.winget
            || self.sidecar_script_start
            || self.sidecar_script_complete
            || self.sidecar_script_mid
    }
}

pub fn extract_events(
    lines: &[ImeLine],
    source_file: &str,
    registry: &GuidRegistry,
) -> Vec<IntuneEvent> {
    let mut events = Vec::new();
    let mut next_id = 0u64;
    let source_kind = classify_source_kind(source_file);

    for (index, line) in lines.iter().enumerate() {
        if source_kind == ImeSourceKind::AppWorkload {
            if let Some(event) =
                extract_appworkload_event(lines, index, line, source_file, next_id, registry)
            {
                events.push(event);
                next_id += 1;
            }
            continue;
        }

        let Some(event_type) = detect_event_type(&line.message, source_kind) else {
            continue;
        };

        let identity_context = identity::explicit_app_identity_context(&line.message);
        let guid = match &identity_context.identity {
            identity::ExplicitAppIdentity::Valid(guid) => Some(guid.clone()),
            identity::ExplicitAppIdentity::Invalid => None,
            identity::ExplicitAppIdentity::Absent => extract_guid(&line.message),
        };
        let status = determine_status(&line.message, source_kind);
        let raw_name = build_event_name(&event_type, &guid, &line.message, source_kind);

        // Inline enrichment: resolve GUID suffix immediately if possible
        let name =
            enrich_event_name_for_identity(raw_name, guid.as_deref(), &identity_context, registry);

        let detail = line.message.clone();

        events.push(IntuneEvent {
            id: next_id,
            event_type,
            name,
            guid,
            status,
            origin: event_origin(line),
            start_time: line.evidence_timestamp().map(str::to_owned),
            end_time: None,
            duration_secs: None,
            error_code: extract_error_code(&line.message),
            detail,
            source_file: source_file.to_string(),
            line_number: line.line_number,
            start_time_epoch: None,
            end_time_epoch: None,
            script_body: None,
            parent_app_guid: None,
        });
        next_id += 1;
    }

    pair_events(&mut events);
    events
}

fn enrich_event_name_for_identity(
    current_name: String,
    guid: Option<&str>,
    identity_context: &identity::ExplicitAppIdentityContext,
    registry: &GuidRegistry,
) -> String {
    let Some(guid) = guid else {
        return current_name;
    };
    let enriched = match &identity_context.identity {
        identity::ExplicitAppIdentity::Valid(_) => identity_context
            .local_name
            .as_deref()
            .and_then(|name| identity::enrich_event_name_with_name(&current_name, name)),
        identity::ExplicitAppIdentity::Absent => registry.enrich_event_name(&current_name, guid),
        identity::ExplicitAppIdentity::Invalid => None,
    };
    enriched.unwrap_or(current_name)
}

fn extract_appworkload_event(
    lines: &[ImeLine],
    index: usize,
    line: &ImeLine,
    source_file: &str,
    next_id: u64,
    registry: &GuidRegistry,
) -> Option<IntuneEvent> {
    let msg = line.message.as_str();
    if contains_any_ascii_case_insensitive(
        msg,
        &[
            "reportingmanager",
            "reportingcachemanager",
            "reporting state initialized",
            "sending reports",
            "writeabletostorage",
            "cangenerate",
            "isappreportable",
            "get policies",
        ],
    ) {
        return None;
    }

    let flags = AppWorkloadMatchFlags::from_message(msg);
    if !flags.is_candidate() {
        return None;
    }

    // Determine event type from flags
    let is_sidecar =
        flags.sidecar_script_start || flags.sidecar_script_complete || flags.sidecar_script_mid;

    let event_type = if flags.winget_token || flags.winget {
        IntuneEventType::WinGetApp
    } else if is_sidecar {
        IntuneEventType::PowerShellScript
    } else if flags.download || flags.staging || flags.retry || flags.stall {
        IntuneEventType::ContentDownload
    } else if flags.install {
        IntuneEventType::Win32App
    } else {
        return None;
    };

    let identity_context = identity::explicit_app_identity_context(msg);
    let guid = match &identity_context.identity {
        identity::ExplicitAppIdentity::Valid(guid) => Some(guid.clone()),
        identity::ExplicitAppIdentity::Invalid => None,
        identity::ExplicitAppIdentity::Absent => {
            // Preserve the established AppWorkload heuristics only when the
            // line does not claim an explicit JSON identity field.
            extract_guid(msg)
        }
    };

    if is_sidecar {
        let status = determine_sidecar_script_status(msg, flags);
        let error_code = sidecar_exitcode_re()
            .captures(msg)
            .and_then(|cap| cap.get(1))
            .map(|m| m.as_str().to_string());
        let short = guid
            .as_deref()
            .map(|g| utf8_prefix(g, 8))
            .unwrap_or("unknown");
        let phase = if flags.sidecar_script_complete {
            "Complete"
        } else if flags.sidecar_script_start {
            "Start"
        } else {
            "Running"
        };
        let raw_name = format!("Script Detection {phase} ({short})");

        let name =
            enrich_event_name_for_identity(raw_name, guid.as_deref(), &identity_context, registry);

        return Some(IntuneEvent {
            id: next_id,
            event_type,
            name,
            guid: guid.clone(),
            status,
            origin: event_origin(line),
            start_time: line.evidence_timestamp().map(str::to_owned),
            end_time: None,
            duration_secs: None,
            error_code,
            detail: msg.to_string(),
            source_file: source_file.to_string(),
            line_number: line.line_number,
            start_time_epoch: None,
            end_time_epoch: None,
            script_body: None,
            parent_app_guid: guid,
        });
    }

    let status = determine_appworkload_status(msg, flags);
    let raw_name = build_appworkload_name(&event_type, &guid, msg, flags);

    // Inline enrichment: resolve GUID suffix immediately if possible
    let name =
        enrich_event_name_for_identity(raw_name, guid.as_deref(), &identity_context, registry);
    let detail = build_appworkload_detail(lines, index, guid.as_deref(), msg, status);

    Some(IntuneEvent {
        id: next_id,
        event_type,
        name,
        guid,
        status,
        origin: event_origin(line),
        start_time: line.evidence_timestamp().map(str::to_owned),
        end_time: None,
        duration_secs: None,
        error_code: extract_error_code(msg),
        detail,
        source_file: source_file.to_string(),
        line_number: line.line_number,
        start_time_epoch: None,
        end_time_epoch: None,
        script_body: None,
        parent_app_guid: None,
    })
}

fn determine_appworkload_status(msg: &str, flags: AppWorkloadMatchFlags) -> IntuneStatus {
    if flags.stall || flags.timeout {
        IntuneStatus::Timeout
    } else if flags.retry || flags.failure {
        IntuneStatus::Failed
    } else if flags.success {
        IntuneStatus::Success
    } else if flags.queue || flags.pending || contains_ascii_case_insensitive(msg, "pending") {
        IntuneStatus::Pending
    } else {
        IntuneStatus::InProgress
    }
}

fn determine_sidecar_script_status(msg: &str, flags: AppWorkloadMatchFlags) -> IntuneStatus {
    if flags.sidecar_script_start {
        return IntuneStatus::InProgress;
    }
    if flags.sidecar_script_complete {
        // Detection complete — both detected and not-detected are successful detection runs.
        return IntuneStatus::Success;
    }
    // Mid-event: check exit code
    if let Some(cap) = sidecar_exitcode_re().captures(msg) {
        let code = cap.get(1).map_or("", |m| m.as_str());
        return if code == "0" {
            IntuneStatus::Success
        } else {
            IntuneStatus::Failed
        };
    }
    IntuneStatus::InProgress
}

fn build_appworkload_name(
    event_type: &IntuneEventType,
    guid: &Option<String>,
    msg: &str,
    flags: AppWorkloadMatchFlags,
) -> String {
    if *event_type == IntuneEventType::WinGetApp {
        return match guid.as_deref().map(short_guid) {
            Some(short) => format!("AppWorkload WinGet ({short})"),
            None => "AppWorkload WinGet".to_string(),
        };
    }

    let phase = if flags.stall {
        "Download Stall"
    } else if flags.retry {
        "Download Retry"
    } else if flags.hash {
        "Hash Validation"
    } else if flags.staging {
        "Staging"
    } else if flags.install {
        "Install"
    } else if flags.download {
        "Download"
    } else {
        return build_event_name(event_type, guid, msg, ImeSourceKind::AppWorkload);
    };

    match guid.as_deref().map(short_guid) {
        Some(short) => format!("AppWorkload {phase} ({short})"),
        None => format!("AppWorkload {phase}"),
    }
}

// When AppWorkload failures do not have clean subgraph markers nearby, fall back to a
// compact local window so the row still shows useful surrounding evidence.
const APPWORKLOAD_CONTEXT_RADIUS: usize = 10;
// Search a wider neighborhood for same-GUID lines because AppWorkload often emits
// reporting state or policy payload records well before the failure line itself.
const APPWORKLOAD_CONTEXT_LOOKAROUND: usize = 120;
// Cap the rendered context bundle so failed rows stay readable and the copied payload
// remains shareable without dragging in the entire file.
const APPWORKLOAD_CONTEXT_MAX_LINES: usize = 48;

fn build_appworkload_detail(
    lines: &[ImeLine],
    index: usize,
    guid: Option<&str>,
    msg: &str,
    status: IntuneStatus,
) -> String {
    if !matches!(status, IntuneStatus::Failed | IntuneStatus::Timeout) {
        return msg.to_string();
    }

    let context = collect_appworkload_context(lines, index, guid);
    if context.is_empty() {
        return msg.to_string();
    }

    format!("{msg}\n\nAppWorkload context:\n{}", context.join("\n"))
}

fn collect_appworkload_context(lines: &[ImeLine], index: usize, guid: Option<&str>) -> Vec<String> {
    if lines.is_empty() || index >= lines.len() {
        return Vec::new();
    }

    let (block_start, block_end) = find_appworkload_subgraph_bounds(lines, index);
    let mut selected = HashSet::new();
    for selected_index in block_start..=block_end {
        selected.insert(selected_index);
    }

    if let Some(guid) = guid {
        let lookaround_start = index.saturating_sub(APPWORKLOAD_CONTEXT_LOOKAROUND);
        let lookaround_end =
            (index + APPWORKLOAD_CONTEXT_LOOKAROUND).min(lines.len().saturating_sub(1));
        for (i, line) in lines[lookaround_start..=lookaround_end].iter().enumerate() {
            if contains_ascii_case_insensitive(&line.message, guid) {
                selected.insert(lookaround_start + i);
            }
        }
    }

    if selected.is_empty() {
        let fallback_start = index.saturating_sub(APPWORKLOAD_CONTEXT_RADIUS);
        let fallback_end = (index + APPWORKLOAD_CONTEXT_RADIUS).min(lines.len().saturating_sub(1));
        for selected_index in fallback_start..=fallback_end {
            selected.insert(selected_index);
        }
    }

    let mut indices = selected.into_iter().collect::<Vec<_>>();
    indices.sort_unstable();

    if indices.len() > APPWORKLOAD_CONTEXT_MAX_LINES {
        // Keep the lines closest to the failure first so trimmed bundles preserve the
        // immediate error context before more distant same-GUID references. For equally
        // distant lines, the lower line number wins so the final output stays chronological.
        indices.sort_by_key(|selected_index| (selected_index.abs_diff(index), *selected_index));
        indices.truncate(APPWORKLOAD_CONTEXT_MAX_LINES);
        indices.sort_unstable();
    }

    let mut formatted = Vec::with_capacity(indices.len());
    let mut previous_index = None;
    for selected_index in indices {
        if let Some(previous_index_value) = previous_index {
            if selected_index > previous_index_value + 1 {
                formatted.push(format!(
                    "… {} line(s) omitted …",
                    selected_index - previous_index_value - 1
                ));
            }
        }
        formatted.push(format_appworkload_context_line(
            &lines[selected_index],
            selected_index == index,
        ));
        previous_index = Some(selected_index);
    }

    formatted
}

fn find_appworkload_subgraph_bounds(lines: &[ImeLine], index: usize) -> (usize, usize) {
    if lines.is_empty() {
        return (0, 0);
    }

    let safe_index = index.min(lines.len() - 1);
    let mut start = safe_index;
    while start > 0 {
        let candidate = start - 1;
        let message = lines[candidate].message.as_str();
        if is_appworkload_subgraph_end(message) {
            break;
        }
        start = candidate;
        if is_appworkload_subgraph_start(message) {
            break;
        }
    }

    let mut end = safe_index;
    while end + 1 < lines.len() {
        let candidate = end + 1;
        let message = lines[candidate].message.as_str();
        if is_appworkload_subgraph_start(message) {
            break;
        }
        end = candidate;
        if is_appworkload_subgraph_end(message) {
            break;
        }
    }

    (start, end)
}

fn is_appworkload_subgraph_start(msg: &str) -> bool {
    contains_ascii_case_insensitive(msg, "processing subgraph with app ids:")
}

fn is_appworkload_subgraph_end(msg: &str) -> bool {
    contains_ascii_case_insensitive(msg, "done processing subgraph")
}

fn format_appworkload_context_line(line: &ImeLine, is_selected: bool) -> String {
    let marker = if is_selected { ">" } else { " " };
    let timestamp = line
        .timestamp_utc
        .as_deref()
        .or(line.timestamp.as_deref())
        .unwrap_or("No timestamp");
    format!(
        "{marker} L{} {timestamp} {}",
        line.line_number, line.message
    )
}

fn classify_source_kind(source_file: &str) -> ImeSourceKind {
    let file_name = Path::new(source_file)
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| source_file.to_ascii_lowercase());

    if file_name.contains("appworkload") {
        ImeSourceKind::AppWorkload
    } else if file_name.contains("appactionprocessor") {
        ImeSourceKind::AppActionProcessor
    } else if file_name.contains("agentexecutor") {
        ImeSourceKind::AgentExecutor
    } else if file_name.contains("healthscripts") {
        ImeSourceKind::HealthScripts
    } else if file_name.contains("clienthealth") {
        ImeSourceKind::ClientHealth
    } else if file_name.contains("clientcertcheck") {
        ImeSourceKind::ClientCertCheck
    } else if file_name.contains("devicehealthmonitoring") {
        ImeSourceKind::DeviceHealthMonitoring
    } else if file_name.contains("sensor") {
        ImeSourceKind::Sensor
    } else if file_name.contains("win32appinventory") {
        ImeSourceKind::Win32AppInventory
    } else if file_name.contains("intunemanagementextension") {
        ImeSourceKind::PrimaryIme
    } else {
        ImeSourceKind::Other
    }
}

fn detect_event_type(msg: &str, source_kind: ImeSourceKind) -> Option<IntuneEventType> {
    match source_kind {
        ImeSourceKind::AppWorkload => {
            if !is_appworkload_event_candidate(msg) {
                return None;
            }
            if winget_token_re().is_match(msg) || winget_re().is_match(msg) {
                return Some(IntuneEventType::WinGetApp);
            }
            if appworkload_download_re().is_match(msg)
                || appworkload_staging_re().is_match(msg)
                || appworkload_retry_re().is_match(msg)
                || appworkload_stall_re().is_match(msg)
            {
                return Some(IntuneEventType::ContentDownload);
            }
            if appworkload_install_re().is_match(msg) {
                return Some(IntuneEventType::Win32App);
            }
        }
        ImeSourceKind::AppActionProcessor => {
            if is_app_action_processor_event_candidate(msg)
                && (policy_eval_re().is_match(msg)
                    || app_action_re().is_match(msg)
                    || applicability_re().is_match(msg))
            {
                return Some(IntuneEventType::PolicyEvaluation);
            }
        }
        ImeSourceKind::AgentExecutor => {
            if !is_agent_executor_event_candidate(msg) {
                return None;
            }
            if remediation_script_re().is_match(msg) || remediation_re().is_match(msg) {
                return Some(IntuneEventType::Remediation);
            }
            if agentexecutor_script_re().is_match(msg)
                || script_re().is_match(msg)
                || script_result_re().is_match(msg)
            {
                return Some(IntuneEventType::PowerShellScript);
            }
        }
        ImeSourceKind::HealthScripts => {
            if is_healthscripts_event_candidate(msg)
                && (healthscript_re().is_match(msg) || remediation_re().is_match(msg))
            {
                return Some(IntuneEventType::Remediation);
            }
        }
        ImeSourceKind::ClientHealth => {
            if is_client_health_event_candidate(msg) {
                return Some(IntuneEventType::Other);
            }
        }
        ImeSourceKind::ClientCertCheck => {
            if is_client_cert_check_event_candidate(msg) {
                return Some(IntuneEventType::Other);
            }
        }
        ImeSourceKind::DeviceHealthMonitoring => {
            if device_health_app_crash_re().is_match(msg) {
                return Some(IntuneEventType::Other);
            }
        }
        ImeSourceKind::Sensor => {
            if sensor_memory_failure_re().is_match(msg) {
                return Some(IntuneEventType::Other);
            }
        }
        ImeSourceKind::Win32AppInventory => {
            if is_win32_app_inventory_event_candidate(msg) {
                return Some(IntuneEventType::Other);
            }
        }
        ImeSourceKind::PrimaryIme | ImeSourceKind::Other => {}
    }

    if win32_app_re().is_match(msg) || win32_result_re().is_match(msg) {
        Some(IntuneEventType::Win32App)
    } else if winget_re().is_match(msg) {
        Some(IntuneEventType::WinGetApp)
    } else if script_re().is_match(msg) || script_result_re().is_match(msg) {
        Some(IntuneEventType::PowerShellScript)
    } else if remediation_re().is_match(msg) {
        Some(IntuneEventType::Remediation)
    } else if esp_re().is_match(msg) {
        Some(IntuneEventType::Esp)
    } else if sync_re().is_match(msg) {
        Some(IntuneEventType::SyncSession)
    } else {
        None
    }
}

fn is_agent_executor_event_candidate(msg: &str) -> bool {
    if ends_with_ascii_case_insensitive(msg, ".timeout")
        || ends_with_ascii_case_insensitive(msg, "quotedtimeoutfilepath.txt")
        || contains_any_ascii_case_insensitive(
            msg,
            &[
                "prepare to run powershell script",
                "remediation script option gets invoked",
                "creating command line parser",
                "adding argument",
                "powershell path is",
            ],
        )
    {
        return false;
    }

    contains_any_ascii_case_insensitive(
        msg,
        &[
            "powershell exit code",
            "powershell script is successfully executed",
            "detection script",
            "remediation script",
            "script completed",
            "script failed",
            "script execution",
            "timed out",
            "timeout",
            "stdout",
            "stderr",
            "exit code",
        ],
    )
}

fn is_appworkload_event_candidate(msg: &str) -> bool {
    if contains_any_ascii_case_insensitive(
        msg,
        &[
            "reportingmanager",
            "reportingcachemanager",
            "reporting state initialized",
            "sending reports",
            "writeabletostorage",
            "cangenerate",
            "isappreportable",
        ],
    ) {
        return false;
    }

    appworkload_download_re().is_match(msg)
        || appworkload_staging_re().is_match(msg)
        || appworkload_install_re().is_match(msg)
        || appworkload_retry_re().is_match(msg)
        || appworkload_stall_re().is_match(msg)
        || winget_token_re().is_match(msg)
}

fn is_app_action_processor_event_candidate(msg: &str) -> bool {
    !(contains_ascii_case_insensitive(msg, "processor initializing")
        || (contains_ascii_case_insensitive(msg, "found:")
            && contains_ascii_case_insensitive(msg, "apps with intent"))
        || contains_ascii_case_insensitive(
            msg,
            "evaluating install enforcement actions for app with id",
        )
        || contains_ascii_case_insensitive(msg, "no action required for app with id"))
        && contains_any_ascii_case_insensitive(
            msg,
            &[
                "app with id:",
                "assignment evaluation",
                "targeted intent",
                "applicability =",
                "not applicable",
                "local deadline",
                "grs expired",
                "grs not expired",
                "requirement rule",
                "detection rule",
                "will not be enforced",
            ],
        )
}

fn is_healthscripts_event_candidate(msg: &str) -> bool {
    if contains_any_ascii_case_insensitive(
        msg,
        &[
            "inspect hourly schedule",
            "job is queued and will be scheduled",
            "completed user session",
        ],
    ) {
        return false;
    }

    contains_any_ascii_case_insensitive(
        msg,
        &[
            "detection script",
            "remediation script",
            "exit code of the script",
            "compliance result",
            "pre-detect",
            "post-detect",
            "timed out",
            "timeout",
            "failed",
            "schedule",
        ],
    )
}

fn is_client_health_event_candidate(msg: &str) -> bool {
    client_health_heartbeat_success_re().is_match(msg)
        || client_health_heartbeat_failure_re().is_match(msg)
        || matches!(
            parse_client_health_summary(msg),
            Some((_, IntuneStatus::Failed, _))
        )
}

fn is_client_cert_check_event_candidate(msg: &str) -> bool {
    parse_client_cert_local_machine_count(msg) == Some(0) || client_cert_failure_re().is_match(msg)
}

fn is_win32_app_inventory_event_candidate(msg: &str) -> bool {
    win32_app_inventory_full_re().is_match(msg)
        || win32_app_inventory_no_change_re().is_match(msg)
        || matches!(parse_win32_app_inventory_delta(msg), Some((add, modify, delete)) if add > 0 || modify > 0 || delete > 0)
}

fn extract_guid(msg: &str) -> Option<String> {
    // 1. Specific "app id" / "application with id" pattern
    win32_guid_re()
        .captures(msg)
        .and_then(|cap| cap.get(1))
        .map(|value| value.as_str().to_string())
        // 2. "for app <GUID>" — avoids grabbing a user GUID that precedes the app GUID
        .or_else(|| {
            for_app_guid_re()
                .captures(msg)
                .and_then(|cap| cap.get(1))
                .map(|value| value.as_str().to_string())
        })
        // 3. PolicyId from JSON payloads (HealthScripts, script results)
        .or_else(|| extract_policy_id(msg))
        // 4. Generic first GUID fallback
        .or_else(|| {
            guid_re()
                .captures(msg)
                .and_then(|cap| cap.get(1))
                .map(|value| value.as_str().to_string())
        })
}

/// Extract PolicyId from JSON payloads in HealthScripts/script result messages.
/// Handles lines like: `"PolicyId":"79880037-a3c4-489a-a7e6-a6a705b52b78"`
fn extract_policy_id(msg: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(&format!(r#"(?i)"PolicyId"\s*:\s*\\?"({GUID_PATTERN})\\?""#)).unwrap()
    });
    re.captures(msg)
        .and_then(|cap| cap.get(1))
        .map(|m| m.as_str().to_string())
}

fn extract_error_code(msg: &str) -> Option<String> {
    error_code_re()
        .captures(msg)
        .and_then(|cap| cap.get(1))
        .map(|value| value.as_str().to_string())
}

fn determine_status(msg: &str, source_kind: ImeSourceKind) -> IntuneStatus {
    if compliance_true_re().is_match(msg) {
        return IntuneStatus::Success;
    }
    if compliance_false_re().is_match(msg) {
        return IntuneStatus::Failed;
    }
    if let Some(exit_code) = exit_code_re()
        .captures(msg)
        .and_then(|cap| cap.get(1))
        .and_then(|value| value.as_str().parse::<i32>().ok())
    {
        return if exit_code == 0 {
            IntuneStatus::Success
        } else {
            IntuneStatus::Failed
        };
    }

    match source_kind {
        ImeSourceKind::AppWorkload => {
            if appworkload_stall_re().is_match(msg) || timeout_re().is_match(msg) {
                IntuneStatus::Timeout
            } else if appworkload_retry_re().is_match(msg) || appworkload_failure_re().is_match(msg)
            {
                IntuneStatus::Failed
            } else if appworkload_success_re().is_match(msg) {
                IntuneStatus::Success
            } else if appworkload_queue_re().is_match(msg) || pending_re().is_match(msg) {
                IntuneStatus::Pending
            } else {
                IntuneStatus::InProgress
            }
        }
        ImeSourceKind::AppActionProcessor => {
            if applicability_block_re().is_match(msg) {
                IntuneStatus::Failed
            } else if applicability_success_re().is_match(msg) {
                IntuneStatus::Success
            } else if policy_pending_re().is_match(msg) {
                IntuneStatus::Pending
            } else {
                IntuneStatus::InProgress
            }
        }
        ImeSourceKind::AgentExecutor | ImeSourceKind::HealthScripts => {
            if timeout_re().is_match(msg) {
                IntuneStatus::Timeout
            } else if script_failure_re().is_match(msg) || failed_re().is_match(msg) {
                IntuneStatus::Failed
            } else if success_re().is_match(msg) {
                IntuneStatus::Success
            } else if pending_re().is_match(msg) {
                IntuneStatus::Pending
            } else {
                IntuneStatus::InProgress
            }
        }
        ImeSourceKind::ClientHealth => {
            if let Some((_, status, _)) = parse_client_health_summary(msg) {
                status
            } else if client_health_heartbeat_failure_re().is_match(msg) {
                IntuneStatus::Failed
            } else if client_health_heartbeat_success_re().is_match(msg) {
                IntuneStatus::Success
            } else {
                IntuneStatus::Unknown
            }
        }
        ImeSourceKind::ClientCertCheck => {
            if parse_client_cert_local_machine_count(msg) == Some(0)
                || client_cert_failure_re().is_match(msg)
            {
                IntuneStatus::Failed
            } else {
                IntuneStatus::Unknown
            }
        }
        ImeSourceKind::DeviceHealthMonitoring | ImeSourceKind::Sensor => IntuneStatus::Failed,
        ImeSourceKind::Win32AppInventory => IntuneStatus::Success,
        ImeSourceKind::PrimaryIme | ImeSourceKind::Other => {
            if timeout_re().is_match(msg) {
                IntuneStatus::Timeout
            } else if failed_re().is_match(msg) {
                IntuneStatus::Failed
            } else if success_re().is_match(msg) {
                IntuneStatus::Success
            } else if pending_re().is_match(msg) {
                IntuneStatus::Pending
            } else {
                IntuneStatus::InProgress
            }
        }
    }
}

fn build_event_name(
    event_type: &IntuneEventType,
    guid: &Option<String>,
    msg: &str,
    source_kind: ImeSourceKind,
) -> String {
    if let Some(name) = build_source_specific_name(event_type, guid, msg, source_kind) {
        return name;
    }

    let label = match event_type {
        IntuneEventType::Win32App => "Win32 App",
        IntuneEventType::WinGetApp => "WinGet App",
        IntuneEventType::PowerShellScript => "PowerShell Script",
        IntuneEventType::Remediation => "Remediation",
        IntuneEventType::Esp => "ESP",
        IntuneEventType::SyncSession => "Sync Session",
        IntuneEventType::PolicyEvaluation => "Policy Evaluation",
        IntuneEventType::ContentDownload => "Content Download",
        IntuneEventType::Other => "Other",
    };

    if let Some(guid) = guid {
        let short = short_guid(guid);
        format!("{label} ({short})")
    } else {
        format!("{label}: {msg}")
    }
}

fn build_source_specific_name(
    event_type: &IntuneEventType,
    guid: &Option<String>,
    msg: &str,
    source_kind: ImeSourceKind,
) -> Option<String> {
    let short_guid = guid.as_deref().map(short_guid);

    match source_kind {
        ImeSourceKind::AppWorkload => {
            let phase = if appworkload_stall_re().is_match(msg) {
                "Download Stall"
            } else if appworkload_retry_re().is_match(msg) {
                "Download Retry"
            } else if appworkload_hash_re().is_match(msg) {
                "Hash Validation"
            } else if appworkload_staging_re().is_match(msg) {
                "Staging"
            } else if appworkload_install_re().is_match(msg) {
                "Install"
            } else if appworkload_download_re().is_match(msg) {
                "Download"
            } else {
                return None;
            };
            Some(match short_guid {
                Some(short) => format!("AppWorkload {phase} ({short})"),
                None => format!("AppWorkload {phase}"),
            })
        }
        ImeSourceKind::AppActionProcessor => {
            let area = if applicability_block_re().is_match(msg) || applicability_re().is_match(msg)
            {
                "Applicability"
            } else if contains_case_insensitive(msg, "requirement rule") {
                "Requirement Rule"
            } else if contains_case_insensitive(msg, "detection rule") {
                "Detection Rule"
            } else if policy_eval_re().is_match(msg) {
                "Policy Evaluation"
            } else {
                return None;
            };
            Some(match short_guid {
                Some(short) => format!("AppActionProcessor {area} ({short})"),
                None => format!("AppActionProcessor {area}"),
            })
        }
        ImeSourceKind::AgentExecutor => {
            let area = if remediation_script_re().is_match(msg)
                || *event_type == IntuneEventType::Remediation
            {
                "Remediation Script"
            } else if detection_script_re().is_match(msg) {
                "Detection Script"
            } else if timeout_re().is_match(msg) {
                "Script Timeout"
            } else {
                "PowerShell Script"
            };
            Some(match short_guid {
                Some(short) => format!("AgentExecutor {area} ({short})"),
                None => format!("AgentExecutor {area}"),
            })
        }
        ImeSourceKind::HealthScripts => {
            let area = if remediation_script_re().is_match(msg) {
                "Remediation"
            } else if detection_script_re().is_match(msg)
                || contains_case_insensitive(msg, "compliance result")
            {
                "Detection"
            } else {
                "Schedule"
            };
            Some(match short_guid {
                Some(short) => format!("HealthScripts {area} ({short})"),
                None => format!("HealthScripts {area}"),
            })
        }
        ImeSourceKind::ClientHealth => {
            if let Some((rule, status, details)) = parse_client_health_summary(msg) {
                let status_label = match status {
                    IntuneStatus::Success => "Passed",
                    IntuneStatus::Failed => "Failed",
                    IntuneStatus::Pending => "Pending",
                    IntuneStatus::InProgress => "In Progress",
                    IntuneStatus::Timeout => "Timed Out",
                    IntuneStatus::Unknown => "Unknown",
                };
                let suffix = if details.eq_ignore_ascii_case("N/A") {
                    String::new()
                } else {
                    format!(": {}", details.chars().take(40).collect::<String>())
                };
                return Some(format!("ClientHealth Rule {status_label}: {rule}{suffix}"));
            }
            if client_health_heartbeat_failure_re().is_match(msg) {
                Some("ClientHealth Heartbeat Failed".to_string())
            } else if client_health_heartbeat_success_re().is_match(msg) {
                Some("ClientHealth Heartbeat Sent".to_string())
            } else {
                None
            }
        }
        ImeSourceKind::ClientCertCheck => {
            if parse_client_cert_local_machine_count(msg) == Some(0) {
                Some("ClientCertCheck Missing MDM Certificate".to_string())
            } else if client_cert_failure_re().is_match(msg) {
                Some("ClientCertCheck Validation Failure".to_string())
            } else {
                None
            }
        }
        ImeSourceKind::DeviceHealthMonitoring => {
            parse_device_health_app_crash(msg).map(|(app_name, exception_code)| {
                format!(
                    "DeviceHealthMonitoring App Crash: {} ({})",
                    app_name, exception_code
                )
            })
        }
        ImeSourceKind::Sensor => {
            if sensor_memory_failure_re().is_match(msg) {
                Some("Sensor Hardware Readiness Memory Failure".to_string())
            } else {
                None
            }
        }
        ImeSourceKind::Win32AppInventory => {
            if win32_app_inventory_full_re().is_match(msg) {
                Some("Win32AppInventory Full Inventory".to_string())
            } else if win32_app_inventory_no_change_re().is_match(msg) {
                Some("Win32AppInventory No Delta".to_string())
            } else if let Some((add, modify, delete)) = parse_win32_app_inventory_delta(msg) {
                Some(format!(
                    "Win32AppInventory Delta (+{add} ~{modify} -{delete})"
                ))
            } else {
                None
            }
        }
        ImeSourceKind::PrimaryIme | ImeSourceKind::Other => None,
    }
}

fn parse_client_health_summary(msg: &str) -> Option<(String, IntuneStatus, String)> {
    let captures = client_health_rule_summary_re().captures(msg)?;
    let rule = captures.get(1)?.as_str().trim().to_string();
    let status = match captures.get(2)?.as_str().to_ascii_lowercase().as_str() {
        "pass" => IntuneStatus::Success,
        "fail" => IntuneStatus::Failed,
        _ => IntuneStatus::Unknown,
    };
    let details = captures.get(3)?.as_str().trim().to_string();
    Some((rule, status, details))
}

fn parse_client_cert_local_machine_count(msg: &str) -> Option<u32> {
    client_cert_local_machine_count_re()
        .captures(msg)
        .and_then(|cap| cap.get(1))
        .and_then(|value| value.as_str().parse::<u32>().ok())
}

fn parse_device_health_app_crash(msg: &str) -> Option<(String, String)> {
    let captures = device_health_app_crash_re().captures(msg)?;
    let app_name = captures.get(1)?.as_str().trim().to_string();
    let exception_code = captures.get(2)?.as_str().trim().to_string();
    Some((app_name, exception_code))
}

fn parse_win32_app_inventory_delta(msg: &str) -> Option<(u32, u32, u32)> {
    let captures = win32_app_inventory_delta_re().captures(msg)?;
    let add = captures.get(1)?.as_str().parse::<u32>().ok()?;
    let modify = captures.get(2)?.as_str().parse::<u32>().ok()?;
    let delete = captures.get(3)?.as_str().parse::<u32>().ok()?;
    Some((add, modify, delete))
}

fn short_guid(value: &str) -> &str {
    value
}

fn utf8_prefix(value: &str, max_chars: usize) -> &str {
    value
        .char_indices()
        .nth(max_chars)
        .map_or(value, |(byte_index, _)| &value[..byte_index])
}

fn contains_case_insensitive(value: &str, needle: &str) -> bool {
    contains_ascii_case_insensitive(value, needle)
}

fn contains_any_ascii_case_insensitive(value: &str, needles: &[&str]) -> bool {
    needles
        .iter()
        .copied()
        .any(|needle| contains_ascii_case_insensitive(value, needle))
}

fn contains_ascii_case_insensitive(value: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > value.len() {
        return false;
    }

    value
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

fn ends_with_ascii_case_insensitive(value: &str, suffix: &str) -> bool {
    value
        .get(value.len().saturating_sub(suffix.len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Capture enough identity to recognize a rotated copy without retaining the raw log twice.
fn event_origin(line: &ImeLine) -> super::models::EventOrigin {
    use sha2::{Digest, Sha256};
    if line.timestamp.is_none() && line.timestamp_utc.is_none() {
        return Default::default();
    }
    let mut digest = Sha256::new();
    for field in [&line.timestamp, &line.timestamp_utc, &line.component] {
        if let Some(value) = field {
            digest.update((value.len() as u64).to_le_bytes());
            digest.update(value.as_bytes());
        } else {
            digest.update(u64::MAX.to_le_bytes());
        }
    }
    digest.update(
        line.timezone_offset
            .map_or(i64::MIN, i64::from)
            .to_le_bytes(),
    );
    digest.update(line.thread.map_or(-1, i64::from).to_le_bytes());
    digest.update(line.message.as_bytes());
    super::models::EventOrigin {
        record: Some(digest.finalize().into()),
        completion: None,
    }
}

fn pair_events(events: &mut Vec<IntuneEvent>) {
    let mut consumed_end_indices: HashSet<usize> = HashSet::new();
    let mut open_events: HashMap<String, Vec<usize>> = HashMap::new();

    for index in 0..events.len() {
        let status = events[index].status;
        let Some(identity_key) = event_identity_key(&events[index]) else {
            continue;
        };

        if status == IntuneStatus::InProgress {
            open_events.entry(identity_key).or_default().push(index);
            continue;
        }
        if !(status == IntuneStatus::Success
            || status == IntuneStatus::Failed
            || status == IntuneStatus::Timeout)
        {
            continue;
        }

        let Some(start_index) = open_events
            .get_mut(&identity_key)
            .and_then(|indices| indices.pop())
        else {
            continue;
        };
        if consumed_end_indices.contains(&index) {
            continue;
        }

        events[start_index].origin.completion = Some(super::models::CompletionOrigin {
            record: events[index].origin.record,
        });
        events[start_index].end_time = events[index].start_time.clone();
        events[start_index].status = events[index].status;
        events[start_index].error_code = events[index]
            .error_code
            .clone()
            .or_else(|| events[start_index].error_code.clone());

        if let (Some(start), Some(end)) = (
            &events[start_index].start_time,
            &events[start_index].end_time,
        ) {
            events[start_index].duration_secs = estimate_duration(start, end);
        }

        consumed_end_indices.insert(index);
    }

    if consumed_end_indices.is_empty() {
        return;
    }

    let mut index = 0usize;
    events.retain(|_| {
        let keep = !consumed_end_indices.contains(&index);
        index += 1;
        keep
    });
}

fn event_identity_key(event: &IntuneEvent) -> Option<String> {
    if let Some(guid) = &event.guid {
        return Some(format!(
            "{}|{}|{}",
            event.source_file,
            event_type_identity(&event.event_type),
            guid
        ));
    }

    let normalized_name = normalize_identity_fragment(&event.name);
    if normalized_name.is_empty() {
        None
    } else {
        Some(format!(
            "{}|{}|{}",
            event.source_file,
            event_type_identity(&event.event_type),
            normalized_name
        ))
    }
}

fn event_type_identity(event_type: &IntuneEventType) -> &'static str {
    match event_type {
        IntuneEventType::Win32App => "win32",
        IntuneEventType::WinGetApp => "winget",
        IntuneEventType::PowerShellScript => "script",
        IntuneEventType::Remediation => "remediation",
        IntuneEventType::Esp => "esp",
        IntuneEventType::SyncSession => "sync",
        IntuneEventType::PolicyEvaluation => "policy",
        IntuneEventType::ContentDownload => "download",
        IntuneEventType::Other => "other",
    }
}

fn normalize_identity_fragment(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .take(6)
        .collect::<Vec<_>>()
        .join(" ")
}

fn estimate_duration(start: &str, end: &str) -> Option<f64> {
    if let (Some(start_dt), Some(end_dt)) =
        (parse_event_timestamp(start), parse_event_timestamp(end))
    {
        return Some(end_dt.duration_since(start_dt).as_millis().abs() as f64 / 1000.0);
    }

    let parse_seconds = |ts: &str| -> Option<f64> {
        let time_part = ts.split_whitespace().last()?;
        let parts: Vec<&str> = time_part.split(':').collect();
        if parts.len() >= 3 {
            let h: f64 = parts[0].parse().ok()?;
            let m: f64 = parts[1].parse().ok()?;
            let s: f64 = parts[2].parse().ok()?;
            Some(h * 3600.0 + m * 60.0 + s)
        } else {
            None
        }
    };

    let start_secs = parse_seconds(start)?;
    let end_secs = parse_seconds(end)?;
    let diff = end_secs - start_secs;
    if diff >= 0.0 {
        Some(diff)
    } else {
        Some(diff + 86400.0)
    }
}

fn parse_event_timestamp(value: &str) -> Option<crate::timestamp::EvidenceTimestamp> {
    use crate::timestamp::{
        clock_has_leap_second, parse_rfc3339_with_leap, truncate_fraction_to_nanoseconds,
        EvidenceTimestamp,
    };

    if let Ok((instant, leap)) = parse_rfc3339_with_leap(value) {
        return EvidenceTimestamp::new(instant, leap);
    }
    let parsing_text = truncate_fraction_to_nanoseconds(value);
    let wall =
        jiff::civil::DateTime::strptime("%m-%d-%Y %H:%M:%S%.f", parsing_text.as_ref()).ok()?;
    let time = value.split_whitespace().last()?;
    let clock = time.split_once('.').map_or(time, |(clock, _)| clock);
    let instant = jiff::tz::Offset::UTC.to_timestamp(wall).ok()?;
    EvidenceTimestamp::new(instant, clock_has_leap_second(clock))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_registry() -> GuidRegistry {
        GuidRegistry::new()
    }

    fn line(message: &str, timestamp: &str, line_number: u32) -> ImeLine {
        ImeLine {
            line_number,
            timestamp: Some(timestamp.to_string()),
            timestamp_utc: Some(timestamp.to_string()),
            message: message.to_string(),
            component: None,
            thread: None,
            timezone_offset: None,
        }
    }

    #[test]
    fn extract_events_prefers_utc_normalized_timestamp() {
        let events = extract_events(
            &[ImeLine {
                line_number: 1,
                timestamp: Some("03-12-2026 11:16:42.332".to_string()),
                timestamp_utc: Some("2026-03-12T11:16:42.332Z".to_string()),
                message: "Assignment evaluation failed for app with id: a1b2c3d4-e5f6-7890-abcd-ef1234567890".to_string(),
                component: None,
                thread: None,
                timezone_offset: None,
            }],
            "C:/Logs/AppActionProcessor.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].start_time.as_deref(),
            Some("2026-03-12T11:16:42.332Z")
        );
    }

    #[test]
    fn estimate_duration_supports_iso_timestamps() {
        assert_eq!(
            estimate_duration("2026-03-12T11:16:42.332Z", "2026-03-12T11:16:47.332Z"),
            Some(5.0)
        );
    }

    #[test]
    fn audit_review_ime_duration_keeps_dates_with_long_display_fractions() {
        assert_eq!(
            estimate_duration(
                "01-01-2024 23:59:59.1234567890",
                "01-03-2024 00:00:00.1234567890",
            ),
            Some(86401.0),
        );
    }

    #[test]
    fn appworkload_extracts_stalled_download_events() {
        let events = extract_events(
            &[line(
                "AppWorkload download stalled with no progress for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/AppWorkload.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::ContentDownload);
        assert_eq!(events[0].status, IntuneStatus::Timeout);
    }

    #[test]
    fn app_action_processor_marks_not_applicable_as_failed() {
        let events = extract_events(
            &[line(
                "Assignment evaluation found app is not applicable and will not be enforced for app with id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/AppActionProcessor.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::PolicyEvaluation);
        assert_eq!(events[0].status, IntuneStatus::Failed);
    }

    #[test]
    fn agent_executor_extracts_remediation_timeout() {
        let events = extract_events(
            &[line(
                "AgentExecutor remediation script timed out for package a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/AgentExecutor.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::Remediation);
        assert_eq!(events[0].status, IntuneStatus::Timeout);
    }

    #[test]
    fn agent_executor_skips_argument_parsing_noise() {
        let events = extract_events(
            &[
                line(
                    "Creating command line parser, name delimiter is - and value separator is .",
                    "01-15-2024 10:00:05.000",
                    1,
                ),
                line(
                    "Adding argument remediationScript with value C:\\Windows\\IMECache\\HealthScripts\\abc\\detect.ps1 to the named argument list.",
                    "01-15-2024 10:00:06.000",
                    2,
                ),
            ],
            "C:/Logs/AgentExecutor.log",
            &empty_registry(),
        );

        assert!(events.is_empty());
    }

    #[test]
    fn client_health_extracts_heartbeat_failure() {
        let events = extract_events(
            &[line(
                "Failed to send heartbeat report, exception = System.NullReferenceException: Object reference not set to an instance of an object.",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/ClientHealth.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::Other);
        assert_eq!(events[0].status, IntuneStatus::Failed);
        assert_eq!(events[0].name, "ClientHealth Heartbeat Failed");
    }

    #[test]
    fn client_health_ignores_passing_rule_summaries() {
        let events = extract_events(
            &[line(
                "Summary: rule Verify Intune Management Extension service exists. with ID b862e7a7-fe34-47f3-a648-edd4803f781a, result = Pass, details = N/A",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/ClientHealth.log",
            &empty_registry(),
        );

        assert!(events.is_empty());
    }

    #[test]
    fn client_cert_check_detects_missing_local_machine_certificate() {
        let events = extract_events(
            &[line(
                "MDM certs found in LocalMachine count: 0",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/ClientCertCheck.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::Other);
        assert_eq!(events[0].status, IntuneStatus::Failed);
        assert_eq!(events[0].name, "ClientCertCheck Missing MDM Certificate");
    }

    #[test]
    fn device_health_monitoring_extracts_app_crash_event() {
        let events = extract_events(
            &[line(
                "[datasensor] received application event, RecordId: 19583, 1000 , <![CDATA[<EventData xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">\n  <Data Name=\"AppName\">SenseNdr.exe</Data>\n  <Data Name=\"ExceptionCode\">c0000409</Data>\n</EventData>]]>",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/DeviceHealthMonitoring.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::Other);
        assert_eq!(events[0].status, IntuneStatus::Failed);
        assert_eq!(
            events[0].name,
            "DeviceHealthMonitoring App Crash: SenseNdr.exe (c0000409)"
        );
    }

    #[test]
    fn sensor_extracts_memory_failure() {
        let events = extract_events(
            &[line(
                "Win32Exception occurred. Error: 0; Message: Call to GetPhysicallyInstalledSystemMemory failed.; Stacktrace:",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/Sensor.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::Other);
        assert_eq!(events[0].status, IntuneStatus::Failed);
        assert_eq!(events[0].name, "Sensor Hardware Readiness Memory Failure");
    }

    #[test]
    fn win32_app_inventory_extracts_non_zero_delta() {
        let events = extract_events(
            &[line(
                "[Win32AppInventory] Computing delta inventory...Done. Add count = 2, Modify count = 0, Delete count = 2",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/Win32AppInventory.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::Other);
        assert_eq!(events[0].status, IntuneStatus::Success);
        assert_eq!(events[0].name, "Win32AppInventory Delta (+2 ~0 -2)");
    }

    #[test]
    fn win32_app_inventory_ignores_no_user_skip_noise() {
        let events = extract_events(
            &[line(
                "[Win32AppInventory] OnAppInventoryCollecting There is no any AAD User logged in, skip this round of inventory collection.",
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/Win32AppInventory.log",
            &empty_registry(),
        );

        assert!(events.is_empty());
    }

    #[test]
    fn paired_completion_events_are_collapsed() {
        let events = extract_events(
            &[
                line(
                    "[Win32App] Processing app with id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                    "01-15-2024 10:00:00.000",
                    1,
                ),
                line(
                    "[Win32App] Completed successfully for app with id: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                    "01-15-2024 10:01:00.000",
                    2,
                ),
            ],
            "C:/Logs/IntuneManagementExtension.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, IntuneStatus::Success);
        assert_eq!(events[0].duration_secs, Some(60.0));
    }

    #[test]
    fn appworkload_request_payload_events_are_paired() {
        let events = extract_events(
            &[
                line(
                    r#"Starting content download RequestPayload: {\"AppId\":\"a1b2c3d4-e5f6-7890-abcd-ef1234567890\",\"ApplicationName\":\"Contoso App\"}"#,
                    "01-15-2024 10:00:00.000",
                    1,
                ),
                line(
                    r#"Download completed successfully RequestPayload: {\"AppId\":\"a1b2c3d4-e5f6-7890-abcd-ef1234567890\",\"ApplicationName\":\"Contoso App\"}"#,
                    "01-15-2024 10:00:05.000",
                    2,
                ),
            ],
            "C:/Logs/AppWorkload.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::ContentDownload);
        assert_eq!(events[0].status, IntuneStatus::Success);
        assert_eq!(
            events[0].guid.as_deref(),
            Some("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
        );
        assert_eq!(events[0].duration_secs, Some(5.0));
    }

    #[test]
    fn appworkload_failed_events_include_guid_context() {
        let events = extract_events(
            &[
                line(
                    "[Win32App][ReportingManager] App with id: a1b2c3d4-e5f6-7890-abcd-ef1234567890 has been loaded.",
                    "01-15-2024 10:00:00.000",
                    10,
                ),
                line(
                    "[Win32App][V3Processor] Processing subgraph with app ids: a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                    "01-15-2024 10:00:01.000",
                    11,
                ),
                line(
                    "Download failed for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890 with error code = 0x87D30067",
                    "01-15-2024 10:00:02.000",
                    12,
                ),
                line(
                    "[Win32App][V3Processor] Done processing subgraph.",
                    "01-15-2024 10:00:03.000",
                    13,
                ),
            ],
            "C:/Logs/AppWorkload.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, IntuneStatus::Failed);
        assert!(events[0].detail.contains("AppWorkload context:"));
        assert!(events[0].detail.contains("L10 01-15-2024 10:00:00.000"));
        assert!(events[0].detail.contains("L11 01-15-2024 10:00:01.000"));
        assert!(events[0].detail.contains("> L12 01-15-2024 10:00:02.000"));
        assert!(events[0].detail.contains("L13 01-15-2024 10:00:03.000"));
    }

    #[test]
    fn appworkload_success_events_keep_single_line_detail() {
        let message =
            "Download completed successfully for app id: a1b2c3d4-e5f6-7890-abcd-ef1234567890";
        let events = extract_events(
            &[line(message, "01-15-2024 10:00:05.000", 20)],
            "C:/Logs/AppWorkload.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, IntuneStatus::Success);
        assert_eq!(events[0].detail, message);
    }

    #[test]
    fn sidecar_non_guid_multibyte_app_id_is_not_an_identity() {
        let events = extract_events(
            &[line(
                r#"SidecarScriptDetectionManager launch {"AppId":"aaaaaa你好"}"#,
                "01-15-2024 10:00:05.000",
                1,
            )],
            "C:/Logs/AppWorkload.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::PowerShellScript);
        assert_eq!(events[0].guid, None);
        assert_eq!(events[0].name, "Script Detection Running (unknown)");
    }

    #[test]
    fn utf8_prefix_counts_characters_without_splitting_them() {
        assert_eq!(utf8_prefix("aaaaaa你好世界", 8), "aaaaaa你好");
        assert_eq!(utf8_prefix("a1b2c3d4-e5f6", 8), "a1b2c3d4");
        assert_eq!(utf8_prefix("short", 8), "short");
    }

    #[test]
    fn appworkload_invalid_explicit_identity_suppresses_unrelated_guid() {
        let unrelated_guid = "11111111-2222-3333-4444-555555555555";
        let messages = [
            format!(
                r#"tenant {unrelated_guid} SidecarScriptDetectionManager launch {{"AppId":"not-an-app-guid","ApplicationName":"Contoso"}}"#
            ),
            format!(
                r#"tenant {unrelated_guid} SidecarScriptDetectionManager launch {{\"Id\":\"not-an-app-guid\",\"Name\":\"Contoso\"}}"#
            ),
        ];

        for message in messages {
            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 1)],
                "C:/Logs/AppWorkload.log",
                &empty_registry(),
            );

            assert_eq!(events.len(), 1);
            assert_eq!(events[0].guid, None, "accepted identity from {message}");
            assert_eq!(events[0].parent_app_guid, None);
            assert_eq!(events[0].name, "Script Detection Running (unknown)");
        }
    }

    #[test]
    fn appworkload_valid_explicit_identity_beats_unrelated_guid() {
        let unrelated_guid = "11111111-2222-3333-4444-555555555555";
        let app_guid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
        let messages = [
            format!(
                r#"tenant {unrelated_guid} SidecarScriptDetectionManager launch {{"AppId" : "{app_guid}","ApplicationName":"Contoso"}}"#
            ),
            format!(
                r#"tenant {unrelated_guid} SidecarScriptDetectionManager launch {{"AppId":"invalid","Id":"{app_guid}","Name":"Contoso"}}"#
            ),
        ];

        for message in messages {
            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 1)],
                "C:/Logs/AppWorkload.log",
                &empty_registry(),
            );

            assert_eq!(events.len(), 1);
            assert_eq!(events[0].guid.as_deref(), Some(app_guid));
            assert_eq!(events[0].parent_app_guid.as_deref(), Some(app_guid));
        }
    }

    #[test]
    fn appworkload_named_context_fallback_remains_without_identity_field() {
        let app_guid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
        let message = format!(
            r#"AppWorkload download stalled with no progress correlation {app_guid} {{"ApplicationName":"Contoso"}}"#
        );
        let mut registry = GuidRegistry::new();
        registry.ingest_lines(&[line(&message, "01-15-2024 10:00:04.000", 1)]);
        assert_eq!(registry.resolve(app_guid), Some("Contoso"));
        identity::reset_named_guid_fallback_extraction_count();
        let events = extract_events(
            &[line(&message, "01-15-2024 10:00:05.000", 2)],
            "C:/Logs/AppWorkload.log",
            &registry,
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, IntuneEventType::ContentDownload);
        assert_eq!(events[0].guid.as_deref(), Some(app_guid));
        assert!(events[0].name.contains("Contoso"));
        assert_eq!(identity::named_guid_fallback_extraction_count(), 0);
    }

    #[test]
    fn appworkload_decorated_identity_uses_its_field_local_guid() {
        let unrelated_guid = "11111111-2222-3333-4444-555555555555";
        let app_guid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
        let message = format!(
            r#"tenant {unrelated_guid} SidecarScriptDetectionManager launch {{"AppId":"Win32App_{app_guid}_1","ApplicationName":"Contoso"}}"#
        );
        let events = extract_events(
            &[line(&message, "01-15-2024 10:00:05.000", 1)],
            "C:/Logs/AppWorkload.log",
            &empty_registry(),
        );

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].guid.as_deref(), Some(app_guid));
        assert_eq!(events[0].parent_app_guid.as_deref(), Some(app_guid));
    }

    #[test]
    fn appworkload_app_id_syntaxes_precede_id() {
        let app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let id_guid = "11111111-2222-3333-4444-555555555555";
        let payloads = [
            format!(r#"{{"AppId":"{app_guid}","Id":"{id_guid}","Name":"Contoso"}}"#),
            format!(r#"{{\"AppId\":\"{app_guid}\",\"Id\":\"{id_guid}\",\"Name\":\"Contoso\"}}"#),
            format!(r#"{{"AppId" : "{app_guid}","Id":"{id_guid}","Name":"Contoso"}}"#),
            format!(r#"{{\"AppId\" : \"{app_guid}\",\"Id\":\"{id_guid}\",\"Name\":\"Contoso\"}}"#),
            format!(r#"{{"AppId":"Win32App_{app_guid}_1","Id":"{id_guid}","Name":"Contoso"}}"#),
            format!(
                r#"{{\"AppId\":\"Win32App_{app_guid}_1\",\"Id\":\"{id_guid}\",\"Name\":\"Contoso\"}}"#
            ),
            format!(r#"{{"Id":"{id_guid}","AppId" : "{app_guid}","Name":"Contoso"}}"#),
            format!(
                r#"{{\"Id\":\"{id_guid}\",\"AppId\":\"Win32App_{app_guid}_1\",\"Name\":\"Contoso\"}}"#
            ),
        ];

        for payload in payloads {
            let message = format!("SidecarScriptDetectionManager launch {payload}");
            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 1)],
                "C:/Logs/AppWorkload.log",
                &empty_registry(),
            );

            assert_eq!(events.len(), 1);
            assert_eq!(
                events[0].guid.as_deref(),
                Some(app_guid),
                "wrong identity for {payload}"
            );
            assert_eq!(events[0].parent_app_guid.as_deref(), Some(app_guid));
        }
    }

    #[test]
    fn appworkload_duplicate_identity_conflicts_have_no_attribution() {
        let first = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let second = "11111111-2222-3333-4444-555555555555";
        let payloads = [
            format!(r#"{{"AppId":"{first}","AppId":"{second}","Name":"Contoso"}}"#),
            format!(r#"{{"Id":"{first}","Id":"{second}","Name":"Contoso"}}"#),
            format!(r#"{{"AppId":"{first}",\"AppId\":\"{second}\","Name":"Contoso"}}"#),
            format!(r#"{{"Id":"{first}",\"Id\":\"{second}\","Name":"Contoso"}}"#),
            format!(r#"{{"AppId":"invalid","AppId":"{first}","Name":"Contoso"}}"#),
            format!(r#"{{"Id":"invalid","Id":"{first}","Name":"Contoso"}}"#),
        ];

        for payload in payloads {
            let message = format!("SidecarScriptDetectionManager launch {payload}");
            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 1)],
                "C:/Logs/AppWorkload.log",
                &empty_registry(),
            );

            assert_eq!(events.len(), 1);
            assert_eq!(events[0].guid, None, "attributed conflict from {payload}");
            assert_eq!(events[0].parent_app_guid, None);
        }
    }

    #[test]
    fn appworkload_sibling_identity_objects_have_no_attribution() {
        let first = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let second = "11111111-2222-3333-4444-555555555555";
        let payloads = [
            format!(r#"[{{"AppId":"{first}"}},{{"AppId":"{second}"}}]"#),
            format!(r#"[{{"AppId":"{second}"}},{{"AppId":"{first}"}}]"#),
            format!(r#"[{{"Id":"{first}"}},{{"AppId":"{second}"}}]"#),
            format!(r#"[{{"AppId":"{second}"}},{{"Id":"{first}"}}]"#),
            format!(r#"{{"Items":[{{"Id":"{first}"}},{{"AppId":"{second}"}}]}}"#),
            format!(
                r#"{{"Left":{{"AppId":"{first}"}},"Right":{{"Metadata":{{"AppId":"{second}"}}}}}}"#
            ),
            format!(
                r#"{{"Left":{{"Metadata":{{"AppId":"{second}"}}}},"Right":{{"AppId":"{first}"}}}}"#
            ),
        ];

        for payload in payloads {
            let message = format!("SidecarScriptDetectionManager launch {payload}");
            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 1)],
                "C:/Logs/AppWorkload.log",
                &empty_registry(),
            );

            assert_eq!(events.len(), 1);
            assert_eq!(events[0].guid, None, "attributed sibling from {payload}");
            assert_eq!(events[0].parent_app_guid, None);
        }
    }

    #[test]
    fn non_appworkload_events_respect_explicit_identity_boundaries() {
        let unrelated_guid = "11111111-2222-3333-4444-555555555555";
        let app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let cases = [
            (
                format!(r#"ESP status for tenant {unrelated_guid} {{"AppId":"not-an-app-guid"}}"#),
                None,
            ),
            (
                format!(r#"ESP status for tenant {unrelated_guid} {{"Id":"not-an-app-guid"}}"#),
                None,
            ),
            (
                format!("ESP status for tenant {unrelated_guid}"),
                Some(unrelated_guid),
            ),
            (
                format!(r#"ESP status for tenant {unrelated_guid} {{"AppId":"{app_guid}"}}"#),
                Some(app_guid),
            ),
        ];

        for (message, expected_guid) in cases {
            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 1)],
                "C:/Logs/IntuneManagementExtension.log",
                &empty_registry(),
            );

            assert_eq!(events.len(), 1, "missing event for {message}");
            assert_eq!(
                events[0].guid.as_deref(),
                expected_guid,
                "wrong GUID attribution for {message}"
            );
        }
    }

    #[test]
    fn appworkload_events_do_not_enrich_names_outside_selected_identity_scope() {
        let app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let messages = [
            format!(
                r#"AppWorkload download {{"AppId":"{app_guid}","Metadata":{{"AppId":"{app_guid}","Name":"Descendant Name"}}}}"#
            ),
            format!(
                r#"AppWorkload download {{"AppId":"{app_guid}","Name":"First Name","Name":"Second Name"}}"#
            ),
            format!(
                r#"SidecarScriptDetectionManager launch {{"AppId":"{app_guid}","Metadata":{{"AppId":"{app_guid}","Name":"Descendant Name"}}}}"#
            ),
        ];

        for message in messages {
            let registry_lines = vec![
                line(
                    &format!(
                        r#"Observed identity {{"AppId":"{app_guid}","ApplicationName":"Trusted Registry Name"}}"#
                    ),
                    "01-15-2024 10:00:04.000",
                    1,
                ),
                line(&message, "01-15-2024 10:00:05.000", 2),
            ];
            let mut registry = GuidRegistry::new();
            registry.ingest_lines(&registry_lines);

            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 2)],
                "C:/Logs/AppWorkload.log",
                &registry,
            );

            assert_eq!(events.len(), 1, "missing event for {message}");
            assert_eq!(events[0].guid.as_deref(), Some(app_guid));
            assert!(!events[0].name.contains("Trusted Registry Name"));
            assert!(!events[0].name.contains("Descendant Name"));
        }
    }

    #[test]
    fn non_appworkload_events_do_not_enrich_ambiguous_explicit_names() {
        let app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let messages = [
            format!(
                r#"ESP status {{"AppId":"{app_guid}","Metadata":{{"AppId":"{app_guid}","Name":"Descendant Name"}}}}"#
            ),
            format!(
                r#"ESP status {{"AppId":"{app_guid}","Name":"First Name","Name":"Second Name"}}"#
            ),
        ];
        let mut registry = GuidRegistry::new();
        registry.ingest_lines(&[line(
            &format!(
                r#"Observed identity {{"AppId":"{app_guid}","ApplicationName":"Trusted Registry Name"}}"#
            ),
            "01-15-2024 10:00:04.000",
            1,
        )]);

        for message in messages {
            let events = extract_events(
                &[line(&message, "01-15-2024 10:00:05.000", 2)],
                "C:/Logs/IntuneManagementExtension.log",
                &registry,
            );

            assert_eq!(events.len(), 1, "missing event for {message}");
            assert_eq!(events[0].guid.as_deref(), Some(app_guid));
            assert!(!events[0].name.contains("Trusted Registry Name"));
            assert!(!events[0].name.contains("Descendant Name"));
        }
    }

    #[test]
    fn event_name_enrichment_remains_for_safe_identity_contexts() {
        let app_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let explicit = format!(
            r#"AppWorkload download {{"AppId":"{app_guid}","ApplicationName":"Local Name"}}"#
        );
        let fallback =
            format!(r#"ESP status correlation {app_guid} {{"ApplicationName":"Fallback Name"}}"#);
        let mut explicit_registry = GuidRegistry::new();
        explicit_registry.ingest_lines(&[line(&explicit, "01-15-2024 10:00:04.000", 1)]);
        let mut fallback_registry = GuidRegistry::new();
        fallback_registry.ingest_lines(&[line(&fallback, "01-15-2024 10:00:04.000", 2)]);

        let explicit_events = extract_events(
            &[line(&explicit, "01-15-2024 10:00:05.000", 3)],
            "C:/Logs/AppWorkload.log",
            &explicit_registry,
        );
        identity::reset_named_guid_fallback_extraction_count();
        let fallback_events = extract_events(
            &[line(&fallback, "01-15-2024 10:00:05.000", 4)],
            "C:/Logs/IntuneManagementExtension.log",
            &fallback_registry,
        );

        assert_eq!(explicit_events.len(), 1);
        assert!(explicit_events[0].name.contains("Local Name"));
        assert_eq!(fallback_events.len(), 1);
        assert_eq!(fallback_events[0].guid.as_deref(), Some(app_guid));
        assert!(fallback_events[0].name.contains("Fallback Name"));
        assert_eq!(identity::named_guid_fallback_extraction_count(), 0);
    }
}
