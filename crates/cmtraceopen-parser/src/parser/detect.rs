//! Format auto-detection.
//!
//! Examines the first non-empty lines of file content to determine
//! whether it uses CCM, Simple, Timestamped, or Plain text format.
//! Normally samples 20 lines; when DNS path hints are detected, the
//! sample window extends to 50 lines to look past the ~29-line DNS
//! debug log header.
//!
//! Detection strategy (matches CMTrace binary behavior, extended):
//! - Check for `<![LOG[` marker → CCM format
//! - Check for `$$<` delimiter → Simple format
//! - Check for Panther path hints plus Panther setup log records → dedicated Panther parser
//! - Check for ReportingEvents path hints plus tab-delimited update history rows → dedicated ReportingEvents parser
//! - Check for ` type="` substring → CCM format (fallback indicator)
//! - Check for timestamp patterns (ISO, slash-date, syslog, time-only) → Timestamped
//! - Otherwise → Plain text

use super::{
    burn, cbs, cmtlog, dhcp, dism, dns_debug, iis_w3c, intune_macos, msi, panther,
    patchmypc_detection, psadt, reporting_events, secureboot_log,
    timestamped::{self, DateOrder},
};
use crate::intune::device::windows::inventory::{self, DeviceInventoryLogDialect};
use crate::intune::portal::windows::company_portal::logs as company_portal_logs;
use crate::models::log_entry::{
    DateFieldOrder, LogFormat, ParseQuality, ParserImplementation, ParserKind, ParserProvenance,
    ParserSelectionInfo, ParserSpecialization, RecordFraming,
};

/// Backend-owned parser selection used for both initial parsing and tailing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResolvedParser {
    pub parser: ParserKind,
    pub implementation: ParserImplementation,
    pub provenance: ParserProvenance,
    pub parse_quality: ParseQuality,
    pub record_framing: RecordFraming,
    pub date_order: DateOrder,
    pub specialization: Option<ParserSpecialization>,
}

impl ResolvedParser {
    pub fn new(
        parser: ParserKind,
        implementation: ParserImplementation,
        provenance: ParserProvenance,
        parse_quality: ParseQuality,
        record_framing: RecordFraming,
        date_order: DateOrder,
        specialization: Option<ParserSpecialization>,
    ) -> Self {
        Self {
            parser,
            implementation,
            provenance,
            parse_quality,
            record_framing,
            date_order,
            specialization,
        }
    }

    pub fn ccm() -> Self {
        Self::new(
            ParserKind::Ccm,
            ParserImplementation::Ccm,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::LogicalRecord,
            DateOrder::default(),
            None,
        )
    }

    pub fn simple() -> Self {
        Self::new(
            ParserKind::Simple,
            ParserImplementation::Simple,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn ime() -> Self {
        Self::new(
            ParserKind::Ccm,
            ParserImplementation::Ccm,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::LogicalRecord,
            DateOrder::default(),
            Some(ParserSpecialization::Ime),
        )
    }

    pub fn generic_timestamped(date_order: DateOrder) -> Self {
        Self::new(
            ParserKind::Timestamped,
            ParserImplementation::GenericTimestamped,
            ParserProvenance::Heuristic,
            ParseQuality::SemiStructured,
            RecordFraming::PhysicalLine,
            date_order,
            None,
        )
    }

    pub fn panther() -> Self {
        Self::new(
            ParserKind::Panther,
            ParserImplementation::GenericTimestamped,
            ParserProvenance::Dedicated,
            ParseQuality::SemiStructured,
            RecordFraming::LogicalRecord,
            DateOrder::default(),
            None,
        )
    }

    pub fn cbs() -> Self {
        Self::new(
            ParserKind::Cbs,
            ParserImplementation::GenericTimestamped,
            ParserProvenance::Dedicated,
            ParseQuality::SemiStructured,
            RecordFraming::LogicalRecord,
            DateOrder::default(),
            None,
        )
    }

    pub fn dism() -> Self {
        Self::new(
            ParserKind::Dism,
            ParserImplementation::GenericTimestamped,
            ParserProvenance::Dedicated,
            ParseQuality::SemiStructured,
            RecordFraming::LogicalRecord,
            DateOrder::default(),
            None,
        )
    }

    pub fn plain_text() -> Self {
        Self::new(
            ParserKind::Plain,
            ParserImplementation::PlainText,
            ParserProvenance::Fallback,
            ParseQuality::TextFallback,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn iis_w3c() -> Self {
        Self::new(
            ParserKind::IisW3c,
            ParserImplementation::IisW3c,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn windows_firewall() -> Self {
        Self::new(
            ParserKind::WindowsFirewall,
            ParserImplementation::WindowsFirewall,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn reporting_events() -> Self {
        Self::new(
            ParserKind::ReportingEvents,
            ParserImplementation::ReportingEvents,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn msi() -> Self {
        Self::new(
            ParserKind::Msi,
            ParserImplementation::Msi,
            ParserProvenance::Dedicated,
            ParseQuality::SemiStructured,
            RecordFraming::PhysicalLine,
            DateOrder::MonthFirst,
            None,
        )
    }

    pub fn burn() -> Self {
        Self::new(
            ParserKind::Burn,
            ParserImplementation::Burn,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn patchmypc_detection() -> Self {
        Self::new(
            ParserKind::PatchMyPcDetection,
            ParserImplementation::PatchMyPcDetection,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::MonthFirst,
            None,
        )
    }

    pub fn dhcp() -> Self {
        Self::new(
            ParserKind::Dhcp,
            ParserImplementation::Dhcp,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::MonthFirst,
            None,
        )
    }

    pub fn intune_macos() -> Self {
        Self::new(
            ParserKind::IntuneMacOs,
            ParserImplementation::IntuneMacOs,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    /// All three Device Inventory dialects report `RecordFraming::LogicalRecord`.
    ///
    /// Harvester headers usually frame one physical line, but the parser
    /// attaches a non-header line to the record above it in every dialect, so
    /// reporting `PhysicalLine` would both misdescribe the parse and let
    /// tailing emit a continuation as a detached record.
    pub fn intune_device_inventory(dialect: DeviceInventoryLogDialect) -> Self {
        let specialization = match dialect {
            DeviceInventoryLogDialect::Harvester => {
                ParserSpecialization::IntuneDeviceInventoryHarvester
            }
            DeviceInventoryLogDialect::InventoryAdaptor => {
                ParserSpecialization::IntuneDeviceInventoryAdaptor
            }
            DeviceInventoryLogDialect::RotationFailure => {
                ParserSpecialization::IntuneDeviceInventoryRotationFailure
            }
        };

        Self::new(
            ParserKind::IntuneDeviceInventory,
            ParserImplementation::IntuneDeviceInventory,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::LogicalRecord,
            DateOrder::MonthFirst,
            Some(specialization),
        )
    }

    pub fn registry() -> Self {
        Self::new(
            ParserKind::Registry,
            ParserImplementation::Registry,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn secureboot_log() -> Self {
        Self::new(
            ParserKind::SecureBootLog,
            ParserImplementation::SecureBootLog,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    /// Company Portal Windows LocalState log, confirmed on an app version the
    /// record grammar was derived from.
    pub fn company_portal() -> Self {
        Self::new(
            ParserKind::CompanyPortal,
            ParserImplementation::CompanyPortal,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::LogicalRecord,
            DateOrder::default(),
            None,
        )
    }

    /// Company Portal Windows LocalState log whose records match the layout but
    /// report an app version the grammar was not derived from.
    ///
    /// The records are still read with the only grammar that exists rather than
    /// guessing a different one, but the selection is marked `Heuristic` so the
    /// UI does not present it as a validated read. The parsed evidence document
    /// carries the matching `Experimental` / low-confidence markers.
    pub fn company_portal_experimental() -> Self {
        Self::new(
            ParserKind::CompanyPortal,
            ParserImplementation::CompanyPortal,
            ParserProvenance::Heuristic,
            ParseQuality::Structured,
            RecordFraming::LogicalRecord,
            DateOrder::default(),
            None,
        )
    }

    pub fn cmtlog() -> Self {
        Self::new(
            ParserKind::CmtLog,
            ParserImplementation::CmtLog,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::MonthFirst,
            None,
        )
    }

    pub fn cmtlog_heuristic() -> Self {
        Self::new(
            ParserKind::CmtLog,
            ParserImplementation::CmtLog,
            ParserProvenance::Heuristic,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::MonthFirst,
            None,
        )
    }

    pub fn psadt_legacy() -> Self {
        Self::new(
            ParserKind::PsadtLegacy,
            ParserImplementation::PsadtLegacy,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn dns_debug(date_order: DateOrder) -> Self {
        Self::new(
            ParserKind::DnsDebug,
            ParserImplementation::DnsDebug,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::LogicalRecord,
            date_order,
            None,
        )
    }

    pub fn dns_audit() -> Self {
        Self::new(
            ParserKind::DnsAudit,
            ParserImplementation::DnsAudit,
            ParserProvenance::Dedicated,
            ParseQuality::Structured,
            RecordFraming::PhysicalLine,
            DateOrder::default(),
            None,
        )
    }

    pub fn compatibility_format(&self) -> LogFormat {
        match self.implementation {
            ParserImplementation::Ccm => LogFormat::Ccm,
            ParserImplementation::Simple => LogFormat::Simple,
            ParserImplementation::GenericTimestamped => LogFormat::Timestamped,
            ParserImplementation::IisW3c | ParserImplementation::WindowsFirewall => {
                LogFormat::Timestamped
            }
            ParserImplementation::ReportingEvents => LogFormat::Timestamped,
            ParserImplementation::Msi => LogFormat::Timestamped,
            ParserImplementation::PsadtLegacy => LogFormat::Timestamped,
            ParserImplementation::IntuneMacOs => LogFormat::Timestamped,
            ParserImplementation::IntuneDeviceInventory => LogFormat::Timestamped,
            ParserImplementation::Dhcp => LogFormat::Timestamped,
            ParserImplementation::Burn => LogFormat::Timestamped,
            ParserImplementation::PatchMyPcDetection => LogFormat::Timestamped,
            ParserImplementation::PlainText => LogFormat::Plain,
            ParserImplementation::Registry => LogFormat::Plain,
            ParserImplementation::SecureBootLog => LogFormat::Timestamped,
            ParserImplementation::DnsDebug => LogFormat::DnsDebug,
            ParserImplementation::DnsAudit => LogFormat::DnsAudit,
            ParserImplementation::CmtLog => LogFormat::CmtLog,
            ParserImplementation::CompanyPortal => LogFormat::Timestamped,
        }
    }

    pub fn to_info(&self) -> ParserSelectionInfo {
        ParserSelectionInfo {
            parser: self.parser,
            implementation: self.implementation,
            provenance: self.provenance,
            parse_quality: self.parse_quality,
            record_framing: self.record_framing,
            date_order: match (self.parser, self.implementation) {
                (ParserKind::Timestamped, ParserImplementation::GenericTimestamped) => {
                    Some(match self.date_order {
                        DateOrder::MonthFirst => DateFieldOrder::MonthFirst,
                        DateOrder::DayFirst => DateFieldOrder::DayFirst,
                    })
                }
                _ => None,
            },
            specialization: self.specialization,
        }
    }

    /// Parse a single line of text using this resolved parser, overriding the
    /// resulting entry's `line_number` with the provided value.
    ///
    /// This is a thin wrapper over `parse_lines_with_selection` intended for
    /// on-demand materialization (e.g. the unified timeline) where we already
    /// know the parser and the original line number, and just need to rebuild
    /// a single `LogEntry` from the raw text.
    pub fn parse_one_line(
        &self,
        text: &str,
        line_number: u32,
    ) -> Result<crate::models::log_entry::LogEntry, String> {
        // Trim a single trailing newline (the raw-entry reader keeps the newline).
        let trimmed = text.strip_suffix('\n').unwrap_or(text);
        let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
        let lines = [trimmed];
        let (mut entries, _parse_errors) = super::parse_lines_with_selection(&lines, "", self);
        let mut entry = entries
            .drain(..)
            .next()
            .ok_or_else(|| "parser produced no entries".to_string())?;
        entry.line_number = line_number;
        Ok(entry)
    }
}

/// Detect the parser selection from file content.
/// Examines up to the first 20 non-empty lines.
pub fn detect_parser(path: &str, content: &str) -> ResolvedParser {
    // Registry export file — unambiguous header, check first.
    {
        let trimmed_start = content.trim_start();
        if trimmed_start.starts_with("Windows Registry Editor Version 5.00")
            || trimmed_start.starts_with("REGEDIT4")
        {
            return ResolvedParser::registry();
        }
    }

    // Early detection: DHCP logs have a ~35-line header before any CSV data.
    // The first 20 non-empty lines are all header text, so content-based matching
    // won't find data rows. Detect via header signature or path hint + header.
    {
        let content_lower = content.to_ascii_lowercase();
        if content_lower.starts_with("\t\tmicrosoft dhcp")
            || content_lower.contains("microsoft dhcp service activity log")
            || content_lower.contains("microsoft dhcpv6 service activity log")
        {
            return ResolvedParser::dhcp();
        }
    }

    if let Some(dialect) = inventory::detect_dialect(path, content) {
        return ResolvedParser::intune_device_inventory(dialect);
    }

    if content.lines().take(5).any(|line| {
        line.trim_start()
            .to_ascii_lowercase()
            .starts_with("#software: microsoft internet information services")
    }) {
        return ResolvedParser::iis_w3c();
    }

    // Path hints must be computed before sample_lines so the sample limit can depend on them.
    let path_lower = path.to_ascii_lowercase();

    // .cmtlog extension — unambiguous dedicated format, return immediately.
    if path_lower.ends_with(".cmtlog") {
        return ResolvedParser::cmtlog();
    }

    let dns_debug_path_hint = path_lower.contains("dns")
        || path_lower.ends_with("dns.log")
        || path_lower.contains("\\dns\\")
        || path_lower.contains("/dns/");

    // DNS debug logs have a ~29-line header before any PACKET records.
    // Extend the sample window when DNS path hints are present.
    let sample_limit = if dns_debug_path_hint { 50 } else { 20 };
    let sample_lines: Vec<&str> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(sample_limit)
        .collect();

    let panther_path_hint = path_lower.contains("panther")
        || path_lower.ends_with("setupact.log")
        || path_lower.ends_with("setuperr.log");
    let cbs_path_hint = path_lower.ends_with("cbs.log")
        || path_lower.contains("/logs/cbs/")
        || path_lower.contains("\\logs\\cbs\\");
    let dism_path_hint = path_lower.ends_with("dism.log")
        || path_lower.contains("/logs/dism/")
        || path_lower.contains("\\logs\\dism\\");
    let reporting_events_path_hint = path_lower.ends_with("reportingevents.log")
        || path_lower.contains("/softwaredistribution/reportingevents.log")
        || path_lower.contains("\\softwaredistribution\\reportingevents.log");
    let path_file_name = path_lower.rsplit(['/', '\\']).next().unwrap_or("");
    let ime_path_hint = [
        "agentexecutor",
        "appactionprocessor",
        "appworkload",
        "clienthealth",
        "healthscripts",
        "intunemanagementextension",
    ]
    .iter()
    .any(|prefix| path_file_name.starts_with(prefix));

    // `Log_<n>.log` belongs to every UWP package that wants it, so this hint
    // only nominates a candidate — the decision arm still requires records that
    // carry a GUID activity id and a dash-separated app-version triple.
    let company_portal_path_hint =
        company_portal_logs::is_company_portal_log_file_name(path_file_name)
            || path_lower.contains("microsoft.companyportal_8wekyb3d8bbwe");

    let dhcp_path_hint = path_lower.contains("dhcpsrvlog")
        || path_lower.contains("dhcpv6srvlog")
        || path_lower.contains("dhcp_logs");
    let iis_w3c_path_hint = path_lower.contains("/inetpub/logs/")
        || path_lower.contains("\\inetpub\\logs\\")
        || path_lower.contains("w3svc");

    let secureboot_log_path_hint = path_lower.contains("securebootcertificateupdate");

    let intune_macos_path_hint =
        path_lower.contains("intunemdmdaemon") || path_lower.contains("/logs/microsoft/intune/");

    let mut ccm_count = 0;
    let mut cbs_count = 0;
    let mut dism_count = 0;
    let mut reporting_events_count = 0;
    let mut simple_count = 0;
    let mut panther_count = 0;
    let mut msi_count = 0u32;
    let mut psadt_legacy_count = 0u32;
    let mut intune_macos_count = 0u32;
    let mut dhcp_count = 0u32;
    let mut iis_w3c_count = 0u32;
    let mut burn_count = 0u32;
    let mut patchmypc_detection_count = 0u32;
    let mut secureboot_log_count = 0u32;
    let mut dns_debug_count = 0u32;
    let mut cmtlog_count = 0u32;
    let mut company_portal_count = 0u32;
    let mut company_portal_validated_count = 0u32;
    let mut timestamp_count = 0;
    let mut has_day_first = false;

    for line in &sample_lines {
        if line.contains("<![LOG[") && line.contains("]LOG]!>") {
            ccm_count += 1;
            if cmtlog::matches_cmtlog_record(line) {
                cmtlog_count += 1;
            }
        } else if line.contains(" type=\"") && line.contains("component=\"") {
            // Fallback CCM detection from the binary's ` type="` check
            ccm_count += 1;
            if cmtlog::matches_cmtlog_record(line) {
                cmtlog_count += 1;
            }
        } else if line.contains("$$<") {
            simple_count += 1;
        } else if reporting_events::matches_reporting_events_record(line.trim()) {
            reporting_events_count += 1;
        } else if dism::matches_dism_record(line.trim()) {
            dism_count += 1;
            timestamp_count += 1;
        } else if cbs::matches_cbs_record(line.trim()) {
            cbs_count += 1;
            timestamp_count += 1;
        } else if panther::matches_panther_record(line.trim()) {
            panther_count += 1;
        } else if patchmypc_detection::matches_patchmypc_detection_record(line.trim()) {
            patchmypc_detection_count += 1;
            timestamp_count += 1;
        } else if burn::matches_burn_record(line.trim()) {
            burn_count += 1;
            timestamp_count += 1;
        } else if secureboot_log::matches_secureboot_log_record(line.trim()) {
            secureboot_log_count += 1;
            timestamp_count += 1;
        } else if let Some(observation) = company_portal_logs::classify_line(line.trim_end()) {
            company_portal_count += 1;
            if observation.app_version_is_validated {
                company_portal_validated_count += 1;
            }
            timestamp_count += 1;
        } else if dhcp::matches_dhcp_record(line.trim()) {
            dhcp_count += 1;
        } else if dns_debug::matches_dns_debug_record(line.trim()) {
            dns_debug_count += 1;
            timestamp_count += 1;
        } else if iis_w3c::matches_iis_w3c_record(line.trim()) {
            iis_w3c_count += 1;
            timestamp_count += 1;
        } else if intune_macos::matches_intune_macos(line.trim()) {
            intune_macos_count += 1;
            timestamp_count += 1;
        } else {
            msi_count += msi::matches_msi_content(line.trim());
            psadt_legacy_count += psadt::matches_psadt_legacy_content(line.trim());
        }
        if timestamped::matches_any_timestamp(line.trim()) {
            timestamp_count += 1;
            // Check for EU-style dates (first field > 12 → must be day)
            if let Some(first_field) = timestamped::slash_date_first_field(line.trim()) {
                if first_field > 12 {
                    has_day_first = true;
                }
            }
        }
    }

    if cmtlog_count >= 1 && ccm_count > 0 {
        // CmtLog markers found alongside CCM lines — prefer CmtLog with Heuristic provenance.
        ResolvedParser::cmtlog_heuristic()
    } else if (secureboot_log_path_hint && secureboot_log_count >= 1) || secureboot_log_count >= 2 {
        ResolvedParser::secureboot_log()
    } else if ime_path_hint && ccm_count > 0 {
        ResolvedParser::ime()
    } else if ccm_count > 0 && ccm_count >= simple_count {
        ResolvedParser::ccm()
    } else if simple_count > 0 {
        ResolvedParser::simple()
    } else if reporting_events_path_hint && reporting_events_count >= 1 {
        ResolvedParser::reporting_events()
    } else if cbs_path_hint && cbs_count >= 1 {
        ResolvedParser::cbs()
    } else if dism_path_hint && dism_count >= 1 {
        ResolvedParser::dism()
    } else if panther_path_hint && panther_count >= 1 {
        ResolvedParser::panther()
    } else if reporting_events_count >= 2 {
        ResolvedParser::reporting_events()
    } else if dism_count >= 2 {
        ResolvedParser::dism()
    } else if patchmypc_detection_count >= 2 {
        ResolvedParser::patchmypc_detection()
    } else if burn_count >= 2 {
        ResolvedParser::burn()
    } else if super::windows_firewall::probe(content) {
        ResolvedParser::windows_firewall()
    } else if (iis_w3c_path_hint && iis_w3c_count >= 1) || iis_w3c_count >= 3 {
        ResolvedParser::iis_w3c()
    } else if (dhcp_path_hint && dhcp_count >= 1) || dhcp_count >= 3 {
        ResolvedParser::dhcp()
    } else if (dns_debug_path_hint && dns_debug_count >= 1) || dns_debug_count >= 2 {
        let dns_date_order = if has_day_first {
            DateOrder::DayFirst
        } else {
            DateOrder::MonthFirst
        };
        ResolvedParser::dns_debug(dns_date_order)
    } else if (company_portal_path_hint && company_portal_count >= 1) || company_portal_count >= 2 {
        // An app version outside the validated set still parses with the only
        // grammar there is, but the selection says so.
        if company_portal_validated_count == company_portal_count {
            ResolvedParser::company_portal()
        } else {
            ResolvedParser::company_portal_experimental()
        }
    } else if (intune_macos_path_hint && intune_macos_count >= 1) || intune_macos_count >= 2 {
        ResolvedParser::intune_macos()
    } else if msi_count >= 2 {
        ResolvedParser::msi()
    } else if psadt_legacy_count >= 2 {
        ResolvedParser::psadt_legacy()
    } else if timestamp_count >= 2 {
        // Require at least 2 timestamp matches to avoid false positives
        ResolvedParser::generic_timestamped(if has_day_first {
            DateOrder::DayFirst
        } else {
            DateOrder::MonthFirst
        })
    } else {
        ResolvedParser::plain_text()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_ccm() {
        let content = r#"<![LOG[Test message]LOG]!><time="08:00:00.000+000" date="01-01-2024" component="Test" context="" type="1" thread="100" file="">
<![LOG[Another message]LOG]!><time="08:00:01.000+000" date="01-01-2024" component="Test" context="" type="1" thread="100" file="">"#;
        let detected = detect_parser("sample.log", content);
        assert_eq!(detected.parser, ParserKind::Ccm);
        assert_eq!(detected.compatibility_format(), LogFormat::Ccm);
        assert_eq!(detected.provenance, ParserProvenance::Dedicated);
        assert_eq!(detected.specialization, None);
    }

    #[test]
    fn test_detect_ime_family_from_known_path_hint() {
        let content = r#"<![LOG[Client Health evaluation starts.]LOG]!><time="23:00:10.6893636" date="11-12-2025" component="ClientHealth" context="" type="1" thread="1" file="">
<![LOG[OnStart, public cloud env.]LOG]!><time="23:00:11.4573058" date="11-12-2025" component="ClientHealth" context="" type="1" thread="1" file="">"#;

        let detected = detect_parser(
            "C:/ProgramData/Microsoft/IntuneManagementExtension/Logs/ClientHealth.log",
            content,
        );
        let info = detected.to_info();

        assert_eq!(detected.parser, ParserKind::Ccm);
        assert_eq!(detected.implementation, ParserImplementation::Ccm);
        assert_eq!(detected.record_framing, RecordFraming::LogicalRecord);
        assert_eq!(detected.specialization, Some(ParserSpecialization::Ime));
        assert_eq!(info.specialization, Some(ParserSpecialization::Ime));
    }

    #[test]
    fn test_detect_known_ime_path_requires_ccm_content_before_specializing() {
        let content = "2026-03-12 11:16:37.309 ClientHealth check starts\n2026-03-12 11:16:38.000 ClientHealth check ends";

        let detected = detect_parser(
            "C:/ProgramData/Microsoft/IntuneManagementExtension/Logs/ClientHealth.log",
            content,
        );

        assert_eq!(detected.parser, ParserKind::Timestamped);
        assert_eq!(
            detected.implementation,
            ParserImplementation::GenericTimestamped
        );
        assert_eq!(detected.specialization, None);
    }

    #[test]
    fn test_detect_simple() {
        let content = r#"Message one $$<Comp1><01-01-2024 08:00:00.000+000><thread=100>
Message two $$<Comp2><01-01-2024 08:00:01.000+000><thread=200>"#;
        let detected = detect_parser("sample.log", content);
        assert_eq!(detected.parser, ParserKind::Simple);
        assert_eq!(detected.compatibility_format(), LogFormat::Simple);
    }

    #[test]
    fn test_detect_iis_w3c_from_header_signature() {
        let content = r#"#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-03-29 18:48:23
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken
2026-03-29 18:48:23 10.0.0.5 GET /default.htm - 443 - 203.0.113.10 Mozilla/5.0 200 0 0 12"#;
        let detected = detect_parser("C:/temp/u_ex260329.log", content);

        assert_eq!(detected.parser, ParserKind::IisW3c);
        assert_eq!(detected.implementation, ParserImplementation::IisW3c);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(detected.provenance, ParserProvenance::Dedicated);
    }

    #[test]
    fn test_detect_plain() {
        let content = "Just some plain text\nAnother line\nNothing special here";
        let detected = detect_parser("sample.log", content);
        assert_eq!(detected.parser, ParserKind::Plain);
        assert_eq!(detected.compatibility_format(), LogFormat::Plain);
        assert_eq!(detected.provenance, ParserProvenance::Fallback);
    }

    #[test]
    fn test_detect_timestamped_iso() {
        let content = "2024-01-15T08:00:00.000Z Starting application\n\
                        2024-01-15T08:00:01.000Z Loading config\n\
                        2024-01-15T08:00:02.000Z Ready";
        let detected = detect_parser("sample.log", content);
        assert_eq!(detected.parser, ParserKind::Timestamped);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(detected.parse_quality, ParseQuality::SemiStructured);
    }

    #[test]
    fn test_detect_timestamped_us_date() {
        let content = "01/15/2024 08:00:00 Starting application\n\
                        01/15/2024 08:00:01 Loading config";
        let detected = detect_parser("sample.log", content);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(detected.date_order, DateOrder::MonthFirst);
    }

    #[test]
    fn test_detect_timestamped_eu_date() {
        let content = "25/01/2024 08:00:00 Starting application\n\
                        15/01/2024 08:00:01 Loading config";
        let detected = detect_parser("sample.log", content);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(detected.date_order, DateOrder::DayFirst);
    }

    #[test]
    fn test_single_timestamp_line_stays_plain() {
        // Only 1 timestamped line should not trigger Timestamped format
        let content = "2024-01-15T08:00:00Z Starting\nRandom text\nMore text";
        let detected = detect_parser("sample.log", content);
        assert_eq!(detected.compatibility_format(), LogFormat::Plain);
    }

    #[test]
    fn test_detect_panther_from_path_and_content() {
        let content = "2024-01-15 08:00:00, Info SP Setup started\n\
                        2024-01-15 08:00:01, Warning MIG Retry required";

        let detected = detect_parser("C:/Windows/Panther/setupact.log", content);
        let info = detected.to_info();

        assert_eq!(detected.parser, ParserKind::Panther);
        assert_eq!(detected.provenance, ParserProvenance::Dedicated);
        assert_eq!(detected.record_framing, RecordFraming::LogicalRecord);
        assert_eq!(info.parser, ParserKind::Panther);
        assert_eq!(info.date_order, None);
    }

    #[test]
    fn test_detect_cbs_from_path_and_content() {
        let content = "2024-01-15 08:00:00, Info                  CBS    Exec: Processing package\n\
                        2024-01-15 08:00:01, Warning               CSI    [SR] Repair retry scheduled";

        let detected = detect_parser("C:/Windows/Logs/CBS/CBS.log", content);
        let info = detected.to_info();

        assert_eq!(detected.parser, ParserKind::Cbs);
        assert_eq!(
            detected.implementation,
            ParserImplementation::GenericTimestamped
        );
        assert_eq!(detected.provenance, ParserProvenance::Dedicated);
        assert_eq!(detected.record_framing, RecordFraming::LogicalRecord);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(info.date_order, None);
    }

    #[test]
    fn test_detect_reporting_events_from_path_and_content() {
        let content = "{11111111-1111-1111-1111-111111111111}\t2024-01-15 08:00:00.123-0500\t1\t183\t[AGENT_INSTALLING_SUCCEEDED]\t101\t{22222222-2222-2222-2222-222222222222}\t1\t0\tWindows Update Agent\tSuccess\tContent Install\tInstallation Successful: KB5034123\tAAAAAAAAAAAAAAAA.1.0.0.3.0\n\
                        {33333333-3333-3333-3333-333333333333}\t2024-01-15 08:05:00:456-0500\t1\t162\t[AGENT_DOWNLOAD_FAILED]\t101\t{44444444-4444-4444-4444-444444444444}\t1\t80240022\tWindows Update Agent\tFailure\tContent Download\tDownload failed for KB5034441\tBBBBBBBBBBBBBBBB.1.0.0.5.1";

        let detected = detect_parser(
            "C:/Windows/SoftwareDistribution/ReportingEvents.log",
            content,
        );
        let info = detected.to_info();

        assert_eq!(detected.parser, ParserKind::ReportingEvents);
        assert_eq!(
            detected.implementation,
            ParserImplementation::ReportingEvents
        );
        assert_eq!(detected.provenance, ParserProvenance::Dedicated);
        assert_eq!(detected.parse_quality, ParseQuality::Structured);
        assert_eq!(detected.record_framing, RecordFraming::PhysicalLine);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(info.parser, ParserKind::ReportingEvents);
        assert_eq!(info.implementation, ParserImplementation::ReportingEvents);
        assert_eq!(info.date_order, None);
    }

    #[test]
    fn test_detect_reporting_events_from_content_without_path_hint() {
        let content = "{11111111-1111-1111-1111-111111111111}\t2024-01-15 08:00:00.123-0500\t1\t183\t[AGENT_INSTALLING_SUCCEEDED]\t101\t{22222222-2222-2222-2222-222222222222}\t1\t0\tWindows Update Agent\tSuccess\tContent Install\tInstallation Successful: KB5034123\tAAAAAAAAAAAAAAAA.1.0.0.3.0\n\
                        {33333333-3333-3333-3333-333333333333}\t2024-01-15 08:05:00:456-0500\t1\t162\t[AGENT_DOWNLOAD_FAILED]\t101\t{44444444-4444-4444-4444-444444444444}\t1\t80240022\tWindows Update Agent\tFailure\tContent Download\tDownload failed for KB5034441\tBBBBBBBBBBBBBBBB.1.0.0.5.1";

        let detected = detect_parser("C:/Temp/update-history.txt", content);

        assert_eq!(detected.parser, ParserKind::ReportingEvents);
        assert_eq!(
            detected.implementation,
            ParserImplementation::ReportingEvents
        );
        assert_eq!(detected.record_framing, RecordFraming::PhysicalLine);
    }

    #[test]
    fn test_detect_dism_from_path_and_content() {
        let content = "2024-01-15 08:00:00, Info                  DISM   DISM Provider Store: PID=100 TID=200 loaded provider\n\
                        2024-01-15 08:00:01, Error                 DISM   DISM Package Manager: Failed finalizing changes";

        let detected = detect_parser("C:/Windows/Logs/DISM/dism.log", content);
        let info = detected.to_info();

        assert_eq!(detected.parser, ParserKind::Dism);
        assert_eq!(
            detected.implementation,
            ParserImplementation::GenericTimestamped
        );
        assert_eq!(detected.provenance, ParserProvenance::Dedicated);
        assert_eq!(detected.record_framing, RecordFraming::LogicalRecord);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(info.date_order, None);
    }

    #[test]
    fn test_detect_panther_still_wins_for_panther_paths() {
        let content = "2024-01-15 08:00:00, Info SP Setup started\n\
                        2024-01-15 08:00:01, Warning MIG Retry required";

        let detected = detect_parser("C:/Windows/Panther/setupact.log", content);

        assert_eq!(detected.parser, ParserKind::Panther);
    }

    #[test]
    fn test_detect_dism_from_content_without_path_hint() {
        let content = "2024-01-15 08:00:00, Info                  DISM   DISM Provider Store: PID=100 TID=200 loaded provider\n\
                        2024-01-15 08:00:01, Warning               DISM   DISM Package Manager: Retry required";

        let detected = detect_parser("C:/Temp/servicing.txt", content);

        assert_eq!(detected.parser, ParserKind::Dism);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
    }

    #[test]
    fn test_selection_info_can_distinguish_dedicated_parser_from_generic_fallback() {
        let selection = ResolvedParser::new(
            ParserKind::Panther,
            ParserImplementation::GenericTimestamped,
            ParserProvenance::Dedicated,
            ParseQuality::SemiStructured,
            RecordFraming::LogicalRecord,
            DateOrder::MonthFirst,
            None,
        );

        let info = selection.to_info();

        assert_eq!(info.parser, ParserKind::Panther);
        assert_eq!(
            info.implementation,
            ParserImplementation::GenericTimestamped
        );
        assert_eq!(info.provenance, ParserProvenance::Dedicated);
        assert_eq!(info.parse_quality, ParseQuality::SemiStructured);
        assert_eq!(info.record_framing, RecordFraming::LogicalRecord);
        assert_eq!(info.date_order, None);
        assert_eq!(info.specialization, None);
        assert_eq!(selection.compatibility_format(), LogFormat::Timestamped);
    }

    #[test]
    fn test_detect_dns_debug_from_path_and_content() {
        // Use the full 29-line header + one PACKET line
        let content = "DNS Server log file creation at 4/11/2026 3:29:17 PM\n\
            \n\
            Message logging key (for packets):\n\
            \tField #  Information         Values\n\
            \t-------  -----------         ------\n\
            \t   1     Date\n\
            \t   2     Time\n\
            \t   3     Thread ID\n\
            \t   4     Context\n\
            \t   5     Internal packet identifier\n\
            \t   6     UDP/TCP indicator\n\
            \t   7     Send/Receive indicator\n\
            \t   8     Remote IP\n\
            \t   9     Xid (hex)\n\
            \t  10     Query/Response      R = Response\n\
            \t                             blank = Query\n\
            \t  11     Opcode              Q = Standard Query\n\
            \t                             N = Notify\n\
            \t                             U = Update\n\
            \t                             ? = Unknown\n\
            \t  12     [ Flags (hex)\n\
            \t  13     Flags (char codes)  A = Authoritative Answer\n\
            \t                             T = Truncated Response\n\
            \t                             D = Recursion Desired\n\
            \t                             R = Recursion Available\n\
            \t  14     ResponseCode ]\n\
            \t  15     Question Type\n\
            \t  16     Question Name\n\
            \n\
            4/11/2026 3:29:17 PM 0294 PACKET  000002DAEC36D650 UDP Rcv 127.0.0.1       d07e   Q [0001   D   NOERROR] SOA    (4)home(4)gell(3)one(0)\n";

        let detected = detect_parser("C:/Logs/DNSServer/DNSServer_debug.log", content);
        assert_eq!(detected.parser, ParserKind::DnsDebug);
        assert_eq!(detected.implementation, ParserImplementation::DnsDebug);
        assert_eq!(detected.record_framing, RecordFraming::LogicalRecord);
        assert_eq!(detected.parse_quality, ParseQuality::Structured);
    }

    /// `%LOCALAPPDATA%\Packages\Microsoft.CompanyPortal_8wekyb3d8bbwe\LocalState`.
    const COMPANY_PORTAL_LOCALSTATE: &str = "C:/Users/adele.vance/AppData/Local/Packages/Microsoft.CompanyPortal_8wekyb3d8bbwe/LocalState";

    #[test]
    fn test_detect_company_portal_from_path_and_content() {
        let content = "2024-11-15T16:50:07.2850341Z  INFO  Event        None                      0  1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Configuration Manager Trace Listener] 15/11/2024 16:50:07: SCClient Information: 1: Getting all instances of CCM_Application\n\
             2024-11-15T16:50:08.1120000Z  ERROR  Event        None                      1  4f2b18a9-6c3d-4e91-b8a7-0d5e2c9f7143  12-0-0  [App Install] request rejected";

        let detected = detect_parser(&format!("{COMPANY_PORTAL_LOCALSTATE}/Log_1.log"), content);
        let info = detected.to_info();

        assert_eq!(detected.parser, ParserKind::CompanyPortal);
        assert_eq!(detected.implementation, ParserImplementation::CompanyPortal);
        assert_eq!(detected.provenance, ParserProvenance::Dedicated);
        assert_eq!(detected.parse_quality, ParseQuality::Structured);
        assert_eq!(detected.record_framing, RecordFraming::LogicalRecord);
        assert_eq!(detected.compatibility_format(), LogFormat::Timestamped);
        assert_eq!(info.date_order, None);
        assert_eq!(info.specialization, None);
    }

    #[test]
    fn test_detect_company_portal_bridge_log_shares_the_grammar() {
        let content = "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [ConfigMgr Bridge] querying CCM_Application";

        let detected = detect_parser(
            &format!("{COMPANY_PORTAL_LOCALSTATE}/Log.ConfigurationManagerBridge_1.log"),
            content,
        );

        assert_eq!(detected.parser, ParserKind::CompanyPortal);
    }

    #[test]
    fn test_detect_company_portal_from_content_without_path_hint() {
        let content = "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] started\n\
             2024-11-15T16:50:08.1120000Z  INFO  Event  None  1  1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] complete";

        let detected = detect_parser("C:/Temp/exported-portal-log.txt", content);

        assert_eq!(detected.parser, ParserKind::CompanyPortal);
    }

    #[test]
    fn test_one_company_portal_record_without_path_hint_stays_generic() {
        let content = "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] started";

        let detected = detect_parser("C:/Temp/unrelated.log", content);

        assert_ne!(detected.parser, ParserKind::CompanyPortal);
    }

    #[test]
    fn test_detect_company_portal_downgrades_unknown_app_version() {
        let content = "2026-02-03T09:15:00.1230000Z  INFO  Event  None  0  1487dc30-3bb0-46bf-98ee-76771bd9953e  13-4-2  [Sync] started";

        let detected = detect_parser(&format!("{COMPANY_PORTAL_LOCALSTATE}/Log_1.log"), content);

        assert_eq!(detected.parser, ParserKind::CompanyPortal);
        assert_eq!(detected.provenance, ParserProvenance::Heuristic);
    }

    #[test]
    fn test_detect_company_portal_downgrades_mixed_app_versions() {
        let content = "2024-11-15T16:50:07.2850341Z  INFO  Event  None  0  1487dc30-3bb0-46bf-98ee-76771bd9953e  12-0-0  [Sync] started\n\
             2026-02-03T09:15:00.1230000Z  INFO  Event  None  1  1487dc30-3bb0-46bf-98ee-76771bd9953e  13-4-2  [Sync] complete";

        let detected = detect_parser(&format!("{COMPANY_PORTAL_LOCALSTATE}/Log_1.log"), content);

        assert_eq!(detected.parser, ParserKind::CompanyPortal);
        assert_eq!(detected.provenance, ParserProvenance::Heuristic);
    }

    #[test]
    fn test_unrelated_uwp_log_file_does_not_false_positive() {
        // Same file name, same package layout, aligned columns, ISO timestamps
        // — and still refused, because field 6 is not a GUID and field 7 is not
        // a dash-separated version triple.
        let content = "2026-05-04T08:12:31.4410000Z  INFO  Startup  Foreground  0  Shell  1.2.3  session started\n\
             2026-05-04T08:12:32.0020000Z  WARN   Startup  Foreground  1  Shell  1.2.3  tile refresh deferred";

        let detected = detect_parser(
            "C:/Users/adele.vance/AppData/Local/Packages/Contoso.SampleApp_1a2b3c4d5e6f7/LocalState/Log_1.log",
            content,
        );

        assert_eq!(detected.parser, ParserKind::Timestamped);
        assert_eq!(
            detected.implementation,
            ParserImplementation::GenericTimestamped
        );
    }

    #[test]
    fn test_generic_timestamped_in_company_portal_path_does_not_false_positive() {
        let content = "2026-05-04 08:12:31.441 Service started\n\
                        2026-05-04 08:12:32.002 Service ready";

        let detected = detect_parser(&format!("{COMPANY_PORTAL_LOCALSTATE}/Log_1.log"), content);

        assert_eq!(detected.parser, ParserKind::Timestamped);
    }

    #[test]
    fn test_ime_ccm_log_inside_localstate_stays_ccm() {
        let content = r#"<![LOG[Starting Win32App processing]LOG]!><time="16:50:07.2850341" date="11-15-2024" component="AppWorkload" context="" type="1" thread="9" file="">
<![LOG[Processing complete]LOG]!><time="16:50:08.1120000" date="11-15-2024" component="AppWorkload" context="" type="1" thread="9" file="">"#;

        let detected = detect_parser(
            &format!("{COMPANY_PORTAL_LOCALSTATE}/IntuneManagementExtension.log"),
            content,
        );

        assert_eq!(detected.parser, ParserKind::Ccm);
        assert_eq!(detected.specialization, Some(ParserSpecialization::Ime));
    }

    #[test]
    fn test_generic_timestamped_with_dns_in_path_does_not_false_positive() {
        let content = "2026-04-11 15:29:17 DNS resolution started\n\
                        2026-04-11 15:29:18 DNS resolution complete";
        let detected = detect_parser("C:/logs/dns-resolver/app.log", content);
        assert_eq!(detected.parser, ParserKind::Timestamped);
    }
}
