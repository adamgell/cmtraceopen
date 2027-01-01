# cmtraceopen-parser

[![Crates.io](https://img.shields.io/crates/v/cmtraceopen-parser.svg)](https://crates.io/crates/cmtraceopen-parser)
[![Docs.rs](https://docs.rs/cmtraceopen-parser/badge.svg)](https://docs.rs/cmtraceopen-parser)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/adamgell/cmtraceopen/blob/main/LICENSE)

Pure-Rust parsing for Windows management and deployment logs — ConfigMgr/SCCM, Intune, CBS, DISM, Panther, MSI, PSADT, and more — with format auto-detection, severity classification, and an embedded Windows error-code database.

This is the parsing engine behind [CMTrace Open](https://cmtraceopen.com), extracted as a standalone crate so it can be used without the desktop app.

## Why this crate

If you are writing anything that reads Windows deployment logs — a CI log summarizer, a custom triage tool, a bulk analyzer over collected diagnostics — the tedious part is not reading the file. It is knowing that ConfigMgr wraps entries in `<![LOG[...]LOG]!>`, that older SCCM logs use `$$<` delimiters, that PSADT and MSI logs each timestamp differently, and that a `0x80070005` in the message means "Access is denied."

This crate does that part.

## Design constraints

The crate is deliberately narrow, which is what makes it reusable:

- **No I/O.** Every entry point takes `&str` or `&[u8]`. You decide where bytes come from.
- **No async runtime**, no `tokio`.
- **No platform lock-in.** No `windows`/`winreg` crates, no Tauri, no `rayon`. Windows *log formats* are parsed anywhere — you can analyze ConfigMgr logs on Linux or macOS.
- **Compiles to `wasm32-unknown-unknown`** as well as native targets.

Dependencies are limited to `serde`, `serde_json`, `regex`, `jiff`, `encoding_rs`, `log`, `thiserror`, `base64`, and `sha2`.

## Install

```bash
cargo add cmtraceopen-parser
```

## Quick start

Parse a log and let the crate pick the format:

```rust
use cmtraceopen_parser::parser::parse_content;
use cmtraceopen_parser::models::log_entry::Severity;

let content = std::fs::read_to_string("CcmExec.log")?;
let (result, parser) = parse_content(&content, "CcmExec.log", content.len() as u64);

println!("format: {:?}", result.format_detected);
println!("{} entries across {} lines", result.entries.len(), result.total_lines);

for entry in result.entries.iter().filter(|e| e.severity == Severity::Error) {
    println!(
        "[{}] {} — {}",
        entry.timestamp_display.as_deref().unwrap_or("no timestamp"),
        entry.component.as_deref().unwrap_or("-"),
        entry.message
    );
}
```

`parse_content` returns a `ParseResult` (entries, detected format, total lines, parse-error count, byte offset for resuming a tail) plus the `ResolvedParser` that was selected.

### Decoding bytes yourself

Windows logs are frequently not UTF-8. The crate exposes the same encoding fallback the app uses:

```rust
use cmtraceopen_parser::parser::{decode_bytes, detect_encoding};

let bytes = std::fs::read("dism.log")?;
let encoding = detect_encoding(&bytes);       // BOM sniffing, UTF-8 → Windows-1252 fallback
let text = decode_bytes(&bytes, encoding)?;
```

### Error-code lookup

Over 700 Windows, Windows Update, BITS, ConfigMgr, Intune, Delivery Optimization, MSI, and PSADT codes are embedded — no network calls:

```rust
use cmtraceopen_parser::error_db::lookup::{detect_error_code_spans, lookup_error_code};

let hit = lookup_error_code("0x80070005");
assert!(hit.found);
println!("{} ({}) — {} [{}]", hit.code_hex, hit.code_decimal, hit.description, hit.category);

// Find codes inside a message, with byte offsets for highlighting:
for span in detect_error_code_spans("Install failed with 0x80070005 after retry") {
    println!("{:?}", span);
}
```

Hex (`0x80070005`), bare hex (`80070005`), unsigned decimal, and signed HRESULT (`-2147024891`) inputs are all accepted.

### Skipping detection

If you already know the format, resolve a parser once and reuse it across chunks:

```rust
use cmtraceopen_parser::parser::{detect, parse_content_with_selection};

let selection = detect::detect_parser("AppEnforce.log", &first_chunk);
let chunk = parse_content_with_selection(&next_chunk, "AppEnforce.log", &selection);
```

## Supported formats

Detection samples the start of the content and selects a parser automatically.

| Format | Typical source |
|--------|----------------|
| CCM | ConfigMgr / SCCM client logs (`<![LOG[...]LOG]!>`) |
| Simple | Older SCCM-style logs (`$$<` delimited) |
| ReportingEvents | Intune Management Extension `ReportingEvents.log` |
| CmtLog | CMTrace Open structured capture logs |
| CBS / DISM / Panther | `CBS.log`, `dism.log`, `setupact.log`, `setuperr.log` |
| MSI | Windows Installer verbose logs |
| PSADT (legacy) | PowerShell App Deployment Toolkit |
| Burn | WiX Burn bootstrapper logs |
| PatchMyPc detection | PatchMyPC detection-script output |
| IntuneMacOs | Intune agent logs on macOS |
| IntuneDeviceInventory | Microsoft Device Inventory Agent logs (`IntuneInventoryHarvesterLog.log`, `InventoryAdaptor.log`, `.log_` rotations) |
| IIS W3C | W3C extended-format web logs |
| DHCP | Windows DHCP Server logs |
| DNS debug | Windows DNS Server debug logs |
| Registry | Exported `.reg` content |
| SecureBootLog | Secure Boot certificate-rotation logs |
| Timestamped / Plain | Any log with, or without, a leading timestamp |

The `DnsAudit` parser *kind* exists in the shared models, but DNS audit logs arrive as binary `.evtx`. EVTX decoding is native-only and lives in the CMTrace Open app, not in this crate.

## Beyond the log viewer

The crate also carries the pure-analysis layers the app builds on top of parsing, each usable independently:

| Module | Contents |
|--------|----------|
| `parser` | Format detection, per-format parsers, encoding helpers |
| `models` | `LogEntry`, `ParseResult`, `Severity`, `FilterCriteria`, parser metadata |
| `error_db` | Embedded error-code database, lookup, in-message span detection |
| `intune::apps::windows::ime` | IME event extraction and timeline reduction |
| `intune::enrollment::windows::esp` | Autopilot Enrollment Status Page evidence normalization, reduction, and redaction |
| `dsregcmd` | `dsregcmd /status` output parsing and diagnostic rules |
| `collector` | Diagnostic-collection profile models and embedded profile catalog |

## Versioning

`0.x` — the public API may change in minor releases while it settles. Pin an exact version if you need stability.

### 0.4.0 API migration (unreleased)

Pass `jiff::Timestamp` to APIs that take an evaluation clock. DsRegCmd evidence fields use `cmtraceopen_parser::timestamp::EvidenceTimestamp` to retain a recorded leap second. Call `.instant()` for the underlying Jiff timestamp. Jiff supports a narrower range of calendar years than Chrono.

If you name or pass zoned parse results, update your dependency to `jiff = "1.1.1"` and your imports to `jiff::ZonedDateTime`. On success, `parse_rfc3339_zoned` returns `jiff::ZonedDateTime` and `parse_rfc3339_zoned_with_leap` returns `(jiff::ZonedDateTime, bool)`.

Windows Firewall support (#814), DsRegCmd event-log linking (#870) and the DsRegCmd MDM split (#869) add public Rust fields and enum variants. Downstream callers may need to update their code and serialized evidence.

The parser rejects a `scheduledTaskEvidence` object with an empty `enterpriseMgmtGuids` list unless it includes `"querySucceeded": true`. Missing, null or false status cannot establish an empty task query. Native bundle imports discard invalid task evidence and leave the enrollment verdict unknown. Only the status file selected by a capture can inherit that capture’s evidence. Opening another file in the same folder analyzes it independently.

- `LogEntry` struct literals need `firewall: None` for other formats, or a `..Default::default()` update. Serialized entries omit absent firewall metadata; deserialization defaults a missing field to `None`.
- `ParseResult` and `ParsedChunk` struct literals need `firewall_coverage: None` when no firewall coverage exists. Exhaustive destructuring must include the field or use `..`.
- Exhaustive matches on `ParserKind` and `ParserImplementation` must handle `WindowsFirewall`. `LogFormat` has no new variant; use parser selection to distinguish Windows Firewall records.
- A firewall wall-clock value without a confirmed UTC basis has no absolute `timestamp`. Preserve its display value and time-basis metadata instead of assigning the viewer's timezone.
- `DsregcmdDiagnosticInsight` struct literals need `related_error_codes: Vec::new()`. The field lists the `0x` error codes a DsRegCmd rule matched on token boundaries in the fields it reads, and the analyzer uses it to link event-log entries to diagnostics. JSON without the field still deserializes to an empty list, and `DsregcmdAnalysisResult` now fills `correlation_links` on its event-log analysis, replacing any links the bundle carried. Exhaustive destructuring of the struct must include the field or use `..`.
- `DsregcmdDerived` struct literals need `mdm_urls_present` and `confirmed_enrollment_count`. Use `None` for fields without captured evidence. `mdm_urls_present` is `Some(true)` when the capture shows `MdmUrl` or `MdmComplianceUrl`. Empty values, `-`, and `n/a` provide no URL evidence.
- `DsregcmdDerived::mdm_enrolled` changed meaning. It no longer follows URL presence:
  - `Some(true)` when an enrollment with reconciled `EnrollmentState` 1 matches an EnterpriseMgmt scheduled task GUID.
  - `Some(false)` only when a readable Enrollments export contains no enrollments and a successful EnterpriseMgmt query found no tasks.
  - `None` when either source is missing or unreadable, the export lacks its root key, or the two sources disagree. Bundles without a task evidence file leave enrollment unknown.

  Callers that read `mdm_enrolled` as "an MDM URL is present" must read `mdm_urls_present`. `analyze_text` without bundle evidence now returns `mdm_enrolled: None`. The `enrollment-missing-on-joined` rule fires exactly when `mdm_enrolled` is `Some(false)` on an Entra-joined device, so it can fire when MDM URLs are present and never fires on missing, unreadable or conflicting evidence.
- `dsregcmd::extended::unbraced_guid` validates an enrollment GUID and returns its unbraced spelling with the original letter case.
- `DsregcmdEnrollmentEvidence::enrollment_count` counts enrollment registry keys. `confirmed_enrollment_count` counts distinct registry GUIDs with reconciled state 1 and a matching task GUID. It is `None` when either source was uncollected. The `multiple-enrollments` rule fires when more than one enrollment is confirmed in the capture.

For exhaustive Rust literals, initialize `UnifiedTimeline.projection` with `Default::default()`. Initialize `TimelineItem.omission` and `UnplacedItem.omission` with `None` for new rows. Each surviving event carries its own omission reason across appends, even outside the displayed gaps and the active correlation projection. Set `TimelineItem.message_projected` and `TimelineOrigin::Event.hidden_windows_case` to `false` for ordinary rows. Set `TimelineCorrelationCoverage.other_omission` to `None` unless both endpoints independently lost evidence. Exhaustive patterns can bind the fields or use `..`.

Native preview counters stay out of JSON. Rust writes `messageProjected` as `true` when the preview budget replaces a message with a placeholder. It omits the field when `false` and treats an absent field as `false` on read. The TypeScript decoder preserves explicit boolean values and rejects other values. Saved timelines retain the Windows case rule when compaction hides a path separator. They also retain omission witnesses beyond the visible detail limit so a later append cannot turn missing evidence into an exact match.

For ordinary `TimelineOrigin::Event` literals, set `enrollment_id: None`, `compacted_identities: Default::default()`, `observation_digest: None`, and `duplicate_of: None`. Bind all four fields in exhaustive patterns or use `..`. The native digest stays out of JSON. Rust writes `compactedIdentities` only when it contains flags identifying shortened values. A confirmed copy carries the first row’s stable ID in `duplicateOf`. Correlation counts each observation once even when a selection contains only a copy. After JSON restoration, appending events with the same source and record number leaves the earlier observations available as possible competitors because their digests are unavailable.

`TextLogEvidenceRef` struct literals must now set `archive_record_index: Option<u32>`. Use `Some(index)` for an archived log record’s zero-based position in the submitted records before sorting. Use `None` for standalone log entries or when the position is unknown or ambiguous. Exhaustive patterns must bind the field or use `..`.

In `TimelineOrigin::Event` literals, set `input_ordinal` to `Some(index)` for the event’s zero-based position in the submitted records before sorting, or `None` when unknown. This position is independent of `stable_id`. JSON omits `inputOrdinal` when the position is unknown. A merge clears the position if it falls outside the record count or the event also carries `log_input`.

Pass the original input counts to `unified_timeline::merge(placed, unplaced, input_record_count, input_entry_count)`. `UnifiedTimeline.input_record_count` counts submitted records, including archived text rows. `UnifiedTimeline.input_entry_count` counts separately supplied log entries, including those excluded by the selection. Use zero for each input you did not supply. Appends use these totals as the next positions in their respective inputs.

`EventEvidenceRef` struct literals must now set `input_record_index: Option<u32>`. Use `Some(index)` for the record’s zero-based position in the submitted records before sorting, or `None` when no unique position is known. For an `EventDiagnosisAccumulator`, replace `accumulator.push_with_record_id_text(entry, event_data, raw_xml, record_id_text)` with `accumulator.push_with_record_identity(entry, event_data, raw_xml, record_id_text, None)`. Pass `Some(index)` as the final argument when the position is known.

Use `accumulator.finish().into_summary(findings, correlations)` for a redacted display. The projection keeps computer and remote route masks from events omitted by the record or byte limit. If those masks exceed their budget, the summary contains only a `diagnosis-redaction` coverage gap and its finding. Callers that must sort raw rows before trimming a preview can use `finish().into_summary_with_masks(findings, correlations)` and pass both returned values to `redacted_display_projection_with_masks` before publishing. The mask context stays out of serialized summaries.

These source API changes require the parser version to advance to `0.4.0`. Crate publication remains a separate step.

## License

MIT. See [LICENSE](https://github.com/adamgell/cmtraceopen/blob/main/LICENSE).

## Disclaimer

CMTrace is a tool developed and distributed by Microsoft Corporation. CMTrace Open and this crate are an independent open-source project, **not** affiliated with, endorsed by, or connected with Microsoft Corporation.
