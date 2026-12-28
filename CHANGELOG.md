# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added

- **Windows Update for Business evidence (#365, #661)**. The parser distinguishes configured update services from observed scans, links install and restart findings to their source records, and reports gaps in collection. Its export masks private paths and unrecognized field names.
- **Insertion-string columns (#664)**: Show native insertion values as optional String 1–10 columns. Empty insertion positions and shorter records remain blank; records without positional data show “Unavailable”. Arranged columns remain available to hide and re-enable after loading narrower records or restoring a column configuration.

### Fixed

- **Event Log finding links (#957)**. If a large Windows record ID is missing its exact digits or disagrees with the original, the finding stays unlinked so it cannot point to a different event.
- **Event Log finding evidence (#954)**. When a diagnosis shows only the first four evidence references, each finding now reports how many more were omitted.
- **Bounded session reads and narrower frontend file grants (#681)**: Session restore reads UTF-8 `.cmtrace` files through an asynchronous backend command with a 16 MiB precheck, opened-file validation, and a limit during reading. Final symbolic links, multiply linked files, and Windows reparse points are refused; parent directory aliases remain supported. Windows cloud-placeholder/reparse files require an ordinary non-reparse copy. JSON and session-shape validation stay in the frontend. The current Open Session menu still uses a picker; stored recent-session paths have no UI consumer yet. Broad frontend read/write command grants are replaced by text-file grants, preserving the dialog-provided path scope.
- **Event Log status (#847, #934)** The status bar shows event counts and when the data last changed. A cancelled retry keeps the previous Updated time if it adds no data. If it retains new events, Updated advances to the retry time. If no channel starts following new events, the source shows “not tailing” and you can retry.
- **Tailing around comparisons**: The comparison uses a fixed snapshot while the source log continues to receive live rows. Closing the comparison shows the updated log. Late tail events cannot refill a closed merged view.
- **Event Log labels (#895)** The EVT label keeps a visible outline on blue selections. The timeline and Not placed list use the same event and text log labels across all seven themes. The timeline now says “1 log line” or “1 event” when the corresponding count is one.
- **Rotated Event Logs (#973)** Previous-period comparisons now combine overlapping or adjacent EVTX rotations from one computer and channel. A break between files shows the missing time range and marks the comparison as partial.

- **Merged tabs update live**: A tab made with Merge tabs now tails every one of its source files, starting where each file's tab had read to, and slots new lines into time order without re-sorting the whole timeline. Previously it was a snapshot of the moment it was created and kept tailing only the file that had been open. Pause, close, truncation/rotation and multi-line record amendments apply per source, and a source hidden in the merge legend keeps accumulating lines. Windows Firewall sources in a merged tab remain a snapshot.

- **Verified Windows rollover history**: When a merged tab can verify that the old file was renamed, it keeps the preceding generation and any complete rows read from its archive. A buffered final line is included when the archive reaches a readable end. The replacement starts at line one. If a merged log misses a batch or replayed rows disagree with the displayed history, the tab shows **Partial coverage**. Live updates for that source pause across watcher restarts until a complete replacement arrives. Merging a log after truncation uses its current rows. Opening a log from macOS diagnostics stops the previous merged view from overwriting it.

- **Untimestamped lines in merged tabs**: Lines with no timestamp of their own, such as stack-trace frames in timestamped text logs, now stay under the record above them in the same file instead of collecting at the end of the merged timeline. Their Date/Time column stays empty. Files with no timestamps at all are still placed after every timestamped entry, and correlated-entry lookup accounts for the new ordering.

- **Device Inventory log rotation** The parser no longer mistakes lone stack frames, key rotations, update rollouts, filenames or unrelated configuration errors after a successful rotation for log rotation failures. Live tail displays generic ISO timestamped logs line by line. Actual rotation failures stay together with their exception stacks in one Error entry.

### Security

- The webview now restricts production scripts to local assets and allows Tauri IPC for native commands (#681). The splash screen uses a linked stylesheet so the app can apply its layout and Fluent theme at runtime. Development builds use a separate policy for Vite.
- Secure Boot elevation passes file paths as literal arguments and preserves PowerShell output and exit codes, including when a path contains spaces, apostrophes or brackets (#682).

### Changed

- **DsRegCmd separates MDM URL presence from confirmed enrollment (#869)**. `DsregcmdDerived` gains two public fields. When no evidence was collected, add `mdm_urls_present: None` and `confirmed_enrollment_count: None` to struct literals. See the [migration notes](crates/cmtraceopen-parser/README.md#versioning).
  - `mdm_enrolled` is `Some(true)` when a registry entry has a reconciled `EnrollmentState` of 1 and a matching EnterpriseMgmt task GUID. `Some(false)` requires a readable Enrollments export with no entries and an empty EnterpriseMgmt task list with `querySucceeded` set to `true`. Missing task evidence or a nonempty query with no usable GUIDs leaves enrollment unknown (`None`).
  - The verdict summary uses `mdmEnrolled`. The MDM Signals card uses `mdmUrlsPresent` for URL presence. It shows “Not enrolled” for a negative verdict and “Registry only” for confirmed enrollment without URLs. Only a negative verdict on an Entra-joined device raises `enrollment-missing-on-joined`.
- **Find match contrast (#890)** now uses an outline so the severity text keeps its original background and contrast.
- **Event Log bookmarks (#971)** now use event content and the record number to distinguish events that reuse a number. Older numbered bookmarks lack the content needed to identify the original event. Recreate them on the intended rows.
- **Timeline correlation (#887, #971)** counts confirmed copies once and links to the original when selected. Each copy remains available for navigation. Reused record numbers produce a coverage gap. Competing identities can make a match ambiguous. Coverage distinguishes evidence lost in transport from events omitted by an input limit. Rust callers constructing `TimelineOrigin::Event` should see the [parser API notes](crates/cmtraceopen-parser/README.md#versioning).

### Fixed

- **DsRegCmd short-identity exports (#646)**: Scrub classified identifiers from four bytes in exported narrative, including raw text that resembles a replacement token, while preserving tokens generated during that export. Tenant display names retain the six-byte floor.
- **DsRegCmd blank fields (#646).** A blank `TenantId` or `DeviceId` stays blank when the next line starts with a recognized label. The next field keeps its own redaction rules.
- **Diagnostic error codes (#909)**: Match whole error codes in Intune event links and DsRegCmd rules. Keep distinct Intune diagnostics linked to the same event when each cites the code.
- **DsRegCmd enrollment evidence (#869, #883)**: Recognize braced and unbraced registry GUIDs and collect matching task GUIDs from the Windows Task Scheduler. Failed collections remain missing evidence. DsRegCmd leaves enrollment unknown when an Enrollments export with a UTF-16 byte order mark contains malformed or incomplete text. The Facts panel shows distinct registry GUIDs and confirmed enrollments separately. The multiple-enrollments finding requires two distinct registry entries with reconciled state 1 and matching task GUIDs.
- **Yearless Syslog timestamps (#738)** Preserve the original month, day, and time in Log Explorer. Absolute-time filters and the Timeline require a known instant.
- **Intune Management Extension timestamps** When a log omits the UTC offset, entries in a repeated hour keep their original time but remain unplaced on the timeline. Entries in a skipped hour use the instant the clock moved forward.
- **Windows nightly builds** (#1024). Nightly builds now use the signing process shipped in 1.6.4 so the timestamp server check no longer blocks MSI packaging.
- **Opening logs from Finder** (#1067, #1080). On macOS, CMTrace Open now receives local `.log` files from Finder at launch and forwards later requests to the running window.
- **DNS logging restoration (#731)**: Disable restores the five diagnostic settings saved before CMTrace Open enabled logging, including settings that were already enabled. Recovery survives restart, remains available after opening logs, and refuses automatic changes when the saved state is invalid or the server configuration conflicts. Logging configured outside the app has no Disable action.
- Corrected bundled Tauri utility behavior for configuration, Android manifest updates, and resource paths used in Windows and AppImage builds.

## [1.6.4] - 2026-12-16

### Fixed

- **Windows installer signing** (#1024). Release builds now sign each MSI after packaging to avoid failures when the packaging tool checks the timestamp server.
- **Jump to log line** (#1053). Opening a deployment error or following a link into a merged log now selects the line in the correct file, even when several files share that line number. A rollover in another file no longer cancels the jump.
- **Log selection and filters** (#1053). Reopening a live Windows Firewall log restores file order. Rolling over a file clears selections that pointed to replaced rows. Returning to a cached filter restores its results without showing errors or late results from another file.
- **Timestamps and event recovery** (#1044). Preserve leap seconds and long fractional timestamps in Intune logs, keep ESP elapsed-time checks accurate across leap seconds, and report gaps when recovering Windows event records.

### Changed

- **DsRegCmd** (#917). A source card and section links replace the Analysis and Event Logs tabs. The sidebar shows capture time for live sources, marks capped channel counts as lower bounds, and restores your place when you return from Event Logs.
- **Rust timestamps** (#1044). Migrated from Chrono to Jiff. Parser consumers using typed timestamps should update their imports and constructors. See the [parser notes](crates/cmtraceopen-parser/README.md#versioning).
- **Builds and packaging** (#1044, #1049). Updated UUID, frontend tools, download metrics dependencies and pinned GitHub Actions. Linux builds now refresh Expat and check the versioned `linuxdeploy` file used to build AppImages.

### Security

- Removed Chrono from the Rust lockfile by limiting Tauri’s `serde_with` dependency to its macros. Updated Tokio to 1.54.1 to fix a timer race (#1044).
- Updated the EVTX reader, ZIP archive reader, bundled SQLite library, and dependencies for cookies, JSON, and URLs to address security advisories.
- GitHub Actions checkouts no longer save credentials. Only steps that need authenticated Git access receive them (#1048).

## [1.6.3] - 2026-10-20

### Removed

- **Hot Dog Stand theme**: Remove the theme. Anyone who had it selected opens in the Light theme.

### Changed

- **Desktop build compiler**: Raise the desktop Rust minimum from 1.88 to 1.89 for the maintained Linux D-Bus dependency. The parser crate remains at version 0.4.0 with its existing Rust 1.88 minimum. Supported desktop OS baselines are unchanged.

- **Reference screenshots**: Remove outdated reference screenshots that showed identifying environment details, and replace the 0.3.0 workspace screenshot with a text caption.
- **Parser source compatibility (#814)**: Advance `cmtraceopen-parser` to `0.4.0` for breaking source API changes from new Windows Firewall enum variants and public struct fields. Update affected exhaustive matches and struct literals; see the [migration notes](crates/cmtraceopen-parser/README.md#versioning).

- **DsRegCmd diagnostics link to event-log entries (#870)**: Diagnostics from rules that fire on a specific `0x` code now carry `related_error_codes` (public field on `DsregcmdDiagnosticInsight`; struct literals need `related_error_codes: Vec::new()`), and the analyzer links event-log entries that cite those codes on token boundaries. Only codes that appear in the rule's fields on token boundaries are recorded; a rule firing on a substring hit records none. See the [migration notes](crates/cmtraceopen-parser/README.md#versioning).

### Fixed

- **Linux single-instance handoff**: Port an owned copy of the single-instance plugin to maintained zbus 6, preserving exclusive election, file handoff and name cleanup. An unavailable session bus retains startup without instance enforcement and reports a warning; a failed delivery to an existing primary reports an error instead of successful delivery. Windows and macOS implementations are unchanged.

- **Archive and TLS dependencies**: Update ZIP to 9.0.4 and Rustls to 0.23.46, retain archive symlink/special-file rejection, and remove the updater's unused legacy ZIP extraction path without suppressing the new advisories.

- **IME record framing**: Recover interrupted logical records during live tailing and identify retained unparsed fragments without adding public parser fields or variants.

- **Diagnostics collection bounds**: Retain bounded captures and report source changes instead of implying a complete, unchanged capture.

- **Release package verification**: Require Windows embedded application signing during installer bundling, retained macOS trust evidence and complete updater platform coverage before publication.

- **Find accessibility**: Give the Find bar and its live result count named accessible regions so assistive technology can identify the controls and announce search results.

- **Public Autopilot parser projection**: Mask short typed identities consistently in narrative while preserving generated redaction tokens. This addresses the parser-library projection contract; the desktop has no caller of this Autopilot leaf projection.

- **Development tooling dependencies (#816, #817)**: Update `source-map-js` to `1.2.2` in the application and download-metrics lockfiles, addressing indexed source-map offset validation ([GHSA-68fv-2mgg-jv7q](https://github.com/advisories/GHSA-68fv-2mgg-jv7q)).

- **DsRegCmd live event coverage (#918)**: Report incomplete channel reads and unparseable records as failed coverage with their details, while retaining parsed events and counts.

- **Windows Firewall logs (#814)**: Recognize firewall records separately from IIS, preserve all fields and Local wall-clock timestamps, report skipped NUL padding and warn about lost events, and retain encoding and source identity through live tailing and timeline queries.

- **DsRegCmd live capture reports evidence-write failures (#760)**: Connectivity, event-log, and scheduled-task evidence now report directory creation, serialization, and file-write errors instead of returning a successful capture with missing evidence.

## [1.6.2] - 2026-10-05

This release carries forward all product changes from the unpublished 1.6.1 draft: every commit from `v1.6.0` through `beeace2168fd9f6b00d654f5a892045a694d5e67` and the #786 product changes at `d0045359705a25ae1b7c1c903e857610f447b09e`. It also includes the exporter and Windows release-verification fixes below.

### Changed

- **Parser and IPC source compatibility**: The parser source version advances from 0.1.1 at v1.6.0 through 0.2.0 to 0.3.0. Changes include the required `ErrorCodeSpan.outcome` field, caller-supplied DsRegCmd evaluation time, canonical Intune/CCM module paths, the removal of environment expansion from the parser crate and of the timeline error variant, new `ParseResult.modified_unix_ms` / `AggregateParseResult.child_errors` fields for Rust struct constructors, and expanded event/provenance data contracts. Downstream source consumers must update; desktop version 1.6.2 does not publish the parser crate.
- **Observed BGB source contract (#775)**: Record sanitized client-notification evidence and the Simple-framed `BgbServer.log` format for the observed site version. The card remains capture guidance: its keys are unvalidated and the SCCM evidence admission path does not admit this Simple-framed source as supported diagnostic evidence.
- **Redaction architecture decision (#589)**: Record accepted ADR-004 revision 2 for context-bound publication. The ADR defines later implementation work; this release does not claim that all Intune lanes implement its future contract.

- **Canonical Intune parser ownership (#356)**: IME analysis now lives under `intune::apps::windows::ime`, ESP under `intune::enrollment::windows::esp`, and shared logical CCM framing under `parser::ccm::logical`. The former public paths and ESP-only administrator-restart command are removed. Captured ESP bundles require a manifest; a missing manifest is reported as missing coverage without discovering undeclared evidence.

### Added

- **Expanded Event Viewer (#583)**: Add provider-database import/export and packaged provider metadata, recovery and source-coverage reporting, event diagnosis, reusable filters, triage highlights, durable event markers, and a unified timeline. Event identities and source provenance survive merged and streamed loads; records without a placeable timestamp remain visible. Exact evidence keys drive correlation, and incomplete evidence stays explicit.
- **Live Event Log operations and portable evidence (#583)**: Add Windows live tail and an explicitly confirmed channel-clear operation, diagnostic ZIP intake, bounded capture/archive handling, and streamed exports that follow the visible filter and ordering. Provider handling retains coverage gaps; normalized event exports apply identity masking. Provider-database export preserves the validated database bytes. Live Windows operations remain Windows-only; offline evidence has separate supported paths.
- **Stop large explicit event loads (#639, #643)**: Stop a running channel load, retain the fetched records with cancelled/incomplete coverage, and allow a fresh load. Concurrent channel reads share the cancellation request; explicit loads remain frontend-owned under ADR-005 rather than gaining backend paging.
- **WIM metadata parser foundation (#597)**: Add pure byte-slice parsing for WIM headers, resource entries, and image XML metadata. Unsupported compression, split images, malformed XML, invalid versions and out-of-bounds resources produce coverage states. This is parser-library groundwork, not a new image-extraction or mounting UI.

- **Event detail resolves the error codes in an event's text (#665)**: A grid full of `0x8007…` and HRESULTs from MDM, AppX, Windows Update or ConfigMgr events was readable only by opening the Error Lookup dialog and retyping the code. The detail pane now lists the codes it finds in the message and event data with their name and category, and marks a code the database cannot explain as not in the database rather than staying silent. Results stay associated with the selected event text, so a pending or failed lookup cannot show the previous event's codes. Detection stays in the parser crate, so the frontend never grows a second idea of what a code looks like ([#665](https://github.com/adamgell/cmtraceopen/issues/665)).

- **Configuration Manager and Intune error code coverage (#614)**: The embedded table now resolves every `0x87D…` code published with `Error source: Configuration Manager` and every `0x87D…` code in the Intune app installation error reference: 54 new codes, plus published wording replacing paraphrased text on 9 existing entries (792 codes total).

### Fixed

- **Standalone Windows Event Log exporter**: Remove the live-query metadata limit's dependency on the separately gated Intune diagnostics module, preserving its 512 KiB bound. Linux and Windows CI now compile library tests and run the exporter CLI tests with only the release's `event-log` feature enabled, catching the feature combination that failed in the 1.6.1 draft build.

- **Linux AppImage launcher permissions**: The npm build commands prepare Tauri's x86_64 AppRun launcher with mode 0755 before AppImage bundling and signing. Debian/RPM-only and executable-only builds leave the launcher cache and network untouched. This addresses the launcher permission denial reported by [AppImage catalog #8206](https://github.com/AppImage/appimage.github.io/pull/8206); Linux library compatibility remains a separate requirement.

- **Moved environment-variable expansion out of the pure parser crate**: `collector::env_expand` read the host process environment, which is engine-side work under the crate's own boundary rule. It now lives in the shared native `src-tauri/src/env_expand.rs` module, so collector and ESP diagnostics can each use it without enabling the other feature. CI checks the ESP-only and collector-only builds to protect that boundary.
- **DsRegCmd capture freshness uses an explicit evaluation instant (item 3 of #738)**: Both public analysis entry points now require `evaluated_at: DateTime<Utc>`, supplied once at the application boundary and passed through to the capture-confidence rules. Fixed-time public API regressions cover repeatability and the existing confidence thresholds. This removes the DsRegCmd freshness clock read; other parser clock and local-time behavior is outside this change. **`cmtraceopen-parser` goes to 0.3.0**, and the native dependency requirement moves to `0.3`, because the required argument breaks the previous 0.2.0 source API.
- **`event-log-export --help` exits zero (#740)**: A help request took the usage-error path, so it printed its usage to stderr and exited 1 - a caller checking the interface, including the exporter's own CI smoke step, saw a failure. `--help` and `-h` now print the usage on stdout and exit 0, while a genuine usage error - no source, or an unknown argument - still exits 1 with its diagnostic.
- **External diagnostic tools run under a deadline (#684)**: The bounded-command runner the ESP queries used was private to that module and compiled only on Windows, so the macOS diagnostic tools (`mdatp`, `pkgutil`, `profiles`, `system_profiler`, `sw_vers`, `log`) and the SCCM CIM query ran with no deadline at all: a hanging tool could leave its diagnostic operation waiting indefinitely. The runner now lives in `process_util` as one cross-platform primitive with a neutral error type, the ESP lane keeps its own vocabulary through a thin adapter, and the tools whose output is read are bounded by it. The non-waiting interactive launches and the elevated boot-script wrapper retain their existing execution behavior.
- **A rotated-in log larger than the old offset is detected as a new file**: Tail rotation was detected by size, so a replacement that had already grown past the offset held for the previous file was missed: the reader sought into the middle of the new file, never read its head, and could emit a partial first entry. Rotation is now detected by file identity ([#687](https://github.com/adamgell/cmtraceopen/issues/687)).

- **ReportingEvents.log parses as ReportingEvents again (#657)**: A real `ReportingEvents.log` was detected as plain text and every row fell through to a raw line: no timestamp, no provider, no severity, and hundreds of successful Windows Update transactions counted as Info. The record carries the writing machine's offset (`-0500`), writes the millisecond group with `.` or `:` inside one file, and orders its fields differently from the shape the parser expected. The parser now reads the real order, keeps the offset as provenance, normalises the display to the form every other log's Date/Time column already uses, maps the provider to the component, takes severity from the agent's own status, and turns the hexadecimal result code into the `0xNNNNNNNN` form the error database and message highlighting expect (`240005` becomes `0x00240005`).
- **Native IME timestamps use the local offset at the record date (#738)**: Zoneless IME records on native targets now use the reading machine's offset at the recorded date, avoiding a one-hour epoch error across DST seasons. Explicit source offsets remain authoritative. Nonexistent or repeated local clocks retain the previous current-offset fallback. The browser WASM backend retains that fallback for all zoneless records because its timezone library cannot report ambiguous clocks; its seasonal-offset behavior is not fixed here. Servicing timestamp resolution is unchanged.
- **The log list no longer names an unmounted row as active**: Rows come from the virtualizer, so scrolling the selection out of the window unmounted its element while `aria-activedescendant` still pointed at it — a reference to nothing. The attribute is now set only when the selected row is among the mounted virtual items, matching what the registry tree already does ([#711](https://github.com/adamgell/cmtraceopen/issues/711)).
- **Insufficient evidence no longer reads as "No issues detected"**: The event diagnosis panel mapped five outcomes onto four labels, collapsing `insufficientEvidence` — a coverage gap — onto the same wording as `noFindings`, a clean result. Both the badge and the producer's headline now distinguish incomplete evidence from a result with no findings. The panel tests render serialized summaries verified against the producer, so a mock headline cannot hide contradictory wording ([#714](https://github.com/adamgell/cmtraceopen/issues/714)).
- **Second launch opens in the running window (#565)**: A second launch, whether a file-association double-click or a path on the command line, hands its files to the window that is already open, which raises itself and opens them like any other path, instead of leaving a second window behind. An elevated restart is a replacement rather than a second launch, so it never routes itself.
- **A failing workspace no longer takes the whole window**: The active workspace, including Log Explorer, renders inside an error boundary, so a workspace that throws shows a panel naming it and its error while every other workspace stays reachable. Log Explorer also recovers when another file loads, the failed file is closed, or a comparison is created again or closed. A separate application boundary shows a reload action if the shell or theme fails before a workspace mounts. Startup failures also clear the splash, which previously could remain indefinitely ([#698](https://github.com/adamgell/cmtraceopen/issues/698)).
- **README and CONTRIBUTING linked documents that no longer exist**: `219536ff` removed `DSREGCMD_TROUBLESHOOTING.md` (moved to the wiki) and `FEATURE_IMPROVEMENTS.md` (stale roadmap) but left the links behind, so the README sent every visitor to a guide that is not in the tree. The README now points at the wiki page that holds the guide, and CONTRIBUTING lists the wiki instead of two dead entries.
- **The decisions index lists ADR-005 (#539)**: The table of architecture decisions in `docs/architecture/decisions/README.md` stopped at ADR-004, so the decision governing a very large explicit event load was not reachable from the index that exists to list it. The row records the ADR’s accepted status following #679.
- **Process-launch comments distinguish launches from waits (#684)**: The file-manager and System Settings comments now explain that `spawn` returns a child handle without waiting for the launcher to exit, and the handle is discarded. The Secure Boot wrapper comment describes its existing wait through elevation consent, script execution, and descendant processes. Execution behavior is unchanged.
- **Updater manifest publisher**: The `publish-updater-manifest` job in both release workflows called its local action without checking the repository out first, so it died at load time with `Can't find 'action.yml'` and `latest.json` was never published by that path — the job had never once succeeded. Both callers now check out, and a workflow-contract test fails naming any job that runs a local action without doing so.
- **The macOS diagnostics tab row is a real tab list**: The strip rendered raw buttons whose active state was a CSS class alone, so a screen reader heard buttons with no indication of which tab was current. It now uses the same tab component as the JAMF workspace, which supplies the tab list and tab roles, `aria-selected`, and arrow-key navigation ([#713](https://github.com/adamgell/cmtraceopen/issues/713)).
- **Epoch-zero file modification times display as dates**: The source sidebar now distinguishes a genuine modification time of zero from an unavailable timestamp (`null`). This relies on the multi-file loader carrying real file metadata (#662).
- **Package-manager manifests caught up to 1.6.0 (#625, #690)**: Updated the repository Scoop manifests and Homebrew cask to the existing 1.6.0 artifacts. The Homebrew DMG hash was verified from the downloaded artifact. The 1.6.2 manifest updates need hashes from the final release artifacts.
- **Deployment folder scan is bounded, and says when it was**: The recursive scan behind "analyze deployment folder" now stops at a depth bound, caps collected paths at 5,000 and enumerated entries at 50,000 across the tree, and does not descend a directory symlink, in a synchronous command that previously followed links and had no limit at all. A directory exceeding the remaining entry budget is skipped without selecting an arbitrary prefix; unreadable directories and failures to inspect traversal paths are reported as coverage gaps. Selected logs that cannot be read remain Unknown records. Limitation details retain at most 20 distinct messages and an omission notice, with bounded hash deduplication. Empty incomplete scans are labeled as incomplete in the status bar, counts describe discovered logs, and intake rejects outcome totals that contradict the file records. It also reports which bound it hit, so a partial scan is not presented as the folder's contents: the workspace states "Scan incomplete" with the bounds named, and the status bar marks the count ([#702](https://github.com/adamgell/cmtraceopen/issues/702)).
- **DsRegCmd export boundary (#556)**: The analysis the workspace receives is now a redacted projection, so the JSON summary, rendered summary and copied status text use the parser's identity masking. This does not resolve the separately held short-identity narrative or raw live-capture bundle issues. The unprojected form is reachable only from `analyze_text_preserving_local_values`, which the rules evaluate against inside the crate.
- **CBS.log and dism.log zoneless timestamps use the viewer's local zone (#657)**: The servicing prefix is the servicing host's local wall clock with no offset, and both parsers promoted it to UTC. Every epoch consumer — the Time Range header, sorting, and elapsed time — was therefore shifted from the Date/Time column by the machine's offset, and a merged CBS + DISM view could not claim a shared window. The prefix is now resolved through the viewing machine's local zone. A bounded spring-forward gap is clamped to the transition instant to preserve chronological order; a repeated fall-back clock or a gap that cannot be bounded keeps its text without an epoch. A zoneless source does not establish the original machine's timezone. Timezone stance recorded in `references/log-format-reference.md`.
- **Removed the reserved timeline source-read error variant (#721)**: Removed `TimelineError::SourceRead` and the TypeScript `kind: "sourceRead"` union member. No checked-in producer emitted it; per-source failures remain in `TimelineBundle.errors`. This removes a public Rust variant and narrows the exported TypeScript type, so external code that names the obsolete variant must be updated.
- **Removed an unused timeline hook**: `useTimelineBundle` had no consumers - the modules that import that file all use the exported `buildTimelineFromSources` instead. The hook is gone and the module is renamed to match what it exports.
- **Merged folder view reports the parsers that read it (#657)**: The aggregate stream dropped its format and parser provenance, so a folder whose files were all read by their dedicated parser reported `Unknown format` with no `Dedicated` / quality labels. The merged status line now reports the composition — the shared format, provenance, and quality, or an explicit `Mixed` — from the per-file parser selections the folder load already had.
- **Error Codes table no longer counts completed operations (#657)**: CBS.log writes `[HRESULT = 0x00000000]` on successful steps, and the table counted every recognized code in a message regardless of outcome, so a healthy log appeared to fail with `S_OK`. Error codes now carry a failure / success / success-requires-action outcome, and the table counts failures plus codes that still require action (a pending reboot) only.
- **Multi-file open reports each file’s modification time (#662)**: Multi-file source entries now carry the file system’s modification time when available. Cached parse results do not retain file metadata and report an unavailable time instead of inventing one.
- **MAC profile payloads stop dropping settings after a brace (#706)**: `extractBracedBlock` and `collectBalancedBlock` counted `{` and `}` without regard for quoted values, so a brace inside one — a quoted value (`"a}b"`), a filter expression, a regex, a format placeholder — ended the block early and every setting after it was dropped with no error and no warning. A viewer that shows a partial profile that looks complete is worse than one that reports a parse error. The scan now tracks quoted regions and backslash escapes, and both callers share it; the array-of-dicts path had also been passing an index one character past the opening brace, so its dicts were read from the wrong offset.
- **Source panel follows a second known log source (#657)**: Switching to a known *file* source (CBS.log, DISM.log) restored the sidebar through the folder lane, whose listing call refuses a file source; the refusal was swallowed, so the panel kept the previous source's header and path while the main view showed the new file. File-shaped sources now set the panel directly, and the restore is one code path for both shapes.
- **Removed two capability flags nothing read, and used the live-acquisition helper that already existed**: `WorkspaceCapabilities.liveAcquisition` and `.multiFileDrop` were declared, typed, documented, and never read by application code. ESP acquisition checks were first centralized in a helper (#717); the later backend-capability change (#734), described above, determines the final behavior.
- **ESP live acquisition asks the backend instead of guessing the platform (#718)**: Whether live acquisition is possible was answered twice — the Rust probe sets `live_acquisition_supported` from the target the binary was built for and explains itself in `live_acquisition_detail`, while the workspace compared `currentPlatform` and carried its own copy of the sentence. The workspace now reads the capability the backend publishes and shows its explanation, falling back to the platform comparison only when the probe does not answer, so changing what a build supports changes what the UI says.
- **Removed a stubbed WhatIf filter and an unproduced source status**: `WhatIfFilter` and its store field, setter, default and reset had no reader; `SourceStatusKind` carried `"auto-selected-file"`, which nothing constructs or compares.
- **Design-system repository path and duplicate-file cleanup (#694)**: Point the design-system guide at this repository's source tree, remove an unused theme copy, and ignore common Finder duplicate filenames so accidental copies stay out of future changes.
- **ESP export no longer publishes a short identifier in narrative (#752)**: Every classified value carried the six-byte floor that exists to keep junk firmware serials ("0", "N/A") from mangling readable narrative, so a value read from a field that declares an identity was held to a bar meant for arbitrary content. A tenant domain four bytes long was masked in its typed field and left verbatim in the narrative naming the same value — one export contradicting itself about one value. The floor is now stated per field: a serial keeps the existing bar, while a tenant id, tenant domain or user principal name is scrubbed from four bytes, which is short because the identity is short. Values below four bytes still escape, and that remainder is unchanged and stated in the constant's documentation.
- **Registry keys differing only in case no longer split the tree**: The registry tree keyed its nodes on the raw path, so `HKLM\SOFTWARE` and `hklm\SOFTWARE` — the same key on Windows — built two independent subtrees. Keys are now matched case-insensitively while the tree still displays the casing the file used: a key that merges into an existing subtree takes that subtree's casing for its own path, so a node always prefix-matches the parent it hangs from, and collapsing a subtree moves the selection back to it instead of leaving the selection on a row that just disappeared. Selecting or searching a merged key displays values from every case-equivalent source section, retaining repeated value records ([#708](https://github.com/adamgell/cmtraceopen/issues/708)).

- **DsRegCmd evidence and findings (#590, #642)**: Move bundle loading and analysis off the Tauri main thread. Distinguish failed SCP queries from missing configuration, avoid inventing PRT/certificate timing without capture time, match Win32 and AADSTS codes as complete codes, and remove unsupported replication/migration conclusions. Sort Top Findings by severity; handle malformed endpoints, registry values and event timestamps conservatively; log malformed evidence by its bundle-relative name.
- **JAMF and Intune workspace behavior (#631, #725)**: Keep the JAMF workspace active when opening its own log and give it a clear label. Rename the generic Intune analysis workspace to identify its purpose.
- **SCCM client and site versions (#772)**: Read client version from `SMS\Mobile Client` and site-server version from `SMS\Setup`, show them separately, and use the site version for server-scoped capture authorization. Missing versions remain coverage gaps.
- **Event, timeline, marker and registry interactions (#583)**: Reject stale source transitions, preserve lossless event-record IDs and source identity, serialize marker persistence, retain dirty markers after I/O errors, and keep source failures visible. Improve registry keyboard/focus behavior, dialog ownership and focus restoration, and native Always on Top state/listener handling.
- **Windows file-association ownership (#583)**: Verify the selected handler, scope prompts to the installed edition, and clean up stable/nightly and Full/Lite runtime registrations during uninstall without treating an ordinary NSIS uninstall as a different channel.
- **Evidence collection and shared text matching (#583, #632, #644)**: Make collection bundle timestamps and identifiers culture-independent. Consolidate caseless matching and group Autopilot distinct values using that shared normalization; retain the existing workload-specific masking rules.

### Build & CI

- **Windows release signature verification**: Require successful native Windows signature and timestamp verification for each Full/Lite portable EXE, NSIS installer and MSI before attestation and upload. Check the expected publisher and timestamp authority, record source/run/target, SHA-256 and certificate evidence, and reject missing or changed files. Recheck receipt coverage and hashes before both artifact and release uploads. Certificate leaf and timestamp-device rotation remain supported.

- **AppImage build baseline and evidence (#786)**: Build the Linux desktop packages on Ubuntu 22.04 and inspect the AppImage launcher modes, strong GLIBC imports and static versioned dependency closure. Record the final image hash and source/build inputs in an ABI report. Release builds archive the signed AppImage and report after the draft upload so runtime acceptance can use the same bytes; these static checks do not establish runtime compatibility. Native check jobs and the separate Linux exporter retain their existing runner baselines.

- **Source and regression gates (#589, #626, #637, #704, #705, #749)**: Pin the build toolchain to Rust 1.98.1 while retaining Rust 1.88 MSRV checks; enforce formatting, changed-range whitespace and parser WASM compilation. Explicitly requested EVTX fixtures now fail when absent. Add provider-database manifest, filtered Quick Stats, and timezone/DST regression coverage.
- **Review and package automation (#623, #660, #784)**: Publish Scoop updates as pull requests, constrain incompatible dependency proposals, and preserve CodeRabbit approval across later discussion-only reviews. The Windows dependency family stays pinned; these changes do not relax merge or release approval policy.
- **Repository and contributor maintenance (#630, #633, #678, #680, #685, #693, #722, #735, #767, #771, #773, #774)**: Correct historical changelog citations, module maps, documentation routes and gate guidance; share the checked-in agent workflow; add a feedback issue form; stop review noise about Markdown punctuation; remove an accidentally tracked endpoint capture. Removing the tracked capture does not rewrite repository history.

- **Windows SDK provenance test (#648)**: The test asked which *spelling* of the SDK tool path came back rather than which *file* was selected, so a second name for one directory (an 8.3 alias, a junction, a differently-cased profile path) failed it on a workstation while the selection was correct on a runner. Both assertions now compare `realpathSync.native` on each side, and the fixtures reach the resolver through an alias so the condition is exercised rather than assumed.
- **DsRegCmd responsiveness test (#669)**: Earlier assertions ran inside the current-thread runtime and could not observe a synchronous analysis blocking that thread. The runtime now runs on a separate OS thread: the test waits for a held simulated I/O stage, then verifies the runtime can schedule an unrelated task before releasing the stage. Stage-entry, gate, and worker-completion waits are bounded so setup failures fail the test instead of hanging it. The hook remains available in debug builds and test builds, including release-profile tests; shipped release builds ignore the delay environment variable.
- **Headless event-log exporter distribution (#697)**: CI smoke-tests `event-log-export` with only the `event-log` feature enabled. The release workflow is configured to attach Windows x64, macOS arm64 and Linux x64 binaries; these separate CLI assets are not signed by the current workflow. The Linux CLI still requires GTK and WebKitGTK runtime libraries despite having no GUI. The README documents usage and source builds. Default full-feature Cargo checks and tests already cover the exporter; the new steps verify the release feature selection and publish the separate CLI asset.
- **The CI workflow declares a `merge_group` trigger (#756)**: A merge queue tests a temporary merge commit and reports the same required checks that gate `main`. Without this trigger a queued pull request waits for checks that never start, so the queue stalls instead of merging - and the failure looks like a hung queue rather than a missing line, which is why a test now asserts the trigger is present. The changed-range whitespace check also selects its base from `merge_group.base_sha` and takes the merge-base range there, instead of falling back to the empty tree and re-checking the whole repository.

- **Supply chain (RUSTSEC-2026-0285)**: Raise `rustls` to 0.23.45. The advisory published against 0.23.38 turned the `cargo deny` gate red on every push and pull request, without any code change being responsible.
- **Linux Rust CI job**: `Check & Test (Rust)` failed while linking with `ld` terminated by signal 7 (SIGBUS) in runs [36013586498](https://github.com/adamgell/cmtraceopen/actions/runs/36013586498), [36015082250, attempt 1](https://github.com/adamgell/cmtraceopen/actions/runs/36015082250/attempts/1), and [36013918180](https://github.com/adamgell/cmtraceopen/actions/runs/36013918180), recorded in [#676](https://github.com/adamgell/cmtraceopen/issues/676). The incident blocked a required merge gate and prevented the parser-crate and audit steps from running. Disk exhaustion is an unconfirmed hypothesis: the runner disk was not measured at failure time. The job now reclaims unused preinstalled SDKs and toolchains before building and prints `df -h /` as a pre-build disk baseline.
- **Evidence collector tests now run in CI**: The collector's 29 Pester tests now run in the Windows PowerShell 5.1 job. The culture regression test uses a fixed UTC clock and asserts the exact Gregorian timestamp under `fa-IR`, preserving the bundle ID shape and nonce checks. Its path setup uses Windows PowerShell 5.1-compatible `Join-Path` calls.
- **QA tracker citation check (#743)**: Correct the `LOG-018` reference to `src/stores/ui-store.test.ts` and check the tracker's TypeScript source and test paths in CI. The check preserves `.tsx` extensions and reports references to missing files; it does not claim that the cited tests cover each user story.
- **JAMF workspace e2e coverage (#314)**: Added `e2e/jamf.spec.ts`, which switches into the macOS JAMF workspace, loads a log into it, and walks every tab (Overview, Logs, Policies, Profiles, Self Service, JAMF Connect) against fixtures taken from the committed JAMF corpus. The workspace is platform-gated twice, by `platforms: ["macos"]` and by the `macos-diag` backend feature, so the spec emulates a macOS host for the OS-plugin platform and the build's workspace allowlist, the same way the other specs compensate for not running under Tauri.

- **The four downloaded CI tools are verified, and two are pinned**: every Action in this repository was SHA-pinned while the executables the pipeline downloads and runs were not, and the Master Packager MSI was installed in the job that holds the update-signing key. Each download now has its SHA-256 recorded and checked before anything is executed, `komac` is pinned to a version and the digest that release publishes instead of following `releases/latest`, and the Scoop installer is fetched from a pinned commit rather than a URL that redirects to `master` ([#691](https://github.com/adamgell/cmtraceopen/issues/691)).

### Dependencies

- **Runtime frontend (locked versions)**: React / React DOM 19.2.8 → 19.3.0; Fluent UI charts 9.3.23 → 9.3.27, components 9.74.5 → 9.74.9 and icons 2.0.339 → 2.0.343; TanStack React Virtual 3.14.10 → 3.14.13. Tauri clipboard, dialog, filesystem and updater plugins advance to 2.3.3, 2.7.3, 2.5.2 and 2.12.0 respectively.
- **Rust (locked versions)**: Tauri 2.11.5 → 2.11.6; add single-instance 2.4.5; update log plugin 2.9.0 → 2.9.2 and align clipboard/dialog/filesystem/updater plugins with the frontend. Update `encoding_rs` 0.8.35 → 0.8.42, `evtx` 0.12.2 → 0.12.3, direct `quick-xml` 0.41.0 → 0.42.0, `flate2` 1.1.9 → 1.1.10, `log` 0.4.33 → 0.4.34, `thiserror` 2.0.20 → 2.0.21 and `uuid` 1.24.1 → 1.26.1. `rustls` moves 0.23.38 → 0.23.45 and `rustls-webpki` 0.103.13 → 0.103.15. The attempted `windows-future` 0.100.0 update was reverted; the final version remains 0.3.2.
- **Development tooling (locked versions)**: Playwright 1.62.1 → 1.63.0, Tauri CLI 2.11.4 → 2.11.5, Testing Library React 16.3.2 → 16.3.3, React type packages → 19.3.0, Vite 8.2.2 → 8.3.1, Vite React plugin 6.1.0 → 6.1.1, Vitest and coverage 4.1.11 → 5.0.2, and jsdom 30.0.1 → 30.1.1. Download-metrics Vitest moves 4.1.10 → 4.1.11; `taiki-e/install-action` advances 2.87.2 → 2.87.20. Release and CI Node setup uses Node 22.

### Platform and release notes

- Expected desktop artifacts remain Windows x64 and ARM64 Full/Lite portable EXEs, NSIS installers and MSIs; macOS Apple silicon DMG and app updater archive; and Linux x64 AppImage, DEB and RPM. The exporter adds Windows x64, macOS arm64 and Linux x64 CLI assets; there is no Windows ARM64 exporter asset in the configured matrix.
- Linux desktop packages use an Ubuntu 22.04 build baseline. Static ABI checks alone do not establish runtime compatibility. Release acceptance requires testing the exact signed AppImage on Ubuntu 22.04 and 24.04.
- The signed desktop updater requires all eight target entries in `latest.json`. Package-manager catalogs remain on their existing artifacts until verified 1.6.2 hashes are available.

## [1.6.1] - Unpublished failed draft

The Windows x64 Event Log exporter failed to compile, leaving the artifact set incomplete. The existing `v1.6.1` tag is retained and its release draft was not published. All planned product changes are included once in 1.6.2 above.

## [1.6.0] - 2026-09-14

### Added

- **Canonical user-story tracker**: Inventory every chrome and workspace feature in `docs/qa/user-stories.csv` with expected behavior derived from the current code, plus fixture/RTL coverage for those surfaces.

- **Administrator restart with source restoration (#384)**: Application-wide restart as administrator on supported Windows builds, restoring open sources after elevation.
- **Company Portal macOS unified-log evidence (#390)**: Normalize Apple unified-log evidence for Company Portal on macOS so enrollment and portal diagnostics correlate without inventing outcomes.
- **Intune Device Inventory Agent log family (#397 / #354)**: Discover and parse the full Microsoft Device Inventory Agent log set under Program Files (harvester, Inventory Adaptor, and rotation-failure dialects) with known-sources entry, folder aggregation for `.log` / rotations / `.log_`, and logical-record-aware real-time tailing.
- **Company Portal iOS/iPadOS Console exports (#402)**: Parse imported Console plain-text diagnostics for Company Portal on iOS/iPadOS with fail-closed empty attribution cells and overflow-safe column handling.
- **Windows device compliance analyzer (#364 / #495)**: Pure-parser four-phase compliance model (local evaluation → aggregate → reporting → access) with 16-scenario fixtures, privacy redaction, and conservative access-only findings that never promote Conditional Access denials into local setting verdicts.
- **Native SCCM diagnostics path (#319, #490 and related)**: Native client evidence admission, discovery/normalization, and diagnostics workspace foundations for ConfigMgr client and server workflows—including site-core, management point, distribution point, software update point, hierarchy/replication, task-sequence provenance sealing, client health/policy/deployment/updates/inventory-compliance-metering analysis, and bounded database export coverage contracts (#493–#499, #443–#459, #494, #498, #499), plus bounded advanced server capture (#500). The foundation underneath it is the same series: #335, #336, #342, #344, #346, #348, #350, #394, #404, #418, #444, #458.
- **Non-blocking Microsoft Graph WAM authentication (#441 / #512)**: Enable Graph without freezing the UI; explicit Sign in, host capability fast-fail (personal MSA / missing org account / provider unavailable), cancellable interactive auth, and retention of the Entra interactive path for real consent.
- **Windows Autopilot evidence parser outside ESP (#362 / #450)**: Standalone Autopilot snapshot/outcome/phase model with ESP-linkage correlation, evidence-backed findings, and a 15-scenario fixture matrix, independent of the ESP Diagnostics workspace.
- **Company Portal Windows LocalState logs (#366 / #460)**: Parse `%LOCALAPPDATA%\Packages\Microsoft.CompanyPortal_8wekyb3d8bbwe\LocalState\Log_<n>.log` and sibling bridge logs, version-scoped to the single published Company Portal 12-0-0 record with confidence downgraded for unverified app versions.
- **Microsoft Store app evidence lane (#358 / #518)**: UWP user-context, provisioned UWP, and Store Win32 installer families for Intune app deployments, with coverage states, evidence-backed findings, and 17 synthetic fixtures.
- **Win32 app deployment transactions (#357 / #525)**: Reduce Intune Win32 app deployment logs into install, detection, retry, and reboot transactions with evidence-backed findings that fail closed when a phase has no record.
- **Windows configuration policy evidence (#363 / #526)**: Model configuration policy retrieval, evaluation, and application evidence for Intune-managed Windows devices, including conflict handling and coverage states.

### Changed

- **Device Inventory framing (#511)**: Logical-record framing for Device Inventory is lossless and bounded so oversized or partial continuations cannot starve the open/tail paths or drop producer evidence.
- **Intune inventory rotation detection (#509)**: Narrow rotation-failure detection so generic `Failed …` lines are not misclassified as Device Inventory rotation failures, and align open-path continuation bounds with the tail path.
- **SCCM client log capture (#494)**: Capture client logs beside `CcmExec` so health and related workflows still see evidence when service naming alone would miss the client.
- **SCCM intake authority (#508 and related)**: Remove fixture identity allowlists from production intake; bind client/server analysis to sealed intake, topology, chronology, and coverage-gap contracts rather than synthetic identity shortcuts.
- **Agent / contributor docs (#448)**: Expand agent-facing repository guidance for multi-lane SCCM and Intune work.
- **Redaction contract decision (#550)**: ADR-004 revision 1 defines crate-boundary redaction ownership and requires hidden analysis projections at publication boundaries, including nested data. The decision records eight rulings and remaining questions in `docs/architecture/decisions/ADR-004-redaction-scope-revision-1.md`; the document itself makes no production behavior changes and does not establish that every export surface implements the contract.
- **Reducer Framework v1 governance (#519)**: Establish the architecture, ADRs (evidence strength/confidence, identity correlation, chronology terminal precedence, redaction scope), and contract/adversary/integration charters that govern how evidence-folding reducer modules—including the Microsoft Store lane and Autopilot parser above—are designed and reviewed. The framework's own extraction is part of it: the citation predicate is asked rather than restated in two lanes (#548), and the shared extraction is thinned to mapping, test support and invariant docs (#543).
- **Agent tooling and contributor scaffolding (#516)**: Add a CMTrace Open specialist agent skill and rebuild the Clairvoyance staff org (charters, shared memory index) used for agent-assisted contributions. The review loop retargets from Copilot to CodeRabbit (#537) and the code-review charter and operator skills land with it (#538).
- **Win32 and Store redaction grammar (#357 / #533)**: Extend the shared Intune redaction grammar so the Win32 deployment and Microsoft Store lanes mask every identity shape they can emit, including SIDs, tenant domains, and device names.
- **Agent-driven development orchestration (#570)**: Add the OMP orchestration layer that turns an issue into a worktree lane, a RED-first proposal, exact gates, and a draft pull request, with staff roles bounded to read-only proposals and Main as the only writer.

### Fixed

- **Dialog landmarks**: Filter, Collect Diagnostics, Collection Complete, Update, and first-run file-association overlays expose `role="dialog"` / `aria-modal` so they are reachable as dialog landmarks.
- **Tab switch restores the selected log**: Cached tab switches apply the file snapshot before the sidebar folder listing, so swapping tabs no longer leaves the previous file on screen while the listing is in flight.
- **Timeline File > Open Folder IME sources**: Opening an IME log folder from File > Open now also adds the folder path so `extract_ime_events` can run, matching File > New Timeline from Folder. Empty folders are a no-op instead of a zero-event IntuneEvents source.
- **dsregcmd drag-and-drop**: Dropping a dsregcmd evidence path again analyzes the file with folder fallback and records Recent, instead of treating an uninspectable path as a generic file source.

- **Unicode decimal digit panics (#413 / #502)**: Reject non-ASCII Unicode decimal fields in CCM and related time grammars so multi-byte digits cannot panic the parser mid-slice.
- **Signless CCM timestamp display (#410 / #504)**: Treat signless fractional tails as milliseconds (not fabricated timezone offsets); short fractions pad correctly for public `LogEntry` projection.
- **IPv6 redaction residual (#416 / #503)**: Redact bare unspecified IPv6 forms in macOS export paths without destroying C++ `std::` symbols.
- **Parser purity gate (#461)**: Restore the locked pure-module purity gate so free-text prose mentioning process APIs cannot trip wasm cleanliness false positives.
- **SCCM server coverage topology (#455)**: Keep producer-host and workflow-subject handles on coverage rows so distinct physical producers do not collapse; reject incongruent topology instead of inventing results.
- **Bounded discovery coverage (#454)**: Preserve correctness of bounded discovery coverage under partial native capture.
- **Rust 1.97 hierarchy lint**: Satisfy newer compiler hierarchy lints in SCCM hierarchy modules.
- **ESP session export redaction (#549 / #558)**: Bind the ESP session export to a redacting crate boundary so an unredacted snapshot can no longer be written to a user-chosen file.
- **Intune Compliance export redaction (#546)**: Stop the Compliance lane exporting unmasked SIDs and eight other identity shapes.
- **Intune Compliance reducer determinism (#545)**: Make the Compliance reducer independent of caller order so the same records fold to the same verdict regardless of arrival order.
- **Store and Autopilot reducer hardening (#531 / #532)**: Apply the Framework v1 review discipline to the merged Store and Autopilot lanes, including conflict handling over redacted tokens.
- **MSI `DISABLEUPDATECHECKS=1` rollback (#576)**: The installer custom action writes the HKLM update policy through the 64-bit `reg.exe` in `System32`, so the property no longer aborts and rolls back the install under Constrained Language Mode.
- **Nightly and shipping channel lockstep (#587)**: Bump the frontend, Tauri, and `cmtrace-open` crate versions to the shipped release so a nightly build cannot brand itself older than stable.

### Build & CI

- **Package-manager manifests (#446 / #587)**: Keep the Scoop bucket, Winget locale metadata, and Homebrew cask pointing at the assets that are actually published, including the rebuilt 1.5.2 installers whose digests had drifted.
- **chrono floor (#501 / #417)**: Raise the `chrono` dependency floor to 0.4.35 so parser code that needs newer APIs is honest about the minimum version.
- **GitHub Actions**: Updated `actions/checkout` 4 → 7, `actions/github-script` 7.1.0 → 9.0.0, and `taiki-e/install-action` 2.85.2 → 2.85.5.
- **Rust crates**: Updated `libc` 0.2.185 → 0.2.189, `tokio` 1.52.1 → 1.53.1, `ureq` 3.2.0 → 3.3.0, and `zip` 4.2.0 → 8.6.0.
- **JavaScript**: Updated `@tanstack/react-virtual` and grouped frontend dev-dependencies; bumped `postcss` in app and download-metrics tooling.
- **Rust crates**: Updated `quick-xml` 0.38.4 → 0.41.0 (#471) and `time` 0.3.54 → 0.3.55 (#515).
- **GitHub Actions**: Updated `taiki-e/install-action` 2.85.5 → 2.85.7 (#514).
- **Funding**: Added a GitHub Sponsors link to `.github/FUNDING.yml`.
- **Release pipeline (#566 / #567 / #568 / #569)**: Build every platform from a tag, carry the download shortlinks into the release notes, and publish `latest.json` from the release's own `.sig` assets through a single writer, so a platform that uploads first can no longer clobber the manifest.
- **Dependency pull-request review**: CodeRabbit now reviews dependency pull requests instead of ignoring Dependabot, and the download-metrics link checks follow the release workflows.
- **Dependencies**: Routine updates across the workspace, including `quick-xml` 0.38.4 → 0.41.0, `getrandom` 0.3.4 → 0.4.3, `thiserror` 2.0.20, `uuid` 1.24.1, Vite and frontend development-dependency groups, `taiki-e/install-action` 2.85.10 → 2.87.2, and `actions/attest-build-provenance` 4.1.1 → 4.2.2.

## [1.5.2] - 2026-08-11

### Fixed

- **Windows clipboard history (#520 / #521)**: Info-pane copies now register in Windows clipboard history (Win+V), and Ctrl+C preserves a selected text range instead of copying the entire log entry.

## [1.5.1] - 2026-08-02

### Added

- **JAMF workspace for macOS (#315)**: Added a dedicated workspace for investigating JAMF-managed Macs, including environment details, configuration profiles, policies, Self Service activity, Jamf Connect, known log sources, and profile drill-downs.
- **Company Portal macOS app-log parsing (#387)**: Added robust parsing for Company Portal macOS logs, including version-aware detection, UTF-8/UTF-16 support, multiline records, rotated and truncated files, and activity classification.
- **Expanded Intune evidence models (#386, #388, #395, #400)**: Added parser families and deterministic evidence for Windows Company Portal package state, platform-script execution, and remediations. Remediation analysis now correlates detection, execution, retries, timeouts, retained artifacts, and report failures.
- **Recent files menu (#311)**: Added a native **Recent** submenu under File for quickly reopening recent sources.

### Changed

- **Parser hardening and format contracts (#310)**: Hardened every supported log parser against malformed input and established explicit format contracts backed by expanded regression corpora.
- **Intune name resolution performance**: Named-GUID fallback lookup is now opt-in, reuses a single identity scan, and avoids redundant event fallback work.
- **Published Rust crate metadata (#312)**: Added crates.io-ready metadata and package documentation for `cmtraceopen-parser` and `cmtrace-open`.

### Fixed

- **Intune identity isolation**: Fixed app-name enrichment so AppId values are validated and preferred over generic IDs, names remain scoped to their owning identity across downloads, retries, and events, and malformed or conflicting identities fail closed instead of leaking incorrect names. Canonical GUID suffixes are now required before fallback resolution.
- **Company Portal diagnostic privacy (#387)**: Redact IP addresses and MAC addresses from parsed Company Portal macOS exports.
- **Microsoft Graph sign-in window (#309)**: Keep the Windows authentication dialog in front of the main application window.
- **Parser test isolation (#399)**: Prevent temporary-fixture directory collisions when parser suites run concurrently.

### Build & CI

- **macOS distribution (#316)**: Added Developer ID signing, notarization configuration, entitlements, and a signed-build script.
- **Package-manager distribution (#313)**: Added and automated repository-owned Scoop manifests, a Homebrew cask, and Winget locale metadata.
- **Workflow coverage and automation (#383, #412, #421, #427)**: Run CI for SCCM-integration pull requests, automatically label new issues and pull requests, and add CodeRabbit review configuration with hardened review-state handling.

### Dependencies

- **Rust**: Updated `rayon` 1.10.0 → 1.12.0, `evtx` 0.8.5 → 0.12.2, `glob` 0.3.3 → 0.3.4, `plist` 1.8.0 → 1.10.0, and `log` 0.4.29 → 0.4.33.
- **GitHub Actions**: Updated `taiki-e/install-action` 2.85.0 → 2.85.2.

## [1.5.0] - 2026-07-27

### Added

- **ESP Diagnostics workspace**: Added a dedicated, full-width, no-sidebar workspace for troubleshooting Windows Autopilot Enrollment Status Page, Autopilot Device Preparation, and software deployment failures. It combines scenario/phase progress, actionable evidence-backed findings, workload state, enrollment/profile/registry/event evidence, Delivery Optimization, coverage gaps, and a live **What MSIEXEC is doing now** sampler on one page. Live Windows sessions continue collecting while the log surface is collapsed or another workspace is active; captured CMTrace Open evidence folders, manifests, CABs, and ZIPs are also supported. Features include **failure detection** (InstallationState / ErrorHresult from Sidecar registry), **live current-task hero** showing what's installing now with progress, **session capture/replay** (export live/failed sessions as JSON for offline analysis), **workloads search/filter** (name, ID, status) plus **Failed / Running / Installed / Queued** category chips, **section jump navigation** (sticky bar with per-section jump pills and return-to-top), and **timeline GUID→name resolution** (Intune app names in event stream). Read-only throughout except one **opt-in, backed-up remediation action**: on Windows with elevation, a **Force past ESP** button backs up the failing app's registry key, sets `InstallationState=3`, clears `ErrorHresult`, and offers one-click restore—allowing a **Try again** to proceed when ESP is blocked by a false negative.
- **Bounded live deployment evidence**: Added curated IME, ConfigMgr, Patch My PC, PSAppDeployToolkit, installer, and shallow high-signal temporary-log discovery with rotation/truncation handling and explicit retention limits. The live-log surface is collapsed by default, vertically resizable when docked, expandable to the full workspace, and available from a prominent **Open live logs** app-chrome action. No deep-scan or full-drive route is provided.
- **Optional ESP Microsoft Graph enrichment**: When the existing Graph option is enabled and its WAM connection is already authenticated, the workspace can add managed-device, Autopilot profile/event, ESP configuration, app, policy, certificate, platform-script, and remediation context while preserving raw local IDs. Per-section permission, offline, throttled, skipped, beta, partial, cancelled, and ambiguous-device states remain visible; connecting never queues work or opens a second sign-in flow. The managed-device correlation now captures the device's Entra device ID via `NetGetAadJoinInformation` (the same source Windows `dsregcmd` uses), so device matching resolves reliably and Graph sections enrich even on re-imaged VMs where serial-number fallback would fail.
- **User-triggered Graph permission upgrade**: Settings now offers **Request missing permissions** for an authenticated partial WAM connection. One explicit click re-requests the fixed five delegated read permissions; successful candidates can add capabilities without removing working ones. Unchanged, cancelled, denied, or failed outcomes retain the existing in-memory partial connection, while a stale outcome leaves the newer authoritative authentication state untouched. Startup and ESP refresh never initiate the upgrade, and tokens remain excluded from IPC and logs.
- **Window state persistence (#260, closes #253)**: The app now restores its window size, position, and maximized state across launches via the official Tauri window-state plugin, so a resized, moved, or maximized window comes back the way you left it. The configured 1200×800 geometry remains the first-launch default.

### Changed

- **Administrator coverage guidance and retained sessions**: ESP Diagnostics now checks elevation on workspace entry, recommends administrator access before collection when needed, and offers an explicit administrator restart on supported Windows builds. Non-elevated sessions remain usable but identify the protected registry, event-log, process-command-line, SYSTEM-temp, and user-temp evidence that could not be read. Every device and user enrollment session remains available through latest, all-session, and individual-session views.
- **Redesigned native application menu**: Reworked and synchronized the native application menu — a centralized action layer behind the menu items, synchronized menu state, and platform-consistent accelerators. Window items (Toggle Details/Info panes, Always on Top) now live under a **View** submenu, with Always on Top preserved as a checkable item that reflects and persists the window's pinned state.
- **Rust MSRV raised to 1.88 (#289)**: The minimum supported Rust toolchain moved from **1.77.2 → 1.88**, required by the `sha2` 0.11 and `serde_with`/`darling` 0.23 upgrades in this release. The sha256 hex formatting was reworked to be `sha2` 0.11-ready ahead of the crate bump, and CI's MSRV gate now validates against 1.88.

### Fixed

- **Failure detection and phase propagation**: The reducer now reads the authoritative per-app Sidecar registry (`InstallationState` / `ErrorHresult`) instead of the mid-state OMA-DM diagnostics value, so failed apps now correctly report as `Failed` with their error code (e.g. `0x80079C69`), and the session phase reflects `Failed` when any tracked app fails. Previously, a failed app could remain stuck showing `inProgress`.
- **Graph app enrichment (`referencedAppIds`)**: The frontend was silently dropping app GUIDs from Graph requests by matching against a bare GUID with an anchored regex, but real Win32 workload identifiers are decorated (`Win32App_<guid>_1`). Now GUIDs are extracted from the decorated identifier, so the request carries the full list of apps to Graph and the Applications section enriches instead of skipping.
- **Capture/replay validation (FILETIME QWORDs)**: Session captures (40+ MB on real devices) were failing to load because registry FILETIME values are ~1.34e17, above JavaScript's safe-integer limit. The wire validator now accepts any integer-valued number for display-only registry values while keeping strict safe-integer validation for structural counts. Both real captures now round-trip cleanly.
- **Import button routing**: "Import captured evidence" now routes a session JSON to the replay loader (not the bundle analyzer), so either import button works for session files.
- **Decorated GUID handling across the UI**: Timeline entries, findings, and the workload table now uniformly extract GUIDs from decorated identifiers and resolve them to app names via the shared name map, so workload identifiers like `Win32App_<guid>_1` render as "Citrix Workspace" or "Windows Autopatch Client Broker" instead of raw GUIDs across every surface.
- **Message column sizing on open (#292, closes #254)**: Opening a log almost always produced a horizontal scrollbar, because the Log Text column auto-expanded to the widest line in the file, capped only by a 1200px bound unrelated to how much room the window actually had. The measured width is now clamped to the space genuinely left over — container width minus the other visible columns and the row-marker gutter, floored at the column's own `minWidth` — so a freshly opened file fits the window. Explicit **Fit this column** (double-click) and drag-resize still widen past the viewport: once a width is user-owned, the auto-sizer leaves it alone.

### Security

- **Read-only analysis with one backed-up write action**: ESP Diagnostics performs registry queries, event/process observation, bounded file reads/tailing, archive inspection, and read-only Graph GETs (including bounded `$batch` POSTs whose subrequests are GET-only). Analysis findings and UI surfaces remain fully read-only. One explicit **opt-in exception** exists: the **Actions** section (Windows-only, local non-replayed sessions, elevation-required) offers **Force past ESP** on a failed app — it backs up the Sidecar key values, sets `InstallationState=3`, and clears `ErrorHresult` so ESP stops blocking, after which a **Try again** can proceed; a one-click **Restore** reverts the backup. The button requires explicit confirmation stating it writes to the device, does not install the app, and requires administrator access. It does not sync MDM, retry/install software, control services, import registry files, or mutate Intune. Graph uses the existing memory-only WAM token path and five delegated read scopes; authorization headers and raw response bodies are not logged.
- **ESP evidence privacy and archive limits**: Sensitive identity/NodeCache fields are classified and masked by default, installer command lines are sanitized before IPC/logging, raw hardware hashes are excluded from normal surfaces, and CAB/ZIP inputs enforce entry, size, path, type, and extraction-root limits with cleanup.
- **Close `time` and `serde_with` advisories (#290)**: Dropped the vendored `time` 0.3.36 backport and its `[patch.crates-io]` override; `time` now resolves from crates.io at **0.3.54**, closing **GHSA-r6v5-fh4h-64xc** (stack-exhaustion DoS) — which the backport did not cover — and restoring `cargo audit` visibility that the path dependency had hidden. `serde_with` moves **3.17.0 → 3.21.0**, closing **GHSA-7gcf-g7xr-8hxj** (`KeyValueMap` panic). Both patched releases required the Rust 1.88 MSRV from #289. The RFC 2822 nesting-bound regression test is retained and now guards the upstream crate instead of a local copy.

### Build & CI

- **Pin the last floating action refs (#274)**: `download-metrics.yml` was the only workflow still referencing actions by mutable tag (`actions/checkout@v7`, `actions/setup-node@v7`); every other call site in the repo is SHA-pinned with a `# vX.Y.Z` trailer, and `.github/dependabot.yml` documents the github-actions ecosystem as "proposes SHA pin updates when new versions release". It is also the least safe place to keep a floating ref rather than the most harmless: the workflow runs unattended on a `17 0 * * *` cron with `permissions: contents: write`, passes `GITHUB_TOKEN` into the collector, and pushes commits to the `download-metrics` branch — and it is covered by no required status check, so a failure surfaces silently. Both steps are now pinned to the same SHAs the rest of the repo uses. These two tags were also the sole reason Dependabot titled the recent action bumps "from 4 to 7" (it reports the lowest version present in the repo).
- **Point Dependabot's cargo ecosystem at the workspace root (#274)**: The cargo entry in `.github/dependabot.yml` was still set to `directory: "/src-tauri"`, but #240 moved the workspace lockfile to the repo root — there is no `src-tauri/Cargo.lock`. As a result Dependabot had opened no cargo pull requests since that move, so Rust dependencies never self-healed while npm-side bumps kept arriving weekly. Now set to `/`.
- **Release download-metrics collector**: Added `tools/download-metrics`, an isolated, privacy-preserving collector that snapshots public GitHub release download counts on a daily `17 0 * * *` cron and derives per-release and per-asset metrics into committed snapshot, `latest-assets`, and `summary` outputs on a dedicated `download-metrics` branch. It ships with design docs, its own pinned TypeScript toolchain and test suite, and the `download-metrics.yml` workflow.
- **Harden the metrics collector (#291, closes #263, #264)**: The collector now excludes **draft** releases from snapshots — every stable release exists as a draft with its assets already uploaded until a human publishes it, so the scheduled run could otherwise fold draft assets into snapshots, and a naive per-page filter would have truncated pagination and mass-tombstoned live assets — and it refuses to write output at, below, or containing the repository root. The nightly job's worktree moved to `${RUNNER_TEMP}`.
- **Playwright e2e suite in CI (#294, #293)**: Added an `E2E (Playwright)` job to `cmtrace-ci.yml` that runs the end-to-end suite on every PR (Node-only — the Tauri IPC shim mocks the backend and Vite serves the app), and disambiguated the ESP app-name locators that had silently regressed while nothing watched the suite. The opt-in screenshot harness stays excluded.
- **Screenshot capture harness (#251)**: Added an opt-in Playwright screenshot harness (`npm run screenshots`) and committed the README screenshots it generates.
- **Repository hygiene**: Stopped tracking Playwright test artifacts and added them to `.gitignore` (#252); removed the obsolete `main.yml` workflow (#262).

### Dependencies

- **Rust**: `tauri-plugin-dialog` 2.7.1 → 2.7.2 (#274), realigning the Rust half with the npm half bumped in #272. 2.7.2 is an Android-only fix (`MaterialAlertDialogBuilder`) with no effect on this app's targets, but the two halves are kept in lockstep by convention — and the frontend suite cannot detect plugin drift at all, since `src/test-setup.ts` mocks `@tauri-apps/plugin-dialog` wholesale. Also bumped: `sha2` 0.10.9 → 0.11.0 (#275), `serde_with` 3.17.0 → 3.21.0 (#288, #290), `uuid` 1.20.0 → 1.24.0 (#285), `plist` 1.7.4 → 1.8.0 (#277), `anyhow` 1.0.103 → 1.0.104 (#282), `chrono` 0.4.44 → 0.4.45 (#287), `thiserror` 2.0.18 → 2.0.19 (#284), `serde_json` 1.0.149 → 1.0.151 (#283), `regex` 1.12.3 → 1.13.1 (#281), `serde` 1.0.228 → 1.0.229 (#286); the vendored `time` backport was replaced by `time` 0.3.54 from crates.io (#290).
- **Frontend (production)**: `@fluentui/react-components` 9.74.3 → 9.74.4, `@fluentui/react-charts` 9.3.21 → 9.3.22, `@tanstack/react-virtual` 3.14.6 → 3.14.7, `@tauri-apps/plugin-dialog` 2.7.1 → 2.7.2 (#272). The only functional change in the group is `@tanstack/virtual-core` 3.17.4 → 3.17.5, which clamps `scrollOffset` at a lower bound of 0 and resets the deferred iOS scroll adjustment inside `scrollToOffset`/`scrollToIndex` (upstream TanStack/virtual #1229, #1233) — an upstream bugfix that lands in the log list's tail-follow and jump-to-entry paths. Later waves (#259, #280) advanced `react` / `react-dom` 19.2.7 → 19.2.8, `@fluentui/react-icons` 2.0.331 → 2.0.334, and `@tanstack/react-virtual` to 3.14.8, and `@tauri-apps/plugin-window-state` 2.4.1 was added (#260) for the restored window geometry.
- **Frontend (dev)**: `@testing-library/jest-dom` 6.9.1 → 7.0.0 and `vite` 8.1.4 → 8.1.5 (#271). jest-dom 7 promotes `@testing-library/dom` to a required peer (satisfied at 10.4.1) and raises its declared minimum Node to 22, while CI pins Node 20; the published bundle uses no Node 22-only APIs and the full suite passes, so this is a supportability note rather than a break. Later dev bumps: `@playwright/test` 1.61.1 → 1.62.0 and `@vitejs/plugin-react` 6.0.3 → 6.0.4 (#278).
- **GitHub Actions**: `actions/setup-node` 6.4.0 → 7.0.0 (#270), `actions/checkout` 7.0.0 → 7.0.1 (#268), `taiki-e/install-action` 2.83.2 → 2.84.0 (#269). Despite Dependabot's "from 4 to 7" titles, `main` was already SHA-pinned to checkout v7.0.0 everywhere except `download-metrics.yml`, so the checkout change is a patch across ten steps: v7.0.1 escapes the credentials-file path before `git config --unset` (actions/checkout #2530), which matters on the Windows signing jobs where that path contains backslashes. Neither major alters any action input — the entire `action.yml` delta from checkout v4 to v7.0.1 is `using: node20` → `node24` — and the v7.0.0 fork-PR restriction does not apply, as no workflow here triggers on `pull_request_target` or `workflow_run`. Additionally, `taiki-e/install-action` advanced to 2.85.0 (#256, #276) and `github/codeql-action/upload-sarif` was bumped (#258).

## [1.4.0] - 2026-07-13

### Added

- **Log Text column auto-fit on load**: The Log Text (message) column now expands automatically to fit its widest visible content the first time a file is opened, so long messages are readable without a manual resize. Auto-fit runs once per source (keyed by the source's open mode and path so it re-evaluates when a different file is opened), measures against an actually rendered row — so the resolved font family and size match the double-click **Fit** action exactly rather than an estimate computed from CSS variables — and only ever *grows* the column past its default/baseline width; it never shrinks it. A manual drag-resize or an explicit **Fit** is treated as a user-owned override that auto-fit will not overwrite. New `getAutoExpandedColumnWidth()` helper in `column-config.ts` with unit and view-level test coverage.
- **CCM `type="0"` Success severity (#248, closes #211)**: CCM/PSADT log lines with `type="0"` — a completed operation that OneTrace renders with a green tick — now map to a new first-class **Success** severity instead of being flattened into Info. `Severity` gains a `Success` variant end-to-end (Rust `Severity` enum, TypeScript `Severity` union) and is wired through the severity filter, row rendering, the Quick Stats cards, and the status bar, with per-theme Success palette entries added across all 8 themes. A sanitized real-world PSADT install log is bundled as a regression fixture (`tests/fixtures/ccm/psadt_install.log`) with an integration test, and `.gitattributes` pins the fixture's encoding.
- **Log error navigation (#192)**: Toolbar controls to jump straight to the previous or next error/warning entry in the log view, so you can step through problems without scrolling.
- **Teams (MSIX) client log collection (#205, #242)**: The log collector and known-sources list now cover the new Microsoft Teams (MSIX) client log locations.

### Fixed

- **CCM empty/absent type coercion (#248)**: Fixed a latent bug where a missing, empty, or unparseable CCM `type` field was coerced to `0` (`unwrap_or(0)`). Now that `type="0"` maps to **Success**, those lines would have been misclassified as successful operations; they now preserve a `None` type and correctly fall back to text-based severity detection. Known numeric types map directly (`0`→Success, `1`→Info, `2`→Warning, `3`→Error) and unknown numeric types fall back to Info.
- **Session filter restore and persistent error logging (#193, #244)**: Opening a saved session now restores the filter that was active when it was saved, and the app writes persistent error logs (via `tauri-plugin-log`) to make troubleshooting easier.
- **Tail view reset on truncation or rotation (#234, #243)**: When a tailed file is truncated or rotated, the view now resets and re-reads from the start instead of showing stale or duplicated lines.
- **Log marker key source hygiene (#250)**: Replaced a raw NUL (`0x00`) control byte embedded in the row-marker key delimiter (`markerFilePathsKey`) with the `\x00` escape sequence. The delimiter is byte-identical at runtime (still a NUL separator), but `LogListView.tsx` is now plain text, so `file`, `grep`, and `ripgrep` no longer treat the source as binary. No behavior change.

### Changed

- **Tauri 2.11 runtime (#240)**: Upgraded the app to the Tauri 2.11 stack (runtime/webview) to match the frontend, and repaired the Cargo workspace and a stale lockfile so CI, nightly, and release builds pass again.
- **TypeScript 7 (#247)**: Upgraded the frontend compiler from TypeScript 6 to the native (Go) **TypeScript 7.0.2** (GA). No source changes were required — `tsc --noEmit`, the production build (`tsc && vite build`), and the full test suite (123 tests) all pass unchanged. Type-checking is **~5.5× faster** (`tsc --noEmit` ~3.8s → ~0.7s), speeding up both CI's TypeScript Check job and local builds. The native compiler distributes as per-platform binaries via optional dependencies, so the lockfile carries `@typescript/typescript-<os>-<arch>` entries for each CI target.
- **Clippy `--all-targets` enforcement (#245)**: CI previously ran `cargo clippy -- -D warnings` without `--all-targets`, so lints in test and benchmark targets were never caught. Both the full and Lite clippy steps now pass `--all-targets`, and the two latent lints this surfaced were fixed: an `unnecessary_sort_by` in `fonts.rs` (`sort_unstable_by(|a, b| …cmp…)` → `sort_unstable_by_key`), and unused-import/unused-const errors in `tests/dns_audit_real.rs` whose `use`/`const` sat outside the file's `event-log` cfg gate (now gated with a file-level `#![cfg(feature = "event-log")]`).
- **Re-issued code-signing certificate**: Windows builds are now signed with a re-issued Azure Trusted Signing certificate. The signature is still a valid Microsoft Public Trust certificate, and macOS builds remain signed and notarized — but because the underlying signing identity was renewed, Windows SmartScreen reputation is rebuilding. Fresh installs may briefly show an "unrecognized app" / unknown-publisher prompt until reputation re-establishes over the following weeks. The installers are validly signed; choosing **More info → Run anyway** is safe.

### Documentation

- **Full vs Lite editions in README (#227, #241)**: Added an "Editions: Full vs Lite" section between Install and Features describing what each download includes — **Full** (the default build) bundles every specialized workspace and tool; **Lite** (`--no-default-features`) is the core log viewer plus the Timeline and DNS/DHCP workspaces, with a smaller binary. The workspace/feature claims are verified against `get_available_workspaces`.

### Security

- **Patch `tar` and `rkyv` advisories (#249)**: Bumped `tar` 0.4.45 → 0.4.46 (GHSA-3pv8-6f4r-ffg2, PAX header desynchronization) and `rkyv` 0.8.15 → 0.8.16 (GHSA-vfvv-c25p-m7mm, panic-safety bugs in `InlineVec`/`SerVec` clear enabling arbitrary code execution), resolving the two fixable Dependabot alerts. The remaining `glib` 0.18 unsoundness (RUSTSEC-2024-0429, `VariantStrIter`) is fixed in glib 0.20 but blocked upstream — `gtk` 0.18, pinned transitively by Tauri 2.11 on Linux, requires glib ^0.18 — so it is documented as an accepted, warn-level advisory in `src-tauri/deny.toml` and `.cargo/audit.toml` until Tauri adopts gtk-rs 0.20.
- **Ignore quick-xml RUSTSEC-2026-0194/0195 (#239)**: Two newly published quick-xml advisories (quadratic runtime on duplicate attribute names, and unbounded namespace-declaration allocation) began failing `cargo deny check advisories` on every run, turning the required "Check & Test (Rust)" gate red repo-wide and breaking the nightly build. quick-xml enters only transitively on Linux (`wayland-scanner` → `arboard` → `tauri-plugin-clipboard-manager`) and cannot be bumped without an upstream Tauri/wayland update, so it is ignored alongside the other Tauri Linux transitive advisories, matching the existing policy in that config.
- **Microsoft Security DevOps workflow**: Added a GitHub Actions workflow that runs Microsoft Security DevOps (MSDO) static analysis over the repository.

### Build & CI

- **Signed nightly build channel**: Stood up a signed nightly release channel with its own updater feed and a published "nightly builds" page. Along the way: fixed macOS DMG staging and verify-without-stapled-ticket handling, added NSIS build retries, taught the release step to find nested/nested-named nightly assets and the MSI output among release artifacts, marked and verified nightly installer metadata (running the metadata script on Windows), and corrected the nightly channel's app identity.
- **Nightly failure alerting (#236)**: A `notify-failure` job opens (or updates) a tracking issue labeled `nightly-build-failure` when a *scheduled* nightly run fails, and a `notify-recovery` job auto-closes it once a nightly fully succeeds again. Manual dispatches don't open issues.

### Dependencies

- **Rust**: `evtx` 0.11 → 0.12 (#217); added `tauri-plugin-log` for persistent error logging (#244); `tar` 0.4.45 → 0.4.46 and `rkyv` 0.8.15 → 0.8.16 (security patches, #249).
- **Frontend (production)**: `react` / `react-dom` 19.2.5 → 19.2.7, `zustand` 5.0.12 → 5.0.14, `@fluentui/react-components` 9.73.8 → 9.74.3, `@fluentui/react-charts` 9.3.18 → 9.3.21, `@fluentui/react-icons` 2.0.325 → 2.0.331, `@tanstack/react-virtual` 3.13.24 → 3.14.4, `@tauri-apps/api` 2.11.0 → 2.11.1, `@tauri-apps/plugin-dialog` 2.7.0 → 2.7.1, `@tauri-apps/plugin-fs` 2.5.0 → 2.5.1 (#209, #233).
- **Frontend (dev)**: `typescript` 6.0.3 → 7.0.2 (see **TypeScript 7** above), `vite` 8.0.9 → 8.1.3, `@tauri-apps/cli` 2.11.0 → 2.11.4, `@playwright/test` 1.59.1 → 1.61.1, `@vitejs/plugin-react` 6.0.1 → 6.0.3, `@vitest/coverage-v8` 4.1.4 → 4.1.10, `jsdom` 29.0.2 → 29.1.1, `@types/react` 19.2.14 → 19.2.17, `undici` 7.25.0 → 7.28.0 (#222, #235).
- **GitHub Actions**: `azure/trusted-signing-action` 1.2.0 → 2.0.0 (#198), `actions/checkout` 6.0.2 → 7.0.0 (#207, #223), `actions/cache` 5.0.5 → 6.1.0 (#232), `actions/attest-build-provenance` 4.1.0 → 4.1.1 (#230), `actions/download-artifact` 7.0.0 → 8.0.1 (#197), `github/codeql-action` 3.36.2 → 4.36.2 (#214), `tauri-apps/tauri-action` 0.6.2 → 1.0.0 (#228), `taiki-e/install-action` 2.75.18 → 2.82.6 (#188, #199, #215, #229).

## [1.3.2] - 2026-05-11

### Added

- **Managed update-check controls** (#187): Startup update checks are now disabled by default and can be enabled from Settings > Updates. Managed Windows deployments can force-disable all app update checks with either supported installer:
  - NSIS: `CMTrace-Open_*_x64-setup.exe /S /DisableUpdateChecks`
  - MSI: `msiexec /i CMTrace-Open_<version>_x64.msi /qn DISABLEUPDATECHECKS=1`

### Fixed

- **Secure Boot scan console flash** (#185): Secure Boot PowerShell checks now run through the hidden-process helper so the scan no longer flashes a console window.

## [1.3.1] - 2026-05-06

### Fixed

- **CCM logs with empty type/thread fields** (#184): CCM entries with `type=""` or `thread=""` now parse as structured CCM records instead of falling through to plain text. Empty values default to `0`, preserving severity classification and thread display for agent-generated logs.

## [1.3.0] - 2026-05-03

### Added

- **Unified multi-file timeline workspace** (#169): Open a folder of log files and get a unified time-sorted view. Includes swim lane visualization (per-file lanes with time-bucketed aggregation), overlap-based incident detection with sliding-window signal clustering, GUID correlation heuristics, confidence scoring, incident detail panel with signal breakdown, brush selection, solo/mute toggles, and full IPC layer with paginated queries. Criterion benchmarks for incidents and bucket aggregation. 3 integration tests.
- **DNS/DHCP cross-origin workspace** (#170): Dedicated workspace for Windows DNS Server troubleshooting. DNS debug log parser with structured query/response analysis (267 DNS record types, rcodes, opcodes). DNS audit EVTX parser with EventID-based schema dispatch (IDs 256–582). Auto-discovery scans server for DNS/DHCP log paths and detects DNS debug logging status. Domain-wide collection via PowerShell script with progress UI. Per-device analysis with query tables, rcode/qtype filtering, and device summary headers.
- **Filter toggle button** (#168): Toolbar button shows "Filter..." when inactive, "Filter (N)" with active count when filtering. Click clears the active filter. Disabled when no entries to filter.
- **"Open All" for file-type known log sources** (#168): "Open All" now handles file-type sources (e.g., `CBS.log`, `setupact.log`), not just folder-type sources. Direct file paths are existence-checked via `inspectPathKind` before loading.
- **`matchesAnyPattern` glob utility** (#168): Extracted glob matching to `src/lib/glob.ts` with 18 unit tests. Handles wildcards, prefix/suffix patterns, and multi-segment matching.
- **Search/filter result count in status bar** (#160, #172): Status bar shows "42 of 1,234 entries" when a filter or search is active. Entry position shows "Entry 5 of 42 (1,234 total)" when a row is selected during filtering. Numbers use `toLocaleString()` for comma separators and `tabular-nums` for stable column width.
- **Cross-platform CI** (#163): Restored macOS-arm64, Windows-x64, and Linux-x64 builds in the CI matrix. Linux dependency install gated to `runner.os == 'Linux'`. Updater signing disabled cross-platform via Node.js. Artifact upload restricted to distributable formats (`.msi`, `.exe`, `.dmg`, `.deb`, `.AppImage`).

### Fixed

- **CBS/DISM parser accepts all components** (#154, #165): Removed overly restrictive component allowlists from `parse_header()`. CBS previously only accepted `CBS|CSI|TI|SR|SFC|RIBS|OC|POQ|SQM|DWLD`; DISM only accepted components starting with `DISM`. Entries from other components (DPX, WCP, CMIV, etc.) fell through to plain text. Detection logic still uses allowlists for format auto-detection, but once identified, all well-formed lines parse as structured entries. 4 new unit tests, 2 corpus fixtures, 2 regression tests.
- **Event Viewer strips control characters** (#159, #166): Added `sanitize_control_chars()` utility that strips C0 control characters (U+0000–U+001F) and DEL (U+007F), preserving `\t` and `\n`. Applied at all EVTX parsing paths: file-based, live queries, and Sysmon. 8 new unit tests.
- **Filter toggle UX** (#152, #168): Re-clicking the filter button now clears the active filter instead of silently doing nothing.
- **Tail partial record duplication** (#180): Tailing no longer duplicates partial records when an incomplete trailing line is completed by a later file change.
- **Date/time filters** (#180): Date filters now accept whole-second ISO and US datetime inputs, interpret timezone-less values in the user's local timezone, validate invalid values up front, and compile filter clauses once per apply instead of reparsing per row.
- **Session restore** (#180): Restoring sessions now clears stale tabs and filters through a store action, handles partial file-load failures without losing successfully opened tabs, and restores active-tab and scroll state only for tabs that actually loaded.
- **Folder parse progress** (#180): Folder load progress counters reset cleanly for each new load, and the progress listener subscribes to the loading state instead of every progress tick to avoid unnecessary re-renders.
- **Aggregate-folder markers** (#180): Row markers now read and write by each entry's own `filePath`, so marker actions work correctly when an aggregate view contains entries from multiple files.
- **Column auto-fit** (#180): Double-clicking anywhere in a column header now auto-fits that column, and the message column participates in fit-all with the existing maximum-width cap.

### Changed

- **Parser crate extraction** (#155, #157, #158): Extracted parser, models, error_db, intune analyzers, dsregcmd analyzers, and collector types into `crates/cmtraceopen-parser` — a standalone, platform-agnostic Rust crate. Enables sharing the parser with [cmtraceopen-web](https://github.com/adamgell/cmtraceopen-web) via git submodule. Repo is now a Cargo workspace (`[workspace] members = ["src-tauri", "crates/cmtraceopen-parser"]`). `Cargo.lock` moved to workspace root. CI cargo cache keys updated accordingly. `src-tauri` re-exports the crate's public API via shim modules for backward compatibility.
- **Design system polish** (#171, #173): Full audit and polish pass against `docs/design-system/SKILL.md` rubric (95 files changed):
  - Fixed 4 token drifts between `tokens.css` and TS themes (classic-cmtrace, hotdog-stand, nord)
  - Replaced 6 emoji/unicode characters with Fluent UI icons (`FolderRegular`, `ChevronDownRegular`, `DismissRegular`, `CheckmarkRegular`)
  - Replaced 3 inline SVGs with Fluent icon components
  - Added ARIA attributes to 8 interactive elements (`aria-pressed`, `aria-label`, `role`, `tabIndex`)
  - Replaced 8 hardcoded `box-shadow` strings with `tokens.shadow8`/`shadow16`
  - Migrated 10 card shadows to strokes in macOS workspace (SKILL.md rule 4)
  - Themed entire timeline directory — 25+ hardcoded hex colors replaced with Fluent tokens, including `resolveToken()` helper for canvas 2D context
  - Sentence-cased 40+ button labels across 29 files
  - Normalized 50+ `border-radius` values to the 0/2/4/6/8/12/16 scale; pill badges use `tokens.borderRadiusCircular`
  - Normalized 50+ spacing values to the 2/4/6/8/10/12/16/20/24/32 scale
  - Added per-theme semantic tokens for merge tab colors (8-color palette), whatif overlays, and collection status indicators
  - Replaced hardcoded `#d13438` error color with `tokens.colorPaletteRedForeground1`
  - Added `@fluentui/react-icons` as a direct dependency (was transitive only)
- **Clippy cleanup** (#158): Resolved `--all-targets` warnings in test code.

### Dependencies

- `windows` 0.61 → 0.62, `windows-future` 0.2 → 0.3 (coordinated upgrade; `.get()` → `.join()` API migration in `graph_api.rs`)
- `winreg` 0.55 → 0.56
- `@fluentui/react-icons` added as direct dependency (`^2.0.321`)
- `@fluentui/react-charts` 9.3.17 → 9.3.18
- `@fluentui/react-components` 9.73.7 → 9.73.8
- `@fluentui/react-icons` 2.0.321 → 2.0.325
- `@tauri-apps/api` and `@tauri-apps/cli` 2.10.1 → 2.11.0 to align with Rust `tauri` 2.11.0
- `@tanstack/react-virtual` 3.13.23 → 3.13.24
- `actions/setup-node` 6.3.0 → 6.4.0
- `taiki-e/install-action` 2.75.10 → 2.75.18
- Dev deps: `typescript` 6.0.2 → 6.0.3, `vite` 8.0.8 → 8.0.9

## [1.2.1] - 2026-04-20

### Added

- **Context menu filter from selection** (#53): Right-clicking a log row with text selected now offers Include/Exclude filter items scoped to the selected substring (in addition to the existing full-message Include/Exclude), mirroring ProcMon's "exclude all events with this value" workflow.
- **WDAC Managed Installer examples**: New PowerShell examples under `scripts/powershell/CmtLog/examples/` for detecting, remediating, and restoring WDAC Managed Installer configurations (CIP files, SiPolicy, AppLocker MI rules, registry cleanup, CiTool integration), plus a sample `.cmtlog` output.

### Fixed

- **Hidden console windows for background spawns on Windows** (#138): Background diagnostics no longer flash visible `powershell.exe`/`cmd.exe`/`reg.exe` windows (sometimes 40+ during a collection run). A new `process_util::hidden_command` helper applies `CREATE_NO_WINDOW` to DNS/DHCP probes, `dsregcmd /status`, registry exports, `schtasks`, `nltest`, AD lookups, and the collector's `reg.exe` export. Reveal-in-Explorer launchers remain intentionally visible.
- **File association status reflects reality** (#113): The Settings → File Associations tab now queries the current `.log` handler on mount (and after associating), switching to a "currently registered" view with a re-register option when CMTrace Open is the active handler, instead of always rendering the "Associate" button.
- **Folder open skips inaccessible files** (#136): `parse_files_batch` and `open_log_folder_aggregate` no longer abort the entire load on the first per-file error (e.g. a permission-denied file); the failure is logged and the rest of the folder still opens.
- **Ctrl+L mapped to Error Lookup** (#137): Restores legacy CMTrace muscle memory — Ctrl+L opens Error Lookup, Filter moves to Ctrl+Shift+L. Ctrl+E remains an Error Lookup alias.
- **Clippy warnings blocking CI** (#140): Resolved `unnecessary_sort_by`, `collapsible_match`, and related lints to keep `cargo clippy -- -D warnings` green.

### Changed

- **CI build matrix**: Dropped macOS and Linux from the CI Tauri build matrix — the project targets Windows as its primary platform.
- **Komac v2 winget publishing**: Release workflow now uses the portable Komac binary with dynamic latest-release lookup and `GITHUB_TOKEN` env var, fixing installer resolution failures in automated winget submissions.
- **Playwright E2E scaffolding**: Added Playwright test configuration, Vite-served test harness, and a Rust IPC bridge so end-to-end tests can drive the app against the real backend.

## [1.2.0] - 2026-04-14

### Added

- **`.cmtlog` file format and parser** (#126): New structured log format extending CCM's `<![LOG[...]LOG]!>` with reserved component names (`__HEADER__`, `__SECTION__`, `__ITERATION__`) and optional extended attributes (`section`, `tag`, `whatif`, `iteration`, `color`). Fully backward-compatible with CMTrace.exe. Auto-detected by `.cmtlog` extension or content heuristics. Includes Rust parser module with section context propagation and 9 integration tests.
- **Color-coded user markers** (#126): Annotate log entries with Bug (red), Investigate (blue), or Confirmed (green) markers via right-click context menu, gutter click, or Ctrl+M. Markers persist to AppData keyed by file path hash. Includes marker gutter dots, row tinting, left border indicators, and a category context menu. Custom categories supported.
- **Section divider rendering** (#126): CmtLog section and iteration markers render as full-width colored banner rows with left-edge color bands on child entries. Auto-color palette assigns distinct colors to sections without explicit colors.
- **WhatIf rendering** (#126): Log entries with `whatif="1"` render at 60% opacity with italic text and a purple "WhatIf" badge next to the severity indicator. Filter store gains a WhatIf toggle (all/whatif-only/real-only).
- **Multi-select copy** (#126): Ctrl+Click to toggle individual lines, Shift+Click for range selection, Ctrl+A to select all visible entries, Ctrl+C to copy selected messages as plain text. Single-entry copy preserves tab-separated format.
- **PowerShell CmtLog module** (#126): `CmtLog.psm1` with `Start-CmtLog`, `Write-LogEntry`, `Write-LogSection`, `Write-LogIteration`, and `Write-LogHeader`. UTF-8 no-BOM encoding for PS 5.1 compatibility. Supports `-Section`, `-Tag`, `-WhatIfEntry`, `-Iteration`, and `-FileName` parameters.
- **DNS debug log parser** (#116): Parse Windows DNS Server debug logs (`dns.log`) with LogicalRecord framing, locale-aware timestamp parsing, and structured DNS fields (query name, type, response code, direction, protocol, source IP, flags).
- **DNS audit EVTX parser** (#116): Parse DNS Server audit event logs (`.evtx`) with EventID-based schema dispatch (IDs 256-582), zone name extraction, and DNS-specific column rendering.
- **Auto-fit column widths** (#114, original PR #108 by @gepardjaro): Double-click a column resize handle to auto-fit that column to its widest content. Click the arrow icon in the severity column header to auto-fit all visible columns at once. Message column excluded from auto-fit. Results persist to preferences.
- **PatchMyPC detection parser** (#112): Dedicated parser for PatchMyPC detection logs with structured field extraction and "Open All" family action.
- **Secure Boot Certificate workspace** (#110): Workspace for analyzing Secure Boot certificate stores with timeline, raw data, and certificate detail views.
- **Pluggable workspace registry** (#84): Workspace system refactored into a plugin-style registry for easier extensibility.
- **Quick Stats enhancements** (#111): Compact stat cards with severity filter toggles, column sorting on error code table, and time range display.
- **Multi-line CCM parser** (#111): CCM log entries that span multiple lines (e.g., stack traces, multi-line messages) are now grouped into a single entry instead of splitting each physical line.
- **`.cmtlog` OS file association**: Double-click `.cmtlog` files to open them directly in CMTrace Open. Registered in Tauri config for Windows/macOS.
- **Automated winget publishing**: Release workflow automatically submits new versions to winget-pkgs via komac on GitHub Release publish.

### Fixed

- **CCM timezone regex** (#126): Handle double-sign timezone values (e.g., `+-240`) produced by PowerShell's format string when timezone bias is negative.
- **ARM64 Windows build support**: Build scripts now detect ARM64 hosts, install ARM64 MSVC tools and LLVM/Clang, and configure VS Developer Shell with correct architecture flags.
- **PowerShell 5.1 compatibility**: All `.ps1`/`.psm1` files use ASCII-only characters (no em-dashes) and UTF-8 no-BOM encoding to avoid parse failures on Windows PowerShell 5.1.
- **Marker persistence**: Markers correctly keyed by `entry.filePath`, disabled in merged mode, dirty flag prevents redundant saves after load, created timestamps preserved across saves.
- **SectionDividerRow accessibility**: Added `id`, `role="option"`, and proper aria attributes for screen reader compatibility.
- **Ctrl+C multi-select**: Global keyboard handler defers to LogListView when the log list is focused, enabling multi-line copy.
- **Secureboot parser wiring** (#127): Fixed missing `secureboot_log` module import, counter declaration, and match arms that blocked CI.
- **Column width reset on tab switch** (#114): Column widths now reset to parser defaults when opening a new file or switching tabs, preventing stale widths from a previous format.
- **Tauri plugin version alignment**: Aligned `@tauri-apps/plugin-*` npm packages with their Rust crate counterparts to prevent version mismatch errors.
- **Auto-fit drag conflict** (#114): Fit-all button no longer triggers column drag-to-reorder on accidental drag.

### Changed

- **Dependencies**: `windows` crate 0.58 to 0.61 (API migration), `ureq` 2 to 3 (builder/header API migration), `winreg` 0.52 to 0.55, `notify` 7 to 8, `evtx` 0.8 to 0.11, `azure/trusted-signing-action` 0.5 to 1.2, `actions/checkout` 4.3 to 6.0, `actions/upload-artifact` 4.6 to 7.0, `actions/attest-build-provenance` 2.4 to 4.1, plus minor bumps to tokio, tauri plugins, vite, and other dev dependencies.

### Security

- **GitHub Actions hardening** (#87): Comprehensive security hardening for Patch My PC distribution readiness:
  - Pinned all GitHub Action versions to full commit SHAs across CI, release, and codesign workflows to prevent supply chain attacks via tag mutation.
  - Added explicit `permissions` blocks to all workflows following least-privilege principle (`contents: read`, `actions: read`).
  - Scoped `WINGET_PAT` secret to the release environment only.
  - Added `SECURITY.md` vulnerability disclosure policy.
  - Added `CODEOWNERS` for automatic PR review requests.
  - Configured Dependabot for npm, Cargo, and GitHub Actions with grouped updates.
- **Build provenance attestations**: Release and codesign workflows generate SLSA provenance attestations via `actions/attest-build-provenance` (upgraded to v4.1.0) for all release artifacts.
- **SBOM generation**: Release workflow generates CycloneDX SBOMs for the Rust dependency tree via `cargo-cyclonedx` (pinned to v0.5.9 for deterministic output).
- **Azure trusted signing**: Upgraded `azure/trusted-signing-action` from 0.5.11 to 1.2.0 for Windows code signing.
- **Cargo security audit**: CI workflow runs `cargo audit` to check for known vulnerabilities in Rust dependencies.

## [1.1.0] - 2026-04-05

### Added

- **Quick Stats panel**: New collapsible summary bar above the log viewer showing total vs. filtered line counts, severity breakdown cards, detected error code aggregates with one-click Error Lookup, and the visible log time range.
- **Settings dialog** (replaces Accessibility dialog): Full settings UI with tabs for Appearance (themes, font size), Columns (visibility, ordering), Behavior (confirm tab close), Updates (auto-update toggle), and File Associations (Windows-only). Accessible via `Ctrl+,` or Window menu.
- **Context menu**: Right-click any log row for Copy Line, Copy Message, Jump to Line, Quick Filter by severity/component, Reveal in File Manager, and Error Lookup. Uses native Tauri menu popup for OS-native feel.
- **Event Log workspace** (Windows, feature-gated): Parse `.evtx` files and query live Windows Event Log channels. Supports file-based EVTX parsing with channel grouping, severity filtering, and correlation linking. Frontend workspace with channel sidebar, severity badges, and detail pane. Live queries use Win32 Event Log API (`EvtQuery`, `EvtRender`, `EvtFormatMessage`). "This Computer" auto-loads Application, System, Security, and Setup channels in parallel with progressive UI updates. Event Viewer-style nested tree sidebar (split on `-` and `/`) with resizable drag handle. Arrow key navigation, resizable detail pane, per-channel load/refresh buttons, and loading spinner with elapsed time in the status bar.
- **AppWorkload enrichment**: Parse "Get policies" JSON payloads in the log viewer to build GUID-to-app-name mappings. InfoPane shows resolved app names when log messages contain GUIDs, structured policy metadata cards, and decoded base64 PowerShell detection scripts via a lightweight syntax-highlighted code viewer.
- **Activity view**: New "Activity" toggle in the Intune timeline tab groups events by app into collapsible cards. Each card shows worst status, event count, duration, and event type badges. Expanded rows display parsed structured fields (intent, detection, applicability, reboot, GRS expired, enforcement) as colored tags with inline GUID resolution and word-wrapped detail messages.
- **GUID Registry dialog**: New Tools menu item showing a searchable table of all GUID-to-app-name mappings from the Intune analysis, with source confidence ranking (GraphApi > ApplicationName > Name > SetUpFilePath) and click-to-copy.
- **Microsoft Graph API integration** (Windows, opt-in): Resolve Intune app GUIDs to display names via Microsoft Graph API. Authenticates silently using WAM (Web Account Manager) with the device's existing Entra ID session — no app registration required. Gated behind Settings > Graph API toggle (off by default) with consent warnings. Pre-populate cache fetches all apps, remediation scripts, platform scripts, and shell scripts in one call. GUID Registry dialog shows entries in tabbed view (All/Apps/Scripts/Remediations) with publisher and category columns. Auto-connects on startup when enabled, with status indicator in the status bar.
- **SideCarScriptDetectionManager events**: Extract PowerShell script detection lifecycle events (start, complete, exit code, process ID) as standalone PowerShellScript events in the Intune timeline.
- **Resizable InfoPane**: Drag handle between the log list and detail pane allows resizing (min 80px, max 70% viewport).
- **Jump to Line**: Context menu action to jump to a specific line number in the log.
- **Reveal in File Manager**: Context menu action to open the source file's location in Finder/Explorer.
- **Quick Filter**: Context menu action to instantly filter by the selected row's severity or component.
- **Multi-file unified timeline**: Merge entries from multiple open log files into a single time-sorted view. Two entry points: "Merge Tabs..." button in the toolbar and "Merge into Timeline" button in the folder sidebar. Color-coded left borders distinguish source files. A legend bar provides per-file toggle visibility, correlation time window, and auto-correlate controls. Cross-file timestamp correlation highlights entries from other files within a configurable time window and shows them in the InfoPane with delta timestamps.
- **Session save/restore**: Save the current workspace state (open files, scroll positions, filters, merged tabs, workspace context) to a `.cmtrace` JSON file via File > Save Session (Ctrl+Shift+S). Restore via File > Open Session or Recent Sessions submenu. Files are integrity-checked with SHA-256 hashes — warns if files have changed or are missing since the session was saved. New `compute_file_hash` Rust backend command.
- **Log diff**: Compare two open log files side-by-side or in unified inline view. Fuzzy pattern matching normalizes GUIDs, timestamps, and long numbers so "same event, different instance" lines are recognized as matches. Stats bar shows common patterns vs. lines unique to each file. "Diff Tabs..." button in the toolbar opens a config dialog for source selection.
- **Sysmon EVTX workspace** (PR #72): Full Sysmon analysis workspace for Windows `.evtx` event log files.
  - **Rust backend** (`src-tauri/src/sysmon/`): EVTX parser that reads all events (no cap) and classifies them into 23 Sysmon event types — process creation (ID 1), network connections (ID 3), file operations (IDs 11, 15, 23), registry activity (IDs 12, 13, 14), DNS queries (ID 22), image loads (ID 7), driver loads (ID 6), WMI activity (IDs 19, 20, 21), and more. Extracts structured fields (process names, hashes, parent processes, network destinations, registry keys) from XML event data. Produces dashboard aggregations: timeline bucketing with auto-scaling resolution (minute/5-minute/hourly/daily based on time span), top-N ranked lists (processes, network destinations, DNS queries, registry keys), event type distribution, and security alert classification (high-severity events like process injection, credential access, driver loads). Config extraction from event IDs 4/16 with hash algorithm inference. Pre-allocated HashMaps for 100K+ event performance. 14 backend tests covering summary generation, timeline bucketing, top-N ranking, config extraction, and security classification.
  - **Frontend** (`src/components/sysmon/`): Four-tab workspace — Dashboard (metric cards, event type donut chart, timeline histogram, security alerts, top process/network/DNS/registry lists), Events (searchable table with severity filtering and TanStack Virtual scrolling), Summary (file metadata), Config (Sysmon configuration XML viewer). Theme-aware chart colors via Fluent UI tokens. Zustand store with analysis progress events matching the Intune workspace pattern.
  - **Integration**: Registered as "sysmon" workspace with in-workspace source picker — "Open .evtx Files" button and "This Computer" button (Windows) to query the live Sysmon event log. Toolbar workspace switcher, progress listener hook, `analyze_sysmon_logs` Tauri IPC command.
- **Intune failed app context**: Expanded failed AppWorkload context export with polished output for troubleshooting failed app deployments.

### Fixed

- **Settings dialog sizing**: The Settings dialog now uses a consistent fixed-height layout so all tabs render at the same usable height instead of resizing per tab.
- **PR #82 review fixes**: Resolved merged-tab ID collisions by prefixing entry IDs with source file index. Session restore now persists recent sessions to `localStorage` on save. Correlation refresh no longer stalls when switching merged tabs. Diff view properly cleans up state on close.
- **Intune cross-file sorting** (PR #78): Unified timeline sorting across multiple Intune log files now sorts by datetime consistently, fixing out-of-order entries when merging rotated log files.
- **Code review fixes** (PR #81): Scroll sync no longer fights user interaction. Session restore validates file paths before loading. Merge entry deduplication uses stable sort. UTF-8 safety enforced in merge filename display. GUID casing normalized to lowercase for consistent lookups.
- **Rotated AppWorkload parsing**: Rotated AppWorkload files (e.g., `AppWorkload-20260401-160729.log`) now correctly parse as LogicalRecord framing instead of falling back to PhysicalLine. Changed IME filename detection from exact match to prefix match.
- **GUID extraction priority**: App GUID extraction now prefers "for app <GUID>" patterns over generic first-GUID matching, preventing user GUIDs from being used as app identifiers in StatusReport lines.
- **Tab close cleanup**: Closing the last tab now properly clears log content, filters, and UI state (#55).
- **Button types**: Added explicit `type="button"` to prevent unintended form submissions.
- **Sysmon feature gating**: Sysmon module properly gated behind `sysmon` feature flag to prevent compilation on non-Windows targets without the feature enabled. Fixed clippy warnings in sysmon module.
- **Graph API merge conflicts**: Resolved integration conflicts between Graph API GUID resolution and existing Intune pipeline code.
- **Session save silent failure**: Save Session no longer silently does nothing when no tabs are open — the save dialog always appears so workspace state and filters can still be saved.
- **Session restore with missing files**: Restore no longer bails entirely when saved files are missing — workspace state, filters, and available files are still restored.
- **Sysmon workspace not visible**: The Sysmon workspace was missing from `get_available_workspaces()` and never appeared in the workspace switcher. Added the `sysmon` feature gate.
- **Duplicate imports after merge**: Removed duplicate `use tauri::Manager` and `use graph_api::GraphAuthState` imports in `lib.rs`.

### Changed

- **Tauri plugin alignment**: Updated `@tauri-apps/plugin-dialog` and `@tauri-apps/plugin-fs` to match the Tauri v2 dependency set and eliminate plugin version mismatches.
- **Columns determined by parser**: Active columns are now derived from the detected parser format, not user toggles. Removed `hiddenColumns` from UI state.

### Security

- **CI workflow permissions**: Added explicit `contents: read` and `actions: read` permissions to CI workflow to follow least-privilege principle.

## [1.0.3] - 2026-03-31

### Added

- **IIS W3C log parser** (PR #69): Dedicated parser for IIS W3C Extended log format (`C:\inetpub\logs\LogFiles\W3SVC*`). Auto-detects from the `#Software: Microsoft Internet Information Services` header and dynamically maps fields from the `#Fields:` directive. Surfaces structured columns: Method, URI, Status, Client IP, Server IP, Time (ms), and User Agent. Derives row severity from HTTP status class (4xx → warning, 5xx → error). Added IIS Logs to Windows known sources.
- **Intune column sorting** (PR #73): Clickable column header sorting on the Download Stats table (Content, Size, Speed, DO %, Duration, Timestamp) and a sort dropdown with direction toggle on the Event Timeline (Time, Name, Type, Status, Duration). Backend pre-computes epoch timestamps for instant client-side sorting. Null values always sort last regardless of direction. Sort state resets on new analysis.
- **Lite build variant** (PR #68): Feature-gated build that keeps the core log viewer, parser stack, tailing, filtering, and error lookup while compiling out diagnostic workspaces (Intune, DSRegCmd, Deployment, Collector, macOS diagnostics) and their heavier dependencies. Built with `--no-default-features`. Frontend dynamically hides unavailable workspaces via a `get_available_workspaces` backend command. Separate `tauri.lite.conf.json` produces a "CMTrace Open Lite" branded app.

### Changed

- **Release signing** (PR #68): Windows codesign workflow now signs application binaries *before* bundling into NSIS and MSI installers, ensuring the installed EXE carries a valid signature. Previously only the outer installer packages were signed, causing ASR rules to block the extracted unsigned binary. MSI built via Master Packager Dev with integrated Azure Trusted Signing.

## [1.0.2] - 2026-03-29

### Added

- **Auto-update checking**: The app now checks for new releases on startup and displays an in-app update prompt when a newer version is available. Updates can be downloaded and installed without leaving the app. Powered by `tauri-plugin-updater` and `tauri-plugin-process`.

### Improved

- **App icon**: Replaced logo with a simplified flame icon on a transparent background for cleaner appearance across platforms.
- **Codebase quality**: Migrated 20 internal helper functions from `Result<_, String>` to typed `AppError`, consolidated all `eprintln`/`println` calls to `log::` macros, migrated 23 files from `once_cell::sync::Lazy` to `std::sync::OnceLock`, and decomposed large UI components (`getFactGroups`, `NewIntuneWorkspace`, `EvidenceBundleDialog`) into focused modules.
- **Performance**: Extracted and memoized `EventTimelineRow` component to reduce unnecessary re-renders in the Intune timeline.

### Fixed

- **Duration display bug**: Fixed incorrect duration calculation in timeline views.
- **Accessibility**: Improved color contrast and focus indicators across dark theme components.
- **Path traversal hardening**: Added validation to prevent path traversal in file handling.
- **CSS alpha values**: Fixed invalid CSS alpha channel values in several theme tokens.
- **CI configuration**: Updated `cargo-deny` config for v0.16+ and v0.17+ compatibility, added missing permissive licenses to the allow list, and suppressed unmaintained-crate advisories from Tauri transitive dependencies.

## [1.0.1] - 2026-03-28

### Fixed

- **Timestamp display offset**: Timestamps from logs written on machines in different timezones (e.g., UTC+8) now display correctly, matching the original CMTrace behavior. Previously, the app converted UTC epoch millis back to the viewer's local timezone, causing an 8-hour (or other) offset.
- **24h/12h time format refresh**: Date/time format preferences are now refreshed from the Windows registry when the app regains focus, so switching between 24-hour and AM/PM in Windows Settings takes effect without restarting the app.

## [1.0.0] - 2026-03-28

### Highlights

First stable release. Since v0.5.0, CMTrace Open has received a complete UX overhaul with eight themes, a multi-tab file browser, dynamic parser-aware columns, five new log parsers, an embedded 411-code error intelligence layer, a Software Deployment analysis workspace, a Windows Diagnostics Collection tool, multi-file open and drag-drop, an inline Ctrl+F find bar, timezone-correct timestamps across all parsers, and deeper Windows Setup and DSRegCmd analysis.

### Workspaces

- **Software Deployment workspace**: Analyze a deployment folder (MSI, PSADT, WiX/Burn logs) in one click. `analyze_deployment_folder` scans recursively, classifies each log's format and outcome, extracts exit codes, app name, version, deploy type, and timestamps, and generates per-entry error summaries with code lookups. Deployment errors appear as rich cards with an "Open in Log Viewer" button that scrolls directly to the offending line.
- **Diagnostics Collection workspace** (Windows-only): "Collect Diagnostics" in the Tools menu concurrently collects 32 log patterns, 61 registry keys, 42 event log channels, 6 file exports, and 30 command outputs across Intune, Autopilot, Networking, Security, BitLocker, Windows Update, ConfigMgr, and general categories. A preset picker (Full / Intune+Autopilot / Networking / Security / Quick) and a granular family-level tree let users scope the collection before running. Real-time progress events drive a visual overlay. A completion summary shows per-type artifact counts, total duration, and gap details; the resulting bundle folder opens directly into the log workspace with one click.
- **DSRegCmd — MDM enrollment cross-reference**: The workspace now reads scheduled tasks under `\Microsoft\Windows\EnterpriseMgmt\` and cross-references their GUIDs against `HKLM\SOFTWARE\Microsoft\Enrollments\{GUID}` (checking `EnrollmentState=1`). Devices that are genuinely enrolled but whose `dsregcmd /status` output lacks MDM URLs no longer trigger a false "enrollment missing" warning.

### Log Parsing

#### New parsers (since v0.5.0)

- **Windows DHCP Server**: Dedicated parser for `DhcpSrvLog-*.log` and `DhcpV6SrvLog-*.log`, detected via header signature. Surfaces IP Address, Host Name, and MAC Address as dedicated columns.
- **macOS Intune MDM Daemon**: Parses pipe-delimited `/Library/Logs/Microsoft/Intune/IntuneMDMDaemon*.log`. Extracts process, severity, thread, and sub-component.
- **WiX/Burn bootstrapper**: Handles `[PID:TID][ISO-timestamp]sNNN:` format logs (vc_redist, .NET runtime, etc.).
- **MSI verbose log**: Handles ~12 distinct line patterns — engine messages, action start/end, property dumps, and `MainEngineThread` return values. Embeds MSI exit code descriptions (1000–3002).
- **PSADT Legacy**: Parses `[timestamp] [section] [source] [severity] :: message` logs from PSAppDeployToolkit v4. Embeds PSADT exit codes (60001–60012).
- **Windows Registry export (.reg)**: Dedicated parser and viewer for `.reg` files exported by `regedit.exe`. Auto-detected via the `Windows Registry Editor Version 5.00` header. Supports REG_SZ, REG_DWORD, REG_QWORD, REG_BINARY, REG_EXPAND_SZ, REG_MULTI_SZ, REG_NONE, and delete markers. Hex line continuations and UTF-16LE encoded values are decoded automatically. Opens in a regedit-style two-pane viewer with a virtualized key tree (handles 22 MB+ files) and a value table showing Name, Type, and Data columns. Integrates into the tab system alongside log files. The file open dialog now includes a "Registry Files (*.reg)" filter.

#### Parser enrichment

- **Dynamic columns**: Column set is now auto-derived from the detected parser. Plain text shows only Message; CCM/IME shows Component, Date/Time, Thread, and Source; DHCP shows IP, Host, and MAC; etc. Details-mode columns can be toggled independently.
- **Severity icon column**: Colored dot (red/yellow/gray) as the leftmost column, always visible regardless of which other columns are shown.
- **Panther (Windows Setup) — four new detail columns**: `result_code`, `gle_code`, `setup_phase`, and `operation_name` extracted from `setupact.log` / `setuperr.log` message text and surfaced in the column grid and InfoPane.
- **Panther — source and thread enrichment**: `source_file` populated from `[exe.exe]` bracketed tags and `CClassName::MethodName(line):` patterns; `thread` populated from DISM `TID=` fields; `Perf`-level messages classified as Info.
- **IME subsystem enrichment**: `[Subsystem]` prefixes (Win32App, PowerShell, Flighting, etc.) extracted from IME log messages into the Source column.
- **InfoPane metadata row**: Entries with a result code, GLE code, setup phase, or operation name show a compact `Result | GLE | Phase | Op` line at the top of the detail pane.

#### Timestamp / timezone fixes

- **IME logs — 4-hour offset fixed**: IME logs write timestamps without a timezone suffix; the parser now falls back to the machine's local UTC offset instead of treating local time as UTC.
- **CCM/SCCM/Simple/ISO logs**: Embedded timezone offsets (e.g. `+240` for UTC-4) are now correctly applied when converting log-local time to UTC for display. Extreme or malformed offsets fall back safely to UTC.

### Error Intelligence

- **Inline error code highlighting**: After parsing, entries are scanned for `0x`-prefixed codes. Matching codes are underlined; selecting the entry shows the decoded description, category, and HRESULT facility breakdown in the InfoPane.
- **411-code error database**: Embedded database covers Windows/Win32 error codes, HRESULT facilities, ConfigMgr client errors (0x87D0xxxx / 0x87D1xxxx), and Windows Update agent codes (0x8024xxxx). Searchable via the Error Lookup dialog.
- **HRESULT decomposition**: WIN32 error codes are decomposed into facility + status for fallback lookup when not in the primary database.
- **Error Lookup dialog — rebuilt**: Replaced the native dialog with a Fluent UI panel that includes a search bar with live substring matching, result list, category badges, and lookup history.
- **Error code search IPC**: `search_error_codes` backend command with substring search exposed to the frontend.

### UI & Chrome

#### Themes

- **8 named themes**: Classic CMTrace, Dark, Light, Dracula, Nord, Solarized Dark, High Contrast, and Hotdog Stand — each with custom token palette and typography.
- **Toolbar theme picker**: Real-time theme switching from a dropdown in the upper-right toolbar.
- **Fluent UI token migration**: 86 hardcoded hex colors migrated to Fluent UI design tokens, enabling consistent dark-mode and theme support across all dialogs (Accessibility, Filter, Error Lookup, About, File Association).

#### Navigation & layout

- **Log file tabs**: A tab strip below the toolbar shows every open file. Switching tabs is instant (zero re-parse — entries are cached in memory). Overflow dropdown handles more than ~6 tabs. Tab count shown in the status bar.
- **Workspace dropdown**: Replaced the five standalone workspace buttons with a single compact dropdown.
- **Platform-aware workspaces**: On startup the app detects the host OS via `tauri-plugin-os` and filters the workspace list accordingly. macOS hides DSRegCmd and Deployment; Linux hides those plus diagnostics-only views. An invalid persisted workspace auto-corrects to Log Explorer.
- **Collapsible sidebar**: Chevron button or Ctrl+B collapses the sidebar to a 36 px icon strip. State persists across sessions.
- **Pause / Refresh / Streaming footer**: These controls moved from the toolbar into a dedicated sidebar footer, freeing toolbar space.

#### Columns

- **Resizable columns**: Drag any column header's right edge to resize. Minimum/maximum widths enforced. Widths persist to `localStorage`. Resize grab zone widened to 12 px with a visible grip indicator.
- **Reorderable columns**: Drag column headers left/right to reorder. Drop indicator shows the insertion point. Order persists.

#### Known Sources & menus

- **Dynamic Known Log Sources menu**: Populated at runtime from the full source catalog, grouped by Family → Group → Source. Platform-specific sources (Wi-Fi, Firewall on macOS; IME, security, deployment on Windows) are filtered per OS.
- **Wi-Fi and Firewall log sources** added for macOS.
- **PatchMyPC log sources** added for Windows.
- **Fluent UI menus**: Replaced native `<select>` elements in Open and Known Sources dropdowns with Fluent UI Menu/Dropdown for consistent styling and dark-mode support.
- **Bundle Summary** added to the Tools menu.

#### Font system

- **Font family picker**: Choose any system font in the Accessibility dialog. Selection applies to the entire app and persists. Powered by `font-kit` for cross-platform system font enumeration.
- **CSS custom property font system**: All hardcoded font strings replaced with `var(--font-family)` and centralized constants.

#### Miscellaneous UX

- **Show/Hide Details toggle**: Toolbar button hides detail-only columns while keeping severity, timestamp, and message visible.
- **App icon**: Updated to campfire logo with splash screen.
- **macOS code signing and notarization**: Release workflow signs and notarizes macOS artifacts for Gatekeeper compatibility.

### Search

- **Inline find bar** (Ctrl+F): A persistent find bar at the bottom of the log workspace replaces the old modal dialog. Features: live search-as-you-type with hit count; plain-text and regex mode with inline red error feedback for invalid patterns; match case toggle; Prev/Next navigation (F3 / Shift+F3 / Enter / Shift+Enter); Escape to close. Searches across all visible columns. Matches highlighted in all rows; current match uses selection highlight. Navigation finds the nearest match after the currently selected entry rather than always jumping to the first result. Debounced at 150 ms to prevent jank on fast typing.

### File Handling

- **Multi-file open**: The file open dialog accepts multiple files via Shift/Ctrl+click. All selected files are merged into a single aggregate view.
- **Multi-file drag-drop**: Drop multiple files at once to merge them (previously only the first was loaded).
- **CLI multi-file**: `cmtraceopen file1.log file2.log ...` opens all paths as a merged aggregate.
- **OS file association multi-file**: Opening multiple `.log` / `.lo_` files together via Explorer passes all paths to the app.
- Multi-file open is gated to the Log workspace; dropping files while in another workspace loads them without switching away.

### Performance

- **Zero-allocation severity detection**: Replaced `.to_lowercase()` with byte-level ASCII case folding — eliminates one heap allocation per log line.
- **Cached thread display**: `format_thread_display()` uses a thread-local `HashMap` — ~15 allocations per file instead of ~30 K.
- **Combined Simple parser regex**: Timestamp and thread regexes merged into a single pass.
- **Error code pre-check**: Fast `"0x"` substring scan before running the full regex on every line.
- **Timestamped format caching**: Detected sub-format reused for subsequent lines, avoiding up to 3 wasted regex attempts per line.
- **Batch folder parse**: Single IPC call parses all files in a folder via Rayon parallelism (replaces sequential per-file calls).
- **In-memory tab cache**: Parsed entries cached per file — tab switches are instant with zero re-parse.
- **Progressive folder load**: Batch size of 4 with a live progress bar and full-screen overlay keeps the UI responsive during large folder loads.
- **GUID lookup optimization**: DSRegCmd workspace precomputes a `Set`/`Map` for GUID lookups (O(1) per entry instead of O(n·m) scan).

### Fixed

- Log row scroll no longer jumps when clicking an already-visible row; suppression only activates when the click changes the selected entry.
- Tab strip overflow dropdown no longer clipped by `overflow: hidden`.
- Sidebar routing for Deployment and macOS workspaces (was falling through to DSRegCmd).
- Burn log classification: logs detected as Timestamped/Plain now re-classified as Burn when content matches.
- Burn exit code extraction: handles hex-format codes and surfaces previously-hidden unknown files.
- Deployment workspace: no longer navigates away when a folder is opened while already in the workspace.
- Auto-scroll behavior: only suppressed when a click changes selection; keyboard/programmatic navigation unaffected.
- `NeXTSTEP` payload parser: handles quoted keys, arrays-of-dicts, and nested arrays in macOS configuration profiles.
- `Invalid Date` display in the macOS diagnostics packages tab.
- macOS script classification: all `NSURLSession` task lifecycle events classified as noise; only summaries kept.
- False hex matches prevented in GUID error-code lookups.
- Clipboard read errors handled gracefully.
- Row height calculation corrected to prevent text overlap at larger font sizes.
- GUID-to-app-name deduplication: `download_stats` and `event_tracker` now share a single `GuidRegistry` source of truth, eliminating duplicate lookups and inconsistent app name resolution.
- `sort_unstable_by_key` used where clippy previously warned.

### Build & Dependencies

- **TypeScript 6.0**: Upgraded from 5.9.3 → 6.0.2; no source changes required.
- **macOS signing/notarization**: CI release workflow signs and notarizes macOS arm64 and x64 artifacts.
- **Windows build prerequisites script hardened** (`Install-CMTraceOpenBuildPrereqs.ps1`): fixes null-array crash and `vswhere.exe` not-found errors on machines without Visual Studio; `winget list` queried once and results cached in a `HashSet` (eliminates N per-package subprocess calls); tolerates "already installed" and "no applicable upgrade" winget exit codes; re-verifies and modifies the C++ workload if the initial install silently skipped components.
- `tauri-plugin-os` added for runtime platform detection.
- `font-kit` added for cross-platform system font enumeration.
- picomatch bumped 4.0.3 → 4.0.4.

## [0.6.0] - 2026-03-25

### Highlights

This prerelease added an inline Find bar (Ctrl+F) with a match count, previous and next buttons, and case-sensitive search (#31). The desktop version was aligned to `0.6.0` for MSI packaging.

Major UX overhaul and parser expansion. The log viewer now has dynamic columns derived from the detected parser, a severity icon column, resizable and reorderable columns, a collapsible sidebar, workspace dropdown, multi-file tabs, and a font family picker. Five new log parsers added. The Software Deployment workspace now analyzes folders for MSI/PSADT/Burn deployment outcomes.

### Added

- **Workspace dropdown**: Replaced 5 workspace buttons with a single dropdown selector.
- **Log file tabs**: Tab strip below the toolbar for switching between multiple open log files with overflow dropdown.
- **Dynamic columns**: Columns are now derived automatically from the detected parser — plain text shows only the message column, CCM shows component/dateTime/thread/sourceFile.
- **Severity icon column**: Colored dot (red/yellow/gray) as the leftmost column, always visible.
- **Timestamp-first layout**: Date/Time column now appears before Log Text by default.
- **Resizable columns**: Drag column header borders to resize any column, including Log Text. Widths persist.
- **Reorderable columns**: Drag column headers to reorder. Order persists.
- **Collapsible sidebar**: Chevron button or Ctrl+B to collapse/expand the sidebar. State persists.
- **Font family picker**: Choose any system font in the Accessibility dialog. Font applies to entire app and persists.
- **macOS Intune MDM Daemon parser**: Dedicated parser for pipe-delimited `/Library/Logs/Microsoft/Intune/IntuneMDMDaemon*.log` files. Extracts process, severity, thread, sub-component.
- **Windows DHCP Server parser**: Dedicated parser for `DhcpSrvLog-*.log` and `DhcpV6SrvLog-*.log` with IP Address, Host Name, and MAC Address columns.
- **WiX/Burn bootstrapper parser**: Dedicated parser for `[PID:TID][ISO-timestamp]sNNN:` format logs (vc_redist, .NET runtime, etc.).
- **MSI verbose log parser**: Handles ~12 line patterns including engine messages, action tracking, property dumps, and `MainEngineThread` return values.
- **PSADT Legacy format parser**: Parses `[timestamp] [section] [source] [severity] :: message` logs from PSAppDeployToolkit v4.
- **IME subsystem enrichment**: Extracts `[Subsystem]` prefixes (Win32App, PowerShell, Flighting, etc.) from IME log messages into the Source column.
- **Deployment workspace backend**: `analyze_deployment_folder` Rust command scans folders recursively, classifies format/outcome, extracts exit codes, generates error summaries with error code lookup.
- **PatchMyPC known sources**: Added PatchMyPC Logs Folder and PatchMyPC Install Logs to the Known Sources menu.
- **Batch file parsing**: Single IPC call parses all files in a folder via Rayon parallel processing.
- **Tab entry caching**: Parsed file entries cached in memory for instant tab switching (zero re-parse).
- **Folder load progress overlay**: Full-screen ProgressBar + Spinner during folder loading.

### Changed

- **Toolbar reorganization**: Moved Pause/Refresh/Streaming to sidebar footer, removed Highlight label, replaced native selects with Fluent UI Menu/Dropdown components, pushed Theme to far right.
- **Known Log Sources**: Menu dynamically populated from the full catalog instead of hardcoded single item.

### Performance

- **Zero-allocation severity detection**: Replaced `.to_lowercase()` with byte-level ASCII case folding — eliminates heap allocation per log line.
- **Cached thread display**: `format_thread_display()` cached with thread-local HashMap — ~15 allocations instead of ~30K per file.
- **Combined Simple parser regex**: Merged timestamp and thread regexes into single pass.
- **Error code pre-check**: Fast `"0x"` substring check before running regex on every log line.
- **Timestamped format caching**: Detected format reused for subsequent lines — avoids up to 3 wasted regex attempts per line.

### Fixed

- Dark mode fixes for Accessibility, Filter, ErrorLookup, About, and FileAssociation dialogs.
- Log row height calculation corrected to prevent overlap at larger font sizes.
- Tab strip overflow dropdown now works (was clipped by `overflow: hidden`).
- Sidebar routing for deployment and macOS workspaces (was falling through to DSRegCmd).

## [0.6.0-pre1] - 2026-03-24

- Previewed the workspace picker, dynamic columns, five new parsers, the Deployment workspace and system fonts. The 0.6.0 entry above covers these changes in detail. [Preview commits](https://github.com/adamgell/cmtraceopen/compare/v0.5.1...v0.6.0-pre1)

## [0.5.1] - 2026-03-22

- Added signing and notarization for macOS releases. Corrected the HTML entry filename so Vite could build the app. [Release commits](https://github.com/adamgell/cmtraceopen/compare/v0.5.0...v0.5.1)

## [0.5.0] - 2026-03-21

- Added macOS Diagnostics with five tabs, including installed packages, simplified Intune unified logs and configuration profiles that can be read without root access.
- Added eight themes, a toolbar theme picker, a splash screen and the campfire icon. [Release commits](https://github.com/adamgell/cmtraceopen/compare/v0.4.0...v0.5.0)

## [0.4.0] - 2026-03-16

- Expanded DSRegCmd with join diagnostics, registry evidence, endpoint connectivity tests and events from five Windows channels (#15, #16).
- Extended text sizing across workspaces and fixed the accessible color palette resetting after a restart (#11). [Release notes](https://github.com/adamgell/cmtraceopen/releases/tag/v0.4.0)

## [0.3.1] - 2026-03-14

- Added separate text sizes for the log list and details pane, menu and keyboard controls for adjusting text, and a choice of severity colors.
- Fixed a Linux build check by limiting a Windows import to Windows builds (#10). [Prerelease notes](https://github.com/adamgell/cmtraceopen/releases/tag/0.3.1)

## [0.3.0] - 2026-03-13

### Highlights

CMTrace Open 0.3.0 expands the app from a log viewer with Intune diagnostics into a broader troubleshooting tool for Windows management and identity issues. This release adds a dedicated DSRegCmd troubleshooting workspace, supports startup file handling through Windows file association flows, and prepares signed Windows release artifacts for easier distribution in managed environments.

The DSRegCmd workspace main view.

### Added

- Added a dedicated DSRegCmd troubleshooting workspace for `dsregcmd /status` analysis.
- Added live DSRegCmd capture support so local troubleshooting can collect command output directly from the app.
- Added support for loading DSRegCmd data from pasted text, standalone text captures, and evidence bundles.
- Added bundle-aware DSRegCmd source resolution so the app can recognize valid bundle roots, `evidence` folders, and `command-output` folders.
- Added registry-backed Windows Hello for Business evidence loading using PolicyManager exports and Windows policy hives.
- Added support for Microsoft policy hive correlation under PassportForWork locations such as `HKLM\SOFTWARE\Microsoft\Policies\PassportForWork` and `HKCU\SOFTWARE\Microsoft\Policies\PassportForWork`.
- Added richer DSRegCmd diagnostics including join posture interpretation, failure phase detection, capture confidence, PRT state, MDM signal evaluation, certificate checks, and NGC/Windows Hello context.
- Added a DSRegCmd troubleshooting guide in [DSREGCMD_TROUBLESHOOTING.md](DSREGCMD_TROUBLESHOOTING.md) with walkthroughs and screenshots for the new workspace.
- Added Windows runtime file association handling for `.log` and `.lo_` files.
- Added a standalone prompt flow that can offer to associate log files with CMTrace Open.
- Added startup file-path handoff so the app can consume an associated file path once on launch and route it through the normal open flow.
- Added signed Windows release packaging coverage in the release workflow for x64 and arm64 artifacts.

### Improved

- Improved support for UTF-16 registry export files so `reg.exe export` artifacts can be parsed reliably.
- Improved the startup experience for associated log-file opens by routing them through the same frontend source-loading flow used for other file opens.

### Documentation

- Added end-user documentation for the DSRegCmd troubleshooting workspace.
- Expanded the project’s troubleshooting story beyond log parsing to include device-identity and Windows Hello investigations.

### Notes For Upgraders

- Existing log-viewing and Intune analysis workflows remain intact.
- Windows users opening `.log` or `.lo_` files through Explorer can now route those files directly into CMTrace Open after association is enabled.
- DSRegCmd troubleshooting is most effective when using live capture or a complete evidence bundle that includes registry artifacts.

## [0.2.0] - 2026-03-12

- The [initial beta](https://github.com/adamgell/cmtraceopen/tree/v0.2.0) detected CCM, simple and plain-text logs and supported live tailing, search, filtering, highlighting and error lookup.
- Intune Management Extension analysis showed an event timeline, a summary dashboard and download statistics.
- Signed Windows executables and MSI installers were available for x64 and ARM64.
