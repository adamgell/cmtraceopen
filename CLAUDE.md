# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

CMTrace Open is an open-source log viewer and Windows troubleshooting tool built with **Tauri v2 + React + TypeScript + Rust**. It replaces Microsoft's CMTrace.exe with modern features including Intune diagnostics, DSRegCmd analysis, and real-time log tailing.

## Build & Development Commands

```bash
# Install dependencies (run once after clone)
npm ci

# Development - full Tauri app with hot reload
npm run app:dev

# Development - frontend only (Vite dev server on :1420)
npm run frontend:dev

# Production builds
npm run app:build:release       # Full release with bundler (MSI, DMG, etc.)
npm run app:build:debug         # Debug build (incremental)
npm run app:build:exe-only      # Executable only, no bundler

# Frontend only
npm run frontend:build          # tsc + vite build
```

### Rust Commands (run from `src-tauri/`)

```bash
cargo check                     # Type check
cargo test                      # Run all tests
cargo clippy -- -D warnings     # Lint (CI enforces zero warnings)
cargo bench                     # Criterion benchmarks (intune_pipeline)
```

### TypeScript Check

```bash
npx tsc --noEmit
```

### CI Checks (what PR gates enforce)

Six required status checks — the `Protect` ruleset over `main`:

1. **Check & Test (Rust)** — `cargo check`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, then the same with `--no-default-features` for the Lite edition, then the parser crate's tests and clippy, then `cargo deny check` and `python3 .github/scripts/audit-cargo-lockfile.py`.
2. **TypeScript Check** — `npx tsc --noEmit`, `npm run test`, `TZ=UTC npm run test -- src/lib/date-time-format.test.ts`, `TZ=Europe/London npm run test -- src/lib/date-time-format.test.ts`, CI bundle-output and release-script contract tests via `node --test`, and `npm audit --audit-level=high` (the audit is advisory).
3. **E2E (Playwright)** — `npm run test:e2e`.
4. **Build** — macOS-arm64, Windows-x64 and Linux-x64, three separate required contexts.

Three more jobs run on every PR but are not required to merge:

- **Source Quality** — `cargo fmt --all -- --check`, changed-range whitespace, and `cargo check --locked -p cmtraceopen-parser --target wasm32-unknown-unknown`. The wasm check is a purity constraint rather than a formality: the parser crate must stay wasm32-compatible.
- **Rust MSRV (1.89)** — on Ubuntu and Windows. Desktop/plugin changes must build on Rust 1.89; `cmtraceopen-parser` changes must retain its separate Rust 1.88 floor. CI checks the workspace on 1.89 and the parser alone on 1.88; neither may rely solely on the pinned toolchain.
- **ESP Diagnostics (Windows)** — the Windows-only diagnostics suite.

Build the Lite edition locally with `npm run app:build:lite` (`--no-default-features`).

## Architecture

### Two-Process Model (Tauri v2)

- **Frontend** (`src/`): React 19 + TypeScript, Fluent UI components, Zustand stores, TanStack Virtual for scrolling
- **Backend** (`src-tauri/src/`): Rust, exposes IPC commands via `tauri::generate_handler!` in `lib.rs`

Communication is through Tauri's `invoke()` (frontend→backend) and `emit()` (backend→frontend events, e.g., tail updates).

### Backend Module Map (`src-tauri/src/`)

| Module | Purpose |
|--------|---------|
| `commands/` | Tauri IPC command handlers — the API surface between frontend and backend |
| `parser/` | Native file-reading and binary-format shim; re-exports the pure parser crate's text parsing API |
| `intune/` | IME diagnostics pipeline: event tracking, timeline, download stats, EVTX parsing |
| `dsregcmd/` | Device registration analysis: output parsing, diagnostic rules, registry hives |
| `error_db` (re-export) | Parser crate's embedded error code database (700+ Windows/SCCM/Intune/MSI codes) |
| `models` (re-export) | Parser crate's shared types: `LogEntry`, `ParseResult`, `FilterCriteria` |
| `state/` | `AppState` (Mutex-wrapped) — tracks open files, tail sessions |
| `watcher/` | File watching and real-time tailing via `notify` crate |
| `sysmon/` | Sysmon event log analysis: EVTX parsing, event models |
| `event_log/` | Event Viewer: bounded channel queries, live tail, capture, archive, export |
| `sccm/` | Client and server diagnostics, plus the private bundle store |
| `secureboot/` | Secure Boot certificate detect/remediate scripts and the elevated runner |
| `esp/` | Autopilot ESP/Bootstrapping analysis: process, registry, bundle, system facts |
| `collector/` | Evidence collection: artifact staging and bundle assembly |
| `timeline/` | Cross-source incident correlation and timeline building |
| `elevation/` | Restart-as-administrator: one-time restore tickets, validated requests |
| `jamf/` | Jamf Connect and macOS MDM policy log analysis |
| `macos_diag/` | macOS diagnostics via native tools (`pkgutil`, `profiles`, `system_profiler`, `mdatp`) |
| `graph_api.rs`, `graph_api/` | Microsoft Graph integration — opt-in, Windows-only WAM token path and Graph client/model helpers |
| `constants.rs` | Default evidence bundle entry point directories |
| `error.rs` | Typed application errors and source-operation context for IPC |
| `ipc_bridge.rs` | Debug-only IPC bridge |
| `process_util.rs` | Child-process helpers that suppress console windows on Windows |
| `single_instance.rs` | Desktop second-launch argument handoff to the running window |
| `menu.rs` | Native application menu |

Network use also includes the updater and active DsRegCmd diagnostics:
`dsregcmd/connectivity.rs` sends HTTPS HEAD requests to four Microsoft endpoints.

The Parser Architecture section below describes the pure implementation in
`crates/cmtraceopen-parser/`, re-exported by the native `src-tauri/src/parser/` shim.
The pure crate's policy excludes OS I/O, registry, WMI, network, and Tauri APIs.
`cargo check -p cmtraceopen-parser --target wasm32-unknown-unknown` checks target
compatibility; it does not by itself prove compliance with that policy.

### Frontend Module Map (`src/`)

| Module | Purpose |
|--------|---------|
| `components/log-view/` | Main log list with virtual scrolling, row rendering, info pane |
| `components/layout/` | AppShell, toolbar, sidebar, status bar |
| `components/dialogs/` | Modal dialogs (find, filter, error lookup) |
| `workspaces/` | The analysis surfaces, one directory each (see `workspaces/registry.ts`): `log`, `intune`, `new-intune`, `event-log`, `sccm`, `esp-diagnostics`, `dsregcmd`, `sysmon`, `secureboot`, `timeline`, `deployment`, `dns-dhcp`, `macos-jamf`, `macos-diag`, plus the shared `registry`/`types` helpers |
| `components/panels/` | Quick-stats panel and its subviews |
| `components/registry-view/` | Registry key tree, value table, viewer |
| `components/timeline/` | Swim-lane canvas, ruler, brush overlay, incident panels |
| `components/common/` | Shared sidebar primitives |
| `stores/` | 6 Zustand stores: `log`, `filter`, `marker`, `registry`, `timeline`, `ui` |
| `hooks/` | Custom hooks for drag-drop, menus, file association |
| `types/` | TypeScript type definitions |

### Parser Architecture

The parser system in `crates/cmtraceopen-parser/src/parser/` uses a `ResolvedParser` that bundles:
- `ParserKind` — format variant (CCM, Simple, ReportingEvents, etc.)
- `ParserImplementation` — actual parsing logic
- `ParseQuality` — Structured / SemiStructured / Unstructured
- `RecordFraming` — PhysicalLine vs LogicalRecord (multi-line)
- `ParserSpecialization` — optional (e.g., IME for Intune logs)

Format detection (`detect.rs`) samples the first lines of a file to auto-select the parser.

### Key Patterns

- **IPC commands** are defined in `commands/*.rs` and registered in `lib.rs` via `invoke_handler`
- **State** is shared across commands via Tauri's `manage()` with `AppState` (Mutex<HashMap>)
- **Encoding fallback**: UTF-8 → Windows-1252 (via `encoding_rs`)
- **Parallelism**: Rayon for batch log line processing, Tokio for async file I/O
- **Windows-specific code** is gated with `#[cfg(target_os = "windows")]` and the `windows`/`winreg` crates
- **Windows-only workspaces** (Sysmon, parts of Intune) need platform gating in Rust commands and conditional handling in frontend tests

## Testing

- **Parser regression tests**: `crates/cmtraceopen-parser/tests/` — fixture-backed parser tests
- **Native integration tests**: `src-tauri/tests/` — application and platform integration coverage
- **Frontend tests**: `npm test` — vitest suites under `src/` (`test:watch`, `test:coverage`)
- **End-to-end**: `npm run test:e2e` — Playwright specs in `e2e/` (`test:e2e:ui`, `test:e2e:debug`). CI runs this as its own job
- **Benchmarks**: `src-tauri/benches/intune_pipeline.rs` — Criterion benchmarks for the Intune pipeline (10K records)
- Run a single test: `cargo test test_name` from `src-tauri/`
- Run benchmarks: `cargo bench` from `src-tauri/`

## Prerequisites

- Node.js 18+ (v20 LTS recommended)
- Rust 1.89+ (MSVC toolchain on Windows)
- Windows: Visual Studio Build Tools with C++ workload + Windows SDK + WebView2 Runtime
- Automated Windows setup: `powershell -ExecutionPolicy Bypass -File .\scripts\Install-CMTraceOpenBuildPrereqs.ps1`

## Agent Directives: Mechanical Overrides

### Pre-Work

1. **Step 0 Rule**: Before ANY structural refactor on a file >300 LOC, first remove all dead props, unused exports, unused imports, and debug logs. Commit this cleanup separately before starting the real work.
2. **Phased Execution**: Never attempt multi-file refactors in a single response. Break work into explicit phases. Complete Phase 1, run verification, and wait for explicit approval before Phase 2. Each phase must touch no more than 5 files. Exception: in an issue lane Adam has approved, the per-slice gates in `.claude/skills/cmtraceopen/references/execution-charter.md` are the phases. Verify each one and continue without waiting; stop only for that charter's hard stops.

### Code Quality

3. **Senior Dev Override**: If architecture is flawed, state is duplicated, or patterns are inconsistent — propose and implement structural fixes. Ask: "What would a senior, experienced, perfectionist dev reject in code review?" Fix all of it.
4. **Forced Verification**: You are FORBIDDEN from reporting a task as complete until you have run `npx tsc --noEmit` (and `npx eslint . --quiet` if configured) and fixed ALL resulting errors.

### Context Management

5. **Sub-Agent Swarming**: For tasks touching >5 independent files, launch parallel sub-agents (5–8 files per agent). Sequential processing of large tasks guarantees context decay.
6. **Context Decay Awareness**: After 10+ messages in a conversation, re-read any file before editing it. Do not trust memory of file contents — auto-compaction may have silently destroyed that context.
7. **File Read Budget**: Each file read is capped at 2,000 lines. For files over 500 LOC, use offset and limit parameters to read in sequential chunks. Never assume you have seen a complete file from a single read.
8. **Tool Result Blindness**: Tool results over 50,000 characters are silently truncated. If any search or command returns suspiciously few results, re-run with narrower scope. State when you suspect truncation occurred.

### Edit Safety

9. **Edit Integrity**: Before EVERY file edit, re-read the file. After editing, read it again to confirm the change applied correctly. Never batch more than 3 edits to the same file without a verification read.
10. **No Semantic Search**: When renaming or changing any function/type/variable, search separately for: direct calls, type-level references, string literals containing the name, dynamic imports/require() calls, re-exports/barrel file entries, and test files/mocks.
