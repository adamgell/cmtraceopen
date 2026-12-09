# Contributing to CMTrace Open

Thanks for your interest in contributing. This guide covers development setup, build commands, project architecture, and coding conventions.

## Prerequisites

- [Node.js](https://nodejs.org/) v18+ (v20 LTS recommended)
- [Rust](https://www.rust-lang.org/tools/install) 1.89+ (MSVC toolchain on Windows)
- [Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/)

### Windows-specific

- Visual Studio Build Tools with C++ workload
- Windows 10/11 SDK
- WebView2 Runtime (included in Windows 11, install separately on Windows 10)

Automated setup:

```bash
powershell -ExecutionPolicy Bypass -File .\scripts\Install-CMTraceOpenBuildPrereqs.ps1
```

## Build and Development

```bash
# Install dependencies (run once after clone)
npm ci

# Development — full Tauri app with hot reload
npm run app:dev

# Development — frontend only (Vite dev server on :1420)
npm run frontend:dev

# Production builds
npm run app:build:release       # Full release with bundler (MSI, DMG, etc.)
npm run app:build:debug         # Debug build (incremental)
npm run app:build:exe-only      # Executable only, no bundler

# Frontend only
npm run frontend:build          # tsc + vite build
```

On Linux x86_64, the npm build commands prepare Tauri's AppRun launcher before
AppImage bundling and signing. The first AppImage build downloads a pinned,
SHA-256-verified launcher; later builds repair the cached launcher's permissions.
If `bundle.useLocalToolsDir` is enabled, preparation uses Cargo metadata's target
directory and its `.tauri` cache, matching the bundler.
Debian/RPM-only and executable-only builds do not access that launcher or its cache:

```bash
npm run app:build:release -- --bundles deb
npm run tauri -- bundle --bundles rpm
npm run tauri -- build --config src-tauri/tauri.lite.conf.json --bundles deb -- --no-default-features
```

The wrapper preserves CLI arguments and config precedence. It adds the AppImage
profile before user config overrides; an explicit user `beforeBundleCommand`
therefore replaces the preparation hook. Config-only `bundle.targets` overrides
also select which bundles need preparation. Flags after `--` belong to Cargo;
`app:build:lite` already includes that delimiter, so use the generic command above
to select its bundle formats.

Direct `npx tauri` or `cargo tauri` calls bypass the npm wrapper. To prepare an
AppImage through those entry points, explicitly opt into
`--config src-tauri/tauri.appimage.conf.json`. Use the npm commands for automatic
format selection; a raw invocation with that profile always prepares AppRun on
Linux x86_64. Launcher permissions do not establish Linux library compatibility.

The Linux application packaging jobs use Ubuntu 22.04 with current Jammy
packages. Their compiled caches include the OS baseline. An opt-in workflow
context makes the npm wrapper inspect the completed AppImage before returning
success to the pinned Tauri action, including its release uploader. Inspection
reads the archive and ELF metadata without running the AppImage: root-owned
0755 launchers, the pinned launcher hash, every nested ELF's strong GLIBC imports
through 2.35, and versioned dependency resolution against bundled libraries and
official Jammy providers. Missing tools, incomplete inspection and cancellation
fail the Linux build. Signing happens before this read-only inspection.
The workflows install hash-pinned pure-Python inspection libraries from
`scripts/appimage-abi-requirements.txt` into an isolated environment; auditwheel
is used only for static dependency reading, never repair or artifact execution.
Conflicting providers in the launcher's `LD_LIBRARY_PATH` and ELF search paths
are rejected conservatively because auditwheel's search precedence differs from
glibc's. Symlink aliases to the same provider are accepted.

The `provenance/appimage-abi.json` CI artifact records the source/build commits,
runner image, package origins, lockfile hashes, resolved bundling-tool hashes and
artifact hash. Some Tauri tools come from mutable upstream URLs; recording their
hashes does not make those inputs reproducible. Static inspection does not prove
FUSE mounting, WebKit rendering or log workflows. Those require separate runtime
validation of the same artifact on Ubuntu 22.04 and newer systems.

### Rust Commands

Run from `src-tauri/`:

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

### CI Checks

Six required status checks, on the `Protect` ruleset over `main`:

1. **Check & Test (Rust)** — `cargo check`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, then the same with `--no-default-features` for the Lite edition, then the parser crate's tests and clippy, then `cargo deny check` and `python3 .github/scripts/audit-cargo-lockfile.py`.
2. **TypeScript Check** — the `frontend` job, which is more than its name: `npm ci`, `npx tsc --noEmit`, `npm run test` (the vitest suite), `TZ=UTC npm run test -- src/lib/date-time-format.test.ts`, `TZ=Europe/London npm run test -- src/lib/date-time-format.test.ts`, the bundle-output contract tests under `scripts/` and release-script contract tests under `.github/scripts/` via `node --test`, and `npm audit --audit-level=high` (the audit is advisory).
3. **E2E (Playwright)** — `npm run test:e2e`.
4. **Build** — macOS-arm64, Windows-x64 and Linux-x64, three separate required contexts.

Three more jobs run on every PR but are not required to merge:

- **Source Quality** — `cargo fmt --all -- --check`, changed-range whitespace, and `cargo check --locked -p cmtraceopen-parser --target wasm32-unknown-unknown`. The wasm check is a purity constraint: the parser crate must stay wasm32-compatible.
- **Rust MSRV (1.89)** — on Ubuntu and Windows. Desktop/plugin changes must build on Rust 1.89; `cmtraceopen-parser` changes must retain its separate Rust 1.88 floor. CI checks the workspace on 1.89 and the parser alone on 1.88; neither may rely solely on the pinned toolchain.
- **ESP Diagnostics (Windows)** — installer file-association cleanup, parser tests and Clippy, native and Graph ESP diagnostics, and the full application's all-features build, tests, manifest verification and Clippy on Windows.

Native `cargo check` and `cargo test` on Linux or macOS skip `#[cfg(target_os = "windows")]` code, tests included. Contributors on those hosts need the Windows CI jobs or a separate Windows run to verify that code; contributors developing on Windows can compile and test it locally. State which checks actually ran in the pull request. Two compile errors in one pull request reached CI from a non-Windows workstation that way — one an unqualified path, one a missing import for a Windows-gated test — which is what #763 records.

## Before you push

Run this focused local checklist from the repository root before pushing. It covers formatting, the default Rust configuration, parser tests and the frontend; it does not replace the remaining CI checks listed above, including Lite, audits, E2E and platform builds:

```bash
cargo fmt --all -- --check                                  # Source Quality, the formatting half
(cd src-tauri && cargo check && cargo test)                 # default Rust configuration
(cd src-tauri && cargo clippy --all-targets -- -D warnings)
cargo test -p cmtraceopen-parser                            # the parser crate's own suite
npx tsc --noEmit                                            # TypeScript Check
npm run test                                                # the vitest suite
```

`cargo fmt --all -- --check` is the one most easily missed. A hand-wrapped expression that compiles and passes every test it touches still fails `Source Quality`, and the fix is a single `cargo fmt --all`.

## Changelog

Every user-visible change gets an entry in `CHANGELOG.md` under `## [Unreleased]`, added in the
pull request that makes the change. The section documents fixes as well as features, including
internal ones — the updater-manifest job and the supply-chain bump are both in it — so the test
is whether a reader of the changelog would otherwise not know it happened.

Keep entries to what changed and why it mattered; the diff is the record of how.

## MCP Servers (optional)

The repo ships an `.mcp.json` with two dev/debug MCP servers that MCP-aware clients (Claude Code, Cursor, VS Code with Copilot) pick up automatically:

| Server | Purpose | Prerequisites |
|--------|---------|---------------|
| `chrome-devtools` | Inspect DOM, console, and network on `http://localhost:1420` | Chrome Stable installed locally; Node ≥ 20.19 |
| `playwright` | Scripted headless browser for UI repros and smoke checks | Triggers a ~150 MB Chromium download on first run; pre-run `npx playwright install chromium` to avoid the wait |

Both browser servers drive real Chrome over CDP — they can debug the **Vite dev server** (`npm run frontend:dev`) but cannot attach to the running Tauri app (which uses WebView2 on Windows and WKWebView on macOS). Use them for pure-frontend UI debugging.

Opting out: delete `.mcp.json` locally (do not commit), or disable individual servers in your client's MCP settings.

## Architecture

### Two-Process Model (Tauri v2)

- **Frontend** (`src/`): React 19 + TypeScript, Fluent UI components, Zustand stores, TanStack Virtual for scrolling
- **Backend** (`src-tauri/src/`): Rust, IPC commands via `tauri::generate_handler!` in `lib.rs`

Communication uses Tauri's `invoke()` (frontend to backend) and `emit()` (backend to frontend events, e.g., tail updates).

### Backend Modules (`src-tauri/src/`)

| Module | Purpose |
|--------|---------|
| `commands/` | Tauri IPC command handlers — the API surface |
| `parser/` | Log format auto-detection and parsing (CCM, simple, CBS, DISM, Panther, plain text) |
| `intune/` | IME diagnostics pipeline: event tracking, timeline, download stats, EVTX parsing |
| `dsregcmd/` | Device registration analysis: output parsing, diagnostic rules, registry hives |
| `error_db/` | Embedded error code database (700+ Windows/SCCM/Intune/MSI codes) |
| `models/` | Shared types: `LogEntry`, `ParseResult`, `FilterCriteria` |
| `state/` | `AppState` (Mutex-wrapped) — tracks open files, tail sessions |
| `watcher/` | File watching and real-time tailing via `notify` crate |
| `menu.rs` | Native application menu |

### Frontend Modules (`src/`)

| Module | Purpose |
|--------|---------|
| `components/log-view/` | Main log list with virtual scrolling, row rendering, info pane |
| `components/layout/` | AppShell, toolbar, sidebar, status bar |
| `components/dialogs/` | Modal dialogs (find, filter, error lookup) |
| `components/intune/` | Intune analysis workspace |
| `components/dsregcmd/` | DSRegCmd troubleshooting workspace |
| `stores/` | Zustand stores: log, filter, intune, dsregcmd, ui |
| `hooks/` | Custom hooks for drag-drop, menus, file association |
| `types/` | TypeScript type definitions |

### Parser Architecture

The parser system in `src-tauri/src/parser/` uses a `ResolvedParser` that bundles:

- `ParserKind` — format variant (CCM, Simple, ReportingEvents, etc.)
- `ParserImplementation` — actual parsing logic
- `ParseQuality` — Structured / SemiStructured / Unstructured
- `RecordFraming` — PhysicalLine vs LogicalRecord (multi-line)
- `ParserSpecialization` — optional (e.g., IME for Intune logs)

Format detection (`detect.rs`) samples the first lines of a file to auto-select the parser.

### Key Patterns

- **IPC commands** are defined in `commands/*.rs` and registered in `lib.rs` via `invoke_handler`
- **State** is shared across commands via Tauri's `manage()` with `AppState` (Mutex<HashMap>)
- **Encoding fallback**: UTF-8 then Windows-1252 (via `encoding_rs`)
- **Parallelism**: Rayon for batch log line processing, Tokio for async file I/O
- **Windows-specific code** is gated with `#[cfg(target_os = "windows")]`

## Testing

- **Unit/integration tests**: `src-tauri/tests/` with synthetic fixtures
- **Benchmarks**: `src-tauri/benches/intune_pipeline.rs` (Criterion, 10K records)

```bash
# Run all tests
cd src-tauri && cargo test

# Run a single test
cd src-tauri && cargo test test_name

# Run benchmarks
cd src-tauri && cargo bench
```

## Project Links

- [Changelog](CHANGELOG.md)
- [Wiki](https://github.com/adamgell/CMTraceOpen/wiki)
- [DSRegCmd Workspace Guide](https://github.com/adamgell/CMTraceOpen/wiki/DSRegCmd-Workspace)
- [Disclaimer](DISCLAIMER.md)
