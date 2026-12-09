// cmtraceopen-parser
//
// Pure-Rust log-format parsing, error-code database, and entry models.
// Consumed natively by src-tauri (desktop) and, later, by the
// cmtraceopen-web WASM build and the api-server crate.
//
// Invariant: this crate compiles to both native and wasm32-unknown-unknown.
// No Tauri, no tokio, no notify, no evtx, no windows/winreg, no rayon, no filesystem I/O.

pub mod collector;
/// Evidence-backed diagnosis models and rules for normalized Windows events.
pub mod diagnosis;
pub mod dsregcmd;
pub mod error_db;
pub mod event_payload;
pub mod event_query;
pub mod eventmap;
pub mod intune;
pub mod models;
pub mod parser;
pub mod provider;
pub mod sccm;
pub mod timestamp;
pub mod unified_timeline;
pub mod wim;
pub(crate) mod wire;
