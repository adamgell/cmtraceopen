//! Direct Company Portal application logs on macOS.
//!
//! # Source contract
//!
//! The synthetic fixtures model `~/Library/Logs/CompanyPortal/CompanyPortal.log`
//! and rotated siblings `CompanyPortal-<n>.log` and `CompanyPortal.log.<n>`.
//! They use the grammar in [`crate::parser::intune_macos`]. The filenames and
//! grammar remain experimental pending observed product evidence.
//!
//! ```text
//! YYYY-MM-DD HH:MM:SS:mmm | Process | S | ThreadID | Component | Message
//! ```
//!
//! This experimental parser distinguishes Company Portal candidates from
//! other Intune logs using the structural process field. The synthetic fixtures
//! provide no product-version validation.
//!
//! # Detection rules
//!
//! * A path under `~/Library/Logs/CompanyPortal` is a **hint only**.
//! * A candidate needs a well-formed record head and a process field matching
//!   [`COMPANY_PORTAL_PROCESS_TOKENS`]. An `IntuneMdmAgent` log mentioning
//!   Company Portal in free message text is classified as
//!   [`PortalSourceKind::IntuneMacosOtherProcessLog`].
//! * Apple unified-log ndjson exports and saved diagnostic-report summaries are
//!   recognized and rejected as their own source kinds.
//!
//! # Framing
//!
//! Records are logical, not physical: a line that is not a record start is a
//! continuation and attaches to the preceding record. A line that *looks* like a
//! record start (leading `YYYY-MM-DD HH:MM`) but does not satisfy the full
//! grammar becomes its own malformed record, and continuation text appearing
//! before any record head becomes an unframed record. Nothing is dropped: every
//! physical line is either inside a record or counted as blank, and the coverage
//! layer accounts for all of them.
//!
//! # Severity
//!
//! Severity comes from the structural severity field only. Message text is never
//! sniffed for severity. Records without a structural severity field default to
//! [`Severity::Info`](crate::models::log_entry::Severity::Info) and are reported
//! through coverage instead.

mod classify;
mod detect;
mod grammar;
mod models;
mod parse;
mod redaction;
mod rotation;

pub use classify::*;
pub use detect::*;
pub use grammar::*;
pub use models::*;
pub use parse::*;
pub use redaction::*;
pub use rotation::*;
