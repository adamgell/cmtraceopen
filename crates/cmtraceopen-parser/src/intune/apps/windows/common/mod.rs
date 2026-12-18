//! Primitives shared by the Intune Windows workload analyzers.
//!
//! Each analyzer owns its own state machine, because a platform script, a
//! remediation pair, and a Win32 installer reach terminal states for different
//! reasons. What they legitimately share is lower-level machinery -- privacy
//! masking, for now -- and that lives here so there is a single owner.

mod redaction;

pub(crate) use redaction::{
    append_caseless_char, caseless_key, find_ignore_case, fold_with_offsets,
    redact_text_with_field_spans, redact_text_with_spans, split_leading_token,
    starts_redacted_field, wrapped_credential_value, FoldedChar, MAX_REDACTION_INPUT_BYTES,
    REMOVED_OVERSIZE,
};
pub use redaction::{redact_field_value, redact_text, sid_occurrences};
