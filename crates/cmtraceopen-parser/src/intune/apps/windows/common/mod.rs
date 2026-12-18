//! Primitives shared by the Intune Windows workload analyzers.
//!
//! Each analyzer owns its own state machine, because a platform script, a
//! remediation pair, and a Win32 installer reach terminal states for different
//! reasons. What they legitimately share is lower-level machinery -- privacy
//! masking, for now -- and that lives here so there is a single owner.

mod redaction;

pub(crate) use redaction::{
    blank_redaction_tokens, caseless_equal, caseless_key, find_ignore_case, fold_with_offsets,
    is_redaction_token, project_xml_fields, redact_text_parts, redact_xml_text, FoldedChar,
};
pub use redaction::{
    decode_entity_value, redact_field_value, redact_split_xml_security_fields, redact_text,
    sid_occurrences, split_leading_token, starts_event_status_assignment, MAX_REDACTION_TEXT_BYTES,
    REDACTION_OVERSIZE_MARKER,
};
