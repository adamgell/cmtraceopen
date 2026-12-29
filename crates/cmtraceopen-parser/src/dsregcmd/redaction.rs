//! The dsregcmd export projection (issue #556).
//!
//! `dsregcmd /status` is dense with the identifiers the Intune lanes mask:
//! the tenant id, the tenant and on-premises domains, the device id, the
//! device certificate thumbprint, the signed-in user's principal name and the
//! user's SID. This module is where that lane classifies them and produces the
//! form callers may publish.
//!
//! # Where the boundary is
//!
//! ADR-004 revision 1, Ruling 1: the contract binds at the crate/library export
//! boundary, and the published analysis value reaching callers is projected.
//! [`analyze_text`](super::analyze_text) and
//! [`analyze_text_with_evidence`](super::analyze_text_with_evidence) therefore
//! apply [`redacted_analysis`] before returning, and the unprojected analysis
//! stays crate-internal (`dsregcmd::analyze_text_preserving_local_values`), so
//! a consumer of this crate has no unprojected value in hand to copy to a
//! clipboard or a file, and a workspace that finds itself holding one has found
//! a defect here rather than something to fix at the clipboard call site.
//!
//! # What is shared and what is local
//!
//! Ruling 5: the masking *grammar* is shared and the *projection* is
//! workload-local. Masking runs through
//! [`redact_text`](crate::intune::apps::windows::common::redaction::redact_text)
//! for text and
//! [`redact_field_value`](crate::intune::apps::windows::common::redaction::redact_field_value)
//! for a value that is sensitive only because of the field it sits in; this
//! module owns only the classification — which of this lane's fields carry
//! identity. It writes no rule and mints no token of its own.
//!
//! # How the classification is expressed
//!
//! Ruling 7: every function on the projection path constructs its result with a
//! full struct literal, at every depth. There is no `clone()`-then-mutate and
//! no struct-update syntax anywhere in this file, so a field added to any model
//! on this path is a compile error here, in the change that adds it, rather
//! than a field that ships raw.
//!
//! # Two classes of field, and the free-text gap
//!
//! A string field is either an *identity field* — masked whole, from its
//! meaning — or *text*, masked for anything the shared grammar recognizes and
//! then scrubbed of every literal this projection classified as identity. The
//! second pass is what closes the gap a shaped rule cannot: `DeviceId` and
//! `Thumbprint` have no shape and no label once they are a struct field, and
//! the tenant id also appears inside `Endpoint URI` and the PRT authority URL
//! where nothing labels it.
//!
//! # Equality scope
//!
//! Masking here preserves equality within one analysis: equal values produce
//! equal tokens, and a value masked as a typed field and mentioned in narrative
//! text reaches the same token, so an export still shows that two records name
//! one tenant, one device, one user. Identity values are canonicalized (trimmed
//! and folded, Unicode-aware) before a token is minted, so two spellings of one
//! identity cannot reach two tokens.
//!
//! One case escapes that, and it belongs to the shared grammar rather than to
//! this lane: the grammar's own principal-name rule hashes the spelling it sees
//! (`stable_token("upn", &caps[0])`), so a narrative mention spelled in a
//! different case than the classified field keeps the grammar's token. Masking
//! runs after the grammar deliberately — the shaped rules must see the original
//! text — and changing that derivation would change every lane's tokens, so it
//! is the grammar owner's call rather than something to fork here.
//!
//! Two spellings are one identity when the shared caseless comparison says so:
//! equal after lowercasing, or after uppercasing (which is what bridges `Σ` and
//! Greek's final `ς`), or one side writes out the other's case mapping (`İ`
//! against `i` plus U+0307). What that deliberately does not reach is a pair
//! whose case mapping changes length (`ß` against `SS`, the `ﬀ`-style
//! ligatures), or a difference that is normalization rather than case (`é`
//! against `e` plus U+0301). Those need a folding or normalization table, which
//! this crate does not depend on; the limit is pinned by a test rather than
//! left to be assumed.
//!
//! Ruling 2 requires the derivation to be keyed per analysis and Ruling 4
//! forbids a scope the caller did not supply; neither is implemented for any
//! lane yet, and this lane adopts the one shared derivation rather than minting
//! a fifth (Ruling 5). A lane that forked the derivation would keep the unkeyed
//! one, and the fix would not reach it.

use std::cell::OnceCell;
use std::collections::BTreeMap;

use aho_corasick::{AhoCorasick, BuildError};
use jiff::Timestamp;

use crate::intune::apps::windows::common::{
    address_field_ranges, append_caseless_char, caseless_key, redact_field_value, redact_text,
    redact_text_with_field_spans, starts_redacted_field, starts_wrapped_upn,
    wrapped_credential_value, RedactedText, MAX_REDACTION_TEXT_BYTES, REDACTION_OVERSIZE_MARKER,
};
use crate::intune::apps::windows::ime::models::{
    EventLogAnalysis, EventLogChannelSummary, EventLogCorrelationLink, EventLogEntry,
    EventLogLiveQueryChannelResult, EventLogLiveQueryMetadata, IntuneTimestampBounds,
};

use super::models::{
    DsregcmdActiveEvidence, DsregcmdAnalysisResult, DsregcmdBundleEvidence,
    DsregcmdConnectivityResult, DsregcmdDerived, DsregcmdDeviceDetails, DsregcmdDiagnosticFields,
    DsregcmdDiagnosticInsight, DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdFacts,
    DsregcmdJoinState, DsregcmdManagementDetails, DsregcmdOsVersionEvidence,
    DsregcmdPolicyEvidenceValue, DsregcmdPostJoinDiagnostics, DsregcmdPreJoinTests,
    DsregcmdProxyEvidence, DsregcmdRegistrationState, DsregcmdScheduledTaskEvidence,
    DsregcmdScpQueryResult, DsregcmdServiceEndpoints, DsregcmdSsoState, DsregcmdTenantDetails,
    DsregcmdUserState, DsregcmdWhfbPolicyEvidence,
};

/// The field vocabulary this lane masks with. The shared grammar already emits
/// `tenant`, `upn` and `host` for values it recognizes from shape, so an
/// identity field that carries one of those keeps the token a narrative mention
/// of the same value would get.
const KIND_TENANT: &str = "tenant";
const KIND_DEVICE: &str = "device";
const KIND_THUMBPRINT: &str = "thumbprint";
const KIND_UPN: &str = "upn";
const KIND_HOST: &str = "host";
const KIND_RESTRICTED: &str = "restricted";

/// Minimum length for unbounded matching and for classifying a display name.
///
/// A tenant display name can be a short ordinary word, and a value that short
/// cannot be told apart from prose once it sits unlabelled in a sentence.
/// Scrubbing it would mangle readable evidence without protecting anything the
/// typed field does not already cover.
///
const MIN_UNBOUNDED_LITERAL_BYTES: usize = 6;

/// Shortest typed identifier admitted to the generic scrub. Four- and five-byte
/// identities require token boundaries. Shorter values can be masked in explicit fields.
const MIN_SCRUBBED_IDENTIFIER_BYTES: usize = 4;

#[derive(Clone, Copy)]
enum HostAlias {
    None,
    Unique,
    Ambiguous,
}

#[derive(Clone)]
struct ClassifiedLiteral {
    kind: &'static str,
    canonical: String,
    token: String,
    protect_address: bool,
    requires_boundary: bool,
    derived_host: bool,
    host_alias: HostAlias,
}

// Charge every overlapping hit before looking up its folded key.
const MAX_MATCH_BYTES_PER_GAP: usize = 4 * 1024 * 1024;

// Drop one wrap after '@' in both lookup keys, retaining original source offsets.
fn literal_chars(value: &str, unfold: bool) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut chars = value.char_indices().peekable();
    std::iter::from_fn(move || {
        let current = chars.next()?;
        if !unfold || current.1 != '@' {
            return Some(current);
        }
        if let Some((_, newline)) = chars.next_if(|&(_, c)| matches!(c, '\r' | '\n')) {
            if newline == '\r' {
                chars.next_if(|&(_, c)| c == '\n');
            }
            while chars.next_if(|&(_, c)| matches!(c, ' ' | '\t')).is_some() {}
        }
        Some(current)
    })
}

fn on_token_boundary(
    haystack: &str,
    start: usize,
    end: usize,
    before: Option<char>,
    after: Option<char>,
) -> bool {
    fn continues_identifier(mut neighbors: impl Iterator<Item = char>) -> bool {
        // A dot joins adjacent identifier components but can also end a sentence.
        let adjacent = match neighbors.next() {
            Some('.') => neighbors.next(),
            character => character,
        };
        adjacent
            .is_some_and(|character| character.is_alphanumeric() || matches!(character, '-' | '_'))
    }

    !continues_identifier(haystack[..start].chars().rev().chain(before))
        && !continues_identifier(haystack[end..].chars().chain(after))
}

/// Every identity value this lane classified, paired with the token that
/// replaces it.
///
/// Built from the unprojected analysis and then applied to it, so a literal is
/// known before any free-text field is scrubbed. The table is the single source
/// of tokens: a typed field asks it for the token of the identity it holds rather
/// than minting a second one, and membership is decided by the shared
/// caseless comparison, so the table can never hold two entries that the
/// scrubber would treat as one identity — including spellings that differ by
/// case in a way only one of the two folds bridges (`Σ` against final `ς`) or
/// that write a case mapping out (`İ` against `i` plus U+0307).
#[derive(Default)]
struct IdentityLiterals {
    // The matcher picks the longest span at the leftmost position independently of key order.
    values: BTreeMap<String, ClassifiedLiteral>,
    matcher: OnceCell<Result<AhoCorasick, BuildError>>,
    // A nested text projection can discover a conflict before the bundle is returned.
    mask_conflict: std::cell::Cell<bool>,
    restricted: std::collections::BTreeSet<String>,
}

// Pattern IDs identify folded keys in the same automaton for all three projections.
enum LiteralPass<'a> {
    Addresses,
    Sections(&'a [usize]),
    Original(&'a [std::ops::Range<usize>], &'a mut BTreeMap<usize, isize>),
    Gap(&'a mut BTreeMap<usize, isize>),
    Scrub,
}

impl IdentityLiterals {
    /// Classify an identifier using its original trimmed length. Canonical case
    /// mapping can expand a spelling past the boundary threshold.
    fn push_identifier(&mut self, value: &str, kind: &'static str) {
        let literal = unquote_address(value.trim());
        if literal.len() < MIN_SCRUBBED_IDENTIFIER_BYTES {
            return;
        }
        self.insert(literal, kind, literal.len() < MIN_UNBOUNDED_LITERAL_BYTES);
        if kind != KIND_HOST {
            return;
        }
        let Some((short, _)) = literal.split_once('.') else {
            return;
        };
        let short = short.trim();
        if short.len() < MIN_SCRUBBED_IDENTIFIER_BYTES {
            return;
        }
        // A direct observation changes the boundary rule but cannot resolve an ambiguous alias.
        let token = self.token_for(literal).expect("registered host").to_owned();
        let canonical = canonical_identity(short);
        self.values
            .entry(caseless_key(&canonical))
            .and_modify(|entry| {
                if entry.kind != KIND_HOST {
                    return;
                }
                match entry.host_alias {
                    HostAlias::None => {
                        entry.token.clone_from(&token);
                        entry.host_alias = HostAlias::Unique;
                    }
                    HostAlias::Unique if entry.token != token => {
                        entry.token = identity_token(&entry.canonical, KIND_HOST);
                        entry.host_alias = HostAlias::Ambiguous;
                    }
                    _ => {}
                }
            })
            .or_insert(ClassifiedLiteral {
                kind,
                canonical,
                token,
                protect_address: false,
                requires_boundary: true,
                derived_host: true,
                host_alias: HostAlias::Unique,
            });
    }

    // Facts keep only the final value, but earlier identities can still occur in prose.
    fn collect_status_identities(&mut self, capture: &str) {
        for (key, range) in super::parser::status_identity_ranges(capture) {
            let value = &capture[range];
            let kind = status_identity_kind(&key);
            if key == "tenantname" {
                self.push_display_name(value, kind);
            } else {
                self.push_identifier(value, kind);
            }
            if matches!(key.as_str(), "tenantid" | "deviceid") {
                let inner = super::parser::id_token(value);
                if inner != value {
                    self.push_identifier(inner, kind);
                }
            }
        }
    }

    /// Classify a display name, which may be a short ordinary word.
    fn push_display_name(&mut self, value: &str, kind: &'static str) {
        let literal = value.trim();
        if literal.len() < MIN_UNBOUNDED_LITERAL_BYTES {
            return;
        }
        self.insert(literal, kind, false);
    }

    /// Preserve the first token and the more conservative rule for equal spellings.
    fn insert(&mut self, literal: &str, kind: &'static str, requires_boundary: bool) {
        self.matcher.take();
        let canonical = canonical_identity(literal);
        let entry = self
            .values
            .entry(caseless_key(&canonical))
            .and_modify(|entry| {
                // A direct observation supersedes a boundary used only for an alias.
                entry.requires_boundary =
                    requires_boundary || (!entry.derived_host && entry.requires_boundary);
                entry.derived_host = false;
            })
            .or_insert_with(|| {
                // A repeated credential must not expose a value-derived fingerprint.
                let token = if kind == KIND_RESTRICTED {
                    "[redacted]".to_owned()
                } else {
                    redact_field_value(kind, &redact_text(&canonical))
                };
                // A case-equivalent source spelling may fall outside the ASCII UPN grammar.
                let protect_address = !canonical.contains(char::is_whitespace)
                    && canonical.split_once('@').is_some_and(|(local, domain)| {
                        !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                    });
                ClassifiedLiteral {
                    kind,
                    canonical,
                    token,
                    protect_address,
                    requires_boundary,
                    derived_host: false,
                    host_alias: HostAlias::None,
                }
            });
        // Match the full braced spelling before a shorter literal can claim the opening brace.
        if let Some(guid) = super::extended::unbraced_guid(&entry.canonical) {
            let alias = caseless_key(&format!("{{{guid}}}"));
            let classified = entry.clone();
            self.values.insert(alias, classified);
        }
    }

    /// The token this identity already reached, when it is one of the classified
    /// ones. Caseless-equal spellings are one identity, so they all reach the
    /// token the table minted for the first of them.
    fn classified(&self, value: &str) -> Option<&ClassifiedLiteral> {
        self.values.get(&caseless_key(&canonical_identity(value)))
    }

    fn token_for(&self, value: &str) -> Option<&str> {
        self.classified(value).map(|entry| entry.token.as_str())
    }

    /// Replace every occurrence of a classified literal, whatever its case.
    ///
    /// Runs on source gaps after the shared grammar in each free-text pipeline:
    /// generated spans are copied by the projection. The shaped
    /// rules must see the original text, or scrubbing a tenant domain on its
    /// own would break the mail-address match on a principal name that contains
    /// it and leak the local part.
    fn scrub(&self, value: &str) -> String {
        self.scrub_matching(value, LiteralPass::Scrub, |start, end| {
            on_token_boundary(value, start, end, None, None)
        })
    }

    fn scrub_projection(&self, original: &str, masked: RedactedText) -> String {
        let mut counts = BTreeMap::new();
        if !self.restricted.is_empty() && original.len() <= MAX_REDACTION_TEXT_BYTES {
            let masks = masked.original_masks(original).unwrap_or_default();
            let pass = LiteralPass::Original(&masks, &mut counts);
            let result = self.matching_literals(original, pass, |start, end| {
                on_token_boundary(original, start, end, None, None)
            });
            if result.is_err() {
                self.mask_conflict.set(true);
                return "[redacted]".to_owned();
            }
        }
        let output = masked.map_source_gaps(|source, before, after| {
            self.scrub_matching(source, LiteralPass::Gap(&mut counts), |start, end| {
                on_token_boundary(source, start, end, before, after)
            })
        });
        if counts.values().any(|&count| count != 0) {
            self.mask_conflict.set(true);
        }
        output
    }

    // A row or section cannot account for a repeat that crosses its boundary.
    fn check_sections(&self, text: &str, ends: impl Iterator<Item = usize>) -> Result<(), String> {
        if !self.restricted.iter().any(|key| key.contains('\n'))
            && !text.contains("@\n")
            && !text.contains("@\r")
        {
            return Ok(());
        }
        if text.len() > MAX_REDACTION_TEXT_BYTES {
            return Err("Cannot verify masking across oversized sections.".into());
        }
        let cuts: Vec<_> = ends.filter(|&end| end < text.len()).collect();
        if !cuts.is_empty() {
            self.matching_literals(text, LiteralPass::Sections(&cuts), |start, end| {
                on_token_boundary(text, start, end, None, None)
            })
            .map_err(|_| "Masked export withheld because masking rules disagree.")?;
        }
        Ok(())
    }

    fn matching_literals(
        &self,
        value: &str,
        mut pass: LiteralPass<'_>,
        at_boundary: impl Fn(usize, usize) -> bool,
    ) -> Result<BTreeMap<usize, (usize, &str)>, &'static str> {
        if self.values.is_empty() {
            return Ok(BTreeMap::new());
        }

        // Reuse one search automaton across all source gaps in this projection.
        // A long repeated prefix must not restart a search at every source byte.
        let Ok(matcher) = self
            .matcher
            .get_or_init(|| AhoCorasick::new(self.values.keys()))
        else {
            return Err("[redacted]");
        };

        // A key can expand a source character. Accept only matches whose
        // endpoints coincide with the start and end of whole source characters.
        let mut key = String::with_capacity(value.len());
        let mut spans = Vec::new();
        let unfold = !matches!(pass, LiteralPass::Gap(_) | LiteralPass::Scrub);
        for (start, ch) in literal_chars(value, unfold) {
            let key_start = key.len() + usize::from(!key.is_empty());
            append_caseless_char(&mut key, ch);
            spans.push((key_start..key.len(), start..start + ch.len_utf8()));
        }

        // A longer match may be ineligible at its boundary, and raw token
        // spellings cannot shield identifiers. Filter before breaking ties.
        let mut matches = BTreeMap::new();
        let mut remaining = MAX_MATCH_BYTES_PER_GAP;
        for hit in matcher.find_overlapping_iter(&key) {
            let Some(next) = remaining.checked_sub(hit.end() - hit.start()) else {
                return Err(REDACTION_OVERSIZE_MARKER);
            };
            remaining = next;
            let pattern = &key[hit.range()];
            let literal = &self.values[pattern];
            if literal.canonical == literal.token
                || (matches!(pass, LiteralPass::Addresses) && !literal.protect_address)
                || (matches!(pass, LiteralPass::Original(..)) && !self.restricted.contains(pattern))
            {
                continue;
            }
            let Ok(first) = spans.binary_search_by_key(&hit.start(), |(range, _)| range.start)
            else {
                continue;
            };
            let Ok(last) = spans.binary_search_by_key(&hit.end(), |(range, _)| range.end) else {
                continue;
            };
            let start = spans[first].1.start;
            let end = spans[last].1.end;
            if literal.requires_boundary && !at_boundary(start, end) {
                continue;
            }
            let id = hit.pattern().as_usize();
            match &mut pass {
                LiteralPass::Sections(cuts) => {
                    let next = cuts.partition_point(|&cut| cut <= start);
                    if cuts.get(next).is_some_and(|&cut| cut < end) {
                        return Err("[redacted]");
                    }
                    continue;
                }
                LiteralPass::Original(masks, counts) => {
                    let next = masks.partition_point(|range| range.end <= start);
                    if !masks
                        .get(next)
                        .is_some_and(|range| range.start <= start && end <= range.end)
                    {
                        *counts.entry(id).or_default() += 1;
                    }
                    continue;
                }
                LiteralPass::Gap(counts) if self.restricted.contains(pattern) => {
                    *counts.entry(id).or_default() -= 1;
                }
                _ => {}
            }
            let best = matches
                .entry(start)
                .or_insert((end, literal.token.as_str()));
            if end > best.0 {
                *best = (end, &literal.token);
            }
        }
        Ok(matches)
    }

    // A shaped UPN match can hide just the suffix of a classified address.
    // Protect the whole address as one generated span before that pass.
    fn with_addresses(
        &self,
        value: &str,
        mut fields: Vec<(std::ops::Range<usize>, String)>,
    ) -> Vec<(std::ops::Range<usize>, String)> {
        if !value.contains('@') {
            return fields;
        }
        let refuse = || {
            self.mask_conflict.set(true);
            vec![(0..value.len(), "[redacted]".to_owned())]
        };
        let matches = self.matching_literals(value, LiteralPass::Addresses, |start, end| {
            on_token_boundary(value, start, end, None, None)
        });
        let Ok(mut matches) = matches else {
            return vec![(0..value.len(), REDACTION_OVERSIZE_MARKER.to_owned())];
        };
        // An incomplete typed local part needs either a whole classified
        // address or the shared wrapped-UPN rule to cover its continuation.
        if fields.iter().any(|(range, _)| {
            value[range.clone()].ends_with('@')
                && value[range.end..].starts_with(['\r', '\n'])
                && !matches.contains_key(&range.start)
        }) {
            return refuse();
        }
        if matches.is_empty() {
            return fields;
        }

        // Keep the entire known address if a second known address is a
        // suffix. Crossing boundaries still fail the overlap check below.
        let mut outer_end = 0;
        matches.retain(|_, (end, _)| {
            if *end <= outer_end {
                return false;
            }
            outer_end = *end;
            true
        });

        // Scan each shared rule once, against unmodified source. If an address
        // consumes a label or only part of a protected value, do not return a
        // partially masked bundle. A single unquoted MSI value can be covered
        // in full without crossing a delimiter or swallowing another field.
        for (label, field, property) in address_field_ranges(value) {
            let Some((&start, (end, _))) = matches.range_mut(..field.end).next_back() else {
                continue;
            };
            if *end <= label {
                continue;
            }
            let raw = &value[field.clone()];
            let content = unquote_address(raw.trim());
            if raw
                .find(content)
                .is_some_and(|offset| start == field.start + offset)
                && *end == start + content.len()
            {
                continue;
            }
            if property
                && start == field.start
                && *end < field.end
                && !value[*end..field.end].contains([';', ',', ']', '}', '@', '"', '\''])
            {
                *end = field.end;
            } else {
                return refuse();
            }
        }

        let mut covered = 0;
        for (start, (mut end, token)) in matches {
            if start < covered || !address_boundary(value, start, end) {
                return refuse();
            }
            covered = end;
            if let Some(offset) = value[start..end].find(['\r', '\n']) {
                // Keep the physical break. A new address or assignment owns the next row.
                let wrap = start + offset;
                let domain = value[wrap..end].trim_start();
                let domain_start = end - domain.len();
                let line = value[domain_start..]
                    .split(['\r', '\n'])
                    .next()
                    .unwrap_or_default();
                let word = line.split([' ', '\t', ';', ',']).next().unwrap_or_default();
                if word.contains(['@', '=', ':'])
                    || line[word.len()..].trim_start().starts_with(['=', ':'])
                    || starts_redacted_field(line)
                {
                    return refuse();
                }
                fields.push((domain_start..end, String::new()));
                end = wrap;
            }
            fields.push((start..end, token.to_owned()));
        }
        // Keep typed spans on ties. The shared grammar requires disjoint ranges.
        fields.sort_by_key(|(range, _)| (range.start, std::cmp::Reverse(range.end)));
        fields.dedup_by(|(next, _), (previous, _)| {
            if next.start >= previous.end {
                return false;
            }
            previous.end = previous.end.max(next.end);
            true
        });
        fields
    }

    fn scrub_matching(
        &self,
        value: &str,
        pass: LiteralPass<'_>,
        at_boundary: impl Fn(usize, usize) -> bool,
    ) -> String {
        let matches = match self.matching_literals(value, pass, at_boundary) {
            Ok(matches) => matches,
            Err(marker) => return marker.to_owned(),
        };
        let mut scrubbed = String::with_capacity(value.len());
        let mut cursor = 0;
        let mut masked_end = 0;
        for (start, (end, token)) in matches {
            if start >= cursor {
                if start > masked_end {
                    scrubbed.push_str(&value[masked_end..start]);
                }
                scrubbed.push_str(token);
                cursor = end;
            }
            // A displaced hit can cover more source without displacing the next token.
            masked_end = masked_end.max(end);
        }
        scrubbed.push_str(&value[masked_end..]);
        scrubbed
    }
}

fn address_boundary(value: &str, start: usize, end: usize) -> bool {
    let before = value[..start].trim_end_matches('\'');
    let after = &value[end..];
    // A diagnostic filename suffix can start with an underscore. A further
    // domain label or a longer local part would expose a fragment.
    !before.ends_with(|ch: char| ch.is_alphanumeric() || ".!#$%&*+-/?^_\x60{|}~@".contains(ch))
        && !after.starts_with(|ch: char| ch.is_alphanumeric() || matches!(ch, '-' | '@'))
        && !after
            .strip_prefix('.')
            .is_some_and(|rest| rest.starts_with(char::is_alphanumeric))
}

fn unquote_address(value: &str) -> &str {
    let Some(quote @ ('"' | '\'')) = value.chars().next() else {
        return value;
    };
    value[1..]
        .strip_suffix(quote)
        .filter(|inner| inner.contains('@'))
        .unwrap_or(value)
}

/// The canonical form every classification keys on and mints from: trimmed and
/// case-folded.
///
/// Every identifier this lane masks is case-insensitive *as an identity*: a
/// tenant id and a device id are GUIDs, a certificate thumbprint is hex, a
/// tenant, on-premises and computer name is a DNS or NetBIOS name, a SID is
/// case-insensitive by definition, and a user principal name is matched
/// case-insensitively by Entra. None of them is case-significant, so folding
/// cannot conflate two distinct identities, and it is what keeps one identity
/// from reaching two tokens when two fields or a line of prose spell it
/// differently.
///
/// The fold is Unicode-aware (`to_lowercase`, not `to_ascii_lowercase`), because
/// a non-ASCII letter has to fold the same way here as it does in the scrub.
fn canonical_identity(value: &str) -> String {
    let value = unquote_address(value.trim());
    let value = quoted_guid(value).map_or(value, |(_, guid)| guid);
    super::extended::enrollment_guid_key(value).unwrap_or_else(|| value.to_lowercase())
}

/// The token an identity value reaches, wherever it is projected.
///
/// The value is canonicalized first, so a typed field and a narrative mention of
/// one identity reach one token. A canonical value the shared grammar recognizes
/// by shape keeps the grammar's token, which is already case-independent where
/// the grammar intends it to be (the SID rule hashes the uppercase form); a
/// value with no distinctive shape is minted through the shared minter.
fn identity_token(value: &str, kind: &str) -> String {
    let canonical = canonical_identity(value);
    // Whole grammar tokens are already masked. A partial match still leaves
    // source text, so mask the complete shaped value as one typed identity.
    redact_field_value(kind, &redact_text(&canonical))
}

/// Match the SCP collector's keyword syntax, including superseded values.
fn scp_tenant_keyword(keyword: &str) -> Option<(&str, &str)> {
    let (label, value) = keyword.trim().split_once(':')?;
    let value = value.trim();
    let tenant =
        label.eq_ignore_ascii_case("azureADName") || label.eq_ignore_ascii_case("azureADId");
    (tenant && !value.is_empty()).then_some((label, value))
}

/// The projection: the classification above, applied to a whole analysis.
struct Projection {
    literals: IdentityLiterals,
}

impl Projection {
    fn masked_enrollment_keys(&self, result: &DsregcmdAnalysisResult) -> Vec<String> {
        let registry = result
            .enrollment_evidence
            .iter()
            .flat_map(|evidence| &evidence.enrollments)
            .filter_map(|entry| entry.guid.as_deref());
        let tasks = result
            .scheduled_task_evidence
            .iter()
            .flat_map(|evidence| &evidence.enterprise_mgmt_guids)
            .map(String::as_str);
        let keys: std::collections::HashSet<_> = registry
            .chain(tasks)
            .filter_map(super::extended::enrollment_guid_key)
            .collect();
        // Inspect all keys before inserting aliases so the matcher is built only once here.
        let mut masked = Vec::new();
        for key in keys {
            let braced = format!("{{{key}}}");
            if self.text(&key) != key || self.text(&braced) != braced {
                masked.push(key);
            }
        }
        masked
    }

    fn classify_enrollment_keys(&mut self, result: &DsregcmdAnalysisResult) {
        for key in self.masked_enrollment_keys(result) {
            self.literals.push_identifier(&key, "sensitive");
        }
    }

    fn scheduled_tasks(
        &self,
        result: &DsregcmdAnalysisResult,
    ) -> (Option<DsregcmdScheduledTaskEvidence>, Vec<Vec<usize>>) {
        use super::extended::enrollment_guid_key;
        use std::collections::HashMap;

        let mut masked = result.masked_task_matches.clone();
        let Some(tasks) = result
            .scheduled_task_evidence
            .clone()
            .and_then(DsregcmdScheduledTaskEvidence::validated)
        else {
            return (None, masked);
        };
        if tasks.enterprise_mgmt_guids.is_empty() {
            return (Some(tasks), masked);
        }

        // Keep the original key for matching whenever projection masks any part of it.
        let mut slots = HashMap::new();
        let mut visible = Vec::new();
        for guid in tasks.enterprise_mgmt_guids {
            let Some(key) = enrollment_guid_key(&guid) else {
                continue;
            };
            if self.literals.token_for(&key).is_none() {
                visible.push(guid);
            } else {
                slots.insert(key, masked.len());
                masked.push(Vec::new());
            }
        }
        if let Some(registry) = &result.enrollment_evidence {
            for (index, entry) in registry.enrollments.iter().enumerate() {
                let Some(key) = entry.guid.as_deref().and_then(enrollment_guid_key) else {
                    continue;
                };
                if let Some(&slot) = slots.get(&key) {
                    masked[slot].push(index);
                }
            }
        }
        let evidence = (!visible.is_empty()).then_some(DsregcmdScheduledTaskEvidence {
            enterprise_mgmt_guids: visible,
        });
        (evidence, masked)
    }

    /// Protect whole classified addresses, then scrub remaining source gaps.
    fn text(&self, value: &str) -> String {
        let masked = redact_text_with_field_spans(value, None, |text| {
            self.literals.with_addresses(text, Vec::new())
        });
        self.literals.scrub_projection(value, masked)
    }

    fn event_message(&self, value: &str) -> String {
        let resolve = |field: &str, raw: &str| {
            let quoted = quoted_guid(raw);
            let guid = quoted
                .map(|(_, guid)| guid)
                .or_else(|| super::extended::unbraced_guid(raw))?;
            let key = field
                .trim_end_matches(|ch: char| {
                    ch.is_whitespace() || matches!(ch, '\'' | '"' | ':' | '=')
                })
                .to_ascii_lowercase();
            let entry = self.literals.classified(guid)?;
            if !matches!(key.as_str(), "deviceid" | "tenantid")
                || entry.kind != status_identity_kind(&key)
            {
                return None;
            }
            Some(match quoted {
                Some((quote, _)) => format!("{quote}{}{quote}", entry.token),
                None => entry.token.clone(),
            })
        };
        let masked = redact_text_with_field_spans(value, Some(&resolve), |text| {
            self.literals.with_addresses(text, Vec::new())
        });
        self.literals.scrub_projection(value, masked)
    }

    fn text_opt(&self, value: &Option<String>) -> Option<String> {
        value.as_deref().map(|value| self.text(value))
    }

    fn texts(&self, values: &[String]) -> Vec<String> {
        values.iter().map(|value| self.text(value)).collect()
    }

    /// An identity field: masked whole, because the field's meaning is what
    /// makes the value an identifier rather than anything in the value.
    ///
    /// The table is asked first. It decided this identity's token when the
    /// classification was collected, and the narrative scrub will use that same
    /// token, so minting a second one here would be the one way left for a field
    /// and a prose mention of one identity to disagree. A value the table does
    /// not hold is one below the scrub floor, and it mints its own.
    fn identity(&self, value: &Option<String>, kind: &str) -> Option<String> {
        value
            .as_deref()
            .map(|value| self.identity_value(value, kind))
    }

    fn identity_value(&self, value: &str, kind: &str) -> String {
        match self.literals.classified(value) {
            // Raw mask spellings can contain other identities. Recheck them
            // using the first classification, even across different fields.
            Some(entry) if entry.token == entry.canonical => {
                redact_field_value(entry.kind, &self.literals.scrub(&entry.token))
            }
            Some(entry) => entry.token.clone(),
            None => identity_token(value, kind),
        }
    }
}

/// Project a fully assembled analysis into the form callers may publish.
pub fn redacted_analysis(result: &DsregcmdAnalysisResult) -> DsregcmdAnalysisResult {
    project_analysis(result, collect_identity_literals(result))
}

pub(super) fn redacted_capture_analysis(
    result: &DsregcmdAnalysisResult,
    capture: &str,
) -> DsregcmdAnalysisResult {
    let mut literals = collect_identity_literals(result);
    literals.collect_status_identities(capture);
    project_analysis(result, literals)
}

fn project_analysis(
    result: &DsregcmdAnalysisResult,
    literals: IdentityLiterals,
) -> DsregcmdAnalysisResult {
    let mut projection = Projection { literals };
    projection.classify_enrollment_keys(result);
    let (scheduled_task_evidence, masked_task_matches) = projection.scheduled_tasks(result);

    DsregcmdAnalysisResult {
        facts: projection.facts(&result.facts),
        derived: projection.derived(&result.derived),
        diagnostics: projection.diagnostics(&result.diagnostics),
        policy_evidence: projection.policy_evidence(&result.policy_evidence),
        os_version: result
            .os_version
            .as_ref()
            .map(|os_version| projection.os_version(os_version)),
        proxy_evidence: result
            .proxy_evidence
            .as_ref()
            .map(|proxy_evidence| projection.proxy_evidence(proxy_evidence)),
        enrollment_evidence: result
            .enrollment_evidence
            .as_ref()
            .map(|enrollment| projection.enrollment_evidence(enrollment)),
        active_evidence: result
            .active_evidence
            .as_ref()
            .map(|active| projection.active_evidence(active)),
        scheduled_task_evidence,
        masked_task_matches,
        event_log_analysis: result
            .event_log_analysis
            .as_ref()
            .map(|events| projection.event_log_analysis(events)),
    }
}

/// Project raw `dsregcmd /status` text.
///
/// For callers that hold the capture itself rather than an analysis of it —
/// the workspace's "copy status text" path — this is the projection of the
/// input, and it is the same classification: the shared grammar over the whole
/// text, then the literals the parser read out of this same capture scrubbed
/// out of it. Text the parser does not recognize loses only what the grammar
/// recognizes by shape; nothing is invented for it.
///
/// This is the one form of the capture text that may be published. The capture
/// text itself stays a capture: it is the analyzer's input, and two analyzers
/// read it back from a bundle, so masking where it is *stored* would change what
/// they conclude rather than what they publish.
pub fn redacted_status_text(input: &str) -> String {
    if input.len() > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }
    let projection = Projection {
        literals: capture_literals(input),
    };
    redact_status(input, &projection)
}

fn redact_status(input: &str, projection: &Projection) -> String {
    let mut output = String::with_capacity(input.len());
    let mut start = 0;
    for end in super::parser::blank_field_boundaries(input).chain([input.len()]) {
        let section = redact_status_section(&input[start..end], projection);
        if section.len() > MAX_REDACTION_TEXT_BYTES - output.len() {
            return REDACTION_OVERSIZE_MARKER.to_owned();
        }
        output.push_str(&section);
        start = end;
    }
    output
}

// Only remove a matching pair around a complete GUID. Padded identifiers
// and arbitrary quoted strings keep their own spelling and classification.
fn quoted_guid(value: &str) -> Option<(char, &str)> {
    let quote = value.chars().next()?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    let inner = value.strip_prefix(quote)?.strip_suffix(quote)?;
    Some((quote, super::extended::unbraced_guid(inner)?))
}

fn status_identity_kind(key: &str) -> &'static str {
    match key {
        "deviceid" => KIND_DEVICE,
        "devicename" => KIND_HOST,
        "thumbprint" => KIND_THUMBPRINT,
        "useridentity" => KIND_UPN,
        _ => KIND_TENANT,
    }
}

fn redact_status_section(input: &str, projection: &Projection) -> String {
    let masked = redact_text_with_field_spans(input, None, |prepared| {
        // Mask short identities only in their typed spans and retain typed GUIDs and padded IDs whole.
        let mut spans: Vec<_> = super::parser::status_identity_ranges(prepared)
            .filter(|(key, range)| match key.as_str() {
                "devicename" => true,
                "domainname" | "tenantname" => range.len() < MIN_UNBOUNDED_LITERAL_BYTES,
                "useridentity" => {
                    if prepared[range.clone()].ends_with('@') {
                        !starts_wrapped_upn(&prepared[range.start..])
                    } else {
                        range.len() < MIN_UNBOUNDED_LITERAL_BYTES
                    }
                }
                "tenantid" | "deviceid" => {
                    let value = &prepared[range.clone()];
                    value.contains(char::is_whitespace)
                        || super::extended::unbraced_guid(value).is_some()
                        || quoted_guid(value).is_some()
                }
                _ => false,
            })
            .map(|(key, range)| {
                let value = &prepared[range.clone()];
                let kind = status_identity_kind(&key);
                let token = projection.identity_value(value, kind);
                if matches!(key.as_str(), "tenantid" | "deviceid") {
                    if let Some((quote, _)) = quoted_guid(value) {
                        return (range, format!("{quote}{token}{quote}"));
                    }
                }
                (range, token)
            })
            .collect();
        spans.extend(
            super::parser::status_structure_ranges(prepared).map(|range| {
                let text = prepared[range.clone()].to_owned();
                (range, text)
            }),
        );
        spans.sort_unstable_by_key(|(range, _)| range.start);
        projection.literals.with_addresses(prepared, spans)
    });
    projection.literals.scrub_projection(input, masked)
}

/// One text artifact of a capture bundle: where it sits in the bundle, and what
/// it holds.
///
/// A projection input and output at once — the hand-off reads the bundle's
/// files into these, projects them, and writes them back out under the same
/// relative paths — which is why the path travels with the text rather than
/// being re-derived on the way out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsregcmdBundleArtifact {
    /// The artifact's path relative to the bundle root.
    pub relative_path: String,
    /// The artifact's contents, as the capture wrote them.
    pub text: String,
}

/// Project every text artifact of a capture bundle into the form that may leave
/// the machine.
///
/// The bundle itself stays raw and this is the hand-off instead. Masking the
/// files where they are *stored* would change what the analyzer concludes
/// rather than what anyone publishes: the captured command output is the
/// analyzer's input, the evidence files are read back by `load_bundle_evidence`,
/// and the same command output is read again by the ESP lane's bundle reader.
/// So the working copy keeps every value the rules read, and this projects the
/// same files on the way out (issue #628).
///
/// The classification is the *analysis* one rather than the capture-text one,
/// because the bundle carries identifiers the command output does not. The
/// enrollment UPN, the SCP tenant domain and directory id, and the computer an
/// event was logged on are read out of evidence files, and the shaped grammar
/// cannot mask a value it has no label for — a bare GUID in a registry key path
/// or a JSON field is deliberately left visible, since GUIDs are usually
/// correlation keys. A literal that never enters the table therefore cannot be
/// scrubbed, which is why the assembled analysis is built unprojected and its
/// classification is applied to every artifact's text.
///
/// A capture whose command output does not parse has no assembled analysis to
/// classify its evidence. Refuse the export rather than publish artifacts with
/// an empty identity table.
///
/// The artifacts are taken and returned by value so this performs no I/O — the
/// caller owns the filesystem, exactly as it does for the analysis path — and
/// so the projected set is a new value rather than a mutation of the raw one.
///
/// An artifact whose path identifies it as JSON is projected as JSON — parsed,
/// every decoded string value projected, serialized back as valid JSON. Status
/// files use the capture projection. Registry files retain assignment boundaries,
/// and ordinary text keeps wrapped values together.
/// The JSON and plain-text passes are not
/// interchangeable: a real event log escapes its message text, so a
/// `DOMAIN\account` account name reaches the line-oriented pass preceded by the
/// `t` of an escaped tab, and `t` is an identifier character, so the boundary
/// matcher reads the domain as embedded in a longer identifier and refuses to
/// mask it. Projecting the decoded value removes the encoding from the
/// boundary question entirely, which a special case for `\t` would not: `\n`,
/// `\b`, `\f` and `\u0009` are the same problem.
///
/// A present artifact that is identified as JSON but does not parse is an
/// error. Falling back to the line-oriented pass would publish an artifact that
/// looks projected while retaining whatever that pass could not reach.
/// `evaluated_at` is passed unchanged to the analysis used for classification;
/// use the same instant when analyzing the capture and its projected bundle.
pub fn redacted_bundle_artifacts(
    capture_text: &str,
    evidence: DsregcmdBundleEvidence,
    mut artifacts: Vec<DsregcmdBundleArtifact>,
    evaluated_at: Timestamp,
) -> Result<Vec<DsregcmdBundleArtifact>, String> {
    let mut output_paths = std::collections::HashSet::new();
    for artifact in &artifacts {
        let path = normalize_artifact_separators(&artifact.relative_path);
        // The native writer regenerates the root manifest.
        if !path.eq_ignore_ascii_case("manifest.json") && !output_paths.insert(caseless_key(&path))
        {
            return Err("Cannot export a bundle with duplicate artifact paths.".into());
        }
    }

    let (projection, decoded) =
        bundle_projection(capture_text, evidence, &mut artifacts, evaluated_at)?;

    // An endpoint artifact can precede a fallback status with different join facts.
    let statuses: Vec<_> = std::iter::once(capture_text)
        .chain(
            artifacts
                .iter()
                .filter(|a| is_status_artifact(&a.relative_path) && a.text != capture_text)
                .map(|a| a.text.as_str()),
        )
        .collect();

    artifacts
        .iter()
        .zip(decoded)
        .map(|(artifact, json)| {
            projection.check_export_name(&artifact.relative_path)?;
            let path = artifact.relative_path.as_str();
            // Dots can delimit a name or occur inside a classified domain. Match the whole literal first.
            if projection
                .literals
                .scrub_matching(path, LiteralPass::Scrub, |start, end| {
                    (start == 0 || path[..start].ends_with(['/', '\\', '.']))
                        && (end == path.len() || path[end..].starts_with(['/', '\\', '.']))
                })
                != path
            {
                return Err("Cannot export a bundle with a sensitive artifact path".into());
            }
            // A file extension can hide a short identifier at the end of the stem.
            if let Some((stem, _)) = artifact
                .relative_path
                .rsplit(['/', '\\'])
                .next()
                .and_then(|name| name.rsplit_once('.'))
            {
                projection.check_export_name(stem)?;
            }
            let is_status = is_status_artifact(path);
            let text = if let Some(value) = json {
                project_json_artifact(&projection, path, value, &statuses, evaluated_at)?
            } else if is_status {
                let input = artifact.text.as_str();
                projection
                    .literals
                    .check_sections(input, super::parser::blank_field_boundaries(input))?;
                redact_status(input, &projection)
            } else {
                if is_registry_artifact(path) {
                    let input = artifact.text.as_str();
                    let ends = input.match_indices('\n').map(|(index, _)| index + 1);
                    projection.literals.check_sections(input, ends)?;
                    check_wrapped_registry_credentials(&artifact.text)?;
                    check_encoded_registry_strings(&projection, &artifact.text)?;
                }
                project_artifact_text(&projection, path, &artifact.text)
            };

            if projection.literals.mask_conflict.get() {
                return Err("Masked export withheld because masking rules disagree.".into());
            }

            // JSON serialization leaves the omission marker unchanged.
            if text.contains(REDACTION_OVERSIZE_MARKER) {
                let error = if is_status {
                    "Cannot export status exceeding the redaction limit"
                } else {
                    "Cannot export artifact containing a redaction omission marker"
                };
                return Err(error.into());
            }

            if is_status && text != artifact.text {
                check_status_outcome(&artifact.text, &text, evaluated_at)?;
            }

            Ok(DsregcmdBundleArtifact {
                relative_path: artifact.relative_path.clone(),
                text,
            })
        })
        .collect()
}

// Read just the inputs consumed by the SCP rules. Sparse artifacts can omit
// keywords and still carry a query result. Never infer an absent scpFound.
fn scp_rule_input(value: &serde_json::Value) -> Option<DsregcmdScpQueryResult> {
    Some(DsregcmdScpQueryResult {
        scp_found: value["scpFound"].as_bool()?,
        tenant_domain: value["tenantDomain"].as_str().map(str::to_owned),
        error: value["error"].as_str().map(str::to_owned),
        azuread_id: None,
        domain_controller: None,
        keywords: Vec::new(),
    })
}

fn check_scp_outcome(
    projection: &Projection,
    statuses: &[&str],
    evaluated_at: Timestamp,
    before: &DsregcmdScpQueryResult,
    after: &DsregcmdScpQueryResult,
) -> Result<(), String> {
    const ERROR: &str = "Cannot export bundle without preserving SCP diagnostics";
    let findings = |text: &str, query: &DsregcmdScpQueryResult| {
        let mut result =
            super::analyze_text_preserving_local_values(text, evaluated_at).map_err(|_| ERROR)?;
        result.active_evidence = Some(DsregcmdActiveEvidence {
            connectivity_tests: Vec::new(),
            scp_query: Some(query.clone()),
        });
        Ok::<_, &str>(
            super::extended::build_active_diagnostics_rules(&result)
                .into_iter()
                .map(|finding| finding.id),
        )
    };
    for status in statuses {
        let projected = redact_status(status, projection);
        if findings(status, before)?.ne(findings(&projected, after)?) {
            return Err(ERROR.into());
        }
    }
    Ok(())
}

fn check_endpoint_outcome(
    statuses: &[&str],
    evaluated_at: Timestamp,
    before: &[DsregcmdConnectivityResult],
    after: &[DsregcmdConnectivityResult],
) -> Result<(), String> {
    if before == after {
        return Ok(());
    }
    const ERROR: &str = "Cannot export bundle without preserving endpoint diagnostics";
    // Active rules evaluate each status before extended findings are appended.
    for status in statuses {
        let result =
            super::analyze_text_preserving_local_values(status, evaluated_at).map_err(|_| ERROR)?;
        let findings = |tests: &[DsregcmdConnectivityResult]| {
            super::extended::build_endpoint_diagnostics(&result, tests)
                .into_iter()
                .map(|finding| finding.id)
        };
        if findings(before).ne(findings(after)) {
            return Err(ERROR.into());
        }
    }
    Ok(())
}

/// Re-evaluate each status file at the same instant. Identity and narrative text
/// may change, but typed values and field presence must survive.
fn check_status_outcome(
    source: &str,
    projected: &str,
    evaluated_at: Timestamp,
) -> Result<(), String> {
    const ERROR: &str = "Cannot export bundle without preserving status diagnostics and coverage";

    fn omit_fact_text(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text) => text.clear(),
            serde_json::Value::Object(fields) => fields.values_mut().for_each(omit_fact_text),
            _ => {}
        }
    }

    let outcome = |text: &str| {
        let result =
            super::analyze_text_preserving_local_values(text, evaluated_at).map_err(|_| ERROR)?;
        // Check the leading test result separately from free text and identities.
        let pre = &result.facts.pre_join_tests;
        let tests = [
            pre.ad_connectivity_test.as_deref(),
            pre.ad_configuration_test.as_deref(),
            pre.drs_discovery_test.as_deref(),
            pre.drs_connectivity_test.as_deref(),
            pre.token_acquisition_test.as_deref(),
            result.facts.post_join_diagnostics.key_sign_test.as_deref(),
        ]
        .map(|value| {
            let first = value?.split_whitespace().next()?;
            ["PASS", "PASSED", "FAIL", "FAILED", "ERROR", "SKIPPED"]
                .into_iter()
                .find(|label| first.eq_ignore_ascii_case(label))
        });
        let mut facts = serde_json::to_value(result.facts).map_err(|_| ERROR)?;
        omit_fact_text(&mut facts);
        let derived = serde_json::to_value(result.derived).map_err(|_| ERROR)?;
        let findings = result
            .diagnostics
            .into_iter()
            .map(|d| {
                (
                    d.id,
                    d.severity,
                    d.category,
                    d.related_error_codes,
                    d.evidence.len(),
                )
            })
            .collect::<Vec<_>>();
        Ok::<_, &str>((facts, tests, derived, findings))
    };
    if outcome(source)? != outcome(projected)? {
        return Err(ERROR.into());
    }
    Ok(())
}

/// Registry assignments are projected separately. A credential split across
/// nonblank rows would lose its label during that pass.
fn check_wrapped_registry_credentials(text: &str) -> Result<(), String> {
    use regex::Regex;
    use std::sync::LazyLock;

    static QUOTED_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^(?:"(?:[^"\\\r]|\\[^\r])*"|@)[ \t]*=[ \t]*"(?:[^"\\\r]|\\[^\r])*"$"#)
            .expect("quoted registry string assignment")
    });

    let mut previous = "";
    for line in text.trim_start_matches('\u{feff}').lines() {
        if line.len() > MAX_REDACTION_TEXT_BYTES {
            return Err("Cannot export an oversized registry row".into());
        }
        let row = line.trim();
        if row.is_empty() {
            continue;
        }
        // Probe the label independently of the payload's punctuation. Bracketed
        // MSI properties require a closing bracket in the probe.
        let probe = if previous.contains('[') { "x]" } else { "x" };
        if wrapped_credential_value(previous, probe, 0) {
            return Err("Cannot export a wrapped registry credential".into());
        }
        // A complete string can end in a prompt such as "Enter Password:".
        previous = row
            .strip_suffix(['"', '\''])
            .filter(|label| label.ends_with([':', '=']) || label.ends_with(char::is_whitespace))
            .filter(|_| !QUOTED_ASSIGNMENT.is_match(row))
            .unwrap_or(row)
            .trim_end();
    }
    Ok(())
}

/// Hex-encoded registry strings bypass line-oriented masking. The registry
/// display parser tolerates damaged UTF-16, which is unsafe at export time.
fn check_encoded_registry_strings(projection: &Projection, text: &str) -> Result<(), String> {
    use regex::Regex;
    use std::sync::LazyLock;

    const INVALID: &str = "Cannot export malformed encoded registry text";
    // REG_SZ, REG_EXPAND_SZ, REG_LINK and REG_MULTI_SZ. Leave binary data alone.
    static STRING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^(?:"(?:[^"\\]|\\.)*"|[^"=]+)\s*=\s*hex\s*\(\s*0*([1267])\s*\)"#)
            .expect("encoded registry string assignment")
    });
    let byte = |token: &str| {
        if token.len() != 2 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(INVALID);
        }
        u8::from_str_radix(token, 16).map_err(|_| INVALID)
    };
    let mut lines = text.trim_start_matches('\u{feff}').lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(tag) = STRING.captures(line) else {
            continue;
        };
        let mut hex = line[tag[0].len()..]
            .trim_start()
            .strip_prefix(':')
            .ok_or(INVALID)?
            .to_owned();
        while hex.ends_with('\\') {
            hex.pop();
            hex.push_str(lines.next().ok_or(INVALID)?);
        }
        let mut bytes = hex.split(',').map(str::trim);
        let mut units = Vec::new();
        while let Some(low) = bytes.next() {
            let high = bytes.next().ok_or(INVALID)?;
            units.push(u16::from_le_bytes([byte(low)?, byte(high)?]));
        }
        let decoded = String::from_utf16(&units).map_err(|_| INVALID)?;
        let data = match &tag[1] {
            "7" => decoded.strip_suffix("\0\0").ok_or(INVALID)?,
            "6" => decoded.strip_suffix('\0').unwrap_or(&decoded),
            _ => decoded.strip_suffix('\0').ok_or(INVALID)?,
        };
        if &tag[1] != "7" && data.contains('\0') {
            return Err(INVALID.into());
        }
        // The assignment can identify a credential even when its decoded
        // value has no recognizable shape. Never mask just the first hex line.
        let (name, _) = tag[0].rsplit_once('=').ok_or(INVALID)?;
        let assignment = format!("{name}=\"{data}\"");
        if assignment.len() > MAX_REDACTION_TEXT_BYTES || projection.text(&assignment) != assignment
        {
            return Err("Cannot export sensitive encoded registry text".into());
        }
        for part in data.split('\0') {
            if part.is_empty() && !data.is_empty() {
                return Err(INVALID.into());
            }
            if part.len() > MAX_REDACTION_TEXT_BYTES || projection.text(part) != part {
                return Err("Cannot export sensitive encoded registry text".into());
            }
        }
    }
    Ok(())
}

/// Ordinary notes can wrap a credential onto another line. Keep the entire
/// note together or let the caller refuse the export at the grammar limit.
/// Registry assignments retain their line boundaries. JSON and status files
/// have their own projections.
fn project_artifact_text(projection: &Projection, path: &str, text: &str) -> String {
    if !is_registry_artifact(path) {
        if text.len() > MAX_REDACTION_TEXT_BYTES {
            return REDACTION_OVERSIZE_MARKER.to_owned();
        }
        return projection.text(text);
    }
    text.split_inclusive('\n')
        .map(|line| {
            if line.len() <= MAX_REDACTION_TEXT_BYTES {
                if let Some(masked) = project_registry_assignment(projection, line) {
                    return masked;
                }
            }
            projection.text(line)
        })
        .collect()
}

fn is_registry_artifact(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("reg"))
}

fn registry_string(raw: &str) -> Option<&str> {
    let value = raw.trim().strip_prefix('"')?.strip_suffix('"')?;
    (!value.contains(['"', '\\']) && !value.chars().any(char::is_control)).then_some(value)
}

fn is_registration_field(name: &str) -> bool {
    name.eq_ignore_ascii_case("\"RegisteredOwner\"")
        || name.eq_ignore_ascii_case("\"RegisteredOrganization\"")
}

// A shaped match can consume just the suffix of an address containing an apostrophe.
fn project_registry_assignment(projection: &Projection, line: &str) -> Option<String> {
    let (name, raw) = line.split_once('=')?;
    let field = name.trim();
    if !field.eq_ignore_ascii_case("\"UserEmail\"") && !is_registration_field(field) {
        return None;
    }
    let value = registry_string(raw)?;
    let entry = projection.literals.classified(value)?;
    let start = line.len() - raw.trim_start().len() + 1;
    Some(format!(
        "{}{}{}{}",
        projection.text(name),
        &line[name.len()..start],
        projection.identity_value(value, entry.kind),
        &line[start + value.len()..]
    ))
}

fn is_status_artifact(relative_path: &str) -> bool {
    relative_path
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("dsregcmd-status.txt"))
}

/// Whether an artifact's path identifies it as JSON, which is what decides how
/// its text is projected.
///
/// By extension rather than by sniffing the first byte: the bundle writes these
/// files itself through `serde_json`, so the path is the reliable signal, and a
/// sniffing rule would let a capture artifact that happens to start with `{`
/// take the JSON path.
fn is_json_artifact(relative_path: &str) -> bool {
    relative_path
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("json"))
}

fn normalize_artifact_separators(relative_path: &str) -> String {
    relative_path.replace('\\', "/")
}

const EVENTS_ARTIFACT: &str = "evidence/event-logs/dsregcmd-events.json";

/// Check decoded keys in each object before Value can discard earlier evidence.
/// Leave scalar decoding, including number representation, to serde_json.
fn decode_json_artifact(text: &str) -> serde_json::Result<serde_json::Value> {
    use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

    struct UniqueKeys;

    impl<'de> Deserialize<'de> for UniqueKeys {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(Self)
        }
    }

    impl<'de> Visitor<'de> for UniqueKeys {
        type Value = Self;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("JSON with unique object keys")
        }

        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self, M::Error> {
            let mut keys = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key) {
                    return Err(serde::de::Error::custom("duplicate JSON key"));
                }
                map.next_value::<Self>()?;
            }
            Ok(self)
        }

        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self, S::Error> {
            while seq.next_element::<Self>()?.is_some() {}
            Ok(self)
        }

        fn visit_unit<E>(self) -> Result<Self, E> {
            Ok(self)
        }

        fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
            Ok(self)
        }

        fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
            Ok(self)
        }

        fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
            Ok(self)
        }

        fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
            Ok(self)
        }

        fn visit_str<E>(self, _: &str) -> Result<Self, E> {
            Ok(self)
        }
    }

    serde_json::from_str::<UniqueKeys>(text)?;
    serde_json::from_str(text)
}

/// Project a JSON artifact by projecting its **decoded** string values.
///
/// Parsing is what takes the encoding out of the boundary question. In the
/// serialized form the domain in `\tUser Name:\tDOMAIN\\demo_admin\r\n` is
/// preceded by the `t` of an escaped tab, which the generic matcher reads as an
/// identifier character and refuses to cross. In the decoded form it is
/// preceded by a tab, which the same matcher already treats as a boundary — the
/// same way it treats the account form in non-JSON text.
///
/// Object keys must survive unchanged to preserve the schema. Refuse an
/// identity-bearing key before publication, including inside nested arrays.
///
/// The re-serialized form is compact rather than a replica of the input's
/// whitespace, and object members come out in the map's own order rather than
/// the input's, because `serde_json` is built here without `preserve_order`.
/// Both are representation changes, not content ones: JSON member order carries
/// no meaning, every reader of these artifacts deserializes them, and the
/// canonical form is also what makes a second projection of an already
/// projected artifact a no-op.
fn project_json_artifact(
    projection: &Projection,
    relative_path: &str,
    mut value: serde_json::Value,
    statuses: &[&str],
    evaluated_at: Timestamp,
) -> Result<String, String> {
    use serde::Deserialize;

    let scope = JsonScope::artifact(relative_path);
    if matches!(scope, JsonScope::Events | JsonScope::Scp) && !value.is_object() {
        return Err("Cannot export typed JSON evidence without a root object".into());
    }
    // Duplicate keys have already been rejected by decode_json_artifact. A
    // successful reparse alone can hide a lost GUID when another one survives.
    let read_tasks = |value: &serde_json::Value| DsregcmdScheduledTaskEvidence::deserialize(value);
    let tasks = matches!(scope, JsonScope::Tasks)
        .then(|| read_tasks(&value))
        .transpose()
        .map_err(|_| "Cannot export invalid scheduled task evidence")?;
    let read_endpoints = |value: &serde_json::Value| {
        Vec::<DsregcmdConnectivityResult>::deserialize(value)
            .map_err(|_| "Cannot export invalid endpoint evidence")
    };
    let endpoints = matches!(scope, JsonScope::Endpoints)
        .then(|| read_endpoints(&value))
        .transpose()?;
    let scp = match scope {
        JsonScope::Scp => scp_rule_input(&value),
        _ => None,
    };
    project_json_value(projection, &mut value, scope)?;
    if let Some(before) = scp {
        let after = scp_rule_input(&value).ok_or("Cannot export invalid SCP evidence")?;
        check_scp_outcome(projection, statuses, evaluated_at, &before, &after)?;
    }
    if let Some(before) = endpoints {
        check_endpoint_outcome(statuses, evaluated_at, &before, &read_endpoints(&value)?)?;
    }
    if tasks.is_some_and(|before| read_tasks(&value).ok() != Some(before)) {
        return Err("Cannot export bundle without losing scheduled task evidence".into());
    }

    serde_json::to_string(&value).map_err(|error| {
        format!(
            "Refusing to project '{relative_path}': the projected JSON could not be serialized ({error})."
        )
    })
}

#[derive(Clone, Copy)]
enum JsonScope {
    Events,
    Entries,
    Entry,
    EventMessage,
    ChannelSummaries,
    ChannelSummary,
    CorrelationLinks,
    CorrelationLink,
    LiveQuery,
    LiveChannels,
    LiveChannel,
    TimestampBounds,
    Tasks,
    Endpoints,
    Scp,
    ScpKeywords,
    ScpKeyword,
    Tenant,
    Host,
    Restricted,
    Other,
}

impl JsonScope {
    fn artifact(relative_path: &str) -> Self {
        let path = normalize_artifact_separators(relative_path);
        if path.eq_ignore_ascii_case(EVENTS_ARTIFACT) {
            Self::Events
        } else if path.eq_ignore_ascii_case("evidence/scheduled-tasks/enterprise-mgmt-tasks.json") {
            Self::Tasks
        } else if path.eq_ignore_ascii_case("evidence/connectivity/endpoint-tests.json") {
            Self::Endpoints
        } else if path.eq_ignore_ascii_case("evidence/connectivity/scp-query.json") {
            Self::Scp
        } else {
            Self::Other
        }
    }

    fn item(self) -> Self {
        match self {
            Self::Entries => Self::Entry,
            Self::ChannelSummaries => Self::ChannelSummary,
            Self::CorrelationLinks => Self::CorrelationLink,
            Self::LiveChannels => Self::LiveChannel,
            Self::ScpKeywords => Self::ScpKeyword,
            Self::Restricted => Self::Restricted,
            _ => Self::Other,
        }
    }

    fn event_matches(self, value: &serde_json::Value) -> Option<super::extended::EventMatches> {
        use crate::intune::apps::windows::ime::models::EventLogSeverity;
        use serde::Deserialize;

        if !matches!(self, Self::Entry) {
            return None;
        }
        let channel = value.get("channelDisplay")?.as_str()?;
        let message = value
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let severity = value
            .get("severity")
            .and_then(|v| EventLogSeverity::deserialize(v).ok());
        Some(super::extended::event_matches(channel, message, severity))
    }

    fn is_event_tag(self, key: &str, value: &serde_json::Value) -> bool {
        use crate::intune::apps::windows::ime::models::{
            EventLogAnalysisSource, EventLogChannel, EventLogCorrelationKind,
            EventLogLiveQueryStatus, EventLogSeverity,
        };
        use serde::Deserialize;

        // Only known unit variants are schema tokens. Other(String) and
        // extensions still need recursive masking, including their keys.
        if !value.is_string() {
            return false;
        }
        match (self, key) {
            (Self::Events, "sourceKind") => EventLogAnalysisSource::deserialize(value).is_ok(),
            (Self::Entry, "severity") => EventLogSeverity::deserialize(value).is_ok(),
            (Self::Entry | Self::ChannelSummary | Self::LiveChannel, "channel") => {
                EventLogChannel::deserialize(value).is_ok()
            }
            (Self::CorrelationLink, "correlationKind") => {
                EventLogCorrelationKind::deserialize(value).is_ok()
            }
            (Self::LiveChannel, "status") => EventLogLiveQueryStatus::deserialize(value).is_ok(),
            _ => false,
        }
    }

    fn member(self, key: &str) -> Self {
        match (self, key) {
            (Self::Events, "entries") => Self::Entries,
            (Self::Events, "channelSummaries") => Self::ChannelSummaries,
            (Self::Events, "correlationLinks") => Self::CorrelationLinks,
            (Self::Events, "liveQuery") => Self::LiveQuery,
            (Self::LiveQuery, "channels") => Self::LiveChannels,
            (Self::Events | Self::ChannelSummary, "timestampBounds") => Self::TimestampBounds,
            (Self::Entry, "message") => Self::EventMessage,
            (Self::Scp, "tenantDomain" | "azureadId") => Self::Tenant,
            (Self::Scp, "keywords") => Self::ScpKeywords,
            (Self::Entry, "computer") | (Self::Scp, "domainController") => Self::Host,
            (Self::Restricted, _) => Self::Restricted,
            _ if crate::diagnosis::may_label_sensitive_event_field(key.trim()) => Self::Restricted,
            _ => Self::Other,
        }
    }
}

/// Project decoded values and verify names before serializing the JSON tree.
fn project_json_value(
    projection: &Projection,
    value: &mut serde_json::Value,
    scope: JsonScope,
) -> Result<(), String> {
    if matches!(scope, JsonScope::Host | JsonScope::Tenant)
        && !value.is_string()
        && !value.is_null()
    {
        return Err("Cannot export a malformed typed identity".into());
    }
    if matches!(scope, JsonScope::Entries) && !value.is_array() {
        return Err("Event log entries must be an array for export".into());
    }
    if matches!(scope, JsonScope::Entry) && !value.is_object() {
        return Err("Cannot export event log entries without named fields".into());
    }
    // Serde also accepts positional structs, where enum fields have no names.
    if matches!(
        scope,
        JsonScope::ChannelSummary
            | JsonScope::CorrelationLink
            | JsonScope::LiveQuery
            | JsonScope::LiveChannel
            | JsonScope::TimestampBounds
    ) && value.is_array()
    {
        return Err("Cannot export positional event log records".into());
    }
    if matches!(scope, JsonScope::ScpKeywords) && !value.is_array() {
        return Err("SCP keywords must be an array for export".into());
    }
    if matches!(scope, JsonScope::ScpKeyword) && !value.is_string() {
        return Err("Cannot export a non-string SCP keyword".into());
    }
    let before = scope.event_matches(value);
    match value {
        serde_json::Value::String(text) => {
            *text = match scope {
                JsonScope::Host => projection.identity_value(text, KIND_HOST),
                JsonScope::Tenant => projection.identity_value(text, KIND_TENANT),
                JsonScope::ScpKeyword => projection.scp_keyword(text),
                JsonScope::EventMessage => projection.event_message(text),
                _ => projection.text(text),
            };
        }
        serde_json::Value::Array(items) => {
            let child = scope.item();
            for item in items {
                project_json_value(projection, item, child)?;
            }
        }
        serde_json::Value::Object(members) => {
            for (key, member) in members {
                projection.check_export_name(key)?;
                if scope.is_event_tag(key, member) {
                    continue;
                }
                let child = scope.member(key);
                if matches!(child, JsonScope::Restricted) && !member.is_null() {
                    *member = serde_json::Value::String("restricted".into());
                    continue;
                }
                project_json_value(projection, member, child)?;
            }
        }
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null => {}
    }
    if scope.event_matches(value) != before {
        return Err("Cannot export bundle without preserving event diagnostic evidence".into());
    }
    Ok(())
}

impl Projection {
    fn check_export_name(&self, name: &str) -> Result<(), String> {
        if self.text(name) != name {
            return Err("Cannot export a bundle with a sensitive artifact path or JSON key".into());
        }
        Ok(())
    }

    fn facts(&self, facts: &DsregcmdFacts) -> DsregcmdFacts {
        DsregcmdFacts {
            join_state: DsregcmdJoinState {
                azure_ad_joined: facts.join_state.azure_ad_joined,
                domain_joined: facts.join_state.domain_joined,
                workplace_joined: facts.join_state.workplace_joined,
                enterprise_joined: facts.join_state.enterprise_joined,
            },
            device_details: DsregcmdDeviceDetails {
                device_id: self.identity(&facts.device_details.device_id, KIND_DEVICE),
                thumbprint: self.identity(&facts.device_details.thumbprint, KIND_THUMBPRINT),
                device_certificate_validity: self
                    .text_opt(&facts.device_details.device_certificate_validity),
                key_container_id: self.text_opt(&facts.device_details.key_container_id),
                key_provider: self.text_opt(&facts.device_details.key_provider),
                tpm_protected: facts.device_details.tpm_protected,
                device_auth_status: self.text_opt(&facts.device_details.device_auth_status),
            },
            tenant_details: self.tenant_details(&facts.tenant_details),
            management_details: DsregcmdManagementDetails {
                mdm_url: self.text_opt(&facts.management_details.mdm_url),
                mdm_compliance_url: self.text_opt(&facts.management_details.mdm_compliance_url),
                mdm_tou_url: self.text_opt(&facts.management_details.mdm_tou_url),
                settings_url: self.text_opt(&facts.management_details.settings_url),
                device_management_srv_ver: self
                    .text_opt(&facts.management_details.device_management_srv_ver),
                device_management_srv_url: self
                    .text_opt(&facts.management_details.device_management_srv_url),
                device_management_srv_id: self
                    .text_opt(&facts.management_details.device_management_srv_id),
            },
            service_endpoints: DsregcmdServiceEndpoints {
                auth_code_url: self.text_opt(&facts.service_endpoints.auth_code_url),
                access_token_url: self.text_opt(&facts.service_endpoints.access_token_url),
                join_srv_version: self.text_opt(&facts.service_endpoints.join_srv_version),
                join_srv_url: self.text_opt(&facts.service_endpoints.join_srv_url),
                join_srv_id: self.text_opt(&facts.service_endpoints.join_srv_id),
                key_srv_version: self.text_opt(&facts.service_endpoints.key_srv_version),
                key_srv_url: self.text_opt(&facts.service_endpoints.key_srv_url),
                key_srv_id: self.text_opt(&facts.service_endpoints.key_srv_id),
                web_authn_srv_version: self
                    .text_opt(&facts.service_endpoints.web_authn_srv_version),
                web_authn_srv_url: self.text_opt(&facts.service_endpoints.web_authn_srv_url),
                web_authn_srv_id: self.text_opt(&facts.service_endpoints.web_authn_srv_id),
            },
            user_state: DsregcmdUserState {
                ngc_set: facts.user_state.ngc_set,
                ngc_key_id: self.text_opt(&facts.user_state.ngc_key_id),
                can_reset: self.text_opt(&facts.user_state.can_reset),
                wam_default_set: facts.user_state.wam_default_set,
                wam_default_authority: self.text_opt(&facts.user_state.wam_default_authority),
                wam_default_id: self.text_opt(&facts.user_state.wam_default_id),
                wam_default_guid: self.text_opt(&facts.user_state.wam_default_guid),
                is_device_joined: facts.user_state.is_device_joined,
                is_user_azure_ad: facts.user_state.is_user_azure_ad,
                policy_enabled: facts.user_state.policy_enabled,
                post_logon_enabled: facts.user_state.post_logon_enabled,
                device_eligible: facts.user_state.device_eligible,
                session_is_not_remote: facts.user_state.session_is_not_remote,
            },
            sso_state: DsregcmdSsoState {
                azure_ad_prt: facts.sso_state.azure_ad_prt,
                // The PRT authority is tenant-scoped: for an Entra authority
                // its path is the tenant id, and for a hybrid authority its
                // host is the organization's STS. Scrubbing the classified
                // literals leaves the host readable and removes the identity
                // embedded in it.
                azure_ad_prt_authority: self.text_opt(&facts.sso_state.azure_ad_prt_authority),
                azure_ad_prt_update_time: self.text_opt(&facts.sso_state.azure_ad_prt_update_time),
                acquire_prt_diagnostics: self.text_opt(&facts.sso_state.acquire_prt_diagnostics),
                enterprise_prt: facts.sso_state.enterprise_prt,
                enterprise_prt_update_time: self
                    .text_opt(&facts.sso_state.enterprise_prt_update_time),
                enterprise_prt_expiry_time: self
                    .text_opt(&facts.sso_state.enterprise_prt_expiry_time),
                enterprise_prt_authority: self.text_opt(&facts.sso_state.enterprise_prt_authority),
                on_prem_tgt: facts.sso_state.on_prem_tgt,
                cloud_tgt: facts.sso_state.cloud_tgt,
                adfs_refresh_token: facts.sso_state.adfs_refresh_token,
                adfs_ra_is_ready: facts.sso_state.adfs_ra_is_ready,
                kerb_top_level_names: self.text_opt(&facts.sso_state.kerb_top_level_names),
            },
            diagnostics: DsregcmdDiagnosticFields {
                previous_prt_attempt: self.text_opt(&facts.diagnostics.previous_prt_attempt),
                attempt_status: self.text_opt(&facts.diagnostics.attempt_status),
                user_identity: self.identity(&facts.diagnostics.user_identity, KIND_UPN),
                credential_type: self.text_opt(&facts.diagnostics.credential_type),
                correlation_id: self.text_opt(&facts.diagnostics.correlation_id),
                endpoint_uri: self.text_opt(&facts.diagnostics.endpoint_uri),
                http_method: self.text_opt(&facts.diagnostics.http_method),
                http_error: self.text_opt(&facts.diagnostics.http_error),
                http_status: facts.diagnostics.http_status,
                request_id: self.text_opt(&facts.diagnostics.request_id),
                diagnostics_reference: self.text_opt(&facts.diagnostics.diagnostics_reference),
                user_context: self.text_opt(&facts.diagnostics.user_context),
                client_time: self.text_opt(&facts.diagnostics.client_time),
            },
            pre_join_tests: DsregcmdPreJoinTests {
                ad_connectivity_test: self.text_opt(&facts.pre_join_tests.ad_connectivity_test),
                ad_configuration_test: self.text_opt(&facts.pre_join_tests.ad_configuration_test),
                drs_discovery_test: self.text_opt(&facts.pre_join_tests.drs_discovery_test),
                drs_connectivity_test: self.text_opt(&facts.pre_join_tests.drs_connectivity_test),
                token_acquisition_test: self.text_opt(&facts.pre_join_tests.token_acquisition_test),
                fallback_to_sync_join: self.text_opt(&facts.pre_join_tests.fallback_to_sync_join),
            },
            registration: DsregcmdRegistrationState {
                previous_registration: self.text_opt(&facts.registration.previous_registration),
                error_phase: self.text_opt(&facts.registration.error_phase),
                cert_enrollment: self.text_opt(&facts.registration.cert_enrollment),
                logon_cert_template_ready: self
                    .text_opt(&facts.registration.logon_cert_template_ready),
                pre_req_result: self.text_opt(&facts.registration.pre_req_result),
                client_error_code: self.text_opt(&facts.registration.client_error_code),
                server_error_code: self.text_opt(&facts.registration.server_error_code),
                server_message: self.text_opt(&facts.registration.server_message),
                server_error_description: self
                    .text_opt(&facts.registration.server_error_description),
            },
            post_join_diagnostics: DsregcmdPostJoinDiagnostics {
                aad_recovery_enabled: facts.post_join_diagnostics.aad_recovery_enabled,
                key_sign_test: self.text_opt(&facts.post_join_diagnostics.key_sign_test),
            },
        }
    }

    fn tenant_details(&self, tenant: &DsregcmdTenantDetails) -> DsregcmdTenantDetails {
        DsregcmdTenantDetails {
            tenant_id: self.identity(&tenant.tenant_id, KIND_TENANT),
            tenant_name: self.identity(&tenant.tenant_name, KIND_TENANT),
            domain_name: self.identity(&tenant.domain_name, KIND_TENANT),
            idp: self.text_opt(&tenant.idp),
        }
    }

    fn derived(&self, derived: &DsregcmdDerived) -> DsregcmdDerived {
        DsregcmdDerived {
            join_type: derived.join_type,
            join_type_label: self.text(&derived.join_type_label),
            dominant_phase: derived.dominant_phase,
            phase_summary: self.text(&derived.phase_summary),
            capture_confidence: derived.capture_confidence,
            capture_confidence_reason: self.text(&derived.capture_confidence_reason),
            mdm_enrolled: derived.mdm_enrolled,
            confirmed_enrollment_count: derived.confirmed_enrollment_count,
            mdm_urls_present: derived.mdm_urls_present,
            missing_mdm: derived.missing_mdm,
            compliance_url_present: derived.compliance_url_present,
            missing_compliance_url: derived.missing_compliance_url,
            azure_ad_prt_present: derived.azure_ad_prt_present,
            stale_prt: derived.stale_prt,
            prt_last_update: derived.prt_last_update,
            prt_reference_time: derived.prt_reference_time,
            prt_age_hours: derived.prt_age_hours,
            tpm_protected: derived.tpm_protected,
            certificate_valid_from: derived.certificate_valid_from,
            certificate_valid_to: derived.certificate_valid_to,
            certificate_expiring_soon: derived.certificate_expiring_soon,
            certificate_days_remaining: derived.certificate_days_remaining,
            network_error_code: self.text_opt(&derived.network_error_code),
            has_network_error: derived.has_network_error,
            remote_session_system: derived.remote_session_system,
        }
    }

    fn diagnostics(
        &self,
        diagnostics: &[DsregcmdDiagnosticInsight],
    ) -> Vec<DsregcmdDiagnosticInsight> {
        diagnostics
            .iter()
            .map(|diagnostic| DsregcmdDiagnosticInsight {
                id: diagnostic.id.clone(),
                severity: diagnostic.severity.clone(),
                category: diagnostic.category.clone(),
                title: self.text(&diagnostic.title),
                summary: self.text(&diagnostic.summary),
                evidence: self.texts(&diagnostic.evidence),
                next_checks: self.texts(&diagnostic.next_checks),
                suggested_fixes: self.texts(&diagnostic.suggested_fixes),
                // Hex status codes are not identity values; nothing to mask.
                related_error_codes: diagnostic.related_error_codes.clone(),
            })
            .collect()
    }

    fn policy_evidence(&self, policy: &DsregcmdWhfbPolicyEvidence) -> DsregcmdWhfbPolicyEvidence {
        DsregcmdWhfbPolicyEvidence {
            policy_enabled: self.policy_value(&policy.policy_enabled),
            post_logon_enabled: self.policy_value(&policy.post_logon_enabled),
            pin_recovery_enabled: self.policy_value(&policy.pin_recovery_enabled),
            require_security_device: self.policy_value(&policy.require_security_device),
            use_certificate_for_on_prem_auth: self
                .policy_value(&policy.use_certificate_for_on_prem_auth),
            use_cloud_trust_for_on_prem_auth: self
                .policy_value(&policy.use_cloud_trust_for_on_prem_auth),
            artifact_paths: self.texts(&policy.artifact_paths),
        }
    }

    fn policy_value(&self, value: &DsregcmdPolicyEvidenceValue) -> DsregcmdPolicyEvidenceValue {
        DsregcmdPolicyEvidenceValue {
            display_value: value.display_value,
            current_value: value.current_value,
            provider_value: value.provider_value,
            source: value.source,
            note: self.text_opt(&value.note),
        }
    }

    fn os_version(&self, os: &DsregcmdOsVersionEvidence) -> DsregcmdOsVersionEvidence {
        DsregcmdOsVersionEvidence {
            current_build: self.text_opt(&os.current_build),
            display_version: self.text_opt(&os.display_version),
            product_name: self.text_opt(&os.product_name),
            ubr: os.ubr,
            edition_id: self.text_opt(&os.edition_id),
        }
    }

    fn proxy_evidence(&self, proxy: &DsregcmdProxyEvidence) -> DsregcmdProxyEvidence {
        DsregcmdProxyEvidence {
            proxy_enabled: proxy.proxy_enabled,
            proxy_server: self.text_opt(&proxy.proxy_server),
            proxy_override: self.text_opt(&proxy.proxy_override),
            auto_config_url: self.text_opt(&proxy.auto_config_url),
            wpad_detected: proxy.wpad_detected,
            // No `winhttp_proxy` here: `WinHttpSettings` is a binary value, and
            // reading it as text produced a garbled "WinHTTP Proxy" row, so the
            // field and its reader were removed (this branch's
            // `does not expose the binary WinHTTP row` test pins that). The
            // projection arrived later on main and still projected it.
        }
    }

    fn enrollment_evidence(
        &self,
        enrollment: &DsregcmdEnrollmentEvidence,
    ) -> DsregcmdEnrollmentEvidence {
        DsregcmdEnrollmentEvidence {
            enrollment_count: enrollment.enrollment_count,
            enrollments: enrollment
                .enrollments
                .iter()
                .map(|entry| self.enrollment_entry(entry))
                .collect(),
        }
    }

    fn enrollment_entry(&self, entry: &DsregcmdEnrollmentEntry) -> DsregcmdEnrollmentEntry {
        DsregcmdEnrollmentEntry {
            // The enrollment GUID is an MDM correlation key, not an
            // organization identifier: it joins enrollment records inside one
            // export and the shared grammar documents correlation keys as
            // surviving.
            guid: self.text_opt(&entry.guid),
            upn: self.identity(&entry.upn, KIND_UPN),
            provider_id: self.text_opt(&entry.provider_id),
            enrollment_state: entry.enrollment_state,
        }
    }

    fn active_evidence(&self, active: &DsregcmdActiveEvidence) -> DsregcmdActiveEvidence {
        DsregcmdActiveEvidence {
            connectivity_tests: active
                .connectivity_tests
                .iter()
                .map(|test| self.connectivity_result(test))
                .collect(),
            scp_query: active.scp_query.as_ref().map(|scp| self.scp_query(scp)),
        }
    }

    fn connectivity_result(&self, test: &DsregcmdConnectivityResult) -> DsregcmdConnectivityResult {
        DsregcmdConnectivityResult {
            endpoint: self.text(&test.endpoint),
            reachable: test.reachable,
            status_code: test.status_code,
            latency_ms: test.latency_ms,
            error_message: self.text_opt(&test.error_message),
            timestamp: self.text(&test.timestamp),
        }
    }

    fn scp_keyword(&self, keyword: &str) -> String {
        let Some((label, value)) = scp_tenant_keyword(keyword) else {
            return self.text(keyword);
        };
        format!("{label}:{}", self.identity_value(value, KIND_TENANT))
    }

    fn scp_query(&self, scp: &DsregcmdScpQueryResult) -> DsregcmdScpQueryResult {
        DsregcmdScpQueryResult {
            scp_found: scp.scp_found,
            tenant_domain: self.identity(&scp.tenant_domain, KIND_TENANT),
            azuread_id: self.identity(&scp.azuread_id, KIND_TENANT),
            keywords: scp.keywords.iter().map(|s| self.scp_keyword(s)).collect(),
            domain_controller: self.identity(&scp.domain_controller, KIND_HOST),
            error: self.text_opt(&scp.error),
        }
    }

    fn event_log_analysis(&self, analysis: &EventLogAnalysis) -> EventLogAnalysis {
        EventLogAnalysis {
            source_kind: analysis.source_kind,
            entries: analysis
                .entries
                .iter()
                .map(|entry| self.event_log_entry(entry))
                .collect(),
            channel_summaries: analysis
                .channel_summaries
                .iter()
                .map(|summary| self.event_log_channel_summary(summary))
                .collect(),
            correlation_links: analysis
                .correlation_links
                .iter()
                .map(|link| self.event_log_correlation_link(link))
                .collect(),
            parsed_file_count: analysis.parsed_file_count,
            total_entry_count: analysis.total_entry_count,
            error_entry_count: analysis.error_entry_count,
            warning_entry_count: analysis.warning_entry_count,
            timestamp_bounds: analysis
                .timestamp_bounds
                .as_ref()
                .map(|bounds| self.timestamp_bounds(bounds)),
            live_query: analysis
                .live_query
                .as_ref()
                .map(|live| self.event_log_live_query(live)),
        }
    }

    fn event_log_entry(&self, entry: &EventLogEntry) -> EventLogEntry {
        EventLogEntry {
            id: entry.id,
            channel: entry.channel.clone(),
            channel_display: self.text(&entry.channel_display),
            provider: self.text(&entry.provider),
            event_id: entry.event_id,
            severity: entry.severity,
            timestamp: self.text(&entry.timestamp),
            computer: self.identity(&entry.computer, KIND_HOST),
            message: self.event_message(&entry.message),
            // A correlation activity id is an event-log correlation key.
            correlation_activity_id: self.text_opt(&entry.correlation_activity_id),
            source_file: self.text(&entry.source_file),
        }
    }

    fn event_log_channel_summary(
        &self,
        summary: &EventLogChannelSummary,
    ) -> EventLogChannelSummary {
        EventLogChannelSummary {
            channel: summary.channel.clone(),
            channel_display: self.text(&summary.channel_display),
            entry_count: summary.entry_count,
            error_count: summary.error_count,
            warning_count: summary.warning_count,
            timestamp_bounds: summary
                .timestamp_bounds
                .as_ref()
                .map(|bounds| self.timestamp_bounds(bounds)),
            source_file: self.text(&summary.source_file),
        }
    }

    fn event_log_correlation_link(
        &self,
        link: &EventLogCorrelationLink,
    ) -> EventLogCorrelationLink {
        EventLogCorrelationLink {
            event_log_entry_id: link.event_log_entry_id,
            linked_intune_event_id: link.linked_intune_event_id,
            linked_diagnostic_id: link.linked_diagnostic_id.clone(),
            correlation_kind: link.correlation_kind,
            time_delta_secs: link.time_delta_secs,
        }
    }

    fn event_log_live_query(&self, live: &EventLogLiveQueryMetadata) -> EventLogLiveQueryMetadata {
        EventLogLiveQueryMetadata {
            attempted_channel_count: live.attempted_channel_count,
            successful_channel_count: live.successful_channel_count,
            channels_with_results_count: live.channels_with_results_count,
            failed_channel_count: live.failed_channel_count,
            per_channel_entry_limit: live.per_channel_entry_limit,
            channels: live
                .channels
                .iter()
                .map(|channel| self.event_log_live_query_channel(channel))
                .collect(),
        }
    }

    fn event_log_live_query_channel(
        &self,
        channel: &EventLogLiveQueryChannelResult,
    ) -> EventLogLiveQueryChannelResult {
        EventLogLiveQueryChannelResult {
            channel: channel.channel.clone(),
            channel_display: self.text(&channel.channel_display),
            channel_path: self.text(&channel.channel_path),
            source_file: self.text(&channel.source_file),
            status: channel.status,
            entry_count: channel.entry_count,
            error_message: self.text_opt(&channel.error_message),
        }
    }

    fn timestamp_bounds(&self, bounds: &IntuneTimestampBounds) -> IntuneTimestampBounds {
        IntuneTimestampBounds {
            first_timestamp: self.text_opt(&bounds.first_timestamp),
            last_timestamp: self.text_opt(&bounds.last_timestamp),
        }
    }
}

/// Read the identity values out of the fields this projection masks as typed
/// fields, so each literal is available for the free-text scrub.
///
/// One list, read twice: a value cannot be masked as a typed field without its
/// literal also being scrubbed out of narrative text.
fn collect_identity_literals(result: &DsregcmdAnalysisResult) -> IdentityLiterals {
    let mut literals = IdentityLiterals::default();
    collect_fact_literals(&result.facts, &mut literals);

    if let Some(enrollment) = &result.enrollment_evidence {
        for entry in &enrollment.enrollments {
            if let Some(upn) = entry.upn.as_deref() {
                literals.push_identifier(upn, KIND_UPN);
            }
        }
    }

    if let Some(active) = &result.active_evidence {
        collect_active_evidence_into(active, &mut literals);
    }

    if let Some(events) = &result.event_log_analysis {
        collect_event_log_into(events, &mut literals);
    }

    literals
}

/// The identity literals one capture's command output contributes.
///
/// A snippet with no publishable facts can still contain repeated identities.
fn capture_literals(capture_output: &str) -> IdentityLiterals {
    let mut literals = IdentityLiterals::default();
    if let Ok(facts) = super::parser::parse_dsregcmd(capture_output) {
        collect_fact_literals(&facts, &mut literals);
    }
    literals.collect_status_identities(capture_output);
    literals
}

/// Typed artifacts can carry identities missing from the assembled evidence.
fn collect_json_identities<'a>(
    value: &'a serde_json::Value,
    scope: JsonScope,
    literals: &mut IdentityLiterals,
    restricted: &mut Vec<&'a str>,
) {
    match value {
        serde_json::Value::String(text) => match scope {
            JsonScope::Host => literals.push_identifier(text, KIND_HOST),
            JsonScope::Tenant => literals.push_identifier(text, KIND_TENANT),
            JsonScope::ScpKeyword => {
                if let Some((_, tenant)) = scp_tenant_keyword(text) {
                    literals.push_identifier(tenant, KIND_TENANT);
                }
            }
            JsonScope::Restricted => restricted.push(text),
            _ => {}
        },
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_identities(item, scope.item(), literals, restricted);
            }
        }
        serde_json::Value::Object(members) => {
            for (key, member) in members {
                collect_json_identities(member, scope.member(key), literals, restricted);
            }
        }
        _ => {}
    }
}

/// Classify assembled evidence first so its typed identities keep their tokens.
/// A JoinInfo key can survive without a corresponding status or SCP field.
fn bundle_projection(
    capture_text: &str,
    evidence: DsregcmdBundleEvidence,
    artifacts: &mut [DsregcmdBundleArtifact],
    evaluated_at: Timestamp,
) -> Result<(Projection, Vec<Option<serde_json::Value>>), String> {
    if capture_text.len() > MAX_REDACTION_TEXT_BYTES
        || artifacts.iter().any(|artifact| {
            artifact.text.len() > MAX_REDACTION_TEXT_BYTES
                && is_status_artifact(&artifact.relative_path)
        })
    {
        return Err("Cannot export status exceeding the redaction limit".into());
    }
    let result = super::analyze_text_with_evidence_preserving_local_values(
        capture_text,
        evidence,
        evaluated_at,
    )
    .map_err(|_| "Cannot export bundle: dsregcmd capture classification failed".to_string())?;
    let mut literals = collect_identity_literals(&result);
    literals.collect_status_identities(capture_text);
    // Break classification ties with the same path keys used for collision checks.
    // Keep decoded JSON indexed by the caller's original artifact positions.
    let mut decoded = vec![None; artifacts.len()];
    let mut ordered: Vec<_> = artifacts.iter_mut().enumerate().collect();
    ordered.sort_by_cached_key(|(_, artifact)| {
        caseless_key(&normalize_artifact_separators(&artifact.relative_path))
    });
    let mut json_order = Vec::new();
    let mut registry_order = Vec::new();
    for (index, artifact) in ordered {
        let path = &artifact.relative_path;
        if is_json_artifact(path) {
            let text = std::mem::take(&mut artifact.text);
            let value = decode_json_artifact(&text).map_err(|_| {
                if path.eq_ignore_ascii_case(EVENTS_ARTIFACT) {
                    "Cannot export malformed dsregcmd-events.json"
                } else {
                    "Cannot export malformed JSON artifact"
                }
            })?;
            json_order.push((JsonScope::artifact(path), index));
            decoded[index] = Some(value);
        } else if is_status_artifact(path) && artifact.text != capture_text {
            literals.collect_status_identities(&artifact.text);
        } else if is_registry_artifact(path) {
            registry_order.push(artifact.text.as_str());
        }
    }
    let mut registry_structure = Vec::new();
    for text in registry_order {
        collect_registry_identities(text, &mut literals, &mut registry_structure)?;
    }
    // The first classification owns the token. Follow assembled evidence order without moving artifacts.
    json_order.sort_by_key(|(scope, _)| match scope {
        JsonScope::Scp => 0,
        JsonScope::Events => 1,
        _ => 2,
    });
    let mut restricted = Vec::new();
    for (scope, index) in json_order {
        if let Some(value) = &decoded[index] {
            collect_json_identities(value, scope, &mut literals, &mut restricted);
        }
    }
    for text in restricted {
        let literal = unquote_address(text.trim());
        let unfolded;
        let literal = if literal.contains("@\n") || literal.contains("@\r") {
            unfolded = literal_chars(literal, true)
                .map(|(_, ch)| ch)
                .collect::<String>();
            unfolded.as_str()
        } else {
            literal
        };
        if literal.is_empty() {
            continue;
        }
        let key = caseless_key(&canonical_identity(literal));
        if !literals.values.contains_key(&key) {
            literals.insert(
                literal,
                KIND_RESTRICTED,
                literal.len() < MIN_UNBOUNDED_LITERAL_BYTES,
            );
        }
        let entry = literals.values.get_mut(&key).expect("registered literal");
        if entry.protect_address {
            // The address guard must see short suffixes before deciding whether
            // a longer classified address already covers them.
            entry.requires_boundary = false;
        } else {
            literals.restricted.insert(key);
        }
    }
    // The registry and task readers require GUIDs. A file cannot carry the
    // separate masked matches available to the in-memory analysis.
    let projection = Projection { literals };
    if registry_structure
        .into_iter()
        .any(|name| projection.text(name) != name)
    {
        return Err("Cannot export bundle without preserving registry names".into());
    }
    if !projection.masked_enrollment_keys(&result).is_empty() {
        return Err(
            "Cannot export bundle without losing enrollment evidence during masking".into(),
        );
    }
    Ok((projection, decoded))
}

/// Classify fields only under the exact CurrentVersion key or an immediate JoinInfo child.
fn collect_registry_identities<'a>(
    text: &'a str,
    literals: &mut IdentityLiterals,
    structure: &mut Vec<&'a str>,
) -> Result<(), String> {
    use regex::Regex;
    use std::sync::LazyLock;

    const INVALID: &str = "Cannot export bundle with a malformed JoinInfo registry key";
    const KIND: &str = "joininfo";
    static ROOT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i-u)(?:HKEY_LOCAL_MACHINE|HKLM)\\SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo\\")
            .expect("JoinInfo registry root")
    });
    static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A(?:[[:xdigit:]]{8}(?:-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}|[[:xdigit:]]{40}|[[:xdigit:]]{64})\z")
            .expect("JoinInfo GUID or certificate thumbprint")
    });

    fn component(part: &str) -> Result<&str, &'static str> {
        let value = part
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .unwrap_or(part);
        if value.is_empty() {
            return Err(INVALID);
        }
        // An earlier export may have masked the same identity at any depth.
        if value.contains(['[', ']'])
            && (!value.starts_with('[')
                || !value.ends_with(']')
                || redact_field_value(KIND, value) != value)
        {
            return Err(INVALID);
        }
        Ok(value)
    }

    let mut in_joininfo_child = false;
    let mut in_current_version = false;
    for line in text.trim_start_matches('\u{feff}').lines().map(str::trim) {
        if line.starts_with('[') {
            in_joininfo_child = false;
            in_current_version = line.eq_ignore_ascii_case(
                r"[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion]",
            ) || line
                .eq_ignore_ascii_case(r"[HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion]");
            if in_current_version {
                structure.push(line);
                continue;
            }
        } else if in_joininfo_child || in_current_version {
            let (name, raw) = line.split_once('=').unwrap_or((line, ""));
            let name = name.trim();
            if in_current_version && name.starts_with('"') {
                structure.push(name);
            }
            let kind = if in_joininfo_child && name.eq_ignore_ascii_case("\"IdpDomain\"") {
                Some(KIND_TENANT)
            } else if in_joininfo_child && name.eq_ignore_ascii_case("\"UserEmail\"") {
                Some(KIND_UPN)
            } else if in_current_version && is_registration_field(name) {
                Some("sensitive")
            } else {
                None
            };
            if let Some(kind) = kind {
                if in_joininfo_child {
                    structure.push(name);
                }
                let value = registry_string(raw)
                    .ok_or("Cannot export an invalid registry identity")?
                    .trim();
                if value.is_empty() || redact_field_value(kind, value) == value {
                    continue;
                }
                if value.len() < MIN_SCRUBBED_IDENTIFIER_BYTES {
                    return Err("Cannot export a short registry identity".into());
                }
                literals.push_identifier(value, kind);
                continue;
            }
        }
        let Some(root) = ROOT.find(line) else {
            continue;
        };
        if !matches!(line[..root.start()].trim_end(), "[" | "[-") {
            return Err(INVALID.into());
        }
        structure.push(&line[..root.end()]);
        let path = line[root.end()..]
            .strip_suffix(']')
            .ok_or(INVALID)?
            .trim_end();
        let mut parts = path.split('\\');
        let id = component(parts.next().ok_or(INVALID)?)?;
        in_joininfo_child = parts.clone().next().is_none();
        for part in parts {
            component(part)?;
        }
        if id.starts_with('[') {
            continue;
        }
        if !IDENTIFIER.is_match(id) {
            return Err(INVALID.into());
        }
        literals.push_identifier(id, KIND);
    }
    Ok(())
}

fn collect_fact_literals(facts: &DsregcmdFacts, literals: &mut IdentityLiterals) {
    // The tenant name is a display name -- a label someone chose, which may be a
    // short ordinary word -- and is the one field here whose shape says nothing
    // about whether the text is an identity.
    if let Some(value) = facts.tenant_details.tenant_name.as_deref() {
        literals.push_display_name(value, KIND_TENANT);
    }

    for (value, kind) in [
        (facts.tenant_details.tenant_id.as_deref(), KIND_TENANT),
        (facts.tenant_details.domain_name.as_deref(), KIND_TENANT),
        (facts.device_details.device_id.as_deref(), KIND_DEVICE),
        (facts.device_details.thumbprint.as_deref(), KIND_THUMBPRINT),
        (facts.diagnostics.user_identity.as_deref(), KIND_UPN),
    ] {
        if let Some(value) = value {
            literals.push_identifier(value, kind);
        }
    }
}

fn collect_active_evidence_into(
    evidence: &DsregcmdActiveEvidence,
    literals: &mut IdentityLiterals,
) {
    if let Some(scp) = &evidence.scp_query {
        if let Some(domain) = scp.tenant_domain.as_deref() {
            literals.push_identifier(domain, KIND_TENANT);
        }
        if let Some(azuread_id) = scp.azuread_id.as_deref() {
            literals.push_identifier(azuread_id, KIND_TENANT);
        }
        if let Some(controller) = scp.domain_controller.as_deref() {
            literals.push_identifier(controller, KIND_HOST);
        }
        for keyword in &scp.keywords {
            if let Some((_, value)) = scp_tenant_keyword(keyword) {
                literals.push_identifier(value, KIND_TENANT);
            }
        }
    }
}

fn collect_event_log_into(analysis: &EventLogAnalysis, literals: &mut IdentityLiterals) {
    for entry in &analysis.entries {
        if let Some(computer) = entry.computer.as_deref() {
            literals.push_identifier(computer, KIND_HOST);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            analyze_text, analyze_text_preserving_local_values, analyze_text_with_evidence,
            models::{
                DsregcmdActiveEvidence, DsregcmdAnalysisResult, DsregcmdBundleEvidence,
                DsregcmdEnrollmentEntry, DsregcmdEnrollmentEvidence, DsregcmdScpQueryResult,
            },
        },
        redacted_bundle_artifacts, redacted_status_text, DsregcmdBundleArtifact, IdentityLiterals,
        KIND_HOST, KIND_TENANT,
    };
    use crate::intune::apps::windows::ime::models::{
        EventLogAnalysis, EventLogAnalysisSource, EventLogChannel, EventLogEntry, EventLogSeverity,
    };
    use jiff::{SignedDuration, Timestamp};

    fn evaluated_at() -> Timestamp {
        "2026-03-10T10:30:00Z"
            .parse()
            .expect("fixed fixture evaluation instant")
    }

    /// A capture carrying one identifier of every class this projection masks.
    const IDENTITY_CAPTURE: &str = r#"
 AzureAdJoined : YES
 DomainJoined : YES
 TenantId : 8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90
 TenantName : contoso.onmicrosoft.com
 DomainName : corp.contoso.com
 DeviceId : 4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b
 Thumbprint : 8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D
 User Identity : adele.vance@contoso.onmicrosoft.com
 User Context : SYSTEM
"#;

    /// The same, with the identity shape the built-in-Administrator rule reads.
    const SID_CAPTURE: &str = r#"
 AzureAdJoined : NO
 DomainJoined : YES
 TenantId : 8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90
 DeviceId : 4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b
 User Identity : S-1-5-21-3623811015-3361044348-30300820-500
"#;

    const USER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-500";

    const PLANTED_IDENTIFIERS: &[(&str, &str)] = &[
        ("tenant id", "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90"),
        ("tenant domain", "contoso.onmicrosoft.com"),
        ("on-premises domain", "corp.contoso.com"),
        ("device id", "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b"),
        (
            "certificate thumbprint",
            "8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D",
        ),
        ("user principal name", "adele.vance@contoso.onmicrosoft.com"),
    ];

    /// The canary: the unprojected analysis is crate-internal, so proving that
    /// each planted value really does reach the analysis as that identifier —
    /// rather than the export assertion passing because the fixture stopped
    /// carrying it — can only be asserted from inside.
    #[test]
    fn the_unprojected_analysis_carries_every_identity_the_projection_masks() {
        let local = json(
            &analyze_text_preserving_local_values(IDENTITY_CAPTURE, evaluated_at())
                .expect("parses"),
        );
        let published = json(&analyze_text(IDENTITY_CAPTURE, evaluated_at()).expect("parses"));

        for (label, marker) in PLANTED_IDENTIFIERS {
            assert!(
                local.contains(marker),
                "the fixture no longer reaches the analysis as the {label}; the export check is vacuous"
            );
            assert!(
                !published.contains(marker),
                "the published analysis leaks the {label} ({marker})"
            );
        }
    }

    /// Rules that read an identifier's shape rather than its presence run on the
    /// unprojected values, so masking a value must not cost the diagnosis it
    /// produced. This is why the assembly lives here instead of in a caller.
    #[test]
    fn a_sid_user_identity_is_masked_without_losing_the_diagnosis_it_produced() {
        let local =
            analyze_text_preserving_local_values(SID_CAPTURE, evaluated_at()).expect("parses");
        let published = analyze_text(SID_CAPTURE, evaluated_at()).expect("parses");

        assert!(
            local
                .diagnostics
                .iter()
                .any(|issue| issue.id == "builtin-admin-cannot-join"),
            "the SID no longer reaches the built-in-Administrator rule"
        );
        assert!(
            !json(&published).contains(USER_SID),
            "the published analysis leaks the user SID ({USER_SID})"
        );
        assert!(
            published
                .diagnostics
                .iter()
                .any(|issue| issue.id == "builtin-admin-cannot-join"),
            "the diagnosis the raw SID produced was lost when the value was masked"
        );
    }

    #[test]
    fn projecting_does_not_drop_or_rename_a_diagnostic() {
        let local =
            analyze_text_preserving_local_values(IDENTITY_CAPTURE, evaluated_at()).expect("parses");
        let published = analyze_text(IDENTITY_CAPTURE, evaluated_at()).expect("parses");

        let local_ids = diagnostic_ids(&local);
        let published_ids = diagnostic_ids(&published);

        assert!(!local_ids.is_empty(), "the fixture produced no diagnostics");
        assert_eq!(local_ids, published_ids);
    }

    /// The capture text is the analyzer's input and keeps its values, so the
    /// projection of it is a separate entry point with the same classification.
    #[test]
    fn the_projected_status_text_keeps_the_capture_and_loses_the_identities() {
        let projected = redacted_status_text(IDENTITY_CAPTURE);

        for (label, marker) in PLANTED_IDENTIFIERS {
            assert!(
                !projected.contains(marker),
                "the projected status text leaks the {label} ({marker})"
            );
        }
        assert!(
            projected.contains("AzureAdJoined : YES")
                && projected.contains("User Context : SYSTEM"),
            "over-masking: the capture's own content was lost: {projected}"
        );
    }

    /// A classified literal whose letters are not all ASCII must still match the
    /// narrative spelling of it that differs only in case, or the export carries
    /// the identifier after all — the shared grammar masks only shapes it
    /// recognizes, and a bare display name is not one.
    #[test]
    fn a_non_ascii_identity_is_scrubbed_whatever_its_case_in_the_narrative() {
        let capture = " TenantName : Ünïcode.Example\n \
                       Server Message : discovery failed for ünïcode.example\n";
        let projected = redacted_status_text(capture);

        assert!(
            !projected.contains("Ünïcode") && !projected.contains("ünïcode"),
            "a differently-cased spelling of a non-ASCII identity survived: {projected:?}"
        );
        assert!(
            projected.matches("[tenant:").count() == 2,
            "expected both spellings at the typed token: {projected:?}"
        );
        assert!(
            projected.contains("discovery failed for"),
            "over-masking: the narrative around the identity was lost: {projected:?}"
        );
    }

    /// One canonical identity reaches exactly one token, whichever spelling the
    /// capture used and wherever it appears. Two typed fields that spell the same
    /// identity differently, plus a narrative mention, must all carry the same
    /// token — otherwise the export shows one tenant as two.
    #[test]
    fn one_identity_reaches_one_token_whatever_its_case() {
        let capture = " TenantName : ÉLODIE.Example\n \
                       DomainName : élodie.example\n \
                       Server Message : retry against ÉLODIE.Example failed\n";
        let published = json(&analyze_text(capture, evaluated_at()).expect("parses"));

        let tokens = tokens_of_kind(&published, "tenant");
        assert_eq!(
            tokens.len(),
            3,
            "expected both typed fields and the narrative to be masked: {published}"
        );
        assert!(
            tokens.iter().all(|token| *token == tokens[0]),
            "one identity reached more than one token: {tokens:?}"
        );
    }

    /// A missing value is reported as missing, not as a masked identity.
    ///
    /// The evidence for the `missing-tenant` diagnostic is the analyzer's own
    /// render of an absent field. If the projection masks that render, the export
    /// contradicts itself — the rule says the capture held no `TenantId` while
    /// the evidence shows a tenant token — and it invents an identity the device
    /// never presented.
    #[test]
    fn a_missing_value_is_evidence_of_absence_not_a_masked_identity() {
        let published = analyze_text(" AzureAdJoined : NO\n DomainJoined : NO\n", evaluated_at())
            .expect("a capture with no tenant or device id analyzes");

        let missing_tenant = published
            .diagnostics
            .iter()
            .find(|issue| issue.id == "missing-tenant")
            .expect("the missing tenant id is diagnosed");

        assert_eq!(missing_tenant.evidence, vec!["TenantId: (missing)"]);
        assert!(
            !json(&published).contains("[tenant:"),
            "the export claims a tenant identity the capture never held: {}",
            json(&published)
        );
    }

    /// One text reaches one token even when two fields classify it under two
    /// kinds.
    ///
    /// A four-byte domain is still a domain.
    ///
    /// The field said so. Before this, `corp` was masked in its typed field while
    /// a sentence naming it kept the value verbatim, so one export carried two
    /// contradictory statements about the same identity.
    #[test]
    fn an_identifier_below_the_display_floor_is_scrubbed() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("corp", KIND_TENANT);

        let token = literals
            .token_for("corp")
            .expect("the domain was classified");
        assert!(token.starts_with("[tenant:"), "the field names it: {token}");
        assert_eq!(
            literals.scrub("The device is joined to corp."),
            format!("The device is joined to {token}."),
        );
    }

    /// Two characters are still too few, whatever the field says.
    ///
    /// The floor that protects prose from `ad` is the reason the display-name
    /// rule exists at all, and an identifier field does not lift it far enough to
    /// lose that: every occurrence of those two characters in a capture would be
    /// rewritten otherwise.
    #[test]
    fn a_short_identifier_below_the_identifier_floor_keeps_the_floor() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("ad", KIND_TENANT);

        assert_eq!(literals.values.len(), 0, "nothing was classified");
        assert_eq!(literals.token_for("ad"), None);
    }

    /// Token-shaped input is source, including uppercase hash spellings.
    #[test]
    fn a_span_with_uppercase_hex_is_not_a_token() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("deadbeef", KIND_HOST);

        let scrubbed = literals.scrub("seen at [host:DEADBEEFDEADBEEF] here");

        // A case-sensitive `contains("dead")` passed on "DEADBEEF" without the
        // span ever being scrubbed: the assertion has to look for what would
        // survive, in the spelling it would survive in.
        assert!(
            !scrubbed.to_ascii_lowercase().contains("deadbeefdeadbeef"),
            "a span the grammar would not mint must not shield its contents: {scrubbed}"
        );
    }

    /// Malformed token-shaped source has no exemption either.
    #[test]
    fn a_span_the_grammar_would_not_mint_is_scrubbed() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("deadbeef", KIND_HOST);

        let scrubbed = literals.scrub("seen at [_:deadbeefdeadbeef] here");

        assert!(
            !scrubbed.contains("deadbeef"),
            "a spelling the grammar would not mint is not a token: {scrubbed}"
        );
    }

    #[test]
    fn raw_token_spelling_never_grants_an_exemption() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("deadbeef", KIND_HOST);
        let token = literals.token_for("deadbeef").unwrap();
        for kind in ["host", "unknown", "", "_", "HOST"] {
            for body in ["deadbeefdeadbeef", "DEADBEEFDEADBEEF"] {
                assert_eq!(
                    literals.scrub(&format!("é [{kind}:{body}] deadbeef τέλος")),
                    format!("é [{kind}:{token}{token}] {token} τέλος"),
                );
            }
        }
    }

    /// A token-kind word is scrubbed in raw source, while an actual emission
    /// from the shared grammar survives the same invocation.
    #[test]
    fn a_short_identifier_does_not_rewrite_a_replacement_token() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("host", KIND_HOST);
        let token = literals.token_for("host").unwrap().to_owned();
        let generated = super::redact_text("DeviceName=fixture-device");
        let raw = generated.strip_prefix("DeviceName=").unwrap();
        let text = format!(
            "{}host {raw}; DeviceName=fixture-device; host",
            "[".repeat(64)
        );
        let expected = format!(
            "{}{token} {}; {generated}; {token}",
            "[".repeat(64),
            raw.replacen("host", &token, 1),
        );
        assert_eq!(super::Projection { literals }.text(&text), expected);
    }

    #[test]
    fn raw_token_lookalike_reaches_the_parser_before_projection() {
        let capture = format!(
            "{}\n Server Message : seen at [host:deadbeefdeadbeef] here\n",
            IDENTITY_CAPTURE.replace("corp.contoso.com", "deadbeef"),
        );
        let evaluated_at = "2025-01-01T00:00:00Z".parse().expect("valid fixture time");
        let raw =
            analyze_text_preserving_local_values(&capture, evaluated_at).expect("capture parses");
        assert_eq!(
            raw.facts.tenant_details.domain_name.as_deref(),
            Some("deadbeef")
        );
        assert_eq!(
            raw.facts.registration.server_message.as_deref(),
            Some("seen at [host:deadbeefdeadbeef] here")
        );
    }

    /// A display name shorter than the floor is still left alone in prose.
    ///
    /// `Acme` is as likely to be an ordinary word as a tenant name, so the floor
    /// stays: the field is masked because the classification is sound, and the
    /// narrative is not mangled for a value the floor cannot tell from prose.
    #[test]
    fn a_display_name_shorter_than_the_floor_keeps_the_floor() {
        let mut literals = IdentityLiterals::default();
        literals.push_display_name("Acme", KIND_TENANT);

        assert_eq!(literals.values.len(), 0, "nothing was classified");
        assert_eq!(literals.token_for("Acme"), None);
    }

    /// The kind is a property of the *field*; the token is a property of the
    /// *value*, and a narrative mention carries no field at all. Keying the table
    /// by kind would leave a mention of `contoso.example` in prose choosing
    /// between a `[tenant:…]` and a `[host:…]` token with no field to decide it,
    /// which is the one-identity-two-tokens failure this table exists to prevent.
    /// So the field that classifies a value first decides its token, and a later
    /// field holding the same value follows it rather than minting a second.
    /// A host value also derives its short form, which is a second entry on
    /// purpose — they are two different literals naming one machine. What must
    /// not happen is two entries for the *same* text.
    #[test]
    fn one_text_reaches_one_token_when_two_kinds_classify_it() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("contoso.example", KIND_TENANT);
        literals.push_identifier("contoso.example", KIND_HOST);

        let token = literals
            .token_for("contoso.example")
            .expect("the domain was classified");
        assert_eq!(
            literals
                .values
                .values()
                .filter(|entry| entry.canonical == "contoso.example")
                .count(),
            1,
            "one text, one entry"
        );
        assert!(
            token.starts_with("[tenant:"),
            "the first classification names the token: {token}"
        );
        assert_eq!(
            literals.token_for("CONTOSO.Example"),
            Some(token),
            "another casing follows the same token"
        );
        assert_eq!(
            literals.token_for("contoso"),
            Some(token),
            "the short form derived from the host reaches the token of the value it came from, \
             rather than minting a second token for one machine"
        );
    }

    /// `ΣΟΦΟΥΣ.Example` in capitals: `Σ` U+03A3, `Ο` U+039F, `Φ` U+03A6,
    /// `Υ` U+03A5, and a final `Σ` U+03A3 that the narrative renders as `ς`.
    const CAPITAL_SIGMA_IDENTITY: &str = "\u{3A3}\u{39F}\u{3A6}\u{39F}\u{3A5}\u{3A3}.Example";

    /// The same name written in lower case with Greek's final sigma: it ends in
    /// `ς` U+03C2, which lowercasing `Σ` never produces.
    const FINAL_SIGMA_NARRATIVE: &str = "\u{3C3}\u{3BF}\u{3C6}\u{3BF}\u{3C5}\u{3C2}.example";

    /// `Σ` and final `ς` are caseless-equal, but they are two different
    /// lowercase letters, so a comparison that only folds down keeps them apart
    /// and the narrative spelling of the identity survives.
    #[test]
    fn a_final_sigma_narrative_reaches_the_capital_sigma_token() {
        let capture = format!(
            " TenantName : {CAPITAL_SIGMA_IDENTITY}\n \
               Server Message : discovery failed for {FINAL_SIGMA_NARRATIVE}\n"
        );
        let projected = redacted_status_text(&capture);

        assert!(
            !projected.contains(CAPITAL_SIGMA_IDENTITY)
                && !projected.contains(FINAL_SIGMA_NARRATIVE),
            "a sigma spelling of one identity survived: {projected:?}"
        );
        let tokens = tokens_of_kind(&projected, "tenant");
        assert_eq!(
            tokens.len(),
            2,
            "expected both spellings at the typed token: {projected:?}"
        );
        assert!(
            tokens.iter().all(|token| *token == tokens[0]),
            "one identity reached more than one token: {tokens:?}"
        );
    }

    /// `İSTANBUL-PC` with the precomposed dotted capital I, which is U+0130.
    const DOTTED_CAPITAL_IDENTITY: &str = "\u{130}STANBUL-PC";

    /// The same name written with the capital I intact but lower case: `İ` then
    /// `stanbul-pc`. This is the spelling the identity's own lowercasing does not
    /// produce, so matching it needs the precomposed character understood as the
    /// sequence its case mapping stands for.
    const PRECOMPOSED_NARRATIVE: &str = "\u{130}stanbul-pc";

    /// The same name with that character's decomposition written out: `i`
    /// followed by U+0307, which is what lowercasing U+0130 produces.
    const DECOMPOSED_NARRATIVE: &str = "i\u{307}stanbul-pc";

    /// A character whose case mapping is a sequence must match the other side
    /// spelling that sequence out, in either direction, or the precomposed and
    /// decomposed spellings of one identity are two identities to this
    /// projection. A device name is where this lane meets a value like
    /// `İSTANBUL-PC`: the computer an event log record was written on, and the
    /// same name spelled inside the record's message.
    #[test]
    fn a_dotted_capital_i_reaches_one_token_whichever_way_it_is_spelled() {
        let events = EventLogAnalysis {
            source_kind: EventLogAnalysisSource::Live,
            entries: vec![EventLogEntry {
                id: 1,
                channel: EventLogChannel::AadOperational,
                channel_display: "AAD Operational".to_string(),
                provider: "Microsoft-Windows-AAD".to_string(),
                event_id: 1103,
                severity: EventLogSeverity::Error,
                timestamp: "2026-08-26T09:15:00Z".to_string(),
                computer: Some(DOTTED_CAPITAL_IDENTITY.to_string()),
                message: format!(
                    "registration failed on {PRECOMPOSED_NARRATIVE} and again on {DECOMPOSED_NARRATIVE}"
                ),
                correlation_activity_id: None,
                source_file: "AAD.evtx".to_string(),
            }],
            ..EventLogAnalysis::default()
        };
        let evidence = DsregcmdBundleEvidence {
            event_log_analysis: Some(events),
            ..DsregcmdBundleEvidence::default()
        };
        let published = {
            let analysis = analyze_text_with_evidence(IDENTITY_CAPTURE, evidence, evaluated_at())
                .expect("the dsregcmd capture analyzes");
            serde_json::to_string(&analysis).expect("a dsregcmd analysis serializes")
        };

        assert!(
            !published.contains(DOTTED_CAPITAL_IDENTITY)
                && !published.contains(PRECOMPOSED_NARRATIVE)
                && !published.contains(DECOMPOSED_NARRATIVE),
            "a dotted-I spelling of one identity survived: {published}"
        );
        let tokens = tokens_of_kind(&published, "host");
        assert_eq!(
            tokens.len(),
            3,
            "expected the typed host and both message spellings masked: {published}"
        );
        assert!(
            tokens.iter().all(|token| *token == tokens[0]),
            "one identity reached more than one token: {tokens:?}"
        );
    }

    /// The boundary of the rule above, asserted rather than assumed.
    ///
    /// A pair only bridges when the case mapping of one side spells the other
    /// out. `ß` (U+00DF) and `SS` do not: one character cannot be matched
    /// against two, and `ß`'s uppercase is `SS` while `S`'s is `S`, so neither
    /// the character comparison nor the mapping consumption reaches it. The
    /// same holds for the `ﬀ`-style ligatures and for text that differs by
    /// normalization rather than by case (`é` written as `e` plus U+0301).
    /// Closing those needs a case folding or normalization table — a dependency
    /// this crate does not have and should not acquire for this — so the
    /// limitation is pinned here instead of being implied.
    #[test]
    fn a_length_changing_case_pair_stays_out_of_reach() {
        let capture = " TenantName : Straße.Example\n \
                       Server Message : retry against strasse.example failed\n";
        let projected = redacted_status_text(capture);

        assert!(
            !projected.contains("Straße.Example"),
            "the typed field itself must still be masked: {projected:?}"
        );
        assert!(
            projected.contains("strasse.example"),
            "this pair is covered after all; the limitation note and this test need updating: {projected:?}"
        );
    }

    // -----------------------------------------------------------------------
    // The bundle hand-off (issue #628)
    // -----------------------------------------------------------------------

    const BUNDLE_TENANT_ID: &str = "8f9b2b41-1c0d-4f3a-9a1b-7d2e5c6f8a90";
    const BUNDLE_TENANT_DOMAIN: &str = "contoso.onmicrosoft.com";
    const BUNDLE_ON_PREMISES_DOMAIN: &str = "corp.contoso.com";
    const BUNDLE_DEVICE_ID: &str = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
    const BUNDLE_THUMBPRINT: &str = "8E1B0C4A5D6F70819A2B3C4D5E6F70819A2B3C4D";
    const BUNDLE_ENROLLMENT_UPN: &str = "bruno.diaz@contoso.onmicrosoft.com";
    const BUNDLE_ENROLLMENT_GUID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const BUNDLE_EVENT_COMPUTER: &str = "HELPDESK-LAPTOP01.corp.contoso.com";

    /// The tenant id sits in the bundle three times, and only one of them is a
    /// labelled field: `TenantId :` in the command output, the unlabelled
    /// registry key path under `JoinInfo`, and the SCP query's directory id.
    const BUNDLE_TENANT_ID_OCCURRENCES: usize = 3;

    /// Each identifier the hand-off is required to keep out of a shareable
    /// artefact, with the class it belongs to for the failure message.
    const BUNDLE_IDENTIFIERS: &[(&str, &str)] = &[
        ("tenant id", BUNDLE_TENANT_ID),
        ("tenant domain", BUNDLE_TENANT_DOMAIN),
        ("on-premises domain", BUNDLE_ON_PREMISES_DOMAIN),
        ("device id", BUNDLE_DEVICE_ID),
        ("certificate thumbprint", BUNDLE_THUMBPRINT),
        ("enrollment user principal name", BUNDLE_ENROLLMENT_UPN),
        ("event log computer name", BUNDLE_EVENT_COMPUTER),
        ("user SID", USER_SID),
    ];

    /// An already joined device can mask the built-in Administrator SID without
    /// losing a diagnosis. The refusal test changes only the Azure AD join flag.
    fn bundle_capture() -> String {
        format!(
            "\n AzureAdJoined : YES\n \
             DomainJoined : YES\n \
             TenantId : {BUNDLE_TENANT_ID}\n \
             TenantName : {BUNDLE_TENANT_DOMAIN}\n \
             DomainName : {BUNDLE_ON_PREMISES_DOMAIN}\n \
             DeviceId : {BUNDLE_DEVICE_ID}\n \
             Thumbprint : {BUNDLE_THUMBPRINT}\n \
             User Identity : {USER_SID}\n \
             User Context : SYSTEM\n"
        )
    }

    /// A capture bundle as the hand-off sees it: the command output and every
    /// evidence file, each still carrying what the capture printed.
    ///
    /// The evidence files are where the command output does not reach — the
    /// enrollment UPN, the SCP tenant domain and directory id, and the computer
    /// an event was logged on — because the shaped grammar cannot mask a value
    /// it has no label for, and a bare GUID is deliberately left visible.
    fn unprojected_bundle_artifacts() -> Vec<DsregcmdBundleArtifact> {
        vec![
            DsregcmdBundleArtifact {
                relative_path: "manifest.json".to_string(),
                text: "{\n  \"manifestPath\": \"manifest.json\",\n  \"source\": \"live-dsregcmd-capture\"\n}\n"
                    .to_string(),
            },
            DsregcmdBundleArtifact {
                relative_path: "evidence/command-output/dsregcmd-status.txt".to_string(),
                text: bundle_capture(),
            },
            DsregcmdBundleArtifact {
                relative_path: "evidence/registry/cdj-joininfo.reg".to_string(),
                text: format!(
                    "Windows Registry Editor Version 5.00\n\n\
                     [HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\CloudDomainJoin\\JoinInfo\\{BUNDLE_TENANT_ID}]\n\
                     \"UserEmail\"=\"{BUNDLE_ENROLLMENT_UPN}\"\n\
                     \"IdpDomain\"=\"{BUNDLE_TENANT_DOMAIN}\"\n"
                ),
            },
            DsregcmdBundleArtifact {
                relative_path: "evidence/registry/enrollments.reg".to_string(),
                text: format!(
                    "Windows Registry Editor Version 5.00\n\n\
                     [HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Enrollments\\{{{BUNDLE_ENROLLMENT_GUID}}}]\n\
                     \"UPN\"=\"{BUNDLE_ENROLLMENT_UPN}\"\n"
                ),
            },
            DsregcmdBundleArtifact {
                relative_path: "evidence/connectivity/scp-query.json".to_string(),
                text: format!(
                    "{{\n  \"scpFound\": true,\n  \"tenantDomain\": \"{BUNDLE_TENANT_DOMAIN}\",\n  \"azureadId\": \"{BUNDLE_TENANT_ID}\",\n  \"domainController\": \"dc1.{BUNDLE_ON_PREMISES_DOMAIN}\"\n}}\n"
                ),
            },
            DsregcmdBundleArtifact {
                relative_path: "evidence/event-logs/dsregcmd-events.json".to_string(),
                text: format!(
                    "{{\n  \"entries\": [\n    {{\n      \"computer\": \"{BUNDLE_EVENT_COMPUTER}\",\n      \"message\": \"registration failed for {BUNDLE_ENROLLMENT_UPN}\"\n    }}\n  ]\n}}\n"
                ),
            },
        ]
    }

    /// The typed evidence the same files deserialize into, as the application
    /// reads it back before analyzing.
    fn bundle_evidence() -> DsregcmdBundleEvidence {
        DsregcmdBundleEvidence {
            enrollment_evidence: Some(DsregcmdEnrollmentEvidence {
                enrollment_count: 1,
                enrollments: vec![DsregcmdEnrollmentEntry {
                    guid: Some(BUNDLE_ENROLLMENT_GUID.to_string()),
                    upn: Some(BUNDLE_ENROLLMENT_UPN.to_string()),
                    provider_id: Some("MS DM Server".to_string()),
                    enrollment_state: Some(1),
                }],
            }),
            active_evidence: Some(DsregcmdActiveEvidence {
                connectivity_tests: Vec::new(),
                scp_query: Some(DsregcmdScpQueryResult {
                    scp_found: true,
                    tenant_domain: Some(BUNDLE_TENANT_DOMAIN.to_string()),
                    azuread_id: Some(BUNDLE_TENANT_ID.to_string()),
                    keywords: Vec::new(),
                    domain_controller: Some(format!("dc1.{BUNDLE_ON_PREMISES_DOMAIN}")),
                    error: None,
                }),
            }),
            event_log_analysis: Some(EventLogAnalysis {
                source_kind: EventLogAnalysisSource::Live,
                entries: vec![EventLogEntry {
                    id: 1,
                    channel: EventLogChannel::AadOperational,
                    channel_display: "AAD Operational".to_string(),
                    provider: "Microsoft-Windows-AAD".to_string(),
                    event_id: 1103,
                    severity: EventLogSeverity::Error,
                    timestamp: "2026-08-26T09:15:00Z".to_string(),
                    computer: Some(BUNDLE_EVENT_COMPUTER.to_string()),
                    message: format!("registration failed for {BUNDLE_ENROLLMENT_UPN}"),
                    correlation_activity_id: None,
                    source_file: "AAD.evtx".to_string(),
                }],
                ..EventLogAnalysis::default()
            }),
            ..DsregcmdBundleEvidence::default()
        }
    }

    fn joined_artifact_text(artifacts: &[DsregcmdBundleArtifact]) -> String {
        artifacts
            .iter()
            .map(|artifact| artifact.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The canary: the fixture really does carry each identifier in cleartext
    /// before the projection, so the hand-off assertion below cannot pass
    /// vacuously because a value stopped being planted.
    #[test]
    fn the_unprojected_bundle_carries_every_identifier_the_hand_off_must_mask() {
        let raw = joined_artifact_text(&unprojected_bundle_artifacts());

        for (label, marker) in BUNDLE_IDENTIFIERS {
            assert!(
                raw.to_lowercase().contains(&marker.to_lowercase()),
                "the bundle fixture no longer carries the {label}"
            );
        }
        assert_eq!(
            raw.matches(BUNDLE_TENANT_ID).count(),
            BUNDLE_TENANT_ID_OCCURRENCES,
            "the fixture no longer plants the tenant id in all three shapes the hand-off has to cover"
        );
    }

    #[test]
    fn bundle_analysis_and_projection_share_the_evaluation_instant() {
        use super::super::analyze_text_with_evidence_preserving_local_values;
        use super::super::models::DsregcmdCaptureConfidence::{High, Low, Medium};

        // The fixed recent-interactive exemplar in dsregcmd_evaluation_clock.rs.
        let capture = "\n AzureAdJoined : YES\n DomainJoined : YES\n AzureAdPrt : YES\n AzureAdPrtUpdateTime : 2026-03-10 10:30:00.000 UTC\n Client Time : 2026-03-10 10:30:00.000 UTC\n User Context : UN-ELEVATED User\n SessionIsNotRemote : YES\n";
        for (elapsed_minutes, expected) in [(0, High), (16, Medium), (1441, Low)] {
            let instant = evaluated_at() + SignedDuration::from_secs(elapsed_minutes * 60);
            let local = analyze_text_with_evidence_preserving_local_values(
                capture,
                bundle_evidence(),
                instant,
            )
            .expect("local capture analyzes");
            let published = analyze_text_with_evidence(capture, bundle_evidence(), instant)
                .expect("published capture analyzes");
            assert_eq!(local.derived.capture_confidence, expected);
            assert_eq!(published.derived.capture_confidence, expected);
            assert_eq!(diagnostic_ids(&local), diagnostic_ids(&published));

            let artifact = DsregcmdBundleArtifact {
                relative_path: "evidence/command-output/dsregcmd-status.txt".to_string(),
                text: capture.to_string(),
            };
            let projected = redacted_bundle_artifacts(
                capture,
                bundle_evidence(),
                vec![artifact.clone()],
                instant,
            )
            .expect("bundle projects");
            let repeated =
                redacted_bundle_artifacts(capture, bundle_evidence(), vec![artifact], instant)
                    .expect("bundle projects repeatedly");
            assert_eq!(projected[0].text, repeated[0].text);
            let reopened =
                analyze_text_with_evidence(&projected[0].text, bundle_evidence(), instant)
                    .expect("projected capture analyzes");
            assert_eq!(reopened.derived.capture_confidence, expected);
            assert_eq!(diagnostic_ids(&published), diagnostic_ids(&reopened));
        }
    }

    /// The acceptance criteria's first half: the shareable artefact carries no
    /// cleartext tenant id, domain, device id, thumbprint, user principal name
    /// or SID — including the occurrences no shaped rule reaches.
    #[test]
    fn bundle_publication_refuses_unclassifiable_capture_text() {
        // Derive an invalid capture from the existing exemplar by keeping only
        // its headings. Evidence still contains identities that shaped masking
        // cannot discover without the assembled classification.
        let headings = bundle_capture()
            .lines()
            .filter(|line| !line.contains(':'))
            .collect::<Vec<_>>()
            .join("\n");
        for capture in [headings.as_str(), "", " \n\t"] {
            let result = redacted_bundle_artifacts(
                capture,
                bundle_evidence(),
                unprojected_bundle_artifacts(),
                evaluated_at(),
            );
            assert!(
                result.is_err(),
                "unclassified evidence must not be published"
            );
        }
    }

    #[test]
    fn minimal_capture_still_classifies_optional_bundle_evidence() {
        let projected = redacted_bundle_artifacts(
            "AzureAdJoined : YES",
            bundle_evidence(),
            unprojected_bundle_artifacts(),
            evaluated_at(),
        )
        .expect("a minimally recognized capture remains valid");
        let text = joined_artifact_text(&projected);
        assert!(!text.contains(BUNDLE_EVENT_COMPUTER));
        assert!(!text.contains(BUNDLE_TENANT_ID));
        assert!(redacted_bundle_artifacts(
            "AzureAdJoined : NO",
            DsregcmdBundleEvidence::default(),
            vec![],
            evaluated_at(),
        )
        .is_ok());
    }

    #[test]
    fn the_hand_off_keeps_every_identifier_out_of_the_shareable_bundle() {
        let projected = redacted_bundle_artifacts(
            &bundle_capture(),
            bundle_evidence(),
            unprojected_bundle_artifacts(),
            evaluated_at(),
        )
        .expect("the bundle projects");
        let shareable = joined_artifact_text(&projected);

        for (label, marker) in BUNDLE_IDENTIFIERS {
            assert!(
                !shareable.to_lowercase().contains(&marker.to_lowercase()),
                "the shareable bundle leaks the {label}"
            );
        }
    }

    /// On an unjoined device, masking the same SID loses the Administrator
    /// finding. Refuse the export and keep the original verdict available.
    #[test]
    fn projecting_the_hand_off_leaves_the_raw_bundle_reaching_its_verdicts() {
        let mut artifacts = unprojected_bundle_artifacts();
        let status = artifacts
            .iter_mut()
            .find(|artifact| {
                artifact.relative_path == "evidence/command-output/dsregcmd-status.txt"
            })
            .expect("the bundle contains command output");
        let capture = status
            .text
            .replace("AzureAdJoined : YES", "AzureAdJoined : NO");
        status.text.clone_from(&capture);
        let error =
            redacted_bundle_artifacts(&capture, bundle_evidence(), artifacts, evaluated_at())
                .expect_err("masking the SID would lose the Administrator finding");
        assert!(error.contains("status diagnostics"));
        assert!(!error.contains(USER_SID));

        let analysis = analyze_text_with_evidence(&capture, bundle_evidence(), evaluated_at())
            .expect("the bundle fixture analyzes");

        assert!(
            diagnostic_ids(&analysis).contains(&"builtin-admin-cannot-join"),
            "the SID in the raw capture no longer reaches the built-in-Administrator rule"
        );
        assert!(
            analysis.enrollment_evidence.is_some()
                && analysis.active_evidence.is_some()
                && analysis.event_log_analysis.is_some(),
            "the bundle evidence no longer reaches the analysis"
        );
        assert!(
            !json(&analysis).contains(BUNDLE_ENROLLMENT_UPN),
            "the published analysis leaks the enrollment user principal name"
        );
    }

    /// The hand-off stays usable: every artifact keeps its path, and the bundle
    /// classification agrees with the capture-text one, so a value classified
    /// from the command output reaches the token it always reached.
    #[test]
    fn the_hand_off_preserves_every_artifact_path_and_one_token_per_identity() {
        let artifacts = unprojected_bundle_artifacts();
        let expected_paths: Vec<String> = artifacts
            .iter()
            .map(|artifact| artifact.relative_path.clone())
            .collect();

        let projected = redacted_bundle_artifacts(
            &bundle_capture(),
            bundle_evidence(),
            artifacts,
            evaluated_at(),
        )
        .expect("the bundle projects");
        let actual_paths: Vec<String> = projected
            .iter()
            .map(|artifact| artifact.relative_path.clone())
            .collect();
        assert_eq!(
            actual_paths, expected_paths,
            "an artifact path was rewritten"
        );

        let shareable = joined_artifact_text(&projected);
        let from_capture_text = tokens_of_kind(&redacted_status_text(&bundle_capture()), "tenant");
        assert!(
            !from_capture_text.is_empty(),
            "the capture-text projection minted no tenant token; the comparison below is vacuous"
        );
        let from_bundle = tokens_of_kind(&shareable, "tenant");
        for token in &from_capture_text {
            assert!(
                from_bundle.contains(token),
                "the bundle projection disagreed with the capture-text one: {token} is missing from {from_bundle:?}"
            );
        }
    }

    /// The shared grammar refuses an oversized input rather than masking it, so
    /// projecting an artifact whole replaced the entire file with its marker. A
    /// capture's event-log export is routinely several hundred kilobytes, which
    /// is how this was found: on a live capture the hand-off wrote a 34-byte
    /// event log, the bundle lost that evidence, and the analysis of the
    /// reopened bundle reached nine findings instead of ten.
    #[test]
    fn the_hand_off_projects_a_large_artifact_instead_of_replacing_it() {
        let mut entries = String::new();
        for index in 0..6_000 {
            entries.push_str(&format!(
                "    {{\n      \"id\": {index},\n      \"channel\": \"AadOperational\",\n      \"message\": \"event detail line {index}\"\n    }},\n"
            ));
        }

        let artifact = vec![DsregcmdBundleArtifact {
            relative_path: "evidence/event-logs/dsregcmd-events.json".to_string(),
            text: format!(
                "{{\n  \"sourceKind\": \"Live\",\n  \"entries\": [\n{entries}    {{\n      \"id\": 6001,\n      \"computer\": \"{BUNDLE_EVENT_COMPUTER}\",\n      \"message\": \"registration failed for {BUNDLE_ENROLLMENT_UPN}\"\n    }}\n  ]\n}}\n"
            ),
        }];
        assert!(
            artifact[0].text.len() > 256 * 1024,
            "the fixture has to exceed the grammar's input bound to be a regression test"
        );

        let projected = redacted_bundle_artifacts(
            &bundle_capture(),
            bundle_evidence(),
            artifact,
            evaluated_at(),
        )
        .expect("the bundle projects");
        let text = &projected[0].text;

        assert!(
            !text.contains("oversized text omitted"),
            "the artifact was replaced wholesale instead of projected"
        );
        assert!(
            serde_json::from_str::<serde_json::Value>(text).is_ok(),
            "the projected artifact is no longer parseable JSON"
        );
        assert!(
            !text.contains(BUNDLE_EVENT_COMPUTER) && !text.contains(BUNDLE_ENROLLMENT_UPN),
            "the oversized artifact kept an identifier in clear"
        );
    }

    /// A machine is named twice in a capture: the event record carries the FQDN,
    /// and the message body names the same machine by its short form. Only the
    /// FQDN was classified, so every narrative mention of the short form went out
    /// in clear — 190 of them in a live capture, in a bundle whose `computer`
    /// field was correctly masked.
    #[test]
    fn a_typed_host_scrubs_its_short_form_from_narrative_text() {
        let fqdn = "HELPDESK-LAPTOP01.corp.contoso.com";
        let short = "HELPDESK-LAPTOP01";

        let evidence = DsregcmdBundleEvidence {
            event_log_analysis: Some(EventLogAnalysis {
                source_kind: EventLogAnalysisSource::Live,
                entries: vec![EventLogEntry {
                    id: 1,
                    channel: EventLogChannel::AadOperational,
                    channel_display: "AAD Operational".to_string(),
                    provider: "Microsoft-Windows-AAD".to_string(),
                    event_id: 1103,
                    severity: EventLogSeverity::Error,
                    timestamp: "2026-08-26T09:15:00Z".to_string(),
                    computer: Some(fqdn.to_string()),
                    message: format!("{short} reported a failure for {USER_SID}"),
                    correlation_activity_id: None,
                    source_file: "AAD.evtx".to_string(),
                }],
                ..EventLogAnalysis::default()
            }),
            ..DsregcmdBundleEvidence::default()
        };

        let published = json(
            &analyze_text_with_evidence(IDENTITY_CAPTURE, evidence, evaluated_at())
                .expect("the capture analyzes"),
        );

        assert!(
            !published.contains(fqdn),
            "the typed host field kept the FQDN: {published}"
        );
        assert!(
            !published.contains(short),
            "the short form of a classified host survived in narrative text: {published}"
        );

        let tokens = tokens_of_kind(&published, "host");
        assert!(
            tokens.len() >= 2,
            "expected the typed host and its narrative mention both masked: {published}"
        );
        assert!(
            tokens.iter().all(|token| *token == tokens[0]),
            "one machine reached more than one token: {tokens:?}"
        );
    }

    /// A short form is far likelier than a full identity to occur as a fragment
    /// of ordinary text, so it matches only where the characters around it could
    /// not continue a hostname. `HELPDESK-LAPTOP011` is a different machine.
    #[test]
    fn a_short_host_alias_does_not_replace_a_longer_hostname() {
        let short = "HELPDESK-LAPTOP01";
        let neighbour = "HELPDESK-LAPTOP011";

        let evidence = DsregcmdBundleEvidence {
            event_log_analysis: Some(EventLogAnalysis {
                source_kind: EventLogAnalysisSource::Live,
                entries: vec![EventLogEntry {
                    id: 1,
                    channel: EventLogChannel::AadOperational,
                    channel_display: "AAD Operational".to_string(),
                    provider: "Microsoft-Windows-AAD".to_string(),
                    event_id: 1103,
                    severity: EventLogSeverity::Error,
                    timestamp: "2026-08-26T09:15:00Z".to_string(),
                    computer: Some(format!("{short}.corp.contoso.com")),
                    message: format!("{neighbour}.corp.contoso.com reported a failure"),
                    correlation_activity_id: None,
                    source_file: "AAD.evtx".to_string(),
                }],
                ..EventLogAnalysis::default()
            }),
            ..DsregcmdBundleEvidence::default()
        };

        let published = json(
            &analyze_text_with_evidence(IDENTITY_CAPTURE, evidence, evaluated_at())
                .expect("the capture analyzes"),
        );

        assert!(
            published.contains(neighbour),
            "the alias cut a different machine's name in half: {published}"
        );
    }

    // -----------------------------------------------------------------------
    // The typed short-literal policy (issue #646)
    // -----------------------------------------------------------------------

    /// A four-character on-premises domain: below the ordinary six-byte scrub
    /// floor, and the shape a live capture on a domain-joined machine has.
    const SHORT_DOMAIN: &str = "ACME";

    fn short_domain_capture(narrative: &str) -> String {
        format!(
            "\n AzureAdJoined : NO\n DomainJoined : YES\n \
             TenantId : {BUNDLE_TENANT_ID}\n DomainName : {SHORT_DOMAIN}\n \
             Server Message : {narrative}\n"
        )
    }

    fn projected_capture(capture: &str) -> serde_json::Value {
        let analysis =
            analyze_text_with_evidence(capture, DsregcmdBundleEvidence::default(), evaluated_at())
                .expect("the capture analyzes");
        serde_json::from_str(&json(&analysis)).expect("a dsregcmd analysis serializes")
    }

    /// A four-character value the capture put in a *typed* field is an identity,
    /// so it is masked in that field **and** in the narrative around it, and both
    /// reach one token — whatever their case, however often they occur.
    ///
    /// Covers the policy's requirements 1, 2, 3, 7 and 8.
    #[test]
    fn a_short_typed_domain_masks_its_field_and_its_narrative_mentions() {
        let value = projected_capture(&short_domain_capture(
            "sync to acme failed; retry ACME; then AcMe done",
        ));

        let domain_token = value["facts"]["tenantDetails"]["domainName"]
            .as_str()
            .expect("the domain field is present")
            .to_string();
        assert!(
            domain_token.starts_with("[tenant:"),
            "the typed field is masked: {domain_token}"
        );

        let message = value["facts"]["registration"]["serverMessage"]
            .as_str()
            .expect("the message field is present");
        assert!(
            !message.to_ascii_lowercase().contains("acme"),
            "narrative text kept the short domain: {message}"
        );
        assert_eq!(
            message.matches(domain_token.as_str()).count(),
            3,
            "every occurrence, whatever its case, reaches the typed field's token: {message}"
        );
    }

    /// The floor is unchanged for a value with no typed field behind it. The
    /// *classification* is what authorizes a short replacement, not the length.
    ///
    /// Covers requirement 4, and requirement 10 with the existing suite.
    #[test]
    fn an_ordinary_short_word_is_still_not_classified() {
        let mut observed = IdentityLiterals::default();
        observed.push_display_name(SHORT_DOMAIN, KIND_TENANT);
        assert!(
            observed.values.is_empty(),
            "a four-character value observed in prose still has to clear the floor"
        );

        let mut typed = IdentityLiterals::default();
        typed.push_identifier(SHORT_DOMAIN, KIND_TENANT);
        assert_eq!(
            typed.values.len(),
            1,
            "the same four characters are an identity when a typed field holds them"
        );
    }

    /// The typed path has a smaller floor rather than none, and this pins the
    /// difference: two characters is prose, four is an identifier.
    #[test]
    fn a_two_character_typed_value_is_still_too_short_to_scrub() {
        let mut two = IdentityLiterals::default();
        two.push_identifier("ad", KIND_TENANT);
        assert!(
            two.values.is_empty(),
            "a two-character typed value must not enter the table"
        );

        let mut four = IdentityLiterals::default();
        four.push_identifier(SHORT_DOMAIN, KIND_TENANT);
        assert_eq!(
            four.values.len(),
            1,
            "a four-character typed value is the leak this policy exists for"
        );
    }

    /// One byte length decides both the insertion floor and the boundary
    /// requirement, so the two cannot disagree.
    ///
    /// Unicode lowercasing can change a value's byte length: `İ` (U+0130) is two
    /// bytes and canonicalizes to `i` plus a combining dot above, three bytes. A
    /// five-byte value therefore becomes six, which is exactly the length
    /// `requires_boundary` compares against. Measuring the *original* at insertion
    /// and the *canonical* form at match time let such a value clear the typed
    /// floor and then be replaced **inside** a longer identifier — the
    /// over-matching the boundary rule exists to prevent.
    #[test]
    fn a_value_whose_canonical_form_grows_is_still_bounded() {
        let value = "\u{130}abc";
        assert_eq!(value.len(), 5, "the fixture is five bytes as it was found");
        assert_eq!(
            value.to_lowercase().len(),
            6,
            "and six once canonicalized, which is the threshold that hid the gap"
        );

        let mut literals = IdentityLiterals::default();
        literals.push_identifier(value, KIND_TENANT);
        assert_eq!(
            literals.values.len(),
            1,
            "the typed value clears the four-byte floor and is classified"
        );

        // Inside a longer identifier the value is a fragment of that identifier,
        // not the identifier itself, so a bounded literal must leave it alone.
        let inside = "x\u{130}abcy";
        assert_eq!(
            literals.scrub(inside),
            inside,
            "a short typed value must not be replaced inside a larger identifier"
        );
    }

    /// A later, shorter spelling of one identity must not inherit the byte length
    /// of a longer spelling already in the table.
    ///
    /// `literal_bytes` decides the boundary requirement. When a six-byte spelling
    /// registers first and a caseless-equal five-byte spelling arrives second, an
    /// entry that keeps six stops being bounded — and the five-byte spelling, the
    /// one that needed the guard, is then replaced inside a longer identifier.
    /// Deduplication must never make an entry less conservatively bounded.
    #[test]
    fn a_later_shorter_spelling_keeps_the_entry_bounded() {
        // `i` + combining dot above + `abc`: six bytes as found.
        let decomposed = "i\u{307}abc";
        // `İabc`: five bytes as found, six once canonicalized.
        let precomposed = "\u{130}abc";
        assert_eq!(decomposed.len(), 6);
        assert_eq!(precomposed.len(), 5);
        assert_eq!(
            decomposed.to_lowercase(),
            precomposed.to_lowercase(),
            "the two spellings are one identity"
        );

        let mut literals = IdentityLiterals::default();
        literals.push_identifier(decomposed, KIND_TENANT);
        literals.push_identifier(precomposed, KIND_TENANT);

        assert_eq!(literals.values.len(), 1, "one identity, one entry");
        assert!(literals.classified(precomposed).unwrap().requires_boundary);

        let inside = "x\u{130}abcy";
        assert_eq!(
            literals.scrub(inside),
            inside,
            "the entry stays bounded, so the fragment is left inside the identifier"
        );
    }

    /// Registration order must not decide the boundary requirement.
    #[test]
    fn registration_order_does_not_change_the_boundary_decision() {
        let decomposed = "i\u{307}abc";
        let precomposed = "\u{130}abc";

        let mut short_first = IdentityLiterals::default();
        short_first.push_identifier(precomposed, KIND_TENANT);
        short_first.push_identifier(decomposed, KIND_TENANT);

        let mut long_first = IdentityLiterals::default();
        long_first.push_identifier(decomposed, KIND_TENANT);
        long_first.push_identifier(precomposed, KIND_TENANT);

        assert_eq!(
            short_first
                .classified(precomposed)
                .unwrap()
                .requires_boundary,
            long_first
                .classified(precomposed)
                .unwrap()
                .requires_boundary,
        );
    }

    /// Two spellings of one identity still reach one token.
    #[test]
    fn two_spellings_of_one_identity_still_share_one_token() {
        let decomposed = "i\u{307}abc";
        let precomposed = "\u{130}abc";

        let mut literals = IdentityLiterals::default();
        literals.push_identifier(decomposed, KIND_TENANT);
        literals.push_identifier(precomposed, KIND_TENANT);

        assert_eq!(literals.values.len(), 1, "one identity, one entry");
        let token = literals.token_for(precomposed).unwrap();
        let scrubbed = literals.scrub("sync to \u{130}abc done");
        assert_eq!(
            scrubbed.matches(token).count(),
            1,
            "the narrative occurrence reaches the entry's single token: {scrubbed}"
        );
    }

    /// Bounded does not mean silent: a value standing alone is still replaced.
    #[test]
    fn a_bounded_entry_is_still_replaced_where_it_stands_alone() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("\u{130}abc", KIND_TENANT);
        assert!(
            literals.classified("\u{130}abc").unwrap().requires_boundary,
            "a five-byte typed value is bounded"
        );

        let scrubbed = literals.scrub("sync to \u{130}abc now");
        assert!(
            !scrubbed.contains("\u{130}abc"),
            "a bounded value is still replaced where it stands alone: {scrubbed}"
        );
    }

    /// Projecting an already-projected value changes nothing further.
    #[test]
    fn projecting_twice_changes_nothing_the_second_time() {
        let mut literals = IdentityLiterals::default();
        literals.push_identifier("\u{130}abc", KIND_TENANT);

        let once = literals.scrub("sync to \u{130}abc now; skip x\u{130}abcy");
        let twice = literals.scrub(&once);
        assert_eq!(once, twice, "projection is idempotent");
    }

    /// The typed floor is a policy boundary, not an accident of a comparison, so
    /// the lengths either side of it are pinned: two and three bytes stay out,
    /// four and five are admitted.
    #[test]
    fn the_typed_floor_admits_four_bytes_and_refuses_three() {
        for (value, admitted) in [
            ("ad", false),
            ("abc", false),
            ("abcd", true),
            ("abcde", true),
        ] {
            let mut literals = IdentityLiterals::default();
            literals.push_identifier(value, KIND_TENANT);
            assert_eq!(
                !literals.values.is_empty(),
                admitted,
                "a {}-byte typed value admitted={} but the policy says {admitted}",
                value.len(),
                !literals.values.is_empty()
            );
        }
    }

    /// Four and five byte typed values are not merely admitted — they are scrubbed
    /// out of the narrative they appear in, at a boundary.
    #[test]
    fn a_four_or_five_byte_typed_value_is_scrubbed_from_narrative() {
        for domain in ["acme", "acmes"] {
            let capture = format!(
                "\n AzureAdJoined : NO\n DomainJoined : YES\n \
                 TenantId : {BUNDLE_TENANT_ID}\n DomainName : {domain}\n \
                 Server Message : sync to {domain} failed\n"
            );
            let value = projected_capture(&capture);
            let message = value["facts"]["registration"]["serverMessage"]
                .as_str()
                .expect("the message field is present");

            assert!(
                !message.to_ascii_lowercase().contains(domain),
                "a {}-byte typed domain survived in narrative text: {message}",
                domain.len()
            );
        }
    }

    /// A rejected occurrence must not end the search for that literal: the same
    /// value appearing later, on a boundary, still has to be found.
    #[test]
    fn a_bounded_occurrence_is_still_found_after_an_earlier_rejected_one() {
        let value = projected_capture(&short_domain_capture(
            "ACMECORP failed, then ACME failed too",
        ));
        let message = value["facts"]["registration"]["serverMessage"]
            .as_str()
            .expect("the message field is present");

        assert!(
            message.contains("ACMECORP"),
            "the fused occurrence was cut: {message}"
        );
        assert!(
            !message.contains("ACME failed"),
            "the bounded occurrence after the rejected one was missed: {message}"
        );
    }

    /// A short value is replaced only where the characters around it could not
    /// continue an identifier, so it cannot cut a longer one in half.
    ///
    /// Covers requirement 5.
    #[test]
    fn a_short_typed_domain_does_not_cut_a_longer_identifier() {
        let value = projected_capture(&short_domain_capture("ACMECORP MYACME ACME2 acme-corp"));
        let message = value["facts"]["registration"]["serverMessage"]
            .as_str()
            .expect("the message field is present");

        for untouched in ["ACMECORP", "MYACME", "ACME2", "acme-corp"] {
            assert!(
                message.contains(untouched),
                "the short domain cut '{untouched}' in half: {message}"
            );
        }
    }

    /// The account form is a boundary, so the domain loses while the account name
    /// it belongs to stays readable.
    ///
    /// Covers requirement 6.
    #[test]
    fn a_short_typed_domain_is_replaced_in_an_account_name() {
        let value = projected_capture(&short_domain_capture(r"sign-in failed for ACME\demo_admin"));
        let message = value["facts"]["registration"]["serverMessage"]
            .as_str()
            .expect("the message field is present");

        assert!(
            !message.to_ascii_lowercase().contains("acme"),
            "the domain survived in the account form: {message}"
        );
        assert!(
            message.contains("demo_admin"),
            "the account name went with the domain: {message}"
        );
    }

    /// Projecting what the projection produced changes nothing, which is what
    /// keeps a second egress pass from disagreeing with the first.
    ///
    /// Covers requirement 9.
    #[test]
    fn projecting_a_short_typed_domain_is_idempotent() {
        let capture = short_domain_capture("sync to ACME failed");
        let once = redacted_status_text(&capture);
        assert!(
            !once.to_ascii_lowercase().contains("acme"),
            "the first pass did not mask the short domain: {once}"
        );
        assert_eq!(
            redacted_status_text(&once),
            once,
            "a second pass changed the projected capture"
        );
    }

    /// A `dsregcmd-events.json` artifact holding one event message.
    ///
    /// `message` is the JSON *source* form of the message, so a caller passes
    /// `\t` or `\u0009` the way a capture would have written it rather than a
    /// decoded tab.
    fn events_json_artifact(message: &str) -> DsregcmdBundleArtifact {
        DsregcmdBundleArtifact {
            relative_path: "evidence/event-logs/dsregcmd-events.json".to_string(),
            text: format!("{{\n  \"entries\": [\n    {{ \"message\": \"{message}\" }}\n  ]\n}}\n"),
        }
    }

    /// Project a single artifact through the hand-off.
    fn project_one_artifact(artifact: DsregcmdBundleArtifact) -> String {
        redacted_bundle_artifacts(
            &short_domain_capture(""),
            bundle_evidence(),
            vec![artifact],
            evaluated_at(),
        )
        .expect("the bundle projects")
        .into_iter()
        .next()
        .expect("one artifact in, one artifact out")
        .text
    }

    /// The decoded message of a projected events artifact, which also proves the
    /// projected artifact is still valid JSON.
    fn decoded_message(projected: &str) -> String {
        let value: serde_json::Value =
            serde_json::from_str(projected).expect("the projected artifact is valid JSON");
        value["entries"][0]["message"]
            .as_str()
            .expect("the message value survives projection")
            .to_string()
    }

    /// The token the *typed* `DomainName` field reached, which is the token a
    /// mention of the same domain in an artifact message has to reach too.
    fn typed_domain_token() -> String {
        projected_capture(&short_domain_capture(""))["facts"]["tenantDetails"]["domainName"]
            .as_str()
            .expect("the domain field is present")
            .to_string()
    }

    /// A real event log escapes its message text, so a `DOMAIN\account` account
    /// name reaches the line-oriented pass with the domain preceded by the `t`
    /// of an escaped tab. `t` is an identifier character, so the generic
    /// boundary matcher reads the domain as embedded inside a longer identifier
    /// and refuses to mask it: the domain survives projection in the one
    /// artifact class whose text is escaped.
    ///
    /// Measured on a live domain-joined capture this was nine surviving
    /// occurrences of the on-premises domain in
    /// `evidence/event-logs/dsregcmd-events.json`.
    ///
    /// The decoded value is `\tUser Name:\tACME\demo_admin\r\n`. The serialized
    /// text — which is what the line-oriented pass sees — is what the fixture
    /// writes.
    ///
    /// Covers requirements 1, 2, 3, 4 and 9.
    #[test]
    fn a_json_message_masks_the_domain_in_an_account_name_behind_an_escaped_tab() {
        let projected = project_one_artifact(events_json_artifact(&format!(
            "\\tUser Name:\\t{SHORT_DOMAIN}\\\\demo_admin\\r\\n"
        )));

        let message = decoded_message(&projected);
        assert!(
            !message.contains(SHORT_DOMAIN),
            "the domain survived projection inside an escaped JSON message: {message}"
        );
        assert!(
            message.contains("demo_admin"),
            "the account name went with the domain: {message}"
        );
        assert!(
            message.contains(&typed_domain_token()),
            "the artifact mention did not reach the typed field's token: {message}"
        );
    }

    /// A capture may write a tab as `\u0009` instead of `\t`. Both decode to a
    /// tab, and parsing is what makes that irrelevant — which is why the fix is
    /// not a `\t` special case.
    ///
    /// Covers requirement 10.
    #[test]
    fn a_json_message_masks_the_domain_behind_a_unicode_escape_tab() {
        let projected = project_one_artifact(events_json_artifact(&format!(
            "\\u0009User Name:\\u0009{SHORT_DOMAIN}\\\\demo_admin\\r\\n"
        )));

        let message = decoded_message(&projected);
        assert!(
            !message.contains(SHORT_DOMAIN),
            "the domain survived behind a \\u0009 boundary: {message}"
        );
        assert!(
            message.contains("demo_admin"),
            "the account name went with the domain: {message}"
        );
    }

    /// No token begins or ends inside a word. A splice — `MY[tenant:…]`, or
    /// `[tenant:…]CORP` — is the partial replacement the boundary rule exists to
    /// prevent, and it is the failure this test guards rather than any
    /// particular treatment of the pair.
    fn assert_no_spliced_token(text: &str) {
        let characters: Vec<char> = text.chars().collect();
        for (index, character) in characters.iter().enumerate() {
            if *character == '[' {
                if let Some(previous) = index.checked_sub(1).and_then(|i| characters.get(i)) {
                    assert!(
                        !previous.is_alphanumeric(),
                        "a token was spliced into a longer identifier: {text}"
                    );
                }
            }
            if *character == ']' {
                if let Some(next) = characters.get(index + 1) {
                    assert!(
                        !next.is_alphanumeric(),
                        "a token was spliced into a longer identifier: {text}"
                    );
                }
            }
        }
    }

    /// A short value is replaced only where the characters around it could not
    /// continue an identifier, so it cannot cut a longer one in half — and where
    /// the value qualifies an account name, whatever the projection does with the
    /// pair, it never splices a token into the middle of it.
    ///
    /// Covers requirements 5, 6, 7 and 8.
    #[test]
    fn a_json_message_does_not_cut_a_longer_identifier_with_the_short_domain() {
        // Bare longer words keep every character.
        let projected = project_one_artifact(events_json_artifact(
            "Seen on ACMECORP MYACME ACME2 acme-corp",
        ));
        let message = decoded_message(&projected);
        for untouched in ["ACMECORP", "MYACME", "ACME2", "acme-corp"] {
            assert!(
                message.contains(untouched),
                "the short domain cut '{untouched}' in half: {message}"
            );
        }

        // In the account form the domain is a boundary. These are the longer
        // identifiers requirement 5 names, and the four-byte domain itself: the
        // invariant is that none of them is partially replaced.
        for form in [
            "ACMECORP\\demo_admin",
            "MYACME\\demo_admin",
            "ACME2\\demo_admin",
            "ACME\\demo_admin",
        ] {
            // `form` is the decoded shape; the artifact carries JSON source, so
            // its backslash has to be the escaped one.
            let source = form.replace('\\', "\\\\");
            let projected = project_one_artifact(events_json_artifact(&format!(
                "sign-in failed for {source}"
            )));
            let message = decoded_message(&projected);

            assert_no_spliced_token(&message);
        }

        // The four-byte domain is the one that must go, and the account name it
        // qualified stays readable.
        let projected = project_one_artifact(events_json_artifact(&format!(
            "sign-in failed for {SHORT_DOMAIN}\\\\demo_admin"
        )));
        let message = decoded_message(&projected);
        assert!(
            !message.contains(SHORT_DOMAIN),
            "a normally bounded account form kept the domain: {message}"
        );
        assert!(
            message.contains("demo_admin"),
            "the account name went with the domain: {message}"
        );
    }

    /// Projecting a projected JSON artifact changes nothing, which is what keeps
    /// a second egress pass from disagreeing with the first.
    ///
    /// Covers requirement 11.
    #[test]
    fn projecting_a_json_artifact_twice_changes_nothing() {
        let once = project_one_artifact(events_json_artifact(&format!(
            "\\tUser Name:\\t{SHORT_DOMAIN}\\\\demo_admin\\r\\n"
        )));
        let twice = project_one_artifact(DsregcmdBundleArtifact {
            relative_path: "evidence/event-logs/dsregcmd-events.json".to_string(),
            text: once.clone(),
        });

        assert_eq!(twice, once, "a second pass changed the projected artifact");
    }

    /// An artifact identified as JSON that does not parse fails the hand-off
    /// rather than taking the line-oriented pass. A silent fallback would
    /// publish an artifact that looks projected while retaining whatever that
    /// pass could not reach — the one failure mode the hand-off exists to
    /// prevent.
    ///
    /// Covers the fail-closed requirement.
    #[test]
    fn a_malformed_json_artifact_fails_the_hand_off() {
        let broken = DsregcmdBundleArtifact {
            relative_path: "evidence/event-logs/dsregcmd-events.json".to_string(),
            text: format!("{{ \"message\": \"{SHORT_DOMAIN}\\\\demo_admin\", }}"),
        };

        let error = redacted_bundle_artifacts(
            &short_domain_capture(""),
            bundle_evidence(),
            vec![broken],
            evaluated_at(),
        )
        .expect_err("a malformed JSON artifact must fail the hand-off");

        assert!(
            error.contains("dsregcmd-events.json"),
            "the error does not name the artifact that failed: {error}"
        );
    }

    /// A non-JSON artifact keeps the line-oriented pass, and the whole hand-off
    /// stays valid JSON wherever it claims to be JSON.
    ///
    /// Covers requirement 1 across every artifact the hand-off writes.
    #[test]
    fn every_projectable_artifact_in_the_hand_off_stays_valid_json() {
        let mut artifacts = unprojected_bundle_artifacts();
        let mut escaped_events = events_json_artifact(&format!(
            "\\tUser Name:\\t{SHORT_DOMAIN}\\\\demo_admin\\r\\n"
        ));
        escaped_events.relative_path =
            "evidence/event-logs/dsregcmd-events-escaped.json".to_string();
        artifacts.push(escaped_events);

        let projected = redacted_bundle_artifacts(
            &bundle_capture(),
            bundle_evidence(),
            artifacts,
            evaluated_at(),
        )
        .expect("the bundle projects");

        for artifact in &projected {
            if artifact.relative_path.ends_with(".json") {
                serde_json::from_str::<serde_json::Value>(&artifact.text).unwrap_or_else(|error| {
                    panic!(
                        "the projected artifact '{}' is not valid JSON: {error}",
                        artifact.relative_path
                    )
                });
            }
        }
    }

    /// Every `[kind:…]` token in a serialized analysis, in order.
    fn tokens_of_kind(published: &str, kind: &str) -> Vec<String> {
        let marker = format!("[{kind}:");
        published
            .split(marker.as_str())
            .skip(1)
            .filter_map(|rest| rest.split(']').next())
            .map(str::to_string)
            .collect()
    }

    fn diagnostic_ids(result: &DsregcmdAnalysisResult) -> Vec<&str> {
        result
            .diagnostics
            .iter()
            .map(|issue| issue.id.as_str())
            .collect()
    }

    fn json(result: &DsregcmdAnalysisResult) -> String {
        serde_json::to_string(result).expect("a dsregcmd analysis serializes")
    }
}
