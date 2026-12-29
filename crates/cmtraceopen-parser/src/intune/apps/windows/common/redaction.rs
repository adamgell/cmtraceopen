//! Deterministic text masking shared by the Intune Windows analyzers.
//!
//! Platform scripts and remediations quote the same kinds of sensitive value --
//! UPNs, user profile paths, inline command lines and credential switches -- so
//! they mask them with one implementation rather than two that can drift apart.
//! Each analyzer still owns its own *projection*: which fields are classified
//! sensitive is a property of that analyzer's contract, not of this module.
//!
//! Masking is a pure function of the masked text, so the same input always
//! produces the same token and two records that mentioned the same user still
//! visibly mention the same user. The projection is idempotent: replacement
//! tokens cannot themselves match a rule.
//!
//! Diagnostic renderers use parenthesized words such as `(missing)` for absent
//! data. Rules for those diagnostic fields exclude the placeholders so the
//! projection cannot assign an identity to an absent value. Raw Security logon
//! names can start with a parenthesis, so the Security rule masks those names.
//! It preserves exact absence markers for the source IP address field.
//!
//! A value branch's first character class excludes whitespace for the same
//! reason: the `\s*` before it is optional, so a class that allowed whitespace
//! would match the placeholder past that `\s*` on backtracking and defeat the
//! guard. The leading whitespace still belongs to the field, which the greedy
//! `\s*` consumes first.

/// The marker for text that exceeds the redaction size limit.
pub const REDACTION_OVERSIZE_MARKER: &str = "[redacted: oversized text omitted]";
/// The maximum number of bytes accepted or returned by the text redactor.
pub const MAX_REDACTION_TEXT_BYTES: usize = 256 * 1024;
// Ten bytes cover every decimal `u32` value and an `x` plus every hexadecimal
// `u32` value. Longer numeric prefixes cannot decode to a Unicode scalar and
// must not make each `&#` scan an unbounded remainder for a distant semicolon.
const MAX_NUMERIC_ENTITY_BODY_BYTES: usize = 10;
use std::borrow::Cow;
use std::sync::OnceLock;

use regex::Regex;

/// Text plus the occurrences emitted by this invocation. Input spelling never
/// grants provenance, even when it is identical to a replacement token.
#[derive(Default)]
pub(crate) struct RedactedText {
    text: String,
    generated: Vec<GeneratedSpan>,
}

#[derive(Clone, Copy)]
struct GeneratedSpan {
    start: usize,
    end: usize,
    // Source characters bordering the untouched text on either side.
    first: Option<char>,
    last: Option<char>,
}

impl RedactedText {
    pub(crate) fn into_text(self) -> String {
        self.text
    }

    fn source(value: &str) -> Self {
        Self {
            text: value.to_owned(),
            generated: Vec::new(),
        }
    }

    fn generated(value: &str, original: &str) -> Self {
        let mut output = Self::default();
        output.push_generated(value, original);
        output
    }

    fn masked(kind: &str, original: &str) -> Self {
        Self::generated(&stable_token(kind, original), original)
    }

    fn push_generated(&mut self, value: &str, original: &str) {
        let start = self.text.len();
        self.text.push_str(value);
        self.record_generated(GeneratedSpan {
            start,
            end: self.text.len(),
            first: original.chars().next(),
            last: original.chars().next_back(),
        });
    }

    fn record_generated(&mut self, span: GeneratedSpan) {
        if span.start == span.end {
            return;
        }
        if let Some(last) = self.generated.last_mut() {
            if last.end == span.start {
                last.end = span.end;
                last.last = span.last;
                return;
            }
        }
        self.generated.push(span);
    }

    fn copy_from(&mut self, source: &Self, range: std::ops::Range<usize>) {
        let offset = self.text.len();
        self.text.push_str(&source.text[range.clone()]);
        let first = source
            .generated
            .partition_point(|span| span.end <= range.start);
        for span in source.generated[first..]
            .iter()
            .take_while(|span| span.start < range.end)
        {
            self.record_generated(GeneratedSpan {
                start: offset + span.start.max(range.start) - range.start,
                end: offset + span.end.min(range.end) - range.start,
                first: span.first.filter(|_| span.start >= range.start),
                last: span.last.filter(|_| span.end <= range.end),
            });
        }
    }

    fn slice(&self, range: std::ops::Range<usize>) -> Self {
        let mut output = Self::default();
        output.copy_from(self, range);
        output
    }

    fn append(&mut self, value: Self) {
        let offset = self.text.len();
        self.text.push_str(&value.text);
        for span in value.generated {
            self.record_generated(GeneratedSpan {
                start: offset + span.start,
                end: offset + span.end,
                ..span
            });
        }
    }

    /// A decoded/encoded unit is generated only if all its source bytes were.
    /// Unchanged units use copy_from, retaining even partial-span provenance.
    fn transform_unit(&mut self, source: &Self, range: std::ops::Range<usize>, value: &str) {
        let first = source
            .generated
            .partition_point(|span| span.end <= range.start);
        if source
            .generated
            .get(first)
            .is_some_and(|span| span.start <= range.start && span.end >= range.end)
        {
            self.push_generated(value, &source.text[range]);
        } else {
            self.text.push_str(value);
        }
    }

    fn replace_all(
        self,
        regex: &Regex,
        mut replacement: impl FnMut(&Self, &regex::Captures<'_>) -> Self,
    ) -> Self {
        let mut captures = regex.captures_iter(&self.text).peekable();
        if captures.peek().is_none() {
            return self;
        }
        let mut output = Self::default();
        let mut cursor = 0;
        for caps in captures {
            let matched = caps
                .get(0)
                .expect("a regex capture includes its full match");
            output.copy_from(&self, cursor..matched.start());
            output.append(replacement(&self, &caps));
            cursor = matched.end();
        }
        output.copy_from(&self, cursor..self.text.len());
        output
    }

    /// Replace just the captured value, retaining prefixes and delimiters.
    fn replace_value(
        &self,
        caps: &regex::Captures<'_>,
        name: &str,
        project: impl FnOnce(Self) -> Self,
    ) -> Self {
        let matched = caps
            .get(0)
            .expect("a regex capture includes its full match");
        let value = caps
            .name(name)
            .expect("the rule declares its value capture");
        let mut output = self.slice(matched.start()..value.start());
        output.append(project(self.slice(value.range())));
        output.copy_from(self, value.end()..matched.end());
        output
    }

    /// Credit a whole mask only if the surviving gaps line up uniquely with
    /// the original. Each search advances over a disjoint part of the source.
    pub(crate) fn original_masks(&self, original: &str) -> Option<Vec<std::ops::Range<usize>>> {
        let mut start = self.generated.first()?.start;
        original.strip_prefix(&self.text[..start])?;
        let mut ranges = Vec::with_capacity(self.generated.len());
        for pair in self.generated.windows(2) {
            let gap = &self.text[pair[0].end..pair[1].start];
            let end = start + original.get(start..)?.find(gap)?;
            ranges.push(start..end);
            start = end + gap.len();
        }
        let suffix = &self.text[self.generated.last()?.end..];
        ranges.push(start..original.strip_suffix(suffix)?.len());

        // An alternative placement of any interior gap makes coverage uncertain.
        for (spans, pair) in self.generated.windows(2).zip(ranges.windows(2)) {
            let gap = &self.text[spans[0].end..spans[1].start];
            if original.get(pair[0].end..pair[1].end)?.rfind(gap)? != 0 {
                return None;
            }
        }
        for (range, span) in ranges.iter_mut().zip(&self.generated) {
            let raw = original.get(range.clone())?;
            if raw.chars().next() != span.first || raw.chars().next_back() != span.last {
                return None;
            }
            // Typed structure can be copied unchanged as a protected span.
            if raw == &self.text[span.start..span.end] {
                range.start = range.end;
            }
        }
        Some(ranges)
    }

    pub(crate) fn map_source_gaps(
        self,
        mut scrub: impl FnMut(&str, Option<char>, Option<char>) -> String,
    ) -> String {
        let mut output = String::with_capacity(self.text.len());
        let mut cursor = 0;
        let mut before = None;
        for span in self.generated {
            output.push_str(&scrub(&self.text[cursor..span.start], before, span.first));
            output.push_str(&self.text[span.start..span.end]);
            cursor = span.end;
            before = span.last;
        }
        output.push_str(&scrub(&self.text[cursor..], before, None));
        output
    }

    #[cfg(test)]
    fn map_source_text(self, mut scrub: impl FnMut(&str) -> String) -> String {
        self.map_source_gaps(|value, _, _| scrub(value))
    }
}

/// FNV-1a. Stable across runs and platforms, which `DefaultHasher` is not.
fn stable_token(kind: &str, value: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("[{kind}:{:016x}]", hash)
}

fn upn_patterns() -> &'static (Regex, Regex) {
    static CELL: OnceLock<(Regex, Regex)> = OnceLock::new();
    CELL.get_or_init(|| {
        // Match internal apostrophes before a suffix can be masked on its own.
        // Single quotes surrounding the address remain outside the token.
        let atom = r"[A-Za-z0-9._%+\-]+";
        let local = format!(r"{atom}(?:'+{atom})*@");
        let domain = r"[A-Za-z0-9.\-]+\.[A-Za-z]{2,}";
        (
            Regex::new(&format!("{local}{domain}")).expect("UPN regex must compile"),
            Regex::new(&format!(r"{local}((?:\r\n?|\n)[ \t]*){domain}"))
                .expect("wrapped UPN regex must compile"),
        )
    })
}

/// Check only the current line and its immediate continuation. A complete
/// address on the second line takes precedence over a wrapped match.
pub(crate) fn starts_wrapped_upn(value: &str) -> bool {
    let len: usize = value.split_inclusive('\n').take(2).map(str::len).sum();
    let pair = &value[..len];
    let (ordinary, wrapped) = upn_patterns();
    wrapped.find(pair).is_some_and(|candidate| {
        candidate.start() == 0
            && ordinary
                .find(pair)
                .is_none_or(|address| address.start() >= candidate.end())
    })
}

/// The profile segment of a user path, in either slash direction.
///
/// Both profile roots are covered: `Users` and the legacy
/// `Documents and Settings`, which still appears in installer logs via
/// junction-resolved paths and older tooling. The separator may be doubled.
/// These logs embed JSON payloads, and a Windows path inside one arrives
/// JSON-escaped as `C:\\Users\\Someone`; requiring a single separator let
/// every such path through unmasked.
fn user_path_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        // The segment is bounded by the path separator, a quote, or the end of
        // the line -- not by whitespace. Windows permits spaces and brackets in
        // profile directory names, and bounding on `\s` or `]` masked only part
        // of names such as `C:\Users\[Alice]Smith\...`.
        Regex::new(
            r"(?i)(?P<prefix>[\\/]{1,2}(?:Users|Documents and Settings)[\\/]{1,2})(?P<user>[^\\/\r\n\x22]+)",
        )
        .expect("user path regex must compile")
    })
}

/// Match the switch and separator without consuming its value. A value can
/// contain a later switch whose own credential starts on the next line.
///
/// Two properties matter here and both were bugs before:
///
/// * The value must stop at a line break rather than at the end of the string.
///   A CCM record is one *logical* record and routinely contains newlines (see
///   the `multiline-ccm-record` fixture). Anchoring on `$` meant a `-Command`
///   inside a multi-line record matched nothing at all and leaked in full.
/// * The separator between flag and value may be whitespace, `:` or `=`.
///   `-Password:hunter2` and `-Token=abc` are as common as the spaced form and
///   were previously exported verbatim.
///
/// * The flag vocabulary covers credential-bearing switches, not just
///   `-Command`. A launch record reading `-Password hunter2` is exactly as
///   sensitive as an inline command and was previously exported verbatim.
/// * The sigil may be `-` or `/`. Installer command lines use the slash form
///   (`/Password hunter2`) as often as the dash form.
///
/// The value deliberately runs to the end of the line rather than the next
/// token: a `-Command` value is multi-token by nature, and over-masking a
/// trailing switch is safe where under-masking a second secret token is not.
fn command_flag_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"(?i)[-/](?:Command|EncodedCommand|Password|Secret|ClientSecret|Token|AccessToken|ApiKey|Api[-_]?Key|Credential|Authorization)[\s:=]+",
        )
        .expect("command flag regex must compile")
    })
}

fn wrapped_command_flags(text: &str) -> impl Iterator<Item = regex::Match<'_>> {
    command_flag_re().find_iter(text).filter(|flag| {
        let Some((label, _)) = flag.as_str().split_once(['\r', '\n']) else {
            return false;
        };
        // A URL suffix is not a switch. Preserve explicit assignments, and
        // consider a switch separated from a preceding URL independently.
        label.contains([':', '='])
            || !text[..flag.start()]
                .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                .next()
                .is_some_and(|prefix| prefix.contains("://"))
    })
}

fn mask_commands(source: RedactedText, original: &str) -> RedactedText {
    let mut starts: Vec<_> = command_flag_re()
        .find_iter(&source.text)
        .filter(|flag| !flag.as_str().contains(['\r', '\n']))
        .map(|flag| flag.end())
        .collect();
    // Earlier field masks can consume a trailing switch. Locate wrapped
    // values by their line breaks, which those masks must preserve.
    if original.contains(['\r', '\n']) {
        let mut breaks = source.text.match_indices(['\r', '\n']);
        let mut previous = 0;
        for flag in wrapped_command_flags(original) {
            let count = original[previous..flag.end()].matches(['\r', '\n']).count();
            previous = flag.end();
            let Some((at, _)) = breaks.nth(count - 1) else {
                return RedactedText::masked("command", original);
            };
            let value = source.text[at + 1..]
                .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '='));
            starts.push(source.text.len() - value.len());
        }
        if previous != 0 {
            if breaks.count() != original[previous..].matches(['\r', '\n']).count() {
                return RedactedText::masked("command", original);
            }
            starts.sort_unstable();
        }
    }
    let mut output = RedactedText::default();
    let mut cursor = 0;
    for start in starts {
        if start < cursor {
            continue;
        }
        let rest = &source.text[start..];
        let end = start + rest.find(['\r', '\n']).unwrap_or(rest.len());
        if start == end {
            continue;
        }
        output.copy_from(&source, cursor..start);
        output.append(project_trimmed(
            source.slice(start..end),
            "command",
            false,
            false,
        ));
        cursor = end;
    }
    if cursor == 0 {
        return source;
    }
    output.copy_from(&source, cursor..source.text.len());
    output
}

/// An MSI-property-style credential: `PASSWORD=hunter2` with no sigil at all.
///
/// `msiexec` product lines pass secrets as public properties, and nothing in
/// that shape carries a `-` or `/` for the flag rule to anchor on. The property
/// name vocabulary is deliberately credential-shaped only, so an ordinary
/// property like `INSTALLDIR=` stays visible.
fn msi_property_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?P<pre>^|[^\[])(?P<property>(?:\[(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|(?:ACCESS|REFRESH|BEARER)_?TOKEN|TOKEN|(?:SECRET|PRIVATE)_?KEY|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*=\s*|\b(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|(?:ACCESS|REFRESH|BEARER)_?TOKEN|TOKEN|(?:SECRET|PRIVATE)_?KEY|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*[:=]\s*))(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>\]]*(?P<delimiter>[,;])|\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>\]]*$|\[[a-z]+:[0-9a-f]{16}\]|"(?:\\[^\r\n]|[^"\\\r\n])*["\\]?|'(?:\\[^\r\n]|[^'\\\r\n])*['\\]?|[^\s\r\n(][^\s\r\n]*)"#,

        )
        .expect("msi property regex must compile")
    })
}

/// Whether this status row supplies a value to the preceding credential label.
pub(crate) fn wrapped_credential_value(previous: &str, row: &str, value_offset: usize) -> bool {
    if !previous.ends_with([':', '=']) && !previous.contains(['-', '/']) {
        return false;
    }
    let joined = format!("{previous}\n{row}");
    // A URL path such as /oauth2/token is not a wrapped switch. A separate
    // switch after that URL still owns its value on the following line.
    if wrapped_command_flags(&joined).any(|flag| {
        flag.start() < previous.len() && flag.end() > previous.len() && flag.end() < joined.len()
    }) {
        return true;
    }
    [
        msi_property_re(),
        bracketed_msi_property_re(),
        nested_msi_property_re(),
        credential_data_field_re(),
    ]
    .into_iter()
    .any(|pattern| {
        pattern.captures_iter(&joined).any(|captures| {
            captures.get(0).is_some_and(|m| m.start() < previous.len())
                && captures.name("value").is_some_and(|value| {
                    // An MSI match covering only the next field name must
                    // not suppress the independent value after its colon.
                    value.start() > previous.len()
                        && value.end() > previous.len() + 1 + value_offset
                })
        })
    })
}

/// Original assignment boundaries, before a replacement token can shorten a
/// credential or turn a wrapped field name into part of an address.
pub(crate) fn address_field_ranges(
    text: &str,
) -> impl Iterator<Item = (usize, std::ops::Range<usize>, bool)> + '_ {
    [
        credential_data_field_re(),
        msi_property_re(),
        bracketed_msi_property_re(),
        nested_msi_property_re(),
        account_field_re(),
        nested_account_field_re(),
        sensitive_field_re(),
        host_field_re(),
        tenant_field_re(),
    ]
    .into_iter()
    .flat_map(move |rule| rule.captures_iter(text))
    .filter_map(|caps| {
        let property = caps.name("property");
        let label = property.or_else(|| caps.name("field"))?;
        Some((
            label.start(),
            caps.name("value")?.range(),
            property.is_some(),
        ))
    })
    // A classified domain can itself end in a switch. Its following
    // argument depends on the switch surviving the address projection.
    .chain(
        command_flag_re()
            .find_iter(text)
            .filter(|flag| flag.end() < text.len())
            .map(|flag| (flag.start(), flag.end()..flag.end(), false)),
    )
}

/// Recognize a leading label even when its value wraps onto another line.
pub(crate) fn starts_redacted_field(line: &str) -> bool {
    let switch = line
        .strip_prefix("--")
        .or_else(|| line.strip_prefix(['-', '/']));
    if let Some(body) = switch {
        let end = body
            .find(|ch: char| ch.is_whitespace() || matches!(ch, ':' | '='))
            .unwrap_or(body.len());
        let probe = format!("-{} x", &body[..end]);
        if command_flag_re()
            .find(&probe)
            .is_some_and(|m| m.start() == 0)
        {
            return true;
        }
    }

    let Some((key, _)) = switch.unwrap_or(line).split_once([':', '=']) else {
        return false;
    };
    let fields = [
        (msi_property_re(), "property"),
        (account_field_re(), "field"),
        (host_field_re(), "field"),
        (tenant_field_re(), "field"),
        (sensitive_field_re(), "field"),
    ];
    if line.starts_with(['{', '[', '"', '\'', '\\', '&'])
        && (encoded_provider_field_re()
            .captures_iter(line)
            .any(|caps| provider_mask(&caps).is_some())
            || fields.iter().any(|(rule, _)| rule.is_match(line)))
    {
        return true;
    }
    let key = key
        .trim_start_matches(|ch: char| ch.is_whitespace() || matches!(ch, '{' | '['))
        .trim_end()
        .trim_matches(['"', '\'', '\\']);
    if !key
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch.is_whitespace())
    {
        return false;
    }
    // Probe the label alone, even if the actual value starts on another line.
    let probe = format!("{key}=x");
    fields.into_iter().any(|(rule, group)| {
        rule.captures(&probe)
            .and_then(|caps| caps.name(group))
            .is_some_and(|label| label.start() == 0)
    })
}

/// A nested bracket prefix such as `[[PASSWORD=value]`. The outer bracket is
/// log syntax; the inner bracket belongs to the property name and must not be
/// mistaken for the guard that protects an emitted replacement token.
fn nested_msi_property_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?P<pre>\[)(?P<property>\[(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|(?:ACCESS|REFRESH|BEARER)_?TOKEN|TOKEN|(?:SECRET|PRIVATE)_?KEY|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*[:=]\s*)(?P<value>[^\r\n]+)"#,
        )
        .expect("nested MSI property regex must compile")
    })
}
/// A bounded guard for malformed secret replacement-token lookalikes.
///
/// A valid emitted token is returned unchanged. A bracketed `secret:` value
/// without a valid token body is hashed as one value before the generic
/// property projection can mistake `secret:` for an MSI property name.
fn secret_token_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        // An unescaped closing quote and member delimiter bound an
        // unterminated token in JSON. Leave unquoted values fail-closed.
        Regex::new(
            r#"(?i)"[ \t\r\n]*:[ \t\r\n]*(?P<quoted>"\[secret:(?:\\[^\r\n]|[^"\\\]\r\n])*")[ \t\r\n]*[,}]|\[secret:[^\]\r\n]+\]?"#,
        )
        .expect("secret token lookalike regex must compile")
    })
}

/// A bracketed MSI property whose unquoted value may contain spaces.
///
/// The general MSI-property expression intentionally stops unquoted values at
/// whitespace because an unbracketed command line continues with another
/// argument. Inside `[...]`, the closing bracket is the value boundary instead.
fn bracketed_msi_property_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?P<pre>^|[^\[])(?P<property>\[(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|(?:ACCESS|REFRESH|BEARER)_?TOKEN|TOKEN|(?:SECRET|PRIVATE)_?KEY|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*[:=]\s*)(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\]\r\n]*|[^"'\]\r\n][^\]\r\n]*)\]"#,
        )
        .expect("bracketed MSI property regex must compile")
    })
}

/// Organization-owned identifiers and device inventory values are sensitive
/// when they occur in an explicitly labelled field. Bare GUIDs remain visible
/// because they are often correlation keys rather than tenant identity.
fn sensitive_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)(?P<field>\b(?:serial(?:number)?|device(?:id|serial(?:number)?)|hardware(?:hash|identifier|id|data)|devicehardwaredata|credentialdata)[^\S\r\n]*["']?[^\S\r\n]*[:=]\s*)(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\r\n,;}:=\x22<>]*(?P<delimiter>[,;])|\[[a-z]+:[0-9a-f]{16}\][^\r\n,;}:=\x22<>]*$|\[[a-z]+:[0-9a-f]{16}\]|"(?:\\[^\r\n]|[^"\\\r\n])*["\\]?|'(?:\\[^\r\n]|[^'\\\r\n])*['\\]?|\{[^\S\r\n]*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[^\S\r\n]*\}|[^\s,;}\]<>(][^\s,;}\]<>]*)"#,

        )
        .expect("sensitive field redaction pattern must compile")
    })
}
fn credential_data_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)(?P<field>\b(?:CredentialData\s*["']?\s*[:=]\s*|Authorization[ \t]*["']?[ \t]*[:=][ \t]*))(?P<value>\[[^\]\r\n]*\]|"(?:\\[^\r\n]|[^"\\\r\n])*["\\]?|'(?:\\[^\r\n]|[^'\\\r\n])*['\\]?|[^\s,;}\]<>(][^\r\n,;}\]<>]*)"#,
        )
        .expect("credential data field regex must compile")
    })
}

/// Match only the key and opening delimiter. The encoding-specific scanners
/// distinguish an escaped quote inside the value from its closing delimiter.
fn encoded_provider_field_re() -> &'static Regex {
    static FIELD: OnceLock<Regex> = OnceLock::new();
    FIELD.get_or_init(|| {
        Regex::new(concat!(
            r#"(?i)&quot;(?P<entity>[\w. \t-]+)&quot;\s*:\s*&quot;"#,
            r#"|\\"(?P<escaped>[\w. \t-]+)\\"\s*:\s*\\""#,
        ))
        .expect("encoded provider field regex")
    })
}

fn scan_escaped_json_value(value: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = value.as_bytes();
    let mut quote = start;
    while quote < bytes.len() {
        if bytes[quote] == b'"' {
            let mut slash_count = 0;
            let mut cursor = quote;
            while cursor > start && bytes[cursor - 1] == b'\\' {
                slash_count += 1;
                cursor -= 1;
            }
            if slash_count == 1
                || (slash_count % 2 == 1 && is_escaped_json_boundary(value, quote + 1))
            {
                return Some((quote - 1, 2));
            }
        }
        quote += 1;
    }
    None
}

fn is_escaped_json_boundary(value: &str, start: usize) -> bool {
    let Some(remainder) = value.get(start..) else {
        return false;
    };
    let remainder = remainder.trim_start();
    if let Some(remainder) = remainder.strip_prefix('}') {
        let remainder = remainder.trim_start();
        if remainder.is_empty() || matches!(remainder.as_bytes().first(), Some(b']' | b'}' | b','))
        {
            return true;
        }
    }
    let Some(remainder) = remainder.strip_prefix(',') else {
        return false;
    };
    let remainder = remainder.trim_start();
    let Some(remainder) = remainder.strip_prefix(r#"\""#) else {
        return false;
    };
    let Some(field_end) = remainder.find(r#"\""#) else {
        return false;
    };
    remainder[field_end + 2..].trim_start().starts_with(':')
}

fn scan_entity_encoded_value(value: &str, start: usize) -> Option<(usize, usize)> {
    const QUOTE: &[u8] = b"&quot;";
    let mut escaped = false;
    for (offset, window) in value.as_bytes()[start..].windows(QUOTE.len()).enumerate() {
        if !escaped && window.eq_ignore_ascii_case(QUOTE) {
            return Some((start + offset, QUOTE.len()));
        }
        escaped = window[0] == b'\\' && !escaped;
    }
    None
}

fn decode_json_escaped_tracked(value: &RedactedText) -> RedactedText {
    let mut decoded = RedactedText::default();
    let mut chars = value.text.char_indices();
    while let Some((start, character)) = chars.next() {
        if character != '\\' {
            decoded.copy_from(value, start..start + character.len_utf8());
            continue;
        }
        let Some((next, character)) = chars.next() else {
            decoded.copy_from(value, start..value.text.len());
            break;
        };
        let end = next + character.len_utf8();
        let replacement = match character {
            '"' => Some("\""),
            '\\' => Some("\\"),
            '/' => Some("/"),
            'b' => Some("\u{0008}"),
            'f' => Some("\u{000c}"),
            'n' => Some("\n"),
            'r' => Some("\r"),
            't' => Some("\t"),
            _ => None,
        };
        if let Some(replacement) = replacement {
            decoded.transform_unit(value, start..end, replacement);
        } else {
            decoded.copy_from(value, start..end);
        }
    }
    decoded
}

fn encode_json_escaped_tracked(value: &RedactedText) -> RedactedText {
    let mut encoded = RedactedText::default();
    for (start, character) in value.text.char_indices() {
        let replacement = match character {
            '"' => Some(r#"\""#.to_owned()),
            '\\' => Some(r"\\".to_owned()),
            '\u{0008}' => Some(r"\b".to_owned()),
            '\u{000c}' => Some(r"\f".to_owned()),
            '\n' => Some(r"\n".to_owned()),
            '\r' => Some(r"\r".to_owned()),
            '\t' => Some(r"\t".to_owned()),
            character if character.is_control() => Some(format!(r"\u{:04x}", character as u32)),
            _ => None,
        };
        let range = start..start + character.len_utf8();
        if let Some(replacement) = replacement {
            encoded.transform_unit(value, range, &replacement);
        } else {
            encoded.copy_from(value, range);
        }
    }
    encoded
}

/// Decode a single layer of entities using the same rules as quoted field redaction.
/// Callers can reserve literal token names before substituting temporary markers.
pub fn decode_entity_value(value: &str) -> String {
    decode_entities(value, false)
}

fn decode_entities(value: &str, xml: bool) -> String {
    decode_entity_tracked(&RedactedText::source(value), xml).text
}

fn decode_entity_tracked(value: &RedactedText, xml: bool) -> RedactedText {
    let mut decoded = RedactedText::default();
    let mut cursor = 0;
    while cursor < value.text.len() {
        let remainder = &value.text[cursor..];
        let replacement = [
            ("&quot;", '"'),
            ("&apos;", '\''),
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
        ]
        .into_iter()
        .find_map(|(entity, character)| {
            remainder
                .starts_with(entity)
                .then_some((character, entity.len()))
        })
        .or_else(|| {
            let (number, consumed) = remainder.strip_prefix("&#").and_then(|rest| {
                // XML permits zero padding. Scan only the contiguous zeros and a
                // bounded numeric body, never the remaining document for each &.
                let mut limit = MAX_NUMERIC_ENTITY_BODY_BYTES;
                if xml {
                    let digits = rest.strip_prefix(['x', 'X']).unwrap_or(rest);
                    limit += digits.len() - digits.trim_start_matches('0').len();
                }
                rest.as_bytes()
                    .iter()
                    .take(limit + 1)
                    .position(|byte| *byte == b';')
                    .map(|end| (&rest[..end], end + 3))
            })?;
            let parsed = number
                .strip_prefix('x')
                .or_else(|| number.strip_prefix('X'))
                .map_or_else(
                    || number.parse::<u32>().ok(),
                    |hex| u32::from_str_radix(hex, 16).ok(),
                );
            parsed
                .and_then(char::from_u32)
                .map(|character| (character, consumed))
        });
        if let Some((character, consumed)) = replacement {
            decoded.transform_unit(
                value,
                cursor..cursor + consumed,
                character.encode_utf8(&mut [0; 4]),
            );
            cursor += consumed;
        } else {
            let character = remainder
                .chars()
                .next()
                .expect("cursor is within the string");
            let end = cursor + character.len_utf8();
            decoded.copy_from(value, cursor..end);
            cursor = end;
        }
    }
    decoded
}

fn encode_entity_tracked(value: &RedactedText) -> RedactedText {
    encode_entities_tracked(value, true)
}

fn encode_entities_tracked(value: &RedactedText, quotes: bool) -> RedactedText {
    let mut encoded = RedactedText::default();
    for (start, character) in value.text.char_indices() {
        let replacement = match character {
            '&' => Some("&amp;"),
            '"' if quotes => Some("&quot;"),
            '\'' if quotes => Some("&apos;"),
            '<' => Some("&lt;"),
            '>' => Some("&gt;"),
            _ => None,
        };
        let range = start..start + character.len_utf8();
        if let Some(replacement) = replacement {
            encoded.transform_unit(value, range, replacement);
        } else {
            encoded.copy_from(value, range);
        }
    }
    encoded
}

fn encoded_value_end(text: &str, start: usize, caps: &regex::Captures<'_>) -> (usize, usize) {
    if caps.name("escaped").is_some() {
        scan_escaped_json_value(text, start)
    } else {
        scan_entity_encoded_value(text, start)
    }
    .unwrap_or((text.len(), 0))
}

fn redact_encoded_fields(value: &RedactedText) -> RedactedText {
    let mut output = RedactedText::default();
    let mut cursor = 0;
    while let Some(caps) = encoded_provider_field_re().captures_at(&value.text, cursor) {
        let start = caps.get(0).expect("encoded field prefix").end();
        output.copy_from(value, cursor..start);
        cursor = start;
        let Some(mask) = provider_mask(&caps) else {
            continue;
        };
        let (end, delimiter) = encoded_value_end(&value.text, start, &caps);
        let body = value.slice(start..end);
        let escaped = caps.name("escaped").is_some();
        let decoded = if escaped {
            decode_json_escaped_tracked(&body)
        } else {
            decode_entity_tracked(&body, false)
        };
        let projected = match mask {
            ProviderMask::Security { address } => mask_security_value(decoded, address),
            ProviderMask::Sensitive => project_quoted(&decoded, "sensitive", false),
        };
        output.append(if escaped {
            encode_json_escaped_tracked(&projected)
        } else {
            encode_entity_tracked(&projected)
        });
        output.copy_from(value, end..end + delimiter);
        cursor = end + delimiter;
    }
    output.copy_from(value, cursor..value.text.len());
    output
}

pub(crate) fn is_redaction_token(value: &str) -> bool {
    let value = value.trim_matches(|character| character == '"' || character == '\'');
    value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .is_some_and(is_token_body)
}

/// Blank complete masking tokens without shifting byte or UTF-16 offsets.
pub(crate) fn blank_redaction_tokens(value: &str) -> Cow<'_, str> {
    let mut start = None;
    let mut clean = String::new();
    let mut copied_until = 0;
    for (offset, bracket) in value.match_indices(['[', ']']) {
        if bracket == "[" {
            start = Some(offset);
        } else if let Some(start) = start.take() {
            let end = offset + 1;
            if is_redaction_token(&value[start..end]) {
                clean.push_str(&value[copied_until..start]);
                clean.extend(std::iter::repeat_n(' ', end - start));
                copied_until = end;
            }
        }
    }
    if copied_until == 0 {
        return Cow::Borrowed(value);
    }
    clean.push_str(&value[copied_until..]);
    Cow::Owned(clean)
}

/// Retain the original quote policy, including unmatched opening quotes.
fn quoted_inner(value: &str) -> (Option<char>, std::ops::Range<usize>) {
    let quote = value
        .chars()
        .next()
        .filter(|character| *character == '"' || *character == '\'');
    let inner = quote.and_then(|quote| {
        value
            .strip_prefix(quote)
            .and_then(|value| value.strip_suffix(quote))
    });
    (
        quote,
        inner.map_or(0..value.len(), |inner| 1..1 + inner.len()),
    )
}

fn project_quoted(value: &RedactedText, kind: &str, preserve_whole: bool) -> RedactedText {
    let (quote, inner_range) = quoted_inner(&value.text);
    let inner = value.slice(inner_range);
    let projected = if preserve_whole && already_masked(&inner.text) {
        inner
    } else {
        preserve_token_mask_tail_tracked(&inner, kind)
            .unwrap_or_else(|| RedactedText::masked(kind, &inner.text))
    };
    let mut output = RedactedText::default();
    if quote.is_some() {
        output.copy_from(value, 0..1);
    }
    output.append(projected);
    if quote.is_some() {
        output.copy_from(value, 0..1);
    }
    output
}

fn project_trimmed(
    value: RedactedText,
    kind: &str,
    preserve_whole: bool,
    keep_trailing: bool,
) -> RedactedText {
    let end = value.text.trim_end().len();
    let inner = value.slice(0..end);
    let mut output = if preserve_whole && already_masked(&inner.text) {
        inner
    } else {
        preserve_token_mask_tail_tracked(&inner, kind)
            .unwrap_or_else(|| RedactedText::masked(kind, &inner.text))
    };
    if keep_trailing {
        output.copy_from(&value, end..value.text.len());
    }
    output
}

/// A captured delimiter belongs to the field grammar, not to its value.
fn project_delimited(
    value: RedactedText,
    delimiter: &str,
    project: impl FnOnce(&RedactedText) -> RedactedText,
) -> RedactedText {
    let end = value
        .text
        .strip_suffix(delimiter)
        .unwrap_or(&value.text)
        .len();
    let mut output = project(&value.slice(0..end));
    output.copy_from(&value, end..value.text.len());
    output
}

/// An account named in an explicit field.
///
/// `RunAsUser = CONTOSO\jsmith` carries an identity that neither the UPN rule
/// nor the path rule matches. The value is bounded by a delimiter, a quote, or
/// the end of the line — the same shape as the path rule — never by
/// whitespace: Windows account display forms contain spaces
/// (`CONTOSO\John Doe`), and bounding on whitespace exported the second half
/// of the name verbatim.
fn account_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)(?P<pre>^|[^\[])(?P<field>(?:\[(?:RunAsUser|RunAsAccount|TargetUserName|UserName|UserPrincipalName|LoggedOnUser|Account|UserId|Upn|SubjectUserName|SubjectDomainName)\s*["']?\s*=\s*|\b(?:RunAsUser|RunAsAccount|TargetUserName|UserName|UserPrincipalName|LoggedOnUser|Account|UserId|Upn|SubjectUserName|SubjectDomainName)\s*["']?\s*[:=]\s*))(?P<value>\[[A-Za-z]+:[0-9a-fA-F]+[^\r\n,;\x22<>]*|["'][^"\r\n]*["']|[^\s,;\r\n\x22\[(][^,;\r\n\x22<>]*)"#,
        )
        .expect("account field regex must compile")
    })
}

/// Rendered Security event labels take one physical line each. Horizontal
/// whitespace keeps an empty field from capturing the next line's label.
fn security_event_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"(?imR)(?P<label>(?:^|[:=;])[ \t]*(?:(?:Network[ \t]+)?Account[ \t]+(?:Name|Domain)|Workstation[ \t]+Name|(?P<address>Source[ \t]+Network[ \t]+Address))[ \t]*:[ \t]*)(?P<value>[^\r\n]*)",
        )
        .expect("rendered Security event field regex must compile")
    })
}

/// The nested form of an explicitly bracketed account field.
fn nested_account_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)(?P<pre>\[)(?P<field>\[(?:RunAsUser|RunAsAccount|TargetUserName|UserName|UserPrincipalName|LoggedOnUser|Account|UserId|Upn|SubjectUserName|SubjectDomainName)\s*["']?\s*[:=]\s*)(?P<value>[^\r\n,;\x22<>(][^\r\n,;\x22<>]*)"#,
        )
        .expect("nested account field regex must compile")
    })
}

/// A hostname named in an explicit field, or the server segment of a UNC path.
///
/// Free-standing hostnames are indistinguishable from ordinary words, so only
/// the anchored shapes are masked: a device-name field, and the first segment
/// after a UNC `\\` (single or JSON-escaped separators, like the path rule).
fn host_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        // A value that begins with an emitted token must not be re-hashed, or
        // the stable `[host:…]` token is destroyed on the second pass; the
        // closure preserves the token and masks any non-token fragment glued
        // after it (`preserve_token_mask_tail`), while a malformed
        // token-lookalike is still masked rather than trusted.
        Regex::new(
            r#"(?i)(?P<field>\b(?:ComputerName|Computer|MachineName|HostName|DeviceName|RemoteHost)\s*["']?\s*[:=]\s*)(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>]*(?P<delimiter>[,;])|\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>]*$|\[[a-z]+:[0-9a-f]{16}\]|"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;\r\n\x22<>(][^\s,;\r\n\x22<>]*)"#,

        )
        .expect("host field regex must compile")
    })
}

fn unc_host_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        // The prefix must not follow a drive-colon: `C:\\Users` is a
        // JSON-escaped local path, not a UNC root. Start-of-text or a
        // separator character anchors a real `\\server` (or its JSON-escaped
        // `\\\\server` form).
        Regex::new(
            r#"(?P<prefix>(?:^|[\s\x22'=,;(])[\\]{2,4})(?P<host>[^\s\\/\x22'\[,;.][^\s\\/\x22',;]*)"#,
        )
        .expect("unc host regex must compile")
    })
}

/// A tenant id named in an explicit field. GUIDs in general are correlation
/// keys (app ids, deployment types) and must survive; only the field-anchored
/// tenant shape is an organization identifier.
fn tenant_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)(?P<field>\b(?:AAD)?Tenant\s*Id\s*["']?\s*[:=]\s*)(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>]*(?P<delimiter>[,;])|\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>]*$|\[[a-z]+:[0-9a-f]{16}\]|\{[^\S\r\n]*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[^\S\r\n]*\}|\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|\[[^\]\r\n]*\]|"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]<>(][^\s,;}\]<>]*)"#,
        )
        .expect("tenant field regex must compile")
    })
}

/// A Windows security identifier, anywhere in the text.
/// The `S-1-…` shape is unambiguous enough to mask without an anchor, and a
/// SID identifies a user or machine exactly as strongly as a UPN does.
///
/// Case-insensitive like every other rule in this file. Windows itself emits the
/// uppercase form, but third-party logs and JSON round-trips lowercase
/// identifiers, and a `s-1-5-21-…` exporting verbatim while the uppercase form
/// masked was an inconsistency nothing in the code or the docs intended.
fn sid_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"(?i)\bS-1-\d+(?:-\d+){2,}").expect("sid regex must compile"))
}

/// Every Windows SID in `text`, as `(byte offset, matched text)`.
///
/// Public so anything needing to *find* SIDs — the fixture privacy scanner most
/// of all — asks this grammar instead of restating the shape. A detector that
/// re-implements what the masker matches will drift from it, and drift in a
/// safety net is invisible by construction: the check whose job is catching a
/// leak is the one place a mismatch goes unnoticed.
pub fn sid_occurrences(text: &str) -> Vec<(usize, &str)> {
    sid_re()
        .find_iter(text)
        .map(|found| (found.start(), found.as_str()))
        .collect()
}

/// Whether `kind:hash` is a well-formed token body — the one validity rule
/// [`split_leading_token`] and [`already_masked`] share.
fn is_token_body(body: &str) -> bool {
    let Some((kind, hash)) = body.split_once(':') else {
        return false;
    };
    !kind.is_empty()
        && kind.chars().all(|c| c.is_ascii_lowercase())
        && hash.len() == 16
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether a value is already a replacement token (optionally quoted), so
/// re-masking cannot hash a token and break idempotence.
fn already_masked(value: &str) -> bool {
    value
        .trim_matches(|c| c == '\x22' || c == '\'')
        .trim_end()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(is_token_body)
}

/// Split a value that begins with a well-formed token into the token and the
/// remainder.
///
/// The remainder is where the pre-existing trailing-identity leak lived: a
/// value like `[upn:…] (aka CONTOSO\jsmith.adm)` was returned verbatim to
/// protect the token, and the identity after it leaked. Callers preserve the
/// token and mask the non-empty remainder — deterministic over-masking of a
/// trailing fragment is safe where under-masking a second identity is not,
/// the same trade the `-Command` rule makes. A remainder that is itself a
/// token (a previous pass's tail mask) is left alone for idempotence.
pub fn split_leading_token(value: &str) -> Option<(&str, &str)> {
    let rest = value.strip_prefix('[')?;
    let end = rest.find(['[', ']'])?;
    if rest.as_bytes()[end] != b']' || !is_token_body(&rest[..end]) {
        return None;
    }
    // `end` indexes into `rest`, which starts one byte after the `[`, so the
    // closing bracket sits at `end + 1` in `value` and the split lands after it.
    Some(value.split_at(end + 2))
}

/// The preserved-token projection of a field value: keep the leading token,
/// mask a non-empty tail with `kind`, and leave an already-masked tail alone.
/// Returns `None` when the value does not begin with a well-formed token.
fn preserve_token_mask_tail_tracked(value: &RedactedText, kind: &str) -> Option<RedactedText> {
    let (token, _) = split_leading_token(&value.text)?;
    let mut projected = value.slice(0..token.len());
    let mut cursor = token.len();
    loop {
        let rest = &value.text[cursor..];
        let rest_trimmed = rest.trim_start();
        if rest_trimmed.is_empty() || already_masked(rest_trimmed) {
            projected.copy_from(value, cursor..value.text.len());
            return Some(projected);
        }
        let lead_len = rest.len() - rest_trimmed.len();
        projected.copy_from(value, cursor..cursor + lead_len);
        cursor += lead_len;
        if let Some((next_token, _)) = split_leading_token(rest_trimmed) {
            projected.copy_from(value, cursor..cursor + next_token.len());
            cursor += next_token.len();
            continue;
        }
        projected.push_generated(&stable_token(kind, rest_trimmed), rest_trimmed);
        return Some(projected);
    }
}

#[cfg(test)]
fn preserve_token_mask_tail(value: &str, kind: &str) -> Option<String> {
    preserve_token_mask_tail_tracked(&RedactedText::source(value), kind).map(|output| output.text)
}

/// Mask a value that is sensitive because of *which field it is*, not because of
/// any shape the value has.
///
/// [`redact_text`] can only mask what it recognizes from shape, and some of the
/// strongest identifiers have none: a device id, a certificate thumbprint or a
/// bare tenant domain is indistinguishable from any other opaque word. A lane
/// that knows a field holds one of those has nothing to match on, so this is
/// the entry point for the typed case — it keeps the derivation here, where the
/// one minter and (when they land) the keying and the analysis scope live,
/// rather than letting each lane mint its own. `kind` is the caller's own
/// vocabulary and is the domain separator between one kind of identifier and
/// another.
///
/// A value that is already a replacement token is returned unchanged, so
/// projecting an already-projected value is a no-op.
pub fn redact_field_value(kind: &str, value: &str) -> String {
    if already_masked(value) {
        return value.to_string();
    }
    stable_token(kind, value)
}

/// One character of a case-folded view of some source text, and the byte range
/// of the source character it came from.
///
/// Folding can turn one character into several (`İ` lowercases to `i` plus
/// U+0307), so a folded view cannot be sliced: an offset into it would not
/// address the same text as an offset into the source. Every folded character
/// therefore carries the source range it came from, and a match reports the
/// range its first and last characters cover.
pub(crate) struct FoldedChar {
    folded: char,
    source_start: usize,
    source_end: usize,
}

/// Case-fold `value` for caseless matching, keeping every folded character tied
/// to the source range it came from.
///
/// This is the one caseless rule in the crate, and the two lanes that own a
/// caseless identity both call it: the Autopilot export
/// (`intune::enrollment::windows::autopilot::redaction`) and the dsregcmd
/// projection (`dsregcmd::redaction`). The fold is `to_lowercase` -- not
/// `to_ascii_lowercase`, because an identity can carry a non-ASCII letter --
/// and it is the same fold at every level: the key a lane files an identity
/// under, the token that key mints, and the match [`find_ignore_case`]
/// performs. [`folded_chars_equal`] adds the second accept path, `to_uppercase`
/// equality, which is what reaches Greek's final sigma (`Σ` and `ς` both
/// uppercase to `Σ` while their lowercase forms differ).
pub(crate) fn fold_with_offsets(value: &str) -> Vec<FoldedChar> {
    let mut folded = Vec::with_capacity(value.len());
    for (source_start, source) in value.char_indices() {
        let source_end = source_start + source.len_utf8();
        for folded_char in source.to_lowercase() {
            folded.push(FoldedChar {
                folded: folded_char,
                source_start,
                source_end,
            });
        }
    }
    folded
}

/// The next occurrence of `literal` in the folded view of `haystack`, at or
/// after the source byte offset `from`, as the source byte range it covers.
///
/// Called by the two lanes that scrub classified literals out of free text --
/// the Autopilot export and the dsregcmd projection -- each folding the text
/// once per scrub with [`fold_with_offsets`] and sharing that one view across
/// every literal it holds.
///
/// Both sides are compared one folded character per side per step, so a
/// character that folds to several still lines up: a typed `İSTANBUL-PC` folds
/// to `i`, U+0307, `stanbul-pc`, and the narrative spelling `İstanbul-PC` folds
/// to exactly that same sequence. `literal` is a literal-table key, so it
/// arrives already folded, and the caller folds `haystack` once per call rather
/// than once per literal. A match reports offsets into `haystack` itself, never
/// into the folded view, which lowercasing may have resized.
///
/// Out of reach, and deliberately so, are the spellings the fold does not
/// reproduce:
///
/// * the Turkic dotless `i` never equals `İ`: default folding yields `i` plus
///   U+0307, and only Unicode's Turkic mapping drops the dot;
/// * one-to-many spellings such as `ß` against `SS`, or a ligature against the
///   letters it stands for, cannot line up at all, because each step consumes
///   one folded character per side;
/// * the same letter in another *normalization form* does not match. A typed
///   precomposed `PC-ÉLODIE` folds to `pc-élodie`, while a narrative spelling of
///   `PC-E` plus U+0301 folds to `e`, U+0301 and fails at that position, so that
///   spelling stays visible.
///
/// Normalizing would close the last of those, and is not done: it rewrites the
/// narrative on its way into the export, which is a behaviour change with its
/// own trade-offs rather than a free win. Tests in both lanes pin these gaps so
/// they stay decisions on record.
pub(crate) fn find_ignore_case(
    haystack: &str,
    literal: &str,
    folded: &[FoldedChar],
    from: usize,
) -> Option<(usize, usize)> {
    let expected: Vec<char> = literal.chars().collect();
    if expected.is_empty() {
        return None;
    }
    // Folded characters are in source order, so everything before `from` is a
    // prefix of the slice: skip it in one binary search rather than walking it
    // character by character. Both lanes call this once per literal per record,
    // pointed at what their previous match consumed, so rescanning the consumed
    // prefix is what made a long narrative quadratic in its literal count.
    let first = folded.partition_point(|folded_char| folded_char.source_start < from);
    for (index, folded_char) in folded.iter().enumerate().skip(first) {
        let start = folded_char.source_start;
        // A match has to consume whole source characters at both ends. Folding
        // is one-to-many (`İ` lowercases to `i` plus U+0307), and the comparison
        // steps one folded character per side, so a window can otherwise line up
        // against part of a character: the literal `PC-i` reaches the narrative's
        // `PC-İ` and masks a spelling the rules above call a different identity.
        // Starting mid-character is the same defect read the other way, and the
        // entries of one source character share its `source_start`.
        if index > 0 && folded[index - 1].source_start == start {
            continue;
        }
        // The value spelled exactly as it was typed, which needs no folding and
        // keeps the scan proportional to a memchr when nothing differs in case.
        if haystack[start..].starts_with(literal) {
            return Some((start, start + literal.len()));
        }
        let Some(window) = folded.get(index..index + expected.len()) else {
            break;
        };
        let last = index + window.len() - 1;
        let ends_a_source_character = folded
            .get(last + 1)
            .is_none_or(|next| next.source_start != window[window.len() - 1].source_start);
        let matched = ends_a_source_character
            && window
                .iter()
                .zip(&expected)
                .all(|(candidate, expected)| folded_chars_equal(candidate.folded, *expected));
        if matched {
            return Some((start, window[window.len() - 1].source_end));
        }
    }
    None
}

/// Whether two folded characters are the same letter in another case.
///
/// Comparing only lowercase forms misses the final sigma: `Σ` folds to `σ`,
/// while `ς` keeps its own shape. Both uppercase to `Σ`, so the uppercase
/// expansions settle it.
fn folded_chars_equal(left: char, right: char) -> bool {
    left == right || left.to_uppercase().eq(right.to_uppercase())
}

/// Independent comparison for checking the identity key against the scrubber.
#[cfg(test)]
fn caseless_equal(left: &str, right: &str) -> bool {
    let left = fold_with_offsets(left);
    let right = fold_with_offsets(right);
    left.len() == right.len()
        && left
            .iter()
            .zip(&right)
            .all(|(left, right)| folded_chars_equal(left.folded, right.folded))
}

/// Identity key for the case equivalence used by [`find_ignore_case`].
///
/// A lane that files identities in a map needs a key, and a key that folds
/// differently from the comparison is how one identity reaches two tokens:
/// Autopilot keyed on `to_lowercase` while the scrub compared with the rule
/// above, and `Σ` against final `ς` -- equal here, two different lowercase
/// letters there -- minted two tokens for one device. This function is the
/// comparison written as a string, so map lookup and match cannot disagree.
///
/// Each folded character becomes its uppercase expansion, and a separator marks
/// where one character's expansion ends. Both parts are load-bearing: the
/// uppercase expansion is what settles the final sigma, and the separator is what
/// keeps `ß` -- one folded character expanding to `SS` -- apart from `SS`, two
/// folded characters each expanding to `S`. That makes the key equal exactly when
/// the comparison is: same number of folded characters, each expanding to the
/// same uppercase.
pub(crate) fn caseless_key(value: &str) -> String {
    let mut key = String::with_capacity(value.len());
    for source in value.chars() {
        append_caseless_char(&mut key, source);
    }
    key
}

/// Extend the same key one whole source character at a time. A prefix lookup
/// must never accept just part of a multi-character lowercase expansion.
pub(crate) fn append_caseless_char(key: &mut String, source: char) {
    for folded in source.to_lowercase() {
        if !key.is_empty() {
            key.push('\u{1}');
        }
        key.extend(folded.to_uppercase());
    }
}

/// Keep rendered Security labels within each part while retaining the shared text rules.
pub(crate) fn redact_text_parts(message: &str, fields: &[&str]) -> String {
    let bytes = fields.iter().fold(message.len(), |bytes, field| {
        bytes.saturating_add(1).saturating_add(field.len())
    });
    if bytes > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }

    let mut masked = RedactedText {
        text: String::with_capacity(bytes),
        ..Default::default()
    };
    for (index, part) in std::iter::once(message)
        .chain(fields.iter().copied())
        .enumerate()
    {
        // XML quotes close even after a literal backslash. Strip credential attributes
        // before the assignment matcher can consume the following message and code.
        let embedded = crate::diagnosis::mask_event_part_markup(part);
        let Some(projected) = project_xml_fields_tracked(&embedded, None) else {
            return REDACTION_OVERSIZE_MARKER.to_owned();
        };
        if index != 0 {
            masked.text.push(' ');
        }
        if projected.text.contains("</") {
            append_xml_security_fields(&mut masked, &projected);
        } else {
            masked.append(redact_security_event_fields(projected));
        }
        if masked.text.len() > MAX_REDACTION_TEXT_BYTES {
            return REDACTION_OVERSIZE_MARKER.to_owned();
        }
    }
    redact_preprocessed(masked).into_text()
}

/// Mask the sensitive spans inside a free-text value.
pub fn redact_text(value: &str) -> String {
    redact_rendered_text_with_spans(value).into_text()
}

pub(crate) fn redact_rendered_text_with_spans(value: &str) -> RedactedText {
    if value.len() > MAX_REDACTION_TEXT_BYTES {
        return RedactedText::generated(REDACTION_OVERSIZE_MARKER, "");
    }
    redact_preprocessed(redact_security_event_fields(RedactedText::source(value)))
}

fn xml_markup_re() -> &'static Regex {
    static MARKUP: OnceLock<Regex> = OnceLock::new();
    MARKUP.get_or_init(|| {
        Regex::new(
            r#"(?s)<!\[CDATA\[.*?(?:\]\]>|\z)|<!--.*?-->|<\?.*?\?>|<(?:[^<>"']|"[^"]*"|'[^']*')*>"#,
        )
        .expect("XML text boundary regex")
    })
}

// Match against the decoded text, but preserve the boundaries outside each
// replacement. Losing one can turn two separate strings into a new error code.
fn project_rendered_fields(
    input: &RedactedText,
    xml_boundaries: Option<&[usize]>,
    decoded_entities: bool,
    blank_repeats: Option<&CredentialMask<'_>>,
) -> Option<RedactedText> {
    // A provider may repeat a structured credential across text, entities,
    // comments and CDATA. Match once on the joined text, keeping byte offsets.
    let blanked = blank_repeats
        .and_then(|mask| mask(&input.text))
        .map(|text| RedactedText {
            text,
            ..Default::default()
        });
    let source = blanked.as_ref().unwrap_or(input);
    let text = source.text.as_str();
    let boundaries = xml_boundaries.unwrap_or_default();
    let append = |out: &mut RedactedText, value: RedactedText| {
        if xml_boundaries.is_some() && value.text.contains(['&', '<', '>']) {
            // These are text nodes. Preserve quotes so a neighboring assignment
            // still has its original boundaries when shared redaction runs.
            out.append(encode_entities_tracked(&value, false));
        } else {
            out.append(value);
        }
    };
    // Process matches in source order. CredentialData can span several words
    // and takes priority over the shorter MSI assignment at the same offset.
    // Match addresses across markup within this text node, never across sibling fields.
    let mut matches = [
        security_event_field_re(),
        credential_data_field_re(),
        msi_property_re(),
        &upn_patterns().0,
        &upn_patterns().1,
        quoted_provider_field_re(),
        numeric_provider_field_re(),
        encoded_provider_field_re(),
    ]
    .map(|pattern| {
        pattern
            .captures_iter(text)
            .filter_map(|caps| {
                let whole = caps.get(0).expect("field match");
                let field = caps.name("property").unwrap_or(whole);
                if caps.name("number").is_some() {
                    numeric_provider_mask(text, &caps)?;
                } else if caps.name("key").is_some() {
                    provider_mask(&caps)?;
                } else if caps.name("escaped").is_some() || caps.name("entity").is_some() {
                    provider_mask(&caps)?;
                    let (end, delimiter) = encoded_value_end(text, whole.end(), &caps);
                    return Some(field.start()..end + delimiter);
                }
                Some(field.start()..whole.end())
            })
            .peekable()
    });
    let mut cuts = boundaries.iter().copied().peekable();
    let mut output = RedactedText::default();
    let mut copied = 0;
    let mut next_cut = 0;
    let mut copy_visible = |out: &mut RedactedText, mut start: usize, end: usize| {
        while let Some(at) = cuts.next_if(|at| *at <= end) {
            if at >= start && at > 0 && at < text.len() {
                append(out, source.slice(start..at));
                out.text.push_str("<![CDATA[]]>");
                start = at;
            }
        }
        append(out, source.slice(start..end));
    };
    let mut fields = std::iter::from_fn(|| {
        let (kind, _) = matches
            .iter_mut()
            .enumerate()
            .filter(|(kind, _)| *kind < 3 || xml_boundaries.is_some())
            .filter_map(|(kind, stream)| stream.peek().map(|span| (kind, span.start)))
            .min_by_key(|&(_, start)| start)?;
        Some((kind, matches[kind].next().expect("peeked field")))
    })
    .peekable();
    while let Some((kind, mut span)) = fields.next() {
        // A rendered label inside a credential must not derive an identity,
        // even when both values end at the same offset.
        let mut overlapping = false;
        while let Some((other, next)) = fields.next_if(|(_, next)| next.start < span.end) {
            // The MSI rule accepts commas in unquoted command arguments. A numeric
            // provider member already has a boundary before the next JSON field.
            if (kind == 1 && other == 2 && next.start == span.start)
                || (kind == 6 && matches!(other, 1 | 2))
            {
                continue;
            }
            overlapping |= other == 0 || next.end > span.end;
            span.end = span.end.max(next.end);
        }
        while boundaries.get(next_cut).is_some_and(|&at| at <= span.start) {
            next_cut += 1;
        }
        let raw = &text[span.clone()];
        let replacement = if overlapping {
            RedactedText::generated("restricted", raw)
        } else if kind == 0 {
            mask_rendered_labels(source.slice(span.clone()))
        } else if kind == 6
            || decoded_entities
            || boundaries.get(next_cut).is_some_and(|&at| at < span.end)
        {
            redact_text_with_spans(raw)
        } else {
            continue;
        };
        if replacement.text != raw {
            copy_visible(&mut output, copied, span.start);
            append(&mut output, replacement);
            copied = span.end;
        }
    }
    if copied == 0 && blanked.is_none() {
        return None;
    }
    copy_visible(&mut output, copied, text.len());
    Some(output)
}

/// Mask rendered Security fields and credentials split between XML text and CDATA.
/// Returns None if the input or projected XML exceeds the text limit.
/// Callers still apply their normal per-node and attribute redaction rules.
pub fn redact_split_xml_security_fields(value: &str) -> Option<Cow<'_, str>> {
    project_xml_fields(value, None)
}

type CredentialMask<'a> = dyn Fn(&str) -> Option<String> + 'a;

pub(crate) fn project_xml_fields<'a>(
    value: &'a str,
    blank_repeats: Option<&CredentialMask<'_>>,
) -> Option<Cow<'a, str>> {
    let projected = project_xml_fields_tracked(value, blank_repeats)?;
    Some(if projected.text == value {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(projected.text)
    })
}

fn project_xml_fields_tracked(
    value: &str,
    blank_repeats: Option<&CredentialMask<'_>>,
) -> Option<RedactedText> {
    if value.len() > MAX_REDACTION_TEXT_BYTES {
        return None;
    }
    if blank_repeats.is_none()
        && (!value.contains('<')
            || (!value.contains('&')
                && !value.contains("<![CDATA[")
                && !value.contains("<!--")
                && !value.contains("<?")))
    {
        return Some(RedactedText::source(value));
    }

    let mut output = RedactedText::default();
    let mut copied = 0;
    let mut joined_text = RedactedText::default();
    let mut boundaries = Vec::new();
    let mut decoded_entities = false;
    let mut start = 0;
    let mut cursor = 0;
    let spans = xml_markup_re()
        .find_iter(value)
        .map(|span| span.range())
        .chain(std::iter::once(value.len()..value.len()));
    for span in spans {
        let tag = &value[span.clone()];
        let cdata = tag.strip_prefix("<![CDATA[");
        let joined = cdata.is_some() || tag.starts_with("<!--") || tag.starts_with("<?");
        let source = &value[cursor..span.start];
        if joined
            || cursor != start
            || source.contains('&')
            || (blank_repeats.is_some() && !source.is_empty())
        {
            let decoded = decode_entities(source, true);
            decoded_entities |= decoded.len() != source.len();
            joined_text.text.push_str(&decoded);
            if joined {
                boundaries.push(joined_text.text.len());
                if let Some(body) = cdata {
                    joined_text
                        .text
                        .push_str(body.strip_suffix("]]>").unwrap_or(body));
                    boundaries.push(joined_text.text.len());
                }
                cursor = span.end;
                continue;
            }
            boundaries.dedup();
            if let Some(masked) = project_rendered_fields(
                &joined_text,
                Some(&boundaries),
                decoded_entities,
                blank_repeats,
            ) {
                output.text.push_str(&value[copied..start]);
                output.append(masked);
                if output.text.len() > MAX_REDACTION_TEXT_BYTES {
                    return None;
                }
                copied = span.start;
            }
            joined_text.text.clear();
            boundaries.clear();
            decoded_entities = false;
        }
        start = span.end;
        cursor = span.end;
    }
    if copied == 0 {
        return Some(RedactedText::source(value));
    }
    output.text.push_str(&value[copied..]);
    (output.text.len() <= MAX_REDACTION_TEXT_BYTES).then_some(output)
}

pub(crate) fn redact_xml_text(
    value: &str,
    blank_repeats: Option<&CredentialMask<'_>>,
) -> RedactedText {
    redact_preprocessed(xml_security_fields(value, blank_repeats))
}

fn xml_security_fields(value: &str, blank_repeats: Option<&CredentialMask<'_>>) -> RedactedText {
    let Some(projected) = project_xml_fields_tracked(value, blank_repeats) else {
        return RedactedText::generated(REDACTION_OVERSIZE_MARKER, "");
    };
    let mut masked = RedactedText::default();
    append_xml_security_fields(&mut masked, &projected);
    masked
}

fn append_xml_security_fields(masked: &mut RedactedText, value: &RedactedText) {
    let markup = xml_markup_re();
    let mut start = 0;
    for span in markup.find_iter(&value.text) {
        if start < span.start() {
            masked.append(redact_security_event_fields(
                value.slice(start..span.start()),
            ));
        }
        if let Some(cdata) = span.as_str().strip_prefix("<![CDATA[") {
            let body = cdata.strip_suffix("]]>").unwrap_or(cdata);
            let from = span.start() + "<![CDATA[".len();
            let to = from + body.len();
            masked.copy_from(value, span.start()..from);
            masked.append(redact_security_event_fields(value.slice(from..to)));
            masked.copy_from(value, to..span.end());
        } else {
            masked.copy_from(value, span.range());
        }
        start = span.end();
    }
    masked.append(redact_security_event_fields(
        value.slice(start..value.text.len()),
    ));
}

fn redact_secret_and_upn_tokens(source: RedactedText) -> RedactedText {
    let masked = source.replace_all(secret_token_re(), |source, caps| {
        if caps.name("quoted").is_some() {
            return source.replace_value(caps, "quoted", |value| {
                project_quoted(&value, "secret", false)
            });
        }
        let matched = caps
            .get(0)
            .expect("secret token capture includes the full match");
        if is_redaction_token(matched.as_str()) {
            source.slice(matched.range())
        } else {
            RedactedText::masked("secret", matched.as_str())
        }
    });
    // A complete address on the next line owns its local part before a
    // preceding, incomplete address can mistake it for a domain.
    let (ordinary, wrapped) = upn_patterns();
    let masked = masked.replace_all(ordinary, |_, caps| RedactedText::masked("upn", &caps[0]));
    if !wrapped.is_match(&masked.text) {
        return masked;
    }

    // A dotted assignment can look like a domain, even when its value is
    // outside the shared field grammar. Keep the whole key for native export.
    static ASSIGNMENT: OnceLock<Regex> = OnceLock::new();
    let assignment = ASSIGNMENT.get_or_init(|| {
        Regex::new(r#"\A([\w.-]+)\s*["']?\s*([:=])"#).expect("assignment regex must compile")
    });
    masked.replace_all(wrapped, |source, caps| {
        let matched = caps.get(0).expect("whole wrapped UPN match");
        let wrap = caps.get(1).expect("UPN line break");
        let line = source.text[wrap.end()..]
            .split(['\r', '\n'])
            .next()
            .unwrap_or_default();
        let domain_len = matched.end() - wrap.end();
        let assignment_key = assignment.captures(line).is_some_and(|key| {
            &key[2] == "=" || crate::diagnosis::canonical_sensitive_label(&key[1]).is_some()
        });
        // A separate status field starts after the apparent domain. Only
        // an overlapping field, such as Auth.Tenant Id, owns these bytes.
        let overlaps_field = |pattern: &Regex| {
            pattern
                .find(line)
                .is_some_and(|field| field.start() < domain_len)
        };
        if assignment_key
            || overlaps_field(tenant_field_re())
            || overlaps_field(account_field_re())
            || overlaps_field(msi_property_re())
            || overlaps_field(sensitive_field_re())
            || overlaps_field(host_field_re())
            || overlaps_field(credential_data_field_re())
        {
            let mut token =
                RedactedText::masked("upn", &source.text[matched.start()..wrap.start()]);
            token.copy_from(source, wrap.start()..matched.end());
            return token;
        }
        let canonical = matched.as_str().replace(wrap.as_str(), "");
        let mut token = RedactedText::generated(&stable_token("upn", &canonical), matched.as_str());
        if matched.end() < source.text.len() {
            token.copy_from(source, wrap.range());
        }
        token
    })
}

fn redact_security_event_fields(value: RedactedText) -> RedactedText {
    if !value.text.contains(['"', '\'']) {
        return mask_rendered_labels(value);
    }
    if !security_event_field_re().is_match(&value.text) {
        return value;
    }
    project_rendered_fields(&value, None, false, None).unwrap_or(value)
}

fn mask_rendered_labels(value: RedactedText) -> RedactedText {
    value.replace_all(security_event_field_re(), |source, caps| {
        source.replace_value(caps, "value", |field| {
            mask_security_value(field, caps.name("address").is_some())
        })
    })
}

fn mask_security_value(field: RedactedText, address: bool) -> RedactedText {
    let inner = field.text.trim_end();
    let absent_address = address && matches!(inner, "(missing)" | "(unknown)" | "(none)");
    if inner.is_empty() || inner == "-" || absent_address || already_masked(inner) {
        return field;
    }
    // Keep the original generated spans of a complete UPN. An unscoped
    // Security field must not introduce a new cross-capture identifier.
    let masked = redact_secret_and_upn_tokens(field.slice(0..inner.len()));
    let mut token = if already_masked(&masked.text) {
        masked
    } else {
        RedactedText::generated("restricted", inner)
    };
    token.copy_from(&field, inner.len()..field.text.len());
    token
}

fn quoted_provider_field_re() -> &'static Regex {
    static FIELD: OnceLock<Regex> = OnceLock::new();
    FIELD.get_or_init(|| {
        Regex::new(concat!(
            r#"(?P<key>"(?:\\[^\r\n]|[^"\\\r\n])+")\s*:\s*"#,
            r#"(?P<value>"(?P<body>(?:\\[^\r\n]|[^"\\\r\n])*\\?)"?)"#,
        ))
        .expect("quoted provider field regex")
    })
}

enum ProviderMask {
    Security { address: bool },
    Sensitive,
}

fn provider_mask(caps: &regex::Captures<'_>) -> Option<ProviderMask> {
    let key = if let Some(key) = caps.name("key") {
        Cow::Owned(serde_json::from_str::<String>(key.as_str()).ok()?)
    } else {
        Cow::Borrowed(
            caps.name("escaped")
                .or_else(|| caps.name("entity"))?
                .as_str(),
        )
    };
    let label = key.trim();
    if let Some(security) = security_event_field_re().captures(&format!("{label}:")) {
        return Some(ProviderMask::Security {
            address: security.name("address").is_some(),
        });
    }
    (crate::diagnosis::canonical_sensitive_label(label).is_some()
        || ["LoggedOnUser", "Upn", "SerialKey"]
            .iter()
            .any(|alias| label.eq_ignore_ascii_case(alias)))
    .then_some(ProviderMask::Sensitive)
}

const PROVIDER_MEMBER_KEY: &str = concat!(
    r#"(?i)(?:(?P<key>"(?:\\[^\r\n]|[^"\\\r\n])+")"#,
    r#"|&quot;(?P<entity>[\w. \t-]+)&quot;|\\"(?P<escaped>[\w. \t-]+)\\")\s*:\s*"#,
);

fn numeric_provider_field_re() -> &'static Regex {
    static FIELD: OnceLock<Regex> = OnceLock::new();
    FIELD.get_or_init(|| {
        Regex::new(&format!(
            r"{PROVIDER_MEMBER_KEY}(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?)"
        ))
        .expect("numeric provider field regex")
    })
}

fn scan_escaped_json_key(value: &str, start: usize) -> Option<(usize, usize)> {
    // Two JSON layers encode each literal backslash as four backslashes.
    // A closing quote adds one and an interior quote adds three.
    let mut slashes = 0usize;
    for (offset, byte) in value.bytes().enumerate().skip(start) {
        match byte {
            b'\\' => slashes += 1,
            b'"' if slashes % 4 == 1 => return Some((offset - 1, 2)),
            b'"' if slashes % 4 != 3 => return None,
            _ => slashes = 0,
        }
    }
    None
}

fn numeric_provider_mask(text: &str, caps: &regex::Captures<'_>) -> Option<ProviderMask> {
    let field = caps.get(0)?;
    let before = text[..field.start()].trim_end();
    let after = text[field.end()..].trim_start();
    // Joined XML fields also reach the redactor as isolated key/value pairs.
    if !before.is_empty() && !before.ends_with(['{', ',']) {
        return None;
    }
    if let Some(next) = after.strip_prefix(',') {
        // The next key can be any JSON string, including an empty or escaped name.
        let next = next.trim_start();
        let end = if next.starts_with('"') {
            let mut key = serde_json::Deserializer::from_str(next).into_iter::<String>();
            key.next()?.ok()?;
            key.byte_offset()
        } else {
            let (end, delimiter) = if next.starts_with(r#"\""#) {
                scan_escaped_json_key(next, r#"\""#.len())?
            } else if next.get(.."&quot;".len())?.eq_ignore_ascii_case("&quot;") {
                scan_entity_encoded_value(next, "&quot;".len())?
            } else {
                return None;
            };
            end + delimiter
        };
        if !next[end..].trim_start().starts_with(':') {
            return None;
        }
    } else if !after.is_empty() && !after.starts_with('}') {
        return None;
    }
    provider_mask(caps)
}

fn mask_numeric_provider_fields(source: RedactedText) -> RedactedText {
    if !source.text.contains(['"', '&']) {
        return source;
    }
    source.replace_all(numeric_provider_field_re(), |source, caps| {
        let Some(mask) = numeric_provider_mask(&source.text, caps) else {
            return source.slice(caps.get(0).expect("whole numeric field").range());
        };
        let quote = if caps.name("entity").is_some() {
            "&quot;"
        } else if caps.name("escaped").is_some() {
            r#"\""#
        } else {
            "\""
        };
        source.replace_value(caps, "number", |field| {
            let token = match mask {
                ProviderMask::Security { .. } => "restricted".to_owned(),
                ProviderMask::Sensitive => stable_token("sensitive", &field.text),
            };
            RedactedText::generated(&format!("{quote}{token}{quote}"), &field.text)
        })
    })
}

fn mask_quoted_provider_fields(value: RedactedText) -> RedactedText {
    if !value.text.contains('"') {
        return value;
    }
    value.replace_all(
        quoted_provider_field_re(),
        |source, caps| match provider_mask(caps) {
            Some(ProviderMask::Security { address }) => {
                source.replace_value(caps, "body", |field| mask_security_value(field, address))
            }
            Some(ProviderMask::Sensitive) => source.replace_value(caps, "value", |field| {
                project_quoted(&field, "sensitive", true)
            }),
            None => source.slice(caps.get(0).expect("whole quoted field").range()),
        },
    )
}

/// A new status assignment after a line break is not a wrapped identifier.
pub fn starts_event_status_assignment(value: &str) -> bool {
    static NEXT_FIELD: OnceLock<Regex> = OnceLock::new();
    NEXT_FIELD
        .get_or_init(|| {
            Regex::new(r"(?i)\A(?:ErrorCode|Status|HRESULT|ExitCode)[ \t]*[:=]")
                .expect("event status field regex")
        })
        .is_match(value)
}

fn redact_preprocessed(source: RedactedText) -> RedactedText {
    if source.text.len() > MAX_REDACTION_TEXT_BYTES {
        return RedactedText::generated(REDACTION_OVERSIZE_MARKER, "");
    }
    let original = source.text.clone();
    redact_tracked(source, &original, None)
}

fn redact_text_with_spans(value: &str) -> RedactedText {
    if value.len() > MAX_REDACTION_TEXT_BYTES {
        return RedactedText::generated(REDACTION_OVERSIZE_MARKER, "");
    }
    redact_tracked(RedactedText::source(value), value, None)
}

type IdentityToken<'a> = dyn Fn(&str, &str) -> Option<String> + 'a;

/// Classify ordered, disjoint field ranges after XML and rendered labels have
/// been masked. Their replacements can change every subsequent byte offset.
pub(crate) fn redact_text_with_field_spans(
    value: &str,
    identity_token: Option<&IdentityToken<'_>>,
    classify: impl FnOnce(&str) -> Vec<(std::ops::Range<usize>, String)>,
) -> RedactedText {
    if value.len() > MAX_REDACTION_TEXT_BYTES {
        return RedactedText::generated(REDACTION_OVERSIZE_MARKER, "");
    }
    let prepared = if crate::diagnosis::contains_xml_markup(value) {
        xml_security_fields(&crate::diagnosis::mask_sensitive_xml(value), None)
    } else {
        redact_security_event_fields(RedactedText::source(value))
    };
    if prepared.text.len() > MAX_REDACTION_TEXT_BYTES {
        return RedactedText::generated(REDACTION_OVERSIZE_MARKER, "");
    }
    let mut source = RedactedText::default();
    let mut cursor = 0;
    for (range, token) in classify(&prepared.text) {
        source.copy_from(&prepared, cursor..range.start);
        source.push_generated(&token, &prepared.text[range.clone()]);
        cursor = range.end;
    }
    source.copy_from(&prepared, cursor..prepared.text.len());
    redact_tracked(source, &prepared.text, identity_token)
}

fn redact_tracked(
    source: RedactedText,
    value: &str,
    identity_token: Option<&IdentityToken<'_>>,
) -> RedactedText {
    // Mask numeric members before an unquoted assignment can consume the next key.
    let source = mask_numeric_provider_fields(source);
    let masked = redact_secret_and_upn_tokens(source);
    let masked = masked.replace_all(credential_data_field_re(), |source, caps| {
        source.replace_value(caps, "value", |value| {
            project_quoted(&value, "sensitive", false)
        })
    });
    let masked = masked.replace_all(nested_msi_property_re(), |source, caps| {
        source.replace_value(caps, "value", |value| {
            project_trimmed(value, "secret", false, true)
        })
    });
    let masked = masked.replace_all(bracketed_msi_property_re(), |source, caps| {
        if is_redaction_token(&caps[0])
            || (caps["property"].eq_ignore_ascii_case("[secret:")
                && is_token_body(&format!("secret:{}", caps["value"].trim())))
        {
            return source.slice(caps.get(0).unwrap().range());
        }
        source.replace_value(caps, "value", |value| {
            let end = value.text.trim_end().len();
            let mut output = project_quoted(&value.slice(0..end), "secret", false);
            output.copy_from(&value, end..value.text.len());
            output
        })
    });
    let masked = masked.replace_all(msi_property_re(), |source, caps| {
        if is_redaction_token(&caps[0]) {
            return source.slice(caps.get(0).unwrap().range());
        }
        source.replace_value(caps, "value", |value| {
            project_delimited(
                value,
                caps.name("delimiter").map_or("", |m| m.as_str()),
                |value| {
                    if let Some(projected) = preserve_token_mask_tail_tracked(value, "secret") {
                        return projected;
                    }
                    if already_masked(&value.text) {
                        return value.slice(0..value.text.len());
                    }
                    // Hash the original spelling, but only the quoted interior is replaced.
                    let (_, inner) = quoted_inner(&value.text);
                    let token = RedactedText::generated(
                        &stable_token("secret", &value.text),
                        &value.text[inner],
                    );
                    if !value.text.starts_with(['\'', '"']) {
                        return token;
                    }
                    let mut output = value.slice(0..1);
                    output.append(token);
                    output.copy_from(value, 0..1);
                    output
                },
            )
        })
    });
    let masked = masked.replace_all(user_path_re(), |source, caps| {
        source.replace_value(caps, "user", |value| {
            // Keep the existing profile whitespace and whole-token policy.
            let end = value.text.trim_end().len();
            if already_masked(&value.text[..end]) {
                return value;
            }
            let mut output = RedactedText::masked("user", &value.text[..end]);
            output.copy_from(&value, end..value.text.len());
            output
        })
    });
    // Resolve an identity only after credential masking and field matching. An early
    // substitution would let the raw-token rule swallow text following a GUID.
    let project_identity =
        |source: &RedactedText, caps: &regex::Captures<'_>, kind: &str, preserve| {
            source.replace_value(caps, "value", |value| {
                project_delimited(
                    value,
                    caps.name("delimiter").map_or("", |m| m.as_str()),
                    |value| {
                        if let Some(token) =
                            identity_token.and_then(|resolve| resolve(&caps["field"], &value.text))
                        {
                            return RedactedText::generated(&token, &value.text);
                        }
                        project_quoted(value, kind, preserve)
                    },
                )
            })
        };
    let masked = masked.replace_all(tenant_field_re(), |source, caps| {
        project_identity(source, caps, "tenant", true)
    });
    let masked = masked.replace_all(sensitive_field_re(), |source, caps| {
        if caps["field"].contains(['\r', '\n']) {
            let start = caps.name("value").expect("sensitive value").start();
            if starts_event_status_assignment(&source.text[start..]) {
                return source.slice(caps.get(0).expect("whole sensitive field").range());
            }
        }
        project_identity(source, caps, "sensitive", false)
    });
    let masked = masked.replace_all(host_field_re(), |source, caps| {
        source.replace_value(caps, "value", |value| {
            project_delimited(
                value,
                caps.name("delimiter").map_or("", |m| m.as_str()),
                |value| {
                    let (_, inner) = quoted_inner(&value.text);
                    if already_masked(&value.text[inner]) {
                        value.slice(0..value.text.len())
                    } else {
                        project_quoted(value, "host", false)
                    }
                },
            )
        })
    });
    let masked = masked.replace_all(nested_account_field_re(), |source, caps| {
        source.replace_value(caps, "value", |value| {
            project_trimmed(value, "account", false, true)
        })
    });
    let masked = masked.replace_all(unc_host_re(), |source, caps| {
        source.replace_value(caps, "host", |value| {
            RedactedText::masked("host", &value.text)
        })
    });
    let masked = masked.replace_all(account_field_re(), |source, caps| {
        if is_redaction_token(&caps[0]) {
            return source.slice(caps.get(0).unwrap().range());
        }
        source.replace_value(caps, "value", |value| {
            project_trimmed(value, "account", true, true)
        })
    });
    let masked = mask_commands(masked, value);
    let masked = masked.replace_all(sid_re(), |_, caps| {
        RedactedText::generated(
            &stable_token("sid", &caps[0].to_ascii_uppercase()),
            &caps[0],
        )
    });
    let masked = mask_quoted_provider_fields(masked);
    let masked = redact_encoded_fields(&masked);
    if masked.text.len() > MAX_REDACTION_TEXT_BYTES {
        RedactedText::generated(REDACTION_OVERSIZE_MARKER, "")
    } else {
        masked
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn masks_rendered_security_logon_identity_fields() {
        // Rendered event 4624 field names from Microsoft Learn. Values are
        // drawn from its public event XML example, with an adjacent boundary.
        let message = concat!(
            "New Logon:\r\n",
            "\tAccount Name:\tAdministrator\r\n",
            "\tAccount Domain:\tWORKGROUP\r\n",
            "\tLogon Type:\t2\r\n",
            "Network Information:\r\n",
            "\tWorkstation Name:\tWIN-GG82ULGC9GO\r\n",
            "\tSource Network Address:\t127.0.0.1\r\n",
            "\tSource Port:\t0\r\n",
            "\tNetwork Account Name:\t-\r\n",
            "\tNetwork Account Domain:\t\r\n",
            "\tAuthentication Package:\tNegotiate\r\n",
        );
        let masked = super::redact_text(message);
        for label in [
            "Account Name",
            "Account Domain",
            "Workstation Name",
            "Source Network Address",
        ] {
            assert!(
                masked.contains(&format!("\t{label}:\trestricted\r\n")),
                "{masked}"
            );
        }
        for value in ["Administrator", "WORKGROUP", "WIN-GG82ULGC9GO", "127.0.0.1"] {
            assert!(!masked.contains(value), "{masked}");
        }
        assert!(masked.contains("\tLogon Type:\t2\r\n"));
        assert!(masked.contains("\tSource Port:\t0\r\n"));
        assert!(masked.contains("\tNetwork Account Name:\t-\r\n"));
        assert!(masked
            .contains("\tNetwork Account Domain:\t\r\n\tAuthentication Package:\tNegotiate\r\n"));
        assert_eq!(super::redact_text(&masked), masked);
    }

    #[test]
    fn security_logon_masks_domains_after_each_line_ending() {
        for end in ["\r", "\n", "\r\n"] {
            let message =
                format!("\tAccount Name:\tAdministrator{end}\tAccount Domain:\tWORKGROUP\r\n");
            let masked = super::redact_text(&message);
            assert_eq!(
                masked,
                format!("\tAccount Name:\trestricted{end}\tAccount Domain:\trestricted\r\n")
            );
            assert_eq!(super::redact_text(&masked), masked);
        }
    }

    #[test]
    fn security_logon_labels_use_the_existing_upn_token() {
        let upn = "jane.doe@example.invalid";
        let ordinary = super::redact_text(&format!("UserName: {upn}"));
        let token = ordinary.strip_prefix("UserName: ").unwrap();
        assert!(token.starts_with("[upn:"));

        let message = format!(
            "Account Name:\t{upn} (aka CONTOSO\\jsmith.adm)\r\nLogon Type:\t9\r\nNetwork Account Name:\t{upn}\r\nAuthentication Package:\tNegotiate"
        );
        let masked = super::redact_text(&message);
        assert!(masked.contains("Account Name:\trestricted\r\n"), "{masked}");
        assert!(
            masked.contains(&format!("Network Account Name:\t{token}\r\n")),
            "{masked}"
        );
        assert!(masked.contains("\r\nLogon Type:\t9\r\n"));
        assert!(masked.ends_with("\r\nAuthentication Package:\tNegotiate"));
        assert!(!masked.contains(upn));
        assert!(!masked.contains("jsmith.adm"));
        assert_eq!(super::redact_text(&masked), masked);
    }

    #[test]
    fn distinguishes_security_address_placeholders_from_parenthesized_names() {
        let message = concat!(
            "Account Name:\t(missing)\r\n",
            "Workstation Name:\t(unknown)\r\n",
            "Source Network Address:\t(missing)\r\n",
            "Source Network Address:\t(unknown)\r\n",
            "Account Name:\t(Administrator\r\n",
        );
        let masked = super::redact_text(message);
        let lines = masked.lines().collect::<Vec<_>>();
        assert!(lines[0].ends_with("Account Name:\trestricted"), "{masked}");
        assert!(
            lines[1].ends_with("Workstation Name:\trestricted"),
            "{masked}"
        );
        assert_eq!(lines[2], "Source Network Address:\t(missing)");
        assert_eq!(lines[3], "Source Network Address:\t(unknown)");
        assert!(lines[4].ends_with("Account Name:\trestricted"), "{masked}");
        assert!(!masked.contains("Administrator"));
        assert_eq!(super::redact_text(&masked), masked);
    }

    use super::{
        caseless_equal, caseless_key, decode_entity_value, find_ignore_case, fold_with_offsets,
        preserve_token_mask_tail, redact_field_value, redact_text, sid_occurrences,
    };

    /// Expected bytes are frozen from the original public grammar. Checking
    /// only the text would miss incorrectly protected labels or copied tokens.
    #[test]
    fn every_emission_stage_protects_only_its_replacement() {
        for (input, expected, protected) in [
            (
                r###"[secret:bad]"###,
                r###"[secret:b1c41cd9086a8e7a]"###,
                r###"[secret:b1c41cd9086a8e7a]"###,
            ),
            (
                r###"é alice@contoso.example τέλος"###,
                r###"é [upn:71502daf0141f764] τέλος"###,
                r###"[upn:71502daf0141f764]"###,
            ),
            (
                r###"C:\Users\Alice\file"###,
                r###"C:\Users\[user:123909cb9f15d167]\file"###,
                r###"[user:123909cb9f15d167]"###,
            ),
            (
                r###"TenantId=12345678-1234-1234-1234-123456789abc"###,
                r###"TenantId=[tenant:0e1e983e8bf87390]"###,
                r###"[tenant:0e1e983e8bf87390]"###,
            ),
            (
                r###"CredentialData=Alice Smith"###,
                r###"CredentialData=[sensitive:36878a8811449af0]"###,
                r###"[sensitive:36878a8811449af0]"###,
            ),
            (
                r###"DeviceId=Alice"###,
                r###"DeviceId=[sensitive:123909cb9f15d167]"###,
                r###"[sensitive:123909cb9f15d167]"###,
            ),
            (
                r###"ComputerName=Alice"###,
                r###"ComputerName=[host:123909cb9f15d167]"###,
                r###"[host:123909cb9f15d167]"###,
            ),
            (
                r###"[[RunAsUser=CONTOSO\John Doe]]"###,
                r###"[[RunAsUser=[account:fef9409d3601d86b]"###,
                r###"[account:fef9409d3601d86b]"###,
            ),
            (
                r###"\\server\share"###,
                r###"\\[host:7294d77db181ded2]\share"###,
                r###"[host:7294d77db181ded2]"###,
            ),
            (
                r###"RunAsUser=CONTOSO\John Doe"###,
                r###"RunAsUser=[account:15e34cec04c912a1]"###,
                r###"[account:15e34cec04c912a1]"###,
            ),
            (
                r###"[[PASSWORD=Alice Smith]]"###,
                r###"[[PASSWORD=[secret:26439aa3ce7da9de]"###,
                r###"[secret:26439aa3ce7da9de]"###,
            ),
            (
                r###"[PASSWORD=Alice Smith]"###,
                r###"[PASSWORD=[secret:36878a8811449af0]]"###,
                r###"[secret:36878a8811449af0]"###,
            ),
            (
                r###"PASSWORD=Alice"###,
                r###"PASSWORD=[secret:123909cb9f15d167]"###,
                r###"[secret:123909cb9f15d167]"###,
            ),
            (
                r###"-Command Alice  "###,
                r###"-Command [command:123909cb9f15d167]"###,
                r###"[command:123909cb9f15d167]"###,
            ),
            (
                r###"S-1-5-21-123-456-789-500"###,
                r###"[sid:292eafd3a77d55a6]"###,
                r###"[sid:292eafd3a77d55a6]"###,
            ),
            (
                r###"{\"UserName\":\"Alice\"}"###,
                r###"{\"UserName\":\"[sensitive:123909cb9f15d167]\"}"###,
                r###"[sensitive:123909cb9f15d167]"###,
            ),
            (
                r###"{&quot;UserName&quot;:&quot;Alice&quot;}"###,
                r###"{&quot;UserName&quot;:&quot;[sensitive:123909cb9f15d167]&quot;}"###,
                r###"[sensitive:123909cb9f15d167]"###,
            ),
            (
                r###"C:\Users\display alice@contoso.example\file"###,
                r###"C:\Users\[user:1ede829e51746e9f]\file"###,
                r###"[user:1ede829e51746e9f]"###,
            ),
        ] {
            let output = super::redact_text_with_spans(input);
            assert_eq!(output.text, expected, "{input}");
            assert_eq!(
                output.map_source_text(|_| String::new()),
                protected,
                "{input}"
            );
            // The same bytes supplied as input have no generated provenance.
            let copied = super::redact_text_with_spans(expected);
            assert_eq!(copied.text, expected);
            assert_eq!(copied.map_source_text(|_| String::new()), "", "{expected}");
        }
    }

    #[test]
    fn encoded_values_preserve_occurrence_origin_across_decoding() {
        const TOKEN: &str = "[upn:71502daf0141f764]";
        for (input, expected) in [
            (
                r#"{\"UserName\":\"[upn:71502daf0141f764]\",\"Account\":\"alice@contoso.example\"}"#,
                r#"{\"UserName\":\"[RAW:71502daf0141f764]\",\"Account\":\"[upn:71502daf0141f764]\"}"#,
            ),
            (
                r#"{&quot;UserName&quot;:&quot;[&#117;pn:71502daf0141f764]&quot;,&quot;Account&quot;:&quot;alice@contoso.example&quot;}"#,
                r#"{&quot;UserName&quot;:&quot;[RAW:71502daf0141f764]&quot;,&quot;Account&quot;:&quot;[upn:71502daf0141f764]&quot;}"#,
            ),
            // No closing delimiter; existing scanner termination is retained.
            (
                r#"{\"UserName\":\"[upn:71502daf0141f764] alice@contoso.example"#,
                r#"{\"UserName\":\"[RAW:71502daf0141f764] [upn:71502daf0141f764]"#,
            ),
        ] {
            let tracked = super::redact_text_with_spans(input);
            assert_eq!(
                tracked.map_source_text(|raw| raw.replace("upn", "RAW")),
                expected
            );
            assert_eq!(
                super::redact_text_with_spans(input).map_source_text(|_| String::new()),
                TOKEN
            );
        }
    }

    #[test]
    fn replace_all_miss_reuses_text_and_generated_spans() {
        let input = super::RedactedText::masked("upn", "alice@contoso.example");
        assert_eq!(input.generated.len(), 1);
        let buffers = (input.text.as_ptr(), input.generated.as_ptr());
        let output = input.replace_all(&super::upn_patterns().0, |_, _| {
            panic!("unexpected UPN match")
        });
        assert_eq!((output.text.as_ptr(), output.generated.as_ptr()), buffers);
        assert_eq!(output.text, "[upn:71502daf0141f764]");
    }

    #[test]
    fn raw_token_chains_stay_source_when_only_the_tail_is_generated() {
        let input =
            "RunAsUser=[account:0123456789abcdef] [account:fedcba9876543210] private tail; end";
        let tracked = super::redact_text_with_spans(input);
        let expected = tracked
            .text
            .replace("[account:0123456789abcdef]", "[RAW:0123456789abcdef]")
            .replace("[account:fedcba9876543210]", "[RAW:fedcba9876543210]");
        assert_eq!(
            tracked.map_source_text(|raw| raw.replace("account", "RAW")),
            expected
        );
        let protected = super::redact_text_with_spans(input).map_source_text(|_| String::new());
        assert!(protected.starts_with("[account:"));
        assert_eq!(protected.matches('[').count(), 1);
        assert!(!protected.contains("0123456789abcdef"));
        assert!(!protected.contains("fedcba9876543210"));
    }

    #[test]
    fn source_matches_cannot_cross_generated_boundaries() {
        let input = "é alice@contoso.example τέλος";
        let tracked = super::redact_text_with_spans(input);
        let expected = "é [upn:71502daf0141f764] τέλος";
        assert_eq!(
            tracked.map_source_text(|raw| raw.replace("é [upn", "BAD").replace("764] τέ", "BAD")),
            expected
        );
    }

    #[test]
    fn bracket_and_token_rich_fields_keep_ordered_utf8_spans() {
        let input = "[[é [upn:71502daf0141f764] alice@contoso.example τέλος ".repeat(2048);
        let tracked = super::redact_text_with_spans(&input);
        let mut end = 0;
        for span in &tracked.generated {
            assert!(end <= span.start && span.start < span.end && span.end <= tracked.text.len());
            assert!(
                tracked.text.is_char_boundary(span.start)
                    && tracked.text.is_char_boundary(span.end)
            );
            end = span.end;
        }
        assert_eq!(tracked.generated.len(), 2048);
        let mut calls = 0;
        let output = tracked.map_source_text(|raw| {
            calls += 1;
            raw.replace("upn", "RAW")
        });
        assert_eq!(calls, 2049);
        assert_eq!(output.matches("[RAW:71502daf0141f764]").count(), 2048);
        assert_eq!(output.matches("[upn:71502daf0141f764]").count(), 2048);
    }

    #[test]
    fn only_oversize_input_protects_the_omission_marker() {
        let cap = super::MAX_REDACTION_TEXT_BYTES;
        let exact = "é".repeat(cap / 2);
        let below = format!("{}x", "é".repeat((cap - 2) / 2));
        for input in [below, exact.clone()] {
            let tracked = super::redact_text_with_spans(&input);
            assert_eq!(tracked.text, input);
            assert_eq!(tracked.map_source_text(|_| String::new()), "");
        }
        assert_eq!(
            super::redact_text_with_spans(&(exact + "x")).map_source_text(|_| String::new()),
            "[redacted: oversized text omitted]"
        );
        assert_eq!(
            super::redact_text_with_spans("[redacted: oversized text omitted]")
                .map_source_text(|_| String::new()),
            ""
        );
    }

    /// The key agrees with the comparison it stands in for.
    ///
    /// Both lanes file identities in maps keyed by [`caseless_key`] and match
    /// them with [`caseless_equal`]. A key that folded differently is how one
    /// identity reached two tokens -- Autopilot keyed on `to_lowercase`, and final
    /// `ς` against `Σ` is where those two disagree. The pairs below are the ones
    /// the crate's own rules pin, on both sides of that line.
    #[test]
    fn the_caseless_key_agrees_with_the_caseless_comparison() {
        for (left, right) in [
            (
                "\u{3A3}\u{39F}\u{3A6}\u{39F}\u{3A5}\u{3A3}.Example",
                "\u{3C3}\u{3BF}\u{3C6}\u{3BF}\u{3C5}\u{3C2}.example",
            ),
            ("\u{130}STANBUL-PC", "i\u{307}stanbul-pc"),
            ("PC-\u{C9}LODIE", "pc-\u{E9}lodie"),
            ("CONTOSO\\User", "contoso\\user"),
        ] {
            assert!(caseless_equal(left, right), "{left} and {right}");
            assert_eq!(
                caseless_key(left),
                caseless_key(right),
                "{left} and {right}"
            );
        }

        // One folded character whose case mapping is a sequence is not two
        // characters, and neither is a ligature the letters it stands for.
        for (left, right) in [
            ("Stra\u{DF}e.Example", "strasse.example"),
            ("\u{FB00}", "ff"),
        ] {
            assert!(!caseless_equal(left, right), "{left} and {right}");
            assert_ne!(
                caseless_key(left),
                caseless_key(right),
                "{left} and {right}"
            );
        }
    }

    /// A match consumes whole source characters at both ends.
    ///
    /// Folding is one-to-many: `İ` lowercases to `i` plus U+0307, which is the
    /// very shape the dotted-I rule depends on. The comparison steps one folded
    /// character per side, so without the boundary the literal `device-i` reaches
    /// that spelling and masks it with another value's token.
    #[test]
    fn a_match_does_not_start_or_end_inside_a_folded_character() {
        let value = "DEVICE-\u{130}";
        let folded = fold_with_offsets(value);

        assert_eq!(
            find_ignore_case(value, "device-i", &folded, 0),
            None,
            "a window that stops inside the fold of `İ` is not a match"
        );
        assert_eq!(
            find_ignore_case(value, "\u{307}", &folded, 0),
            None,
            "a window that starts inside the fold of `İ` is not a match"
        );
        assert_eq!(
            find_ignore_case(value, "device-i\u{307}", &folded, 0),
            Some((0, value.len())),
            "the spelling the fold writes out is the same identity"
        );
    }

    #[test]
    fn a_typed_value_reaches_one_token_and_a_second_pass_leaves_it_alone() {
        let device_id = "4a1f7c2e-9b3d-4e5f-8a6b-1c2d3e4f5a6b";
        let masked = redact_field_value("device", device_id);

        assert_eq!(masked, redact_field_value("device", device_id));
        assert_eq!(masked, redact_field_value("device", &masked));
        assert_ne!(masked, device_id);
    }

    #[test]
    fn one_kind_cannot_reach_another_kinds_token_for_the_same_value() {
        let value = "contoso.onmicrosoft.com";

        assert_ne!(
            redact_field_value("tenant", value),
            redact_field_value("host", value)
        );
    }

    #[test]
    fn numeric_entities_decode_only_within_a_bounded_prefix() {
        assert_eq!(decode_entity_value("&#65; &#x41;"), "A A");
        assert_eq!(decode_entity_value("&#1114111;"), "\u{10ffff}");
        assert_eq!(decode_entity_value("&#x10FFFF;"), "\u{10ffff}");

        let oversized_decimal = format!("&#{}65;", "0".repeat(32));
        let oversized_hex = format!("&#x{}41;", "0".repeat(32));
        assert_eq!(decode_entity_value(&oversized_decimal), oversized_decimal);
        assert_eq!(decode_entity_value(&oversized_hex), oversized_hex);

        let unterminated = format!("&#{}", "1".repeat(32));
        assert_eq!(decode_entity_value(&unterminated), unterminated);
    }
    #[test]
    fn a_json_escaped_windows_path_is_masked() {
        // These logs embed JSON payloads; a path inside one is escaped.
        let redacted = redact_text(r#"{"Path":"C:\\Users\\John Doe\\AppData\\Local"}"#);
        assert!(!redacted.contains("John"), "got {redacted:?}");
        assert!(!redacted.contains("Doe"), "got {redacted:?}");
        assert!(redacted.contains(r"AppData"), "got {redacted:?}");
    }
    #[test]
    fn json_escape_preserves_literal_backslashes() {
        assert_eq!(
            super::encode_json_escaped_tracked(&super::RedactedText::source(r"C:\Users\John")).text,
            r#"C:\\Users\\John"#
        );
    }

    #[test]
    fn a_json_escaped_path_mask_is_idempotent() {
        let once = redact_text(r#"{"Path":"C:\\Users\\John Doe\\AppData"}"#);
        assert_eq!(once, redact_text(&once));
    }
    #[test]
    fn encoded_json_identity_and_credential_fields_are_masked_without_masking_prose() {
        let entity = redact_text(
            r#"&quot;Password&quot;:&quot;hunter2&quot; &quot;UserName&quot;:&quot;CONTOSO\John Doe&quot; &quot;Message&quot;:&quot;Password is required&quot;"#,
        );
        assert!(!entity.contains("hunter2"), "got {entity:?}");
        assert!(!entity.contains("John Doe"), "got {entity:?}");
        assert!(entity.contains("Password is required"), "got {entity:?}");

        let escaped = redact_text(
            r#"{\"Password\":\"hunter2\",\"UserName\":\"CONTOSO\\John Doe\",\"ComputerName\":\"DESKTOP-JOHN\"}"#,
        );
        assert!(!escaped.contains("hunter2"), "got {escaped:?}");
        assert!(!escaped.contains("John Doe"), "got {escaped:?}");
        assert!(!escaped.contains("DESKTOP-JOHN"), "got {escaped:?}");
        assert_eq!(escaped, redact_text(&escaped));
    }

    #[test]
    fn credential_values_using_colon_or_equals_are_masked() {
        for text in [
            "app.exe -Password:hunter2",
            "app.exe -Password=hunter2",
            "app.exe -Token=abc123",
        ] {
            let redacted = redact_text(text);
            assert!(
                !redacted.contains("hunter2") && !redacted.contains("abc123"),
                "got {redacted:?}"
            );
        }
    }

    #[test]
    fn a_single_separator_path_is_still_masked() {
        let redacted = redact_text(r"C:\Users\adele.vance\a.ps1");
        assert!(!redacted.contains("adele.vance"));
        assert!(redacted.ends_with(r"\a.ps1"));
    }

    #[test]
    fn a_slash_sigil_credential_flag_is_masked() {
        let redacted = redact_text("setup.exe /Password hunter2 /quiet");
        assert!(!redacted.contains("hunter2"), "got {redacted:?}");
    }

    #[test]
    fn an_msi_property_credential_without_a_sigil_is_masked() {
        for text in [
            "msiexec /i app.msi PASSWORD=hunter2 /qn",
            "msiexec /i app.msi LICENSEKEY=ABCD-1234-EFGH",
            "msiexec /i app.msi PWD=\"multi word secret\" /qn",
        ] {
            let redacted = redact_text(text);
            assert!(!redacted.contains("hunter2"), "{text} -> {redacted}");
            assert!(!redacted.contains("ABCD-1234"), "{text} -> {redacted}");
            assert!(
                !redacted.contains("multi word secret"),
                "{text} -> {redacted}"
            );
        }
        // An ordinary property is not credential-shaped and stays visible.
        let benign = redact_text("msiexec /i app.msi INSTALLDIR=C:\\App /qn");
        assert!(benign.contains("INSTALLDIR=C:\\App"), "got {benign:?}");
    }
    #[test]
    fn bracketed_msi_and_account_fields_are_masked() {
        let redacted = redact_text(r"[PASSWORD=hunter2] [RunAsUser=CONTOSO\jsmith]");

        assert!(!redacted.contains("hunter2"), "got {redacted:?}");
        assert!(!redacted.contains("CONTOSO"), "got {redacted:?}");
        assert!(!redacted.contains("jsmith"), "got {redacted:?}");
    }
    #[test]
    fn bracketed_secret_values_with_spaces_are_redacted_as_one_value() {
        for (text, secret) in [
            ("[secret:foo bar]", "foo bar"),
            ("[PASSWORD=top secret]", "top secret"),
        ] {
            let redacted = redact_text(text);
            assert!(!redacted.contains(secret), "{text} leaked in {redacted:?}");
            assert_eq!(redacted, redact_text(&redacted));
        }
    }

    #[test]
    fn an_escaped_json_value_ending_in_a_backslash_does_not_skip_the_next_field() {
        let redacted =
            redact_text(r#"{\"Password\":\"ends-with-backslash\\\\\",\"Token\":\"next-secret\"}"#);
        assert!(
            !redacted.contains("ends-with-backslash"),
            "got {redacted:?}"
        );
        assert!(!redacted.contains("next-secret"), "got {redacted:?}");
        assert_eq!(redacted, redact_text(&redacted));
    }

    #[test]
    fn bracketed_replacement_tokens_and_harmless_tails_are_idempotent() {
        let text = "[secret:0123456789abcdef] [account:fedcba9876543210] PASSWORD=[secret:0123456789abcdef].suffix RunAsUser=[account:fedcba9876543210] (tail)";
        let redacted = redact_text(text);

        assert!(
            redacted.contains("[secret:0123456789abcdef]"),
            "got {redacted:?}"
        );
        assert!(
            redacted.contains("[account:fedcba9876543210]"),
            "got {redacted:?}"
        );
        assert_eq!(redacted, redact_text(&redacted));
    }

    #[test]
    fn an_account_field_value_containing_a_space_is_fully_masked() {
        let redacted = redact_text(r"RunAsUser = CONTOSO\John Doe, session 2");
        assert!(!redacted.contains("John"), "got {redacted:?}");
        assert!(!redacted.contains("Doe"), "got {redacted:?}");
        assert!(redacted.starts_with("RunAsUser = "));
        assert!(redacted.ends_with(", session 2"), "got {redacted:?}");
    }

    #[test]
    fn an_account_value_starting_with_a_token_keeps_the_token_and_masks_the_tail() {
        // The UPN rule runs first, so the account field's value begins with an
        // emitted token. Re-hashing token+tail together would destroy the
        // stable token (breaking cross-record correlation) — but returning
        // the whole value verbatim leaked whatever identity followed the
        // token. The token survives and the tail is masked.
        let once = redact_text(r"UserName: adele.vance@contoso.example (aka CONTOSO\jsmith.adm)");
        assert!(once.contains("[upn:"), "got {once:?}");
        assert!(
            !once.contains("jsmith"),
            "the trailing identity must be masked: {once:?}"
        );
        assert_eq!(once, redact_text(&once), "and it must stay idempotent");
    }

    #[test]
    fn a_bounded_token_chain_does_not_recurse_and_masks_only_its_first_non_token_tail() {
        let token = "[account:0123456789abcdef]";
        let value = format!("{} leaked-identity", format!("{token} ").repeat(12_000));

        let projected =
            preserve_token_mask_tail(&value, "account").expect("the value starts with a token");

        assert_eq!(projected.matches(token).count(), 12_000);
        assert!(!projected.contains("leaked-identity"), "{projected:?}");
        assert_eq!(
            projected,
            preserve_token_mask_tail(&projected, "account").unwrap()
        );
    }

    #[test]
    fn a_bracketed_prose_account_value_is_not_hashed_whole() {
        // "[not signed in]" is prose, not a token; hashing it whole destroyed
        // an ordinary status message. The account rule must not fire on a
        // bracket-prefixed value unless it begins with a well-formed token.
        let text = "Account: [not signed in] - deferring enforcement";
        let redacted = redact_text(text);
        assert_eq!(redacted, text, "bracketed prose must survive verbatim");
        assert_eq!(redacted, redact_text(&redacted));
    }

    #[test]
    fn a_host_value_starting_with_a_token_masks_its_trailing_fragment() {
        let masked = redact_text("ComputerName: DESKTOP-AB12CD");
        let token_start = masked.find("[host:").expect("token");
        let token = &masked[token_start..token_start + "[host:0123456789abcdef]".len()];
        let with_tail = format!("{masked}.fragment");
        let redacted_tail = redact_text(&with_tail);
        assert!(
            redacted_tail.contains(token),
            "{token:?} must survive in {redacted_tail:?}"
        );
        assert!(
            !redacted_tail.contains(".fragment"),
            "the trailing fragment glued to a token is masked: {redacted_tail:?}"
        );
        assert_eq!(redacted_tail, redact_text(&redacted_tail));
    }

    #[test]
    fn a_host_value_starting_with_a_token_is_not_rehashed() {
        let masked = redact_text("ComputerName: DESKTOP-AB12CD");
        assert!(masked.contains("[host:"), "got {masked:?}");
        let twice = redact_text(&masked);
        assert_eq!(masked, twice);
        // A token with a trailing fragment must not be folded into a new hash:
        // the exact original token has to survive, tail and all.
        let token_start = masked.find("[host:").expect("token");
        let token = &masked[token_start..token_start + "[host:0123456789abcdef]".len()];
        let with_tail = format!("{masked}!");
        let redacted_tail = redact_text(&with_tail);
        assert!(
            redacted_tail.contains(token),
            "{token:?} must survive in {redacted_tail:?}"
        );
    }

    #[test]
    fn a_documents_and_settings_profile_path_is_masked() {
        let redacted = redact_text(r"C:\Documents and Settings\adele.vance\a.ps1");
        assert!(!redacted.contains("adele.vance"), "got {redacted:?}");
        assert!(redacted.ends_with(r"\a.ps1"), "got {redacted:?}");

        // The JSON-escaped form arrives with doubled separators, exactly like
        // the Users root.
        let escaped = redact_text(r#"{"Path":"C:\\Documents and Settings\\John Doe\\AppData"}"#);
        assert!(!escaped.contains("John"), "got {escaped:?}");
        assert!(!escaped.contains("Doe"), "got {escaped:?}");
        assert!(escaped.contains("AppData"), "got {escaped:?}");
    }

    #[test]
    fn a_lowercase_sid_masks_to_the_same_token_as_the_uppercase_form() {
        // Every other rule in this file is case-insensitive; this one was not, so a
        // lowercase identifier from a third-party log or a JSON round-trip exported
        // verbatim while the uppercase form masked.
        let upper = redact_text("owner S-1-5-21-397955417-626881126-188441444-1010 end");
        let lower = redact_text("owner s-1-5-21-397955417-626881126-188441444-1010 end");

        assert!(!lower.contains("397955417"), "got {lower:?}");
        // One identity, one token. Hashing the text as written would hand an analyst
        // two tokens for the same account.
        assert_eq!(upper, lower, "case must not change the masked result");
    }

    #[test]
    fn sid_occurrences_finds_what_the_masker_masks() {
        // The fixture privacy scanner uses this, so anything it fails to find is
        // material the masker would have hidden and the guard would have waved past.
        for text in [
            "S-1-5-21-397955417-626881126-188441444-1010",
            "s-1-5-21-397955417-626881126-188441444-1010",
            // A trailing separator: the re-implementation this replaced required the
            // candidate to end in a digit, so this passed the scan while the masker
            // masked it.
            "S-1-5-21-1-2-3-",
            "\"S-1-5-21-1-2-3\"",
        ] {
            assert!(
                !sid_occurrences(text).is_empty(),
                "the scanner must see {text:?}"
            );
            assert_ne!(redact_text(text), text, "the masker must mask {text:?}");
        }

        // Below the sub-authority threshold, both agree it identifies nobody.
        assert!(sid_occurrences("running as S-1-5-18").is_empty());
    }

    #[test]
    fn a_windows_sid_is_masked_anywhere() {
        let redacted =
            redact_text("Granting access to S-1-5-21-397955417-626881126-188441444-1010 done");
        assert!(!redacted.contains("397955417"), "got {redacted:?}");
        assert!(redacted.contains("done"));
        // Well-known machine SIDs with fewer sub-authorities identify nobody
        // and stay visible.
        assert!(redact_text("running as S-1-5-18").contains("S-1-5-18"));
    }

    #[test]
    fn a_device_name_field_and_a_unc_host_are_masked() {
        let field = redact_text("ComputerName: DESKTOP-AB12CD");
        assert!(!field.contains("DESKTOP-AB12CD"), "got {field:?}");

        let unc = redact_text(r"copying from \\FILESRV01\share\pkg.msi");
        assert!(!unc.contains("FILESRV01"), "got {unc:?}");
        assert!(unc.contains(r"\share\pkg.msi"), "got {unc:?}");

        let escaped = redact_text(r#"{"source":"\\\\FILESRV01\\share"}"#);
        assert!(!escaped.contains("FILESRV01"), "got {escaped:?}");
    }

    #[test]
    fn a_drive_rooted_path_is_not_mistaken_for_a_unc_host() {
        let redacted = redact_text(r#"{"Path":"C:\\ProgramData\\App"}"#);
        assert!(redacted.contains("ProgramData"), "got {redacted:?}");
    }

    #[test]
    fn a_tenant_id_field_is_masked_but_bare_guids_survive() {
        let app = "11111111-2222-4333-8444-555555555555";
        let tenant = "99999999-8888-4777-8666-555555555555";
        let redacted = redact_text(&format!("TenantId: {tenant} processing app with id: {app}"));
        assert!(!redacted.contains(tenant), "got {redacted:?}");
        assert!(
            redacted.contains(app),
            "correlation keys must survive: {redacted:?}"
        );
    }

    /// An absent value is the analyzer's own prose, not capture content, so a
    /// labelled field whose value is one of this crate's placeholders keeps it.
    /// Masking it minted an identity for a value that was never captured, and
    /// the dsregcmd export printed one as the evidence for the diagnostic that
    /// reports the value missing.
    #[test]
    fn a_placeholder_value_is_not_an_identifier() {
        for line in [
            "TenantId: (missing)",
            "DeviceId: (missing)",
            "ComputerName: (unknown)",
            "RunAsUser: (none)",
            "serialNumber: (unknown)",
            "CredentialData: (none)",
        ] {
            assert_eq!(redact_text(line), line, "{line}");
        }
    }

    /// The same field shapes still mask a value that is really there, so the
    /// placeholder rule narrows the grammar rather than disarming it.
    #[test]
    fn a_labelled_value_is_still_masked_beside_a_placeholder() {
        let tenant = "99999999-8888-4777-8666-555555555555";
        let redacted = redact_text(&format!("TenantId: (missing) DeviceId: {tenant}"));

        assert!(!redacted.contains(tenant), "got {redacted:?}");
        assert!(redacted.contains("TenantId: (missing)"), "got {redacted:?}");
    }

    // ── Grammar tests moved from `win32::redaction` ─────────────────────────
    // That module owns only the projection; the grammar and its regression
    // pins live here with their owner so a grammar change fails in one place.

    #[test]
    fn upn_is_masked_deterministically() {
        let first = redact_text("Enforcing for adele.vance@contoso.example");
        let second = redact_text("Reported for adele.vance@contoso.example");
        assert!(!first.contains("adele.vance"));
        let token = first.split_whitespace().last().expect("token");
        assert!(second.contains(token), "same UPN must yield the same token");
    }

    #[test]
    fn different_users_get_different_tokens() {
        assert_ne!(
            redact_text("adele.vance@contoso.example"),
            redact_text("alex.wilber@contoso.example")
        );
    }

    #[test]
    fn user_profile_segment_is_masked_but_the_path_shape_survives() {
        let redacted = redact_text(r"C:\Users\adele.vance\AppData\Local\Temp\setup.log");
        assert!(!redacted.contains("adele.vance"));
        assert!(redacted.starts_with(r"C:\Users\"));
        assert!(redacted.ends_with(r"\AppData\Local\Temp\setup.log"));
    }

    #[test]
    fn a_profile_name_containing_a_space_is_fully_masked() {
        let redacted = redact_text(r"C:\Users\John Doe\AppData\Local\Temp\setup.log");
        assert!(!redacted.contains("John"), "got {redacted:?}");
        assert!(!redacted.contains("Doe"), "got {redacted:?}");
    }

    #[test]
    fn an_account_field_is_masked_even_without_an_at_sign() {
        let redacted = redact_text(r"RunAsUser = CONTOSO\jsmith");
        assert!(!redacted.contains("jsmith"), "got {redacted:?}");
        assert!(redacted.starts_with("RunAsUser = "));
    }

    #[test]
    fn inline_credential_values_are_masked_for_every_flag_shape() {
        for (flag, secret) in [
            ("-Password", "hunter2"),
            ("/Password", "hunter2"),
            ("-ApiKey", "abc123def"),
            ("-ClientSecret", "s3cr3tvalue"),
        ] {
            let redacted = redact_text(&format!("setup.exe {flag} {secret} /quiet"));
            assert!(
                !redacted.contains(secret),
                "{flag} leaked its value: {redacted:?}"
            );
        }
    }

    #[test]
    fn a_secret_inside_a_multiline_record_is_still_masked() {
        let record = "Install command line: setup.exe -Password hunter2\nAt line:1 char:1";
        let redacted = redact_text(record);
        assert!(!redacted.contains("hunter2"), "got {redacted:?}");
        assert!(redacted.contains("At line:1 char:1"));
    }

    #[test]
    fn correlation_keys_survive_redaction() {
        let app = "11111111-2222-4333-8444-555555555555";
        let redacted = redact_text(&format!(
            "Installation is done for app with id: {app}, exit code: 1603"
        ));
        assert!(redacted.contains(app), "correlation keys must not be lost");
        assert!(redacted.contains("1603"));
    }

    #[test]
    fn malformed_mask_tokens_are_not_treated_as_already_masked() {
        let redacted = redact_text("setup.exe -Command \"[command:0123456789abcdef] /quiet]\"");
        assert!(!redacted.contains("/quiet"));
        let redacted = redact_text("RunAsUser = [account:0123456789abcdef0]");
        assert!(!redacted.contains("0123456789abcdef0"));
    }

    #[test]
    fn a_malformed_token_lookalike_is_masked_not_trusted() {
        // The account regex accepts any `[Kind:hex…]` shape so the closure can
        // decide; `is_token_body` then requires a lowercase kind and exactly
        // 16 hex digits. This pins the gap between the two: a lookalike that
        // fails the validator is hashed whole, never preserved as a token.
        //
        // Wrong hash length: 17 hex digits, not 16.
        let redacted = redact_text("RunAsUser = [account:0123456789abcdef0]");
        assert!(!redacted.contains("0123456789abcdef0"), "got {redacted:?}");
        // Uppercase kind: `stable_token` never emits one.
        let redacted = redact_text("RunAsUser = [ACCOUNT:0123456789abcdef]");
        assert!(
            !redacted.contains("ACCOUNT:0123456789abcdef"),
            "got {redacted:?}"
        );
        assert_eq!(redacted, redact_text(&redacted), "and it stays idempotent");
    }

    #[test]
    fn labeled_serial_hardware_and_tenant_values_are_masked() {
        let redacted = redact_text(
            r#"serialNumber: ABC123456 hardwareHash=AA-BB-CC tenantId={99999999-8888-4777-8666-555555555555}"#,
        );
        assert!(!redacted.contains("ABC123456"), "got {redacted:?}");
        assert!(!redacted.contains("AA-BB-CC"), "got {redacted:?}");
        assert!(!redacted.contains("99999999-8888"), "got {redacted:?}");
    }

    #[test]
    fn oversized_text_is_replaced_instead_of_partially_exported() {
        let input = format!("prefix {}", "secret-user@example.com ".repeat(20_000));
        let redacted = redact_text(&input);
        assert!(redacted.contains("[redacted: oversized text omitted]"));
        assert!(!redacted.contains("secret-user@example.com"));
    }

    #[test]
    fn rendered_field_expansion_obeys_the_redaction_limit() {
        let field = "Account Name: fixture";
        let prefix = "x".repeat(super::MAX_REDACTION_TEXT_BYTES - field.len() - 1);
        let text = format!("{prefix}\n{field}");

        let whole = redact_text(&text);
        let parts = super::redact_text_parts(&prefix, &[field]);

        assert_eq!(
            [
                whole.as_str() == super::REDACTION_OVERSIZE_MARKER,
                parts.as_str() == super::REDACTION_OVERSIZE_MARKER,
            ],
            [true, true]
        );
        assert_eq!(redact_text(&whole), whole);
        assert_eq!(redact_text(&parts), parts);
    }

    #[test]
    fn the_extended_projection_is_idempotent() {
        let once = redact_text(
            r"ComputerName: DESKTOP-AB12CD RunAsUser = CONTOSO\John Doe, S-1-5-21-397955417-626881126-188441444-1010 ran msiexec PASSWORD=hunter2 from \\FILESRV01\share for adele.vance@contoso.example TenantId: 99999999-8888-4777-8666-555555555555",
        );
        assert_eq!(once, redact_text(&once));
    }

    #[test]
    fn labeled_multiword_identity_fields_mask_the_entire_value() {
        let redacted = redact_text(
            r"TargetUserName=CONTOSO\Jane Doe, SubjectUserName=CONTOSO\Alice Smith, SubjectDomainName=CONTOSO",
        );
        assert!(!redacted.contains("Jane"));
        assert!(!redacted.contains("Doe"));
        assert!(!redacted.contains("Alice"));
        assert!(!redacted.contains("Smith"));
        assert!(!redacted.contains("CONTOSO"));
    }

    #[test]
    fn quoted_json_field_names_are_redacted() {
        let redacted = redact_text(
            r#"{"serialNumber":"ABC123456","tenantId":"99999999-8888-4777-8666-555555555555","TargetUserName":"CONTOSO\Jane Doe"}"#,
        );
        assert!(!redacted.contains("ABC123456"));
        assert!(!redacted.contains("99999999-8888"));
        assert!(!redacted.contains("Jane Doe"));
        assert!(!redacted.contains("CONTOSO"));
    }

    #[test]
    fn credential_labels_and_quoted_computer_values_are_redacted() {
        let redacted = redact_text(
            r#"ApiSecret=hunter2 AccessToken=abc123 Credential=topsecret {"Computer":"DESKTOP-JOHN"}"#,
        );
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("topsecret"));
        assert!(!redacted.contains("DESKTOP-JOHN"));
    }
    #[test]
    fn escaped_json_quotes_inside_a_sensitive_value_do_not_leak_the_suffix() {
        let redacted = redact_text(r#"{\"Password\":\"hunter2\\\"quoted-secret\"}"#);
        assert!(!redacted.contains("hunter2"), "got {redacted:?}");
        assert!(
            !redacted.contains("quoted-secret"),
            "an escaped quote must not terminate masking early: {redacted:?}"
        );
    }

    #[test]
    fn entity_encoded_escaped_quotes_inside_a_sensitive_value_do_not_leak_the_suffix() {
        let redacted =
            redact_text(r#"&quot;Password&quot;:&quot;hunter2\&quot;quoted-secret&quot;"#);
        assert!(!redacted.contains("hunter2"), "got {redacted:?}");
        assert!(
            !redacted.contains("quoted-secret"),
            "an entity-encoded escaped quote must not terminate masking early: {redacted:?}"
        );
    }

    #[test]
    fn bracket_leading_windows_profile_segments_are_masked() {
        let redacted = redact_text(r"C:\Users\[John Doe]\AppData\Local");
        assert!(!redacted.contains("John"), "got {redacted:?}");
        assert!(!redacted.contains("Doe"), "got {redacted:?}");
        assert!(redacted.ends_with(r"\AppData\Local"), "got {redacted:?}");
    }

    #[test]
    fn encoded_inventory_fields_are_masked() {
        for (field, secret) in [
            ("TenantId", "tenant-secret"),
            ("DeviceId", "device-secret"),
            ("HardwareHash", "hardware-secret"),
            ("DeviceHardwareData", "device-hardware-secret"),
        ] {
            let escaped = redact_text(&format!(r#"{{\"{field}\":\"{secret}\"}}"#));
            assert!(!escaped.contains(secret), "{field} leaked in {escaped:?}");

            let entity = redact_text(&format!(r#"&quot;{field}&quot;:&quot;{secret}&quot;"#));
            assert!(!entity.contains(secret), "{field} leaked in {entity:?}");
        }
    }
    #[test]
    fn profile_names_with_closing_brackets_are_fully_masked() {
        let redacted = redact_text(r"C:\Users\[Alice]Smith\AppData\Local");
        assert!(!redacted.contains("Alice"), "got {redacted:?}");
        assert!(!redacted.contains("Smith"), "got {redacted:?}");
        assert!(redacted.ends_with(r"\AppData\Local"), "got {redacted:?}");
    }

    #[test]
    fn a_sensitive_field_preserves_a_valid_token_and_masks_its_tail() {
        let masked = redact_text("DeviceId: original-device-id");
        let token = masked
            .strip_prefix("DeviceId: ")
            .expect("device token")
            .to_owned();
        let redacted = redact_text(&format!("DeviceId: \"{token} trailing-device-id\""));
        assert!(
            redacted.contains(&token),
            "token must survive: {redacted:?}"
        );
        assert!(
            !redacted.contains("trailing-device-id"),
            "token tail must be masked: {redacted:?}"
        );
    }

    #[test]
    fn a_tenant_token_preserves_the_token_and_masks_a_trailing_identity() {
        let token = "[tenant:0123456789abcdef]";
        let redacted = redact_text(&format!("TenantId: {token} (aka CONTOSO\\jsmith)"));
        assert!(redacted.contains(token), "token must survive: {redacted:?}");
        assert!(
            !redacted.contains("CONTOSO"),
            "identity leaked: {redacted:?}"
        );
        assert!(
            !redacted.contains("jsmith"),
            "identity leaked: {redacted:?}"
        );
        assert_eq!(redacted, redact_text(&redacted));
        let quoted = redact_text(r#"TenantId: "99999999-8888-4777-8666-555555555555""#);
        assert!(
            !quoted.contains("99999999-8888"),
            "tenant leaked: {quoted:?}"
        );
        assert_eq!(quoted, redact_text(&quoted));
    }

    #[test]
    fn an_unterminated_secret_prefix_is_not_trusted_as_a_token() {
        let redacted = redact_text("[secret:hunter2");
        assert!(!redacted.contains("hunter2"), "got {redacted:?}");
    }

    #[test]
    fn organization_and_credential_fields_mask_unquoted_values() {
        for (value, secret) in [
            ("AADTenantId=tenant-secret", "tenant-secret"),
            ("CredentialData=credential-payload", "credential-payload"),
            ("CredentialData=[secret payload]", "secret payload"),
            ("CredentialData=secret payload", "secret payload"),
        ] {
            let redacted = redact_text(value);
            assert!(!redacted.contains(secret), "{value} leaked in {redacted:?}");
        }
    }
    #[test]
    fn nested_bracketed_properties_are_redacted_without_rehashing_tokens() {
        for (text, secret) in [
            ("x [[PASSWORD=double-bracket]", "double-bracket"),
            ("x [[RunAsUser=CONTOSO\\double-bracket]", "double-bracket"),
        ] {
            let redacted = redact_text(text);
            assert!(!redacted.contains(secret), "{text} leaked in {redacted:?}");
            assert_eq!(redacted, redact_text(&redacted));
        }
        let token = "[secret:0123456789abcdef]";
        assert_eq!(redact_text(token), token);
        assert_eq!(
            redact_text("[account:0123456789abcdef]"),
            "[account:0123456789abcdef]"
        );
    }

    #[test]
    fn malformed_account_token_prefixes_are_masked() {
        let redacted = redact_text("RunAsUser: [account:0123456789abcdef trailing-account");
        assert!(!redacted.contains("0123456789abcdef"));
        assert!(!redacted.contains("trailing-account"));
        assert_eq!(redacted, redact_text(&redacted));
    }

    #[test]
    fn valid_sensitive_tokens_keep_the_token_but_mask_spaced_tails() {
        for (field, token_kind, tail) in [
            ("DeviceId", "device", "trailing-device"),
            ("ComputerName", "host", "trailing-host"),
            ("PASSWORD", "secret", "trailing-secret"),
        ] {
            let text = format!("{field}: [{token_kind}:0123456789abcdef] {tail}");
            let redacted = redact_text(&text);
            assert!(
                redacted.contains(&format!("[{token_kind}:0123456789abcdef]")),
                "token was not preserved: {redacted:?}"
            );
            assert!(!redacted.contains(tail), "{field} leaked in {redacted:?}");
            assert_eq!(redacted, redact_text(&redacted));
        }
    }
}
