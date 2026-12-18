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
        let local = r"[A-Za-z0-9._%+\-]+@";
        let domain = r"[A-Za-z0-9.\-]+\.[A-Za-z]{2,}";
        (
            Regex::new(&format!("{local}{domain}")).expect("UPN regex must compile"),
            Regex::new(&format!(r"{local}(\r?\n[ \t]*){domain}"))
                .expect("wrapped UPN regex must compile"),
        )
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

/// A command line or credential value supplied inline after a flag.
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
fn command_line_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"(?i)(?P<flag>[-/](?:Command|EncodedCommand|Password|Secret|ClientSecret|Token|AccessToken|ApiKey|Api[-_]?Key|Credential|Authorization)[\s:=]+)(?P<value>[^\r\n]+)",
        )
        .expect("command line regex must compile")
    })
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
            r#"(?P<pre>^|[^\[])(?P<property>(?:\[(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|ACCESS_TOKEN|ACCESSTOKEN|TOKEN|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*=\s*|\b(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|ACCESS_TOKEN|ACCESSTOKEN|TOKEN|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*[:=]\s*))(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>\]]*(?P<delimiter>[,;])|\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>\]]*$|\[[a-z]+:[0-9a-f]{16}\]|"(?:\\[^\r\n]|[^"\\\r\n])*["\\]?|'(?:\\[^\r\n]|[^'\\\r\n])*['\\]?|[^\s\r\n(][^\s\r\n]*)"#,

        )
        .expect("msi property regex must compile")
    })
}

/// A nested bracket prefix such as `[[PASSWORD=value]`. The outer bracket is
/// log syntax; the inner bracket belongs to the property name and must not be
/// mistaken for the guard that protects an emitted replacement token.
fn nested_msi_property_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?P<pre>\[)(?P<property>\[(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|ACCESS_TOKEN|ACCESSTOKEN|TOKEN|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*[:=]\s*)(?P<value>[^\r\n]+)"#,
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
        Regex::new(r"(?i)\[secret:[^\]\r\n]+\]?")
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
            r#"(?P<pre>^|[^\[])(?P<property>\[(?i:PASSWORD|PWD|PASSPHRASE|LICENSEKEY|LICENSE_KEY|PRODUCTKEY|PRODUCT_KEY|SERIALKEY|SERIAL|APIKEY|API_KEY|APISECRET|API_SECRET|ACCESS_TOKEN|ACCESSTOKEN|TOKEN|SECRET|CLIENTSECRET|CLIENT_SECRET|CREDENTIAL|CREDENTIALS|CREDENTIALDATA)\s*["']?\s*[:=]\s*)(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\]\r\n]*|[^"'\]\r\n][^\]\r\n]*)\]"#,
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
            r#"(?i)(?P<field>\b(?:serial(?:number)?|device(?:id|serial(?:number)?)|hardware(?:hash|identifier|id|data)|devicehardwaredata|credentialdata)[^\S\r\n]*["']?[^\S\r\n]*[:=]\s*)(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\r\n,;}:=\x22<>]*(?P<delimiter>[,;])|\[[a-z]+:[0-9a-f]{16}\][^\r\n,;}:=\x22<>]*$|\[[a-z]+:[0-9a-f]{16}\]|"(?:\\[^\r\n]|[^"\\\r\n])*["\\]?|'(?:\\[^\r\n]|[^'\\\r\n])*['\\]?|[^\s,;}\]<>(][^\s,;}\]<>]*)"#,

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

/// JSON properties whose delimiters are HTML entities.
///
/// The expression finds only the field and opening delimiter. The value is
/// scanned below so an escaped `\&quot;` inside it cannot be mistaken for the
/// closing delimiter.
fn entity_encoded_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?is)&quot;(?P<field>RunAsUser|RunAsAccount|TargetUserName|UserName|UserPrincipalName|LoggedOnUser|Account|UserId|Upn|SubjectUserName|SubjectDomainName|ComputerName|Computer|MachineName|HostName|DeviceName|RemoteHost|Password|Pwd|Passphrase|LicenseKey|License_Key|ProductKey|Product_Key|SerialKey|Serial|ApiKey|Api_Key|ApiSecret|Api_Secret|AccessToken|Access_Token|Token|Secret|ClientSecret|Client_Secret|Credential|Credentials|CredentialData|Authorization|AADTenantId|TenantId|DeviceId|HardwareHash|DeviceHardwareData)&quot;\s*:\s*&quot;"#,
        )
        .expect("entity-encoded field redaction pattern must compile")
    })
}

/// JSON properties whose delimiters are escaped with backslashes.
///
/// As with entity-encoded fields, only the prefix is matched. A value scanner
/// distinguishes a one-backslash delimiter from an escaped quote, while also
/// recognizing a delimiter after a literal backslash at the end of a value.
fn escaped_json_field_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?is)\\"(?P<field>RunAsUser|RunAsAccount|TargetUserName|UserName|UserPrincipalName|LoggedOnUser|Account|UserId|Upn|SubjectUserName|SubjectDomainName|ComputerName|Computer|MachineName|HostName|DeviceName|RemoteHost|Password|Pwd|Passphrase|LicenseKey|License_Key|ProductKey|Product_Key|SerialKey|Serial|ApiKey|Api_Key|ApiSecret|Api_Secret|AccessToken|Access_Token|Token|Secret|ClientSecret|Client_Secret|Credential|Credentials|CredentialData|Authorization|AADTenantId|TenantId|DeviceId|HardwareHash|DeviceHardwareData)\\"\s*:\s*\\""#,
        )
        .expect("escaped JSON field redaction pattern must compile")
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
    let mut cursor = start;
    while let Some(relative) = value[cursor..].find("&quot;") {
        let quote = cursor + relative;
        let mut slash_count = 0;
        let mut before = quote;
        while before > start && value.as_bytes()[before - 1] == b'\\' {
            slash_count += 1;
            before -= 1;
        }
        if slash_count == 0 {
            return Some((quote, "&quot;".len()));
        }
        cursor = quote + "&quot;".len();
    }
    None
}

fn decode_json_escaped_value(value: &str) -> String {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        match chars.next() {
            Some('"') => decoded.push('"'),
            Some('\\') => decoded.push('\\'),
            Some('/') => decoded.push('/'),
            Some('b') => decoded.push('\u{0008}'),
            Some('f') => decoded.push('\u{000c}'),
            Some('n') => decoded.push('\n'),
            Some('r') => decoded.push('\r'),
            Some('t') => decoded.push('\t'),
            Some(other) => {
                decoded.push('\\');
                decoded.push(other);
            }
            None => decoded.push('\\'),
        }
    }
    decoded
}

fn encode_json_escaped_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => encoded.push_str(r#"\""#),
            '\\' => encoded.push_str(r"\\"),
            '\u{0008}' => encoded.push_str(r"\b"),
            '\u{000c}' => encoded.push_str(r"\f"),
            '\n' => encoded.push_str(r"\n"),
            '\r' => encoded.push_str(r"\r"),
            '\t' => encoded.push_str(r"\t"),
            character if character.is_control() => {
                use std::fmt::Write;
                write!(&mut encoded, r"\u{:04x}", character as u32)
                    .expect("writing to a String cannot fail");
            }
            character => encoded.push(character),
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
    let mut decoded = String::with_capacity(value.len());
    let mut cursor = 0;
    while cursor < value.len() {
        let remainder = &value[cursor..];
        let replacement = [
            ("&quot;", '"'),
            ("&apos;", '\''),
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
        ]
        .into_iter()
        .find_map(|(entity, character)| {
            remainder.starts_with(entity).then_some((entity, character))
        });
        if let Some((entity, character)) = replacement {
            decoded.push(character);
            cursor += entity.len();
            continue;
        }
        if let Some((number, consumed)) = remainder.strip_prefix("&#").and_then(|rest| {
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
        }) {
            let parsed = number
                .strip_prefix('x')
                .or_else(|| number.strip_prefix('X'))
                .map_or_else(
                    || number.parse::<u32>().ok(),
                    |hex| u32::from_str_radix(hex, 16).ok(),
                );
            if let Some(character) = parsed.and_then(char::from_u32) {
                decoded.push(character);
                cursor += consumed;
                continue;
            }
        }
        let character = remainder
            .chars()
            .next()
            .expect("cursor is always within the string");
        decoded.push(character);
        cursor += character.len_utf8();
    }
    decoded
}

fn encode_entity_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => encoded.push_str("&amp;"),
            '"' => encoded.push_str("&quot;"),
            '\'' => encoded.push_str("&apos;"),
            '<' => encoded.push_str("&lt;"),
            '>' => encoded.push_str("&gt;"),
            character => encoded.push(character),
        }
    }
    encoded
}

fn redact_escaped_json_fields(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut cursor = 0;
    while let Some(captures) = escaped_json_field_re().captures_at(value, cursor) {
        let matched = captures
            .get(0)
            .expect("escaped JSON field capture must include the prefix");
        let value_start = matched.end();
        output.push_str(&value[cursor..value_start]);
        let Some((value_end, delimiter_len)) = scan_escaped_json_value(value, value_start) else {
            let decoded = decode_json_escaped_value(&value[value_start..]);
            output.push_str(&encode_json_escaped_value(&redact_json_field_value(
                &captures["field"],
                &decoded,
            )));
            return output;
        };
        let decoded = decode_json_escaped_value(&value[value_start..value_end]);
        output.push_str(&encode_json_escaped_value(&redact_json_field_value(
            &captures["field"],
            &decoded,
        )));
        output.push_str(&value[value_end..value_end + delimiter_len]);
        cursor = value_end + delimiter_len;
    }
    output.push_str(&value[cursor..]);
    output
}

fn redact_entity_encoded_fields(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut cursor = 0;
    while let Some(captures) = entity_encoded_field_re().captures_at(value, cursor) {
        let matched = captures
            .get(0)
            .expect("entity-encoded field capture must include the prefix");
        let value_start = matched.end();
        output.push_str(&value[cursor..value_start]);
        let Some((value_end, delimiter_len)) = scan_entity_encoded_value(value, value_start) else {
            let decoded = decode_entity_value(&value[value_start..]);
            output.push_str(&encode_entity_value(&redact_json_field_value(
                &captures["field"],
                &decoded,
            )));
            return output;
        };
        let decoded = decode_entity_value(&value[value_start..value_end]);
        output.push_str(&encode_entity_value(&redact_json_field_value(
            &captures["field"],
            &decoded,
        )));
        output.push_str(&value[value_end..value_end + delimiter_len]);
        cursor = value_end + delimiter_len;
    }
    output.push_str(&value[cursor..]);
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

fn redact_sensitive_field(value: &str) -> String {
    let quote = value
        .chars()
        .next()
        .filter(|character| *character == '"' || *character == '\'');
    let inner = quote
        .and_then(|quote| {
            value
                .strip_prefix(quote)
                .and_then(|value| value.strip_suffix(quote))
        })
        .unwrap_or(value);
    let projected = preserve_token_mask_tail(inner, "sensitive")
        .unwrap_or_else(|| stable_token("sensitive", inner));
    match quote {
        Some(quote) => format!("{quote}{projected}{quote}"),
        None => projected,
    }
}

/// Callers invoke this helper only for field names in the sensitive-field
/// allowlist. Treat the whole value as opaque so identity values containing
/// spaces cannot leak a tail.
fn redact_json_field_value(_field: &str, value: &str) -> String {
    redact_sensitive_field(value)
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
            r#"(?i)(?P<field>\b(?:AAD)?Tenant\s*Id\s*["']?\s*[:=]\s*)(?P<value>\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>]*(?P<delimiter>[,;])|\[[a-z]+:[0-9a-f]{16}\][^\r\n,;:=\x22<>]*$|\[[a-z]+:[0-9a-f]{16}\]|\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|\[[^\]\r\n]*\]|"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]<>(][^\s,;}\]<>]*)"#,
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
fn preserve_token_mask_tail(value: &str, kind: &str) -> Option<String> {
    let (token, mut rest) = split_leading_token(value)?;
    let mut projected = String::with_capacity(value.len());
    projected.push_str(token);

    loop {
        let rest_trimmed = rest.trim_start();
        if rest_trimmed.is_empty() || already_masked(rest_trimmed) {
            projected.push_str(rest);
            return Some(projected);
        }

        let lead_len = rest.len() - rest_trimmed.len();
        projected.push_str(&rest[..lead_len]);
        if let Some((next_token, next_rest)) = split_leading_token(rest_trimmed) {
            projected.push_str(next_token);
            rest = next_rest;
            continue;
        }

        projected.push_str(&stable_token(kind, rest_trimmed));
        return Some(projected);
    }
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

/// Whether two strings are the same text in any case.
///
/// The membership convenience both lanes use to decide that two spellings are
/// one identity -- dsregcmd's classified-identity table and the Autopilot
/// literal table -- so a table can never hold two entries that
/// [`find_ignore_case`] would treat as one identity. Expressed over the same
/// fold: the two folded views must be the same sequence of folded characters,
/// one folded character per side, so `İ` equals the `i` plus U+0307 it
/// lowercases to, and a pair whose case mapping changes length (`ß` against
/// `SS`) is not equal.
pub(crate) fn caseless_equal(left: &str, right: &str) -> bool {
    let left = fold_with_offsets(left);
    let right = fold_with_offsets(right);
    left.len() == right.len()
        && left
            .iter()
            .zip(&right)
            .all(|(left, right)| folded_chars_equal(left.folded, right.folded))
}

/// One spelling that exactly the values [`caseless_equal`] calls equal share.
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
    /// A control character no case mapping can produce, so it cannot collide
    /// with an expansion and needs no escaping.
    const SEPARATOR: char = '\u{1}';

    let mut key = String::with_capacity(value.len());
    for (index, character) in fold_with_offsets(value).into_iter().enumerate() {
        if index > 0 {
            key.push(SEPARATOR);
        }
        key.extend(character.folded.to_uppercase());
    }
    key
}

/// Keep rendered Security labels within each part while retaining the shared text rules.
pub(crate) fn redact_text_parts(message: &str, fields: &[&str]) -> String {
    let bytes = fields.iter().fold(message.len(), |bytes, field| {
        bytes.saturating_add(1).saturating_add(field.len())
    });
    if bytes > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }

    let mut masked = String::with_capacity(bytes);
    for (index, part) in std::iter::once(message)
        .chain(fields.iter().copied())
        .enumerate()
    {
        // XML quotes close even after a literal backslash. Strip credential attributes
        // before the assignment matcher can consume the following message and code.
        let embedded = crate::diagnosis::mask_event_part_markup(part);
        let Some(projected) = redact_split_xml_security_fields(&embedded) else {
            return REDACTION_OVERSIZE_MARKER.to_owned();
        };
        if index != 0 {
            masked.push(' ');
        }
        if projected.contains("</") {
            append_xml_security_fields(&mut masked, &projected);
        } else {
            masked.push_str(&redact_security_event_fields(&projected));
        }
        if masked.len() > MAX_REDACTION_TEXT_BYTES {
            return REDACTION_OVERSIZE_MARKER.to_owned();
        }
    }
    redact_shared_text(&masked)
}

/// Mask the sensitive spans inside a free-text value.
pub fn redact_text(value: &str) -> String {
    if value.len() > MAX_REDACTION_TEXT_BYTES {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    }
    redact_shared_text(&redact_security_event_fields(value))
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
    text: &str,
    xml_boundaries: Option<&[usize]>,
    decoded_entities: bool,
    blank_repeats: Option<&CredentialMask<'_>>,
) -> Option<String> {
    // A provider may repeat a structured credential across text, entities,
    // comments and CDATA. Match once on the joined text, keeping byte offsets.
    let blanked = blank_repeats.and_then(|mask| mask(text));
    let text = blanked.as_deref().unwrap_or(text);
    let boundaries = xml_boundaries.unwrap_or_default();
    let append = |out: &mut String, value: &str| {
        if xml_boundaries.is_some() {
            // These are text nodes. Preserve quotes so a neighboring assignment
            // still has its original boundaries when shared redaction runs.
            out.push_str(&quick_xml::escape::partial_escape(value));
        } else {
            out.push_str(value);
        }
    };
    // Process matches in source order. CredentialData can span several words
    // and takes priority over the shorter MSI assignment at the same offset.
    let mut matches = [
        security_event_field_re(),
        credential_data_field_re(),
        msi_property_re(),
    ]
    .map(|pattern| {
        pattern
            .captures_iter(text)
            .map(|caps| {
                let whole = caps.get(0).expect("field match");
                let field = caps.name("property").unwrap_or(whole);
                field.start()..whole.end()
            })
            .peekable()
    });
    let mut cuts = boundaries.iter().copied().peekable();
    let mut output = String::new();
    let mut copied = 0;
    let mut next_cut = 0;
    let mut copy_visible = |out: &mut String, mut start: usize, end: usize| {
        while let Some(at) = cuts.next_if(|at| *at <= end) {
            if at >= start && at > 0 && at < text.len() {
                append(out, &text[start..at]);
                out.push_str("<![CDATA[]]>");
                start = at;
            }
        }
        append(out, &text[start..end]);
    };
    let mut fields = std::iter::from_fn(|| {
        let (kind, _) = matches
            .iter_mut()
            .enumerate()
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
            if kind == 1 && other == 2 && next.start == span.start {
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
            Cow::Borrowed("restricted")
        } else if kind == 0 {
            mask_rendered_labels(raw)
        } else if decoded_entities || boundaries.get(next_cut).is_some_and(|&at| at < span.end) {
            Cow::Owned(redact_shared_text(raw))
        } else {
            continue;
        };
        if replacement != raw {
            copy_visible(&mut output, copied, span.start);
            append(&mut output, &replacement);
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
        return Some(Cow::Borrowed(value));
    }

    let mut output = String::new();
    let mut copied = 0;
    let mut text = String::new();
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
            text.push_str(&decoded);
            if joined {
                boundaries.push(text.len());
                if let Some(body) = cdata {
                    text.push_str(body.strip_suffix("]]>").unwrap_or(body));
                    boundaries.push(text.len());
                }
                cursor = span.end;
                continue;
            }
            boundaries.dedup();
            if let Some(masked) =
                project_rendered_fields(&text, Some(&boundaries), decoded_entities, blank_repeats)
            {
                output.push_str(&value[copied..start]);
                output.push_str(&masked);
                if output.len() > MAX_REDACTION_TEXT_BYTES {
                    return None;
                }
                copied = span.start;
            }
            text.clear();
            boundaries.clear();
            decoded_entities = false;
        }
        start = span.end;
        cursor = span.end;
    }
    if copied == 0 {
        return Some(Cow::Borrowed(value));
    }
    output.push_str(&value[copied..]);
    (output.len() <= MAX_REDACTION_TEXT_BYTES).then_some(Cow::Owned(output))
}

pub(crate) fn redact_xml_text(value: &str, blank_repeats: Option<&CredentialMask<'_>>) -> String {
    let Some(projected) = project_xml_fields(value, blank_repeats) else {
        return REDACTION_OVERSIZE_MARKER.to_owned();
    };
    let mut masked = String::with_capacity(projected.len());
    append_xml_security_fields(&mut masked, &projected);
    redact_shared_text(&masked)
}

fn append_xml_security_fields(masked: &mut String, value: &str) {
    let markup = xml_markup_re();
    let mut start = 0;
    for span in markup.find_iter(value) {
        if start < span.start() {
            masked.push_str(&redact_security_event_fields(&value[start..span.start()]));
        }
        if let Some(cdata) = span.as_str().strip_prefix("<![CDATA[") {
            let body = cdata.strip_suffix("]]>").unwrap_or(cdata);
            masked.push_str("<![CDATA[");
            masked.push_str(&redact_security_event_fields(body));
            masked.push_str(&cdata[body.len()..]);
        } else {
            masked.push_str(span.as_str());
        }
        start = span.end();
    }
    masked.push_str(&redact_security_event_fields(&value[start..]));
}

fn redact_secret_and_upn_tokens(value: &str) -> String {
    let masked = secret_token_re().replace_all(value, |caps: &regex::Captures<'_>| {
        let token = caps
            .get(0)
            .expect("secret token lookalike capture must include the full match")
            .as_str();
        if is_redaction_token(token) {
            token.to_owned()
        } else {
            stable_token("secret", token)
        }
    });
    // A complete address on the next line owns its local part before a
    // preceding, incomplete address can mistake it for a domain.
    let (ordinary, wrapped) = upn_patterns();
    let masked = ordinary.replace_all(&masked, |caps: &regex::Captures<'_>| {
        stable_token("upn", &caps[0])
    });
    if !wrapped.is_match(&masked) {
        return masked.into_owned();
    }

    // A dotted assignment can look like a domain, even when its value is
    // outside the shared field grammar. Keep the whole key for native export.
    static ASSIGNMENT: OnceLock<Regex> = OnceLock::new();
    let assignment = ASSIGNMENT.get_or_init(|| {
        Regex::new(r#"\A([\w.-]+)\s*["']?\s*([:=])"#).expect("assignment regex must compile")
    });
    wrapped
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            let matched = caps.get(0).expect("whole wrapped UPN match");
            let wrap = caps.get(1).expect("UPN line break");
            let line = masked[wrap.end()..]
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
                let mut token = stable_token("upn", &masked[matched.start()..wrap.start()]);
                token.push_str(&masked[wrap.start()..matched.end()]);
                return token;
            }
            let mut token = stable_token("upn", &matched.as_str().replace(wrap.as_str(), ""));
            if matched.end() < masked.len() {
                token.push_str(wrap.as_str());
            }
            token
        })
        .into_owned()
}

fn redact_security_event_fields(value: &str) -> Cow<'_, str> {
    if !value.contains(['"', '\'']) {
        return mask_rendered_labels(value);
    }
    if !security_event_field_re().is_match(value) {
        return Cow::Borrowed(value);
    }
    project_rendered_fields(value, None, false, None).map_or(Cow::Borrowed(value), Cow::Owned)
}

fn mask_rendered_labels(value: &str) -> Cow<'_, str> {
    security_event_field_re().replace_all(value, |caps: &regex::Captures<'_>| {
        let field_value = &caps["value"];
        let inner = field_value.trim_end();
        let absent_address =
            caps.name("address").is_some() && matches!(inner, "(missing)" | "(unknown)" | "(none)");
        if inner.is_empty() || inner == "-" || absent_address || already_masked(inner) {
            return caps[0].to_owned();
        }
        // The shared grammar already protects a complete UPN. Do not derive
        // a new cross-capture identifier for unscoped Security field values.
        let masked = redact_secret_and_upn_tokens(inner);
        let token = if already_masked(&masked) {
            masked.as_ref()
        } else {
            "restricted"
        };
        format!("{}{token}{}", &caps["label"], &field_value[inner.len()..])
    })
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

fn redact_shared_text(value: &str) -> String {
    let masked = redact_secret_and_upn_tokens(value);
    // Mask a whole credential before a nested account field can change its
    // closing quote. CredentialData may include spaces beyond the first word.
    let masked = credential_data_field_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        format!(
            "{}{}",
            &caps["field"],
            redact_sensitive_field(&caps["value"])
        )
    });
    let masked = nested_msi_property_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        let value = caps["value"].trim_end();
        let trailing = &caps["value"][value.len()..];
        let projected = preserve_token_mask_tail(value, "secret")
            .unwrap_or_else(|| stable_token("secret", value));
        format!(
            "{}{}{}{}",
            &caps["pre"], &caps["property"], projected, trailing
        )
    });
    let masked = bracketed_msi_property_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        let matched = caps
            .get(0)
            .expect("bracketed MSI property capture must include the full match")
            .as_str();
        if is_redaction_token(matched) {
            return matched.to_owned();
        }
        if caps["property"].eq_ignore_ascii_case("[secret:")
            && is_token_body(&format!("secret:{}", caps["value"].trim()))
        {
            return matched.to_owned();
        }
        let captured_value = &caps["value"];
        let value = captured_value.trim_end();
        let trailing = &captured_value[value.len()..];
        let quote = value
            .chars()
            .next()
            .filter(|character| *character == '"' || *character == '\'');
        let inner = quote
            .and_then(|quote| {
                value
                    .strip_prefix(quote)
                    .and_then(|value| value.strip_suffix(quote))
            })
            .unwrap_or(value);
        let projected = preserve_token_mask_tail(inner, "secret")
            .unwrap_or_else(|| stable_token("secret", inner));
        let projected = match quote {
            Some(quote) => format!("{quote}{projected}{quote}"),
            None => projected,
        };
        format!(
            "{}{}{}{}]",
            &caps["pre"], &caps["property"], projected, trailing
        )
    });
    let source: &str = &masked;
    let masked = msi_property_re().replace_all(source, |caps: &regex::Captures<'_>| {
        let matched = caps
            .get(0)
            .expect("MSI property capture must include the full match")
            .as_str();
        if is_redaction_token(matched) {
            return matched.to_owned();
        }
        let delimiter = caps
            .name("delimiter")
            .map_or("", |matched| matched.as_str());
        let captured_value = &caps["value"];
        let value = captured_value
            .strip_suffix(delimiter)
            .unwrap_or(captured_value);
        let prefix = format!("{}{}", &caps["pre"], &caps["property"]);
        if let Some(projected) = preserve_token_mask_tail(value, "secret") {
            return format!("{prefix}{projected}{delimiter}");
        }
        if already_masked(value) {
            return format!("{prefix}{value}{delimiter}");
        }
        // Preserve a quoted value boundary on subsequent exports. An unquoted
        // marker can have a spaced identity tail which still needs masking.
        let token = stable_token("secret", value);
        if let Some(quote @ ('"' | '\'')) = value.chars().next() {
            return format!("{prefix}{quote}{token}{quote}{delimiter}");
        }
        format!("{prefix}{token}{delimiter}")
    });

    let masked = user_path_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        // Trailing whitespace is not part of the profile name; keeping it out
        // of the hashed value means `C:\Users\John Doe ` and `C:\Users\John Doe`
        // still resolve to the same user.
        let user = caps["user"].trim_end();
        if already_masked(user) {
            return caps[0].to_owned();
        }
        let trailing = &caps["user"][user.len()..];
        format!(
            "{}{}{}",
            &caps["prefix"],
            stable_token("user", user),
            trailing
        )
    });

    let masked = tenant_field_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        let delimiter = caps
            .name("delimiter")
            .map_or("", |matched| matched.as_str());
        let captured_value = &caps["value"];
        let value = captured_value
            .strip_suffix(delimiter)
            .unwrap_or(captured_value);
        let quote = value
            .chars()
            .next()
            .filter(|character| *character == '"' || *character == '\'');
        let inner = quote
            .and_then(|quote| {
                value
                    .strip_prefix(quote)
                    .and_then(|value| value.strip_suffix(quote))
            })
            .unwrap_or(value);
        if already_masked(inner) {
            let projected = quote.map_or_else(
                || inner.to_owned(),
                |quote| format!("{quote}{inner}{quote}"),
            );
            return format!("{}{}{}", &caps["field"], projected, delimiter);
        }
        let projected = preserve_token_mask_tail(inner, "tenant")
            .unwrap_or_else(|| stable_token("tenant", inner));
        let projected = match quote {
            Some(quote) => format!("{quote}{projected}{quote}"),
            None => projected,
        };
        format!("{}{}{}", &caps["field"], projected, delimiter)
    });

    let source: &str = &masked;
    let masked = sensitive_field_re().replace_all(source, |caps: &regex::Captures<'_>| {
        if caps["field"].contains(['\r', '\n']) {
            let start = caps.name("value").expect("sensitive value").start();
            if starts_event_status_assignment(&source[start..]) {
                return caps[0].to_owned();
            }
        }
        let delimiter = caps
            .name("delimiter")
            .map_or("", |matched| matched.as_str());
        let captured_value = &caps["value"];
        let value = captured_value
            .strip_suffix(delimiter)
            .unwrap_or(captured_value);
        format!(
            "{}{}{}",
            &caps["field"],
            redact_sensitive_field(value),
            delimiter
        )
    });

    let masked = host_field_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        let delimiter = caps
            .name("delimiter")
            .map_or("", |matched| matched.as_str());
        let captured_value = &caps["value"];
        let value = captured_value
            .strip_suffix(delimiter)
            .unwrap_or(captured_value);
        let quote = value
            .chars()
            .next()
            .filter(|character| *character == '"' || *character == '\'');
        let inner = quote
            .and_then(|quote| {
                value
                    .strip_prefix(quote)
                    .and_then(|value| value.strip_suffix(quote))
            })
            .unwrap_or(value);
        if already_masked(inner) {
            return format!("{}{}{}", &caps["field"], value, delimiter);
        }
        let projected =
            preserve_token_mask_tail(inner, "host").unwrap_or_else(|| stable_token("host", inner));
        let projected = match quote {
            Some(quote) => format!("{quote}{projected}{quote}"),
            None => projected,
        };
        format!("{}{}{}", &caps["field"], projected, delimiter)
    });
    let masked = nested_account_field_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        let value = caps["value"].trim_end();
        let trailing = &caps["value"][value.len()..];
        let projected = preserve_token_mask_tail(value, "account")
            .unwrap_or_else(|| stable_token("account", value));
        format!(
            "{}{}{}{}",
            &caps["pre"], &caps["field"], projected, trailing
        )
    });

    let masked = unc_host_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        format!("{}{}", &caps["prefix"], stable_token("host", &caps["host"]))
    });

    let masked = account_field_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        let matched = caps
            .get(0)
            .expect("account field capture must include the full match")
            .as_str();
        if is_redaction_token(matched) {
            return matched.to_owned();
        }
        // Trailing whitespace is prose spacing, not part of the account name.
        let value = caps["value"].trim_end();
        let trailing = &caps["value"][value.len()..];
        if already_masked(value) {
            return format!("{}{}{}{}", &caps["pre"], &caps["field"], value, trailing);
        }
        if let Some(projected) = preserve_token_mask_tail(value, "account") {
            return format!(
                "{}{}{}{}",
                &caps["pre"], &caps["field"], projected, trailing
            );
        }
        format!(
            "{}{}{}{}",
            &caps["pre"],
            &caps["field"],
            stable_token("account", value),
            trailing
        )
    });

    let masked = command_line_re().replace_all(&masked, |caps: &regex::Captures<'_>| {
        let value = caps["value"].trim_end();
        if let Some(projected) = preserve_token_mask_tail(value, "command") {
            return format!("{}{}", &caps["flag"], projected);
        }
        format!("{}{}", &caps["flag"], stable_token("command", value))
    });

    let masked = sid_re()
        .replace_all(&masked, |caps: &regex::Captures<'_>| {
            // Hashed from the uppercase form. A SID is case-insensitive, so the
            // two spellings name one identity and must reach one token; hashing
            // the text as written would hand an analyst two tokens for the same
            // account and break the correlation these tokens exist to provide.
            stable_token("sid", &caps[0].to_ascii_uppercase())
        })
        .into_owned();
    let masked = redact_escaped_json_fields(&masked);
    let masked = redact_entity_encoded_fields(&masked);
    if masked.len() > MAX_REDACTION_TEXT_BYTES {
        REDACTION_OVERSIZE_MARKER.to_owned()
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
            super::encode_json_escaped_value(r"C:\Users\John"),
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
