use regex::Regex;
use std::collections::HashMap;

use super::codes::{error_code_outcome, ErrorCode, ErrorCodeOutcome, ERROR_CODES};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub(crate) fn is_code_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Find a whole error-code token in text. Both inputs must already be ASCII-lowercased.
/// ASCII letters, digits, and underscores continue a token.
/// Decimal and 0x-prefixed hexadecimal codes exclude dotted components and URL authority ports.
/// A leading sign must be part of the requested numeric code.
pub fn contains_code_token(text_lower: &str, code_lower: &str) -> bool {
    if code_lower.is_empty() {
        return false;
    }
    let digits = code_lower.strip_prefix(['+', '-']).unwrap_or(code_lower);
    let decimal = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    let hex = code_lower
        .strip_prefix("0x")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let mut matches = code_token_matcher(text_lower);
    text_lower
        .match_indices(code_lower)
        .any(|(start, code)| matches(start, start + code.len(), decimal || hex))
}

/// Check candidates in ascending byte order so a message needs only one URL scan.
pub(crate) fn code_token_matcher(text: &str) -> impl FnMut(usize, usize, bool) -> bool + '_ {
    let mut ports = url_port_starts(text).peekable();
    move |start, end, numeric| {
        let prefix = &text[..start];
        let suffix = &text[end..];
        if prefix
            .chars()
            .next_back()
            .is_some_and(|c| is_code_token_char(c) || (numeric && matches!(c, '+' | '-')))
            || suffix.chars().next().is_some_and(is_code_token_char)
        {
            return false;
        }
        if !numeric {
            return true;
        }
        if is_dotted_component(prefix, suffix) {
            return false;
        }
        if !prefix.ends_with(':') {
            return true;
        }
        while ports.peek().is_some_and(|port| *port < start) {
            ports.next();
        }
        ports.peek() != Some(&start)
    }
}

fn is_dotted_component(prefix: &str, suffix: &str) -> bool {
    prefix
        .strip_suffix('.')
        .and_then(|before_dot| before_dot.chars().next_back())
        .is_some_and(is_code_token_char)
        || suffix
            .strip_prefix('.')
            .and_then(|after_dot| after_dot.chars().next())
            .is_some_and(is_code_token_char)
}

fn url_port_starts(text: &str) -> impl Iterator<Item = usize> + '_ {
    let mut scanned = 0;
    let mut prose = 0usize;
    let mut quoted = None;
    let mut suffix_end = 0;
    let mut last_close = None;
    text.match_indices("://").filter_map(move |(scheme, _)| {
        for byte in text[scanned..scheme].bytes() {
            if matches!(byte, b'\r' | b'\n') {
                prose = 0;
                quoted = None;
                continue;
            }
            if byte == b'"' {
                quoted = quoted.is_none().then_some(0usize);
                continue;
            }
            let depth = quoted.as_mut().unwrap_or(&mut prose);
            match byte {
                b'(' => *depth += 1,
                b')' => *depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        let start = scheme + 3;
        scanned = start;
        let authority = text[start..]
            .split(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>' | '/' | '?' | '#'))
            .next()?;
        let host = authority.rsplit('@').next()?;
        let port = if host.starts_with('[') {
            host.split_once("]:")?.1
        } else {
            let (name, port) = host.split_once(':')?;
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_alphanumeric() || ".-_%~!$&'()*+,;=".contains(c))
            {
                return None;
            }
            port
        };
        let digits = port.strip_prefix(['+', '-']).unwrap_or(port);
        if !digits.as_bytes().first()?.is_ascii_digit() {
            return None;
        }
        let port_start = start + authority.len() - port.len();
        if quoted.unwrap_or(prose) > 0 && unmatched_close(&text[start..port_start - 1]) {
            let end = port_start + port.len() - digits.len()
                + digits.bytes().take_while(u8::is_ascii_alphanumeric).count();
            let suffix = &text[end..];
            if !suffix.starts_with(')') {
                if !suffix.starts_with(['/', '?', '#']) {
                    return None;
                }
                // Several URLs can share a whitespace-delimited suffix. Scan it once.
                if end >= suffix_end {
                    let tail = suffix
                        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>'))
                        .next()?;
                    suffix_end = end + tail.len();
                    last_close = tail.rfind(')').map(|offset| end + offset);
                }
                if last_close.is_none_or(|close| close < end) {
                    return None;
                }
            }
        }
        // A literal close in a recognized host cannot close an outer prose wrapper.
        scanned = port_start;
        Some(port_start)
    })
}

fn unmatched_close(authority: &str) -> bool {
    let mut depth = 0usize;
    for byte in authority.bytes() {
        match byte {
            b'(' => depth += 1,
            b')' if depth == 0 => return true,
            b')' => depth -= 1,
            _ => {}
        }
    }
    false
}

/// Pre-built HashMap from error code values to their ErrorCode entries.
/// Provides O(1) lookup instead of linear scan over the array.
fn code_map() -> &'static HashMap<u32, &'static ErrorCode> {
    static CELL: OnceLock<HashMap<u32, &'static ErrorCode>> = OnceLock::new();
    CELL.get_or_init(|| ERROR_CODES.iter().map(|ec| (ec.code, ec)).collect())
}

/// Look up an error code with HRESULT decomposition.
/// Tries direct hit first. If miss and code is FACILITY_WIN32 (0x8007xxxx),
/// extracts lower 16 bits as a Win32 code and looks that up.
/// Conversely, if the code is a small Win32 value (<=0xFFFF), tries its
/// HRESULT form (0x80070000 | code).
fn find_error_code(code: u32) -> Option<&'static ErrorCode> {
    // Direct table hit (O(1) via HashMap)
    if let Some(ec) = code_map().get(&code) {
        return Some(ec);
    }

    // FACILITY_WIN32 decomposition: if code is 0x8007xxxx, the lower 16 bits
    // are a Win32 error code. Some Win32 codes may be stored without the
    // HRESULT wrapper in the table.
    if (code & 0xFFFF_0000) == 0x8007_0000 {
        let win32_code = code & 0x0000_FFFF;
        if let Some(ec) = code_map().get(&win32_code) {
            return Some(ec);
        }
    }

    // Reverse: if user typed a small Win32 code (e.g., 5), try its HRESULT form
    if code <= 0xFFFF {
        let hresult = 0x8007_0000 | code;
        if let Some(ec) = code_map().get(&hresult) {
            return Some(ec);
        }
    }

    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorCodeSpan {
    pub start: usize,
    pub end: usize,
    pub code_hex: String,
    pub code_decimal: String,
    pub description: String,
    pub category: String,
    /// Whether the code reports a failure, a completed operation, or a
    /// completed operation that still requires action. Consumers that count
    /// findings must not count a completed operation (#657).
    pub outcome: ErrorCodeOutcome,
}

fn hex_code_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| Regex::new(r"0[xX][0-9A-Fa-f]{8}").unwrap())
}

/// Byte range and value of every `0x`-prefixed eight-digit code in `message`.
///
/// One scan, two consumers: `detect_error_code_spans` keeps the codes the
/// database knows, and `detect_error_code_mentions` reports the rest as unknown
/// rather than dropping them.
fn code_mentions(message: &str) -> Vec<(usize, usize, u32)> {
    // Fast pre-check: skip the regex entirely if no hex prefix exists.
    // Most log lines have no error codes, so this avoids regex overhead.
    if !message.contains("0x") && !message.contains("0X") {
        return Vec::new();
    }

    hex_code_re()
        .find_iter(message)
        .filter_map(|m| {
            // Skip matches followed by more hex digits (e.g., GUIDs, longer hex values)
            let after = &message[m.end()..];
            if after.starts_with(|c: char| c.is_ascii_hexdigit()) {
                return None;
            }
            let hex_str = &message[m.start()..m.end()];
            let code_val = u32::from_str_radix(&hex_str[2..], 16).ok()?;
            Some((m.start(), m.end(), code_val))
        })
        .collect()
}

/// Convert byte offsets to UTF-16 code unit offsets for JavaScript interop.
/// JS `String.slice()` uses UTF-16 indices, but `regex::Match` returns byte offsets.
/// The match itself is all ASCII hex digits, so its UTF-16 length equals its byte length.
fn utf16_offsets(message: &str, start: usize, end: usize) -> (usize, usize) {
    let char_start = message[..start].encode_utf16().count();
    (char_start, char_start + (end - start))
}

/// Scan a message string for recognized error codes and return their spans.
/// Only returns spans for codes that exist in the error database.
/// Short-circuits if the message contains no "0x" or "0X" prefix (common case).
pub fn detect_error_code_spans(message: &str) -> Vec<ErrorCodeSpan> {
    code_mentions(message)
        .into_iter()
        .filter_map(|(start, end, code_val)| {
            let ec = find_error_code(code_val)?;
            let (char_start, char_end) = utf16_offsets(message, start, end);
            Some(ErrorCodeSpan {
                start: char_start,
                end: char_end,
                code_hex: format!("0x{:08X}", ec.code),
                code_decimal: format!("{}", ec.code as i32),
                description: ec.description.to_string(),
                category: ec.category.label().to_string(),
                outcome: error_code_outcome(ec.code),
            })
        })
        .collect()
}

/// One `0x`-prefixed code found in a message, whether or not the database can
/// explain it.
///
/// `outcome` is `None` for a code the database does not hold: the classifier only
/// speaks for codes it knows, and reporting an unknown code as a failure would be
/// a claim the evidence does not support.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorCodeMention {
    pub start: usize,
    pub end: usize,
    pub code_hex: String,
    pub code_decimal: String,
    /// Empty when `known` is false.
    pub description: String,
    /// Empty when `known` is false.
    pub category: String,
    pub outcome: Option<ErrorCodeOutcome>,
    pub known: bool,
}

/// Every `0x`-prefixed code in `message`, with whatever the database knows.
///
/// The difference from [`detect_error_code_spans`] is the unknown code: an
/// operator reading one event needs to tell "no code here" from "a code we
/// cannot explain", and the latter is evidence about the code rather than
/// silence.
/// Code values preserve the matched literal even when its meaning comes from
/// an equivalent Win32 or HRESULT database entry.
pub fn detect_error_code_mentions(message: &str) -> Vec<ErrorCodeMention> {
    let mut byte_end = 0;
    let mut utf16_end = 0;
    code_mentions(message)
        .into_iter()
        .map(|(start, end, code_val)| {
            // Count each gap once; rescanning the whole prefix makes dense input quadratic.
            let char_start = utf16_end + message[byte_end..start].encode_utf16().count();
            let char_end = char_start + (end - start); // The matched code is ASCII.
            byte_end = end;
            utf16_end = char_end;
            match find_error_code(code_val) {
                Some(ec) => ErrorCodeMention {
                    start: char_start,
                    end: char_end,
                    code_hex: format!("0x{code_val:08X}"),
                    code_decimal: format!("{}", code_val as i32),
                    description: ec.description.to_string(),
                    category: ec.category.label().to_string(),
                    outcome: Some(error_code_outcome(ec.code)),
                    known: true,
                },
                None => ErrorCodeMention {
                    start: char_start,
                    end: char_end,
                    code_hex: format!("0x{code_val:08X}"),
                    code_decimal: format!("{}", code_val as i32),
                    description: String::new(),
                    category: String::new(),
                    outcome: None,
                    known: false,
                },
            }
        })
        .collect()
}

/// Result type shared by both exact lookup and search operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorLookupResult {
    pub code_hex: String,
    pub code_decimal: String,
    pub description: String,
    pub category: String,
    pub found: bool,
}

/// Alias for backward compatibility with IPC commands that reference `ErrorSearchResult`.
pub type ErrorSearchResult = ErrorLookupResult;

/// Try to parse an input string as an error code (hex or decimal).
/// Accepts formats: "0x80070005", "80070005", "-2147024891", "2147942405"
fn try_parse_error_code(input: &str) -> Option<u32> {
    if input.starts_with("0x") || input.starts_with("0X") {
        u32::from_str_radix(&input[2..], 16).ok()
    } else if input.starts_with('-') {
        // Negative decimal (signed representation of HRESULT)
        input.parse::<i32>().ok().map(|v| v as u32)
    } else if let Ok(hex_val) = u32::from_str_radix(input, 16) {
        // Try as raw hex without prefix (if it looks like hex)
        if input.len() >= 6 && input.chars().all(|c| c.is_ascii_hexdigit()) {
            Some(hex_val)
        } else {
            // Try as decimal first
            input.parse::<u32>().ok().or(Some(hex_val))
        }
    } else {
        input.parse::<u32>().ok()
    }
}

/// Look up an error code by its hex or decimal value.
/// Accepts formats: "0x80070005", "80070005", "-2147024891", "2147942405"
pub fn lookup_error_code(input: &str) -> ErrorLookupResult {
    let input = input.trim();

    match try_parse_error_code(input) {
        Some(c) => {
            if let Some(ec) = find_error_code(c) {
                ErrorLookupResult {
                    code_hex: format!("0x{:08X}", ec.code),
                    code_decimal: format!("{}", ec.code as i32),
                    description: ec.description.to_string(),
                    category: ec.category.label().to_string(),
                    found: true,
                }
            } else {
                // Code not in database — still show the formatted values
                ErrorLookupResult {
                    code_hex: format!("0x{:08X}", c),
                    code_decimal: format!("{}", c as i32),
                    description: "Unknown error code".to_string(),
                    category: String::new(),
                    found: false,
                }
            }
        }
        None => ErrorLookupResult {
            code_hex: String::new(),
            code_decimal: String::new(),
            description: "Invalid error code format".to_string(),
            category: String::new(),
            found: false,
        },
    }
}

/// Search error codes by exact hex/decimal match or by description substring.
/// Returns up to 50 results sorted by relevance.
pub fn search_error_codes(query: &str) -> Vec<ErrorSearchResult> {
    let query = query.trim();
    if query.is_empty() {
        return Vec::new();
    }

    // Try exact code lookup first
    if let Some(code_val) = try_parse_error_code(query) {
        if let Some(ec) = find_error_code(code_val) {
            return vec![ErrorSearchResult {
                code_hex: format!("0x{:08X}", ec.code),
                code_decimal: format!("{}", ec.code as i32),
                description: ec.description.to_string(),
                category: ec.category.label().to_string(),
                found: true,
            }];
        }
        // Known code format but not in DB
        return vec![ErrorSearchResult {
            code_hex: format!("0x{:08X}", code_val),
            code_decimal: format!("{}", code_val as i32),
            description: "Unknown error code".to_string(),
            category: String::new(),
            found: false,
        }];
    }

    // Substring search across descriptions and category labels
    let query_lower = query.to_lowercase();
    let mut results: Vec<(usize, &super::codes::ErrorCode)> = ERROR_CODES
        .iter()
        .filter_map(|ec| {
            let desc_lower = ec.description.to_lowercase();
            let cat_lower = ec.category.label().to_lowercase();
            if desc_lower.starts_with(&query_lower) {
                Some((0, ec)) // description prefix match (highest priority)
            } else if desc_lower.contains(&query_lower) {
                Some((1, ec)) // description substring match
            } else if cat_lower.contains(&query_lower) {
                Some((2, ec)) // category label match (lowest priority)
            } else {
                None
            }
        })
        .collect();

    results.sort_by_key(|(priority, _)| *priority);
    results.truncate(50);

    results
        .into_iter()
        .map(|(_, ec)| ErrorSearchResult {
            code_hex: format!("0x{:08X}", ec.code),
            code_decimal: format!("{}", ec.code as i32),
            description: ec.description.to_string(),
            category: ec.category.label().to_string(),
            found: true,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_code_tokens_keep_their_sign() {
        assert!(contains_code_token("exit code:1355", "1355"));
        assert!(contains_code_token("exit code: -1355", "-1355"));
        assert!(!contains_code_token("exit code:-1355", "1355"));
        assert!(!contains_code_token("exit code:+1355", "1355"));
    }

    #[test]
    fn decimal_codes_exclude_dotted_components_and_keep_sentence_punctuation() {
        for input in [
            "version 2.1355",
            "version 1355.2",
            "https://asset.1355.example/",
        ] {
            assert!(!contains_code_token(input, "1355"), "{input}");
        }
        assert!(contains_code_token("error:1355. check the domain", "1355"));
    }

    #[test]
    fn decimal_code_tokens_ignore_url_ports() {
        assert!(!contains_code_token("https://mdm.example:1355/", "1355"));
        assert!(!contains_code_token("https://[2001:db8::1]:1355", "1355"));
        assert!(!contains_code_token("(https://mdm.example:1355/)", "1355"));
        assert!(!contains_code_token(
            "https://mdm(edge).example:1355/",
            "1355"
        ));
        assert!(!contains_code_token(
            "https://user;tag@mdm.example:1355/",
            "1355"
        ));
        assert!(contains_code_token(
            "https://mdm.example:1355/, exit code:1355",
            "1355"
        ));
        assert!(contains_code_token(
            "(https://mdm.example)error:1355",
            "1355"
        ));
    }

    #[test]
    fn decimal_code_tokens_use_the_nearest_url_authority() {
        assert!(!contains_code_token(
            "https://first.example/,https://mdm.example:1355/",
            "1355"
        ));
    }

    #[test]
    fn decimal_code_tokens_ignore_ports_on_registered_names_with_sub_delimiters() {
        assert!(!contains_code_token(
            "https://mdm!edge.example:1355/",
            "1355"
        ));
    }

    #[test]
    fn nearest_url_defines_its_own_parenthetical_boundary() {
        assert!(!contains_code_token(
            "(https://first.example/),https://mdm(edge).example:1355/",
            "1355"
        ));
        assert!(!contains_code_token(
            "(https://mdm(edge).example:1355/)",
            "1355"
        ));
    }

    #[test]
    fn labelled_urls_do_not_hide_following_decimal_errors() {
        assert!(contains_code_token(
            "(url=https://mdm.example),error:1355",
            "1355"
        ));
        assert!(!contains_code_token(
            "(endpoint_name=https://mdm(edge).example:1355/)",
            "1355"
        ));
    }

    #[test]
    fn prose_wrapped_urls_do_not_hide_following_decimal_errors() {
        assert!(contains_code_token(
            "(see https://mdm.example)error:1355",
            "1355"
        ));
    }

    #[test]
    fn ports_keep_their_host_parentheses() {
        assert!(!contains_code_token(
            "(see https://mdm(edge).example:1355/)",
            "1355"
        ));
        assert!(!contains_code_token(
            "https://mdm)edge.example:1355/",
            "1355"
        ));
        assert!(!contains_code_token(
            "(https://first.example/),https://mdm)edge.example:1355/",
            "1355"
        ));
    }

    #[test]
    fn test_lookup_hex_prefix() {
        let result = lookup_error_code("0x80070005");
        assert!(result.found);
        assert!(result.description.contains("Access is denied"));
    }

    #[test]
    fn test_lookup_hex_no_prefix() {
        let result = lookup_error_code("80070005");
        assert!(result.found);
        assert!(result.description.contains("Access is denied"));
    }

    #[test]
    fn test_lookup_negative_decimal() {
        // 0x80070005 = -2147024891 as signed i32
        let result = lookup_error_code("-2147024891");
        assert!(result.found);
        assert!(result.description.contains("Access is denied"));
    }

    #[test]
    fn test_lookup_success_code() {
        let result = lookup_error_code("0x00000000");
        assert!(result.found);
        assert!(result.description.contains("S_OK"));
    }

    #[test]
    fn test_lookup_unknown() {
        let result = lookup_error_code("0xDEADBEEF");
        assert!(!result.found);
        assert_eq!(result.code_hex, "0xDEADBEEF");
    }

    #[test]
    fn test_error_codes_have_categories() {
        use super::super::codes::{ErrorCategory, ERROR_CODES};
        let intune_count = ERROR_CODES
            .iter()
            .filter(|ec| matches!(ec.category, ErrorCategory::Intune))
            .count();
        assert!(intune_count > 0, "Should have Intune-categorized codes");
    }

    #[test]
    fn test_no_duplicate_error_codes() {
        use super::super::codes::ERROR_CODES;
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for ec in ERROR_CODES.iter() {
            assert!(
                seen.insert(ec.code),
                "Duplicate error code: 0x{:08X}",
                ec.code
            );
        }
    }

    #[test]
    fn test_lookup_includes_category() {
        let result = lookup_error_code("0x87D13B64");
        assert!(result.found);
        assert_eq!(result.category, "Intune");
    }

    /// Codes published with `Error source: Configuration Manager` in
    /// "Application installation common error codes reference":
    /// https://learn.microsoft.com/en-us/intune/configmgr/tenant-attach/app-install-error-reference#configuration-manager-errors
    const CONFIGURATION_MANAGER_SOURCE_CODES: &[(&str, &str)] = &[
        ("0x87D00202", "Configuration Manager - Service is shutting down"),
        ("0x87D00207", "Configuration Manager - Parsing error"),
        ("0x87D00213", "Configuration Manager - Timeout occurred"),
        ("0x87D00215", "Configuration Manager - Item not found"),
        (
            "0x87D00235",
            "Configuration Manager - Syntax error occurred while parsing",
        ),
        (
            "0x87D00244",
            "Configuration Manager - The object or subsystem has not been initialized",
        ),
        (
            "0x87D0027C",
            "Configuration Manager - CI documents download timed out",
        ),
        (
            "0x87D00289",
            "Configuration Manager - Failed to decompress CI documents",
        ),
        ("0x87D00314", "Configuration Manager - CI Version Info timed out"),
        (
            "0x87D00321",
            "Configuration Manager - The script execution has timed out",
        ),
        (
            "0x87D00324",
            "Configuration Manager - The application was not detected after installation completed",
        ),
        (
            "0x87D00325",
            "Configuration Manager - Application was still detected after uninstall completed",
        ),
        ("0x87D00327", "Configuration Manager - Script is not signed"),
        (
            "0x87D00329",
            "Configuration Manager - Application requirement evaluation or detection failed",
        ),
        ("0x87D00607", "Configuration Manager - Content not found"),
        (
            "0x87D00667",
            "Configuration Manager - No current or future service window exists to install software updates",
        ),
        (
            "0x87D01106",
            "Configuration Manager - Failed to verify the executable file is valid or to construct the associated command line",
        ),
        (
            "0x87D01107",
            "Configuration Manager - Failed to access all the provided program locations. This program may retry if the maximum retry count has not been reached",
        ),
        (
            "0x87D01201",
            "Configuration Manager - The content download cannot be performed because there is not enough available space in cache or the disk is full",
        ),
        (
            "0x87D01202",
            "Configuration Manager - The content download cannot be performed because the total size of the client cache is smaller than the size of the requested content",
        ),
        (
            "0x87D01281",
            "Configuration Manager - A supported App-V client is not installed",
        ),
        (
            "0x87D0128F",
            "Configuration Manager - The App-V sftmime command returned failure",
        ),
        (
            "0x87D01290",
            "Configuration Manager - An error occurred when querying the App-V WMI provider",
        ),
        ("0x87D103E8", "Configuration Manager - Error Unknown"),
        (
            "0x87D1076C",
            "Configuration Manager - Application was successfully installed",
        ),
    ];

    #[test]
    fn test_configuration_manager_source_codes_resolve() {
        for (hex, description) in CONFIGURATION_MANAGER_SOURCE_CODES {
            let result = lookup_error_code(hex);
            assert!(result.found, "{hex} must resolve");
            assert_eq!(
                result.description, *description,
                "{hex} must carry its published Configuration Manager message"
            );
            assert_eq!(
                result.category, "ConfigMgr",
                "{hex} must be attributed to the Configuration Manager source"
            );
        }
    }

    #[test]
    fn test_unlisted_configuration_manager_code_fails_closed() {
        // 0x87D01282 sits inside the published range but is not a published code.
        let result = lookup_error_code("0x87D01282");
        assert!(!result.found);
        assert_eq!(result.code_hex, "0x87D01282");
        assert_eq!(result.description, "Unknown error code");
        assert!(detect_error_code_spans("Error 0x87D01282 during install").is_empty());
    }

    #[test]
    fn test_detect_configuration_manager_source_code_span() {
        // The reported log shape: a 0x87D… code attributed to the Configuration Manager source.
        let message =
            "App install failed, error 0x87D00607 (Source: Microsoft Configuration Manager)";
        let spans = detect_error_code_spans(message);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].code_hex, "0x87D00607");
        assert_eq!(
            spans[0].description,
            "Configuration Manager - Content not found"
        );
        assert_eq!(spans[0].category, "ConfigMgr");
        assert_eq!(
            js_slice(message, spans[0].start, spans[0].end),
            "0x87D00607"
        );
    }

    /// Codes published in the "Intune app installation error reference"
    /// (Android, iOS/iPadOS, and other installation errors):
    /// https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes
    const INTUNE_SOURCE_CODES: &[(&str, &str)] = &[
        (
            "0x87D1041C",
            "Intune - The application was not detected after installation completed successfully.",
        ),
        ("0x87D11388", "Intune - iOS/iPadOS device is currently busy."),
        ("0x87D1279D", "Intune - Unknown error."),
        (
            "0x87D12906",
            "Intune - Apple MDM Agent error: App installation command failed with no error reason specified. Retry app installation.",
        ),
        (
            "0x87D1313C",
            "Intune - Network connection on the client was lost or interrupted. Later attempts should succeed in a better network environment.",
        ),
        (
            "0x87D1313D",
            "Intune - Could not retrieve license for the app with iTunes Store ID",
        ),
        (
            "0x87D13B60",
            "Intune - The app is scheduled for installation, but needs a redemption code to complete the transaction.",
        ),
        (
            "0x87D13B62",
            "Intune - The user rejected the offer to install the app.",
        ),
        (
            "0x87D13B63",
            "Intune - The user rejected the offer to update the app.",
        ),
        ("0x87D13B64", "Intune - The app installation has failed."),
        (
            "0x87D13B66",
            "Intune - The app is managed, but has expired or been removed by the user.",
        ),
        (
            "0x87D13B68",
            "Intune - User declined app management",
        ),
        (
            "0x87D13B69",
            "Intune - Device VPP licensing is only applicable for iOS/iPadOS 9.0+ devices.",
        ),
        (
            "0x87D13B6E",
            "Intune - App Install Failure 12024: Unknown cause.",
        ),
        ("0x87D13B6F", "Intune - Your connection to Intune timed out."),
        ("0x87D13B70", "Intune - You lost connection to the Internet."),
        ("0x87D13B72", "Intune - You lost connection to the Internet."),
        ("0x87D13B73", "Intune - You lost connection to the Internet."),
        ("0x87D13B77", "Intune - The secure connection failed."),
        ("0x87D13B7D", "Intune - Unknown error."),
        (
            "0x87D13B7E",
            "Intune - License Assignment failed with Apple error 'No VPP licenses remaining'",
        ),
        (
            "0x87D13B7F",
            "Intune - Needed app configuration policy not present, ensure policy is targeted to same groups.",
        ),
        ("0x87D13B80", "Intune - CannotConnectToITunesStoreError"),
        ("0x87D13B8F", "Intune - The application is installed on the device but is unmanaged."),
        ("0x87D13B93", "Intune - Can only install VPP apps on Shared iPad."),
        (
            "0x87D13B94",
            "Intune - Can't install apps when App Store is disabled.",
        ),
        ("0x87D13B95", "Intune - Can't find VPP license for app."),
        (
            "0x87D13B96",
            "Intune - Can't install system apps with your MDM provider.",
        ),
        (
            "0x87D13B97",
            "Intune - Can't install apps when device is in Lost Mode.",
        ),
        (
            "0x87D13B98",
            "Intune - Can't install apps when device is in kiosk mode.",
        ),
        ("0x87D13B99", "Intune - User must sign in to the App Store."),
        ("0x87D13B9A", "Intune - Unknown problem. Please try again."),
        (
            "0x87D13B9B",
            "Intune - The app installation failed. Intune will try again the next time the device syncs.",
        ),
        (
            "0x87D13B9C",
            "Intune - Can't install 32-bit apps on this device.",
        ),
        (
            "0x87D13B9D",
            "Intune - The latest version of the app failed to update from an earlier version.",
        ),
        (
            "0x87D13B9E",
            "Intune - Can't enforce app uninstall setting. Retry installing the app.",
        ),
        ("0x87D13B9F", "Intune - The VPP App has an update available"),
        (
            "0x87D13BA9",
            "Intune - The app installation has failed. (ErrorUserEnrollmentUnsupported)",
        ),
    ];

    #[test]
    fn test_intune_source_codes_resolve() {
        for (hex, description) in INTUNE_SOURCE_CODES {
            let result = lookup_error_code(hex);
            assert!(result.found, "{hex} must resolve");
            assert_eq!(
                result.description, *description,
                "{hex} must carry its published Intune message"
            );
            assert_eq!(
                result.category, "Intune",
                "{hex} must be attributed to the Intune source"
            );
        }
    }

    #[test]
    fn test_search_exact_hex() {
        let results = search_error_codes("0x80070005");
        assert_eq!(results.len(), 1);
        assert!(results[0].found);
        assert!(results[0].description.contains("Access is denied"));
        assert_eq!(results[0].category, "Windows");
    }

    #[test]
    fn test_search_by_description() {
        let results = search_error_codes("Access is denied");
        assert!(!results.is_empty());
        assert!(results
            .iter()
            .any(|r| r.description.contains("Access is denied")));
    }

    #[test]
    fn test_search_empty_query() {
        let results = search_error_codes("");
        assert!(results.is_empty());
    }

    #[test]
    fn test_search_no_match() {
        let results = search_error_codes("xyznonexistentxyz");
        assert!(results.is_empty());
    }

    #[test]
    fn test_search_max_results() {
        let results = search_error_codes("error");
        assert!(results.len() <= 50, "Should cap at 50 results");
    }

    #[test]
    fn test_detect_error_code_spans() {
        let spans = detect_error_code_spans("Failed with error 0x80070005 during install");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].start, 18);
        assert_eq!(spans[0].end, 28);
        assert_eq!(spans[0].code_hex, "0x80070005");
        assert!(spans[0].description.contains("Access is denied"));
        assert_eq!(spans[0].category, "Windows");
    }

    #[test]
    fn test_detect_multiple_error_code_spans() {
        let spans = detect_error_code_spans("Error 0x80070005 and then 0x80070002");
        assert_eq!(spans.len(), 2);
    }

    #[test]
    fn test_detect_no_error_code_spans() {
        let spans = detect_error_code_spans("Everything is fine, no errors here");
        assert!(spans.is_empty());
    }

    #[test]
    fn test_detect_unrecognized_code_ignored() {
        let spans = detect_error_code_spans("Code 0xDEADBEEF is not in our database");
        assert!(spans.is_empty());
    }

    // --- HRESULT decomposition tests ---

    #[test]
    fn test_lookup_win32_code_finds_hresult_entry() {
        // Win32 code 5 should resolve via HRESULT form 0x80070005
        let result = lookup_error_code("5");
        assert!(result.found);
        assert!(result.description.contains("Access is denied"));
        // Should show the canonical HRESULT form, not 0x00000005
        assert_eq!(result.code_hex, "0x80070005");
    }

    #[test]
    fn test_lookup_hresult_facility_win32_direct() {
        // 0x80070005 should resolve directly
        let result = lookup_error_code("0x80070005");
        assert!(result.found);
        assert!(result.description.contains("Access is denied"));
    }

    #[test]
    fn test_search_win32_code_finds_hresult_entry() {
        // Searching for "5" as a code should find 0x80070005
        let results = search_error_codes("5");
        assert_eq!(results.len(), 1);
        assert!(results[0].found);
        assert!(results[0].description.contains("Access is denied"));
    }

    #[test]
    fn test_find_error_code_direct_hit() {
        let ec = find_error_code(0x80070005);
        assert!(ec.is_some());
        assert!(ec.unwrap().description.contains("Access is denied"));
    }

    #[test]
    fn test_find_error_code_win32_to_hresult() {
        // Small Win32 code 2 should map to 0x80070002
        let ec = find_error_code(2);
        assert!(ec.is_some());
        assert!(ec.unwrap().description.contains("file"));
    }

    #[test]
    fn test_find_error_code_no_match() {
        let ec = find_error_code(0xDEADBEEF);
        assert!(ec.is_none());
    }

    #[test]
    fn test_expanded_database_size() {
        use super::super::codes::ERROR_CODES;
        assert!(
            ERROR_CODES.len() >= 400,
            "Expected at least 400 error codes, got {}",
            ERROR_CODES.len()
        );
    }

    /// Helper: simulate JS String.slice(start, end) using UTF-16 code unit offsets.
    fn js_slice(s: &str, start: usize, end: usize) -> String {
        let utf16: Vec<u16> = s.encode_utf16().collect();
        String::from_utf16(&utf16[start..end]).unwrap()
    }

    #[test]
    fn test_detect_spans_with_non_ascii_prefix() {
        // "Ñoño" has multi-byte UTF-8 chars, so byte offsets diverge from char offsets
        let msg = "Ñoño error: 0x80070005 failed";
        let spans = detect_error_code_spans(msg);
        assert_eq!(spans.len(), 1);
        // Verify UTF-16 offsets work correctly with JS String.slice() semantics
        assert_eq!(js_slice(msg, spans[0].start, spans[0].end), "0x80070005");
    }

    #[test]
    fn test_detect_spans_with_emoji_prefix() {
        // Emoji like 🔥 are non-BMP: 4 bytes in UTF-8, 2 code units in UTF-16,
        // but only 1 Rust char. This test ensures we count UTF-16 code units,
        // not Unicode scalar values.
        let msg = "🔥🔥 error 0x80070005 done";
        let spans = detect_error_code_spans(msg);
        assert_eq!(spans.len(), 1);
        // 🔥 = 2 UTF-16 code units each, so prefix "🔥🔥 error " = 4 + 7 = 11 UTF-16 units
        assert_eq!(spans[0].start, 11);
        assert_eq!(spans[0].end, 21);
        assert_eq!(js_slice(msg, spans[0].start, spans[0].end), "0x80070005");
    }
    #[test]
    fn mentions_report_a_known_code_with_its_meaning() {
        let mentions = detect_error_code_mentions("Failed with 0x80070005 while copying");

        assert_eq!(mentions.len(), 1);
        assert!(mentions[0].known);
        assert_eq!(mentions[0].code_hex, "0x80070005");
        assert!(!mentions[0].description.is_empty());
        assert!(mentions[0].outcome.is_some());
    }

    #[test]
    fn mentions_preserve_literal_win32_code_when_borrowing_hresult_meaning() {
        // Transform the known-code exemplar above to its Win32 form.
        let message = "Failed with 0x00000005 while copying";
        let mentions = detect_error_code_mentions(message);

        assert_eq!(mentions.len(), 1);
        let mention = &mentions[0];
        assert_eq!(mention.code_hex, "0x00000005");
        assert_eq!(mention.code_decimal, "5");
        assert_eq!(js_slice(message, mention.start, mention.end), "0x00000005");
        assert!(mention.known);
        assert!(mention.description.contains("Access is denied"));
        assert_eq!(mention.category, "Windows");
        assert_eq!(mention.outcome, Some(ErrorCodeOutcome::Failure));
    }

    #[test]
    fn mentions_keep_win32_and_hresult_forms_distinct() {
        // Transform the existing multiple-code span exemplar to equivalent forms.
        let message = "Error 0x00000005 and then 0x80070005";
        let mentions = detect_error_code_mentions(message);

        assert_eq!(mentions.len(), 2);
        for (mention, (hex, decimal)) in mentions
            .iter()
            .zip([("0x00000005", "5"), ("0x80070005", "-2147024891")])
        {
            assert_eq!(mention.code_hex, hex);
            assert_eq!(mention.code_decimal, decimal);
            assert_eq!(js_slice(message, mention.start, mention.end), hex);
            assert!(mention.known);
            assert!(mention.description.contains("Access is denied"));
            assert_eq!(mention.outcome, Some(ErrorCodeOutcome::Failure));
        }
    }

    #[test]
    fn legacy_lookup_and_spans_keep_canonical_hresult_values() {
        let lookup = lookup_error_code("0x00000005");
        assert!(lookup.found);
        assert_eq!(lookup.code_hex, "0x80070005");
        assert_eq!(lookup.code_decimal, "-2147024891");

        let spans = detect_error_code_spans("Failed with 0x00000005 while copying");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].code_hex, "0x80070005");
        assert_eq!(spans[0].code_decimal, "-2147024891");
    }

    #[test]
    fn mentions_report_an_unknown_code_as_unknown_rather_than_dropping_it() {
        // A code the database does not hold is still evidence: the operator needs
        // to tell "no code here" from "a code we cannot explain".
        let mentions = detect_error_code_mentions("Failed with 0xDEADBEEF while copying");

        assert_eq!(mentions.len(), 1);
        assert!(!mentions[0].known);
        assert_eq!(mentions[0].code_hex, "0xDEADBEEF");
        assert!(mentions[0].description.is_empty());
        // The classifier only speaks for codes it knows.
        assert!(mentions[0].outcome.is_none());
        // And the known-only detection still drops it.
        assert!(detect_error_code_spans("Failed with 0xDEADBEEF").is_empty());
    }

    #[test]
    fn mentions_keep_utf16_offsets_across_unicode_gaps_and_skipped_tokens() {
        // Combine the existing emoji, known-code and unknown-code exemplars.
        let message = "🔥 error 0x00000005 Ñoño 0xDEADBEEF longer 0x800700050 🔥 0x80070005";
        let mentions = detect_error_code_mentions(message);

        assert_eq!(mentions.len(), 3);
        for (mention, (start, end, hex)) in mentions.iter().zip([
            (9, 19, "0x00000005"),
            (25, 35, "0xDEADBEEF"),
            (58, 68, "0x80070005"),
        ]) {
            assert_eq!((mention.start, mention.end), (start, end));
            assert_eq!(mention.code_hex, hex);
            assert_eq!(js_slice(message, mention.start, mention.end), hex);
        }
    }

    #[test]
    fn mentions_preserve_every_repeated_unknown_code_and_its_offsets() {
        // A bounded repetition of the existing unknown-code exemplar.
        let message = "0xDEADBEEF ".repeat(4096);
        let mentions = detect_error_code_mentions(&message);

        assert_eq!(mentions.len(), 4096);
        assert_eq!((mentions[0].start, mentions[0].end), (0, 10));
        let last = mentions.last().unwrap();
        assert_eq!((last.start, last.end), (45045, 45055));
        assert!(mentions.iter().all(|mention| {
            mention.code_hex == "0xDEADBEEF" && !mention.known && mention.outcome.is_none()
        }));
    }

    #[test]
    fn mentions_report_nothing_for_text_without_a_code() {
        let mentions = detect_error_code_mentions("Copied 42 files in 7 seconds");

        assert!(mentions.is_empty(), "a bare decimal is not a code");
    }
}
