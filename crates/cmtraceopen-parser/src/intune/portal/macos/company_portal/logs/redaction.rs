//! Deterministic redaction for Company Portal macOS log exports.
//!
//! Company Portal advanced logging adds certificate and network-response detail,
//! so redaction is on by default and covers identity/UPN/email, tenant and
//! device ids, serials, tokens and secrets, URLs (including every query value),
//! certificate subjects and thumbprints, user paths, and network addresses
//! (IPv4, IPv6, and MAC).
//!
//! Placeholders are stable and correlation-preserving: the same original value
//! always maps to the same token within an export, and a given input always
//! produces byte-identical output. Original values are never carried into the
//! export, not even in the placeholder index.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;

use super::models::*;

fn certificate_subject_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)\bCN=[^\r\n]+").expect("certificate subject pattern must compile")
    })
}

fn labeled_secret_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)\b(?:access[_-]?token|refresh[_-]?token|id[_-]?token|bearer[_-]?token|",
            r"auth[_-]?token|token|password|passwd|pwd|client[_-]?secret|secret|api[_-]?key)\s*[:=]\s*",
            r#"("(?:\\[^\r\n]|[^"\r\n\\])*"|'(?:\\[^\r\n]|[^'\r\n\\])*'|["']?[^\s"',;]+)"#,
        ))
        .expect("labeled secret pattern must compile")
    })
}

fn thumbprint_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)\b(?:thumbprint|fingerprint)\s*[:=]\s*([0-9A-Fa-f:]{16,})")
            .expect("thumbprint pattern must compile")
    })
}

fn serial_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:serial(?:[_-]?number)?|device[_-]?serial)\s*[:=]\s*([A-Za-z0-9-]{4,})",
        )
        .expect("serial pattern must compile")
    })
}

fn url_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r#"(?i)\bhttps?://(?:'*(?:[^\s<>"'=]|=(?:"(?:\\[^\r\n]|[^"\r\n\\])*"|'(?:\\[^\r\n]|[^'\r\n\\])*')?))+"#,
        )
        .expect("url pattern must compile")
    })
}

/// Unicode-aware so a non-ASCII identity is redacted too.
///
/// An ASCII-only class does not merely truncate a non-ASCII address, it misses
/// it entirely: in `elodie` with an accented first letter there is no word
/// boundary between the accented character and the next, so the leading `\b`
/// never anchors and the whole address exports verbatim. `\w` is Unicode-aware
/// in this regex engine, which closes that hole.
fn email_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)[\w.%+\-]+@[\w.\-]+\.\w{2,}").expect("email pattern must compile")
    })
}

fn guid_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\b")
            .expect("guid pattern must compile")
    })
}

/// Dotted-quad IPv4, each octet bounded to 0-255 so version strings such as
/// `5.2504.0` cannot match.
fn ipv4_address_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\b",
        )
        .expect("ipv4 address pattern must compile")
    })
}

/// Six colon- or dash-separated hex pairs. Runs before the IPv6 matcher, which
/// requires either eight groups or a `::` run and so cannot claim a MAC.
fn mac_address_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
            .expect("mac address pattern must compile")
    })
}

/// Fully-expanded eight-group IPv6 or any `::`-compressed form.
///
/// Deliberately unanchored: [`Redactor::replace_ipv6_addresses`] checks both
/// Unicode-aware token boundaries without consuming either delimiter.
fn ipv6_address_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(
            r"(?i)(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:)+:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?|::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*)?)",
        )
        .expect("ipv6 address pattern must compile")
    })
}

fn user_path_re() -> &'static Regex {
    static CELL: OnceLock<Regex> = OnceLock::new();
    CELL.get_or_init(|| {
        Regex::new(r"(?i)/Users/(?P<path>[^/\s]+(?:/[^\s]*)?)")
            .expect("user path pattern must compile")
    })
}

/// Split only a direct home path or a home on a named mounted volume.
fn source_home(value: &str) -> Option<(&str, &str)> {
    static CELL: OnceLock<Regex> = OnceLock::new();
    let home = CELL
        .get_or_init(|| {
            Regex::new(r"(?i)^(?:/Volumes/[^/\r\n]+)?(/Users/)")
                .expect("source home pattern must compile")
        })
        .captures(value)?
        .get(1)?;
    Some((&value[..home.start()], &value[home.end()..]))
}

/// The file and artifact can supply distinct paths, including overlapping spans.
fn source_spans(text: &str, sources: &BTreeSet<String>) -> Vec<std::ops::Range<usize>> {
    let mut spans = Vec::new();
    for source in sources.iter().filter(|source| source.len() <= text.len()) {
        spans.extend(
            text.match_indices(source.as_str())
                .map(|(start, matched)| start..start + matched.len()),
        );
    }
    if sources.len() > 1 {
        spans.sort_unstable_by_key(|span| span.start);
        spans.dedup_by(|next, previous| {
            if next.start >= previous.end {
                return false;
            }
            previous.end = previous.end.max(next.end);
            true
        });
    }
    spans
}

/// Issues stable placeholder tokens and tracks how often each was used.
#[derive(Debug, Default)]
struct Redactor {
    known_sources: BTreeSet<String>,
    whole_paths: BTreeSet<String>,
    tokens: BTreeMap<(&'static str, String), String>,
    counters: BTreeMap<&'static str, u32>,
    placeholders: BTreeMap<(PortalRedactionKind, String), PortalPlaceholder>,
}

impl Redactor {
    fn token_for(&mut self, kind: PortalRedactionKind, original: &str) -> String {
        let key = (kind.tag(), original.to_string());
        let token = match self.tokens.get(&key) {
            Some(token) => token.clone(),
            None => {
                let counter = self.counters.entry(kind.tag()).or_insert(0);
                *counter += 1;
                let token = format!("[redacted:{}:{:03}]", kind.tag(), counter);
                self.tokens.insert(key, token.clone());
                token
            }
        };

        self.placeholders
            .entry((kind, token.clone()))
            .or_insert(PortalPlaceholder {
                token: token.clone(),
                kind,
                occurrences: 0,
            })
            .occurrences += 1;

        token
    }

    // Preserve byte offsets while hiding delimiters inside exact known home paths.
    fn overlap_scan(
        text: &str,
        sources: &[std::ops::Range<usize>],
        kind: PortalRedactionKind,
    ) -> Option<String> {
        let mut scan = None;
        for span in sources {
            let start = span.start;
            let end = span.end;
            let bytes = scan.get_or_insert_with(|| text.as_bytes().to_vec());
            // A comma separates independent values only when no URL tail follows the path.
            let tail = &text[end..];
            if kind == PortalRedactionKind::Url
                && text[..start].ends_with(',')
                && (tail.is_empty()
                    || tail.starts_with(char::is_whitespace)
                    || tail.starts_with(['<', '>', '"', '\'']))
            {
                bytes[start - 1] = b' ';
            }
            bytes[start..end].fill(b'/');
        }
        scan.map(|bytes| String::from_utf8(bytes).expect("whole UTF-8 spans replaced with ASCII"))
    }

    /// Resolve overlapping credentials and URLs before either can hide the other's bounds.
    fn replace_secrets_and_urls(&mut self, text: &str) -> String {
        let sources = source_spans(text, &self.known_sources);
        let mut secret_scan = Self::overlap_scan(text, &sources, PortalRedactionKind::Token);
        let url_scan = Self::overlap_scan(text, &sources, PortalRedactionKind::Url);
        let url_text = url_scan.as_deref().unwrap_or(text);
        let mut bounded_urls = None;
        // An empty URL assignment cannot take its value from the next diagnostic field.
        for url in url_re().find_iter(url_text) {
            if url.as_str().ends_with(['=', ':'])
                && text[url.end()..].starts_with(char::is_whitespace)
            {
                secret_scan
                    .get_or_insert_with(|| text.to_owned())
                    .replace_range(url.end() - 1..url.end(), "/");
            }
            if !url_text[..url.start()].ends_with('\'') || url_text[url.end()..].starts_with('\'') {
                continue;
            }
            let Some((body, after)) = url.as_str().rsplit_once('\'') else {
                continue;
            };
            let quote = url.start() + body.len();
            // A quoted query value consumes its own closing quote. A wrapper stays outside.
            if after.starts_with([',', ';'])
                && url_re()
                    .find_at(&url_text[..=quote], url.start())
                    .is_some_and(|inner| inner.end() == quote)
            {
                bounded_urls
                    .get_or_insert_with(|| url_text.to_owned())
                    .replace_range(quote..quote + 1, " ");
            }
        }
        let mut secrets = labeled_secret_re()
            .captures_iter(secret_scan.as_deref().unwrap_or(text))
            .filter_map(|caps| caps.get(1))
            .map(|value| (value, PortalRedactionKind::Token))
            .peekable();
        let mut urls = url_re()
            .find_iter(bounded_urls.as_deref().unwrap_or(url_text))
            .map(|value| (value, PortalRedactionKind::Url))
            .peekable();

        // Both iterators are ordered. The outer value owns the token, with secrets first on ties.
        let mut matches = std::iter::from_fn(|| match (secrets.peek(), urls.peek()) {
            (Some((secret, _)), Some((url, _))) if url.start() < secret.start() => urls.next(),
            (Some(_), _) => secrets.next(),
            _ => urls.next(),
        })
        .peekable();
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        while let Some((first, kind)) = matches.next() {
            let mut end = first.end();
            while let Some((next, _)) = matches.next_if(|(next, _)| next.start() < end) {
                end = end.max(next.end());
            }
            out.push_str(&text[last..first.start()]);
            out.push_str(&self.token_for(kind, &text[first.start()..end]));
            last = end;
        }
        out.push_str(&text[last..]);
        out
    }

    /// Replace capture group `group` of every match with a placeholder token.
    fn replace_group(
        &mut self,
        text: &str,
        pattern: &Regex,
        kind: PortalRedactionKind,
        group: usize,
    ) -> String {
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for caps in pattern.captures_iter(text) {
            let Some(target) = caps.get(group) else {
                continue;
            };
            let token = self.token_for(kind, &text[target.range()]);
            out.push_str(&text[last..target.start()]);
            out.push_str(&token);
            last = target.end();
        }
        out.push_str(&text[last..]);
        out
    }

    fn append_user_path(&mut self, out: &mut String, path: &str) {
        let (user, rest) = path.split_at(path.find('/').unwrap_or(path.len()));
        out.push_str("/Users/");
        out.push_str(&self.token_for(PortalRedactionKind::UserName, user));
        if !rest.is_empty() {
            out.push('/');
            out.push_str(&self.token_for(PortalRedactionKind::Path, rest));
        }
    }

    fn append_source_path(&mut self, out: &mut String, value: &str) {
        if let Some((mount, path)) = source_home(value) {
            if !mount.is_empty() {
                out.push_str("/Volumes/");
                out.push_str(&self.token_for(PortalRedactionKind::Path, mount));
            }
            self.append_user_path(out, path);
        } else {
            // An earlier rule can consume the home root inside a volume name.
            out.push_str(&self.token_for(PortalRedactionKind::Path, value));
        }
    }

    fn redact_source(&mut self, value: &str) -> String {
        if source_home(value).is_none() {
            return self.redact(value);
        }
        let value = self.redact_before_paths(value, true);
        let mut out = String::new();
        self.append_source_path(&mut out, &value);
        self.whole_paths.insert(value);
        out
    }

    fn replace_user_paths(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        let mut spans = source_spans(text, &self.whole_paths).into_iter().peekable();
        while let Some(mut span) = spans.next() {
            // A known path can be the prefix of a longer filename or a child path.
            let limit = spans.peek().map_or(text.len(), |next| next.start);
            let tail = &text[span.end..limit];
            // Bracketed filename segments can also contain earlier redaction tokens.
            let mut depth = 0usize;
            let end = tail
                .find(|ch: char| {
                    match ch {
                        '(' | '[' | '{' => depth += 1,
                        ')' | ']' | '}' if depth == 0 => return true,
                        ')' | ']' | '}' => depth -= 1,
                        _ => {}
                    }
                    ch.is_whitespace() || (depth == 0 && ",;|<>\"".contains(ch))
                })
                .unwrap_or(tail.len());
            span.end += tail[..end]
                .trim_end_matches(['.', ':', '!', '?', '\''])
                .len();
            let before = &text[last..span.start];
            let free_text = before.trim_end_matches(',');
            self.append_free_text_paths(&mut out, free_text);
            out.push_str(&before[free_text.len()..]);
            last = span.end;
            self.append_source_path(&mut out, &text[span]);
        }
        self.append_free_text_paths(&mut out, &text[last..]);
        out
    }

    fn append_free_text_paths(&mut self, out: &mut String, text: &str) {
        let mut last = 0usize;
        for caps in user_path_re().captures_iter(text) {
            let whole = caps.get(0).expect("group 0 always matches");
            let path = caps.name("path").expect("user path capture is required");
            out.push_str(&text[last..whole.start()]);
            self.append_user_path(out, path.as_str());
            last = whole.end();
        }
        out.push_str(&text[last..]);
    }

    fn replace_ipv6_addresses(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;

        for target in ipv6_address_re().find_iter(text) {
            out.push_str(&text[last..target.start()]);
            let before = text[..target.start()].chars().next_back();
            let after = text[target.end()..].chars().next();
            if before.is_some_and(binds_to_identifier) || after.is_some_and(binds_to_identifier) {
                out.push_str(target.as_str());
            } else {
                out.push_str(&self.token_for(PortalRedactionKind::Ip, target.as_str()));
            }
            last = target.end();
        }

        out.push_str(&text[last..]);
        out
    }

    /// Apply every redaction rule, in a fixed order.
    fn redact(&mut self, text: &str) -> String {
        let text = self.redact_before_paths(text, false);
        self.replace_user_paths(&text)
    }

    /// Apply the rules shared by source paths and free text before path matching.
    ///
    /// Certificate subjects go first and are deliberately over-broad (`CN=` to
    /// end of line) so no RDN component survives. URLs are redacted whole, which
    /// removes every query value with them.
    ///
    /// Network addresses run after URLs so a host embedded in a URL is already
    /// gone, and in IPv4 then MAC then IPv6 order so an IPv4-mapped IPv6 address
    /// cannot leak its dotted tail and a MAC cannot be mistaken for an IPv6 run.
    fn redact_before_paths(&mut self, text: &str, remember_source: bool) -> String {
        let text = self.replace_group(
            text,
            certificate_subject_re(),
            PortalRedactionKind::Certificate,
            0,
        );
        if remember_source {
            self.known_sources.insert(text.clone());
        }
        let text = self.replace_secrets_and_urls(&text);
        let text = self.replace_group(&text, thumbprint_re(), PortalRedactionKind::Certificate, 1);
        let text = self.replace_group(&text, serial_re(), PortalRedactionKind::Serial, 1);
        let text = self.replace_group(&text, email_re(), PortalRedactionKind::Email, 0);
        let text = self.replace_group(&text, guid_re(), PortalRedactionKind::Guid, 0);
        let text = self.replace_group(&text, ipv4_address_re(), PortalRedactionKind::Ip, 0);
        let text = self.replace_group(&text, mac_address_re(), PortalRedactionKind::Mac, 0);
        self.replace_ipv6_addresses(&text)
    }

    fn into_placeholders(self) -> Vec<PortalPlaceholder> {
        self.placeholders.into_values().collect()
    }
}

fn binds_to_identifier(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Build the deterministic, redacted export projection of a parse.
///
/// Two runs over equal input produce byte-identical JSON: tokens are issued in a
/// fixed traversal order and the placeholder index is ordered by kind then
/// token.
pub fn redacted_export_projection(parse: &PortalLogParse) -> PortalRedactedExport {
    let mut redactor = Redactor::default();

    let file_path = redactor.redact_source(&parse.file_path);
    let source_artifact_id = redactor.redact_source(&parse.source_artifact_id);

    let records = parse
        .records
        .iter()
        .map(|record| PortalRedactedRecord {
            record_index: record.record_index,
            line_number: record.line_number,
            line_span: record.line_span,
            state: record.state,
            timestamp: record.timestamp.clone(),
            severity_letter: record.severity_letter.clone(),
            severity: record.severity,
            process: record
                .process
                .as_deref()
                .map(|value| redactor.redact(value)),
            component: record
                .component
                .as_deref()
                .map(|value| redactor.redact(value)),
            thread_id: record.thread_id,
            activity_id: record
                .activity_id
                .as_ref()
                .map(|activity| redactor.redact(&activity.value)),
            category: record.category,
            message: redactor.redact(&record.message.value),
            raw_text: redactor.redact(&record.raw_text.value),
            evidence_id: record.evidence_ref.evidence_id.clone(),
        })
        .collect();

    PortalRedactedExport {
        schema_version: parse.schema_version,
        source_artifact_id,
        file_path,
        encoding: parse.encoding,
        rotation: PortalRotationMember {
            file_name: if parse.rotation.rotation_index.is_some() {
                parse.rotation.file_name.clone()
            } else {
                parse
                    .rotation
                    .file_name
                    .as_deref()
                    .map(|name| redactor.token_for(PortalRedactionKind::Path, name))
            },
            rotation_index: parse.rotation.rotation_index,
            is_current: parse.rotation.is_current,
        },
        detection: parse.detection.clone(),
        app_version: PortalAppVersion {
            raw_text: parse
                .app_version
                .raw_text
                .as_deref()
                .map(|value| redactor.redact(value)),
            support: parse.app_version.support,
            source_line: parse.app_version.source_line,
        },
        coverage: parse.coverage.clone(),
        records,
        placeholders: redactor.into_placeholders(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(text: &str) -> String {
        Redactor::default().redact(text)
    }

    #[test]
    fn redacts_identity_and_secrets() {
        let redacted =
            redact("user adele.vance@contoso.example accessToken=eyJhbGciOi.payload.sig");
        assert!(!redacted.contains("adele.vance@contoso.example"));
        assert!(!redacted.contains("eyJhbGciOi.payload.sig"));
        assert!(redacted.contains("[redacted:email:001]"));
        assert!(redacted.contains("[redacted:token:001]"));
    }

    #[test]
    fn redacts_urls_including_query_values() {
        let redacted =
            redact("GET https://manage.contoso.example/apps?tenantId=4b2f9d61-1c53-4c58-8f1a-b0d3e1b5aa77 returned 200");
        assert!(!redacted.contains("tenantId"));
        assert!(!redacted.contains("4b2f9d61"));
        assert!(redacted.ends_with(" returned 200"));
    }

    #[test]
    fn redacts_certificate_serial_and_paths() {
        let redacted = redact("subject CN=SC_Online_Issuing, OU=Devices");
        assert!(!redacted.contains("SC_Online_Issuing"));

        let redacted = redact("thumbprint=A1B2C3D4E5F60718293A4B5C6D7E8F9012345678");
        assert!(!redacted.contains("A1B2C3D4"));

        let redacted = redact("serialNumber=C02XK1TDJGH5 model MacBookPro18,3");
        assert!(!redacted.contains("C02XK1TDJGH5"));
        assert!(redacted.contains("model MacBookPro18,3"));

        let redacted = redact("/Users/adele/Library/Logs/CompanyPortal/report.zip");
        assert!(!redacted.contains("adele"));
        assert!(redacted.starts_with("/Users/[redacted:user:001]/"));
    }

    /// Removes `[redacted:...]` spans so a hextet is only ever matched against
    /// text that actually survived. Placeholder tokens carry digits of their own,
    /// and `[redacted:ip:001]` contains the `1` of `::1`.
    fn strip_placeholder_tokens(redacted: &str) -> String {
        let mut out = String::with_capacity(redacted.len());
        let mut rest = redacted;
        while let Some(start) = rest.find("[redacted:") {
            out.push_str(&rest[..start]);
            let Some(end) = rest[start..].find(']') else {
                return out;
            };
            rest = &rest[start + end + 1..];
        }
        out.push_str(rest);
        out
    }

    /// Asserts every meaningful hextet of an address is gone.
    ///
    /// `!redacted.contains(address)` alone is too weak: a partial redaction
    /// leaving `fd12:3456:[redacted:ip:001]` satisfies it while still exporting
    /// a stable network prefix, which is the identifying part.
    fn assert_no_ipv6_component_survives(address: &str, redacted: &str) {
        let remaining = strip_placeholder_tokens(redacted);
        for hextet in address.split(':').filter(|part| !part.is_empty()) {
            assert!(
                !remaining.contains(hextet),
                "hextet `{hextet}` of {address} survived: {redacted}"
            );
        }
        assert!(
            !redacted.contains(address),
            "{address} survived redaction: {redacted}"
        );
    }

    /// `\b` is a word-boundary assertion, and `:` is not a word character, so it
    /// cannot anchor an address that begins or ends with a colon. Every
    /// `::`-compressed form does one or both.
    #[test]
    fn compressed_ipv6_forms_are_fully_redacted() {
        for address in [
            "2001:db8:85a3::",
            "fd12:3456:789a::",
            "fe80::",
            "::1",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "2001:db8::8a2e:370:7334",
        ] {
            let redacted = redact(&format!("peer {address} connected"));
            assert_no_ipv6_component_survives(address, &redacted);
            assert!(
                redacted.starts_with("peer ") && redacted.ends_with(" connected"),
                "delimiters must survive: {redacted}"
            );
        }
    }

    /// Two addresses separated by a single delimiter must both be redacted. A
    /// guard that consumes the delimiter on both sides would leave the second
    /// address without a delimiter to anchor against.
    #[test]
    fn adjacent_ipv6_addresses_are_both_redacted() {
        let redacted = redact("peers fd12:3456:789a:: fd12:3456:789b:: done");
        assert_no_ipv6_component_survives("fd12:3456:789a::", &redacted);
        assert_no_ipv6_component_survives("fd12:3456:789b::", &redacted);

        let redacted = redact("::1,::2");
        assert_no_ipv6_component_survives("::1", &redacted);
        assert_no_ipv6_component_survives("::2", &redacted);
    }

    /// The IPv6 matcher must not claim things that merely contain hex and
    /// colons. Timestamps and MAC addresses are the two that appear in these
    /// logs, and neither carries a `::` run or eight groups.
    #[test]
    fn ipv6_redaction_does_not_claim_timestamps_or_macs() {
        let redacted = redact("2026-04-18 08:18:00:104 | CompanyPortal | I | 7 | Sync | ok");
        assert!(
            redacted.contains("08:18:00:104"),
            "a timestamp is not an address: {redacted}"
        );

        // A MAC is redacted, but as a MAC, so its own token kind is used.
        let redacted = redact("hw 00:11:22:33:44:55 up");
        assert!(
            redacted.contains("[redacted:mac:001]"),
            "a MAC must stay a MAC: {redacted}"
        );
        assert!(redacted.ends_with(" up"));

        // C++ scope syntax is not an address because the consumed left guard
        // rejects a preceding word character.
        let no_address = concat!("called std::", "process::exit");
        let redacted = redact(no_address);
        assert_eq!(
            redacted, no_address,
            "a path separator is not an address: {redacted}"
        );

        // An address embedded in a word is not an address, and must not be
        // half-matched into a partial redaction that hides the leak.
        let redacted = redact("token x2001:db8::y");
        assert_eq!(redacted, "token x2001:db8::y");
    }

    #[test]
    fn repeated_values_reuse_one_token() {
        let mut redactor = Redactor::default();
        let first = redactor.redact("a@b.example");
        let second = redactor.redact("a@b.example");
        assert_eq!(first, second);
        let placeholders = redactor.into_placeholders();
        assert_eq!(placeholders.len(), 1);
        assert_eq!(placeholders[0].occurrences, 2);
    }
}
