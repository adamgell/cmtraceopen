/**
 * These tests pin the Rust rules for timeline origins and diagnosis display compaction.
 * When a rule changes, revisit `timelineTextMatches`, `provenanceAgrees` and
 * `engineTimelineRecordIdentity` as appropriate. Diagnosis links use `inputRecordIndex`.
 *
 * Pinned, each as the function's source with whitespace ignored, so reformatting does not matter:
 * - timeline.rs: `MAX_TIMELINE_IDENTITY_TEXT_BYTES`, `compact_text_digest` (the two FNV lanes and
 *   their constants), `compact_timeline_text` (the suffix format, the prefix budget, the cut back
 *   to a character boundary), `normalized_provenance` (the placeholder words), which fields
 *   `compact_timeline_origin` compacts, that `origin_of` normalizes machine and component and copies
 *   the full source label, channel and provider, and that `push_event_record` compacts AFTER
 *   `origin_of`;
 * - analysis_session.rs: `MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES`, `display_text_digest` (the first
 *   lane), `compact_display_text`, which evidence fields `compact_evidence` compacts, and
 *   `sanitize_malformed_timeline_record` with the append branch that calls it for event records;
 * - commands.rs: `diagnosis_record_identity`;
 * - models.rs: `MAX_SAFE_EVENT_RECORD_ID` and the default origin kind.
 *
 * What it does not prove, as text-scan limits: it pins the text of those functions, not their
 * behavior (the Rust tests over `engine-compaction-vectors.json` pin the behavior); a rule moved into
 * a function it does not name, or a new place that compacts identity text, is not seen; a change to
 * `MAX_SAFE_EVENT_RECORD_ID` is seen but a helper that stops using it is not.
 */
import { describe, expect, it } from "vitest";
import analysisSessionSource from "../../../src-tauri/src/event_log/analysis_session.rs?raw";
import commandsSource from "../../../src-tauri/src/event_log/commands.rs?raw";
import modelsSource from "../../../src-tauri/src/event_log/models.rs?raw";
import timelineSource from "../../../src-tauri/src/event_log/timeline.rs?raw";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";
import { normalizedProvenance } from "./evtx-correlation-origin-index";
import { DISPLAY_LIMIT } from "./evtx-engine-compaction-test-fixtures";
import { ENGINE_TIMELINE_IDENTITY_TEXT_BYTES } from "./evtx-insights-data";

const squash = (text: string) => text.replace(/\s+/g, "");

/**
 * The text of the item that starts at `start` (a signature), through the brace that closes its body.
 * Braces inside string literals and line comments do not count.
 */
function itemText(source: string, start: string): string {
  const at = source.indexOf(start);
  if (at < 0) throw new Error(`the Rust source no longer has \`${start}\``);
  if (source.indexOf(start, at + 1) >= 0) throw new Error(`\`${start}\` is no longer unique`);
  let depth = 0;
  let opened = false;
  for (let index = at; index < source.length; index += 1) {
    const char = source[index] as string;
    if (char === "/" && source[index + 1] === "/") {
      while (index < source.length && source[index] !== "\n") index += 1;
    } else if (char === '"') {
      index += 1;
      while (index < source.length && source[index] !== '"') {
        if (source[index] === "\\") index += 1;
        index += 1;
      }
    } else if (char === "{") {
      depth += 1;
      opened = true;
    } else if (char === "}") {
      depth -= 1;
      if (opened && depth === 0) return source.slice(at, index + 1);
    }
  }
  throw new Error(`\`${start}\` has no closing brace`);
}

/** The value of `const NAME: usize = <expression>;`, a product of integer literals. */
function constantValue(source: string, name: string): number {
  const found = new RegExp(`const ${name}: (?:usize|u64) = ([0-9_ *]+);`).exec(source);
  if (!found) throw new Error(`the Rust source no longer has \`const ${name}\` as integer literals`);
  return (found[1] as string)
    .split("*")
    .map((factor) => Number(factor.trim().replace(/_/g, "")))
    .reduce((product, factor) => product * factor, 1);
}

describe("timeline.rs: identity text compaction", () => {
  it("limits identity text to the bytes the frontend copy assumes", () => {
    expect(constantValue(timelineSource, "MAX_TIMELINE_IDENTITY_TEXT_BYTES")).toBe(
      ENGINE_TIMELINE_IDENTITY_TEXT_BYTES,
    );
    // The transport's own bound is a different rule that happens to share the number.
    expect(EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT).toBe(ENGINE_TIMELINE_IDENTITY_TEXT_BYTES);
  });

  it("digests the whole value with two FNV lanes", () => {
    expect(squash(itemText(timelineSource, "fn compact_text_digest("))).toBe(squash(`
fn compact_text_digest(value: &str) -> String {
    compact_digest(value, false)
}
    `));
    expect(squash(itemText(timelineSource, "fn compact_digest("))).toBe(squash(`
fn compact_digest(value: &str, fold_ascii: bool) -> String {
    let mut first = 2_166_136_261_u32;
    let mut second = first ^ 0x9e37_79b9;
    for mut byte in value.bytes() {
        if fold_ascii {
            byte.make_ascii_lowercase();
        }
        first = (first ^ u32::from(byte)).wrapping_mul(16_777_619);
        second = (second ^ u32::from(byte ^ 0xa5)).wrapping_mul(16_777_619);
    }
    format!("{first:08x}{second:08x}")
}
    `));
  });

  it("writes the prefix, then \"...[{len} bytes; digest={hex}]\", with a budget of the limit less the suffix, cut back to a character boundary", () => {
    expect(squash(itemText(timelineSource, "fn compact_timeline_text("))).toBe(
      squash(`fn compact_timeline_text(value: &str, max_bytes: usize) -> (String, bool) {
        if value.len() <= max_bytes {
            return (value.to_string(), false);
        }
        let suffix = format!(
            "...[{} bytes; digest={}]",
            value.len(),
            compact_text_digest(value)
        );
        let prefix_budget = max_bytes.saturating_sub(suffix.len());
        let mut prefix_end = prefix_budget.min(value.len());
        while prefix_end > 0 && !value.is_char_boundary(prefix_end) {
            prefix_end -= 1;
        }
        (format!("{}{}", &value[..prefix_end], suffix), true)
    }`),
    );
  });

  it("pins raw and folded identity compaction and the stable ID budget", () => {
    expect(squash(itemText(timelineSource, "fn compact_timeline_identity("))).toBe(squash(`
fn compact_timeline_identity(value: &mut String) -> bool {
    compact_identity_field(value, false)
}
    `));
    expect(squash(itemText(timelineSource, "fn compact_correlation_identity("))).toBe(squash(`
fn compact_correlation_identity(value: &mut String) -> bool {
    compact_identity_field(value, true)
}
    `));
    expect(squash(itemText(timelineSource, "fn compact_identity_field("))).toBe(squash(`
fn compact_identity_field(value: &mut String, fold_ascii: bool) -> bool {
    if value.len() <= MAX_TIMELINE_IDENTITY_TEXT_BYTES {
        return false;
    }
    let text = if fold_ascii {
        value.trim().trim_end_matches('.')
    } else {
        value.as_str()
    };
    if text.len() <= MAX_TIMELINE_IDENTITY_TEXT_BYTES {
        *value = text.to_owned();
        return true;
    }
    let suffix = format!("…[truncated:{}]", compact_digest(text, fold_ascii));
    let mut end = MAX_TIMELINE_IDENTITY_TEXT_BYTES - suffix.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    // Release the original allocation when the session retains this row.
    *value = format!("{}{}", &text[..end], suffix);
    true
}
    `));
    expect(squash(itemText(timelineSource, "fn compact_event_stable_id("))).toContain(squash(`
        MAX_TIMELINE_IDENTITY_TEXT_BYTES.saturating_sub(32)
    } else {
        MAX_TIMELINE_IDENTITY_TEXT_BYTES
    };
    if stable_id.len() <= limit {
        return false;
    }
    *stable_id = compact_timeline_text(stable_id, limit).0;
    true
    `));
  });

  it("checks which log and event fields fold ASCII, including shortened flags", () => {
    expect(squash(itemText(timelineSource, "fn compact_timeline_origin("))).toContain(squash(`
            for value in [file, source] {
                changed |= compact_timeline_identity(value);
            }
            changed |= component.as_mut().is_some_and(compact_timeline_identity);
            changed |= machine.as_mut().is_some_and(compact_correlation_identity);
            changed |= bundle.as_mut().is_some_and(compact_timeline_identity);
    `));
    expect(squash(itemText(timelineSource, "fn compact_timeline_origin("))).toContain(squash(`
            changed |= compact_event_stable_id(stable_id);
            let fold_source =
                cmtraceopen_parser::unified_timeline::source_uses_windows_case(source);
            if compact_identity_field(source, fold_source) {
                *hidden_windows_case = fold_source
                    && !cmtraceopen_parser::unified_timeline::source_uses_windows_case(source);
                changed = true;
            }
            for value in [channel, provider] {
                changed |= compact_correlation_identity(value);
            }
            for (value, shortened) in [
                (machine, &mut compacted_identities.machine),
                (activity_id, &mut compacted_identities.activity_id),
                (
                    related_activity_id,
                    &mut compacted_identities.related_activity_id,
                ),
                (session_id, &mut compacted_identities.session_id),
                (device_id, &mut compacted_identities.device_id),
                (user_id, &mut compacted_identities.user_id),
            ] {
                let Some(value) = value else {
                    continue;
                };
                if value.len() > MAX_TIMELINE_IDENTITY_TEXT_BYTES {
                    *shortened =
                        value.trim().trim_end_matches('.').len() > MAX_TIMELINE_IDENTITY_TEXT_BYTES;
                    changed |= compact_correlation_identity(value);
                }
            }
            for value in [bundle, process_start_time, record_id_text] {
                changed |= value.as_mut().is_some_and(compact_timeline_identity);
            }
            if identity_conflicts.len() > MAX_TIMELINE_IDENTITY_CONFLICTS {
                identity_conflicts.truncate(MAX_TIMELINE_IDENTITY_CONFLICTS);
                changed = true;
            }
            for conflict in identity_conflicts {
                changed |= compact_timeline_identity(conflict);
            }
    `));
  });

  it("normalizes a machine and a component (trim, then the placeholder words) before the origin is built", () => {
    expect(squash(itemText(timelineSource, "fn normalized_provenance("))).toBe(
      squash(`fn normalized_provenance(value: &str) -> Option<String> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "unknown" | "n/a" | "na" | "none" | "null" | "not available" | "not_applicable"
            )
        {
            None
        } else {
            Some(trimmed.to_string())
        }
    }`),
    );
    const words = [...(/matches!\(\s*trimmed\.to_ascii_lowercase\(\)\.as_str\(\),([^)]*)\)/.exec(timelineSource)?.[1] ?? "").matchAll(/"([^"]+)"/g)].map(
      (match) => match[1] as string,
    );
    expect(words).toHaveLength(7);
    for (const word of words) {
      expect(normalizedProvenance(`  ${word.toUpperCase()}  `), word).toBeNull();
      expect(normalizedProvenance(` x${word} `), word).toBe(`x${word}`);
    }
    expect(squash(itemText(timelineSource, "fn machine_of("))).toContain("normalized_provenance(value)");
    expect(squash(itemText(timelineSource, "fn component_of("))).toContain("normalized_provenance(provider)");
  });

  it("builds the origin from the whole source label, channel and provider and the normalized machine", () => {
    const text = squash(itemText(timelineSource, "fn origin_of("));
    expect(text).toContain("component:component_of(&record.provider)");
    expect(text).toContain("source:record.source_label.clone()");
    expect(text).toContain("machine:machine_of(&record.computer)");
    expect(text).toContain("channel:record.channel.clone()");
    expect(text).toContain("provider:record.provider.clone()");
  });

  it("compacts an event origin after origin_of has normalized it, not before", () => {
    expect(squash(itemText(timelineSource, "pub(crate) fn push_event_record("))).toBe(squash(`
    pub(crate) fn push_event_record(&mut self, record: &EvtxRecord) {
        self.push_analysis_record(record, false, false);
    }
    `));
    const push = squash(itemText(timelineSource, "pub(crate) fn push_analysis_record("));
    const finish = squash(itemText(timelineSource, "fn finish_with_prior_gaps("));
    function expectInOrder(source: string, ...steps: string[]) {
      let previous = -1;
      for (const step of steps) {
        const at = source.indexOf(squash(step));
        expect(at, step).toBeGreaterThan(previous);
        previous = at;
      }
    }

    expectInOrder(push,
      "message_omitted: bool, ) -> usize {",
      "let mut origin = origin_of(record, 0);",
      "identity_conflicts.retain(|field| field != TRANSPORT_PROJECTED_EVENT)",
      "let origin_was_compacted = compact_timeline_origin(&mut origin);",
      "from_event_with_timestamp(record, origin,",
      "self.retain_or_project_message(&mut item, &record.message, message_omitted);",
      "self.retain_unplaced_message(&mut item, record.message.len(), message_omitted);",
      "let input_record_index = self.events.len();",
      "self.events.push(PendingEvent {",
      "input_record_index }",
    );
    const clearDigest = "*observation_digest = None;";
    const markProjected = "identity_conflicts.insert(0, TRANSPORT_PROJECTED_EVENT.to_owned());";
    for (const step of [clearDigest, markProjected]) {
      expect(push).not.toContain(squash(step));
      expectInOrder(finish,
        "self.events.sort_by(",
        "left.digest().cmp(&right.digest())",
        "if !event.transport_projected { continue; }",
        step,
        "event_occurrences(",
      );
    }
  });
});

describe("analysis_session.rs: diagnosis display compaction and the malformed-identity rewrite", () => {
  it("limits diagnosis display text to 4096 bytes", () => {
    expect(constantValue(analysisSessionSource, "MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES")).toBe(
      DISPLAY_LIMIT,
    );
  });

  it("digests with the first FNV lane only, and writes the same suffix shape", () => {
    expect(squash(itemText(analysisSessionSource, "fn display_text_digest("))).toBe(
      squash(`fn display_text_digest(value: &str) -> String {
        let mut digest = 2_166_136_261_u32;
        for &byte in value.as_bytes() {
            digest = (digest ^ u32::from(byte)).wrapping_mul(16_777_619);
        }
        format!("{digest:08x}")
    }`),
    );
    expect(squash(itemText(analysisSessionSource, "fn compact_display_text("))).toBe(squash(`
fn compact_display_text(value: &mut String, stats: &mut DiagnosisDisplayProjectionStats) {
    if value.len() <= MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES {
        if value.as_str()
            == cmtraceopen_parser::intune::apps::windows::common::REDACTION_OVERSIZE_MARKER
        {
            stats.compacted_text_fields += 1;
        }
        return;
    }
    let suffix = format!(
        "...[{} bytes; digest={}]",
        value.len(),
        display_text_digest(value)
    );
    let max_prefix = MAX_DIAGNOSIS_DISPLAY_TEXT_BYTES.saturating_sub(suffix.len());
    let end = diagnosis_display_text_prefix(value, max_prefix).len();
    value.truncate(end);
    value.push_str(&suffix);
    stats.compacted_text_fields += 1;
}
    `));
  });

  it("compacts the source, provider, machine and channel of event evidence", () => {
    expect(squash(itemText(analysisSessionSource, "fn compact_evidence("))).toContain(
      squash(`EvidenceRef::Event(value) => {
            compact_display_text(&mut value.source, stats);
            compact_display_text(&mut value.provider, stats);
            compact_optional_display_text(&mut value.record_id_text, stats);
            compact_optional_display_text(&mut value.fallback_identity, stats);
            compact_optional_display_text(&mut value.machine, stats);
            compact_optional_display_text(&mut value.channel, stats);
            compact_optional_display_text(&mut value.activity_id, stats);
        }`),
    );
  });

  it("rewrites a refused event identity to the numeric id when that is 1 to 2^53 - 1, and to none otherwise", () => {
    expect(squash(itemText(analysisSessionSource, "fn sanitize_malformed_timeline_record("))).toBe(
      squash(`fn sanitize_malformed_timeline_record(record: &mut EvtxRecord) {
        record.activity_id = None;
        record.related_activity_id = None;
        record.session_id = None;
        record.device_id = None;
        record.user_id = None;
        record.user_sid = None;
        record.process_id = None;
        record.process_start_time = None;
        record.event_data.clear();
        record.mapped.clear();
        record.raw_xml.clear();
        if record.event_record_id > 0 && record.event_record_id <= MAX_SAFE_EVENT_RECORD_ID {
            record.event_record_id_text = Some(record.event_record_id.to_string());
        } else {
            record.event_record_id = 0;
            record.event_record_id_text = None;
        }
    }`),
    );
  });

  it("applies the rewrite to event records only, before the timeline origin is built", () => {
    const text = squash(itemText(analysisSessionSource, "fn append_inputs("));
    expect(text).toContain(squash(`
        let identities = records
            .iter()
            .map(|input| diagnosis_record_identity(&input.record))
            .collect::<Vec<_>>();
    `));
    expect(text).toContain(squash(`
            if matches!(record.origin_kind, EvtxOriginKind::Event) {
                if let DiagnosisRecordIdentity::Malformed { detail } = &identity {
                    *self.identity_gap_counts.entry(detail.clone()).or_default() += 1;
                    sanitize_malformed_timeline_record(&mut record);
                    // Sanitization discarded evidence needed to prove two rows are copies.
                    self.builder
                        .as_mut()
                        .expect("active builder checked above")
                        .push_analysis_record(&record, true, message_omitted);
                    continue;
                }
            }
            let input_record_index = self
                .builder
                .as_mut()
                .expect("active builder checked above")
                .push_analysis_record(
                    &record,
                    original_serialized_bytes.is_some(),
                    message_omitted,
                );
    `));
  });
});

describe("commands.rs and models.rs: which identities the engine refuses", () => {
  it("refuses text that is empty, not all digits, outside u64, or conflicting with a numeric id it can hold, and an unsafe id without text", () => {
    expect(squash(itemText(commandsSource, "pub(crate) fn diagnosis_record_identity("))).toBe(
      squash(`pub(crate) fn diagnosis_record_identity(
        record: &super::models::EvtxRecord,
    ) -> DiagnosisRecordIdentity {
        match record.event_record_id_text.as_deref() {
            Some(value) if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) => {
                DiagnosisRecordIdentity::Malformed {
                    detail: "EventRecordID text must be a non-empty decimal value".to_string(),
                }
            }
            Some(value) => match value.parse::<u64>() {
                Ok(parsed)
                    if record.event_record_id <= MAX_SAFE_EVENT_RECORD_ID
                        && parsed != record.event_record_id =>
                {
                    DiagnosisRecordIdentity::Malformed {
                        detail: "EventRecordID text conflicts with the numeric identity".to_string(),
                    }
                }
                Ok(parsed) => DiagnosisRecordIdentity::Valid {
                    id: parsed,
                    text: Some(value.to_string()),
                },
                Err(_) => DiagnosisRecordIdentity::Malformed {
                    detail: "EventRecordID text is outside the u64 range".to_string(),
                },
            },
            None if record.event_record_id > MAX_SAFE_EVENT_RECORD_ID => {
                DiagnosisRecordIdentity::Malformed {
                    detail:
                        "EventRecordID exceeds JavaScript safe integer precision without exact text"
                            .to_string(),
                }
            }
            None => DiagnosisRecordIdentity::Valid {
                id: record.event_record_id,
                text: None,
            },
        }
    }`),
    );
  });

  it("holds 2^53 - 1 as the largest safe id, and reads a record with no origin kind as an event", () => {
    expect(constantValue(modelsSource, "MAX_SAFE_EVENT_RECORD_ID")).toBe(Number.MAX_SAFE_INTEGER);
    expect(squash(itemText(modelsSource, "pub enum EvtxOriginKind"))).toBe(
      squash(`pub enum EvtxOriginKind {
        #[default]
        Event,
        Log,
    }`),
    );
  });
});
