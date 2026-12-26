/**
 * Pure derivations for the Insights rail (spec sections 8.13 and 11): no React, no stores.
 *
 * `summarizeRecords` takes its level counts from `countByLevel` in `evtx-filter.ts`, the count the
 * filter row's toggles show, so the rail and the filter row cannot disagree about one.
 */
import { boundUtf8WithDigest, utf8Fingerprint } from "../../lib/bounded-utf8";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";
import {
  countByLevel,
  countScopeReferences,
  EVTX_LEVELS,
  hasUsableTimestamp,
  MISSING_EVENT_ID,
  type EvtxRecordScopeCounts,
  type EvtxRecordScopeKind,
} from "./evtx-filter";
import type {
  DiagnosisEventEvidence,
  DiagnosisFinding,
  DiagnosisSummary,
  EvtxLevel,
  EvtxRecord,
} from "./types";

export const TOP_EVENT_ID_COUNT = 7;
export const SAME_ID_BIN_COUNT = 24;

/** Counts as the app shows them elsewhere (the status bar uses the same locale formatting). */
export function formatCount(value: number): string {
  return value.toLocaleString();
}

export interface LevelMixEntry {
  level: EvtxLevel;
  count: number;
}

export interface TopEventId {
  eventId: number;
  count: number;
}

export interface RecordSummary {
  total: number;
  levelMix: LevelMixEntry[];
  topEventIds: TopEventId[];
}

export function isWindowsEvent(record: EvtxRecord): boolean {
  return record.originKind !== "log";
}

export function recordDetailsLabel(record: EvtxRecord): string {
  if (!isWindowsEvent(record)) return "Log entry";
  return record.eventIdMissing ? MISSING_EVENT_ID : `Event ${record.eventId}`;
}

export function summarizeRecords(records: readonly EvtxRecord[]): RecordSummary {
  const idCounts = new Map<number, number>();
  let total = 0;
  for (const record of records) {
    if (!isWindowsEvent(record)) continue;
    total += 1;
    if (record.eventIdMissing) continue;
    idCounts.set(record.eventId, (idCounts.get(record.eventId) ?? 0) + 1);
  }
  // Most severe first, the order of the level-mix bar and its legend.
  const levelCounts = countByLevel(records);
  const levelMix = EVTX_LEVELS.flatMap((level) => {
    const count = levelCounts[level];
    return count > 0 ? [{ level, count }] : [];
  });
  const topEventIds = [...idCounts.entries()]
    .map(([eventId, count]) => ({ eventId, count }))
    .sort((a, b) => b.count - a.count || a.eventId - b.eventId)
    .slice(0, TOP_EVENT_ID_COUNT);
  return { total, levelMix, topEventIds };
}

export interface SameIdSeries {
  /** Every matching record, including any without a usable timestamp. */
  occurrences: number;
  /** Counts per bin over the window; empty when no match has a usable timestamp. */
  bins: number[];
  /** Earliest usable timestamp among the matches, or null. */
  firstEpoch: number | null;
}

/**
 * The same event ID from the same provider across `window`, the visible records. A record without
 * a usable timestamp is counted as an occurrence but never binned (it must not read as bin 0).
 * The window spans the usable timestamps of visible Windows events, so archived text rows
 * cannot shift an occurrence to a different bin.
 */
export function buildSameIdSeries(
  window: readonly EvtxRecord[],
  selected: EvtxRecord,
  binCount = SAME_ID_BIN_COUNT,
): SameIdSeries {
  if (!isWindowsEvent(selected) || selected.eventIdMissing) {
    return { occurrences: 0, bins: [], firstEpoch: null };
  }
  const matches = window.filter(
    (record) =>
      isWindowsEvent(record) &&
      !record.eventIdMissing &&
      record.eventId === selected.eventId &&
      record.provider === selected.provider,
  );
  const timed = matches.filter(hasUsableTimestamp);
  if (timed.length === 0) {
    return { occurrences: matches.length, bins: [], firstEpoch: null };
  }
  let start = Infinity;
  let end = -Infinity;
  for (const record of window) {
    if (!isWindowsEvent(record) || !hasUsableTimestamp(record)) continue;
    start = Math.min(start, record.timestampEpoch);
    end = Math.max(end, record.timestampEpoch);
  }
  const span = end - start;
  const bins = new Array<number>(binCount).fill(0);
  let first = Infinity;
  for (const record of timed) {
    first = Math.min(first, record.timestampEpoch);
    const index =
      span <= 0
        ? 0
        : Math.min(binCount - 1, Math.floor(((record.timestampEpoch - start) / span) * binCount));
    bins[index] += 1;
  }
  return { occurrences: matches.length, bins, firstEpoch: first };
}

/**
 * The record before or after `id` in `ordered`, or null at the ends or when `id` is not in the
 * list (a selection the current filters hide has no neighbor).
 */
export function neighborRecordId(
  ordered: readonly EvtxRecord[],
  id: number | null,
  step: -1 | 1,
): number | null {
  if (id === null) return null;
  const index = ordered.findIndex((record) => record.id === id);
  if (index < 0) return null;
  return ordered[index + step]?.id ?? null;
}

/**
 * True when `value` is present and is not the parser's single "0" placeholder. This is a DISPLAY
 * test: any other text, "000" included, is the record's own text and is shown as written. Whether
 * two things are the same record is decided elsewhere, by `engineRecordIdentity`, which ignores
 * all-zero text.
 */
function hasRecordIdText(value: string | null | undefined): value is string {
  return typeof value === "string" && value.length > 0 && value !== "0";
}

/**
 * How an evidence reference NAMES its record for display, following the engine's `stable_id`
 * order: a `recordIdText` that is present and not the single "0" placeholder (shown as written,
 * so "000" reads "record 000"), then `fallbackIdentity`, then a non-zero `recordId`. A record the
 * provider never numbered says so; it is never printed as "record 0". This is a label, not an
 * identity claim: matching evidence to a loaded record uses `engineRecordIdentity`, under which
 * all-zero text names nothing.
 */
export function eventRecordIdentity(evidence: DiagnosisEventEvidence): string {
  if (hasRecordIdText(evidence.recordIdText)) return `record ${evidence.recordIdText}`;
  if (evidence.fallbackIdentity) return `ref ${evidence.fallbackIdentity.slice(0, 8)}`;
  if (evidence.recordId !== 0) return `record ${evidence.recordId}`;
  return "no record ID";
}

/** Whether the findings' event evidence spans more than one source or machine. */
export function evidenceSpansSources(findings: readonly DiagnosisFinding[]): boolean {
  const sources = new Set<string>();
  const machines = new Set<string>();
  for (const finding of findings) {
    for (const evidence of finding.evidence) {
      if (evidence.kind !== "event") continue;
      sources.add(evidence.value.source);
      machines.add(evidence.value.machine ?? "");
    }
  }
  return sources.size > 1 || machines.size > 1;
}

export function eventEvidenceLabel(
  evidence: DiagnosisEventEvidence,
  includeOrigin: boolean,
): string {
  const parts = [
    String(evidence.eventId),
    evidence.channel ?? evidence.provider,
    eventRecordIdentity(evidence),
  ];
  if (includeOrigin) {
    parts.push(evidence.source);
    if (evidence.machine) parts.push(evidence.machine);
  }
  return parts.join(" · ");
}

/** The redaction token the engine writes: `[kind:16 hex digits]`, as in `[host:0123456789abcdef]`. */
const REDACTION_TOKEN = /\[[a-z]+:[0-9a-f]{16}\]/g;

/** The suffix `boundUtf8WithDigest` writes on a value it bounded. */
const TRUNCATED_SUFFIX = /\u2026\[truncated:([0-9a-f]{16})\]$/;

/** Anchor both ends and consume each interior literal at its first possible position.
 * Each token needs at least one character. Taking the earliest match leaves the
 * most room for later tokens and avoids backtracking on repeated literals.
 */
function matchesWithTokens(evidence: string, raw: string): boolean {
  const parts = evidence.split(REDACTION_TOKEN);
  if (parts.length === 1) return evidence === raw;
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (!raw.startsWith(first) || !raw.endsWith(last)) return false;
  const end = raw.length - last.length;
  let cursor = first.length;
  for (let i = 1; i < parts.length - 1; i++) {
    if (cursor >= end) return false;
    const at = raw.indexOf(parts[i], cursor + 1);
    if (at < 0) return false;
    cursor = at + parts[i].length;
  }
  return cursor < end;
}

/**
 * Compares a value that may carry the transport's bound (`boundUtf8WithDigest`) with the record's
 * raw value. Null when `value` carries no `\u2026[truncated:hex16]` suffix, so the caller applies
 * its own rule for text that was not bounded. With the suffix, the record's value is bounded the
 * same way. Both digests and the visible prefix around any redaction tokens must match.
 */
function matchesTransportBound(
  value: string,
  recordValue: string,
  foldAscii: boolean,
): boolean | null {
  const truncated = TRUNCATED_SUFFIX.exec(value);
  if (!truncated) return null;
  const bounded = boundUtf8WithDigest(recordValue, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, foldAscii);
  const boundedSuffix = TRUNCATED_SUFFIX.exec(bounded);
  if (!boundedSuffix || boundedSuffix[1] !== truncated[1]) return false;
  return matchesWithTokens(value.slice(0, truncated.index), bounded.slice(0, boundedSuffix.index));
}

/**
 * Whether an evidence value from the redacted display projection names the record's raw value.
 * This is for DIAGNOSIS EVIDENCE ONLY, the one surface where the engine really redacts: it
 * redacts identifiers partially, so a profile segment or a machine name inside a longer string
 * becomes a `[kind:hex16]` token (`C:\Users\[user:...]\Downloads\System.evtx`, `Remote: [host:...]`).
 * A value with tokens is compared with each token as a non-empty wildcard and the rest literal; a
 * value without tokens must be equal. Timeline origins are never redacted, so their text goes
 * through `timelineTextMatches`, which never reads a token as a wildcard.
 *
 * An identity field over the transport's byte limit reaches the engine digest-bounded: a prefix
 * plus `\u2026[truncated:hex16]`. When the EVIDENCE carries that suffix, the record's value is
 * bounded the same way; its digest must equal the evidence's, and the prefixes are compared with
 * the same token rule. Evidence without the suffix is never matched against a long value as if it
 * were bounded.
 */
export function redactedValueMatches(evidenceValue: string, recordValue: string, foldAscii = false): boolean {
  return (
    matchesTransportBound(evidenceValue, recordValue, foldAscii) ??
    matchesWithTokens(evidenceValue, recordValue)
  );
}

/** The engine bounds timeline identities and diagnosis evidence separately. */
export const ENGINE_TIMELINE_IDENTITY_TEXT_BYTES = 256;
export const ENGINE_DIAGNOSIS_DISPLAY_TEXT_BYTES = 4096;
const ENGINE_DISPLAY_SUFFIX = /\.\.\.\[(0|[1-9][0-9]*) bytes; digest=([0-9a-f]{8})\]$/;

/** Mirror stable_token in windows/common/redaction.rs using the original UTF-8 bytes. */
function displayToken(kind: "user" | "host" | "upn", value: string): string {
  let hash = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(value)) {
    hash = BigInt.asUintN(64, (hash ^ BigInt(byte)) * 0x100000001b3n);
  }
  return `[${kind}:${hash.toString(16).padStart(16, "0")}]`;
}

/** The engine masks the bare value of ComputerName=... as well as ordinary computer names. */
function bareMachine(computer: string): string {
  return computer.replace(/^ComputerName=/i, "");
}

/** A loaded row can be timeline-only. Trust other machines only when the
 * diagnosis returned their tokens, and collect them only for a compacted field. */
function machineNames(records: readonly EvtxRecord[], events: DiagnosisSummary["events"]) {
  let names: Set<string> | undefined;
  return (own: string) => {
    if (!names) {
      names = new Set<string>();
      const tokens = new Set<string>();
      for (const event of events) {
        for (const ref of event.evidence) {
          if (ref.kind !== "event") continue;
          const { machine, provider, channel, source } = ref.value;
          if (machine) tokens.add(machine);
          // Hosts are masked before the event preview is trimmed. A surviving
          // field can still identify a peer whose own event is outside it.
          for (const field of [provider, channel, source]) {
            if (!field || !ENGINE_DISPLAY_SUFFIX.test(field)) continue;
            for (const token of field.matchAll(/\[host:[0-9a-f]{16}\]/g)) tokens.add(token[0]);
          }
        }
      }
      if (tokens.size) {
        const distinct = new Set<string>();
        for (const record of records) {
          if (isWindowsEvent(record)) distinct.add(bareMachine(record.computer));
        }
        for (const name of distinct) {
          if (name && tokens.has(displayToken("host", name))) names.add(name);
        }
      }
    }
    // A retained finding can cite a machine omitted from the event preview.
    return names.has(own) ? [...names] : [own, ...names];
  };
}

/** Apply native identifier rules in order before checking diagnosis display compaction. */
function projectDisplayIdentifiers(raw: string, machines: readonly string[]): string {
  // Match the longest literal in each source gap, as in diagnosis.rs.
  const names = machines.filter((name) => raw.includes(name)).sort((a, b) => b.length - a.length);
  // Carry a mask of generated spans through the replacements. A token typed into the
  // original text may be identical to a generated one, but only the former is source.
  let mask = names.length ? "0".repeat(raw.length) : "";
  let next = "";
  let cursor = 0;
  function emit(kind: "user" | "host" | "upn", text: string, at: number): string {
    const token = displayToken(kind, text);
    if (names.length) {
      next += mask.slice(cursor, at) + "1".repeat(token.length);
      cursor = at + text.length;
    }
    return token;
  }
  function finishPass() {
    mask = next + mask.slice(cursor);
    next = "";
    cursor = 0;
  }
  // Consume a whole local part even without a domain to avoid retrying every suffix.
  const accounts = raw.includes("@") ? raw.replace(
    /[A-Za-z0-9._%+-]+(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,})?/g,
    (part, at: number) => part.includes("@") ? emit("upn", part, at) : part,
  ) : raw;
  finishPass();
  const profiles = accounts.replace(
    /([\\/]{1,2}(?:Users|Documents and Settings)[\\/]{1,2})([^\\/\r\n"]+)/giu,
    (_match, root: string, segment: string, at: number) => {
      const name = segment.replace(/\p{White_Space}+$/u, "");
      const unquoted = name.replace(/^['"]+|['"]+$/g, "").replace(/\p{White_Space}+$/u, "");
      if (/^\[[a-z]+:[0-9a-fA-F]{16}\]$/.test(unquoted)) return root + segment;
      return root + emit("user", name, at + root.length) + segment.slice(name.length);
    },
  );
  finishPass();
  // unc_host_re preserves the prefix. A doubled separator after a drive colon is local.
  const projected = profiles.replace(
    /((?:^|[\p{White_Space}"'=,;(])\\{2,4})([^\p{White_Space}\\/"'\x5b,;.][^\p{White_Space}\\/"',;]*)/gu,
    (_match, prefix: string, host: string, at: number) => prefix + emit("host", host, at + prefix.length),
  );
  if (!names.length) return projected;
  finishPass();

  const replacements = names.map((name) => ({ name, token: displayToken("host", name) }));
  let result = "";
  for (let at = 0; at < projected.length; at++) {
    if (mask[at] === "1") continue;
    const hit = replacements.find(({ name }) =>
      projected.startsWith(name, at) && !mask.slice(at, at + name.length).includes("1"),
    );
    if (!hit) continue;
    // Native masking preserves the label of an existing host token.
    if (hit.name === "host" && at > 0 && /^\[host:[0-9a-fA-F]{16}\]/.test(projected.slice(at - 1, at + 22))) continue;
    result += projected.slice(cursor, at) + hit.token;
    cursor = at + hit.name.length;
    at = cursor - 1;
  }
  return result + projected.slice(cursor);
}

/** diagnosis_display_text_prefix drops a whole replacement when the byte budget splits it. */
function displayPrefix(projected: string, prefix: string): string {
  const start = prefix.lastIndexOf("[");
  if (start < 0 || prefix.includes("]", start)) return prefix;
  const token = /^\[(?:redacted|[a-z]+:[0-9a-fA-F]{16})\]/.exec(projected.slice(start));
  return token ? prefix.slice(0, start) : prefix;
}

/** Return null only when there is no display suffix to verify. */
function isDisplayCompactionOf(compacted: string, raw: string, machines: readonly string[]): boolean | null {
  const limit = ENGINE_DIAGNOSIS_DISPLAY_TEXT_BYTES;
  const found = ENGINE_DISPLAY_SUFFIX.exec(compacted);
  if (!found) return null;
  // A literal token can mimic a different row's generated mask. A matching
  // digest cannot resolve it if the diagnosis no longer identifies that host.
  if (machines.length && raw.includes("[host:")) {
    const known = new Set(machines.map((name) => displayToken("host", name)));
    for (const [token] of raw.matchAll(/\[host:[0-9a-f]{16}\]/g)) {
      if (!known.has(token)) return false;
    }
  }
  // A literal suffix survives when the exact text fits after identifier redaction.
  const projected = projectDisplayIdentifiers(raw, machines);
  if (compacted === projected) {
    return compacted.length <= limit && utf8Fingerprint(compacted, 0).byteLength <= limit;
  }
  const length = Number(found[1]);
  const budget = limit - found[0].length;
  if (!Number.isSafeInteger(length) || length <= limit || found.index > budget) return false;
  const prefix = compacted.slice(0, found.index);
  const fingerprint = utf8Fingerprint(projected, budget);
  return fingerprint.byteLength === length
    && fingerprint.firstLaneDigest === found[2]
    && displayPrefix(projected, fingerprint.prefix) === prefix;
}

/** The native engine folds ASCII in digests for Windows sources, channels and providers.
 * The transport may already have bounded a source using its original case. Prefixes
 * always stay exact, including any text that looks like a redaction token.
 */
export function timelineTextMatches(
  originValue: string,
  recordValue: string,
  field: "source" | "channel" | "provider" = "source",
): boolean {
  if (originValue === recordValue) return true;
  const limit = ENGINE_TIMELINE_IDENTITY_TEXT_BYTES;
  if (field !== "source") return originValue === boundUtf8WithDigest(recordValue, limit, true);
  if (originValue === boundUtf8WithDigest(recordValue, limit)) return true;
  const path = recordValue.replace(/^\p{White_Space}+/u, "");
  const windows = /^[a-zA-Z]:/.test(path) || (!path.startsWith("/") && path.includes("\\"));
  return windows && originValue === boundUtf8WithDigest(recordValue, limit, true);
}

/** A failed display digest must never fall through to ordinary token matching. */
export function evidenceTextMatches(
  evidenceValue: string,
  recordValue: string,
  foldAscii = false,
  machines: readonly string[] = [],
): boolean {
  return (
    isDisplayCompactionOf(evidenceValue, recordValue, machines) ?? redactedValueMatches(evidenceValue, recordValue, foldAscii)
  );
}

/**
 * The engine's record identity (`stable_event_id`, event_log/timeline.rs): the TRIMMED text when it
 * is digits with a non-zero digit, otherwise the non-zero number, otherwise none. Padded text
 * (" 7"), all-zero text ("000") and text that is not digits are therefore the record the number
 * names, exactly as the engine reads them, so a loaded record and the timeline origin the engine
 * built from it are keyed the same.
 *
 * A number past the safe-integer range reaches the engine as 2^53 (`eventLogAnalysisRecordForTransport`),
 * so it is read that way here.
 */
export function engineRecordIdentity(
  text: string | null | undefined,
  numericId: number,
): string | null {
  const trimmed = typeof text === "string" ? text.trim() : "";
  if (/^\d+$/.test(trimmed) && /[1-9]/.test(trimmed)) return trimmed;
  if (!Number.isFinite(numericId) || numericId <= 0) return null;
  return String(Number.isSafeInteger(numericId) ? numericId : Number.MAX_SAFE_INTEGER + 1);
}

/** The record's identity text in the engine's order, or null when the provider never numbered it. */
function recordIdentityText(record: EvtxRecord): string | null {
  return engineRecordIdentity(record.eventRecordIdText, record.eventRecordId);
}

/** `MAX_SAFE_EVENT_RECORD_ID` (event_log/models.rs): 2^53 - 1, the largest id a JavaScript number holds. */
const ENGINE_MAX_SAFE_EVENT_RECORD_ID = Number.MAX_SAFE_INTEGER;
const U64_MAX = BigInt("18446744073709551615");

/**
 * Whether the engine refuses this identity (`diagnosis_record_identity`, event_log/commands.rs):
 * text that is empty or not all ASCII digits (padding counts, so " 7" is refused), text outside
 * u64, text that differs from a numeric id the transport could carry exactly, or a numeric id past
 * 2^53 - 1 with no text. `sentId` is the number the transport sends.
 */
function isMalformedEngineIdentity(text: string | null, sentId: number): boolean {
  if (text === null) return sentId > ENGINE_MAX_SAFE_EVENT_RECORD_ID;
  if (!/^[0-9]+$/.test(text)) return true;
  const parsed = BigInt(text);
  if (parsed > U64_MAX) return true;
  return sentId <= ENGINE_MAX_SAFE_EVENT_RECORD_ID && parsed !== BigInt(sentId);
}

/**
 * The identity the ENGINE gives the timeline origin built from this record, which is not always
 * the one `engineRecordIdentity` reads off the record. An event record whose identity the engine
 * refuses (`isMalformedEngineIdentity`) is rewritten before its origin is built
 * (`sanitize_malformed_timeline_record`, event_log/analysis_session.rs): it keeps its numeric id
 * when that is 1 to 2^53 - 1, as the text of that number, and otherwise has no identity at all. The
 * diagnosis never sees such a record, so finding evidence keeps using `engineRecordIdentity`. A
 * text-log record is never rewritten; a record with no `originKind` is an event, as the engine's
 * default is. A record the transport cannot send (a negative or fractional id) builds no origin and
 * has none here.
 */
export function engineTimelineRecordIdentity(record: EvtxRecord): string | null {
  const numeric = record.eventRecordId;
  if (!Number.isInteger(numeric) || numeric < 0) return null;
  const text = typeof record.eventRecordIdText === "string" ? record.eventRecordIdText : null;
  const sent = Number.isSafeInteger(numeric) ? numeric : ENGINE_MAX_SAFE_EVENT_RECORD_ID + 1;
  if (record.originKind !== "log" && isMalformedEngineIdentity(text, sent)) {
    return sent > 0 && sent <= ENGINE_MAX_SAFE_EVENT_RECORD_ID ? String(sent) : null;
  }
  return engineRecordIdentity(text, numeric);
}

/**
 * Whether event evidence names `record`. Matched on the fields that survive redaction: event ID,
 * provider, channel, and the record identity in the engine's `stable_id` order (non-zero
 * `recordIdText`, then `fallbackIdentity`, then non-zero `recordId`). A `fallbackIdentity` is a hash
 * the record cannot reproduce, so evidence identified only that way never matches. Machine, source,
 * provider and channel are compared with `evidenceTextMatches`, so partial redaction, the
 * transport's bound and the engine's 4096-byte display compaction all still match.
 */
export function evidenceMatchesRecord(
  value: DiagnosisEventEvidence,
  record: EvtxRecord,
  getMachines?: (own: string) => readonly string[],
): boolean {
  if (!isWindowsEvent(record) || record.eventIdMissing || value.eventId !== record.eventId) return false;
  // Record identity first: it is a string compare, so a live tail does not build patterns for every
  // record that merely shares the event ID.
  const own = recordIdentityText(record);
  if (own === null) return false;
  const named = evidenceIdentityText(value);
  if (named === null || named !== own) return false;
  // Verify the record’s own host before including any other diagnosed machines.
  let machines: readonly string[] = [];
  if (value.machine && /^\[host:[0-9a-f]{16}\]$/.test(value.machine) &&
      (ENGINE_DISPLAY_SUFFIX.test(value.provider) || ENGINE_DISPLAY_SUFFIX.test(value.channel ?? "") ||
       ENGINE_DISPLAY_SUFFIX.test(value.source))) {
    const name = bareMachine(record.computer);
    if (!name || displayToken("host", name) !== value.machine) return false;
    machines = getMachines ? getMachines(name) : [name];
  }
  if (!evidenceTextMatches(value.provider, record.provider, true, machines)) return false;
  if (value.channel && !evidenceTextMatches(value.channel, record.channel, true, machines)) return false;
  if (value.machine && !evidenceTextMatches(value.machine, record.computer, true)) return false;
  if (value.source === "Remote: [redacted]") {
    // Mirror diagnosis.rs redacted_remote_source_label only for this source field.
    if (!record.sourceLabel.startsWith("Remote: ")) return false;
    const machine = record.sourceLabel.slice("Remote: ".length);
    return machine.length > 0 && !/^\p{White_Space}|\p{White_Space}$|[\/\\\p{Cc}]/u.test(machine);
  }
  if (value.source && !evidenceTextMatches(value.source, record.sourceLabel, false, machines)) return false;
  return true;
}

/**
 * The first finding (in the order given) whose event evidence names `record`, and only when that
 * evidence names exactly one of the `loaded` records. Several candidates (two archives from
 * different machines sharing channel, provider, ID and record ID) or none means no match: the UI
 * never guesses which record a finding means.
 */
export function findingForRecord(
  findings: readonly DiagnosisFinding[],
  record: EvtxRecord,
  loaded: readonly EvtxRecord[],
  events: DiagnosisSummary["events"] = [],
): DiagnosisFinding | null {
  const getMachines = machineNames(loaded, events);
  const shared = sharedDisplayReferences(events);
  for (const finding of findings) {
    for (const evidence of finding.evidence) {
      if (evidence.kind !== "event" || !evidenceMatchesRecord(evidence.value, record, getMachines)) continue;
      let candidates = 0;
      for (const other of loaded) {
        if (evidenceMatchesRecord(evidence.value, other, getMachines) && ++candidates > 1) break;
      }
      if (candidates === 1 && !shared.has(referenceKey(evidence.value))) return finding;
    }
  }
  return null;
}

/**
 * The source of the coverage gap the engine adds when it bounded its response
 * (`DIAGNOSIS_RESPONSE_PROJECTION_SOURCE`, analysis_session.rs line 41, placed at line 1244). It is
 * the only signal that anything was omitted, and it is not per finding.
 */
export const DIAGNOSIS_PROJECTION_GAP_SOURCE = "diagnosis-response-projection";

/** Whether the engine bounded this diagnosis response, so any finding may cite more than it sent. */
export function summaryIsBounded(summary: DiagnosisSummary): boolean {
  const isProjection = (gap: { source: string }) => gap.source === DIAGNOSIS_PROJECTION_GAP_SOURCE;
  return (
    summary.coverageGaps.some(isProjection) ||
    summary.findings.some((finding) => finding.coverageGaps.some(isProjection))
  );
}

/** Loaded records by the identity an evidence reference names: event ID and record identity. */
export interface EvidenceIndex {
  readonly byIdentity: ReadonlyMap<string, readonly EvtxRecord[]>;
  readonly machines: (own: string) => readonly string[];
  readonly shared: ReadonlySet<string>;
}

const identityKey = (eventId: number, identity: string) => `${eventId}\u0000${identity}`;
/** Timeline-only keys cover rewritten record identities and absent event IDs. */
const originIdentityKey = (eventId: number | null, identity: string) => `origin\u0000${eventId}\u0000${identity}`;

/**
 * Indexes `records` once, so resolving a finding costs a lookup per reference and not a pass over
 * every loaded record. A record the provider never numbered has no identity and is not indexed.
 */
export function buildEvidenceIndex(
  records: readonly EvtxRecord[],
  events: DiagnosisSummary["events"] = [],
): EvidenceIndex {
  const index = new Map<string, EvtxRecord[]>();
  const add = (key: string, record: EvtxRecord) => {
    const bucket = index.get(key);
    if (bucket) bucket.push(record);
    else index.set(key, [record]);
  };
  for (const record of records) {
    if (!isWindowsEvent(record)) continue;
    const eventId = record.eventIdMissing ? null : record.eventId;
    const identity = eventId === null ? null : recordIdentityText(record);
    if (identity !== null) add(identityKey(record.eventId, identity), record);
    // An origin can still name a numbered record whose EventID was absent.
    const originIdentity = engineTimelineRecordIdentity(record);
    if (originIdentity !== null && originIdentity !== identity) {
      add(originIdentityKey(eventId, originIdentity), record);
    }
  }
  return { byIdentity: index, machines: machineNames(records, events), shared: sharedDisplayReferences(events) };
}

/**
 * The loaded records the index holds for one event ID and one record identity text (the text
 * `recordIdentityText` gives a record). Empty when none is loaded. For a caller that names a
 * record by something other than a diagnosis evidence reference, such as a timeline origin.
 */
export function recordsForIdentity(
  index: EvidenceIndex,
  eventId: number,
  identity: string,
): readonly EvtxRecord[] {
  return index.byIdentity.get(identityKey(eventId, identity)) ?? [];
}

/**
 * The loaded records whose timeline origin carries this event ID and identity text
 * (`engineTimelineRecordIdentity`). The same records as `recordsForIdentity` for every record the
 * engine accepts as it is; a record it rewrote is found under the identity it was rewritten to, and
 * not under the one it came with.
 */
export function recordsForOriginIdentity(
  index: EvidenceIndex,
  eventId: number | null,
  identity: string,
): readonly EvtxRecord[] {
  const regular = eventId === null ? [] : recordsForIdentity(index, eventId, identity);
  const rewritten = index.byIdentity.get(originIdentityKey(eventId, identity)) ?? [];
  return [...regular, ...rewritten].filter(
    (record) => engineTimelineRecordIdentity(record) === identity,
  );
}

/**
 * The identity an evidence reference names, by the engine's own rule (`EventEvidenceRef::record_identity`,
 * diagnosis.rs): a usable `recordIdText`, else the `fallbackIdentity`, else the number. Null when
 * what it names is a hash a record cannot reproduce, or no number at all. Text and number go
 * through `engineRecordIdentity`, the rule the loaded record and the timeline origin use, so all
 * three agree: all-zero text is no identity (it falls through to the fallback, then the number), and
 * padded text is the trimmed text.
 */
function evidenceIdentityText(value: DiagnosisEventEvidence): string | null {
  const text = engineRecordIdentity(value.recordIdText, 0);
  if (text !== null) return text;
  if (value.fallbackIdentity) return null;
  return engineRecordIdentity(null, value.recordId);
}

export interface FindingScope {
  /** The distinct loaded records the finding's event evidence names, in the order it names them. */
  records: EvtxRecord[];
  /**
   * For each distinct, attributable reference with a usable identity, the loaded records it names (none,
   * one, or several). `counts` is computed from this, and a scope keeps it so it can be pruned.
   */
  references: EvtxRecord[][];
  /** Why the scope is not necessarily everything the finding cites. */
  counts: EvtxRecordScopeCounts;
}

/**
 * Two references are the same when everything the matcher reads from them is the same: citing one
 * event twice is one reference, while the same record ID from two sources is two.
 */
function referenceKey(value: DiagnosisEventEvidence, identity = evidenceIdentityText(value)): string {
  return JSON.stringify([
    value.eventId,
    identity,
    identity === null ? value.fallbackIdentity || null : null,
    value.provider,
    value.channel ?? null,
    value.machine ?? null,
    value.source ?? null,
  ]);
}

// Different diagnosed events can collapse to one display reference. A missing
// mask or a pruned row must never make its surviving twin a unique match.
function sharedDisplayReferences(events: DiagnosisSummary["events"]): Set<string> {
  const seen = new Set<string>();
  const shared = new Set<string>();
  for (const event of events) {
    const keys = new Set<string>();
    for (const ref of event.evidence) {
      if (ref.kind !== "event") continue;
      const { provider, channel, source } = ref.value;
      if ([provider, channel, source].some((field) => field && ENGINE_DISPLAY_SUFFIX.test(field))) {
        keys.add(referenceKey(ref.value));
      }
    }
    for (const key of keys) {
      if (seen.has(key)) shared.add(key);
      seen.add(key);
    }
  }
  return shared;
}

/**
 * The loaded records a finding's event evidence names, and what could not be resolved.
 *
 * Every reference is resolved with `evidenceMatchesRecord`, the one matcher (redaction tokens and
 * digest-bounded values included). A reference that names more than one loaded record adds all of
 * them and is counted as ambiguous: the UI does not guess which one the engine meant, and it does
 * not drop any. References are counted once each however many times the finding cites them. Evidence
 * that is not an event (text-log lines, Intune, SCCM) is not a grid record and is not counted.
 * `engineBounded` is `summaryIsBounded` for the summary the finding came from.
 */
export function scopeForFinding(
  finding: DiagnosisFinding,
  index: EvidenceIndex,
  engineBounded: boolean,
): FindingScope {
  const records = new Set<EvtxRecord>();
  const references: EvtxRecord[][] = [];
  const seen = new Set<string>();
  let noUsableIdentity = 0;
  let unattributed = 0;
  for (const evidence of finding.evidence) {
    if (evidence.kind !== "event") continue;
    const identity = evidenceIdentityText(evidence.value);
    const key = referenceKey(evidence.value, identity);
    if (seen.has(key)) continue;
    seen.add(key);
    if (identity === null) {
      noUsableIdentity += 1;
      continue;
    }
    const matches = recordsForIdentity(index, evidence.value.eventId, identity).filter(
      (record) => evidenceMatchesRecord(evidence.value, record, index.machines),
    );
    if (matches.length === 1 && index.shared.has(key)) {
      unattributed += 1;
      continue;
    }
    references.push(matches);
    for (const record of matches) records.add(record);
  }
  const bounded = engineBounded || finding.evidenceOmitted > 0;
  return {
    records: [...records],
    references,
    counts: {
      ...countScopeReferences(references, noUsableIdentity, bounded),
      ...(unattributed > 0 ? { unattributed } : {}),
    },
  };
}

/**
 * One sentence for each way a record scope falls short of what it was made from, apart from each
 * other and in a fixed order. Empty when it falls short in none. The words follow the scope's
 * KIND: a finding CITES events, a chain is made of entries, and the reason a chain scope can be
 * bounded is its edges, not a diagnosis response. The kind is required so a caller cannot forget
 * it and get a finding's wording for a chain.
 */
export function describeScopeCounts(
  counts: EvtxRecordScopeCounts,
  kind: EvtxRecordScopeKind,
): string[] {
  const chain = kind === "chain";
  const sentences: string[] = [];
  const events = (n: number) =>
    chain
      ? `${formatCount(n)} ${n === 1 ? "event" : "events"} of this chain`
      : `${formatCount(n)} cited ${n === 1 ? "event" : "events"}`;
  const entries = (n: number) =>
    chain
      ? `${formatCount(n)} ${n === 1 ? "entry" : "entries"} of this chain`
      : `${formatCount(n)} cited ${n === 1 ? "entry" : "entries"}`;
  if (counts.notLoaded > 0) {
    sentences.push(`${events(counts.notLoaded)} ${counts.notLoaded === 1 ? "is" : "are"} not loaded.`);
  }
  if (counts.noUsableIdentity > 0) {
    sentences.push(
      `${events(counts.noUsableIdentity)} cannot be matched to a loaded event: no usable record identity.`,
    );
  }
  const unresolved = counts.unresolved ?? 0;
  if (unresolved > 0) {
    // No absence is claimed: the record these name was never looked for, so it may well be loaded.
    sentences.push(
      `${entries(unresolved)} could not be matched to a record because ${unresolved === 1 ? "its timeline item was" : "their timeline items were"} not read.`,
    );
  }
  if (counts.unattributed) {
    const n = counts.unattributed;
    sentences.push(
      `${formatCount(n)} cited ${n === 1 ? "reference is" : "references are"} ambiguous after redaction. No event was selected for ${n === 1 ? "that reference" : "those references"}.`,
    );
  }
  if (counts.ambiguous > 0) {
    sentences.push(
      chain
        ? `${entries(counts.ambiguous)} ${counts.ambiguous === 1 ? "has" : "have"} an ambiguous event identity. Every loaded match is included.`
        : `${formatCount(counts.ambiguous)} cited ${counts.ambiguous === 1 ? "reference matches" : "references match"} more than one loaded event. Every match is included.`,
    );
  }
  if (counts.bounded) {
    sentences.push(
      chain
        ? "Edges were not all loaded, so this chain may include more events."
        : "The diagnosis response is bounded, so this finding may cite more events than were sent.",
    );
  }
  return sentences;
}

/**
 * The record with `id`. Record ids are assigned as indexes when records are merged, so the index
 * is tried first and a scan is only the fallback; the lookup is O(1) in the common case.
 */
export function findRecordById(
  records: readonly EvtxRecord[],
  id: number | null,
): EvtxRecord | null {
  if (id === null) return null;
  const direct = records[id];
  if (direct?.id === id) return direct;
  return records.find((record) => record.id === id) ?? null;
}
