import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, isAnalysisRecordProjected } from "./event-analysis-session";
import { bundleOfSource } from "./evtx-collector-bundle";
import {
  buildEvidenceIndex,
  hasExactTimelineIdentity,
  isWindowsEvent,
  timelineRecordIdentity,
} from "./evtx-insights-data";
import { normalizedProvenance, provenanceAgrees, timelineTextMatches } from "./evtx-origin-text";
import type { EvtxRecord } from "./types";
import type { TimelineOrigin } from "./unified-timeline";

type EventOrigin = Extract<TimelineOrigin, { kind: "event" }>;

function archivedIdentity(record: EvtxRecord) {
  const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
  const file = boundUtf8WithDigest(record.sourceLabel, limit);

  const compact = (value: string | null, foldAscii = false) =>
    value === null ? null : boundUtf8WithDigest(value, limit, foldAscii);
  const bundle = bundleOfSource(record.sourceLabel);
  const machine = normalizedProvenance(record.computer);
  const boundedComputer = boundUtf8WithDigest(record.computer, limit, true);

  // Rust derives provenance from the received record before compacting the log origin.
  const native = {
    file, bundle: compact(bundle), component: compact(normalizedProvenance(record.provider)),
    machine: machine === record.computer ? boundedComputer : compact(machine, true),
  };
  // Transport projection bounds the source and folds provider and computer digests first.
  const projected = {
    file, bundle: file === record.sourceLabel ? bundle : bundleOfSource(file),
    component: normalizedProvenance(boundUtf8WithDigest(record.provider, limit, true)),
    machine: normalizedProvenance(boundedComputer),
  };
  if (native.bundle === projected.bundle && native.component === projected.component &&
      native.machine === projected.machine) return native;
  return isAnalysisRecordProjected(record) ? projected : native;
}

export function archivePeerKey(record: EvtxRecord): string {
  const { file, bundle, component, machine } = archivedIdentity(record);
  return JSON.stringify([record.timestampEpoch, record.eventRecordId, file, bundle, component, machine]);
}

export function archivedIdentityMatches(origin: Extract<TimelineOrigin, { kind: "log" }>, record: EvtxRecord): boolean {
  const { file, bundle, component, machine } = archivedIdentity(record);
  return origin.file === file && origin.source === file && origin.bundle === bundle &&
    origin.component === component && origin.machine === machine;
}

export type OriginResolution =
  | { kind: "notEvent" }
  | { kind: "noUsableIdentity" }
  | { kind: "unresolvedInput" }
  | { kind: "matches"; records: readonly EvtxRecord[] };

/** Session positions include archived text rows and precede any display sorting or filtering. */
export function buildOriginIndex(loaded: readonly EvtxRecord[], inputs?: readonly EvtxRecord[]) {
  let membership: Set<EvtxRecord> | undefined;
  let fields: ReturnType<typeof buildEvidenceIndex> | undefined;
  return {
    inputs,
    has(record: EvtxRecord) {
      return (membership ??= new Set(loaded)).has(record);
    },
    get fields() {
      return (fields ??= buildEvidenceIndex(inputs ?? loaded));
    },
  };
}

function eventId(value: EventOrigin | EvtxRecord): number | null {
  return value.eventIdMissing ? null : value.eventId;
}

function agrees(origin: EventOrigin, record: EvtxRecord, identity: string | null): boolean {
  if (!isWindowsEvent(record) || !Number.isInteger(record.eventRecordId) || record.eventRecordId < 0) return false;
  if (timelineRecordIdentity(record) !== identity) return false;
  // Native sanitization clears unusable numbers. Unsafe IDs can travel as 2^53 with exact text.
  const numeric = identity === null ? 0 : record.eventRecordId;
  if (numeric !== origin.recordId && (Number.isSafeInteger(numeric) || Number.isSafeInteger(origin.recordId))) {
    return false;
  }
  return eventId(origin) === eventId(record)
    && Boolean(origin.providerMissing) === Boolean(record.providerMissing)
    && timelineTextMatches(origin.provider, record.provider, "provider")
    && timelineTextMatches(origin.channel, record.channel, "channel")
    && timelineTextMatches(origin.source, record.sourceLabel, "source")
    && provenanceAgrees(origin.machine, record.computer);
}

export function resolveOriginRecords(
  origin: TimelineOrigin,
  index: ReturnType<typeof buildOriginIndex>,
): OriginResolution {
  if (origin.kind !== "event") return { kind: "notEvent" };
  const { inputOrdinal, recordId, recordIdText } = origin;
  if (!Number.isInteger(recordId) || recordId < 0 || (recordIdText == null && !Number.isSafeInteger(recordId))) {
    return inputOrdinal === undefined ? { kind: "noUsableIdentity" } : { kind: "unresolvedInput" };
  }
  const text = recordIdText ?? String(recordId);
  const identity = recordId === 0 || /^0+$/.test(text) ? null : text;
  if (inputOrdinal !== undefined) {
    if (!Number.isSafeInteger(inputOrdinal) || inputOrdinal < 0) return { kind: "unresolvedInput" };
    const record = index.inputs?.[inputOrdinal];
    if (!record || !agrees(origin, record, identity)) return { kind: "unresolvedInput" };
    if (origin.processId != null && record.processId != null && origin.processId !== record.processId) {
      return { kind: "unresolvedInput" };
    }
    if (recordId === 0) {
      // Native origins preserve explicit zero text separately from a missing XML number.
      if (record.eventRecordId !== 0 || !hasExactTimelineIdentity(record)) return { kind: "unresolvedInput" };
      const raw = record.eventRecordIdText;
      const expected = raw == null ? null : boundUtf8WithDigest(raw, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
      if ((recordIdText ?? null) !== expected) return { kind: "unresolvedInput" };
    }
    return { kind: "matches", records: index.has(record) ? [record] : [] };
  }

  // Field matches are candidates only. Filtering away a competitor cannot establish uniqueness.
  if (identity === null) return { kind: "noUsableIdentity" };
  const records = index.fields.candidates(eventId(origin), identity).filter((row) => agrees(origin, row, identity));
  if (index.inputs !== undefined && records.some((row) => !index.has(row))) return { kind: "unresolvedInput" };
  return { kind: "matches", records };
}

/** Only a verified session position can authorize navigation to a loaded object. */
export function soleRecordForOrigin(
  origin: TimelineOrigin,
  index: ReturnType<typeof buildOriginIndex>,
): EvtxRecord | null {
  if (origin.kind !== "event" || origin.inputOrdinal === undefined) return null;
  const result = resolveOriginRecords(origin, index);
  const record = result.kind === "matches" ? result.records[0] : undefined;
  if (!record || !hasExactTimelineIdentity(record)) return null;
  // The native reply may retain the transport stand-in for an unsafe number.
  return origin.recordId === record.eventRecordId || origin.recordId === 2 ** 53 ? record : null;
}
