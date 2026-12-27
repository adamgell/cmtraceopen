import { describe, expect, it } from "vitest";
import { classifyCoverageGaps } from "./evtx-correlation-gaps";
import { linkCountsByRecord, linkPartnerCounts, recordLinkStatus } from "./evtx-origin-links";
import { buildOriginIndex } from "./evtx-origin-record";
import { originLookup } from "./evtx-origin-scope";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineItem, type TimelineOrigin } from "./unified-timeline";

const original: EvtxRecord = {
  id: 42, eventRecordId: 42, eventRecordIdText: "42", timestamp: "", timestampEpoch: 42_000,
  provider: "Provider", channel: "System", eventId: 100, level: "Information", computer: "DESKTOP-01",
  message: "", eventData: [], rawXml: "", sourceLabel: "same.zip::System.evtx",
};
const twin = { ...original };
const other = { ...original, channel: "Application" };
const first = {
  kind: "event", stableId: "opaque", inputOrdinal: 0, source: original.sourceLabel,
  machine: original.computer, bundle: null, channel: original.channel, provider: original.provider,
  processId: null, eventId: original.eventId, recordId: original.eventRecordId, recordIdText: "42",
} satisfies TimelineOrigin;
const log: TimelineOrigin = {
  kind: "log", file: "C:\\Logs\\a.log", component: null, line: 3,
  source: "a.cpp", machine: null, bundle: null, recordId: 3,
};
const pair = { left: first.stableId, right: timelineOriginId(log) };
const partners = linkPartnerCounts([pair, { left: pair.right, right: pair.left }, { left: pair.left, right: pair.left }]);
const complete = { edgeInputComplete: true, scanComplete: true, gaps: classifyCoverageGaps([], 0) };

function links(origins: TimelineOrigin[], records: EvtxRecord[], inputs = records, options = complete) {
  const items = [...origins, log].map((origin): TimelineItem => ({
    origin, timestampMs: 42_000, severity: "info", message: "",
  }));
  return linkCountsByRecord(partners, originLookup(items, []), buildOriginIndex(records, inputs), { ...options, records });
}

describe("archive record link counts", () => {
  it("counts a partner once for the verified copy after reordering", () => {
    const result = links([first], [twin, original], [original, twin]);
    expect(recordLinkStatus(result, original)).toEqual({ kind: "linked", count: 1, atLeast: false });
    expect(recordLinkStatus(result, twin)).toEqual({ kind: "none" });
  });

  it("keeps even a single field-only candidate unknown", () => {
    const { inputOrdinal: _position, ...fieldOnly } = first;
    const result = links([fieldOnly], [original, other]);
    expect(recordLinkStatus(result, original)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "none" });
  });

  it("does not count a sanitized numeric match as a verified identity", () => {
    const conflict = { ...original, eventRecordIdText: "43" };
    const result = links([first], [conflict, other]);
    expect(recordLinkStatus(result, conflict)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "none" });
  });

  it("keeps both the contradictory slot and the claimed source unknown", () => {
    const result = links([first], [other, original]);
    expect(recordLinkStatus(result, other)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, original)).toEqual({ kind: "unknown" });
  });

  it("keeps a reloaded copy unknown when the submitted original was cleared", () => {
    const result = links([first], [twin, other], [original, other]);
    expect(recordLinkStatus(result, twin)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "none" });
  });

  it("does not attribute a shared ID to the remaining visible copy", () => {
    const result = links([first, { ...first, inputOrdinal: 1 }], [twin, other], [original, twin, other]);
    expect(recordLinkStatus(result, twin)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "none" });
  });

  it("limits an attributed gap to the copy it names", () => {
    const copy = { ...first, stableId: "copy", inputOrdinal: 1 };
    const rows = [original, twin, other];
    const gaps = classifyCoverageGaps([{ source: copy.stableId }], 1);
    const result = links([first, copy], rows, rows, { ...complete, gaps });
    expect(recordLinkStatus(result, original)).toEqual({ kind: "linked", count: 1, atLeast: false });
    expect(recordLinkStatus(result, twin)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "none" });
  });

  it.each([
    { ...complete, scanComplete: false },
    { ...complete, gaps: classifyCoverageGaps([{ source: "correlation" }], 1) },
  ])("reports lower bounds and withholds absence on incomplete coverage %#", (options) => {
    const rows = [original, other];
    const result = links([first], rows, rows, options);
    expect(recordLinkStatus(result, original)).toEqual({ kind: "linked", count: 1, atLeast: true });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "unknown" });
  });

  it.each([100, 1_000])("bounds event ID reads for %i distinct unresolved inputs", (size) => {
    let reads = 0;
    const origins = new Map<string, TimelineOrigin>();
    const rows = Array.from({ length: size }, (_, i): EvtxRecord => {
      const stableId = `unavailable-${i}`;
      origins.set(stableId, {
        ...first, stableId, inputOrdinal: i,
        get eventId() { reads++; return i; },
      });
      return { ...original, id: i, get eventId() { reads++; return size + i; } };
    });
    const zero = { ...original, eventId: 0 };
    const missing = { ...original, eventId: 0, eventIdMissing: true };
    const records = [...rows, zero, missing];
    const counts = new Map(Array.from(origins.keys(), (id) => [id, 1] as const));
    const result = linkCountsByRecord(counts, origins, buildOriginIndex(records), { ...complete, records });

    expect(result.counts.size).toBe(0);
    expect(result.unknownRecords.size).toBe(2);
    expect(recordLinkStatus(result, zero)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, missing)).toEqual({ kind: "unknown" });
    const firstRow = rows[0];
    if (!firstRow) throw new Error("Expected a performance fixture row");
    expect(recordLinkStatus(result, firstRow)).toEqual({ kind: "none" });
    expect(reads).toBeLessThanOrEqual(8 * (records.length + origins.size));
  });

  it.each(["Unknown", "\u0085 "])("keeps a compatible row with missing computer evidence unknown for an unresolved gap %#", (computer) => {
    const missing = { ...original, computer };
    const differentHost = { ...original, computer: "DESKTOP-02" };
    const differentChannel = { ...other, computer };
    const records = [original, missing, differentHost, differentChannel];
    const unresolved = { ...first, stableId: "unresolved", inputOrdinal: records.length };
    const gaps = classifyCoverageGaps([{ source: unresolved.stableId }], 1);
    const result = links([first, unresolved], records, records, { ...complete, gaps });
    expect(recordLinkStatus(result, original)).toEqual({ kind: "linked", count: 1, atLeast: true });
    expect(recordLinkStatus(result, differentHost)).toEqual({ kind: "none" });
    expect(recordLinkStatus(result, differentChannel)).toEqual({ kind: "none" });
    expect(recordLinkStatus(result, missing)).toEqual({ kind: "unknown" });
  });

  it("limits a missing event ID wildcard to its compatible source", () => {
    const missing = { ...first, stableId: "missing", inputOrdinal: 3, eventId: 0, eventIdMissing: true };
    const zero = { ...original, eventId: 0 };
    const records = [original, zero, other];
    const gaps = classifyCoverageGaps([{ source: missing.stableId }], 1);
    const result = links([first, missing], records, records, { ...complete, gaps });
    expect(recordLinkStatus(result, original)).toEqual({ kind: "linked", count: 1, atLeast: true });
    expect(recordLinkStatus(result, zero)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "none" });
  });

  it("withholds even a positive count when unseen edges could veto the pair", () => {
    const rows = [original, other];
    const result = links([first], rows, rows, { ...complete, edgeInputComplete: false });
    expect(result.counts.size).toBe(0);
    expect(recordLinkStatus(result, original)).toEqual({ kind: "unknown" });
    expect(recordLinkStatus(result, other)).toEqual({ kind: "unknown" });
  });
});
