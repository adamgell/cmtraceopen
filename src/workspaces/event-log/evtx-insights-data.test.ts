import { describe, expect, it, vi } from "vitest";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { appendEventLogAnalysisChunk } from "../../lib/commands";
import {
  buildEventLogAnalysisSession,
  EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT,
  EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
} from "./event-analysis-session";
import { countByLevel, countScopeReferences, EVTX_LEVELS } from "./evtx-filter";
import {
  buildEvidenceIndex,
  buildSameIdSeries,
  describeScopeCounts,
  DIAGNOSIS_PROJECTION_GAP_SOURCE,
  eventEvidenceLabel,
  findRecordById,
  findingForRecord,
  formatCount,
  neighborRecordId,
  scopeForFinding,
  summarizeRecords,
  summaryIsBounded,
} from "./evtx-insights-data";
import type { DiagnosisFinding, DiagnosisSummary, EvtxRecord } from "./types";

vi.mock("../../lib/commands", async (importOriginal) => ({
  ...await importOriginal<typeof import("../../lib/commands")>(),
  createEventLogAnalysisSession: async () => ({ sessionId: "analysis-session" }),
  appendEventLogAnalysisChunk: vi.fn(),
  finalizeEventLogAnalysisSession: vi.fn(),
  queryEventLogAnalysisTimeline: vi.fn(),
  diagnoseEventLogAnalysisSession: vi.fn(),
}));

function record(id: number, overrides: Partial<EvtxRecord> = {}): EvtxRecord {
  return {
    id,
    eventRecordId: 1000 + id,
    timestamp: "",
    timestampEpoch: id * 1000,
    provider: "P",
    channel: "Application",
    eventId: 100,
    level: "Information",
    computer: "PC-1",
    message: "",
    eventData: [],
    rawXml: "",
    sourceLabel: "a.evtx",
    ...overrides,
  };
}

describe("summarizeRecords", () => {
  it("keeps a missing Event ID in totals but out of zero counts and evidence", () => {
    const zero = record(1, { eventId: 0 });
    const missing = record(2, { eventId: 0, eventIdMissing: true, level: "Warning", eventRecordId: 1001 });
    const rows = [missing, zero];
    const summary = summarizeRecords(rows);
    expect(summary.total).toBe(2);
    expect(summary.levelMix).toEqual([{ level: "Warning", count: 1 }, { level: "Information", count: 1 }]);
    expect.soft(summary.topEventIds).toEqual([{ eventId: 0, count: 1 }]);
    expect.soft(buildSameIdSeries(rows, zero, 2)).toEqual({ occurrences: 1, bins: [1, 0], firstEpoch: 1000 });
    expect.soft(buildSameIdSeries(rows, missing, 2)).toEqual({ occurrences: 0, bins: [], firstEpoch: null });
    const finding = findingWith(evidence({ inputRecordIndex: 1, eventId: 0 }));
    expect(findingForRecord([finding], zero, rows)).toBe(finding);
    expect(findingForRecord([finding], missing, rows)).toBeNull();
    expect(scopeForFinding(finding, rows, false).records).toEqual([zero]);
  });

  it("counts levels most severe first and ranks IDs by count then ID", () => {
    const summary = summarizeRecords([
      record(1, { level: "Warning", eventId: 7 }),
      record(2, { level: "Critical", eventId: 7 }),
      record(3, { level: "Warning", eventId: 3 }),
      record(4, { level: "Warning", eventId: 3 }),
    ]);
    expect(summary.total).toBe(4);
    expect(summary.levelMix).toEqual([
      { level: "Critical", count: 1 },
      { level: "Warning", count: 3 },
    ]);
    expect(summary.topEventIds).toEqual([
      { eventId: 3, count: 2 },
      { eventId: 7, count: 2 },
    ]);
  });
});

describe("summarizeRecords level mix", () => {
  const all = EVTX_LEVELS.flatMap((level, index) =>
    Array.from({ length: index + 1 }, (_, copy) => record(index * 10 + copy, { level })),
  );

  it("lists the levels in EVTX_LEVELS order and omits a level with no records", () => {
    expect(summarizeRecords(all).levelMix.map((entry) => entry.level)).toEqual([...EVTX_LEVELS]);
    expect(
      summarizeRecords(all.filter((r) => r.level !== "Warning")).levelMix.map((entry) => entry.level),
    ).toEqual(["Critical", "Error", "Information", "Verbose"]);
  });

  it("counts exactly what the filter row's toggles count", () => {
    const counts = countByLevel(all);
    for (const entry of summarizeRecords(all).levelMix) expect(entry.count).toBe(counts[entry.level]);
  });
});

describe("buildSameIdSeries", () => {
  it("bins a recovered Windows UTC match and uses it as the first occurrence", () => {
    const selected = record(1, { eventId: 0, timestampEpoch: null, timestamp: "1970-01-01T00:00:01Z" });
    const rows = [
      selected,
      record(2, { eventId: 0, timestampEpoch: 5000, timestamp: "1970-01-01T00:00:00Z" }),
      record(3, { eventId: 0, timestampEpoch: null, timestamp: "1970-01-01T00:00:03-00:00" }),
      record(4, { eventId: 0, timestampEpoch: null, timestamp: "2026-02-30T00:00:00Z" }),
      record(5, { eventId: 0, eventIdMissing: true, timestampEpoch: null, timestamp: "1970-01-01T00:00:02Z" }),
    ];
    expect(buildSameIdSeries(rows, selected, 2)).toEqual({ occurrences: 4, bins: [1, 1], firstEpoch: 1000 });
  });

  it("spans recovered Windows UTC times from other IDs without extending the range for archived text", () => {
    const selected = record(1, { timestampEpoch: 5000 });
    const rows = [
      selected,
      record(2, { eventId: 200, timestampEpoch: null, timestamp: "1970-01-01T00:00:01Z" }),
      record(3, { eventId: 300, timestampEpoch: null, timestamp: "1970-01-01T00:00:09Z" }),
      record(4, { originKind: "log", timestampEpoch: null, timestamp: "1970-01-01T01:00:00Z" }),
    ];
    expect(buildSameIdSeries(rows, selected, 4)).toEqual({ occurrences: 1, bins: [0, 0, 1, 0], firstEpoch: 5000 });
  });

  it("bins only records with a usable timestamp and never counts the rest as bin 0", () => {
    const selected = record(1, { timestampEpoch: 1000 });
    const window = [
      selected,
      record(2, { timestampEpoch: 5000 }),
      record(3, { timestampEpoch: null }),
      record(4, { timestampEpoch: Number.NaN }),
      record(5, { timestampEpoch: 9000, eventId: 999 }),
    ];
    const series = buildSameIdSeries(window, selected, 4);
    expect(series.occurrences).toBe(4);
    expect(series.bins.reduce((a, b) => a + b, 0)).toBe(2);
    expect(series.bins[0]).toBe(1);
    expect(series.firstEpoch).toBe(1000);
  });

  it("matches on the provider as well as the event ID", () => {
    const selected = record(1);
    const series = buildSameIdSeries([selected, record(2, { provider: "Other" })], selected);
    expect(series.occurrences).toBe(1);
  });

  it("bins epoch zero and counts undated matches without binning them", () => {
    const epoch = record(1, { timestampEpoch: 0 });
    const missing = record(2, { timestampEpoch: null });
    expect(buildSameIdSeries([missing, epoch], epoch, 2)).toEqual({
      occurrences: 2,
      bins: [1, 0],
      firstEpoch: 0,
    });
  });

  it("returns no bins and no first time when no match has a usable timestamp", () => {
    const selected = record(1, { timestampEpoch: null });
    expect(buildSameIdSeries([selected], selected)).toEqual({
      occurrences: 1,
      bins: [],
      firstEpoch: null,
    });
  });

  it("puts a single instant in the first bin", () => {
    const selected = record(1, { timestampEpoch: 4000 });
    const series = buildSameIdSeries([selected], selected, 4);
    expect(series.bins).toEqual([1, 0, 0, 0]);
  });
});

describe("neighborRecordId", () => {
  const ordered = [record(1), record(2), record(3)];
  it("steps through the list and stops at the ends", () => {
    expect(neighborRecordId(ordered, 2, -1)).toBe(1);
    expect(neighborRecordId(ordered, 2, 1)).toBe(3);
    expect(neighborRecordId(ordered, 1, -1)).toBeNull();
    expect(neighborRecordId(ordered, 3, 1)).toBeNull();
  });
  it("has no neighbor for a hidden or absent selection", () => {
    expect(neighborRecordId(ordered, 99, 1)).toBeNull();
    expect(neighborRecordId(ordered, null, 1)).toBeNull();
  });
});

const evidence = (overrides: Record<string, unknown>) => ({
  kind: "event" as const,
  value: {
    inputRecordIndex: null as number | null,
    source: "a.evtx",
    provider: "P",
    eventId: 100,
    recordId: 1001,
    ...overrides,
  },
});

function findingWith(...refs: ReturnType<typeof evidence>[]): DiagnosisFinding {
  return {
    findingId: "f",
    class: "confirmedFailure",
    severity: "error",
    confidence: "high",
    title: "t",
    summary: "s",
    evidence: refs,
    evidenceOmitted: 0,
    coverageGaps: [],
    recommendedChecks: [],
  };
}

describe("findingForRecord", () => {
  it("uses the first exact citation in display order and keeps the host masked in the label", () => {
    const remote = record(1, { computer: "LAB-PC-07", sourceLabel: "Remote: LAB-PC-07" });
    const twin = { ...remote, id: 2, computer: "LAB-PC-08", sourceLabel: "Remote: LAB-PC-08" };
    const rows = [twin, remote];
    const label = { machine: "[host:0123456789abcdef]", source: "Remote: [redacted]" };
    const ref = evidence({ ...label, inputRecordIndex: 1 });
    const first = findingWith(ref);
    const second = { ...first, findingId: "second" };
    const uncertain = findingWith(evidence({ ...label, inputRecordIndex: null }));
    expect(findingForRecord([uncertain, first, second], remote, rows)).toBe(first);
    expect(findingForRecord([first], twin, rows)).toBeNull();
    expect(scopeForFinding(first, rows, false).records).toEqual([remote]);
    expect(eventEvidenceLabel(ref.value, true)).not.toContain(remote.computer);
  });

  it("retains the submitted row when transport bounds the identities of an oversized event", async () => {
    const longProvider = `Microsoft-Windows-${"Very".repeat(80)}-Provider`;
    const rec = record(1, {
      provider: longProvider,
      channel: `${longProvider}/Admin`,
      computer: "Lab-PC-07".repeat(40),
      sourceLabel: `bundle/${"x".repeat(300)}/System.evtx`,
      rawXml: "x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT),
    });
    await buildEventLogAnalysisSession({ records: [rec], entries: [], coverageGaps: [] });
    const input = vi.mocked(appendEventLogAnalysisChunk).mock.calls[0]?.[1]?.[0];
    if (!input) throw new Error("Expected a projected event record");
    expect(input.originalSerializedBytes).toBeGreaterThan(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    const { provider, channel, computer, sourceLabel } = input.record;
    expect(sourceLabel).toBe(boundUtf8WithDigest(rec.sourceLabel, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT));
    for (const [sent, raw] of [[provider, rec.provider], [channel, rec.channel], [computer, rec.computer]]) {
      expect(sent).toBe(boundUtf8WithDigest(raw, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, true));
    }
    expect(sourceLabel).not.toBe(boundUtf8WithDigest(rec.sourceLabel, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, true));
    const finding = findingWith(evidence({ inputRecordIndex: 0, provider, channel, machine: computer, source: sourceLabel }));
    expect(scopeForFinding(finding, [rec], false).records[0]).toBe(rec);
    expect(findingForRecord([finding], rec, [rec])).toBe(finding);
    expect(findingForRecord([finding], input.record, [rec])).toBeNull();
  });
});

describe("eventEvidenceLabel", () => {
  it("falls back from the record id text to the fallback identity to the record id", () => {
    const base = { inputRecordIndex: null, source: "a", provider: "P", eventId: 1, recordId: 0 } as const;
    expect(eventEvidenceLabel({ ...base, recordIdText: "9" }, false)).toBe("1 · P · record 9");
    expect(eventEvidenceLabel({ ...base, fallbackIdentity: "0123456789" }, false)).toBe(
      "1 · P · ref 01234567",
    );
    expect(eventEvidenceLabel(base, false)).toBe("1 · P · no record ID");
    expect(eventEvidenceLabel({ ...base, recordId: 4 }, false)).toBe("1 · P · record 4");
  });
});

describe("formatCount", () => {
  it("uses the locale's thousands separator like the status bar", () => {
    expect(formatCount(1331)).toBe((1331).toLocaleString());
  });
});

describe("findRecordById", () => {
  it("finds a record by index and falls back to a scan when ids are not indexes", () => {
    const records = [record(0), record(1), record(7)];
    expect(findRecordById(records, 1)).toBe(records[1]);
    expect(findRecordById(records, 7)).toBe(records[2]);
    expect(findRecordById(records, 99)).toBeNull();
    expect(findRecordById(records, null)).toBeNull();
  });
});

describe("event record identity", () => {
  it("indexes native timeline compaction of decimal text on unprojected events", async () => {
    const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
    const exact = "1001".padStart(limit, "0");
    const over = `0${exact}`;
    const records = [
      record(1, { eventRecordIdText: exact }),
      record(2, { eventRecordId: 1001, eventRecordIdText: over }),
    ];
    const append = vi.mocked(appendEventLogAnalysisChunk);
    const start = append.mock.calls.length;
    await buildEventLogAnalysisSession({ records, entries: [], coverageGaps: [] });
    const sent = append.mock.calls.slice(start).flatMap(([, chunk]) => chunk ?? []);
    expect(sent.map(({ record, originalSerializedBytes }) => [
      record.eventRecordIdText, originalSerializedBytes,
    ])).toEqual([[exact, null], [over, null]]);

    const index = buildEvidenceIndex(records);
    expect.soft(index.candidates(100, exact)).toEqual([records[0]]);
    expect.soft(index.candidates(100, boundUtf8WithDigest(over, limit))).toEqual([records[1]]);
    expect.soft(index.candidates(100, over)).toEqual([]);
    expect.soft(index.candidates(100, "1001")).toEqual([]);
  });

  it("indexes the numeric identity retained after transport projects oversized decimal text", async () => {
    const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
    const exact = "1001".padStart(limit, "0");
    const safe = `0${exact}`;
    const unsafe = "18446744073709551615".padStart(limit + 1, "0");
    const rawXml = "x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    const records = [
      record(1),
      record(2, { eventRecordId: 1001, eventRecordIdText: safe, rawXml }),
      record(3, { eventRecordId: Number(unsafe), eventRecordIdText: unsafe, rawXml }),
      record(4, { eventRecordId: 1001, eventRecordIdText: exact }),
    ];
    const append = vi.mocked(appendEventLogAnalysisChunk);
    const start = append.mock.calls.length;
    await buildEventLogAnalysisSession({ records, entries: [], coverageGaps: [] });
    const sent = append.mock.calls.slice(start).flatMap(([, chunk]) => chunk ?? []);
    expect(sent.map(({ record, originalSerializedBytes }) => [
      record.eventRecordId, record.eventRecordIdText, originalSerializedBytes !== null,
    ])).toEqual([
      [1001, undefined, false],
      [1001, boundUtf8WithDigest(safe, limit), true],
      [Number.MAX_SAFE_INTEGER + 1, boundUtf8WithDigest(unsafe, limit), true],
      [1001, exact, false],
    ]);

    const index = buildEvidenceIndex(records);
    const ids = (text: string) => index.candidates(100, text).map((row) => row.id);
    expect.soft(ids("1001")).toEqual([1, 2]);
    expect.soft(ids(exact)).toEqual([4]);
    expect.soft(ids(safe)).toEqual([]);
    expect.soft(ids(unsafe)).toEqual([]);
    expect.soft(ids(String(Number.MAX_SAFE_INTEGER + 1))).toEqual([]);
  });

  it("withholds a safe decimal citation for an unsafe numeric input at the cited position", () => {
    const row = record(1, { eventRecordId: Number.MAX_SAFE_INTEGER + 1, eventRecordIdText: "1001" });
    const finding = findingWith(evidence({ inputRecordIndex: 0, recordId: 1001, recordIdText: "1001" }));
    expect.soft(findingForRecord([finding], row, [row])).toBeNull();
    expect(scopeForFinding(finding, [row], false)).toMatchObject({
      records: [], references: [], counts: { unattributed: 1, notLoaded: 0 },
    });
  });

  it("keeps exact decimal text distinct even when the numeric IDs coincide", () => {
    const texts = ["1001", "0001001", "9007199254740992", "9007199254740993", "18446744073709551615"];
    const rows = texts.map((text, id) => record(id, { eventRecordId: Number(text), eventRecordIdText: text }));
    const index = buildEvidenceIndex(rows);
    for (const [i, text] of texts.entries()) {
      const candidates = index.candidates(100, text);
      expect(candidates).toHaveLength(1);
      expect(candidates[0]).toBe(rows[i]);
    }
  });

  it("keeps rewritten competitors in input order only under the native numeric identity", () => {
    const conflict = record(3, { eventRecordId: 1001, eventRecordIdText: "1002" });
    const numeric = record(1);
    const padded = record(4, { eventRecordId: 1001, eventRecordIdText: " 1002" });
    const exact = record(2, { eventRecordId: 1001, eventRecordIdText: "1001" });
    const rows = [conflict, numeric, padded, exact];
    const index = buildEvidenceIndex(rows);
    expect(index.candidates(100, "1001")).toEqual(rows);
    expect(index.candidates(100, "1002")).toEqual([]);
    const finding = findingWith(evidence({ inputRecordIndex: 0 }));
    expect(scopeForFinding(finding, rows, false).records).toEqual([]);
  });

  it("separates EventID zero from absent EventID and excludes archived logs", () => {
    const zero = record(1, { eventId: 0 });
    const missing = record(2, { eventId: 0, eventIdMissing: true, eventRecordId: 1001 });
    const log = record(3, { eventId: 0, originKind: "log", eventRecordId: 1001 });
    const index = buildEvidenceIndex([missing, log, zero]);
    expect(index.candidates(0, "1001")).toEqual([zero]);
    expect(index.candidates(null, "1001")).toEqual([missing]);
  });

  it("withholds unnumbered, unsendable and unsafe identities without usable exact text", () => {
    const unsafe = Number.MAX_SAFE_INTEGER + 1;
    const index = buildEvidenceIndex([
      record(1, { eventRecordId: 0, eventRecordIdText: "0" }),
      record(2, { eventRecordId: 0 }),
      record(3, { eventRecordId: 0, eventRecordIdText: "1001" }),
      record(4, { eventRecordId: unsafe }),
      record(5, { eventRecordId: unsafe, eventRecordIdText: "1001" }),
      record(6, { eventRecordId: unsafe, eventRecordIdText: "18446744073709551616" }),
    ]);
    for (const text of ["0", "1001", String(unsafe), "18446744073709551616"]) {
      expect(index.candidates(100, text)).toEqual([]);
    }
  });
});

describe("native diagnosis record links", () => {
  it("links the failure when a 100-event preview omits it and the masking host", () => {
    const machine = "[host:4c4889193dc44f6a]";
    const raw = "y".repeat(4200) + " server";
    const provider = raw.replace("server", "[host:7294d77db181ded2]");
    const failure = record(1, { computer: "upn", provider: raw, message: "failure" });
    const success = record(2, { computer: "upn", eventRecordId: 1001, provider, message: "success" });
    const earlier = Array.from({ length: 99 }, (_, i) => record(i + 3, { computer: "upn" }));
    const submitted = [record(0, { originKind: "log" }), ...earlier, success, failure, record(102, { computer: "server" })];
    const preview: DiagnosisSummary["events"] = [...earlier, success].map((row, i) => ({
      family: "mdmEnrollment", findings: [], errorTokens: [],
      evidence: [evidence({ inputRecordIndex: i + 1, recordId: row.eventRecordId, provider: row.provider, machine })],
    }));
    expect(preview).toHaveLength(100);
    expect(preview.some((event) => event.evidence.some((ref) => ref.kind === "event" && ref.value.inputRecordIndex === 101))).toBe(false);
    const finding = findingWith(evidence({ inputRecordIndex: 101, provider, machine }));
    const scope = scopeForFinding(finding, submitted, true);
    expect.soft(scope.records).toEqual([failure]);
    expect.soft(scope.references).toEqual([[failure]]);
    expect.soft(scope.counts).toMatchObject({ bounded: true, ambiguous: 0, notLoaded: 0 });
    expect.soft(findingForRecord([finding], success, submitted)).toBeNull();
    expect(findingForRecord([finding], failure, submitted)).toBe(finding);
  });

  it("keeps identical display references distinct by input position and counts only a pruned citation as missing", () => {
    const a = record(9, { eventRecordId: 1001 });
    const b = record(8, { eventRecordId: 1001 });
    const submitted = [b, a];
    const first = evidence({ inputRecordIndex: 1 });
    const second = evidence({ inputRecordIndex: 0 });
    const finding = { ...findingWith(first, second, first), evidenceOmitted: 1 };
    const scope = scopeForFinding(finding, submitted, false);
    expect.soft(scope.records).toEqual([a, b]);
    expect.soft(scope.references).toEqual([[a], [b]]);
    expect.soft(scope.counts).toMatchObject({ notLoaded: 0, ambiguous: 0, bounded: true });
    const pruned = scope.references.map((rows) => rows.filter((row) => row !== a));
    expect(countScopeReferences(pruned, 0, true)).toMatchObject({ notLoaded: 1, ambiguous: 0, bounded: true });
  });

  it.each([undefined, "1001"])(
    "withholds a numbered citation carrying a fallback identity with decimal text %s",
    (recordIdText) => {
      const row = record(1);
      const submitted = [row];
      const coordinates = { inputRecordIndex: 0, ...(recordIdText === undefined ? {} : { recordIdText }) };
      const valid = findingWith(evidence(coordinates));
      expect(findingForRecord([valid], row, submitted)).toBe(valid);
      expect(scopeForFinding(valid, submitted, false).records).toEqual([row]);

      for (const fallbackIdentity of ["abcdef0123456789", "abcdef0123456789".repeat(4)]) {
        const conflict = findingWith(evidence({ ...coordinates, fallbackIdentity }));
        const scope = scopeForFinding(conflict, submitted, false);
        expect.soft(findingForRecord([conflict], row, submitted)).toBeNull();
        expect.soft(scope.records).toEqual([]);
        expect.soft(scope.references).toEqual([]);
        expect.soft(scope.counts).toMatchObject({ unattributed: 1, notLoaded: 0, ambiguous: 0 });
      }
    },
  );

  it("counts repeated unresolved positions once without merging unknown positions by display text", () => {
    const submitted = [record(1), record(2), record(3)];
    // Both numbered positions conflict with the cited 1001. Row zero matches its display coordinates.
    const unresolved = (...positions: (number | null)[]) => {
      const finding = findingWith(...positions.map((inputRecordIndex) => evidence({ inputRecordIndex })));
      const scope = scopeForFinding(finding, submitted, false);
      expect(scope.records).toEqual([]);
      expect(scope.references).toEqual([]);
      expect(scope.counts).toMatchObject({ notLoaded: 0, ambiguous: 0 });
      expect(findingForRecord([finding], submitted[0], submitted)).toBeNull();
      return scope.counts.unattributed;
    };
    expect.soft(unresolved(1, 1)).toBe(1);
    expect.soft(unresolved(1, 2, 1)).toBe(2);
    expect.soft(unresolved(null, null)).toBe(2);
    expect(unresolved(1, null, 1, null)).toBe(3);
  });

  it("links a zero coordinate only with an exact position and a native fallback identity", () => {
    const row = record(1, { eventRecordId: 0, eventRecordIdText: "0" });
    const submitted = [row];
    const hash = "abcdef0123456789".repeat(4);
    const valid = { inputRecordIndex: 0, recordId: 0, recordIdText: "0", fallbackIdentity: hash };
    const finding = findingWith(evidence(valid));
    expect(scopeForFinding(finding, submitted, false).records).toEqual([row]);
    expect(findingForRecord([finding], row, submitted)).toBe(finding);
    for (const fallbackIdentity of [
      "abcdef0123456789", hash.slice(1), hash + "0", hash.toUpperCase(), "g" + hash.slice(1),
      hash + "\n", hash.replace("abcdef", "[host:7294d77db181ded2]"),
    ]) {
      const masked = findingWith(evidence({ ...valid, fallbackIdentity }));
      const scope = scopeForFinding(masked, submitted, false);
      expect.soft(scope.records, fallbackIdentity).toEqual([]);
      expect.soft(scope.references, fallbackIdentity).toEqual([]);
      expect.soft(scope.counts, fallbackIdentity).toMatchObject({ unattributed: 1, notLoaded: 0 });
      expect.soft(findingForRecord([masked], row, submitted), fallbackIdentity).toBeNull();
    }
    for (const change of [{ inputRecordIndex: null }, { fallbackIdentity: null }, { recordIdText: "1" }, { recordId: 1 }]) {
      const uncertain = findingWith(evidence({ ...valid, ...change }));
      expect(scopeForFinding(uncertain, submitted, false).counts).toMatchObject({ unattributed: 1, notLoaded: 0 });
      expect(findingForRecord([uncertain], row, submitted)).toBeNull();
    }
  });

  it("does not transfer a link to a detached record with the same ID and fields", () => {
    const submitted = [record(1)];
    const finding = findingWith(evidence({ inputRecordIndex: 0 }));
    const selected = submitted[0];
    selected.id = 37;
    expect(findingForRecord([finding], selected, submitted)).toBe(finding);
    expect(findingForRecord([finding], { ...selected }, submitted)).toBeNull();
  });

  it.each([null, undefined, -1, 0.5, 1, Number.MAX_SAFE_INTEGER + 1])(
    "withholds an uncertain input position (%s) even with a unique display match",
    (inputRecordIndex) => {
      const row = record(1);
      const ref = evidence(inputRecordIndex === undefined ? {} : { inputRecordIndex });
      const finding = findingWith(ref);
      const scope = scopeForFinding(finding, [row], false);
      expect.soft(findingForRecord([finding], row, [row])).toBeNull();
      expect.soft(scope.records).toEqual([]);
      expect.soft(scope.references).toEqual([]);
      expect.soft(scope.counts).toMatchObject({ unattributed: 1, notLoaded: 0, ambiguous: 0 });
      const text = describeScopeCounts(scope.counts, "finding").join(" ");
      expect.soft(text).toMatch(/ambiguous|cannot be attributed|could not be attributed/i);
      expect(text).not.toMatch(/not loaded|every match is included/i);
    },
  );

  it.each([
    record(2),
    record(2, { eventRecordId: 1001, eventId: 7 }),
    record(2, { eventRecordId: 1001, eventIdMissing: true }),
    record(2, { eventRecordId: 1001, originKind: "log" }),
  ])("does not search for a substitute after a conflicting or reordered input", (conflict) => {
    const matching = record(1);
    const submitted = [conflict, matching];
    const finding = findingWith(evidence({ inputRecordIndex: 0 }));
    const scope = scopeForFinding(finding, submitted, false);
    expect.soft(scope.records).toEqual([]);
    expect.soft(scope.counts).toMatchObject({ unattributed: 1, notLoaded: 0 });
    expect.soft(findingForRecord([finding], matching, submitted)).toBeNull();
    expect(findingForRecord([finding], conflict, submitted)).toBeNull();
  });
});

describe("scopeForFinding", () => {
  const find = (finding: DiagnosisFinding, rows: EvtxRecord[], bounded = false) =>
    scopeForFinding(finding, rows, bounded);
  const names = (list: EvtxRecord[]) => list.map((r) => r.id);

  it("withholds a contradictory unsafe EventRecordID even at the correct input position", () => {
    const recordIdText = "9007199254740996";
    const row = record(1, { eventRecordId: Number("9007199254740994"), eventRecordIdText: recordIdText });
    const submitted = [row];
    const finding = findingWith(evidence({ inputRecordIndex: 0, recordId: Number(recordIdText), recordIdText }));
    const scope = find(finding, submitted);
    expect.soft(scope.records).toEqual([]);
    expect.soft(scope.references).toEqual([]);
    expect.soft(scope.counts).toMatchObject({ unattributed: 1, notLoaded: 0, ambiguous: 0 });
    expect(findingForRecord([finding], row, submitted)).toBeNull();
  });

  it.each(["omitted", "null"])("withholds an unsafe citation with %s record ID text", (kind) => {
    const text = "9007199254740992";
    const row = record(1, { eventRecordId: Number(text), eventRecordIdText: text });
    const submitted = [row];
    const ref = { inputRecordIndex: 0, recordId: Number("9007199254740993") };
    expect(ref.recordId).toBe(row.eventRecordId);
    const finding = findingWith(evidence(kind === "omitted" ? ref : { ...ref, recordIdText: null }));
    const scope = find(finding, submitted);
    expect.soft(scope.records).toEqual([]);
    expect.soft(scope.references).toEqual([]);
    expect.soft(scope.counts).toMatchObject({ unattributed: 1, notLoaded: 0, ambiguous: 0 });
    expect(findingForRecord([finding], row, submitted)).toBeNull();
  });

  it.each(["9007199254740993", "18446744073709551615", "0001001"])(
    "preserves exact EventRecordID text %s in both directions",
    (text) => {
      const recordId = Number(text);
      const row = record(1, { eventRecordId: recordId, eventRecordIdText: text });
      const ref = { inputRecordIndex: 0, recordId, recordIdText: text };
      const finding = findingWith(evidence(ref));
      expect(find(finding, [row]).records[0]).toBe(row);
      expect(findingForRecord([finding], row, [row])).toBe(finding);
      const changed = findingWith(evidence({ ...ref, recordIdText: String(recordId) }));
      expect(find(changed, [row]).records).toEqual([]);
      expect(findingForRecord([changed], row, [row])).toBeNull();
    },
  );

  it.each([
    { eventRecordId: 1001, eventRecordIdText: " 1001" },
    { eventRecordId: 1001, eventRecordIdText: "000" },
    { eventRecordId: 1001, eventRecordIdText: "1002" },
    { eventRecordId: 1001, eventRecordIdText: "invalid" },
    { eventRecordId: 1001, eventRecordIdText: "" },
    { eventRecordId: Number.MAX_SAFE_INTEGER + 1, eventRecordIdText: null },
    { eventRecordId: Number("18446744073709551616"), eventRecordIdText: "18446744073709551616" },
  ])("withholds malformed input coordinates even at the cited position %j", (coords) => {
    const row = record(1, coords);
    const finding = findingWith(evidence({ inputRecordIndex: 0, recordId: coords.eventRecordId, recordIdText: coords.eventRecordIdText }));
    const scope = find(finding, [row]);
    expect(scope.references).toEqual([]);
    expect(scope.counts).toMatchObject({ unattributed: 1, notLoaded: 0 });
    expect(findingForRecord([finding], row, [row])).toBeNull();
  });

  it("ignores evidence that is not an event and does not count it", () => {
    const finding = findingWith(evidence({ inputRecordIndex: 0, recordId: 1001 }));
    finding.evidence = [
      ...finding.evidence,
      { kind: "textLog", value: { source: "s", filePath: "f", lineNumber: 1, entryId: 1 } },
      { kind: "dsregcmdRaw", value: "raw" },
    ];
    const scope = find(finding, [record(1)]);
    expect(names(scope.records)).toEqual([1]);
    expect(scope.counts).toEqual({ notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false });
  });

  it("distinguishes a complete four-reference finding from an actual omission", () => {
    const loaded = [1, 2, 3, 4, 5].map((n) => record(n));
    const complete = findingWith(...[1001, 1002, 1003, 1004].map((recordId, inputRecordIndex) => evidence({ recordId, inputRecordIndex })));
    expect(find(complete, loaded).records).toEqual(loaded.slice(0, 4));
    expect(find(complete, loaded).counts.bounded).toBe(false);
    const shortened = findingWith(evidence({ inputRecordIndex: 0, recordId: 1001 }));
    expect(find({ ...shortened, evidenceOmitted: 1 }, loaded).counts.bounded).toBe(true);
    expect(find(shortened, loaded, true).counts.bounded).toBe(true);
  });

  it("is an empty scope for a finding that cites no event", () => {
    const finding = findingWith();
    expect(find(finding, [record(1)])).toEqual({
      records: [],
      references: [],
      counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
    });
  });

  it("keeps withheld evidence separate from a resolved reference that later leaves the store", () => {
    const a = record(1);
    const b = record(2, { sourceLabel: "b.evtx", eventRecordId: 1001 });
    const first = evidence({ inputRecordIndex: 0 });
    const second = evidence({ inputRecordIndex: 1, source: b.sourceLabel });
    const uncertain = evidence({ inputRecordIndex: null });
    const scope = find(findingWith(first, second, first, uncertain), [a, b], true);
    expect(scope.references).toEqual([[a], [b]]);
    expect(scope.counts).toMatchObject({ unattributed: 1, notLoaded: 0, ambiguous: 0, bounded: true });
    const remaining = scope.references.map((rows) => rows.filter((row) => row !== a));
    const counts = { ...scope.counts, ...countScopeReferences(remaining, 0, scope.counts.bounded) };
    expect(counts).toMatchObject({ unattributed: 1, notLoaded: 1, ambiguous: 0, bounded: true });
    expect(describeScopeCounts(counts, "finding").join(" ")).toMatch(/1 cited event is not loaded.*1 cited reference could not be attributed/);
  });
});

describe("summaryIsBounded", () => {
  const gap = (source: string) => ({ id: "g", source, state: "capped" as const, detail: "", evidence: [] });
  const summary = (overrides: Partial<DiagnosisSummary>): DiagnosisSummary =>
    ({ findings: [], coverageGaps: [], evidence: [], correlations: [], events: [], ...overrides }) as unknown as DiagnosisSummary;

  it("is true when the engine's projection gap is present, in the summary or on a finding", () => {
    expect(summaryIsBounded(summary({ coverageGaps: [gap(DIAGNOSIS_PROJECTION_GAP_SOURCE)] }))).toBe(true);
    const finding = { ...findingWith(), coverageGaps: [gap(DIAGNOSIS_PROJECTION_GAP_SOURCE)] };
    expect(summaryIsBounded(summary({ findings: [finding] }))).toBe(true);
  });

  it("is false for any other coverage gap", () => {
    expect(summaryIsBounded(summary({ coverageGaps: [gap("System.evtx")] }))).toBe(false);
    expect(summaryIsBounded(summary({}))).toBe(false);
  });
});

describe("describeScopeCounts", () => {
  const counts = (overrides: Partial<Parameters<typeof describeScopeCounts>[0]>) => ({
    notLoaded: 0,
    noUsableIdentity: 0,
    ambiguous: 0,
    bounded: false,
    ...overrides,
  });

  it("says nothing when the scope fell short in no way", () => {
    expect(describeScopeCounts(counts({}), "finding")).toEqual([]);
  });

  it("names each class on its own line, in a fixed order", () => {
    expect(
      describeScopeCounts(counts({ notLoaded: 2, noUsableIdentity: 1, ambiguous: 3, bounded: true }), "finding"),
    ).toEqual([
      "2 cited events are not loaded.",
      "1 cited event cannot be matched to a loaded event: no usable record identity.",
      "3 cited references match more than one loaded event. Every match is included.",
      "The diagnosis response is bounded, so this finding may cite more events than were sent.",
    ]);
  });

  it("reports unmatched cited entries without claiming a cause or absence", () => {
    expect(describeScopeCounts(counts({ unresolved: 3 }), "finding")).toEqual([
      "3 cited entries could not be matched to a record.",
    ]);
    expect(describeScopeCounts(counts({ unresolved: 1 }), "finding")).toEqual([
      "1 cited entry could not be matched to a record.",
    ]);
    const text = describeScopeCounts(counts({ unresolved: 5 }), "finding").join(" ");
    expect(text).not.toMatch(/not loaded|no record|absent|missing/);
  });

  it("puts the unresolved sentence after no usable identity and before ambiguous", () => {
    expect(
      describeScopeCounts(counts({ notLoaded: 1, noUsableIdentity: 1, unresolved: 1, ambiguous: 1 }), "finding"),
    ).toEqual([
      "1 cited event is not loaded.",
      "1 cited event cannot be matched to a loaded event: no usable record identity.",
      "1 cited entry could not be matched to a record.",
      "1 cited reference matches more than one loaded event. Every match is included.",
    ]);
  });

  describe("for a chain scope", () => {
    it("names each class in a chain's words, in the same fixed order", () => {
      expect(
        describeScopeCounts(
          counts({ notLoaded: 2, noUsableIdentity: 1, unresolved: 4, ambiguous: 3, bounded: true }),
          "chain",
        ),
      ).toEqual([
        "2 events of this chain are not loaded.",
        "1 event of this chain cannot be matched to a loaded event: no usable record identity.",
        "4 entries of this chain could not be matched to a record.",
        "3 entries of this chain have an ambiguous event identity. Every loaded match is included.",
        "Edges were not all loaded, so this chain may include more events.",
      ]);
    });

    it("uses the singular for one", () => {
      expect(describeScopeCounts(counts({ notLoaded: 1 }), "chain")).toEqual(["1 event of this chain is not loaded."]);
      expect(describeScopeCounts(counts({ unresolved: 1 }), "chain")).toEqual([
        "1 entry of this chain could not be matched to a record.",
      ]);
      expect(describeScopeCounts(counts({ ambiguous: 1 }), "chain")).toEqual([
        "1 entry of this chain has an ambiguous event identity. Every loaded match is included.",
      ]);
    });

    it("never speaks of a finding, a citation or a diagnosis response", () => {
      const text = describeScopeCounts(
        counts({ notLoaded: 2, noUsableIdentity: 1, unresolved: 4, ambiguous: 3, bounded: true }),
        "chain",
      ).join(" ");
      expect(text).not.toMatch(/cited|cite|finding|diagnosis response/i);
    });

    it("claims no absence or cause for unmatched chain entries", () => {
      const text = describeScopeCounts(counts({ unresolved: 5 }), "chain").join(" ");
      expect(text).not.toMatch(/not loaded|no record|absent|missing|not read/);
    });

    it("keeps a finding's words for the same counts", () => {
      const same = counts({ notLoaded: 2, bounded: true });
      expect(describeScopeCounts(same, "finding")).not.toEqual(describeScopeCounts(same, "chain"));
      expect(describeScopeCounts(same, "finding").join(" ")).toMatch(/cited events are not loaded/);
      expect(describeScopeCounts(same, "finding").join(" ")).toMatch(/diagnosis response is bounded/);
    });
  });

  it("uses the singular for one", () => {
    expect(describeScopeCounts(counts({ notLoaded: 1 }), "finding")).toEqual(["1 cited event is not loaded."]);
    expect(describeScopeCounts(counts({ ambiguous: 1 }), "finding")).toEqual([
      "1 cited reference matches more than one loaded event. Every match is included.",
    ]);
  });
});
