import { assert, describe, expect, it } from "vitest";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";
import { buildOriginIndex, resolveOriginRecords, soleRecordForOrigin } from "./evtx-origin-record";
import type { EvtxRecord } from "./types";
import type { TimelineOrigin } from "./unified-timeline";

const original: EvtxRecord = {
  id: 42,
  eventRecordId: 42,
  eventRecordIdText: "42",
  timestamp: "",
  timestampEpoch: 42_000,
  provider: "Unknown",
  channel: "System",
  eventId: 100,
  level: "Information",
  computer: "DESKTOP-01",
  message: "",
  eventData: [],
  rawXml: "",
  sourceLabel: "same.zip::System.evtx",
};
const twin = { ...original };
const text: EvtxRecord = { ...original, originKind: "log" };
const inputs = [original, text, twin];
const origin: Extract<TimelineOrigin, { kind: "event" }> = {
  kind: "event",
  stableId: "opaque",
  inputOrdinal: 0,
  source: original.sourceLabel,
  machine: original.computer,
  bundle: null,
  channel: original.channel,
  provider: original.provider,
  processId: null,
  eventId: original.eventId,
  recordId: original.eventRecordId,
  recordIdText: original.eventRecordIdText,
};

describe("archive timeline input positions", () => {
  it("selects the original object after identical copies swap display positions", () => {
    const index = buildOriginIndex([twin, text, original], inputs);
    for (const [inputOrdinal, expected] of [[0, original], [2, twin]] as const) {
      const result = resolveOriginRecords({ ...origin, inputOrdinal }, index);
      assert(result.kind === "matches");
      expect(result.records).toHaveLength(1);
      expect(result.records[0]).toBe(expected);
    }
  });

  it("leaves a filtered-out original unloaded even when its twin remains", () => {
    expect(resolveOriginRecords(origin, buildOriginIndex([twin], inputs))).toEqual({
      kind: "matches",
      records: [],
    });
  });

  it("does not retry by fields when the session inputs are unavailable", () => {
    expect(resolveOriginRecords(origin, buildOriginIndex([original]))).toEqual({ kind: "unresolvedInput" });
  });

  it.each([-1, 0.5, 1, 3])("does not retry an invalid or text position %s by fields", (inputOrdinal) => {
    const index = buildOriginIndex([original, text], inputs);
    expect(resolveOriginRecords({ ...origin, inputOrdinal }, index)).toEqual({ kind: "unresolvedInput" });
  });

  it.each([true, false])("distinguishes zero from a missing event ID at a submitted position (eventIdMissing=%s)", (eventIdMissing) => {
    const row = { ...original, eventId: 0, eventIdMissing };
    const citation = { ...origin, eventId: 0, eventIdMissing };
    const index = buildOriginIndex([row], [row]);
    expect(soleRecordForOrigin(citation, index)).toBe(row);
    const opposite = { ...citation, eventIdMissing: !eventIdMissing };
    expect(resolveOriginRecords(opposite, index)).toEqual({ kind: "unresolvedInput" });
    expect(soleRecordForOrigin(opposite, index)).toBeNull();
  });

  it.each([true, false])("distinguishes literal Unknown from providerMissing=%s", (providerMissing) => {
    const row = { ...original, providerMissing };
    const index = buildOriginIndex([row], [row]);
    expect(resolveOriginRecords({ ...origin, providerMissing: !providerMissing }, index)).toEqual({
      kind: "unresolvedInput",
    });
  });

  it.each([
    [0, 41, false], [41, 0, false], [0, 0, true],
    [null, 41, true], [41, undefined, true], [41, null, true],
  ] as const)("checks emitting process %s against submitted process %s at the cited position", (processId, submitted, matches) => {
    const row = submitted === undefined ? original : { ...original, processId: submitted };
    const index = buildOriginIndex([row], [row]);
    const citation = { ...origin, processId };
    expect(resolveOriginRecords(citation, index)).toEqual(matches
      ? { kind: "matches", records: [row] } : { kind: "unresolvedInput" });
    expect(soleRecordForOrigin(citation, index)).toBe(matches ? row : null);
  });

  it("uses an authoritative position even without a usable record number", () => {
    const row = { ...original, eventRecordId: 0, eventRecordIdText: null };
    const unnumbered = { ...origin, recordId: 0, recordIdText: null };
    expect(resolveOriginRecords(unnumbered, buildOriginIndex([row], [row]))).toEqual({
      kind: "matches",
      records: [row],
    });
  });

  it("keeps the leading U+FEFF and stops before a split character in a positioned identity", () => {
    const prefix = "\uFEFF" + "x".repeat(221);
    const row = { ...original, computer: prefix + "😀" + "y".repeat(40) };
    const index = buildOriginIndex([row], [row]);
    const machine = boundUtf8WithDigest(row.computer, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, true);
    expect(machine.startsWith(prefix + "…[truncated:")).toBe(true);
    expect(soleRecordForOrigin({ ...origin, machine }, index)).toBe(row);
    expect(soleRecordForOrigin({ ...origin, machine: machine.slice(1) }, index)).toBeNull();
  });

  it("preserves leading U+FEFF in a positioned computer name", () => {
    const row = { ...original, computer: "\uFEFFHOST" };
    const index = buildOriginIndex([row], [row]);
    expect(soleRecordForOrigin({ ...origin, machine: row.computer }, index)).toBe(row);
    expect(soleRecordForOrigin({ ...origin, machine: "HOST" }, index)).toBeNull();
  });

  it("does not redirect a wrong-machine position to a matching event elsewhere", () => {
    const rows = [{ ...original, computer: "HOST-B" }, original];
    expect(resolveOriginRecords(origin, buildOriginIndex(rows, rows))).toEqual({ kind: "unresolvedInput" });
  });
});

describe("archive timeline navigation", () => {
  const { inputOrdinal: _position, ...fieldOnly } = origin;

  it("keeps a single field candidate for filtering without selecting it", () => {
    const index = buildOriginIndex([original], [original]);
    expect(resolveOriginRecords(fieldOnly, index)).toEqual({ kind: "matches", records: [original] });
    expect(soleRecordForOrigin(fieldOnly, index)).toBeNull();
  });

  it("keeps field-only candidates ambiguous across emitting processes", () => {
    const rows = [{ ...original, processId: 0 }, { ...twin, processId: 41 }];
    const index = buildOriginIndex(rows, rows);
    const citation = { ...fieldOnly, processId: 41 };
    expect(resolveOriginRecords(citation, index)).toEqual({ kind: "matches", records: rows });
    expect(soleRecordForOrigin(citation, index)).toBeNull();
  });

  it("does not select the visible copy when a field competitor is hidden", () => {
    expect(soleRecordForOrigin(fieldOnly, buildOriginIndex([twin], inputs))).toBeNull();
  });

  it("selects the positioned object among reordered duplicates", () => {
    const index = buildOriginIndex([twin, text, original], inputs);
    expect(soleRecordForOrigin(origin, index)).toBe(original);
    expect(soleRecordForOrigin({ ...origin, inputOrdinal: 2 }, index)).toBe(twin);
  });

  it("does not redirect a removed original to its twin", () => {
    expect(soleRecordForOrigin(origin, buildOriginIndex([twin], inputs))).toBeNull();
  });

  it("selects a genuinely unnumbered event at its verified position", () => {
    const row = { ...original, eventRecordId: 0, eventRecordIdText: null };
    const unnumbered = { ...origin, recordId: 0, recordIdText: null };
    expect(soleRecordForOrigin(unnumbered, buildOriginIndex([row], [row]))).toBe(row);
  });

  it("does not select a missing-ID copy for an explicit zero citation", () => {
    const missing = { ...original, eventRecordId: 0, eventRecordIdText: null };
    const zero = { ...missing, eventRecordIdText: "000" };
    const index = buildOriginIndex([zero, missing], [missing, text, zero]);
    const citation = { ...origin, recordId: 0, recordIdText: "000" };
    expect(soleRecordForOrigin({ ...citation, inputOrdinal: 2 }, index)).toBe(zero);
    expect(soleRecordForOrigin(citation, index)).toBeNull();
  });

  it.each([null, "0"])("rejects citation text %s for a positioned 000 record", (recordIdText) => {
    const row = { ...original, eventRecordId: 0, eventRecordIdText: "000" };
    const citation = { ...origin, recordId: 0, recordIdText };
    expect(soleRecordForOrigin(citation, buildOriginIndex([row], [row]))).toBeNull();
  });

  it("requires the exact native digest for long zero text at a verified position", () => {
    const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
    const raw = "0".repeat(limit + 1);
    const row = { ...original, eventRecordId: 0, eventRecordIdText: raw };
    const index = buildOriginIndex([row], [row]);
    const citation = { ...origin, recordId: 0, recordIdText: boundUtf8WithDigest(raw, limit) };
    expect.soft(soleRecordForOrigin(citation, index)).toBe(row);
    for (const recordIdText of [null, boundUtf8WithDigest(`${raw}0`, limit)]) {
      expect.soft(soleRecordForOrigin({ ...citation, recordIdText }, index)).toBeNull();
    }
  });

  it("keeps missing, padded and compacted zero IDs out of field lookup", () => {
    const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
    for (const raw of [null, "000", "0".repeat(limit + 1)]) {
      const row = { ...original, eventRecordId: 0, eventRecordIdText: raw };
      const index = buildOriginIndex([row], [row]);
      const recordIdText = raw === null ? null : boundUtf8WithDigest(raw, limit);
      const citation = { ...fieldOnly, recordId: 0, recordIdText };
      expect(resolveOriginRecords(citation, index)).toEqual({ kind: "noUsableIdentity" });
      expect(soleRecordForOrigin(citation, index)).toBeNull();
    }
  });

  it("does not treat an unsafe number with safe decimal text as genuinely unnumbered", () => {
    const row = { ...original, eventRecordId: 2 ** 53, eventRecordIdText: "42" };
    const sanitized = { ...origin, recordId: 0, recordIdText: null };
    expect(soleRecordForOrigin(sanitized, buildOriginIndex([row], [row]))).toBeNull();
  });

  it("does not select a row whose conflicting decimal text was replaced by its safe number", () => {
    const row = { ...original, eventRecordIdText: "43" };
    expect(soleRecordForOrigin(origin, buildOriginIndex([row], [row]))).toBeNull();
  });

  it("rejects an origin whose safe number contradicts its exact decimal text", () => {
    const index = buildOriginIndex([original], [original]);
    expect(soleRecordForOrigin({ ...origin, recordId: 43 }, index)).toBeNull();
  });
});
