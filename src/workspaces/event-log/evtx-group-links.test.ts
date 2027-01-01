import { expect, it, onTestFinished, vi } from "vitest";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import * as commands from "../../lib/commands";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT as limit } from "./event-analysis-session";
import { eventItem, fixtureEdges, recordFor, T0 } from "./evtx-correlation-test-fixtures";
import { groupedLinkedRecords, loadGroupedPairs } from "./evtx-group-links";
import type { EvtxRecord } from "./types";

function gridIds(records: ReadonlySet<EvtxRecord> | undefined) {
  return records && new Set(Array.from(records, record => record.id));
}

function session(items = [eventItem(1, T0 + 1_000), eventItem(2, T0 + 2_000)]) {
  const edgesPreview = fixtureEdges("exactPair");
  const status = {
    sessionId: "grouped", revision: 1, finalized: true, totalItems: items.length, eventItems: items.length,
    logItems: 0, totalUnplaced: 0, totalEdges: edgesPreview.length, totalCoverageGaps: 0,
  };
  const page = {
    ...status, offset: 0, nextOffset: null, serializedBytes: 1_024,
    items, edgesPreview, unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
  };
  return { status, page };
}

function links(records: ReturnType<typeof recordFor>[], items: ReturnType<typeof eventItem>[]) {
  const { status, page } = session(items);
  return loadGroupedPairs(records, status, page, () => false).then(groupedLinkedRecords).then(gridIds);
}

it.each([false, true])("uses final grid IDs after a hidden prepend while paging, collision=%s", async (collision) => {
  const first = { ...recordFor(1), id: 0 };
  const second = { ...recordFor(2), id: 1 };
  const { status, page } = session();
  const query = vi.spyOn(commands, "queryEventLogAnalysisTimeline").mockImplementationOnce(async () => {
    first.id = 1;
    second.id = collision ? 1 : 2;
    return { ...page, offset: 1, items: page.items.slice(1), edgesPreview: [] };
  });
  onTestFinished(() => { query.mockRestore(); });
  const prefix = { ...page, items: page.items.slice(0, 1), nextOffset: 1 };
  const linked = groupedLinkedRecords(await loadGroupedPairs([first, second], status, prefix, () => false));
  expect(linked?.has(first)).toBe(!collision);
  expect(linked?.has(second)).toBe(!collision);
  expect(gridIds(linked)).toEqual(new Set(collision ? [] : [1, 2]));
});

it.each([
  ["another provider claims its ordinal", 0],
  ["a duplicate claims a different ordinal", 2],
  ["a duplicate omits its ordinal", undefined],
] as const)("withholds a compacted unsafe ID pair when %s in any order", async (_, ordinal) => {
  const text = "0".repeat(256) + "18446744073709551615";
  const record = { ...recordFor(1), eventRecordId: Number(text), eventRecordIdText: text };
  const records = [record, recordFor(2), recordFor(3)];
  const first = eventItem(1, T0 + 1_000);
  const peer = eventItem(2, T0 + 2_000);
  const third = eventItem(3, T0 + 3_000);
  if (first.origin.kind !== "event" || peer.origin.kind !== "event" || third.origin.kind !== "event") {
    throw new Error("Expected event fixtures");
  }
  first.origin.inputOrdinal = 0;
  first.origin.recordId = 2 ** 53;
  first.origin.recordIdText = boundUtf8WithDigest(text, limit);
  peer.origin.inputOrdinal = 1;
  third.origin.inputOrdinal = 2;
  expect(await links(records.slice(0, 2), [first, peer])).toEqual(new Set([1, 2]));
  expect(await links(records, [first, peer, third])).toEqual(new Set([1, 2]));

  const conflict = {
    ...first,
    origin: { ...first.origin, stableId: third.origin.stableId },
  };
  if (ordinal === 0) conflict.origin.provider = "Other";
  else if (ordinal === undefined) delete conflict.origin.inputOrdinal;
  else conflict.origin.inputOrdinal = ordinal;
  for (const [index, items] of [
    [first, peer, conflict], [first, conflict, peer], [peer, first, conflict],
    [peer, conflict, first], [conflict, first, peer], [conflict, peer, first],
  ].entries()) {
    expect.soft(await links(records, items), `timeline order ${index + 1}`).toEqual(new Set());
  }
});

const rawRecordId = "0".repeat(256) + "1";

it.each([
  ["matching proof", rawRecordId, 0, 1_000, [1, 2]],
  ["a different digest", "0" + rawRecordId, 0, 1_000, []],
  ["no ordinal", rawRecordId, undefined, 1_000, []],
  ["a contradictory ordinal", rawRecordId, 1, 1_000, []],
  ["a different timestamp", rawRecordId, 0, 1_001, []],
] as const)("checks a native compacted record ID with %s", async (_, text, inputOrdinal, offset, expected) => {
  const record = { ...recordFor(1), eventRecordIdText: rawRecordId };
  const first = eventItem(1, T0 + offset);
  const peer = eventItem(2, T0 + 2_000);
  Object.assign(first.origin, { inputOrdinal, recordIdText: boundUtf8WithDigest(text, limit) });
  Object.assign(peer.origin, { inputOrdinal: 1 });
  expect(await links([record, recordFor(2)], [first, peer])).toEqual(new Set(expected));
});

it.each([
  ["matching UTC", new Date(T0 + 1_000).toISOString(), [1, 2]],
  ["one millisecond later", new Date(T0 + 1_001).toISOString(), []],
  ["unknown offset", new Date(T0 + 1_000).toISOString().replace("Z", "-00:00"), []],
  ["missing time", "", []],
] as const)("checks a placed Windows endpoint without an epoch against %s", async (_, timestamp, expected) => {
  const records = [{ ...recordFor(1), timestampEpoch: null, timestamp }, recordFor(2)];
  const { status, page } = session();
  page.items.forEach(({ origin }, inputOrdinal) => Object.assign(origin, { inputOrdinal }));
  const pairs = await loadGroupedPairs(records, status, page, () => false);
  expect(gridIds(groupedLinkedRecords(pairs))).toEqual(new Set(expected));
});

it("does not redirect an endpoint from a contradictory input ordinal to a field match", async () => {
  const item = eventItem(1, T0 + 1_000);
  Object.assign(item.origin, { inputOrdinal: 1 });
  expect(await links([recordFor(1), recordFor(2)], [item, eventItem(2, T0 + 2_000)])).toEqual(new Set());
});

it.each(["totalEdges", "totalCoverageGaps"] as const)("withholds grouped links when the page disagrees on %s", async (field) => {
  const { status, page } = session();
  page[field]++;
  expect(await loadGroupedPairs([recordFor(1), recordFor(2)], status, page, () => false)).toBeUndefined();
});

it("keeps a covered pair when only the gap preview is bounded", async () => {
  const { status, page } = session();
  status.totalCoverageGaps = page.totalCoverageGaps = 1;
  const records = [recordFor(1), recordFor(2)];
  expect(groupedLinkedRecords(await loadGroupedPairs(records, status, page, () => false))).toEqual(new Set(records));
});

it.each([
  ["sourceLabel", "source", `C:/Cases/INC1/${"x".repeat(286)}`, "60043cd504133dd0"],
  ["computer", "machine", `HOST-${"N".repeat(295)}`, "263b275c3b917039"],
  ["channel", "channel", `Microsoft-Windows-${"x".repeat(239)}`, "8c148c963de9bf0e"],
  ["provider", "provider", `Contoso-Provider-${"x".repeat(283)}`, "e1c17e63e56e901a"],
] as const)("keeps the grouped link when the engine compacts %s", async (field, projected, raw, digest) => {
  const record = recordFor(1);
  const item = eventItem(1, T0 + 1_000);
  if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
  record[field] = raw;
  item.origin[projected] = `${raw.slice(0, 225)}…[truncated:${digest}]`;
  expect(await links([record, recordFor(2)], [item, eventItem(2, T0 + 2_000)])).toEqual(new Set([1, 2]));
});

const sourceLabel = `C:/Cases/INC1/${"x".repeat(286)}`;
const computer = " ".repeat(257) + "DESKTOP-01.";
const native = { source: boundUtf8WithDigest(sourceLabel, limit, true), machine: computer.trim() };
const transport = { source: boundUtf8WithDigest(sourceLabel, limit), machine: boundUtf8WithDigest(computer, limit, true).trim() };

it.each([
  ["native", false], ["transport", false], ["native", true], ["transport", true],
] as const)("pairs %s source and machine projections, collision=%s", async (path, collision) => {
  expect(native.source).not.toBe(transport.source);
  expect(native.machine).not.toBe(transport.machine);
  const projected = path === "native" ? native : transport;
  const first = eventItem(1, T0 + 1_000);
  Object.assign(first.origin, projected);
  const records = [{ ...recordFor(1), sourceLabel, computer }, recordFor(2)];
  const items = [first, eventItem(2, T0 + 2_000)];
  if (collision) {
    // A literal short record and the other projection of the long record share one possible key.
    records.push({ ...recordFor(1), id: 3, sourceLabel: projected.source, computer: projected.machine });
    const other = eventItem(1, T0 + 1_000);
    Object.assign(other.origin, path === "native" ? transport : native, { stableId: "other-copy" });
    items.push(other);
  }
  expect(await links(records, items)).toEqual(new Set(collision ? [] : [1, 2]));
});

it.each([[false, false], [false, true], [true, false], [true, true]] as const)(
  "checks grouped event ID absence on row=%s and origin=%s", async (rowMissing, originMissing) => {
    const record = { ...recordFor(1), eventId: 0, eventIdMissing: rowMissing };
    const item = eventItem(1, T0 + 1_000);
    Object.assign(item.origin, { eventId: 0 }, originMissing ? { eventIdMissing: true } : {});
    const actual = await links([record, recordFor(2)], [item, eventItem(2, T0 + 2_000)]);
    expect(actual).toEqual(new Set(rowMissing === originMissing ? [1, 2] : []));
  },
);

it.each([[false, true], [true, false]] as const)(
  "rejects grouped Unknown provider mismatch on row=%s and origin=%s", async (rowMissing, originMissing) => {
    const record = { ...recordFor(1), provider: "Unknown", providerMissing: rowMissing };
    const item = eventItem(1, T0 + 1_000);
    Object.assign(item.origin, { provider: "Unknown" }, originMissing ? { providerMissing: true } : {});
    expect(await links([record, recordFor(2)], [item, eventItem(2, T0 + 2_000)])).toEqual(new Set());
  },
);

it("rejects conflicting record ID text across native and transport aliases in every order", async () => {
  const recordId = Number.MAX_SAFE_INTEGER;
  const recordIdText = String(recordId);
  const record = { ...recordFor(1), sourceLabel, computer, eventRecordId: recordId, eventRecordIdText: recordIdText };
  const records = [record, recordFor(2), recordFor(3), recordFor(4)];
  const first = eventItem(1, T0 + 1_000);
  const peer = eventItem(2, T0 + 2_000);
  const copy = eventItem(1, T0 + 1_000);
  const conflict = eventItem(1, T0 + 1_000);
  Object.assign(first.origin, transport, { recordId, recordIdText });
  Object.assign(copy.origin, native, { stableId: "native-copy", recordId, recordIdText });
  Object.assign(conflict.origin, native, { stableId: "conflict", recordId, recordIdText: "18446744073709551615" });

  expect(await links(records.slice(0, 2), [first, peer])).toEqual(new Set([1, 2]));
  for (const [index, aliases] of [
    [conflict, copy, first],
    [copy, conflict, first],
    [copy, first, conflict],
    [conflict, first, copy],
    [first, conflict, copy],
    [first, copy, conflict],
    [conflict, first],
    [first, conflict],
  ].entries()) {
    const linked = await links(records.slice(0, aliases.length + 1), [...aliases, peer]);
    expect.soft(linked, `alias order ${index + 1}`).toEqual(new Set());
  }
});

it.each([
  ["long", false], ["long", true], ["literal", false], ["literal", true],
] as const)("disputes the %s row when ordinal and projected key disagree, reverse=%s", async (linked, reverse) => {
  const long = { ...recordFor(1), sourceLabel, computer };
  const literal = { ...recordFor(1), id: 3, sourceLabel: transport.source, computer: native.machine };
  const records = [long, recordFor(2), literal];
  const longOrigin = { ...native, inputOrdinal: 0 };
  const literalOrigin = { source: transport.source, machine: native.machine, inputOrdinal: 2 };
  const first = eventItem(1, T0 + 1_000);
  const peer = eventItem(2, T0 + 2_000);
  const other = eventItem(1, T0 + 1_000);
  Object.assign(first.origin, linked === "long" ? longOrigin : literalOrigin);
  Object.assign(peer.origin, { inputOrdinal: 1 });
  Object.assign(other.origin, linked === "long" ? literalOrigin : longOrigin, { stableId: "other-copy" });
  const items = reverse ? [other, peer, first] : [first, peer, other];
  expect(await links(records, items)).toEqual(new Set([linked === "long" ? long.id : literal.id, peer.origin.recordId]));

  Object.assign(other.origin, literalOrigin, { inputOrdinal: 0 });
  expect(await links(records, items)).toEqual(new Set());
});

it("keeps the unique native link in either record order when the transport key is shared", async () => {
  const long = { ...recordFor(1), sourceLabel, computer };
  const literal = { ...recordFor(1), id: 3, sourceLabel: transport.source, computer: transport.machine };
  const peer = recordFor(2);
  const first = eventItem(1, T0 + 1_000);
  const third = eventItem(1, T0 + 1_000);
  Object.assign(first.origin, native);
  Object.assign(third.origin, transport, { stableId: "other-copy" });
  const items = [first, eventItem(2, T0 + 2_000), third];
  expect(await links([long, peer, literal], items)).toEqual(new Set([1, 2]));
  expect(await links([literal, peer, long], items)).toEqual(new Set([1, 2]));

  Object.assign(first.origin, { inputOrdinal: 0 });
  Object.assign(third.origin, { inputOrdinal: 2 });
  expect(await links([long, peer, literal], items)).toEqual(new Set([1, 2]));
  Object.assign(third.origin, { inputOrdinal: 0 });
  expect(await links([long, peer, literal], items)).toEqual(new Set());
});

it.each([["1", false], ["18446744073709551615", true]] as const)(
  "accepts the numeric placeholder without an ordinal only for unsafe record IDs, text=%s", async (recordIdText, valid) => {
    const provider = `Contoso-Provider-${"x".repeat(283)}`;
    const record = { ...recordFor(1), provider, eventRecordId: Number(recordIdText), eventRecordIdText: recordIdText };
    const first = eventItem(1, T0 + 1_000);
    Object.assign(first.origin, { provider: boundUtf8WithDigest(provider, limit, true), recordId: 2 ** 53, recordIdText });
    const linked = await links([record, recordFor(2)], [first, eventItem(2, T0 + 2_000)]);
    expect(linked).toEqual(new Set(valid ? [1, 2] : []));
  },
);
