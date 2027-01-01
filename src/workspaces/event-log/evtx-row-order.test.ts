import { describe, expect, it } from "vitest";
import { allGroupKeys, sortRecords } from "./evtx-filter";
import { renderedRecords } from "./evtx-row-order";
import type { EvtxRecord } from "./types";

function record(id: number, provider: string, timestampEpoch: number): EvtxRecord {
  return {
    id,
    eventRecordId: 100 + id,
    timestamp: "",
    timestampEpoch,
    provider,
    channel: "Application",
    eventId: 1,
    level: "Information",
    computer: "PC",
    message: "",
    eventData: [],
    rawXml: "",
    sourceLabel: "a.evtx",
  };
}

const records = [
  record(0, "B", 10),
  record(1, "A", 20),
  record(2, "B", 30),
  record(3, "A", 40),
];
const ids = (list: EvtxRecord[]) => list.map((r) => r.id);

it("sorts missing times separately from epoch zero in both directions", () => {
  const rows = [record(0, "B", 0), { ...records[1], timestampEpoch: null }, record(2, "B", -1)];
  expect(ids(sortRecords(rows, "time", "asc"))).toEqual([1, 2, 0]);
  expect(ids(sortRecords(rows, "time", "desc"))).toEqual([0, 2, 1]);
});

it.each([
  ["asc", [105, 101, 102, 103, 104]],
  ["desc", [104, 103, 102, 101, 105]],
] as const)("keeps grid and Details in validated timestamp order with exports (%s)", (direction, expected) => {
  const at = Date.UTC(2026, 7, 19);
  const later = "2026-08-19T00:00:00.0000009Z";
  const rows: EvtxRecord[] = [
    record(101, "P", at - 1),
    { ...record(102, "P", at), timestampEpoch: null, timestamp: new Date(at).toISOString() },
    { ...record(104, "P", at), originKind: "log", timestamp: later },
    { ...record(103, "P", at), timestamp: "2026-08-19T00:00:00.0000001Z" },
    { ...record(105, "P", at), originKind: "log", timestampEpoch: null, timestamp: later },
  ];
  const sorted = sortRecords(rows, "time", direction);
  expect(ids(renderedRecords(sorted, [], new Set(), "utc"))).toEqual(expected);
});

it("orders offsetless Windows fractions with matching epochs and keeps equivalent UTC ties stable", () => {
  const epoch = Date.UTC(2026, 7, 9, 12, 0, 0, 123);
  const rows = [
    "2026-08-09T12:00:00.1234567",
    "2026-08-09T12:00:00.1234566",
    "2026-08-09T12:00:00.1234567Z",
  ].map((timestamp, id) => ({ ...record(id, "P", epoch), timestamp }));
  expect.soft(ids(sortRecords(rows, "time", "asc"))).toEqual([1, 0, 2]);
  expect.soft(ids(sortRecords(rows, "time", "desc"))).toEqual([0, 2, 1]);
});

it("orders recovered eighth and ninth fractional digits and preserves equal instants in both directions", () => {
  const rows = [
    "2026-10-06T10:20:00.123000090Z",
    "2026-10-06T10:20:00.123000010Z",
    "2026-10-06T10:20:00.123000019Z",
    "2026-10-06T11:20:00.12300001+01:00",
  ].map((timestamp, id) => ({ ...record(id, "P", 0), timestampEpoch: null, timestamp }));
  expect.soft(ids(sortRecords(rows, "time", "asc"))).toEqual([1, 3, 2, 0]);
  expect.soft(ids(sortRecords(rows, "time", "desc"))).toEqual([0, 2, 1, 3]);
});

describe("renderedRecords", () => {
  it("is the sorted order with no grouping", () => {
    const sorted = sortRecords(records, "time", "desc");
    expect(ids(renderedRecords(sorted, [], new Set(), "utc"))).toEqual([3, 2, 1, 0]);
  });

  it("walks groups in first-seen order, keeping the sort inside each group", () => {
    const sorted = sortRecords(records, "time", "asc");
    expect(ids(renderedRecords(sorted, ["provider"], new Set(), "utc"))).toEqual([0, 2, 1, 3]);
  });

  it("leaves out the records of a collapsed group, because they have no row", () => {
    const sorted = sortRecords(records, "time", "asc");
    const collapsed = new Set([[...allGroupKeys(sorted, ["provider"])][0]]);
    // The first group is B (first seen in time order).
    expect(ids(renderedRecords(sorted, ["provider"], collapsed, "utc"))).toEqual([1, 3]);
    const both = allGroupKeys(sorted, ["provider"]);
    expect(renderedRecords(sorted, ["provider"], both, "utc")).toEqual([]);
  });
});
