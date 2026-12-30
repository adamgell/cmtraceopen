import { expect, it } from "vitest";
import { conflictingOriginIds, loadLinkedItems } from "./evtx-correlation-load";
import { eventItem, recordFor, rid } from "./evtx-correlation-test-fixtures";

it.each([
  [0, null, true], [null, null, false],
  [0, 1, true], [0, 0, false],
] as const)("checks a lone event claim against submitted time %s and timeline time %s", (timestampEpoch, timestampMs, disputed) => {
  const record = { ...recordFor(1), timestampEpoch };
  const item = eventItem(1, timestampMs ?? 0);
  if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
  const origin = { ...item.origin, inputOrdinal: 0, recordIdText: record.eventRecordIdText };
  const untimed = { origin, reason: "missingTimestamp" as const, message: item.message };
  const ordinals = new Set<number>();
  const conflicts = conflictingOriginIds(
    timestampMs === null ? [] : [{ ...item, origin }], timestampMs === null ? [untimed] : [],
    [], undefined, ordinals, undefined, [record],
  );
  expect(ordinals).toEqual(new Set(disputed ? [0] : []));
  expect(conflicts.disputedIds.has(rid(1))).toBe(disputed);
  expect(conflicts.disputedRows.has(untimed)).toBe(disputed && timestampMs === null);
});

it.each([
  ["log", "event", null, true], ["log", "event", 0, true],
  ["event", "log", null, true], ["log", "log", 0, true], ["log", "log", null, false],
] as const)("checks an untimed %s claim on submitted %s at %s independently of entry zero",
  (kind, originKind, timestampEpoch, disputed) => {
    const file = "archive.zip::AgentExecutor.log";
    const record = { ...recordFor(19), originKind, timestampEpoch, sourceLabel: file, provider: "AgentExecutor" };
    const log = { kind: "log" as const, file, source: file, component: record.provider,
      line: 19, recordId: 19, machine: record.computer, bundle: null };
    const event = eventItem(19, 0).origin;
    if (event.kind !== "event") throw new Error("Expected an event fixture");
    const untimed = { reason: "missingTimestamp" as const, message: record.message };
    const row = kind === "log"
      ? { ...untimed, origin: log, logInput: { kind: "record" as const, ordinal: 0 } }
      : { ...untimed, origin: { ...event, inputOrdinal: 0, source: file, provider: record.provider } };
    const entry = { ...untimed, logInput: { kind: "entry" as const, ordinal: 0 },
      origin: { ...log, file: "AgentExecutor.log", source: "AgentExecutor.log", machine: null } };
    const ordinals = new Set<number>();
    const conflicts = conflictingOriginIds([], [row, entry], [], undefined, ordinals, undefined, [record]);
    expect.soft(ordinals).toEqual(new Set(disputed ? [0] : []));
    expect.soft(conflicts.disputedRows.has(row)).toBe(disputed);
    expect(conflicts.disputedRows.has(entry)).toBe(false);
  });

it("rejects a missing origin already placed on the same revision's first page", async () => {
  const sessionId = "00000000-0000-4000-8000-000000000839";
  const revision = 1;
  const status = {
    sessionId, revision, totalItems: 2, eventItems: 2, logItems: 0,
    totalUnplaced: 0, totalEdges: 0, totalCoverageGaps: 0,
  };
  const result = await loadLinkedItems({
    status: { ...status, finalized: true },
    initialPage: {
      ...status, offset: 0, nextOffset: 1, serializedBytes: 500,
      items: [{
        timestampMs: 1000, severity: "info", message: "message 1",
        origin: {
          kind: "event", stableId: "item-1", source: "Live", machine: "HOST",
          bundle: null, channel: "System", provider: "P", processId: null,
          eventId: 100, recordId: 2,
        },
      }],
      unplacedPreview: [], edgesPreview: [], coverageGapsPreview: [], coverageGapSources: null,
    },
    wantedIds: new Set(["item-1"]),
    isCancelled: () => false,
    deps: {
      queryOriginItems: async () => ({
        sessionId, revision, offset: 0, occurrenceOffset: 0, nextOffset: null,
        nextOccurrenceOffset: 0, omittedBy: null, items: [],
        notFoundIds: ["item-1"], serializedBytes: 250,
      }),
    },
  });
  expect(result).toMatchObject({
    complete: false, stoppedBy: "error", checkedIds: 0,
    notFoundIds: [], pendingIds: ["item-1"],
  });
});
