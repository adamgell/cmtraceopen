import { describe, expect, it } from "vitest";
import { buildOriginIndex } from "./evtx-origin-record";
import { originLookup, scopeForChain, withholdDisputedOrigins } from "./evtx-origin-scope";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineItem, type TimelineOrigin, type UnplacedItem } from "./unified-timeline";

const original: EvtxRecord = {
  id: 42, eventRecordId: 42, eventRecordIdText: "42", timestamp: "", timestampEpoch: 42_000,
  provider: "Provider", channel: "System", eventId: 100, level: "Information", computer: "DESKTOP-01",
  message: "", eventData: [], rawXml: "", sourceLabel: "same.zip::System.evtx",
};
const twin = { ...original };
const inputs = [original, twin];
const first = {
  kind: "event", stableId: "opaque", inputOrdinal: 0, source: original.sourceLabel,
  machine: original.computer, bundle: null, channel: original.channel, provider: original.provider,
  processId: null, eventId: original.eventId, recordId: original.eventRecordId, recordIdText: "42",
} satisfies TimelineOrigin;
const second = { ...first, inputOrdinal: 1 };
const chain = { memberIds: [first.stableId], unresolvedMemberIds: [] };
const complete = { edgeInputComplete: true };

function placed(origin: TimelineOrigin): TimelineItem {
  return { origin, timestampMs: 42_000, severity: "info", message: "" };
}

function unplaced(origin: TimelineOrigin): UnplacedItem {
  return { origin, reason: "missingTimestamp", message: original.message };
}

describe("archive chain record scope", () => {
  it("follows the submitted object through reordering and removal", () => {
    const lookup = originLookup([placed(first)], [unplaced({ ...first })]);
    expect(lookup.get(first.stableId)).toEqual(first);
    const scope = scopeForChain(chain, lookup, buildOriginIndex([twin, original], inputs), complete);
    expect(scope.records).toHaveLength(1);
    expect(scope.records[0]).toBe(original);
    expect(scope.references[0]?.[0]).toBe(original);
    expect(scope.counts).toEqual({ notLoaded: 0, ambiguous: 0, noUsableIdentity: 0, bounded: false });

    const hidden = scopeForChain(chain, lookup, buildOriginIndex([twin], inputs), complete);
    expect(hidden.records).toEqual([]);
    expect(hidden.references).toEqual([[]]);
    expect(hidden.counts.notLoaded).toBe(1);
  });

  it("keeps distinct positions sharing a stable ID as one conflicting reference", () => {
    for (const lookup of [
      originLookup([placed(first), placed(second)], []),
      originLookup([placed(first)], [unplaced(second)]),
      originLookup([], [unplaced(first), unplaced(second)]),
    ]) {
      expect(lookup.get(first.stableId)).toEqual([first, second]);
      const scope = scopeForChain(chain, lookup, buildOriginIndex(inputs, inputs), complete);
      expect(scope.references).toHaveLength(1);
      expect(scope.references[0]).toHaveLength(2);
      expect(scope.references[0]?.[0]).toBe(original);
      expect(scope.references[0]?.[1]).toBe(twin);
      expect(scope.conflictingOrigins?.has(0)).toBe(true);
      expect(scope.counts.ambiguous).toBe(1);
    }
  });

  it("keeps a shared ID unresolved when a competing position is hidden or contradicts its origin", () => {
    const lookup = originLookup([placed(first)], [unplaced(second)]);
    const wrongMachine = [original, { ...twin, computer: "HOST-B" }];
    for (const index of [buildOriginIndex([original], inputs), buildOriginIndex(wrongMachine, wrongMachine)]) {
      const scope = scopeForChain(chain, lookup, index, complete);
      expect(scope.records).toEqual([]);
      expect(scope.references).toEqual([]);
      expect(scope.counts).toMatchObject({ unresolved: 1, notLoaded: 0, ambiguous: 0 });
    }
  });

  it("does not use a matching row when the original inputs are unavailable", () => {
    const lookup = originLookup([placed(first)], []);
    const scope = scopeForChain(chain, lookup, buildOriginIndex([original]), complete);
    expect(scope.references).toEqual([]);
    expect(scope.counts).toMatchObject({ unresolved: 1, notLoaded: 0 });
  });

  const log: TimelineOrigin = {
    kind: "log", file: "C:\\Logs\\a.log", component: null, line: 3,
    source: "a.cpp", machine: null, bundle: null, recordId: 3,
  };

  it("withholds event position zero when only a later log ID names the dispute", () => {
    const other = { ...second, stableId: "other" };
    const lookup = originLookup([placed(first), placed(other)], []);
    withholdDisputedOrigins(lookup, inputs, new Set([0]), new Set([timelineOriginId(log)]));
    expect(lookup.get(first.stableId)).toEqual({ kind: "disputed", claims: [first] });
    expect(lookup.get(other.stableId)).toBe(other);
  });

  it("counts unread and unmappable log members as unresolved while retaining unloaded and unplaced event references on partial edges", () => {
    const untimed = { ...second, stableId: "untimed" };
    const lookup = originLookup([placed(first), placed(log)], [unplaced(untimed)]);
    const scope = scopeForChain(
      { memberIds: [first.stableId, timelineOriginId(log)], unresolvedMemberIds: [untimed.stableId, "unread"] },
      lookup, buildOriginIndex([twin], inputs), { edgeInputComplete: false },
    );
    expect(scope.records).toHaveLength(1);
    expect(scope.records[0]).toBe(twin);
    expect(scope.references).toEqual([[], [twin]]);
    expect(scope.counts).toEqual({ notLoaded: 1, unresolved: 2, ambiguous: 0, noUsableIdentity: 0, bounded: true });
  });
});
