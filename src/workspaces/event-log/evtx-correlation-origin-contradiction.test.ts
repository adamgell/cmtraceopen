import { expect, it } from "vitest";
import { loadLinkedItems } from "./evtx-correlation-load";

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
