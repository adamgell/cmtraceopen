import { cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { EventLogAnalysisSessionStatus, EventLogAnalysisTimelinePage } from "../../lib/commands";
import { buildOriginRecordIndex, linkCountsByRecord, recordLinkStatus } from "./evtx-correlation-origin-index";
import { eventItem, recordFor, rid, T0 } from "./evtx-correlation-test-fixtures";
import { useEvtxCorrelation } from "./useEvtxCorrelation";

const SESSION_ID = "00000000-0000-4000-8000-0000000008a1";

type WirePage = Omit<EventLogAnalysisTimelinePage, "coverageGapSources"> & {
  coverageGapSources?: { sources: { source: string }[]; totalSources: number } | null;
};

function session(size: number, totalCoverageGaps: number, overrides: Partial<WirePage> = {}) {
  const items = Array.from({ length: size }, (_, i) => eventItem(i + 1, T0 + (i + 1) * 1_000));
  const records = Array.from({ length: size }, (_, i) => recordFor(i + 1));
  const status: EventLogAnalysisSessionStatus = {
    sessionId: SESSION_ID,
    revision: 2,
    totalItems: size,
    eventItems: size,
    logItems: 0,
    totalUnplaced: 0,
    totalEdges: 0,
    totalCoverageGaps,
    finalized: true,
  };
  const { finalized: _finalized, ...pageFields } = status;
  const wirePage: WirePage = {
    ...pageFields,
    offset: 0,
    nextOffset: null,
    serializedBytes: size * 100,
    items,
    unplacedPreview: [],
    edgesPreview: [],
    coverageGapsPreview: [],
    ...overrides,
  };
  const props = {
    status,
    initialPage: wirePage as EventLogAnalysisTimelinePage,
    inputRecords: records,
    pending: false,
    scope: null,
    needItems: true,
    deps: { sleep: async () => {} },
  };
  return { props, records };
}

async function linkStatuses({ props, records }: ReturnType<typeof session>) {
  const { result } = renderHook(() => useEvtxCorrelation(props));
  await waitFor(() => expect(result.current.stage).toBe("ready"));
  const { inputRecords, linkPartners, origins, edges, scan, gaps } = result.current;
  expect(edges.complete).toBe(true);
  expect(scan.state).toBe("complete");
  const index = linkCountsByRecord(linkPartners, origins, buildOriginRecordIndex(records, inputRecords), {
    records,
    edgeInputComplete: edges.complete,
    scanComplete: scan.state === "complete",
    gaps,
  });
  return records.map((record) => recordLinkStatus(index, record).kind);
}

afterEach(cleanup);

describe("structural correlation coverage", () => {
  it("marks only the 257 members of an oversized exact ActivityId group unknown", async () => {
    const sources = Array.from({ length: 257 }, (_, i) => ({ source: rid(i + 1) }));
    const statuses = await linkStatuses(session(258, sources.length, {
      coverageGapsPreview: sources.slice(0, 100).map(({ source }) => ({
        source,
        reason: "exact ActivityId identity group exceeds the 256-member correlation limit",
      })),
      coverageGapSources: { sources, totalSources: sources.length },
    }));
    expect(statuses[257]).toBe("none");
    expect(statuses.slice(0, 257)).toEqual(Array(257).fill("unknown"));
  });

  it.each([{}, { coverageGapSources: null }])(
    "keeps absence unknown when structural evidence is missing (%j)",
    async (overrides) => {
      expect(await linkStatuses(session(1, 0, overrides))).toEqual(["unknown"]);
    },
  );

  it("keeps absence unknown when the source budget leaves a short result", async () => {
    expect(await linkStatuses(session(1, 1, {
      coverageGapsPreview: [{ source: "timeline-item-projection", reason: "compacted" }],
      coverageGapSources: { sources: [], totalSources: 1 },
    }))).toEqual(["unknown"]);
  });

  it("keeps absence unknown when a structural reply counts fewer sources than it contains", async () => {
    expect(await linkStatuses(session(1, 1, {
      coverageGapsPreview: [{ source: "timeline-item-projection", reason: "compacted" }],
      coverageGapSources: { sources: [{ source: "timeline-item-projection" }], totalSources: 0 },
    }))).toEqual(["unknown"]);
  });

  it("recognizes the global marker beyond the 100-row preview", async () => {
    const { props } = session(1, 101, {
      coverageGapsPreview: Array(100).fill({ source: "timeline-item-projection", reason: "compacted" }),
      coverageGapSources: {
        sources: [{ source: "correlation" }, { source: "timeline-item-projection" }],
        totalSources: 2,
      },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.gaps).toEqual({
      originIds: new Set(),
      global: true,
      previewCut: false,
    });
  });

  it("keeps absence unknown when a complete source list contradicts the details preview", async () => {
    expect(await linkStatuses(session(1, 2, {
      coverageGapsPreview: [
        { source: "timeline-item-projection", reason: "compacted" },
        { source: "correlation", reason: "gap budget" },
      ],
      coverageGapSources: { sources: [{ source: "timeline-item-projection" }], totalSources: 1 },
    }))).toEqual(["unknown"]);
  });

  it("keeps absence unknown when the details preview contains more gaps than the session counts", async () => {
    expect(await linkStatuses(session(1, 1, {
      coverageGapsPreview: [
        { source: "timeline-item-projection", reason: "first gap" },
        { source: "timeline-item-projection", reason: "second gap" },
      ],
      coverageGapSources: { sources: [{ source: "timeline-item-projection" }], totalSources: 1 },
    }))).toEqual(["unknown"]);
  });

  it("keeps absence unknown when the listed sources cannot fit in the unpreviewed gaps", async () => {
    const origin = { source: rid(1) };
    expect(await linkStatuses(session(2, 3, {
      coverageGapsPreview: [
        { ...origin, reason: "first gap" },
        { ...origin, reason: "second gap" },
      ],
      coverageGapSources: {
        sources: [origin, { source: "timeline-item-projection" }, { source: "timeline-message-projection" }],
        totalSources: 3,
      },
    }))).toEqual(["unknown", "unknown"]);
  });

  it("does not use structural evidence from a different revision", async () => {
    const { props } = session(1, 0, {
      revision: 1,
      coverageGapSources: { sources: [], totalSources: 0 },
    });
    const { result } = renderHook(() => useEvtxCorrelation({ ...props, needItems: false }));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.gaps.previewCut).toBe(true);
  });
});
