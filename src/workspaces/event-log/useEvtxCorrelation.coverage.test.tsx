import { requireFixture } from "../../test-utils/require-fixture";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { InvalidCommandResponseError } from "../../lib/commands";
import type { EventLogAnalysisSessionStatus, EventLogAnalysisTimelinePage } from "../../lib/commands";
import { eventItem, fixtureEdges, recordFor, rid, synthetic, T0 } from "./evtx-correlation-test-fixtures";
import { linkCountsByRecord, recordLinkStatus } from "./evtx-origin-links";
import { buildOriginIndex } from "./evtx-origin-record";
import { scopeForChain } from "./evtx-origin-scope";
import { useEvtxCorrelation } from "./useEvtxCorrelation";

const SESSION_ID = "00000000-0000-4000-8000-0000000008a1";

type WirePage = Omit<EventLogAnalysisTimelinePage, "coverageGapSources"> & {
  coverageGapSources?: { sources: { source: string }[]; totalSources: number } | null;
};

function sessionItem(n: number, inputOrdinal: number, timestampMs = T0 + n * 1_000) {
  const item = eventItem(n, timestampMs);
  if (item.origin.kind !== "event") throw new Error("expected event");
  return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: String(n) } };
}

function session(size: number, totalCoverageGaps: number, overrides: Partial<WirePage> = {}) {
  const records = Array.from({ length: size }, (_, i) => recordFor(i + 1));
  const items = records.map((record, i) => sessionItem(record.eventRecordId, i));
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
    pending: false,
    scope: null,
    needItems: true,
    deps: { sleep: async () => {} },
  };
  return { props, records };
}

async function linkStatuses(
  { props, records }: ReturnType<typeof session>,
  scope: Parameters<typeof useEvtxCorrelation>[0]["scope"] = null,
) {
  const { result } = renderHook(() => useEvtxCorrelation({ ...props, scope }));
  await waitFor(() => expect(result.current.stage).toBe("ready"));
  const { linkPartners, origins, edges, scan, gaps } = result.current;
  expect(edges.complete).toBe(true);
  expect(scan.state).toBe("complete");
  const index = linkCountsByRecord(linkPartners, origins, buildOriginIndex(records, records), {
    records,
    edgeInputComplete: edges.complete,
    scanComplete: scan.state === "complete",
    gaps,
  });
  return records.map((record) => recordLinkStatus(index, record).kind);
}

afterEach(cleanup);

describe("reloading a completed scan for the same revision", () => {
  it.each(["pending gap", "fresh page"])("releases the previous 16 MiB of detail before another lookup after a %s", async (change) => {
    const { props } = session(2, 0, {
      items: [sessionItem(1, 0)], nextOffset: 1, totalEdges: 1,
      edgesPreview: [synthetic("pair", rid(1), rid(2))],
    });
    let release!: () => void;
    const suspended = new Promise<void>((resolve) => { release = resolve; });
    let calls = 0;
    const input: Parameters<typeof useEvtxCorrelation>[0] = {
      ...props, status: { ...props.status, totalEdges: 1 },
      deps: {
        ...props.deps,
        queryOriginItems: async (sessionId, revision, _ids, offset = 0, occurrenceOffset = 0) => {
          if (++calls === 3) await suspended;
          return {
            sessionId, revision, offset, occurrenceOffset, items: [sessionItem(offset + 1, offset)],
            nextOffset: offset === 0 ? 1 : null, nextOccurrenceOffset: 0,
            omittedBy: offset === 0 ? "bytes" : null, notFoundIds: [], serializedBytes: 8 * 1024 * 1024,
          };
        },
      },
    };
    const { result, rerender } = renderHook((p: typeof input) => useEvtxCorrelation(p), { initialProps: input });
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.itemsById.size).toBe(2);
    expect(calls).toBe(2);
    if (change === "pending gap") {
      rerender({ ...input, initialPage: null, pending: true });
      expect(result.current.updating).toBe(true);
      expect(result.current.itemsById.size).toBe(2);
      rerender(input);
    } else {
      rerender({ ...input, initialPage: { ...props.initialPage } });
    }
    await waitFor(() => expect(calls).toBe(3));
    expect.soft(result.current.hasItems).toBe(false);
    expect.soft(result.current.itemsById.size).toBe(0);
    expect.soft(result.current.model).toBe(result.current.counts?.model);
    act(() => release());
    await waitFor(() => expect(calls).toBe(4));
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.itemsById.size).toBe(2);
  });

  it("retires the failed 10-edge detail when refreshed counts recover all 50 edges", async () => {
    const edges = Array.from({ length: 50 }, (_, i) => synthetic(String(i), rid(2 * i + 1), rid(2 * i + 2)));
    const { props } = session(100, 0, { totalEdges: 50, edgesPreview: edges.slice(0, 10) });
    let available = false;
    const input: Parameters<typeof useEvtxCorrelation>[0] = {
      ...props, status: { ...props.status, totalEdges: 50 },
      deps: {
        ...props.deps,
        queryEdgePage: async (sessionId, offset) => {
          if (!available) throw new Error("edges down");
          return { sessionId, revision: 2, offset, totalEdges: 50, edges: edges.slice(offset),
            nextOffset: null, serializedBytes: 4_000 };
        },
      },
    };
    const { result, rerender } = renderHook((p: typeof input) => useEvtxCorrelation(p), { initialProps: input });
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.edges).toMatchObject({ loaded: 10, complete: false, error: "edges down" });
    available = true;
    rerender({ ...input, needItems: false, initialPage: { ...props.initialPage } });
    await waitFor(() => expect(result.current.counts?.edges.loaded).toBe(50));
    expect(result.current).toMatchObject({
      stage: "edgesOnly", hasItems: false, updating: false,
      edges: { loaded: 50, complete: true, error: null }, scan: { state: "idle" },
    });
    expect(result.current.model).toBe(result.current.counts?.model);
    expect(result.current.itemsById.size).toBe(0);
  });
});

describe("paged correlation gap sources", () => {
  function truncated(totalSources: number) {
    return session(4, 99 + totalSources, {
      coverageGapsPreview: Array(100).fill({ source: rid(1), reason: "first gap" }),
      coverageGapSources: { sources: [{ source: rid(1) }], totalSources },
    });
  }

  it("preserves the usable prefix when a later page contradicts the gap preview", async () => {
    const { props } = session(3, 2, {
      coverageGapsPreview: [1, 2].map((i) => ({ source: rid(i), reason: "gap" })),
      coverageGapSources: { sources: [{ source: rid(1) }], totalSources: 2 },
    });
    let calls = 0;
    const queryGapSources = vi.fn(async (sessionId: string, revision: number, offset: number) => ({
      sessionId, revision, offset, totalSources: 2, sources: [{ source: rid(++calls === 1 ? 3 : 2) }],
    }));
    const input = { ...props, deps: { ...props.deps, queryGapSources } };
    const { result } = renderHook(() => useEvtxCorrelation(input));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(queryGapSources).toHaveBeenCalledTimes(1);
    expect(result.current.gaps).toMatchObject({ previewCut: true, sourcePageRejected: true });
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.gaps.previewCut).toBe(false));
    expect(result.current.gaps.originIds).toEqual(new Set([rid(1), rid(2)]));
    expect(queryGapSources).toHaveBeenCalledTimes(2);
  });

  it("rechecks malformed gap sources only on manual retry after a complete item scan", async () => {
    const { props } = truncated(2);
    const queryGapSources = vi.fn(async (sessionId: string, revision: number, offset: number) => ({
      sessionId, revision, offset, totalSources: 2, sources: [{ source: rid(2) }],
    })).mockRejectedValueOnce(new InvalidCommandResponseError("Malformed source page"));
    const input = { ...props, deps: { ...props.deps, queryGapSources } };
    const { result } = renderHook(() => useEvtxCorrelation(input));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.scan.state).toBe("complete");
    expect(queryGapSources).toHaveBeenCalledTimes(1);
    expect(result.current.gaps.previewCut).toBe(true);
    expect(result.current.gaps).not.toMatchObject({ sourceLoadFailed: true });
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.gaps.previewCut).toBe(false));
    expect(queryGapSources.mock.calls).toEqual([[SESSION_ID, 2, 1], [SESSION_ID, 2, 1]]);
    expect(result.current.gaps.originIds).toEqual(new Set([rid(1), rid(2)]));
    expect(result.current.stage).toBe("ready");
  });

  it("does not retry a malformed gap source continuation or report a transport failure", async () => {
    const { props } = truncated(2);
    const queryGapSources = vi.fn(async () => {
      throw new InvalidCommandResponseError("Malformed source page");
    });
    const input = { ...props, deps: { ...props.deps, queryGapSources } };
    const { result } = renderHook(() => useEvtxCorrelation(input));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(queryGapSources).toHaveBeenCalledTimes(1);
    expect(result.current.gaps.previewCut).toBe(true);
    expect(result.current.gaps).not.toMatchObject({ sourceLoadFailed: true });
    expect(result.current.gaps).toMatchObject({ sourcePageRejected: true });
    expect(result.current.error).toBeNull();
  });

  it("resolves all gap sources before looking up items beyond the preview", async () => {
    const { props, records } = truncated(3);
    const items = props.initialPage.items.slice(0, 3);
    const queryGapSources = vi.fn(async (sessionId: string, revision: number, offset: number) => ({
      sessionId, revision, offset, totalSources: 3, sources: [{ source: rid(offset + 1) }],
    }));
    const queryOriginItems = vi.fn(async () => ({
      sessionId: SESSION_ID, revision: 2, offset: 0, occurrenceOffset: 0,
      nextOffset: null, nextOccurrenceOffset: 0, items, notFoundIds: [],
      omittedBy: null, serializedBytes: 300,
    }));
    const input = {
      ...props,
      initialPage: { ...props.initialPage, items: items.slice(0, 1), nextOffset: 1 },
      deps: { ...props.deps, queryGapSources, queryOriginItems },
    };
    expect(await linkStatuses({ props: input, records })).toEqual(["unknown", "unknown", "unknown", "none"]);
    expect(queryGapSources.mock.calls).toEqual([[SESSION_ID, 2, 1], [SESSION_ID, 2, 2]]);
    expect(queryOriginItems).toHaveBeenCalledTimes(1);
    expect(queryOriginItems).toHaveBeenCalledWith(SESSION_ID, 2, [rid(1), rid(2), rid(3)], 0, 0);
    expect(queryGapSources.mock.invocationCallOrder[1]).toBeLessThan(requireFixture(queryOriginItems.mock.invocationCallOrder[0]));
  });

  it.each([
    ["wrong session", { sessionId: "00000000-0000-4000-8000-0000000008a2" }],
    ["stale revision", { revision: 1 }],
    ["wrong offset", { offset: 0 }],
    ["changed total", { totalSources: 1 }],
    ["duplicate source", { sources: [{ source: rid(1) }] }],
    ["empty page", { sources: [] }],
    ["global marker", { sources: [{ source: "timeline-transport-projection" }] }],
    ["unavailable page", null],
  ] as const)("keeps every absence unknown for a %s", async (_name, override) => {
    const { props, records } = truncated(2);
    const queryGapSources = vi.fn(async () => {
      throw new Error("Gap sources unavailable");
    });
    if (override !== null) {
      queryGapSources.mockImplementationOnce(async () => ({
        sessionId: SESSION_ID, revision: 2, offset: 1, totalSources: 2,
        sources: [{ source: rid(2) }], ...override,
      }) as never);
    }
    const input = { ...props, deps: { ...props.deps, queryGapSources } };
    expect(await linkStatuses({ props: input, records })).toEqual(Array(4).fill("unknown"));
    expect(queryGapSources).toHaveBeenCalledWith(SESSION_ID, 2, 1);
  });
});

describe("structural correlation coverage", () => {
  it.each(["entry", "record"] as const)("checks Table links and scope when an untimed %s log cites position zero", async (kind) => {
    const totals = { totalUnplaced: 1, totalEdges: 1 };
    const { props, records } = session(2, 0, {
      ...totals, edgesPreview: [synthetic("pair", rid(1), rid(2))],
      unplacedPreview: [{
        reason: "missingTimestamp", message: "Processing request 1",
        origin: { kind: "log", file: "a.log", source: "a.log", line: 1,
          recordId: 1, component: null, machine: null, bundle: null },
        logInput: { kind, ordinal: 0 },
      }],
      coverageGapSources: { sources: [], totalSources: 0 },
    });
    const input = { ...props, inputRecords: records, status: { ...props.status, ...totals } };
    const { result } = renderHook(() => useEvtxCorrelation(input));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const { edges, scan, origins, linkPartners, gaps, inputRecords } = result.current;
    const originIndex = buildOriginIndex(records, inputRecords);
    const index = linkCountsByRecord(linkPartners, origins, originIndex, {
      records, edgeInputComplete: edges.complete, scanComplete: scan.state === "complete", gaps,
    });
    const scope = scopeForChain(
      { memberIds: [rid(1), rid(2)], unresolvedMemberIds: [] }, origins, originIndex,
      { edgeInputComplete: edges.complete },
    );
    const linked = { kind: "linked", count: 1, atLeast: false };
    const disputed = kind === "record";
    expect.soft(records.map((record) => recordLinkStatus(index, record))).toEqual([
      disputed ? { kind: "unknown" } : linked, linked,
    ]);
    expect.soft(scope.records).toEqual(disputed ? records.slice(1) : records);
    if (disputed) expect(scope.counts).toMatchObject({ unresolved: 1 });
  });

  it("withholds a Table count when an unlinked event claims a linked event's submitted position", async () => {
    const edgesPreview = [synthetic("contested", rid(1), rid(2)), synthetic("independent", rid(4), rid(5))];
    const { props, records } = session(6, 0, {
      items: [sessionItem(1, 0), sessionItem(2, 1), sessionItem(3, 0),
        sessionItem(4, 3), sessionItem(5, 4), sessionItem(6, 5)],
      totalEdges: edgesPreview.length, edgesPreview,
      coverageGapSources: { sources: [], totalSources: 0 },
    });
    const input = { ...props, inputRecords: records, status: { ...props.status, totalEdges: edgesPreview.length } };
    const { result } = renderHook(() => useEvtxCorrelation(input));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const { edges, scan, origins, linkPartners, gaps, inputRecords } = result.current;
    expect(edges.complete).toBe(true);
    expect(scan.state).toBe("complete");
    const index = linkCountsByRecord(linkPartners, origins, buildOriginIndex(records, inputRecords), {
      records, edgeInputComplete: edges.complete, scanComplete: scan.state === "complete", gaps,
    });
    const statuses = records.map((record) => recordLinkStatus(index, record));
    const linked = { kind: "linked", count: 1, atLeast: false };
    expect(statuses[1]).toEqual(linked);
    expect(statuses.slice(3)).toEqual([linked, linked, { kind: "none" }]);
    expect(statuses[0]).toEqual({ kind: "unknown" });
  });

  it.each([
    [false, 2, 2], [true, 2, 2], [false, 1, 2], [true, 1, 2], [false, 1, 1],
  ] as const)("keeps record links unknown before all origins are read (needItems=%s, page=%i, status=%i)", async (needItems, totalUnplaced, statusTotal) => {
    const items = [sessionItem(1, 0)];
    if (statusTotal === 1) {
      const twin = sessionItem(2, 2);
      items.push({ ...twin, origin: { ...twin.origin, provider: "Other" } });
    }
    const { props } = session(items.length, 0, {
      items,
      totalEdges: 1,
      edgesPreview: fixtureEdges("exactPair"),
      totalUnplaced,
      unplacedPreview: [{ origin: sessionItem(2, 1, T0).origin, reason: "missingTimestamp", message: "Session started" }],
      coverageGapSources: { sources: [], totalSources: 0 },
    });
    const status = { ...props.status, totalEdges: 1, totalUnplaced: statusTotal };
    const { result } = renderHook(() => useEvtxCorrelation({ ...props, status, needItems }));
    await waitFor(() => expect(result.current.stage).toBe(needItems ? "ready" : "edgesOnly"));
    const { edges, scan, origins, linkPartners, gaps } = result.current;
    expect(edges.complete).toBe(true);
    expect(scan.state).toBe(needItems ? "complete" : "idle");
    const omitted = { ...recordFor(needItems ? 1 : 2), id: 3, provider: "Other" };
    const records = [recordFor(1), recordFor(2), omitted];
    const originIndex = buildOriginIndex(records, records);
    const index = linkCountsByRecord(linkPartners, origins, originIndex, {
      records, edgeInputComplete: edges.complete, scanComplete: scan.state === "complete", gaps,
    });
    expect(records.map((record) => recordLinkStatus(index, record).kind)).toEqual(["unknown", "unknown", "unknown"]);
    expect(linkPartners.get(rid(1))).toBe(1);
    if (needItems) expect(result.current.itemsById.has(rid(1))).toBe(true);
    const scope = scopeForChain(
      { memberIds: [rid(1)], unresolvedMemberIds: [rid(2)] }, origins, originIndex,
      { edgeInputComplete: edges.complete },
    );
    expect(scope.records).toEqual([]);
    expect(scope.counts).toMatchObject({ unresolved: 2 });
  });

  it("keeps absence unknown without edges when an unplaced origin is omitted", async () => {
    const { props, records } = session(1, 0, {
      totalUnplaced: 1, coverageGapSources: { sources: [], totalSources: 0 },
    });
    const status = { ...props.status, totalUnplaced: 1 };
    expect(await linkStatuses({ props: { ...props, status }, records })).toEqual(["unknown"]);
  });

  it("marks both providers sharing a placed gap ID and leaves a quiet record clear", async () => {
    const first = sessionItem(1, 0, T0);
    const second = { ...first, origin: { ...first.origin, inputOrdinal: 1, provider: "Other" } };
    const { props } = session(3, 1, {
      items: [first, second, sessionItem(3, 2)],
      coverageGapsPreview: [{ source: rid(1), reason: "gap" }],
      coverageGapSources: { sources: [{ source: rid(1) }], totalSources: 1 },
    });
    const record = recordFor(1);
    const records = [record, { ...record, id: 2, provider: "Other" }, recordFor(3)];
    expect(await linkStatuses({ props, records })).toEqual(["unknown", "unknown", "none"]);
  });
  function cutLogPreview(size: number) {
    const sources = Array.from({ length: 257 }, (_, i) => ({ source: rid(i + 1) }));
    const input = session(size, sources.length, {
      totalUnplaced: 101,
      unplacedPreview: Array.from({ length: 100 }, (_, i) => ({
        reason: "missingTimestamp" as const,
        message: `Processing request ${i + 1}`,
        origin: { kind: "log" as const, file: "a.log", source: "a.log", line: i + 1,
          recordId: i + 1, component: null, machine: null, bundle: null },
      })),
      coverageGapsPreview: sources.slice(0, 100).map(({ source }) => ({
        source, reason: "exact ActivityId identity group exceeds the 256-member correlation limit",
      })),
      coverageGapSources: { sources, totalSources: sources.length },
    });
    input.props.status = { ...input.props.status, totalUnplaced: 101 };
    return input;
  }

  it.each([
    ["valid prefix", "none"],
    ["skipped offset", "unknown"],
    ["unexpected placed log", "unknown"],
  ] as const)("attributes paged event gaps with a cut log preview and %s", async (mode, quiet) => {
    const { props, records } = cutLogPreview(1001);
    const page = props.initialPage;
    const items = page.items.slice(0, 1000);
    if (mode === "unexpected placed log") {
      items[999] = { ...requireFixture(items[999]), origin: requireFixture(page.unplacedPreview[0]).origin };
    }
    const queryOriginItems = vi.fn(async (sessionId: string, revision: number, ids: readonly string[]) => ({
      sessionId, revision, offset: 0, occurrenceOffset: 0,
      nextOffset: null, nextOccurrenceOffset: 0, notFoundIds: [], omittedBy: null,
      serializedBytes: ids.length * 100,
      items: page.items.filter(({ origin }) => origin.kind === "event" && ids.includes(origin.stableId)),
    }));
    const input = {
      ...props,
      initialPage: { ...page, items, nextOffset: mode === "skipped offset" ? 1001 : 1000 },
      deps: { ...props.deps, queryOriginItems },
    };
    const statuses = await linkStatuses({ props: input, records }, {
      visibleCount: 1001, loadedCount: 1001, textLogCount: 101,
    });
    expect(queryOriginItems.mock.calls.flatMap(([, , ids]) => ids)).toEqual(
      Array.from({ length: 257 }, (_, i) => rid(i + 1)),
    );
    expect(statuses.slice(0, 257)).toEqual(Array(257).fill("unknown"));
    expect(statuses.slice(257)).toEqual(Array(744).fill(quiet));
  });

  it.each([
    [258, 101, "none"],
    [259, 100, "unknown"],
    [null, 101, "unknown"],
  ] as const)("attributes placed gaps with a cut unplaced preview (events=%s, logs=%i)", async (visibleCount, textLogCount, quiet) => {
    const input = cutLogPreview(258);
    const scope = visibleCount === null ? null : { visibleCount, loadedCount: visibleCount, textLogCount };
    const statuses = await linkStatuses(input, scope);
    expect(statuses.slice(0, 257)).toEqual(Array(257).fill("unknown"));
    expect(statuses[257]).toBe(quiet);
  });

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
    await waitFor(() => expect(result.current.stage).toBe("unavailable"));
    expect(result.current.builtFor).toBeNull();
    expect(result.current.counts).toBeNull();
    expect(result.current.gaps.previewCut).toBe(true);
  });
});
