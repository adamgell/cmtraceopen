/**
 * The shared correlation data: when it loads, what it keeps, what it throws away.
 *
 * `FakeSession` answers the paged queries from arrays and records every call. A gate lets a test
 * hold one reply open while the session changes underneath it.
 */
import { useLayoutEffect } from "react";
import { requireFixture } from "../../test-utils/require-fixture";
import { act, cleanup, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  EventLogAnalysisEdgePage,
  EventLogAnalysisSessionStatus,
  EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { buildCorrelationChains } from "./evtx-correlation-chains";
import type { CorrelationLoadDeps } from "./evtx-correlation-load";
import { recordFor, synthetic } from "./evtx-correlation-test-fixtures";
import { describeUnplaced, unplacedCopyText } from "./evtx-unplaced";
import type { EvtxRecord } from "./types";
import {
  CORRELATION_SETTLE_MS,
  EvtxCorrelationProvider,
  NO_FINDINGS,
  UNAVAILABLE_CORRELATION,
  useEvtxCorrelation,
  useEvtxCorrelationData,
  type UseEvtxCorrelationOptions,
} from "./useEvtxCorrelation";
import { timelineOriginId, type TimelineCorrelationEdge, type TimelineCoverageGap, type TimelineItem } from "./unified-timeline";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

afterEach(cleanup);

function itemAt(index: number): TimelineItem {
  return {
    timestampMs: 1_000_000 + 1_000 * index,
    severity: index % 7 === 0 ? "error" : "info",
    message: `message ${index}`,
    origin: {
      kind: "event",
      stableId: `item-${index}`,
      source: "Live",
      machine: "HOST",
      bundle: null,
      channel: "System",
      provider: "P",
      processId: null,
      eventId: 100 + (index % 50),
      recordId: index + 1,
    },
  };
}

function edgeBetween(index: number, from: number, to: number): TimelineCorrelationEdge {
  const a = `item-${from}`;
  const b = `item-${to}`;
  return {
    id: `edge-${index}`,
    fromId: a,
    toId: b,
    key: { kind: "activityId", value: `k${index}` },
    strength: "exact",
    confidence: "high",
    candidateIds: [],
    evidence: [
      { originId: a, field: "activityId", value: `k${index}` },
      { originId: b, field: "activityId", value: `k${index}` },
    ],
    coverage: { state: "covered" },
  };
}

interface Gate {
  promise: Promise<void>;
  open: () => void;
}
function gate(): Gate {
  let open!: () => void;
  const promise = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { promise, open };
}

interface SessionOptions {
  id?: string;
  revision?: number;
  itemCount: number;
  /** Pairs (from, to) of item indices. */
  pairs: [number, number][];
  previewEdges?: number;
  unplacedCount?: number;
  totalUnplaced?: number;
  /** The coverage gaps the first page's preview carries. */
  gaps?: TimelineCoverageGap[];
  /** What the session counts, when it is not the preview's length. */
  totalCoverageGaps?: number;
}

class FakeSession {
  readonly id: string;
  readonly revision: number;
  readonly items: TimelineItem[];
  readonly edges: TimelineCorrelationEdge[];
  readonly previewEdges: number;
  readonly originCalls: { originIds: readonly string[]; offset: number; occurrenceOffset: number }[] = [];
  readonly edgeCalls: { offset: number; limit: number }[] = [];
  readonly failEdgePages = { remaining: 0 };
  readonly failOriginReplies = { remaining: 0 };
  edgeGate: Gate | null = null;
  originGate: Gate | null = null;
  totalEdgesOverride: number | undefined;
  private readonly options: SessionOptions;

  constructor(options: SessionOptions) {
    this.options = options;
    this.id = options.id ?? "00000000-0000-4000-8000-0000000008a1";
    this.revision = options.revision ?? 1;
    this.items = Array.from({ length: options.itemCount }, (_, i) => itemAt(i));
    this.edges = options.pairs.map(([from, to], i) => edgeBetween(i, from, to));
    this.previewEdges = options.previewEdges ?? this.edges.length;
  }

  status(): EventLogAnalysisSessionStatus {
    return {
      sessionId: this.id,
      revision: this.revision,
      totalItems: this.items.length,
      eventItems: this.items.length,
      logItems: 0,
      totalUnplaced: this.options.totalUnplaced ?? this.options.unplacedCount ?? 0,
      totalEdges: this.edges.length,
      totalCoverageGaps: this.options.totalCoverageGaps ?? this.options.gaps?.length ?? 0,
      finalized: true,
    };
  }

  page(offset = 0, limit = 1_000): EventLogAnalysisTimelinePage {
    const slice = this.items.slice(offset, offset + limit);
    const end = offset + slice.length;
    const { finalized: _finalized, ...status } = this.status();
    const gaps = this.options.gaps ?? [];
    const sources = [...new Set(gaps.map(({ source }) => source))].map((source) => ({ source }));
    return {
      ...status,
      totalEdges: this.totalEdgesOverride ?? this.edges.length,
      offset,
      nextOffset: end < this.items.length ? end : null,
      serializedBytes: Math.max(1, slice.length * 100),
      items: slice,
      unplacedPreview: Array.from({ length: this.options.unplacedCount ?? 0 }, (_, i) => ({
        origin: itemAt(10_000 + i).origin,
        reason: "missingTimestamp" as const,
        message: `message ${10_000 + i}`,
      })),
      edgesPreview: offset === 0 ? this.edges.slice(0, this.previewEdges) : [],
      coverageGapsPreview: offset === 0 ? gaps.slice(0, 100) : [],
      coverageGapSources: offset === 0
        ? { sources, totalSources: this.options.totalCoverageGaps ?? sources.length }
        : null,
    };
  }

  readonly sleeps: number[] = [];
  sleepGate: Gate | null = null;

  deps(): Partial<CorrelationLoadDeps> {
    return {
      sleep: async (ms) => {
        this.sleeps.push(ms);
        if (ms > 0 && this.sleepGate !== null) await this.sleepGate.promise;
      },
      queryGapSources: async (sessionId, revision, offset) => ({
        sessionId, revision, offset, sources: [], totalSources: this.options.totalCoverageGaps ?? 0,
      }),
      queryOriginItems: async (sessionId, revision, originIds, offset, occurrenceOffset) => {
        this.originCalls.push({ originIds, offset, occurrenceOffset });
        expect([sessionId, revision]).toEqual([this.id, this.revision]);
        if (this.originGate !== null) await this.originGate.promise;
        if (this.failOriginReplies.remaining > 0) {
          this.failOriginReplies.remaining -= 1;
          throw new Error("timeline down");
        }
        const byId = new Map(this.items.map((item) => [timelineOriginId(item.origin), item]));
        const requested = originIds.slice(offset);
        const items = requested.flatMap((id) => {
          const item = byId.get(id);
          return item === undefined ? [] : [item];
        });
        return {
          sessionId, revision, offset, occurrenceOffset, items,
          nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null,
          notFoundIds: requested.filter((id) => !byId.has(id)),
          serializedBytes: Math.max(1, 100 * requested.length),
        };
      },
      queryEdgePage: async (_sessionId, offset, limit) => {
        this.edgeCalls.push({ offset, limit });
        if (this.edgeGate !== null) await this.edgeGate.promise;
        if (this.failEdgePages.remaining > 0) {
          this.failEdgePages.remaining -= 1;
          throw new Error("edges down");
        }
        const slice = this.edges.slice(offset, offset + limit);
        const end = offset + slice.length;
        const page: EventLogAnalysisEdgePage = {
          sessionId: this.id,
          revision: this.revision,
          offset,
          nextOffset: end < this.edges.length ? end : null,
          totalEdges: this.edges.length,
          edges: slice,
          serializedBytes: Math.max(1, slice.length * 50),
        };
        return page;
      },
    };
  }

  props(overrides: Partial<UseEvtxCorrelationOptions> = {}): UseEvtxCorrelationOptions {
    return {
      status: this.status(),
      initialPage: this.page(),
      pending: false,
      scope: null,
      needItems: false,
      settleMs: CORRELATION_SETTLE_MS,
      deps: this.deps(),
      ...overrides,
    };
  }
}

const NONE: UseEvtxCorrelationOptions = {
  status: null,
  initialPage: null,
  pending: false,
  scope: null,
  needItems: false,
};

describe("with no session", () => {
  it("reads as unavailable: no model, an unknown total, no call", () => {
    const { result } = renderHook(() => useEvtxCorrelation(NONE));
    expect(result.current.stage).toBe("unavailable");
    expect(result.current.model).toBeNull();
    expect(result.current.edges.totalEdges).toBeNull();
    expect(result.current.hasItems).toBe(false);
    expect(result.current.updating).toBe(false);
  });

  it("reads as pending while a session is being built, still with no model", () => {
    const { result } = renderHook(() => useEvtxCorrelation({ ...NONE, pending: true }));
    expect(result.current.stage).toBe("pending");
    expect(result.current.model).toBeNull();
  });

  it("is unavailable outside a provider", () => {
    const { result } = renderHook(() => useEvtxCorrelationData());
    expect(result.current).toBe(UNAVAILABLE_CORRELATION);
  });

  it("gives what the provider gives", () => {
    const seen: string[] = [];
    function Probe() {
      seen.push(useEvtxCorrelationData().stage);
      return <span>probe</span>;
    }
    render(
      <EvtxCorrelationProvider value={{ ...UNAVAILABLE_CORRELATION, stage: "ready" }}>
        <Probe />
      </EvtxCorrelationProvider>,
    );
    expect(screen.getByText("probe")).toBeInTheDocument();
    expect(seen).toEqual(["ready"]);
  });
});

describe("edges only (the Insights card, which needs counts and no scan)", () => {
  it("builds a counts-only model from a complete preview with no call at all", async () => {
    const session = new FakeSession({ itemCount: 3_000, pairs: [[1, 2], [3, 4], [5, 6], [7, 8]] });
    const props = session.props();
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.model?.counts).toEqual({
      exact: 4,
      candidate: 0,
      ambiguous: 0,
      coverageBlocked: 0,
    });
    expect(result.current.model?.edgeInputComplete).toBe(true);
    expect(result.current.hasItems).toBe(false);
    expect(result.current.model?.chains.every((chain) => chain.title === null)).toBe(true);
    expect(result.current.edges).toEqual({ loaded: 4, totalEdges: 4, complete: true, error: null });
    expect(session.originCalls).toEqual([]);
    expect(session.edgeCalls).toEqual([]);
    expect(session.sleeps).not.toContain(CORRELATION_SETTLE_MS);
  });

  it("publishes the chain model's own rows in its own order, with and without items", async () => {
    // More than the 100 row cap, so the order decides which rows are shown at all.
    const pairs: [number, number][] = Array.from({ length: 120 }, (_, i) => [(119 - i) * 2, (119 - i) * 2 + 1]);
    const session = new FakeSession({ itemCount: 300, pairs });
    const expected = (withItems: boolean) =>
      buildCorrelationChains({
        items: withItems ? session.items : [],
        timelineEdges: session.edges,
        totalTimelineEdges: session.edges.length,
        findings: NO_FINDINGS,
      });
    const countsProps = session.props();
    const counts = renderHook(() => useEvtxCorrelation(countsProps));
    await waitFor(() => expect(counts.result.current.stage).toBe("edgesOnly"));
    expect(counts.result.current.model).toEqual(expected(false));
    expect(counts.result.current.model?.chains).toHaveLength(100);
    expect(counts.result.current.model?.omittedCount).toBe(20);

    const itemProps = session.props({ needItems: true });
    const full = renderHook(() => useEvtxCorrelation(itemProps));
    await waitFor(() => expect(full.result.current.stage).toBe("ready"));
    expect(full.result.current.model).toEqual(expected(true));
  });

  it("never scans the timeline for a consumer that does not need items", async () => {
    const session = new FakeSession({ itemCount: 5_000, pairs: [[1, 2000]] });
    const props = session.props({ needItems: false });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(session.originCalls).toEqual([]);
  });

  it("exposes link partners from the uncapped pairs, past the 100 row cap", async () => {
    const pairs: [number, number][] = Array.from({ length: 150 }, (_, i) => [i * 2, i * 2 + 1]);
    const session = new FakeSession({ itemCount: 400, pairs });
    const props = session.props();
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.model?.chains).toHaveLength(100);
    expect(result.current.model?.linkedPairs).toHaveLength(150);
    expect(result.current.linkPartners.size).toBe(300);
    expect(result.current.linkPartners.get("item-299")).toBe(1);
  });

  it("uses no finding title: the join is undecided (decision B on #838)", () => {
    expect(NO_FINDINGS).toEqual([]);
  });
});

describe("correlation while disabled", () => {
  it.each([false, true])("skips even edge reads on a cold start (needItems: %s)", async (needItems) => {
    const session = new FakeSession({ itemCount: 3, pairs: [[1, 2]], previewEdges: 0 });
    const props = { ...session.props({ needItems, initialPage: session.page(0, 1) }), enabled: false };
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await act(async () => undefined);
    expect.soft(session.edgeCalls).toEqual([]);
    expect.soft(session.originCalls).toEqual([]);
    expect(result.current.stage).toBe("unavailable");
  });

  it.each(["edge", "origin"])("recovers a failed %s read when the same page reopens", async (kind) => {
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 1], [2, 3]], previewEdges: 1 });
    const failure = kind === "edge" ? session.failEdgePages : session.failOriginReplies;
    const calls = kind === "edge" ? session.edgeCalls : session.originCalls;
    failure.remaining = 99;
    const active = session.props({ needItems: true, initialPage: session.page(0, 1) });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: active,
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(calls).toHaveLength(3);
    expect(result.current.itemsById.has("item-3")).toBe(false);
    if (kind === "edge") {
      expect(result.current.edges).toMatchObject({ loaded: 1, complete: false, error: "edges down" });
      expect(result.current.linkPartners.has("item-3")).toBe(false);
    } else {
      expect(result.current.scan).toMatchObject({ state: "incomplete", error: "timeline down" });
    }

    rerender({ ...active, enabled: false });
    expect(result.current.stage).toBe("unavailable");
    failure.remaining = 0;
    rerender(active);
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect.soft(calls).toHaveLength(4);
    expect.soft(result.current.edges.complete).toBe(true);
    expect.soft(result.current.scan.state).toBe("complete");
    expect.soft(result.current.linkPartners.get("item-3")).toBe(1);
    expect(result.current.itemsById.has("item-3")).toBe(true);
  });

  it("keeps the 24 MiB edge budget stop when the same page reopens", async () => {
    const session = new FakeSession({ itemCount: 8, pairs: [[0, 1], [2, 3], [4, 5], [6, 7]], previewEdges: 1 });
    const deps = session.deps();
    const edgePage = requireFixture(deps.queryEdgePage);
    const active = session.props({
      needItems: true, initialPage: session.page(0, 1),
      deps: {
        ...deps,
        // The preview leaves room for only two of the three 8 MiB replies.
        queryEdgePage: async (id, offset) => ({
          ...await edgePage(id, offset, 1), serializedBytes: 8 * 1024 * 1024,
        }),
      },
    });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: active,
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const stopped = result.current.edges;
    expect(stopped).toMatchObject({
      loaded: 3, totalEdges: 4, complete: false, error: expect.stringContaining("byte budget"),
    });
    expect(session.edgeCalls.map(({ offset }) => offset)).toEqual([1, 2, 3]);
    expect(session.originCalls).toHaveLength(1);

    rerender({ ...active, enabled: false });
    expect(result.current.stage).toBe("unavailable");
    rerender(active);
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.edges).toEqual(stopped);
    expect(result.current.linkPartners.get("item-5")).toBe(1);
    expect(result.current.linkPartners.has("item-7")).toBe(false);
    expect.soft(session.edgeCalls.map(({ offset }) => offset)).toEqual([1, 2, 3]);
    expect(session.originCalls).toHaveLength(1);
  });

  it("hides completed data and reuses it only for the same first page on reopen", async () => {
    const session = new FakeSession({ itemCount: 3, pairs: [[1, 2]], previewEdges: 0 });
    const active = session.props({ needItems: true, initialPage: session.page(0, 1) });
    const disabled = { ...active, enabled: false };
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: active,
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const model = requireFixture(result.current.model);
    expect(result.current.itemsById.has("item-1")).toBe(true);

    rerender(disabled);
    expect.soft(result.current).toMatchObject({
      stage: "unavailable", builtFor: null, model: null, counts: null, unplacedList: null,
    });
    expect.soft(result.current.itemsById.size).toBe(0);
    rerender(active);
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.model).toBe(model);
    expect(session.edgeCalls).toHaveLength(1);
    expect(session.originCalls).toHaveLength(1);

    rerender(disabled);
    const initialPage = { ...session.page(0, 1), edgesPreview: [edgeBetween(0, 0, 2)] };
    rerender({ ...disabled, initialPage });
    await act(async () => undefined);
    expect.soft(session.originCalls).toHaveLength(1);
    rerender({ ...active, initialPage });
    await waitFor(() => expect(result.current.itemsById.has("item-0")).toBe(true));
    expect(result.current.itemsById.has("item-1")).toBe(false);
    expect(session.edgeCalls).toHaveLength(1);
    expect(session.originCalls).toHaveLength(2);
  });
});

describe("paging a short preview", () => {
  it("waits for the settle delay before the first call, then reads the rest", async () => {
    const pairs: [number, number][] = Array.from({ length: 50 }, (_, i) => [i * 2, i * 2 + 1]);
    const session = new FakeSession({ itemCount: 200, pairs, previewEdges: 10 });
    const props = session.props();
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(session.sleeps[0]).toBe(CORRELATION_SETTLE_MS);
    expect(session.edgeCalls).toEqual([{ offset: 10, limit: 1_000 }]);
    expect(result.current.model?.edgeInputComplete).toBe(true);
    expect(result.current.model?.counts.exact).toBe(50);
    expect(result.current.edges).toMatchObject({ loaded: 50, totalEdges: 50, complete: true });
  });

  it("holds no call open while the settle delay runs, so a session replaced inside it costs nothing", async () => {
    const pairs: [number, number][] = Array.from({ length: 50 }, (_, i) => [i * 2, i * 2 + 1]);
    const first = new FakeSession({ itemCount: 200, pairs, previewEdges: 10, id: "00000000-0000-4000-8000-0000000008a1" });
    const second = new FakeSession({ itemCount: 200, pairs, previewEdges: 10, id: "00000000-0000-4000-8000-0000000008a2" });
    first.sleepGate = gate();
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: first.props(),
    });
    await waitFor(() => expect(first.sleeps).toContain(CORRELATION_SETTLE_MS));
    rerender(second.props());
    await waitFor(() => expect(result.current.builtFor).toBe(`${second.id}:1`));
    act(() => first.sleepGate?.open());
    await act(async () => undefined);
    expect(first.edgeCalls).toEqual([]);
    expect(second.edgeCalls).toHaveLength(1);
    expect(result.current.builtFor).toBe(`${second.id}:1`);
  });

  it("builds an incomplete model when the pages fail, and says how many edges were left out", async () => {
    const pairs: [number, number][] = Array.from({ length: 50 }, (_, i) => [i * 2, i * 2 + 1]);
    const session = new FakeSession({ itemCount: 200, pairs, previewEdges: 10 });
    session.failEdgePages.remaining = 99;
    const props = session.props();
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.model?.edgeInputComplete).toBe(false);
    expect(result.current.model?.unloadedEdgeCount).toBe(40);
    expect(result.current.edges).toMatchObject({
      loaded: 10,
      totalEdges: 50,
      complete: false,
      error: "edges down",
    });
  });

  it("treats a total that is not a count as unknown, never as 0, and the model as incomplete", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2], [3, 4]] });
    session.totalEdgesOverride = Number.NaN;
    const props = session.props();
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.edges.totalEdges).toBeNull();
    expect(result.current.edges.complete).toBe(false);
    expect(result.current.model?.edgeInputComplete).toBe(false);
    expect(result.current.model?.unloadedEdgeCount).toBe(0);
    expect(session.edgeCalls).toEqual([]);
  });
});

describe("items (the Correlation view and the Chains tab)", () => {
  it("builds the full model straight from a one-page timeline, with no call", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2], [3, 4]] });
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.hasItems).toBe(true);
    expect(result.current.model?.chains.every((chain) => chain.title !== null)).toBe(true);
    expect(result.current.model?.chains.every((chain) => chain.unresolvedMemberIds.length === 0)).toBe(true);
    expect(result.current.scan.state).toBe("complete");
    expect(session.originCalls).toEqual([]);
    expect([...result.current.itemsById.keys()].sort()).toEqual(["item-1", "item-2", "item-3", "item-4"]);
  });

  it.each([false, true])("keeps the chain title, item and origin together for duplicate IDs (reversed: %s)", async (reversed) => {
    const session = new FakeSession({ itemCount: 4, pairs: [[1, 3]] });
    const first = itemAt(1);
    if (first.origin.kind !== "event") throw new Error("expected event");
    const failure: TimelineItem = {
      ...first,
      origin: { ...first.origin, processId: 17 },
      severity: "error",
      message: "failed",
    };
    session.items[1] = reversed ? failure : first;
    session.items[2] = reversed ? first : failure;
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.model?.chains[0]?.title).toBe("101 · failed");
    expect(result.current.itemsById.get("item-1")).toEqual(failure);
    expect(result.current.origins?.get("item-1")).toEqual(failure.origin);
  });

  it.each([
    [0, 41, false], [0, 41, true], [41, 0, false], [41, 0, true],
    [0, null, false], [0, null, true], [0, 0, false],
  ] as const)("checks repeated placed process IDs %s and %s at one position (reversed: %s)", async (pid, other, reversed) => {
    const { buildOriginIndex, soleRecordForOrigin } = await import("./evtx-origin-record");
    const { linkCountsByRecord, recordLinkStatus } = await import("./evtx-origin-links");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({ itemCount: 2, pairs: [[0, 1]] });
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = index;
      if (index === 1) origin.processId = pid;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId,
        timestampEpoch: timestampMs, processId: origin.processId };
    });
    const first = requireFixture(session.items[1]);
    if (first.origin.kind !== "event") throw new Error("Expected an event fixture");
    const copy: TimelineItem = { ...first, origin: { ...first.origin, processId: other } };
    first.severity = "error"; // The matching occurrence wins display preference in either order.
    session.items.splice(reversed ? 1 : 2, 0, copy);
    const props = session.props({ needItems: true, inputRecords: records });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(session.originCalls).toEqual([]);
    const data = result.current;
    const index = buildOriginIndex(records, data.inputRecords);
    const links = linkCountsByRecord(data.linkPartners, data.origins, index, {
      records, edgeInputComplete: data.edges.complete, scanComplete: true, gaps: data.gaps,
    });
    const conflict = other !== null && other !== pid;
    expect(recordLinkStatus(links, requireFixture(records[0]))).toMatchObject({ kind: "linked", count: 1 });
    expect.soft(recordLinkStatus(links, requireFixture(records[1])).kind).toBe(conflict ? "unknown" : "linked");
    const scope = scopeForChain(requireFixture(data.model?.chains[0]), data.origins, index,
      { edgeInputComplete: data.edges.complete });
    expect.soft(scope.records).toEqual(conflict ? [records[0]] : records);
    expect(data.itemsById.get("item-1")?.origin).toEqual(first.origin);
    const origin = data.origins?.get("item-1");
    const original = !Array.isArray(origin) && origin?.kind === "event" ? soleRecordForOrigin(origin, index) : null;
    expect.soft(original).toBe(conflict ? null : records[1]);
  });

  it.each([false, true])("leaves a shared ID unresolved when providers disagree (reversed: %s)", async (reversed) => {
    const session = new FakeSession({ itemCount: 4, pairs: [[1, 3]] });
    const first = itemAt(1);
    if (first.origin.kind !== "event") throw new Error("expected event");
    const other: TimelineItem = {
      ...first,
      origin: { ...first.origin, provider: "Other" },
      timestampMs: 1_002_000,
      message: "other provider",
    };
    session.items[1] = reversed ? other : first;
    session.items[2] = reversed ? first : other;
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const candidates = result.current.origins?.get("item-1");
    expect(candidates).toHaveLength(2);
    expect(candidates).toEqual(expect.arrayContaining([first.origin, other.origin]));
    expect(result.current.itemsById.has("item-1")).toBe(false);
    const chain = result.current.model?.chains[0];
    expect(chain?.memberIds).toEqual(["item-3"]);
    expect(chain?.unresolvedMemberIds).toEqual(["item-1"]);
    expect(chain?.edges).toHaveLength(1);
    expect(chain?.title).toBe("103 · message 3");
  });

  it.each([false, true])("withholds a shared ID's link when unpositioned machines disagree (reversed: %s)", async reversed => {
    const session = new FakeSession({ itemCount: 4, pairs: [[1, 3]] });
    const first = itemAt(1);
    if (first.origin.kind !== "event") throw new Error("expected event");
    const other: TimelineItem = { ...first, origin: { ...first.origin, machine: "OTHER" } };
    session.items[1] = reversed ? other : first;
    session.items[2] = reversed ? first : other;
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const candidates = result.current.origins?.get("item-1");
    expect(candidates).toHaveLength(2);
    expect(candidates).toEqual(expect.arrayContaining([first.origin, other.origin]));
    expect(result.current.itemsById.has("item-1")).toBe(false);
    for (const view of [result.current, result.current.counts]) {
      expect(view?.model?.linkedPairs).toEqual([]);
    }
  });

  it("excludes a shared placed and unplaced ID from unplaced proof", async () => {
    const session = new FakeSession({ itemCount: 4, pairs: [[1, 3]], unplacedCount: 2 });
    const first = itemAt(1);
    if (first.origin.kind !== "event") throw new Error("expected event");
    const page = session.page();
    const other = { ...first.origin, provider: "Other" };
    const props = session.props({
      needItems: true,
      initialPage: {
        ...page,
        unplacedPreview: page.unplacedPreview.map((entry, index) => ({
          ...entry,
          origin: index === 0 ? other : itemAt(20).origin,
        })),
      },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));

    expect(result.current.origins?.get("item-1")).toHaveLength(2);
    expect(result.current.itemsById.has("item-1")).toBe(false);
    const { unplaced } = result.current;
    expect(unplaced.scanComplete).toBe(true);
    expect(unplaced.unplacedListComplete).toBe(true);
    expect(unplaced.unplacedIds.has("item-1")).toBe(false);
    expect(unplaced.unplacedIds.has("item-20")).toBe(true);
  });

  it.each([0, 41, null])("respects preview process ID %s when the completed lookup omits it", async (processId) => {
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { linkCountsByRecord, recordLinkStatus } = await import("./evtx-origin-links");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({ itemCount: 2, pairs: [[0, 1]] });
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = index;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId,
        timestampEpoch: timestampMs, processId: index === 0 ? 41 : null };
    });
    const first = requireFixture(session.items[0]);
    if (first.origin.kind !== "event") throw new Error("Expected an event fixture");
    const initialPage = {
      ...session.page(0, 1),
      items: [{ ...first, origin: { ...first.origin, processId } }],
    };
    const props = session.props({ needItems: true, inputRecords: records, initialPage });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(session.originCalls).toHaveLength(1);
    const data = result.current;
    const index = buildOriginIndex(records, data.inputRecords);
    const links = linkCountsByRecord(data.linkPartners, data.origins, index, {
      records, edgeInputComplete: data.edges.complete, scanComplete: true, gaps: data.gaps,
    });
    expect(recordLinkStatus(links, requireFixture(records[1]))).toMatchObject({ kind: "linked", count: 1 });
    expect.soft(recordLinkStatus(links, requireFixture(records[0])).kind).toBe(processId === 0 ? "unknown" : "linked");
    const scope = scopeForChain(requireFixture(data.model?.chains[0]), data.origins, index,
      { edgeInputComplete: data.edges.complete });
    expect.soft(scope.records).toEqual(processId === 0 ? [records[1]] : records);
  });

  it("looks up the endpoints across a large timeline", async () => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200], [2_400, 7]] });
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(session.originCalls).toHaveLength(1);
    expect(session.originCalls[0]).toMatchObject({ offset: 0, occurrenceOffset: 0 });
    expect([...requireFixture(session.originCalls[0]).originIds].sort()).toEqual([
      "item-1200", "item-2400", "item-5", "item-7",
    ]);
    expect([...result.current.itemsById.keys()].sort()).toEqual([
      "item-1200",
      "item-2400",
      "item-5",
      "item-7",
    ]);
    expect(result.current.scan).toMatchObject({
      state: "complete",
      progress: { checkedIds: 4, totalIds: 4, retainedItems: 4 },
      stoppedBy: null,
      error: null,
    });
    expect(result.current.model?.chains.every((chain) => chain.unresolvedMemberIds.length === 0)).toBe(true);
    expect(result.current.unplaced.scanComplete).toBe(true);
  });

  it("shows the counts first, then the scan running, then the full model", async () => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]] });
    session.originGate = gate();
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("scanning"));
    expect(result.current.model?.counts.exact).toBe(1);
    expect(result.current.hasItems).toBe(false);
    expect(result.current.nextScan?.state).toBe("running");
    expect(result.current.model?.chains[0]?.title).toBeNull();
    act(() => session.originGate?.open());
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.model?.chains[0]?.title).not.toBeNull();
  });

  it("clears the cancelled scan when a new revision needs only counts", async () => {
    const first = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1 });
    const next = new FakeSession({ itemCount: 2_500, pairs: [[7, 1_300], [9, 1_400]], revision: 2 });
    const originGate = gate();
    first.originGate = originGate;
    const replacementCommits: Pick<ReturnType<typeof useEvtxCorrelation>, "stage" | "nextScan">[] = [];
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => {
      const data = useEvtxCorrelation(props);
      useLayoutEffect(() => {
        if (props.status?.sessionId === next.id && props.status.revision === next.revision) {
          replacementCommits.push({ stage: data.stage, nextScan: data.nextScan });
        }
      });
      return data;
    }, {
      initialProps: first.props({ needItems: true }),
    });
    await waitFor(() => {
      expect(result.current.nextScan?.state).toBe("running");
      expect(first.originCalls).toHaveLength(1);
    });

    const nextKey = `${next.id}:${next.revision}`;
    rerender(next.props({ needItems: false }));
    await waitFor(() => {
      expect(result.current.stage).toBe("edgesOnly");
      expect(result.current.counts?.builtFor).toBe(nextKey);
    });
    expect(result.current.counts?.model.counts.exact).toBe(2);
    const scanBeforeLateReply = result.current.nextScan;

    await act(async () => {
      originGate.open();
      await originGate.promise;
    });
    expect(result.current).toMatchObject({
      stage: "edgesOnly",
      builtFor: nextKey,
      counts: { builtFor: nextKey, model: { counts: { exact: 2 } } },
      hasItems: false,
    });
    expect(next.originCalls).toHaveLength(0);
    expect([scanBeforeLateReply, result.current.nextScan]).toEqual([null, null]);
    expect(replacementCommits).toContainEqual({ stage: "edgesOnly", nextScan: null });
    expect(replacementCommits.filter(({ stage, nextScan }) => stage === "scanning" || nextScan !== null)).toEqual([]);
  });

  it("reports an incomplete scan, and builds from what was read", async () => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]] });
    session.failOriginReplies.remaining = 99;
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.scan).toMatchObject({ state: "incomplete", stoppedBy: "error", error: "timeline down" });
    expect(result.current.unplaced.scanComplete).toBe(false);
    // The failed lookup returned no evidence about either requested endpoint.
    expect(result.current.model?.chains[0]?.unresolvedMemberIds).toEqual(["item-1200", "item-5"]);
  });

  it.each([[false, 3], [true, 3], [false, 2], [true, 2]] as const)(
    "retains a shifted archive veto from a rejected lookup until revision change (preview %s, position %i)",
    async (previewB, ordinal) => {
      const session = new FakeSession({ itemCount: 2, pairs: [], previewEdges: 1 });
      const events = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
        if (origin.kind !== "event") throw new Error("Expected an event fixture");
        origin.inputOrdinal = inputOrdinal;
        return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs };
      });
      const b = requireFixture(session.items[1]);
      const file = "agent.log";
      const archive = { ...recordFor(7), originKind: "log" as const, eventId: 0, provider: "", computer: "",
        sourceLabel: file, channel: file };
      const inputRecords = [...events, archive, { ...archive, id: 8 }];
      const log = { ...itemAt(2), timestampMs: archive.timestampEpoch, message: archive.message,
        logInput: { kind: "record" as const, ordinal: 2 },
        origin: { kind: "log" as const, file, source: file, line: 7, recordId: 7, component: null, machine: null, bundle: null } };
      const twin = { ...log, logInput: { ...log.logInput, ordinal: 3 } };
      const id = timelineOriginId(log.origin);
      session.items.push(log, twin);
      session.edges.push(synthetic("archive", "item-1", id));
      const wrong = { ...b, origin: { ...b.origin, inputOrdinal: previewB ? 0 : 99, processId: 41 } };
      const replies = [[wrong, ordinal === 3 ? twin : log], [b, log], [b, twin]];
      const positions = new Map([[id, log.logInput]]);
      const props = (revision: number) => {
        const counts = { revision, eventItems: 2, logItems: 2 };
        return session.props({
          needItems: true, inputRecords, timedLogPositions: revision === 1 ? positions : new Map(),
          status: { ...session.status(), ...counts }, initialPage: { ...session.page(0, previewB ? 2 : 1), ...counts },
          deps: { ...session.deps(), queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
            expect([ids, offset, occurrenceOffset]).toEqual([["item-1", id], 0, 0]);
            return { sessionId, revision, offset, occurrenceOffset, items: requireFixture(replies.shift()),
              nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null, notFoundIds: [], serializedBytes: 200 };
          } },
        });
      };
      const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), {
        initialProps: props(1),
      });
      await waitFor(() => expect(previewB ? result.current.scan.error : result.current.error)
        .toMatch(previewB ? /invalid origin lookup/ : /does not match this session/));
      expect(result.current.itemsById.has(id)).toBe(false);
      expect(result.current.currentObservedProcessIds?.size ?? 0).toBe(0);
      expect([...positions]).toEqual([[id, log.logInput]]);
      act(() => result.current.retry());
      await waitFor(() => expect(result.current.scan.state).toBe("complete"));
      expect(result.current.itemsById.get(id)?.logInput).toEqual(log.logInput);
      expect.soft(result.current.duplicateOriginIds?.has(id)).toBe(ordinal === 3);
      rerender(props(2));
      await waitFor(() => expect(result.current).toMatchObject({ builtFor: `${session.id}:2`, scan: { state: "complete" } }));
      expect(result.current.itemsById.get(id)?.logInput).toEqual(twin.logInput);
      expect(result.current.duplicateOriginIds?.has(id)).toBe(false);
    },
  );

  it.each(["retry", "cancelled", "counts preview"])("keeps a placed owner disputed after a shorter origin retry until the revision changes (%s)", async (change) => {
    const countsOnly = change === "counts preview";
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { linkCountsByRecord, recordLinkStatus } = await import("./evtx-origin-links");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 1], [2, 3]] });
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = index === 2 ? 0 : index;
      return { ...recordFor(origin.recordId), id: index + 1, computer: "HOST",
        eventId: origin.eventId, timestampEpoch: timestampMs };
    });
    let nextOffset = 3;
    const releaseD = change === "cancelled" ? gate() : null;
    let waitingForD = false;
    const props = session.props({
      needItems: true, inputRecords: records, initialPage: session.page(0, 2),
      deps: {
        ...session.deps(),
        queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
          expect(ids).toEqual(["item-0", "item-1", "item-2", "item-3"]);
          if (offset === 3 && releaseD) {
            waitingForD = true;
            await releaseD.promise;
          }
          if (offset !== 0) throw new Error(`lookup stopped at ${offset}`);
          return {
            sessionId, revision, offset, occurrenceOffset, items: session.items.slice(0, nextOffset),
            nextOffset, nextOccurrenceOffset: 0, omittedBy: "bytes", notFoundIds: [], serializedBytes: 100 * nextOffset,
          };
        },
      },
    });
    const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), {
      initialProps: countsOnly ? session.props({ needItems: false, inputRecords: records, initialPage: session.page(0, 3) }) : props,
    });
    const checkOwner = (disputed: boolean) => {
      const data = result.current;
      expect(data.edges.complete).toBe(true);
      const index = buildOriginIndex(records, data.inputRecords);
      const links = linkCountsByRecord(data.linkPartners, data.origins, index, {
        records, edgeInputComplete: data.edges.complete, scanComplete: data.scan.state === "complete", gaps: data.gaps,
      });
      expect.soft(recordLinkStatus(links, requireFixture(records[0])).kind).toBe(disputed ? "unknown" : "linked");
      expect(recordLinkStatus(links, requireFixture(records[1]))).toMatchObject({ kind: "linked", count: 1 });
      const chain = requireFixture(data.model?.chains.find((row) => row.memberIds.includes("item-0")));
      const scope = scopeForChain(chain, data.origins, index, { edgeInputComplete: data.edges.complete });
      expect.soft(scope.records).toEqual(disputed ? [records[1]] : records.slice(0, 2));
    };
    const disputed = new Set(["item-0", "item-2"]);
    if (countsOnly) {
      await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
      expect(session.originCalls).toHaveLength(0);
      expect.soft(result.current.duplicateOriginIds).toEqual(disputed);
      nextOffset = 2;
      rerender(props);
    } else if (releaseD) {
      await waitFor(() => {
        expect(waitingForD).toBe(true);
        expect(result.current.nextScan?.progress?.checkedIds).toBe(3);
      });
      expect(result.current.hasItems).toBe(false);
      rerender({ ...props, needItems: false });
      expect(result.current.stage).toBe("edgesOnly");
      nextOffset = 2;
      rerender(props);
      await act(async () => { releaseD.open(); await releaseD.promise; });
    } else {
      await waitFor(() => expect(result.current.scan.error).toBe("lookup stopped at 3"));
      expect(result.current.itemsById.has("item-2")).toBe(true);
      checkOwner(true);
      expect(result.current.duplicateOriginIds).toEqual(disputed);
      nextOffset = 2;
      session.sleepGate = gate();
      act(() => result.current.retry());
      expect(result.current.hasItems).toBe(false);
      expect(result.current.itemsById.size).toBe(0);
      expect(result.current.builtFor).toBe(`${session.id}:${session.revision}`);
      expect(result.current.inputRecords).toBe(records);
      expect.soft(result.current.duplicateOriginIds).toEqual(disputed);
      act(() => session.sleepGate?.open());
    }
    await waitFor(() => expect(result.current.scan.error).toBe("lookup stopped at 2"));
    expect(result.current.itemsById.has("item-2")).toBe(false);
    expect.soft(result.current.duplicateOriginIds).toEqual(disputed);
    checkOwner(true);

    const next = new FakeSession({ id: session.id, revision: session.revision + 1, itemCount: 4, pairs: [[0, 1], [2, 3]] });
    next.items.forEach(({ origin }, inputOrdinal) => Object.assign(origin, { inputOrdinal }));
    rerender(next.props({ needItems: true, inputRecords: records }));
    await waitFor(() => expect(result.current).toMatchObject({
      builtFor: `${next.id}:${next.revision}`, scan: { state: "complete" },
    }));
    checkOwner(false);
    expect(result.current.duplicateOriginIds).toEqual(new Set());
  });

  it.each(["record", "entry"] as const)("resolves a third claimant after a shorter preview drops both untimed log rivals (%s)", async (kind) => {
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { linkCountsByRecord, recordLinkStatus } = await import("./evtx-origin-links");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({ itemCount: 2, pairs: [[0, 1]], unplacedCount: 3 });
    const records: EvtxRecord[] = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = index;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs };
    });
    const archive = kind === "record";
    const initialPage = session.page(0, 1);
    initialPage.unplacedPreview.forEach((row, i) => {
      const recordId = i + 3;
      row.origin = { kind: "log", file: "archive.log", component: null, line: i + 1, source: "Live",
        machine: null, bundle: null, recordId };
      row.logInput = { kind, ordinal: i === 0 ? 2 : 1 };
      if (archive) records.push({ ...recordFor(recordId), originKind: "log", timestampEpoch: null });
    });
    const props = session.props({ initialPage, inputRecords: records, needItems: false,
      scope: { visibleCount: 2, loadedCount: 2, visibleTextCount: archive ? 3 : 0, textLogCount: archive ? 0 : 3 } });
    const { result, rerender } = renderHook((input) => useEvtxCorrelation(input), { initialProps: props });
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(session.originCalls).toHaveLength(0);
    rerender({ ...props, needItems: true, initialPage: { ...initialPage, unplacedPreview: initialPage.unplacedPreview.slice(0, 1) } });
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    const data = result.current;
    const index = buildOriginIndex(records, data.inputRecords);
    const links = linkCountsByRecord(data.linkPartners, data.origins, index, {
      records, edgeInputComplete: data.edges.complete, scanComplete: true, gaps: data.gaps,
    });
    expect(recordLinkStatus(links, requireFixture(records[0]))).toMatchObject({ kind: "linked", count: 1 });
    expect.soft(recordLinkStatus(links, requireFixture(records[1])).kind).toBe(archive ? "unknown" : "linked");
    const scope = scopeForChain(requireFixture(data.model?.chains[0]), data.origins, index,
      { edgeInputComplete: data.edges.complete });
    expect.soft(scope.records).toEqual(records.slice(0, archive ? 1 : 2));
  });

  it.each([
    { scenario: "withholds a third claimant", rivals: 2, fieldOnly: false },
    { scenario: "withholds a rival to a dropped first owner", rivals: 1, fieldOnly: false },
    { scenario: "withholds a field match at a disputed position", rivals: 2, fieldOnly: true },
    { scenario: "keeps a repeated owner", rivals: 0, fieldOnly: false },
    { scenario: "keeps an undisputed field candidate", rivals: 0, fieldOnly: true },
  ])("$scenario after a shorter preview", async ({ rivals, fieldOnly }) => {
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { linkCountsByRecord, recordLinkStatus } = await import("./evtx-origin-links");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 3]] });
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      if (index !== 3 || !fieldOnly) origin.inputOrdinal = index > 0 && index <= rivals ? 3 : index;
      return { ...recordFor(origin.recordId), id: index + 1, computer: "HOST",
        eventId: origin.eventId, timestampEpoch: timestampMs };
    });
    const initialPage = session.page(0, rivals === 0 ? 4 : rivals + 1);
    const props = session.props({ inputRecords: records, initialPage, needItems: false });
    const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), { initialProps: props });
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.currentDisputedOrdinals).toEqual(rivals ? new Set([3]) : undefined);
    expect(result.current.duplicateOriginIds).toEqual(rivals ? new Set(["item-1", "item-2"].slice(0, rivals)) : null);
    expect(session.originCalls).toHaveLength(0);
    rerender({ ...props, initialPage: session.page(0, 1), needItems: true });
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(session.originCalls.map(({ originIds }) => originIds)).toEqual([["item-0", "item-3"]]);
    const data = result.current;
    const index = buildOriginIndex(records, data.inputRecords);
    const links = linkCountsByRecord(data.linkPartners, data.origins, index, {
      records, edgeInputComplete: data.edges.complete, scanComplete: true, gaps: data.gaps,
    });
    expect(recordLinkStatus(links, requireFixture(records[0]))).toMatchObject({ kind: "linked", count: 1 });
    expect.soft(recordLinkStatus(links, requireFixture(records[3])).kind).toBe(rivals || fieldOnly ? "unknown" : "linked");
    const scope = scopeForChain(requireFixture(data.model?.chains[0]), data.origins, index,
      { edgeInputComplete: data.edges.complete });
    expect.soft(scope.records).toEqual(rivals ? [records[0]] : [records[0], records[3]]);
  });

  it("withholds a pending rival after cancellation drops the preview owner on a shorter retry", async () => {
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 2]] });
    session.items[3] = itemAt(2);
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = index === 1 ? 2 : index;
      return { ...recordFor(origin.recordId), id: index + 1, computer: "HOST",
        eventId: origin.eventId, timestampEpoch: timestampMs };
    });
    const hold = gate();
    const props = session.props({
      needItems: true, inputRecords: records, initialPage: session.page(0, 2),
      deps: {
        ...session.deps(),
        queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
          expect(ids).toEqual(["item-0", "item-2"]);
          const page = { sessionId, revision, offset, occurrenceOffset, notFoundIds: [] };
          if (offset === 0) return {
            ...page, items: [requireFixture(session.items[0]), requireFixture(session.items[2])],
            nextOffset: 1, nextOccurrenceOffset: 1, omittedBy: "rows", serializedBytes: 200,
          };
          expect([offset, occurrenceOffset]).toEqual([1, 1]);
          await hold.promise;
          return { ...page, items: session.items.slice(3), nextOffset: null, nextOccurrenceOffset: 0,
            omittedBy: null, serializedBytes: 100 };
        },
      },
    });
    const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), { initialProps: props });
    await waitFor(() => expect(result.current.nextScan?.progress).toMatchObject({ checkedIds: 1, retainedItems: 1 }));
    rerender({ ...props, initialPage: session.page(0, 1) });
    await act(async () => { hold.open(); await hold.promise; });
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    const data = result.current;
    expect(data.scan.progress).toMatchObject({ checkedIds: 2, retainedItems: 3 });
    const scope = scopeForChain(requireFixture(data.model?.chains[0]), data.origins,
      buildOriginIndex(records, data.inputRecords), { edgeInputComplete: data.edges.complete });
    expect(scope.records).toContain(records[0]);
    expect(scope.records).not.toContain(records[2]);
  });

  it.each([
    "distinct positions", "changed ActivityId", "repeated position", "out-of-range position",
    "changed timestamp", "changed PID", "changed machine", "independent relatedActivityId",
  ])("checks a repeated preview ID after opening Details (%s)", async (mode) => {
    const { activeDockChain } = await import("./evtx-correlation-dock-model");
    const { bindDetailContext, bindWindowSelection, detailLinkTargets, detailLinks, DETAIL_CONTEXT_HALF_WIDTH_MS } =
      await import("./evtx-detail-context-model");
    const { loadCorrelationWindow } = await import("./evtx-correlation-window");
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const fieldOnly = mode === "independent relatedActivityId";
    const session = new FakeSession(fieldOnly
      ? { itemCount: 4, pairs: [[0, 1], [1, 3]] } : { itemCount: 3, pairs: [[0, 1]] });
    session.items[2] = itemAt(1);
    const first = requireFixture(session.edges[0]);
    if (fieldOnly) requireFixture(first.evidence[1]).field = "relatedActivityId";
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = index;
      origin.activityId = first.key.value;
      if (fieldOnly && origin.stableId === "item-1") {
        origin.activityId = "x";
        origin.relatedActivityId = first.key.value;
      }
      if (fieldOnly && index === 3) origin.activityId = requireFixture(session.edges[1]).key.value;
      if (mode === "changed PID" && index > 0) origin.processId = 41;
      return { ...recordFor(origin.recordId), id: index + 1, computer: "HOST",
        eventId: origin.eventId, timestampEpoch: timestampMs, activityId: origin.activityId,
        relatedActivityId: origin.relatedActivityId ?? null, processId: origin.processId };
    });
    const props = session.props({ needItems: false, inputRecords: records });
    const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), { initialProps: props });
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(session.originCalls).toHaveLength(0);
    expect.soft(result.current.duplicateOriginIds).toEqual(new Set(["item-1"]));
    rerender({ ...props, needItems: true });
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    const data = result.current;
    expect(data.duplicateOriginIds).toEqual(new Set(["item-1"]));
    const scope = scopeForChain(requireFixture(data.model?.chains[0]), data.origins,
      buildOriginIndex(records, data.inputRecords), { edgeInputComplete: data.edges.complete });
    const references = [[records[0]], records.slice(1, 3)];
    const surviving = [{ left: "item-0", right: "item-1", strength: "exact" }];
    expect(scope.references).toEqual(references);
    expect(data.model?.linkedPairs).toMatchObject(surviving);
    expect(data.counts?.model.linkedPairs).toMatchObject(surviving);

    const selected = requireFixture(records[0]);
    const status = session.status();
    const items = session.items.map((item, index) => {
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      const origin = { ...item.origin };
      if (index === 2 && mode === "changed ActivityId") origin.activityId = "y";
      if (index === 2 && mode === "repeated position") origin.inputOrdinal = 1;
      if (index === 2 && mode === "out-of-range position") origin.inputOrdinal = records.length;
      if (index === 2 && mode === "changed PID") origin.processId = 42;
      if (index === 2 && mode === "changed machine") origin.machine = "OTHER";
      const timestampMs = item.timestampMs + (index === 2 && mode === "changed timestamp" ? 1 : 0);
      return { ...item, origin, timestampMs };
    });
    const window = await loadCorrelationWindow({
      status, centerMs: selected.timestampEpoch, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, isCancelled: () => false,
      deps: { queryWindow: async (_, startMs, endMs) => ({
        ...status, startMs, endMs, offset: 0, nextOffset: null, items, windowItems: items.length,
        windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 300,
      }) },
    });
    const context = requireFixture(bindDetailContext(window, window.sessionKey, records, records, selected, () => true));
    expect(context.selected).toBe(items[0]);
    expect(context.rows).toHaveLength(records.length);
    const conflicts = new Set<string>();
    const targets = requireFixture(detailLinkTargets(context, window, records, records, undefined, undefined,
      conflicts, session.items, data.counts?.pagedClaims));
    expect(detailLinks(targets, data, conflicts).size).toBe(0);
    act(() => result.current.rememberLinkConflicts?.(conflicts, targets.conflictingFields, targets.verifiedRows));
    const after = result.current;
    const binding = bindWindowSelection(window, window.sessionKey, records, records, selected, () => true);
    expect(activeDockChain(binding, after)).toBeNull();
    expect(detailLinks(targets, after).size).toBe(0);
    if (mode !== "distinct positions" && !fieldOnly) {
      expect(after.model?.linkedPairs).toHaveLength(0);
      expect(after.counts?.model.linkedPairs).toHaveLength(0);
      // A retry stops before the contradictory occurrence in this same revision.
      const shorter = { ...window, items: items.slice(0, 2), complete: false,
        stoppedBy: "error" as const, error: "window continuation down" };
      const prefix = bindDetailContext(shorter, shorter.sessionKey, records, records, selected, () => true);
      const retryConflicts = new Set<string>();
      const retry = requireFixture(detailLinkTargets(prefix, shorter, records, records, undefined, undefined,
        retryConflicts, session.items, after.counts?.pagedClaims));
      expect(retry.verifiedRows.has(requireFixture(items[1]))).toBe(true);
      act(() => result.current.rememberLinkConflicts?.(retryConflicts, retry.conflictingFields, retry.verifiedRows));
      expect(result.current.model?.linkedPairs).toHaveLength(0);
      expect(result.current.counts?.model.linkedPairs).toHaveLength(0);
      return;
    }
    expect.soft(conflicts.has("item-1")).toBe(false);
    expect.soft(after.counts?.linkPartners.get("item-0")).toBe(1);
    expect.soft(after.model?.linkedPairs).toMatchObject(surviving);
    expect.soft(after.counts?.model.linkedPairs).toMatchObject(surviving);
    const inspected = scopeForChain(requireFixture(after.model?.chains[0]), after.origins,
      buildOriginIndex(records, after.inputRecords), { edgeInputComplete: after.edges.complete });
    expect(inspected.references).toEqual(references);
  });

  it.each([
    ["preview", null], ["error", 41], ["error", null], ["budget", 41], ["budget", null],
  ] as const)("preserves position evidence after retrying a split origin (%s, retry PID %s)", async (mode, retryPid) => {
    const checkPid = mode !== "preview";
    const budget = mode === "budget";
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({
      itemCount: 3, pairs: budget ? [[0, 1], [1, 0]] : [[0, 1]], previewEdges: budget ? 0 : 1,
    });
    session.items[2] = itemAt(1);
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = checkPid && index === 2 ? 1 : index;
      if (checkPid && index > 0) origin.processId = retryPid;
      return { ...recordFor(origin.recordId), id: index + 1, computer: "HOST",
        eventId: origin.eventId, timestampEpoch: timestampMs, processId: checkPid && index === 1 ? 41 : null };
    });
    const firstPage = session.items.slice(0, 2);
    if (checkPid) {
      const item = requireFixture(session.items[1]);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      firstPage[1] = { ...item, origin: { ...item.origin, processId: 0 } };
    }
    let interrupted = true;
    const deps = session.deps();
    const edgePage = requireFixture(deps.queryEdgePage);
    const pageBytes = 8 * 1024 * 1024;
    const props = session.props({
      needItems: true, inputRecords: records, initialPage: session.page(0, checkPid ? 1 : 2),
      deps: {
        ...deps,
        // Two full edge pages plus the preview leave less than 8 MiB for the first origin reply.
        queryEdgePage: async (id, offset) => ({ ...await edgePage(id, offset, 1), serializedBytes: pageBytes }),
        queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
          expect(ids).toEqual(["item-0", "item-1"]);
          const page = { sessionId, revision, offset, occurrenceOffset, notFoundIds: [] };
          if (offset === 0) return {
            ...page, items: interrupted ? firstPage : session.items.slice(0, 2), nextOffset: 1, nextOccurrenceOffset: 1,
            omittedBy: "rows", serializedBytes: budget && interrupted ? pageBytes : 200,
          };
          expect([offset, occurrenceOffset]).toEqual([1, 1]);
          if (interrupted) throw new Error("split continuation down");
          return { ...page, items: session.items.slice(2), nextOffset: null, nextOccurrenceOffset: 0,
            omittedBy: null, serializedBytes: 100 };
        },
      },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    if (budget) {
      await waitFor(() => expect(result.current.scan.stoppedBy).toBe("budget"));
      expect(result.current.scan.progress).toMatchObject({ checkedIds: 0, retainedItems: 0 });
    } else {
      await waitFor(() => expect(result.current.scan.error).toBe("split continuation down"));
      expect(result.current.scan.progress).toMatchObject({ checkedIds: 1, retainedItems: 1 });
    }
    if (checkPid) expect.soft(result.current.currentDisputedOrdinals?.has(1)).toBe(true);
    interrupted = false;
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    const data = result.current;
    const origins = requireFixture(data.origins);
    expect(origins.get("item-0")).toEqual(requireFixture(session.items[0]).origin);
    expect(data.duplicateOriginIds).toEqual(new Set(["item-1"]));
    const scope = scopeForChain(requireFixture(data.model?.chains[0]), origins,
      buildOriginIndex(records, data.inputRecords), { edgeInputComplete: data.edges.complete });
    if (checkPid) {
      expect.soft(data.currentDisputedOrdinals?.has(1)).toBe(true);
      expect.soft(origins.get("item-1")).toMatchObject({ kind: "disputed" });
      expect.soft(scope.records).toEqual([records[0]]);
      return;
    }
    expect.soft(origins.get("item-1")).toEqual(session.items.slice(1).map(({ origin }) => origin));
    expect.soft(scope.references).toEqual([[records[0]], records.slice(1)]);
    expect.soft(scope.records).toEqual(records);
  });

  it.each(["retry", "toggle", "pending gap"])("keeps an untimed row disputed during and after a shorter origin retry (%s)", async (change) => {
    const session = new FakeSession({ itemCount: 3, pairs: [[0, 1], [1, 2]], unplacedCount: 2 });
    session.items.forEach(({ origin }, i) => Object.assign(origin, { inputOrdinal: i === 1 ? 3 : i }));
    const initialPage = session.page(0, 1);
    initialPage.unplacedPreview.forEach((row, i) => {
      Object.assign(row.origin, { inputOrdinal: 3 + i });
      row.messageProjected = true;
      row.message = "Message omitted by the analysis transport limit";
    });
    let currentPage = initialPage;
    let nextOffset = 2;
    const hold = change === "retry" ? null : gate();
    const props = session.props({
      needItems: true, initialPage,
      deps: {
        ...session.deps(),
        queryOriginItems: async (sessionId, revision, _ids, offset, occurrenceOffset) => {
          if (offset === 2 && hold) await hold.promise;
          if (offset !== 0) throw new Error(`lookup stopped at ${offset}`);
          return {
            sessionId, revision, offset, occurrenceOffset, items: session.items.slice(0, nextOffset),
            nextOffset, nextOccurrenceOffset: 0, omittedBy: "bytes",
            notFoundIds: [], serializedBytes: 100 * nextOffset,
          };
        },
      },
    });
    const { result, rerender } = renderHook((input) => useEvtxCorrelation(input), { initialProps: props });
    const checkRows = () => {
      const list = requireFixture(result.current.unplacedList);
      expect(list.items).toBe(currentPage.unplacedPreview);
      const contested = requireFixture(list.items[0]);
      const independent = requireFixture(list.items[1]);
      expect.soft(list.disputedRows?.has(contested)).toBe(true);
      expect.soft(list.disputedRows?.has(independent) ?? false).toBe(false);
    };
    if (hold) {
      await waitFor(() => expect(result.current.nextScan?.progress?.checkedIds).toBe(2));
      if (change === "pending gap") {
        rerender({ ...props, status: null, initialPage: null, pending: true });
        expect(result.current.stage).toBe("pending");
        expect(result.current.hasItems).toBe(false);
        checkRows();
        expect.soft(result.current.duplicateOriginIds).toEqual(new Set(["item-1", "item-10000"]));
        currentPage = structuredClone(initialPage);
      } else {
        rerender({ ...props, needItems: false });
        checkRows();
      }
      nextOffset = 1;
      rerender({ ...props, initialPage: currentPage });
      await act(async () => { hold.open(); await hold.promise; });
    } else {
      await waitFor(() => expect(result.current.scan.error).toBe("lookup stopped at 2"));
      checkRows();
      nextOffset = 1;
      session.sleepGate = gate();
      act(() => result.current.retry());
      expect(result.current.hasItems).toBe(false);
      checkRows();
      act(() => session.sleepGate?.open());
    }
    await waitFor(() => expect(result.current.scan.error).toBe("lookup stopped at 1"));
    checkRows();
  });

  it("withholds a completed record disputed by a pending occurrence outside the preview", async () => {
    const { buildOriginIndex } = await import("./evtx-origin-record");
    const { scopeForChain } = await import("./evtx-origin-scope");
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 1], [1, 2]] });
    session.items[3] = itemAt(2);
    const records = session.items.map(({ origin, timestampMs }, index) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = index === 2 ? 0 : index;
      return { ...recordFor(origin.recordId), id: index + 1, computer: "HOST",
        eventId: origin.eventId, timestampEpoch: timestampMs };
    });
    const props = session.props({
      needItems: true, inputRecords: records, initialPage: session.page(0, 2),
      deps: {
        ...session.deps(),
        queryOriginItems: async (sessionId, revision, originIds, offset, occurrenceOffset) => {
          expect(originIds).toEqual(["item-0", "item-1", "item-2"]);
          if (offset === 2) {
            expect(occurrenceOffset).toBe(1);
            throw new Error("duplicate continuation down");
          }
          return {
            sessionId, revision, offset, occurrenceOffset, items: session.items.slice(0, 3),
            nextOffset: 2, nextOccurrenceOffset: 1, omittedBy: "rows",
            notFoundIds: [], serializedBytes: 300,
          };
        },
      },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.scan.state).toBe("incomplete"));
    const data = result.current;
    expect(data.scan).toMatchObject({
      progress: { checkedIds: 2, totalIds: 3, retainedItems: 2 },
      stoppedBy: "error", error: "duplicate continuation down",
    });
    expect(data.itemsById.has("item-2")).toBe(false);
    expect(requireFixture(data.origins).has("item-2")).toBe(false);
    const chain = requireFixture(data.model?.chains[0]);
    expect(chain.unresolvedMemberIds).toEqual(["item-2"]);
    const scope = scopeForChain(chain, data.origins, buildOriginIndex(records, data.inputRecords), {
      edgeInputComplete: data.edges.complete,
    });
    expect(scope.records).toEqual([records[1]]);
  });

  it.each([
    ["x", "complete"], ["y", "complete"],
    ["x", "pending"], ["y", "pending"],
    ["x", "pending without submitted activity"], ["y", "pending without submitted activity"],
    ["x", "pending recovered"], ["y", "pending recovered"], ["x", "shifted recovered"], ["x", "lookup shifted recovered"],
    ["x", "delayed Details"], ["y", "delayed Details"],
    ["x", "not found"], ["y", "not found"],
  ] as const)("retains window evidence after a partial lookup reports activity %s outside the preview (%s)", async (activityId, mode) => {
    const pending = mode !== "complete";
    const { loadCorrelationWindow } = await import("./evtx-correlation-window");
    const { bindDetailContext, detailLinkTargets, detailLinks, DETAIL_CONTEXT_HALF_WIDTH_MS } =
      await import("./evtx-detail-context-model");
    const session = new FakeSession({ itemCount: 3, pairs: [[0, 1], [1, 2]] });
    const exact = requireFixture(session.edges[0]);
    exact.key.value = "x";
    for (const row of exact.evidence) row.value = "x";
    const other = requireFixture(session.edges[1]);
    requireFixture(other.evidence[0]).field = "relatedActivityId";
    const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = inputOrdinal;
      origin.activityId = inputOrdinal < 2 ? "x" : other.key.value;
      if (inputOrdinal === 1) origin.relatedActivityId = other.key.value;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs,
        ...(inputOrdinal === 1 && mode.endsWith("recovered")
          ? { timestampEpoch: null, timestamp: new Date(timestampMs).toISOString() }
          : pending && mode !== "pending without submitted activity" && inputOrdinal === 1 ? { activityId: "x" } : {}),
      };
    });
    const selected = requireFixture(records[0]);
    const peer = requireFixture(session.items[1]);
    if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
    const firstPeer = { ...peer, origin: { ...peer.origin, activityId } };
    if (mode === "lookup shifted recovered") firstPeer.timestampMs++;
    const status = session.status();
    const window = await loadCorrelationWindow({
      status, centerMs: requireFixture(session.items[0]).timestampMs, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, isCancelled: () => false,
      deps: { queryWindow: async (_id, startMs, endMs) => ({
        ...status, startMs, endMs, offset: 0, nextOffset: null, items: session.items, windowItems: 3,
        windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 300,
      }) },
    });
    const context = bindDetailContext(window, window.sessionKey, records, records, selected, () => true);
    const targets = detailLinkTargets(context, window, records, records);
    expect(targets?.peers.get("item-1")).toBe(peer);
    const deps = session.deps();
    const clean = requireFixture(deps.queryOriginItems);
    let interrupted = true;
    const props = session.props({
      needItems: true, inputRecords: records, initialPage: session.page(0, 1),
      deps: { ...deps, queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
        if (!interrupted && mode === "not found") return {
          sessionId, revision, offset, occurrenceOffset, nextOffset: null, nextOccurrenceOffset: 0,
          items: [requireFixture(session.items[0]), requireFixture(session.items[2])],
          notFoundIds: ["item-1"], omittedBy: null, serializedBytes: 200,
        };
        if (!interrupted) return clean(sessionId, revision, ids, offset, occurrenceOffset);
        expect(ids).toEqual(["item-0", "item-1", "item-2"]);
        if (offset === (pending ? 1 : 2)) {
          expect(occurrenceOffset).toBe(pending ? 1 : 0);
          throw new Error("continuation down");
        }
        return { sessionId, revision, offset, occurrenceOffset, items: [requireFixture(session.items[0]), firstPeer],
          nextOffset: pending ? 1 : 2, nextOccurrenceOffset: pending ? 1 : 0,
          omittedBy: pending ? "rows" : "bytes", notFoundIds: [], serializedBytes: 200 };
      } },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.scan.error).toBe("continuation down"));
    if (pending) {
      expect(result.current.scan.progress).toMatchObject({ checkedIds: 1, retainedItems: 1 });
      expect(result.current.itemsById.has("item-1")).toBe(false);
    } else expect(result.current.itemsById.get("item-1")).toEqual(firstPeer);
    if (mode === "pending without submitted activity") {
      // The validated page can disprove a citation before the peer's occurrence group finishes.
      const disputed = activityId === "y";
      expect(result.current.linkIdentity?.unresolvedFields?.get("item-1")?.has("activityId") ?? false).toBe(disputed);
      const surviving = disputed ? [other] : [exact, other];
      for (const view of [result.current, result.current.counts]) {
        expect.soft(view?.model?.linkedPairs).toMatchObject(surviving.map(edge => ({
          left: edge.fromId, right: edge.toId, strength: "exact",
        })));
        expect.soft(view?.model?.chains.map(row => row.memberCount)).toEqual([disputed ? 2 : 3]);
        expect.soft(view?.linkPartners.get("item-1")).toBe(surviving.length);
      }
    }
    if (mode !== "delayed Details") {
      const conflicts = new Set<string>();
      let firstTargets = targets;
      if (mode === "shifted recovered") {
        const first = { ...window, items: window.items.map(item => item === peer
          ? { ...item, timestampMs: item.timestampMs + 1 } : item) };
        const details = bindDetailContext(first, first.sessionKey, records, records, selected, () => true);
        firstTargets = detailLinkTargets(details, first, records, records, undefined, undefined, conflicts);
      }
      expect(detailLinks(firstTargets, result.current, conflicts).size).toBe(0);
      if (conflicts.size) act(() => result.current.rememberLinkConflicts?.(conflicts));
    }
    interrupted = false;
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    if (mode === "not found") {
      const { activeDockChain } = await import("./evtx-correlation-dock-model");
      const { bindWindowSelection } = await import("./evtx-detail-context-model");
      const binding = bindWindowSelection(window, window.sessionKey, records, records, selected, () => true);
      const data = result.current;
      expect(data.itemsById.has("item-1")).toBe(false);
      expect(data.model?.chains[0]?.unresolvedMemberIds).toEqual(["item-1"]);
      expect.soft(detailLinks(targets, data).get(peer)).toBeUndefined();
      expect(activeDockChain(binding, data)).toBeNull();
      return;
    }
    expect(result.current.itemsById.get("item-1")).toEqual(peer);
    const linked = activityId === "x" && mode !== "shifted recovered" && mode !== "lookup shifted recovered";
    expect.soft(detailLinks(targets, result.current).get(peer)).toBe(linked ? "exact" : undefined);
    if (mode.endsWith("recovered")) {
      const { activeDockChain } = await import("./evtx-correlation-dock-model");
      const { bindWindowSelection } = await import("./evtx-detail-context-model");
      const binding = bindWindowSelection(window, window.sessionKey, records, records, selected, () => true);
      expect(activeDockChain(binding, result.current)).toBe(linked ? result.current.model?.chains[0] : null);
    }
  });

  it.each([
    ["cached window", false], ["cached window", true],
    ["missing peer", false], ["missing peer", true],
    ["rival first", true], ["rival last", true],
    ["fieldless first", true], ["fieldless last", true],
    ["twin prefix", false], ["twin prefix", true],
    ["short edges", false], ["short edges", true],
    ["preview start", false], ["preview start", true],
  ] as const)("checks earlier endpoint evidence after %s (disagrees %s)", async (mode, disagrees) => {
    const { activeDockChain } = await import("./evtx-correlation-dock-model");
    const { bindDetailContext, bindWindowSelection, detailLinkTargets, detailLinks, DETAIL_CONTEXT_HALF_WIDTH_MS } =
      await import("./evtx-detail-context-model");
    const { loadCorrelationWindow } = await import("./evtx-correlation-window");
    const process = mode === "preview start";
    const start = "1970-01-01T00:16:00Z";
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 1], [2, 3]],
      previewEdges: mode === "cached window" ? 0 : 1 });
    const edge = requireFixture(session.edges[0]);
    edge.key = process ? { kind: "processStart", value: `42|${start}` } : { kind: "activityId", value: "x" };
    edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: edge.key.kind, value: edge.key.value }));
    const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = inputOrdinal;
      if (inputOrdinal >= 2) origin.activityId = "k1";
      else if (!process) origin.activityId = "x";
      else {
        origin.processId = 42;
        origin.processStartTime = start;
      }
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs };
    });
    const selected = requireFixture(records[0]);
    const peer = requireFixture(session.items[1]);
    if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
    if (mode === "twin prefix") {
      records.push({ ...requireFixture(records[1]), id: 5 });
      session.items.splice(2, 0, { ...peer, origin: { ...peer.origin, inputOrdinal: 4, stableId: "twin" } });
    }
    const observed = { ...peer, origin: { ...peer.origin, ...(process
      ? { processStartTime: disagrees ? "1970-01-01T00:16:01Z" : start }
      : { activityId: disagrees ? "y" : "x" }) } };
    const status = session.status();
    const window = await loadCorrelationWindow({
      status, centerMs: selected.timestampEpoch, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, isCancelled: () => false,
      deps: { queryWindow: async (_, startMs, endMs) => ({
        ...status, startMs, endMs, offset: 0, nextOffset: null, items: session.items.slice(), windowItems: status.totalItems,
        windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 400,
      }) },
    });
    const binding = bindWindowSelection(window, window.sessionKey, records, records, selected, () => true);
    const context = bindDetailContext(window, window.sessionKey, records, records, selected, () => true);
    const targets = detailLinkTargets(context, window, records, records);
    expect(targets?.peers.get("item-1")).toBe(peer);
    const initialPage = session.page(0, process ? 2 : 1);
    if (process) initialPage.items[1] = observed;
    if (mode === "short edges") {
      session.failEdgePages.remaining = 3;
      session.items[1] = observed;
    }
    const props = session.props({ needItems: true, initialPage, inputRecords: records });
    const fieldless = mode === "fieldless first" || mode === "fieldless last";
    const beforeLookup = mode === "missing peer" || mode === "rival first" || mode === "rival last" ||
      fieldless || mode === "twin prefix";
    const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), {
      initialProps: beforeLookup ? { ...props, enabled: false, needItems: false } : props,
    });
    const remember = (entry: TimelineItem, first = {
      ...window, items: window.items.map(item => item === peer ? entry : item),
    }) => {
      const details = bindDetailContext(first, first.sessionKey, records, records, selected, () => true);
      const rows = requireFixture(detailLinkTargets(details, first, records, records)).verifiedRows;
      expect(rows.has(entry)).toBe(true);
      act(() => result.current.rememberLinkConflicts?.(new Set(), undefined, rows));
    };
    if (beforeLookup) {
      const rival = { ...peer, origin: { ...peer.origin, stableId: "rival",
        activityId: fieldless ? null : peer.origin.activityId } };
      if (mode === "twin prefix") {
        for (const inputOrdinal of [1, disagrees ? 4 : 1]) {
          const entry = { ...peer, origin: { ...peer.origin, inputOrdinal } };
          const prefix = await loadCorrelationWindow({
            status, centerMs: selected.timestampEpoch, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS,
            limit: 2, maxCalls: 1, isCancelled: () => false,
            deps: { queryWindow: async (_, startMs, endMs) => ({
              ...status, startMs, endMs, offset: 0, nextOffset: 2, windowItems: status.totalItems,
              items: [requireFixture(session.items[0]), entry], windowItemsBeforeCenter: 0,
              omittedItems: status.totalItems - 2, serializedBytes: 200,
            }) },
          });
          expect(prefix).toMatchObject({ complete: false, stoppedBy: "callLimit" });
          remember(entry, prefix);
        }
      } else {
        if (mode === "rival first" || mode === "fieldless first") remember(rival);
        remember(fieldless ? peer : observed);
        if (mode === "rival last" || mode === "fieldless last") remember(rival);
      }
      expect(session.originCalls).toHaveLength(0);
      // FakeSession reports requested IDs absent from this index in notFoundIds.
      if (mode === "missing peer") session.items[1] = rival;
      rerender(props);
    }
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    if (mode === "missing peer") {
      expect(session.originCalls).toHaveLength(1);
      expect(result.current.scan.state).toBe("complete");
      expect(result.current.itemsById.has("item-1")).toBe(false);
      const chain = requireFixture(result.current.model?.chains.find(row => row.memberIds.includes("item-0")));
      expect(chain.unresolvedMemberIds).toEqual(["item-1"]);
      expect.soft(detailLinks(targets, result.current).get(peer)).toBeUndefined();
      expect(activeDockChain(binding, result.current)).toBeNull();
      return;
    }
    if (mode === "cached window") {
      expect(detailLinks(targets, result.current).get(peer)).toBe("exact");
      expect(activeDockChain(binding, result.current)).not.toBeNull();
      rerender({ ...props, enabled: false, needItems: false });
      expect(result.current.model).toBeNull();
      remember(observed);
      rerender(props);
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(session.edgeCalls).toHaveLength(1);
      expect(session.originCalls).toHaveLength(1);
    } else if (mode === "short edges") {
      expect(result.current.edges).toMatchObject({ loaded: 1, complete: false, error: "edges down" });
      expect(result.current.itemsById.get("item-1")).toEqual(observed);
      expect(detailLinks(targets, result.current).size).toBe(0);
      expect(activeDockChain(binding, result.current)).toBeNull();
      session.items[1] = peer;
      act(() => result.current.retry());
      await waitFor(() => expect(result.current.edges.complete && result.current.stage === "ready").toBe(true));
    }
    expect(result.current.itemsById.get("item-1")).toEqual(peer);
    expect.soft(detailLinks(targets, result.current).get(peer)).toBe(disagrees ? undefined : "exact");
    expect(activeDockChain(binding, result.current)?.strength).toBe(disagrees ? undefined : "exact");
  });

  it.each(["activity change", "identity flag"])("withdraws a contradicted Exact peer from shared chains while retaining an independent observation (%s)", async source => {
    const { activeDockChain } = await import("./evtx-correlation-dock-model");
    const { bindDetailContext, bindWindowSelection, detailLinkTargets, detailLinks, DETAIL_CONTEXT_HALF_WIDTH_MS } =
      await import("./evtx-detail-context-model");
    const { loadCorrelationWindow } = await import("./evtx-correlation-window");
    const session = new FakeSession({ itemCount: 3, pairs: [[0, 1], [0, 2]] });
    const exact = requireFixture(session.edges[0]);
    exact.key.value = "x";
    for (const row of exact.evidence) row.value = "x";
    const other = requireFixture(session.edges[1]);
    requireFixture(other.evidence[0]).field = "relatedActivityId";
    const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = inputOrdinal;
      origin.activityId = inputOrdinal < 2 ? "x" : other.key.value;
      if (inputOrdinal === 0) origin.relatedActivityId = other.key.value;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs,
        activityId: origin.activityId };
    });
    const selected = requireFixture(records[0]);
    const peer = requireFixture(session.items[1]);
    const independent = requireFixture(session.items[2]);
    if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
    const props = session.props({ needItems: true, inputRecords: records });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const status = session.status();
    const window = await loadCorrelationWindow({
      status, centerMs: selected.timestampEpoch, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, isCancelled: () => false,
      deps: { queryWindow: async (_, startMs, endMs) => ({
        ...status, startMs, endMs, offset: 0, nextOffset: null, items: session.items, windowItems: 3,
        windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 300,
      }) },
    });
    const binding = bindWindowSelection(window, window.sessionKey, records, records, selected, () => true);
    const context = bindDetailContext(window, window.sessionKey, records, records, selected, () => true);
    const clean = detailLinkTargets(context, window, records, records);
    expect(detailLinks(clean, result.current).get(peer)).toBe("exact");
    expect(activeDockChain(binding, result.current)?.memberIds).toContain("item-1");

    expect(result.current.linkPartners.get("item-0")).toBe(2);
    const flagged = source === "identity flag";
    const changed: TimelineItem = { ...peer, origin: flagged
      ? { ...peer.origin, identityConflicts: ["activityId"] }
      : { ...peer.origin, activityId: "y" } };
    const later = { ...window, items: window.items.map(item => item === peer ? changed : item) };
    const details = bindDetailContext(later, later.sessionKey, records, records, selected, () => true);
    const conflicts = new Set<string>();
    const targets = requireFixture(detailLinkTargets(details, later, records, records, undefined, undefined,
      conflicts, session.items, result.current.counts?.pagedClaims));
    expect(targets.verifiedRows.has(changed)).toBe(!flagged);
    expect(detailLinks(targets, result.current, conflicts).has(changed)).toBe(false);
    if (flagged) {
      expect(conflicts).toEqual(new Set(["item-1"]));
      // A flagged Timeline occurrence contributes its ID alone, never a positive field claim.
      act(() => result.current.rememberLinkConflicts?.(conflicts));
      expect(result.current.linkIdentity?.conflictingFields?.size ?? 0).toBe(0);
    } else {
      act(() => result.current.rememberLinkConflicts?.(conflicts, targets.conflictingFields, targets.verifiedRows));
    }

    // Revisit the clean window to check the retained disagreement, independent of the later reply.
    const data = result.current;
    const links = detailLinks(clean, data);
    expect(links.has(peer)).toBe(false);
    expect(links.get(independent)).toBe("exact");
    expect(activeDockChain(binding, data)?.memberIds ?? []).not.toContain("item-1");
    expect(data.inputRecords).toBe(records);
    expect(data.itemsById.get("item-1")).toEqual(peer);
    for (const view of [data, data.counts]) {
      expect.soft(view?.model?.linkedPairs).toMatchObject([
        { left: "item-0", right: "item-2", strength: "exact" },
      ]);
      const surviving = ["item-0", "item-2"];
      expect.soft(view?.model?.chains.filter(row => row.strength === "exact")).toMatchObject([{
        memberIds: view === data ? surviving : [],
        unresolvedMemberIds: view === data ? [] : surviving,
        memberCount: 2, keys: [other.key],
      }]);
      expect.soft(view?.linkPartners).toEqual(new Map([["item-0", 1], ["item-2", 1]]));
    }
  });

  function supportedActivities(second: string, observed = "x", revision = 1) {
    const session = new FakeSession({ revision, itemCount: 3, pairs: [[0, 1], [0, 1], [0, 2]] });
    for (const [index, edge] of session.edges.slice(0, 2).entries()) {
      edge.key.value = index === 0 ? observed : second;
      for (const row of edge.evidence) row.value = edge.key.value;
    }
    const other = requireFixture(session.edges[2]);
    requireFixture(other.evidence[0]).field = "relatedActivityId";
    const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = inputOrdinal;
      origin.activityId = inputOrdinal < 2 ? observed : other.key.value;
      if (inputOrdinal === 0) origin.relatedActivityId = other.key.value;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs,
        activityId: origin.activityId };
    });
    return { session, records, other };
  }

  it.each([
    ["x", false], ["y", false], ["one-sided x", false], ["empty x", false],
    ["one-sided x", true], ["empty x", true],
  ] as const)("keeps a disputed ActivityId pair out of a shorter counts preview after a pending gap (%s first, single citation %s)", async (first, single) => {
    const { session, records, other } = supportedActivities("y");
    // The same field and value still support item-0's independent pair with item-2.
    other.key.value = "x";
    for (const row of other.evidence) {
      row.field = "activityId";
      row.value = "x";
    }
    const peer = requireFixture(session.items[2]).origin;
    if (peer.kind !== "event") throw new Error("Expected an event fixture");
    peer.activityId = "x";
    requireFixture(records[2]).activityId = "x";
    const evidenceCount = first === "one-sided x" ? 1 : first === "empty x" ? 0 : 2;
    if (evidenceCount < 2) {
      const x = requireFixture(session.edges[0]);
      const y = requireFixture(session.edges[1]);
      const prefix = { ...x, id: "partial-x", evidence: x.evidence.slice(0, evidenceCount) };
      session.edges.splice(0, 3, prefix, other, x);
      if (single) {
        // Only the full citation reaches item-1, whose verified ActivityId disagrees.
        const contested = requireFixture(session.items[1]).origin;
        if (contested.kind !== "event") throw new Error("Expected an event fixture");
        contested.activityId = "y";
        requireFixture(records[1]).activityId = "y";
        expect(prefix.evidence.map(row => row.originId)).toEqual(evidenceCount ? ["item-0"] : []);
      } else {
        session.edges.push(y);
      }
    } else {
      session.edges.push(...session.edges.splice(first === "x" ? 1 : 0, 1));
    }
    expect(session.edges.slice(0, 2).map(edge => [edge.toId, edge.key.value, edge.evidence.length])).toEqual([
      ["item-1", first === "y" ? "y" : "x", evidenceCount], ["item-2", "x", 2],
    ]);
    const props = session.props({ inputRecords: records, initialPage: { ...session.page(), edgesPreview: session.edges.slice() } });
    const { result, rerender } = renderHook(input => useEvtxCorrelation(input), { initialProps: props });
    const partners = () => result.current.counts?.model.linkedPairs.map(pair => pair.right);
    await waitFor(() => expect(result.current.edges.complete).toBe(true));
    expect(partners()).toEqual(["item-2"]);
    expect(result.current.linkPartners.get("item-0")).toBe(1);
    rerender({ ...props, status: null, initialPage: null, pending: true });
    expect(result.current.stage).toBe("pending");
    session.failEdgePages.remaining = 99;
    rerender({ ...props, initialPage: { ...session.page(), edgesPreview: session.edges.slice(0, 2) } });
    await waitFor(() => expect(result.current.edges).toMatchObject({ loaded: 2, complete: false, error: "edges down" }));
    expect(result.current.stage).toBe("edgesOnly");
    expect.soft(partners()).toEqual(["item-2"]);
    expect.soft(result.current.linkPartners.get("item-0")).toBe(1);
    expect(session.edgeCalls.map(call => call.offset)).toEqual([2, 2, 2]);
    expect(session.originCalls).toEqual([]);

    const next = supportedActivities("y", "y", session.revision + 1);
    rerender(next.session.props({ inputRecords: next.records }));
    await waitFor(() => expect(result.current.counts?.builtFor).toBe(`${session.id}:${next.session.revision}`));
    expect(partners()).toEqual(["item-1", "item-2"]);
    expect(next.session.edgeCalls).toEqual([]);
    expect(next.session.originCalls).toEqual([]);
  });

  it.each([
    ["x", false], ["y", false], ["x", true], ["y", true],
  ] as const)("checks two supported ActivityId citations against resolved x events (second value %s, needItems %s)", async (second, needItems) => {
    const { detailLinks } = await import("./evtx-detail-context-model");
    const { session, records, other } = supportedActivities(second);
    const props = session.props({ needItems, inputRecords: records });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    if (!needItems) {
      await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
      expect(session.originCalls).toHaveLength(0);
      expect(session.edgeCalls).toHaveLength(0);
      expect(result.current.hasItems).toBe(false);
      const counts = requireFixture(result.current.counts);
      const expected = second === "x" ? ["item-1", "item-2"] : ["item-2"];
      expect.soft(counts.model.linkedPairs.map(pair => pair.right)).toEqual(expected);
      expect.soft(counts.linkPartners.get("item-0")).toBe(expected.length);
      if (second === "y") expect.soft(counts.model.chains).toMatchObject([{ keys: [other.key], memberCount: 2 }]);
      return;
    }
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const data = result.current;
    const selected = requireFixture(data.itemsById.get("item-0"));
    const peer = requireFixture(data.itemsById.get("item-1"));
    const independent = requireFixture(data.itemsById.get("item-2"));
    const links = detailLinks({
      selected, selectedId: "item-0", submitted: records, observedProcessIds: undefined,
      sessionKey: `${session.id}:${session.revision}`, verifiedRows: new Set([selected, peer, independent]),
      peers: new Map([["item-1", peer], ["item-2", independent]]),
    }, data);
    expect(links.has(peer)).toBe(second === "x");
    expect(links.get(independent)).toBe("exact");
    for (const view of [data, data.counts]) {
      expect.soft(view?.model?.linkedPairs.map(pair => pair.right)).toEqual(
        second === "x" ? ["item-1", "item-2"] : ["item-2"],
      );
      expect.soft(view?.linkPartners.get("item-0")).toBe(links.size);
      if (second === "y") expect.soft(view?.model?.chains).toMatchObject([{ keys: [other.key], memberCount: 2 }]);
    }
  });

  it.each([false, true])("checks competing citations against both tied submitted positions (reversed: %s)", async reversed => {
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 1], [1, 3]] });
    session.items[2] = itemAt(1);
    const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = inputOrdinal;
      const activityId = inputOrdinal < 2 ? "k0" : "k1";
      origin.activityId = origin.stableId === "item-1" ? null : activityId;
      return { ...recordFor(origin.recordId), id: inputOrdinal + 1, computer: "HOST",
        eventId: origin.eventId, timestampEpoch: timestampMs, activityId };
    });
    if (reversed) session.items.splice(1, 2, ...session.items.slice(1, 3).reverse());
    const props = session.props({ inputRecords: records });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.duplicateOriginIds).toEqual(new Set(["item-1"]));
    expect(result.current.counts?.model.linkedPairs).toEqual([]);
    expect(result.current.linkPartners.size).toBe(0);
    expect(session.originCalls).toEqual([]);
  });

  it.each(["x", "y"])("checks a newly verified peer against a shortened edge read (submitted %s)", async activityId => {
    const { session, records } = supportedActivities("x");
    session.edges.splice(1, 1);
    const peer = requireFixture(session.items[1]).origin;
    if (peer.kind !== "event") throw new Error("Expected an event fixture");
    peer.activityId = null;
    requireFixture(records[1]).activityId = activityId;
    const props = session.props({ inputRecords: records, initialPage: session.page(0, 1) });
    const { result, rerender } = renderHook(input => useEvtxCorrelation(input), { initialProps: props });
    const partners = () => result.current.counts?.model.linkedPairs.map(pair => pair.right);
    await waitFor(() => expect(result.current.edges.complete).toBe(true));
    expect(partners()).toEqual(["item-1", "item-2"]);
    rerender({ ...props, status: null, initialPage: null, pending: true });
    expect(result.current.stage).toBe("pending");
    session.failEdgePages.remaining = 99;
    rerender({ ...props, initialPage: { ...session.page(0, 2), edgesPreview: session.edges.slice(0, 1) } });
    await waitFor(() => expect(result.current.edges).toMatchObject({ loaded: 1, complete: false, error: "edges down" }));
    expect(result.current.stage).toBe("edgesOnly");
    expect(partners()).toEqual(activityId === "x" ? ["item-1"] : []);
    expect(result.current.linkPartners.has("item-1")).toBe(activityId === "x");
    expect(session.originCalls).toEqual([]);
  });

  it("checks a single citation against a submitted ActivityId omitted by the peer origin", async () => {
    const setup = (revision: number, activityId: string) => {
      const { session, records } = supportedActivities("x", "x", revision);
      session.edges.splice(1, 1);
      const peer = requireFixture(session.items[1]).origin;
      if (peer.kind !== "event") throw new Error("Expected an event fixture");
      peer.activityId = null;
      requireFixture(records[1]).activityId = activityId;
      return { session, props: session.props({ inputRecords: records, needItems: true, initialPage: session.page(0, 2) }) };
    };
    const { session, props } = setup(1, "y");
    const held = gate();
    session.originGate = held;
    const { result, rerender } = renderHook(input => useEvtxCorrelation(input), { initialProps: props });
    const partners = () => result.current.counts?.model.linkedPairs.map(pair => pair.right);
    await waitFor(() => expect(session.originCalls).toHaveLength(1));
    expect.soft(partners()).toEqual(["item-2"]);
    held.open();
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.itemsById.has("item-1")).toBe(true);
    expect.soft(result.current.model?.linkedPairs.map(pair => pair.right)).toEqual(["item-2"]);
    expect.soft(result.current.linkPartners.get("item-0")).toBe(1);
    expect.soft(partners()).toEqual(["item-2"]);

    rerender({ ...props, status: null, initialPage: null, pending: true });
    rerender({ ...props, initialPage: session.page(0, 1), needItems: false });
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect.soft(partners()).toEqual(["item-2"]);
    expect(session.originCalls).toHaveLength(1);

    const next = setup(2, "x");
    rerender(next.props);
    await waitFor(() => expect(result.current.builtFor).toBe(`${session.id}:2`));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(partners()).toEqual(["item-1", "item-2"]);
    expect(result.current.linkPartners.get("item-0")).toBe(2);
  });

  it("keeps a preview and lookup activity contradiction after a clean retry of the same revision", async () => {
    const { detailLinks } = await import("./evtx-detail-context-model");
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 1], [1, 2]] });
    const exact = requireFixture(session.edges[0]);
    exact.key.value = "x";
    for (const row of exact.evidence) row.value = "x";
    const related = requireFixture(session.edges[1]);
    requireFixture(related.evidence[0]).field = "relatedActivityId";
    const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = inputOrdinal;
      origin.activityId = inputOrdinal < 2 ? "x" : related.key.value;
      if (inputOrdinal === 1) origin.relatedActivityId = related.key.value;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs };
    });
    const peer = requireFixture(session.items[0]);
    const selected = requireFixture(session.items[1]);
    const independent = requireFixture(session.items[2]);
    if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
    const contradictory = { ...peer, origin: { ...peer.origin, activityId: "y" } };
    const deps = session.deps();
    const cleanLookup = requireFixture(deps.queryOriginItems);
    let interrupted = true;
    const props = session.props({
      needItems: true, inputRecords: records, initialPage: session.page(0, 2),
      deps: {
        ...deps,
        queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
          if (!interrupted) return cleanLookup(sessionId, revision, ids, offset, occurrenceOffset);
          expect(ids).toEqual(["item-0", "item-1", "item-2"]);
          if (offset === 2) throw new Error("activity continuation down");
          return {
            sessionId, revision, offset, occurrenceOffset, items: [contradictory, selected],
            nextOffset: 2, nextOccurrenceOffset: 0, omittedBy: "bytes", notFoundIds: [], serializedBytes: 200,
          };
        },
      },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.scan.error).toBe("activity continuation down"));
    expect(result.current.itemsById.get("item-0")).toEqual(contradictory);

    interrupted = false;
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.itemsById.get("item-0")).toEqual(peer);
    const links = detailLinks({
      selected, selectedId: "item-1", submitted: records, observedProcessIds: undefined,
      sessionKey: `${session.id}:${session.revision}`,
      peers: new Map([["item-0", peer], ["item-2", independent]]),
      verifiedRows: new Set([peer, selected, independent]),
    }, result.current);
    expect(links.get(independent)).toBe("exact");
    expect(links.has(peer)).toBe(false);
  });

  it.each([
    { mode: "same page", exact: false },
    { mode: "same page OTHER second", exact: false },
    { mode: "same page OTHER first", exact: false },
    { mode: "split pages", exact: false },
    { mode: "split pages OTHER second", exact: false },
    { mode: "split pages OTHER first", exact: false },
    { mode: "same page provider OTHER first", exact: false },
    { mode: "same page provider OTHER second", exact: false },
    { mode: "split pages provider OTHER first", exact: false },
    { mode: "split pages provider OTHER second", exact: false },
    { mode: "single occurrence", exact: true },
    { mode: "unpositioned HOST", exact: true },
    { mode: "unpositioned OTHER", exact: false },
    { mode: "positioned OTHER", exact: false },
    { mode: "unpositioned changed ActivityId", exact: false },
    { mode: "unpositioned absent ActivityId", exact: true },
    { mode: "unpositioned changed RelatedActivityId", exact: true },
    { mode: "unpositioned process match", exact: true },
    { mode: "unpositioned process changed PID", exact: false },
    { mode: "unpositioned process changed start", exact: false },
  ])("rechecks Details after retrying an unfinished peer group ($mode)", async ({ mode, exact }) => {
    const { detailLinks } = await import("./evtx-detail-context-model");
    const process = mode.startsWith("unpositioned process");
    const start = "1970-01-01T00:16:00Z";
    const setup = (revision: number) => {
      const session = new FakeSession({ revision, itemCount: 4, pairs: [[0, 1]] });
      const edge = requireFixture(session.edges[0]);
      if (process) {
        edge.key = { kind: "processStart", value: `42|${start}` };
        edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: edge.key.kind, value: edge.key.value }));
      }
      const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
        if (origin.kind !== "event") throw new Error("Expected an event fixture");
        origin.inputOrdinal = inputOrdinal;
        if (process && inputOrdinal < 2) {
          origin.processId = 42;
          origin.processStartTime = start;
        } else if (!process) origin.activityId = edge.key.value;
        if (inputOrdinal === 1 && mode === "unpositioned changed RelatedActivityId") {
          origin.relatedActivityId = "clean-related";
        }
        return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId,
          timestampEpoch: timestampMs, activityId: origin.activityId ?? null, relatedActivityId: origin.relatedActivityId ?? null,
          processId: origin.processId, processStartTime: origin.processStartTime ?? null };
      });
      const selected = requireFixture(session.items[0]);
      const peer = requireFixture(session.items[1]);
      const targets = { selected, selectedId: "item-0", submitted: records, observedProcessIds: undefined,
        sessionKey: `${session.id}:${revision}`, peers: new Map([["item-1", peer]]), verifiedRows: new Set([selected, peer]) };
      const props = session.props({ needItems: true, inputRecords: records, initialPage: session.page(0, 1) });
      return { session, selected, peer, targets, props };
    };
    const { session, selected, peer, targets, props } = setup(1);
    const samePage = mode.startsWith("same page");
    const splitPages = mode.startsWith("split pages");
    const otherFirst = mode.endsWith("OTHER first");
    const conflictingCopy = otherFirst || mode.endsWith("OTHER second");
    const providerConflict = mode.includes("provider OTHER");
    const copy = { ...peer, origin: { ...peer.origin } };
    if (conflictingCopy) {
      if (copy.origin.kind !== "event") throw new Error("Expected an event fixture");
      delete copy.origin.inputOrdinal;
      if (providerConflict) copy.origin.provider = "Other";
      else copy.origin.machine = "OTHER";
    }
    let interruptedPeer = peer;
    if (providerConflict || mode.startsWith("unpositioned") || mode === "positioned OTHER") {
      if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
      const origin = { ...peer.origin };
      if (mode !== "positioned OTHER") delete origin.inputOrdinal;
      if (mode === "unpositioned OTHER" || mode === "positioned OTHER") origin.machine = "OTHER";
      if (mode === "unpositioned changed ActivityId") origin.activityId = "conflicting-activity";
      if (mode === "unpositioned absent ActivityId") delete origin.activityId;
      if (mode === "unpositioned changed RelatedActivityId") origin.relatedActivityId = "conflicting-related";
      if (mode === "unpositioned process changed PID") origin.processId = 43;
      if (mode === "unpositioned process changed start") origin.processStartTime = "1970-01-01T00:16:01Z";
      interruptedPeer = { ...peer, origin };
    }
    const clean = requireFixture(session.deps().queryOriginItems);
    let interrupted = true;
    props.deps = { ...props.deps, queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
      if (!interrupted) return clean(sessionId, revision, ids, offset, occurrenceOffset);
      expect(ids).toEqual(["item-0", "item-1"]);
      const page = { sessionId, revision, offset, occurrenceOffset, nextOffset: 1, omittedBy: "rows" as const, notFoundIds: [] };
      const firstPeer = otherFirst ? copy : interruptedPeer;
      const secondPeer = otherFirst ? interruptedPeer : copy;
      if (offset === 0) {
        const items = samePage ? [selected, firstPeer, secondPeer] : [selected, firstPeer];
        return { ...page, items, nextOccurrenceOffset: items.length - 1, serializedBytes: items.length * 100 };
      }
      if (splitPages && occurrenceOffset === 1) {
        return { ...page, items: [secondPeer], nextOccurrenceOffset: 2, serializedBytes: 100 };
      }
      expect([offset, occurrenceOffset]).toEqual([1, samePage || splitPages ? 2 : 1]);
      throw new Error("peer continuation down");
    } };
    const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), { initialProps: props });
    await waitFor(() => expect(result.current.scan.error).toBe("peer continuation down"));
    expect(result.current.scan.progress).toMatchObject({ checkedIds: 1, retainedItems: 1 });
    expect(result.current.itemsById.has("item-1")).toBe(false);
    interrupted = false;
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.itemsById.get("item-1")).toEqual(peer);
    expect.soft(detailLinks(targets, result.current).get(peer)).toBe(exact ? "exact" : undefined);
    if (samePage || splitPages) {
      for (const view of [result.current, result.current.counts]) {
        expect.soft(view?.model?.linkedPairs).toHaveLength(conflictingCopy ? 0 : 1);
      }
    }
    if (process || mode === "unpositioned changed ActivityId" || mode === "unpositioned absent ActivityId" ||
        mode === "unpositioned changed RelatedActivityId") {
      expect(result.current.origins?.get("item-1")).toEqual(peer.origin);
      expect(result.current.linkIdentity?.conflictingIds.has("item-1")).toBe(false);
      for (const view of [result.current, result.current.counts]) {
        expect.soft(view?.model?.linkedPairs).toHaveLength(exact ? 1 : 0);
      }
    }

    const next = setup(2);
    rerender(next.props);
    await waitFor(() => expect(result.current).toMatchObject({ builtFor: next.targets.sessionKey, scan: { state: "complete" } }));
    expect(detailLinks(next.targets, result.current).get(next.peer)).toBe("exact");
    if (conflictingCopy) {
      for (const view of [result.current, result.current.counts]) {
        expect(view?.model?.linkedPairs).toHaveLength(1);
      }
    }
  });

  it("keeps a paged activity conflict through a shorter clean retry until the revision changes", async () => {
    const session = new FakeSession({ itemCount: 4, pairs: [[0, 1]] });
    const flagged = itemAt(1);
    if (flagged.origin.kind !== "event") throw new Error("Expected an event fixture");
    flagged.origin.identityConflicts = ["activityId"];
    const deps = session.deps();
    const cleanLookup = requireFixture(deps.queryOriginItems);
    let interrupted = true;
    const props = session.props({
      needItems: true, initialPage: session.page(0, 1),
      deps: {
        ...deps,
        queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
          if (!interrupted) return cleanLookup(sessionId, revision, ids, offset, occurrenceOffset);
          expect(ids).toEqual(["item-0", "item-1"]);
          if (offset === 1) {
            expect(occurrenceOffset).toBe(2);
            throw new Error("activity continuation down");
          }
          return {
            sessionId, revision, offset, occurrenceOffset, items: [...session.items.slice(0, 2), flagged],
            nextOffset: 1, nextOccurrenceOffset: 2, omittedBy: "rows", notFoundIds: [], serializedBytes: 300,
          };
        },
      },
    });
    const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), { initialProps: props });
    await waitFor(() => expect(result.current.scan.error).toBe("activity continuation down"));
    expect(result.current.scan.progress).toMatchObject({ checkedIds: 1, retainedItems: 1 });
    expect(result.current.itemsById.has("item-1")).toBe(false);
    expect.soft(result.current.linkIdentity?.conflictingIds).toEqual(new Set(["item-1"]));

    interrupted = false;
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.itemsById.get("item-1")).toEqual(session.items[1]);
    expect.soft(result.current.linkIdentity?.conflictingIds).toEqual(new Set(["item-1"]));

    const next = new FakeSession({ id: session.id, revision: session.revision + 1, itemCount: 4, pairs: [[0, 1]] });
    rerender(next.props({ needItems: true, initialPage: next.page(0, 1) }));
    await waitFor(() => expect(result.current).toMatchObject({
      builtFor: `${next.id}:${next.revision}`, scan: { state: "complete" },
    }));
    expect(result.current.linkIdentity?.conflictingIds).toEqual(new Set());
  });

  it("withholds a partially read duplicate origin when the continuation fails", async () => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], unplacedCount: 1 });
    const completed = requireFixture(session.items[5]);
    const partial = requireFixture(session.items[1_200]);
    const continuation = gate();
    const props = session.props({
      needItems: true,
      initialPage: {
        ...session.page(),
        unplacedPreview: [{ origin: partial.origin, reason: "missingTimestamp", message: partial.message }],
      },
      deps: {
        ...session.deps(),
        queryOriginItems: async (sessionId, revision, originIds, offset, occurrenceOffset) => {
          expect(originIds).toEqual(["item-5", "item-1200"]);
          if (offset === 1) {
            expect(occurrenceOffset).toBe(1);
            await continuation.promise;
            throw new Error("duplicate continuation down");
          }
          return {
            sessionId, revision, offset, occurrenceOffset,
            items: [completed, partial],
            nextOffset: 1, nextOccurrenceOffset: 1, omittedBy: "rows",
            notFoundIds: [], serializedBytes: 200,
          };
        },
      },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.nextScan?.progress).toEqual({
      checkedIds: 1, totalIds: 2, retainedItems: 1,
    }));
    // Before a detail scan finishes, counts do not offer placed markers or actions.
    expect(result.current.hasItems).toBe(false);
    expect(result.current.itemsById.size).toBe(0);

    act(() => continuation.open());
    await waitFor(() => expect(result.current.scan.state).toBe("incomplete"));
    expect(result.current.scan).toMatchObject({
      progress: { checkedIds: 1, totalIds: 2, retainedItems: 1 },
      stoppedBy: "error",
      error: "duplicate continuation down",
    });
    expect(result.current.model?.chains[0]?.memberIds).toEqual(["item-5"]);
    expect(result.current.model?.chains[0]?.unresolvedMemberIds).toEqual(["item-1200"]);
    expect([...result.current.itemsById.keys()]).toEqual(["item-5"]);
    expect([...requireFixture(result.current.origins).keys()]).toEqual(["item-5"]);
    expect(result.current.unplaced.scanComplete).toBe(false);
  });

  it("releases partial items while retrying the same revision and keeps its counts", async () => {
    const session = new FakeSession({ itemCount: 5, pairs: [[1, 2], [3, 4]] });
    const deps = session.deps();
    const originPage = requireFixture(deps.queryOriginItems);
    const lastPage = gate();
    let retrying = false;
    const props = session.props({
      needItems: true, initialPage: session.page(0, 1),
      deps: {
        ...deps,
        queryOriginItems: async (...args) => {
          const page = await originPage(...args);
          if (page.offset < 2) {
            return { ...page, items: page.items.slice(0, 1), nextOffset: page.offset + 1,
              omittedBy: "rows" as const, serializedBytes: 100 };
          }
          if (!retrying) throw new Error("last page unavailable");
          await lastPage.promise;
          return page;
        },
      },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.scan.state).toBe("incomplete"));
    expect(result.current.itemsById.size).toBe(2);
    const counts = requireFixture(result.current.counts).model;
    expect(counts.counts.exact).toBe(2);

    retrying = true;
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.nextScan?.progress?.retainedItems).toBe(2));
    expect.soft(result.current.hasItems).toBe(false);
    expect.soft(result.current.itemsById.size).toBe(0);
    expect.soft(result.current.model).toBe(counts);
    expect.soft(result.current.counts?.model).toBe(counts);

    act(() => lastPage.open());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.itemsById.size).toBe(4);
  });

  it.each(["toggle", "pending gap", "fresh page"])("waits for an interrupted lookup in the same revision after a %s", async (change) => {
    const session = new FakeSession({ itemCount: 5, pairs: [[1, 2], [3, 4]] });
    const deps = session.deps();
    const originPage = requireFixture(deps.queryOriginItems);
    const lastPage = gate();
    const props = session.props({
      needItems: true, initialPage: session.page(0, 1),
      deps: {
        ...deps,
        queryOriginItems: async (...args) => {
          const page = await originPage(...args);
          if (page.offset < 2) {
            return { ...page, items: page.items.slice(0, 1), nextOffset: page.offset + 1,
              omittedBy: "rows" as const, serializedBytes: 100 };
          }
          await lastPage.promise;
          return page;
        },
      },
    });
    const { result, rerender } = renderHook((p: UseEvtxCorrelationOptions) => useEvtxCorrelation(p), {
      initialProps: props,
    });
    await waitFor(() => expect(session.originCalls).toHaveLength(3));
    expect(result.current.nextScan?.progress?.retainedItems).toBe(2);
    let resume = props;
    if (change === "toggle") {
      rerender({ ...props, needItems: false });
      expect(result.current.stage).toBe("edgesOnly");
    } else if (change === "pending gap") {
      rerender({ ...props, initialPage: null, pending: true });
      expect(result.current.stage).toBe("pending");
    } else {
      const initialPage = { ...session.page(0, 1), edgesPreview: session.edges.slice(0, 1) };
      resume = { ...props, initialPage };
    }
    await act(async () => { rerender(resume); });
    expect.soft(session.edgeCalls).toHaveLength(0);
    expect.soft(session.originCalls.map(({ offset }) => offset)).toEqual([0, 1, 2]);
    expect(result.current.counts?.model.counts.exact).toBe(2);

    act(() => lastPage.open());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.itemsById.size).toBe(4);
    expect(session.edgeCalls).toHaveLength(change === "fresh page" ? 1 : 0);
  });

  it("runs the failed step again on retry and then completes", async () => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]] });
    session.failOriginReplies.remaining = 3;
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.scan.state).toBe("incomplete"));
    const callsBefore = session.originCalls.length;
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(session.originCalls.length).toBeGreaterThan(callsBefore);
    expect(result.current.model?.chains[0]?.unresolvedMemberIds).toEqual([]);
  });

  it("reuses the edges and the model when a consumer starts and stops needing items", async () => {
    const pairs: [number, number][] = Array.from({ length: 30 }, (_, i) => [i * 2, i * 2 + 1]);
    const session = new FakeSession({ itemCount: 2_500, pairs, previewEdges: 10 });
    // One session keeps one status and one first page; only what the consumers need changes.
    const base = session.props({ needItems: false });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: base,
    });
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(session.edgeCalls).toHaveLength(1);
    rerender({ ...base, needItems: true });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(session.edgeCalls).toHaveLength(1);
    const full = result.current.model;
    rerender({ ...base, needItems: false });
    await act(async () => undefined);
    // The full model is kept, not rebuilt as a counts-only one.
    expect(result.current.model).toBe(full);
    expect(result.current.hasItems).toBe(true);
    rerender({ ...base, needItems: true });
    await act(async () => undefined);
    expect(result.current.model).toBe(full);
    expect(session.edgeCalls).toHaveLength(1);
    expect(session.originCalls).toHaveLength(1);
  });

  it("scans again for the whole edge set after a retry loaded more edges, and the scan state is true to that scan (G3)", async () => {
    // 50 pairs; each one's second endpoint is on the third timeline page, so a scan has to read it.
    const pairs: [number, number][] = Array.from({ length: 50 }, (_, i) => [i, 1_500 + i]);
    const session = new FakeSession({ itemCount: 2_500, pairs, previewEdges: 10 });
    session.failEdgePages.remaining = 3;
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    // The edge paging failed: 10 of 50 edges, and a scan that completed for those 20 endpoints.
    expect(result.current.edges).toMatchObject({ loaded: 10, totalEdges: 50, complete: false, error: "edges down" });
    expect(result.current.scan.state).toBe("complete");
    expect(result.current.itemsById.size).toBe(20);
    const scansBefore = session.originCalls.length;

    act(() => result.current.retry());
    await waitFor(() => expect(result.current.edges.complete).toBe(true));
    await waitFor(() => expect(result.current.itemsById.size).toBe(100));
    expect(session.originCalls.length).toBeGreaterThan(scansBefore);
    expect(result.current.scan.state).toBe("complete");
    expect(result.current.model?.counts.exact).toBe(50);
    // Every member of every chain was searched for: none is left unresolved.
    expect(result.current.model?.chains.every((chain) => chain.unresolvedMemberIds.length === 0)).toBe(true);
    expect(result.current.model?.chains.every((chain) => chain.title !== null)).toBe(true);
  });

  it("keeps the previous FULL model, marked updating, while a new revision's scan runs, and offers the newest counts apart (G6)", async () => {
    const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1 });
    const two = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200], [7, 1_300], [9, 1_400]], revision: 2 });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: one.props({ needItems: true }),
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const fullOne = result.current.model;
    expect(fullOne?.chains[0]?.title).not.toBeNull();

    two.originGate = gate();
    rerender(two.props({ needItems: true }));
    await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
    // The view still has revision 1's full model: titles, spans and positions are not dropped.
    expect(result.current.model).toBe(fullOne);
    expect(result.current.hasItems).toBe(true);
    expect(result.current.builtFor).toBe(`${one.id}:1`);
    expect(result.current.updating).toBe(true);
    expect(result.current.stage).toBe("scanning");
    // A counts-only consumer has revision 2's counts at once.
    expect(result.current.counts).toMatchObject({ builtFor: `${two.id}:2`, updating: false });
    expect(result.current.counts?.model.counts.exact).toBe(3);

    act(() => two.originGate?.open());
    await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:2`));
    expect(result.current.updating).toBe(false);
    expect(result.current.hasItems).toBe(true);
    expect(result.current.model?.counts.exact).toBe(3);
    expect(result.current.nextScan).toBeNull();
  });

  it("keeps submitted objects and text positions with the displayed model until its replacement is ready", async () => {
    function revisionProps(revision: number, originGate: Gate | null) {
      const session = new FakeSession({ revision, itemCount: 2, pairs: [[0, 1]], unplacedCount: 1 });
      session.originGate = originGate;
      const inputRecords: readonly EvtxRecord[] = [
        { ...recordFor(1), computer: "HOST", eventId: 100 },
        { ...recordFor(3), originKind: "log", timestampEpoch: null },
        { ...recordFor(2), computer: "HOST", eventId: 101 },
      ];
      session.items.forEach(({ origin }, i) => {
        if (origin.kind === "event") origin.inputOrdinal = i * 2;
      });
      const initialPage: EventLogAnalysisTimelinePage = {
        ...session.page(0, 1),
        unplacedPreview: [{
          reason: "missingTimestamp",
          message: "Archive opened",
          origin: { kind: "log", file: "archive.log", component: null, line: 3, source: "Live",
            machine: null, bundle: null, recordId: 3 },
        }],
      };
      return { ...session.props({ needItems: true, initialPage }), inputRecords };
    }

    const first = revisionProps(1, null);
    const hold = gate();
    const next = revisionProps(2, hold);
    const { result, rerender } = renderHook((props: typeof first) => useEvtxCorrelation(props), { initialProps: first });
    function expectInputs(expected: readonly EvtxRecord[]) {
      const data = result.current;
      if (!("inputRecords" in data) || !Array.isArray(data.inputRecords)) {
        throw new Error("Expected the displayed model's submitted records");
      }
      expect(data.inputRecords).toHaveLength(expected.length);
      for (const [index, row] of expected.entries()) expect(data.inputRecords[index]).toBe(row);
    }

    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const previous = result.current.model;
    expectInputs(first.inputRecords);
    rerender({ ...NONE, pending: true, needItems: true, inputRecords: [] });
    expect(result.current.model).toBe(previous);
    expectInputs(first.inputRecords);

    rerender(next);
    await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
    expect(result.current.counts?.builtFor).toBe(`${next.status?.sessionId}:2`);
    expect(result.current.model).toBe(previous);
    expect(result.current.updating).toBe(true);
    expectInputs(first.inputRecords);

    act(() => hold.open());
    await waitFor(() => expect(result.current.builtFor).toBe(`${next.status?.sessionId}:2`));
    expect(result.current.stage).toBe("ready");
    expect(result.current.model).not.toBe(previous);
    expectInputs(next.inputRecords);
  });

  describe("the scope a session was built from (P5)", () => {
    const scope = (visibleCount: number) => ({ visibleCount, loadedCount: 10, textLogCount: 2 });

    it("travels with the model it was given with, for the counts-only model and the full one", async () => {
      const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
      // One props object per render: a fresh first page each render would restart the hook forever.
      const edgesOnly = session.props({ scope: scope(4) });
      const withEdges = renderHook(() => useEvtxCorrelation(edgesOnly));
      await waitFor(() => expect(withEdges.result.current.stage).toBe("edgesOnly"));
      expect(withEdges.result.current.scope).toEqual(scope(4));
      withEdges.unmount();
      const withItems = session.props({ needItems: true, scope: scope(4) });
      const full = renderHook(() => useEvtxCorrelation(withItems));
      await waitFor(() => expect(full.result.current.stage).toBe("ready"));
      expect(full.result.current.scope).toEqual(scope(4));
    });

    it("updates text-only clipping on the displayed revision without rereading edges or origins", async () => {
      const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], previewEdges: 0 });
      const original = { ...scope(10), textLogCount: 0 };
      const props = session.props({ needItems: true, initialPage: session.page(0, 1), scope: original });
      const { result, rerender } = renderHook((p: UseEvtxCorrelationOptions) => useEvtxCorrelation(p), {
        initialProps: props,
      });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      const { model, builtFor } = result.current;
      expect(result.current.scope).toEqual(original);
      for (const expected of [
        { ...original, textLogsTimeClipped: true as const }, original,
        { ...original, archivedTextScoped: true as const }, original,
      ]) {
        rerender({ ...props, scope: expected });
        await act(async () => undefined);
        expect.soft(result.current.scope).toEqual(expected);
        expect(result.current.builtFor).toBe(builtFor);
        expect(result.current.model).toBe(model);
        expect(session.edgeCalls).toHaveLength(1);
        expect(session.originCalls).toHaveLength(1);
      }
    });

    it("retains the latest scope of the displayed model during a replacement scan", async () => {
      const first = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1 });
      const props = first.props({ needItems: true, scope: scope(10) });
      const { result, rerender } = renderHook(
        (p: UseEvtxCorrelationOptions) => useEvtxCorrelation(p),
        { initialProps: props },
      );
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      const model = result.current.model;
      const updated = { ...scope(10), loadedCount: 11 };
      rerender({ ...props, scope: updated });
      expect(result.current.scope).toEqual(updated);
      expect(result.current.model).toBe(model);

      const next = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 2 });
      next.originGate = gate();
      rerender(next.props({ needItems: true, scope: scope(3) }));
      await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
      expect(result.current.model).toBe(model);
      expect(result.current.scope).toEqual(updated);

      act(() => next.originGate?.open());
      await waitFor(() => {
        expect(result.current.stage).toBe("ready");
        expect(result.current.model).not.toBe(model);
        expect(result.current.scope).toEqual(scope(3));
      });
    });

    it("keeps a stable NaN loaded count unknown without looping on render", async () => {
      const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]] });
      const base = session.props({ needItems: true, scope: scope(10) });
      const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
        initialProps: base,
      });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      const invalid = { ...base, scope: { ...scope(10), loadedCount: Number.NaN } };
      expect(() => rerender(invalid)).not.toThrow();
      expect(result.current.stage).toBe("ready");
      const current = result.current.scope;
      expect(current === null || Number.isNaN(current.loadedCount)).toBe(true);
    });

    it("is null before any session, and when the caller did not know it", async () => {
      expect(renderHook(() => useEvtxCorrelation(NONE)).result.current.scope).toBeNull();
      const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
      const unknownProps = session.props({ scope: null });
      const unknown = renderHook(() => useEvtxCorrelation(unknownProps));
      await waitFor(() => expect(unknown.result.current.stage).toBe("edgesOnly"));
      expect(unknown.result.current.scope).toBeNull();
    });

    it("stays the scope of the full model on show while five newer sessions are published, none finished", async () => {
      const first = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1 });
      const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
        initialProps: first.props({ needItems: true, scope: scope(3) }),
      });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(result.current.scope).toEqual(scope(3));
      // Five more publishes, each with its own scope, none of whose scans finishes: the full model
      // on show is still the first session's, and so is the scope beside it.
      for (let revision = 2; revision <= 6; revision += 1) {
        const next = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision });
        next.originGate = gate();
        rerender(next.props({ needItems: true, scope: scope(10 - revision) }));
        await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
      }
      expect(result.current.builtFor).toBe(`${first.id}:1`);
      expect(result.current.updating).toBe(true);
      expect(result.current.scope).toEqual(scope(3));
    });

    it("moves to the new session's scope when its model replaces the old one", async () => {
      const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1 });
      const two = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 2 });
      const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
        initialProps: one.props({ needItems: true, scope: scope(3) }),
      });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      two.originGate = gate();
      rerender(two.props({ needItems: true, scope: scope(7) }));
      await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
      expect(result.current.scope).toEqual(scope(3));
      act(() => two.originGate?.open());
      await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:2`));
      expect(result.current.scope).toEqual(scope(7));
    });
  });

  it("never replaces a full model with a counts-only one, even when no scan finishes", async () => {
    const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1 });
    const two = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200], [7, 1_300]], revision: 2 });
    two.failOriginReplies.remaining = 0;
    two.originGate = gate();
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: one.props({ needItems: true }),
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    rerender(two.props({ needItems: true }));
    await waitFor(() => expect(result.current.counts?.builtFor).toBe(`${two.id}:2`));
    for (let tick = 0; tick < 3; tick += 1) {
      await act(async () => undefined);
      expect(result.current.hasItems).toBe(true);
      expect(result.current.builtFor).toBe(`${one.id}:1`);
    }
  });

  it("keeps the unplaced evidence of the model on show when a newer status arrives (G5)", async () => {
    const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1, unplacedCount: 2 });
    const two = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 2, unplacedCount: 5 });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: one.props({ needItems: true }),
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const shown = result.current.unplaced;
    expect(shown).toMatchObject({ scanComplete: true, unplacedListComplete: true });
    expect(shown.unplacedIds.size).toBe(2);

    two.originGate = gate();
    rerender(two.props({ needItems: true }));
    await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
    expect(result.current.updating).toBe(true);
    // Revision 2's list has 5 unplaced origins; revision 1's model must not be read against it.
    expect(result.current.unplaced).toBe(shown);
    expect(result.current.unplaced.unplacedIds.size).toBe(2);
    expect(result.current.origins?.size).toBeGreaterThan(0);
    expect([...requireFixture(result.current.origins).keys()].filter((id) => id.startsWith("item-1000"))).toHaveLength(2);

    act(() => two.originGate?.open());
    await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:2`));
    expect(result.current.unplaced.unplacedIds.size).toBe(5);
  });

  describe("the engine's correlation coverage gaps (J1)", () => {
    const fanOut = (id: string): TimelineCoverageGap => ({
      source: id,
      reason: "exact UserId identity group exceeds the 256-member correlation limit",
    });

    it.each([[0, false], [1, false], [1, true]] as const)(
      "shares 24 MiB across edges, gap sources and linked items (%i bytes over, lone rival %s)", async (overBy, rival) => {
      const session = new FakeSession({
        itemCount: 6, pairs: [[0, 1], [2, 3]], previewEdges: 1,
        gaps: [fanOut("item-4")], totalCoverageGaps: 2,
      });
      const { buildOriginIndex } = await import("./evtx-origin-record");
      const { scopeForChain } = await import("./evtx-origin-scope");
      const records = session.items.map(({ origin, timestampMs }, index) => {
        if (origin.kind !== "event") throw new Error("Expected an event fixture");
        origin.inputOrdinal = overBy === 1 && index === 2 ? 0 : index;
        // Item 2 already claims position 0. Only item 5 claims position 2, which belongs to a different event.
        if (rival && index === 5) origin.inputOrdinal = 2;
        return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs };
      });
      const initialPage = session.page(0, 1);
      const sources = [{ source: "item-5" }];
      const bytes = (value: unknown) => new TextEncoder().encode(JSON.stringify(value)).length;
      // One 8 MiB edge page and one 8 MiB origin page leave 8 MiB for these arrays and the final reply.
      const pageBytes = 8 * 1024 * 1024;
      const arrayBytes = bytes(initialPage.edgesPreview) + bytes(initialPage.coverageGapSources?.sources) + bytes(sources);
      const deps = session.deps();
      const edgePage = requireFixture(deps.queryEdgePage);
      const originPage = requireFixture(deps.queryOriginItems);
      const props = session.props({
        needItems: true, initialPage, inputRecords: records,
        deps: {
          ...deps,
          queryEdgePage: async (...args) => ({ ...await edgePage(...args), serializedBytes: pageBytes }),
          queryGapSources: async (sessionId, revision, offset) => ({
            sessionId, revision, offset, sources, totalSources: 2,
          }),
          queryOriginItems: async (...args) => {
            const page = await originPage(...args);
            return page.offset === 0
              ? { ...page, items: page.items.slice(0, 2), nextOffset: 2, omittedBy: "bytes" as const, serializedBytes: pageBytes }
              : { ...page, serializedBytes: pageBytes - arrayBytes + overBy };
          },
        },
      });
      const { result, rerender } = renderHook((input: UseEvtxCorrelationOptions) => useEvtxCorrelation(input), { initialProps: props });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(result.current.edges).toMatchObject({ complete: true, loaded: 2 });
      expect(result.current.gaps.originIds).toEqual(new Set(["item-4", "item-5"]));
      if (overBy === 0) {
        expect(result.current.scan.state).toBe("complete");
        expect(result.current.itemsById.size).toBe(6);
        return;
      }

      const expectPartial = () => {
        expect(result.current.scan).toMatchObject({
          state: "incomplete", stoppedBy: "budget", error: null,
          progress: { checkedIds: 2, totalIds: 6, retainedItems: 2 },
        });
        expect(result.current.unplaced.scanComplete).toBe(false);
        expect.soft(result.current.currentDisputedOrdinals).toEqual(new Set(rival ? [0, 2] : [0]));
        expect([...result.current.itemsById.keys()].sort()).toEqual(["item-0", "item-1"]);
        expect(result.current.model?.chains.flatMap((chain) => chain.unresolvedMemberIds).sort())
          .toEqual(["item-2", "item-3"]);
        const data = result.current;
        expect([...requireFixture(data.origins).keys()].sort()).toEqual(["item-0", "item-1"]);
        const first = requireFixture(data.model?.chains.find((chain) => chain.memberIds.includes("item-0")));
        const scope = scopeForChain(first, data.origins, buildOriginIndex(records, data.inputRecords), {
          edgeInputComplete: data.edges.complete,
        });
        expect.soft(scope.records).toEqual([records[1]]);
      };
      expectPartial();
      const calls = session.originCalls.length;
      rerender({ ...props, needItems: false, allowEdgePaging: false });
      await act(async () => undefined);
      expect(session.originCalls).toHaveLength(calls);
      rerender(props);
      await act(async () => undefined);
      expect(session.originCalls).toHaveLength(calls);
      expectPartial();
      act(() => result.current.retry());
      await waitFor(() => {
        expect(session.originCalls.length).toBeGreaterThan(calls);
        expect(result.current.stage).toBe("ready");
      });
      expect(session.edgeCalls).toHaveLength(1);
      expectPartial();
    });

    it.each(["origin", "source"] as const)(
      "retries a failed %s lookup after a counts-only interval", async (kind) => {
        const session = new FakeSession({
          itemCount: 4, pairs: [[2, 3]], previewEdges: 0,
          ...(kind === "source" ? { gaps: [fanOut("item-0")], totalCoverageGaps: 2 } : {}),
        });
        if (kind === "origin") session.failOriginReplies.remaining = 3;
        let sourceCalls = 0;
        const active = session.props({
          needItems: true, initialPage: session.page(0, 1),
          deps: {
            ...session.deps(),
            queryGapSources: async (sessionId, revision, offset) => {
              if (++sourceCalls <= 3) throw new Error("Source page unavailable");
              return { sessionId, revision, offset, totalSources: 2, sources: [{ source: "item-1" }] };
            },
          },
        });
        const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
          initialProps: active,
        });
        await waitFor(() => expect(result.current.stage).toBe("ready"));
        const reads = () => [session.edgeCalls.length, session.originCalls.length, sourceCalls];
        const failed = kind === "origin" ? [1, 3, 0] : [1, 1, 3];
        expect(reads()).toEqual(failed);
        if (kind === "origin") expect(result.current.scan.stoppedBy).toBe("error");
        else expect(result.current.gaps).toMatchObject({ previewCut: true, sourceLoadFailed: true });

        rerender({ ...active, needItems: false, allowEdgePaging: false });
        await act(async () => undefined);
        expect(reads()).toEqual(failed);
        expect(result.current.counts?.edges.complete).toBe(true);
        rerender(active);
        await waitFor(() => {
          expect(reads()).toEqual(kind === "origin" ? [1, 4, 0] : [1, 2, 4]);
          expect(result.current.stage).toBe("ready");
        });
        expect(result.current.scan.state).toBe("complete");
        expect(result.current.gaps.previewCut).toBe(false);
        expect(result.current.itemsById.has("item-3")).toBe(true);
        if (kind === "source") expect(result.current.origins?.has("item-1")).toBe(true);
      },
    );

    it("withdraws a disputed pair from retained detail during a gap-source retry", async () => {
      const session = new FakeSession({
        itemCount: 4, pairs: [[2, 3]], gaps: [fanOut("item-0")], totalCoverageGaps: 2,
      });
      const records = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
        if (origin.kind !== "event") throw new Error("Expected an event fixture");
        origin.inputOrdinal = inputOrdinal;
        origin.activityId = inputOrdinal >= 2 ? requireFixture(session.edges[0]).key.value : null;
        return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId,
          timestampEpoch: timestampMs, activityId: origin.activityId };
      });
      const recovery = gate();
      let unavailable = true;
      let waiting = false;
      const props = session.props({
        needItems: true, inputRecords: records, initialPage: session.page(0, 1),
        deps: { ...session.deps(), queryGapSources: async (sessionId, revision, offset) => {
          if (unavailable) throw new Error("Source page unavailable");
          waiting = true;
          await recovery.promise;
          return { sessionId, revision, offset, totalSources: 2, sources: [{ source: "item-1" }] };
        } },
      });
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(result.current.gaps.sourceLoadFailed).toBe(true);
      const shown = result.current.model;
      unavailable = false;
      act(() => result.current.retry());
      await waitFor(() => expect(waiting).toBe(true));
      expect(result.current.stage).toBe("scanning");
      expect(result.current.model).toBe(shown);
      expect(result.current.linkPartners.get("item-2")).toBe(1);
      const peer = requireFixture(result.current.itemsById.get("item-3"));
      if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
      const changed = { ...peer, origin: { ...peer.origin, activityId: "different" } };
      act(() => result.current.rememberLinkConflicts?.(new Set(), undefined, new Set([changed])));
      expect(result.current.currentLinkDisputes?.fields.get(3)).toContain("activityId");
      for (const view of [result.current.counts, result.current]) {
        expect.soft(view?.model?.linkedPairs).toEqual([]);
        expect.soft(view?.linkPartners.size).toBe(0);
      }
      expect(result.current.itemsById.get("item-3")).toBe(peer);
      await act(async () => { recovery.open(); });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(result.current.gaps.previewCut).toBe(false);
      expect(result.current.model?.linkedPairs).toEqual([]);
      expect(result.current.linkPartners.size).toBe(0);
    });

    it("retries a rejected origin lookup after gap sources recover", async () => {
      const session = new FakeSession({
        itemCount: 4, pairs: [[2, 3]], previewEdges: 0, gaps: [fanOut("item-0")], totalCoverageGaps: 2,
      });
      const inputRecords = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
        if (origin.kind !== "event") throw new Error("Expected an event fixture");
        origin.inputOrdinal = inputOrdinal;
        return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId, timestampEpoch: timestampMs };
      });
      let unavailable = true;
      let sourceCalls = 0;
      const props = session.props({
        needItems: true, inputRecords, initialPage: session.page(0, 1),
        deps: { ...session.deps(), queryGapSources: async (sessionId, revision, offset) => {
          sourceCalls += 1;
          if (unavailable) throw new Error("Source page unavailable");
          return { sessionId, revision, offset, totalSources: 2, sources: [{ source: "item-1" }] };
        } },
      });
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(result.current.gaps.sourceLoadFailed).toBe(true);
      expect(result.current.scan.state).toBe("complete");

      unavailable = false;
      const correct = requireFixture(session.items[1]);
      if (correct.origin.kind !== "event") throw new Error("Expected an event fixture");
      session.items[1] = { ...correct, origin: { ...correct.origin, inputOrdinal: inputRecords.length } };
      act(() => result.current.retry());
      await waitFor(() => expect(result.current.error).toMatch(/does not match this session/));
      expect(result.current.counts?.gaps.previewCut).toBe(false);
      expect(result.current.itemsById.has("item-1")).toBe(false);
      const recoveredCalls = sourceCalls;

      session.items[1] = correct;
      act(() => result.current.retry());
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(result.current.itemsById.get("item-1")).toEqual(correct);
      expect(result.current.origins?.get("item-1")).toEqual({ kind: "disputed", claims: [correct.origin] });
      expect(result.current.duplicateOriginIds?.has("item-1")).toBe(true);
      expect(result.current.gaps.previewCut).toBe(false);
      expect(result.current.scan.state).toBe("complete");
      expect(result.current.error).toBeNull();
      expect(session.edgeCalls).toHaveLength(1);
      expect(sourceCalls).toBe(recoveredCalls);
      expect(session.originCalls.map(({ originIds }) => [...originIds].sort())).toEqual([
        ["item-2", "item-3"], ["item-0", "item-1"], ["item-0", "item-1"],
      ]);
    });

    it("retries failed gap sources while retaining the known pair", async () => {
      const session = new FakeSession({
        itemCount: 4, pairs: [[2, 3]], gaps: [fanOut("item-0")], totalCoverageGaps: 2,
      });
      const recovery = gate();
      const calls: [string, number, number][] = [];
      let unavailable = true;
      const props = session.props({
        needItems: true,
        initialPage: session.page(0, 1),
        deps: {
          ...session.deps(),
          queryGapSources: async (sessionId, revision, offset) => {
            calls.push([sessionId, revision, offset]);
            if (unavailable) throw new Error("Source page unavailable");
            await recovery.promise;
            return { sessionId, revision, offset, totalSources: 2, sources: [{ source: "item-1" }] };
          },
        },
      });
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(calls.length).toBeGreaterThan(1);
      expect(result.current.edges.complete).toBe(true);
      expect(result.current.scan.state).toBe("complete");
      expect(result.current.linkPartners.get("item-2")).toBe(1);
      expect(result.current.gaps).toMatchObject({ previewCut: true, sourceLoadFailed: true });
      expect(session.originCalls).toHaveLength(1);
      expect(result.current.itemsById.has("item-2")).toBe(true);
      expect(result.current.itemsById.has("item-3")).toBe(true);
      const firstAttempts = calls.length;
      session.failOriginReplies.remaining = 99;
      act(() => result.current.retry());
      await waitFor(() => {
        expect(calls.length).toBeGreaterThan(firstAttempts);
        expect(result.current.stage).toBe("ready");
      });
      expect(session.originCalls).toHaveLength(1);
      expect(result.current.scan.state).toBe("complete");
      expect(result.current.gaps).toMatchObject({ previewCut: true, sourceLoadFailed: true });
      expect(result.current.itemsById.has("item-2")).toBe(true);
      expect(result.current.itemsById.has("item-3")).toBe(true);
      expect(result.current.linkPartners.get("item-2")).toBe(1);
      session.failOriginReplies.remaining = 0;
      const shown = result.current.model;
      const attempts = calls.length;
      unavailable = false;
      act(() => result.current.retry());
      await waitFor(() => expect(calls).toHaveLength(attempts + 1));
      expect(calls[attempts]).toEqual([session.id, session.revision, 1]);
      expect(result.current.model).toBe(shown);
      expect(result.current.linkPartners.get("item-2")).toBe(1);
      await act(async () => { recovery.open(); });
      await waitFor(() => expect(result.current.gaps.previewCut).toBe(false));
      expect(result.current.stage).toBe("ready");
      expect(result.current.scan.state).toBe("complete");
      expect(result.current.gaps).not.toMatchObject({ sourceLoadFailed: true });
      expect(result.current.gaps.originIds).toEqual(new Set(["item-0", "item-1"]));
      expect(result.current.origins?.has("item-1")).toBe(true);
      expect(session.originCalls).toHaveLength(2);
      expect(requireFixture(session.originCalls[1]).originIds).toEqual(expect.arrayContaining(["item-0", "item-1"]));
      expect(result.current.linkPartners.get("item-2")).toBe(1);
    });

    it("exposes the classified gaps of the model's own first reply, with no scan needed", async () => {
      const session = new FakeSession({
        itemCount: 50,
        pairs: [[1, 2]],
        gaps: [fanOut("item-30"), { source: "correlation", reason: "edge budget" }],
        totalCoverageGaps: 2,
      });
      const props = session.props();
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
      expect(result.current.gaps).toEqual({
        originIds: new Set(["item-30"]),
        global: true,
        previewCut: false,
      });
    });

    it.each([
      ["more gaps than the preview holds", [fanOut("item-30")], 301],
      ["a count that is not a count, over a gap", [fanOut("item-30")], Number.NaN],
      ["a count that is not a count, over no gaps at all", [], Number.NaN],
    ])("is cut for %s", async (_why, gaps, total) => {
      const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]], gaps, totalCoverageGaps: total });
      const props = session.props();
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
      expect(result.current.gaps.previewCut).toBe(true);
    });

    it("says nothing is known before any session: the safe value claims a cut preview", () => {
      const { result } = renderHook(() => useEvtxCorrelation(NONE));
      expect(result.current.gaps.previewCut).toBe(true);
    });

    it("looks up the off-page origin named only by the complete gap source list", async () => {
      // The edge is between items on page 0 and page 2; the gap names an item on page 1.
      const session = new FakeSession({
        itemCount: 2_500,
        pairs: [[5, 2_400]],
        gaps: [
          ...Array.from({ length: 100 }, () => ({
            source: "timeline-item-projection",
            reason: "display text compacted",
          })),
          fanOut("item-1200"),
        ],
      });
      const props = session.props({ needItems: true });
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      expect(result.current.gaps.previewCut).toBe(false);
      expect(session.originCalls).toEqual([
        { originIds: ["item-5", "item-2400", "item-1200"], offset: 0, occurrenceOffset: 0 },
      ]);
      expect(result.current.origins?.has("item-1200")).toBe(true);
      expect(result.current.itemsById.has("item-1200")).toBe(true);
      // And the chain is unaffected by the extra item.
      expect(result.current.model?.counts.exact).toBe(1);
      expect(result.current.scan.progress?.retainedItems).toBe(3);
    });

    describe("the scan for the origins the gaps name is worth its cost only while it can matter", () => {
      it("scans a session with no edge for the origins a complete gap list names", async () => {
        // The only reason to read pages is the gap's origin, and the gap list is whole.
        const session = new FakeSession({
          itemCount: 2_500,
          pairs: [],
          gaps: [fanOut("item-1200")],
          totalCoverageGaps: 1,
        });
        const props = session.props({ needItems: true });
        const { result } = renderHook(() => useEvtxCorrelation(props));
        await waitFor(() => expect(result.current.stage).toBe("ready"));
        expect(session.originCalls.length).toBeGreaterThan(0);
        expect(result.current.itemsById.has("item-1200")).toBe(true);
        expect(result.current.gaps.previewCut).toBe(false);
      });

      it.each([
        ["a global limit", [{ source: "correlation", reason: "edge budget" }, fanOut("item-1200")], 2],
        ["a preview that does not show every gap", [fanOut("item-1200")], 301],
        ["a gap count that is not known", [fanOut("item-1200")], Number.NaN],
      ])("makes no scan for a session with no edge once %s already clears completeness", async (_why, gaps, total) => {
        const session = new FakeSession({ itemCount: 2_500, pairs: [], gaps, totalCoverageGaps: total });
        const props = session.props({ needItems: true });
        const { result } = renderHook(() => useEvtxCorrelation(props));
        await waitFor(() => expect(result.current.stage).toBe("ready"));
        // Attribution cannot make the answer complete, so no page is read for it.
        expect(session.originCalls).toEqual([]);
        expect(session.sleeps.filter((ms) => ms > 0)).toEqual(total === 301 ? [CORRELATION_SETTLE_MS] : []);
        expect(result.current.itemsById.size).toBe(0);
        expect(result.current.gaps.originIds.has("item-1200")).toBe(Number.isFinite(total));
      });

      it("still reads the pages the edges need when the gaps already clear completeness", async () => {
        const session = new FakeSession({
          itemCount: 2_500,
          pairs: [[5, 2_400]],
          gaps: [{ source: "correlation", reason: "edge budget" }, fanOut("item-1200")],
          totalCoverageGaps: 2,
        });
        const props = session.props({ needItems: true });
        const { result } = renderHook(() => useEvtxCorrelation(props));
        await waitFor(() => expect(result.current.stage).toBe("ready"));
        expect(session.originCalls.length).toBeGreaterThan(0);
        expect(result.current.itemsById.has("item-5")).toBe(true);
        expect(result.current.itemsById.has("item-2400")).toBe(true);
        // The gap's own origin is not asked for: it could not change the answer.
        expect(result.current.itemsById.has("item-1200")).toBe(false);
      });
    });

    it("keeps the gaps of the model on show while a newer session loads", async () => {
      const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1, gaps: [fanOut("item-7")], totalCoverageGaps: 1 });
      const two = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 2, gaps: [], totalCoverageGaps: 0 });
      const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
        initialProps: one.props({ needItems: true }),
      });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      const shown = result.current.gaps;
      expect(shown.originIds.has("item-7")).toBe(true);
      two.originGate = gate();
      rerender(two.props({ needItems: true }));
      await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
      expect(result.current.updating).toBe(true);
      expect(result.current.gaps).toBe(shown);
      act(() => two.originGate?.open());
      await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:2`));
      expect(result.current.gaps.originIds.size).toBe(0);
      expect(result.current.gaps.previewCut).toBe(false);
    });
  });

  it("vetoes a timed event's ActivityId partner when its unplaced peer reports an identity conflict", async () => {
    const inputRecords = [
      { ...recordFor(1), computer: "HOST", eventId: 100, activityId: "k0", timestampEpoch: itemAt(0).timestampMs },
      { ...recordFor(10_001), computer: "HOST", eventId: 100, activityId: "k0", timestamp: "", timestampEpoch: null },
    ];
    const { result, rerender } = renderHook(input => useEvtxCorrelation(input), { initialProps: NONE });
    for (const [revision, flagged, expected] of [[1, false, 1], [1, true, 0], [1, false, 0], [2, false, 1]] as const) {
      const session = new FakeSession({ revision, itemCount: 1, unplacedCount: 1, pairs: [[0, 10_000]] });
      const initialPage = session.page();
      const timed = requireFixture(initialPage.items[0]);
      const peer = requireFixture(initialPage.unplacedPreview[0]);
      if (timed.origin.kind !== "event" || peer.origin.kind !== "event") throw new Error("Expected event fixtures");
      timed.origin = { ...timed.origin, inputOrdinal: 0, activityId: "k0" };
      peer.origin = { ...peer.origin, inputOrdinal: 1, activityId: "k0" };
      if (flagged) peer.origin = { ...peer.origin, identityConflicts: ["activityId"] };
      rerender(session.props({ needItems: true, inputRecords, initialPage }));
      await waitFor(() => {
        expect(result.current.stage).toBe("ready");
        expect(result.current.unplacedList?.items).toBe(initialPage.unplacedPreview);
      });
      expect(result.current.itemsById.has("item-10000")).toBe(false);
      for (const view of [result.current, requireFixture(result.current.counts)]) {
        expect.soft(view.linkPartners.get("item-0") ?? 0).toBe(expected);
        expect.soft(view.model?.linkedPairs).toHaveLength(expected);
      }
    }
  });

  it.each([
    [true, false], [false, false], [true, true], [false, true],
  ] as const)("retains an unplaced identity flag observed while edge paging is idle (enabled %s, started active %s)", async (initiallyEnabled, startActive) => {
    const inputRecords = [0, 1, 2, 10_000].map((index, ordinal) => ({
      ...recordFor(index + 1), computer: "HOST", eventId: 100 + index % 50,
      activityId: ordinal === 0 || ordinal === 3 ? "k0" : "k1",
      ...(ordinal === 3 ? { timestamp: "", timestampEpoch: null } : { timestampEpoch: itemAt(index).timestampMs }),
    }));
    const initialProps: UseEvtxCorrelationOptions = { ...NONE, enabled: initiallyEnabled };
    const { result, rerender } = renderHook(input => useEvtxCorrelation(input), { initialProps });
    for (const [revision, idle] of [[1, true], [1, false], [2, true], [2, false]] as const) {
      const session = new FakeSession({ revision, itemCount: 3, unplacedCount: 1, previewEdges: 0,
        pairs: [[0, 10_000], [1, 2]] });
      const initialPage = session.page();
      initialPage.items.forEach(({ origin }, inputOrdinal) => {
        Object.assign(origin, { inputOrdinal, activityId: requireFixture(inputRecords[inputOrdinal]).activityId });
      });
      const peer = requireFixture(initialPage.unplacedPreview[0]);
      if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
      peer.origin = { ...peer.origin, inputOrdinal: 3, activityId: "k0" };
      if (idle && revision === 1) peer.origin = { ...peer.origin, identityConflicts: ["activityId"] };
      const deps = session.deps();
      const queryGapSources = vi.fn(requireFixture(deps.queryGapSources));
      const props = session.props({ inputRecords, initialPage, deps: { ...deps, queryGapSources } });
      if (startActive && idle && revision === 1) {
        session.sleepGate = gate();
        rerender({ ...props, enabled: true, needItems: true, allowEdgePaging: true });
        await waitFor(() => expect(session.sleeps).toContain(CORRELATION_SETTLE_MS));
      }
      rerender({ ...props, enabled: !idle || initiallyEnabled, needItems: !idle,
        allowEdgePaging: !idle || (startActive && !initiallyEnabled) });
      if (idle) {
        await act(async () => undefined);
        if (session.sleepGate) {
          expect.soft(result.current.currentLinkDisputes?.ids).toEqual(new Set(["item-10000"]));
          act(() => session.sleepGate?.open());
          await act(async () => undefined);
        }
        // Grouped consumes the published IDs even while the correlation model is idle.
        if (revision === 1) {
          expect.soft(result.current.currentLinkDisputes?.ids).toEqual(new Set(["item-10000"]));
          const remember = requireFixture(result.current.rememberLinkConflicts);
          act(() => remember(new Set(["item-10000"])));
          expect.soft(result.current.currentLinkDisputes?.ids).toEqual(new Set(["item-10000"]));
        } else {
          expect(result.current.currentLinkDisputes?.ids.size ?? 0).toBe(0);
        }
        expect(session.edgeCalls).toEqual([]);
        expect(session.originCalls).toEqual([]);
        expect(queryGapSources).not.toHaveBeenCalled();
        expect(result.current.counts).toBeNull();
        continue;
      }
      await waitFor(() => {
        expect(result.current.stage).toBe("ready");
        expect(result.current.unplacedList?.items).toBe(initialPage.unplacedPreview);
      });
      for (const view of [result.current, requireFixture(result.current.counts)]) {
        expect(view.linkPartners.get("item-1")).toBe(1);
        expect.soft(view.linkPartners.get("item-0") ?? 0).toBe(revision === 1 ? 0 : 1);
        expect.soft(view.model?.linkedPairs).toHaveLength(revision === 1 ? 1 : 2);
      }
    }
  });

  it("gives the join the unplaced origins of the model's own page", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]], unplacedCount: 3 });
    const props = session.props({ needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const unplacedIds = [...result.current.unplaced.unplacedIds];
    expect(unplacedIds).toHaveLength(3);
    for (const id of unplacedIds) expect(result.current.origins?.has(id)).toBe(true);
    // And the placed items' origins, for the members that were read.
    expect(result.current.origins?.has("item-1")).toBe(true);
  });

  it.each([2, Number.NaN])("cannot prove the unplaced list complete with page total %s", async (totalUnplaced) => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 1 });
    const props = session.props({ needItems: true, initialPage: { ...session.page(), totalUnplaced } });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.unplaced.scanComplete).toBe(true);
    expect(result.current.unplaced.unplacedListComplete).toBe(false);
  });

  it("proves an unplaced list complete only when the preview holds every unplaced item", async () => {
    const complete = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 2 });
    const completeProps = complete.props({ needItems: true });
    const first = renderHook(() => useEvtxCorrelation(completeProps));
    await waitFor(() => expect(first.result.current.stage).toBe("ready"));
    expect(first.result.current.unplaced.unplacedListComplete).toBe(true);
    expect(first.result.current.unplaced.unplacedIds.size).toBe(2);

    const cut = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 2, totalUnplaced: 5 });
    const cutProps = cut.props({ needItems: true });
    const second = renderHook(() => useEvtxCorrelation(cutProps));
    await waitFor(() => expect(second.result.current.stage).toBe("ready"));
    expect(second.result.current.unplaced.unplacedListComplete).toBe(false);
  });
});

describe("the displayed Not placed list", () => {
  it.each(["edgesOnly", "ready"])("rechecks the unplaced total when a status update reuses the page from %s", async (stage) => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]] });
    const first = session.props({ needItems: stage === "ready" });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: first,
    });
    await waitFor(() => expect(result.current.stage).toBe(stage));
    expect(result.current.unplacedList).toEqual({ items: [], total: 0 });

    rerender({ ...first, needItems: true, status: { ...session.status(), totalUnplaced: 1 } });
    await waitFor(() => {
      expect(result.current.stage).toBe("ready");
      expect(result.current.unplacedList).toEqual({ items: [], total: null });
    });
    expect(result.current.unplaced.unplacedListComplete).toBe(false);
  });

  it.each(["status", "preview"])("withdraws a contradicted unplaced total while an origin lookup is blocked (%s)", async (change) => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], unplacedCount: 2, totalUnplaced: 1 });
    session.originGate = gate();
    const replacement = session.page();
    const page = { ...replacement, unplacedPreview: replacement.unplacedPreview.slice(0, 1) };
    const first = session.props({ initialPage: page, needItems: true });
    const commits: ReturnType<typeof useEvtxCorrelation>[] = [];
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => {
      const data = useEvtxCorrelation(props);
      useLayoutEffect(() => {
        commits.push(data);
      });
      return data;
    }, { initialProps: first });
    await waitFor(() => expect(session.originCalls).toHaveLength(1));
    expect(result.current.unplacedList?.total).toBe(1);
    expect(result.current.unplaced.unplacedListComplete).toBe(true);

    const next = change === "status"
      ? { ...first, status: { ...session.status(), totalUnplaced: 2 } }
      : { ...first, initialPage: replacement };
    commits.length = 0;
    rerender(next);
    expect(commits.length).toBeGreaterThan(0);
    expect(session.originCalls).toHaveLength(1);
    act(() => session.originGate?.open());
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.unplacedList).toEqual({ items: next.initialPage?.unplacedPreview, total: null });
    for (const { unplacedList, unplaced } of commits) {
      expect(unplacedList?.total ?? null).toBeNull();
      expect(unplaced.unplacedListComplete).toBe(false);
      expect(unplacedCopyText(describeUnplaced(unplacedList))).toContain("is not known.");
    }
  });

  it("keeps the preview and key with the displayed model across refreshes", async () => {
    const one = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 1, totalUnplaced: 4 });
    const two = new FakeSession({
      id: "00000000-0000-4000-8000-0000000008a2", itemCount: 2_500, pairs: [[5, 1_200]],
    });
    const page = one.page();
    page.unplacedPreview = page.unplacedPreview.map((item) => ({ ...item, messageProjected: true }));
    const first = one.props({ initialPage: page });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: first,
    });
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    const list = { items: page.unplacedPreview, total: 4 };
    expect(result.current.unplacedList).toEqual(list);
    rerender({ ...first, needItems: true });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.unplacedList).toEqual(list);

    rerender({ ...NONE, pending: true });
    expect(result.current.unplacedList).toEqual(list);
    two.originGate = gate();
    rerender(two.props({ needItems: true }));
    await waitFor(() => expect(result.current.counts?.builtFor).toBe(`${two.id}:1`));
    expect(result.current).toMatchObject({ builtFor: `${one.id}:1`, updating: true, unplacedList: list });
    act(() => two.originGate?.open());
    await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:1`));
    expect(result.current.unplacedList).toEqual({ items: [], total: 0 });
    rerender(two.props({ initialPage: page }));
    expect(result.current.unplacedList).toBeNull();
    expect(result.current.builtFor).toBeNull();
  });

  it.each([
    [0, 0, 1], [2, 1, 1], [2, 2, 5], [2, 3, 2], [0, Number.NaN, 0], [0, 1.5, 1.5],
  ])("preserves %i rows but reports unknown for page %s and status %s", async (unplacedCount, totalUnplaced, status) => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount, totalUnplaced: status });
    const initialPage = { ...session.page(), totalUnplaced };
    const props = session.props({ initialPage, needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.unplacedList).toEqual({ items: initialPage.unplacedPreview, total: null });
    expect(result.current.unplaced.unplacedListComplete).toBe(false);
  });
});

describe("a session that changes", () => {
  const pairsOf = (count: number): [number, number][] =>
    Array.from({ length: count }, (_, i) => [i * 2, i * 2 + 1]);

  it.each([0, 1, 2])("qualifies Chains absence after an ActivityId citation is disputed (%i pairs)", async count => {
    const { railChainsFor, EvtxRailChains } = await import("./EvtxRailChains");
    const session = new FakeSession({ itemCount: count * 2, pairs: pairsOf(count) });
    const inputRecords = session.items.map(({ origin, timestampMs }, inputOrdinal) => {
      if (origin.kind !== "event") throw new Error("Expected an event fixture");
      origin.inputOrdinal = inputOrdinal;
      origin.activityId = inputOrdinal === 1 ? null : `k${Math.floor(inputOrdinal / 2)}`;
      return { ...recordFor(origin.recordId), computer: "HOST", eventId: origin.eventId,
        timestampEpoch: timestampMs, activityId: origin.activityId ?? "other" };
    });
    const scope = { visibleCount: inputRecords.length, loadedCount: inputRecords.length, visibleTextCount: 0, textLogCount: 0 };
    const props = session.props({ needItems: true, inputRecords, scope });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const data = result.current;
    expect(data.scope).toEqual(scope);
    expect(data.edges).toMatchObject({ loaded: count, complete: true, error: null });
    expect(data.scan.state).toBe("complete");
    expect(data.gaps).toMatchObject({ global: false, previewCut: false, originIds: new Set() });
    expect(data.duplicateOriginIds?.size ?? 0).toBe(0);
    expect(data.model?.linkedPairs.map(pair => pair.right)).toEqual(count === 2 ? ["item-3"] : []);
    const chains = railChainsFor(data, true, { missing: false, filtered: false }, null);
    expect.soft(chains.count).toBe(count === 1 ? null : count === 2 ? 1 : 0);
    if (count === 2) return;
    render(<EvtxRailChains chains={chains} announceSharedUpdates selectedRecord={null} canReviewUnplaced={false} />);
    const status = screen.getByRole("status");
    if (count === 0) {
      expect.soft(chains.notices).toEqual([]);
      expect(status).toHaveTextContent("No linked events.");
    } else {
      expect.soft(chains.notices).toEqual([expect.stringMatching(/conflict|disput|withheld|could not be verified/i)]);
      expect.soft(status).not.toHaveTextContent("No linked events.");
      expect(status).toHaveTextContent("No chains were found among the edges that were loaded.");
    }
  });

  it.each([
    ["explicit flag", "k100", "k100", false],
    ["unpositioned contradiction", "k100", "other", false],
    ["unpositioned absent", "k100", null, true],
    ["unpositioned agreement", "k100", "k100", true],
    ["preview contradicts", "k100", "other", false],
    ["submission contradicts", "other", "k100", false],
    ["both contradict", "other", "other", false],
    ["preview absent", "k100", null, true],
    ["submission absent", null, "k100", true],
    ["both absent", null, null, true],
    ["both agree", "k100", "k100", true],
  ] as const)("checks the untimed 101st pair through a clean edge retry (%s)", async (mode, submitted, preview, allowed) => {
    const { withSelectedChain } = await import("./evtx-correlation-actions");
    const cleanRecords = Array.from({ length: 202 }, (_, ordinal) => {
      const index = ordinal < 200 ? ordinal : 10_000 + ordinal - 200;
      return { ...recordFor(index + 1), computer: "HOST", eventId: 100 + index % 50,
        activityId: `k${Math.floor(ordinal / 2)}`, timestampEpoch: ordinal < 200 ? itemAt(index).timestampMs : null };
    });
    const observedRecords = submitted === "k100" ? cleanRecords : cleanRecords.map((record, ordinal) =>
      ordinal === 201 ? { ...record, activityId: submitted } : record);
    const unpositioned = mode.startsWith("unpositioned ");
    const observedRevision = !unpositioned && observedRecords === cleanRecords ? 1 : 2;
    const { result, rerender } = renderHook(input => useEvtxCorrelation(input), { initialProps: NONE });
    let chainId = "";
    for (const step of ["clean", "observed", "retry", "new revision"] as const) {
      const checking = step === "observed" || step === "retry";
      const inputRecords = checking ? observedRecords : cleanRecords;
      const revision = checking ? observedRevision : step === "clean" ? 1 : observedRevision + 1;
      const session = new FakeSession({ revision, itemCount: 200,
        pairs: [...pairsOf(100), [10_000, 10_001]], unplacedCount: 2, previewEdges: 100 });
      const tail = requireFixture(session.edges[100]);
      expect(tail.key).toEqual({ kind: "activityId", value: "k100" });
      expect(tail.evidence).toEqual(["item-10000", "item-10001"].map(originId =>
        ({ originId, field: "activityId", value: "k100" })));
      tail.strength = "candidate";
      const initialPage = session.page();
      [...initialPage.items, ...initialPage.unplacedPreview].forEach(({ origin }, inputOrdinal) => {
        if (origin.kind !== "event") throw new Error("Expected an event fixture");
        origin.inputOrdinal = inputOrdinal;
        origin.activityId = requireFixture(cleanRecords[inputOrdinal]).activityId;
        if (step === "observed" && inputOrdinal === 201) {
          if (unpositioned) delete origin.inputOrdinal;
          if (preview === null) delete origin.activityId;
          else origin.activityId = preview;
          if (mode === "explicit flag") origin.identityConflicts = ["activityId"];
        }
      });
      if (step === "retry") session.failEdgePages.remaining = 99;
      rerender(session.props({ needItems: true, inputRecords, initialPage }));
      if (step === "retry") {
        await waitFor(() => {
          expect(result.current.stage).toBe("ready");
          expect(result.current.edges.error).toBe("edges down");
        });
        session.failEdgePages.remaining = 0;
        act(() => result.current.retry());
      }
      await waitFor(() => {
        expect(result.current.stage).toBe("ready");
        expect(result.current.unplacedList?.items).toBe(initialPage.unplacedPreview);
        expect(result.current.edges).toMatchObject({ complete: true, loaded: 101 });
      });
      const visible = !checking || allowed;
      for (const view of [result.current, requireFixture(result.current.counts)]) {
        expect.soft(view.model?.counts, step).toMatchObject({ exact: 100, candidate: visible ? 1 : 0 });
        expect.soft(view.model?.beyondCap ?? [], step).toHaveLength(visible ? 1 : 0);
      }
      if (step === "clean") chainId = requireFixture(result.current.model?.beyondCap?.[0]).id;
      const displayed = withSelectedChain(result.current, { chainId });
      // A supported pair can remain counted before both unplaced records have verified positions.
      if (visible && !(unpositioned && step === "observed")) {
        expect(displayed.model?.chains[100]).toMatchObject({ id: chainId, memberIds: [],
          unresolvedMemberIds: ["item-10000", "item-10001"] });
      } else {
        expect.soft(displayed.model?.chains, step).toHaveLength(100);
        expect.soft(displayed.model?.chains.some(row => row.id === chainId), step).toBe(false);
      }
    }
  });

  it("keeps the previous model, marked updating, while the next session is built, and replaces it when it is in", async () => {
    const a = new FakeSession({ itemCount: 100, pairs: pairsOf(3), id: "00000000-0000-4000-8000-0000000008a1" });
    const b = new FakeSession({ itemCount: 100, pairs: pairsOf(7), id: "00000000-0000-4000-8000-0000000008a2" });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: a.props(),
    });
    await waitFor(() => expect(result.current.model?.counts.exact).toBe(3));

    rerender({ ...NONE, pending: true, deps: a.deps() });
    await act(async () => undefined);
    expect(result.current.stage).toBe("pending");
    expect(result.current.model?.counts.exact).toBe(3);
    expect(result.current.updating).toBe(true);

    rerender(b.props());
    await waitFor(() => expect(result.current.model?.counts.exact).toBe(7));
    expect(result.current.updating).toBe(false);
    expect(result.current.builtFor).toBe(`${b.id}:1`);
  });

  it("marks the previous model updating when a new session arrives with a short preview, never pairing the old model with the new session", async () => {
    const a = new FakeSession({ itemCount: 100, pairs: pairsOf(3), id: "00000000-0000-4000-8000-0000000008a1" });
    const b = new FakeSession({ itemCount: 100, pairs: pairsOf(40), previewEdges: 5, id: "00000000-0000-4000-8000-0000000008a2" });
    b.edgeGate = gate();
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: a.props(),
    });
    await waitFor(() => expect(result.current.model?.counts.exact).toBe(3));
    rerender(b.props());
    await waitFor(() => expect(b.edgeCalls).toHaveLength(1));
    expect(result.current.updating).toBe(true);
    expect(result.current.stage).toBe("pending");
    expect(result.current.model?.counts.exact).toBe(3);
    act(() => b.edgeGate?.open());
    await waitFor(() => expect(result.current.model?.counts.exact).toBe(40));
    expect(result.current.updating).toBe(false);
  });

  it("retires detail from a short edge set when a counts-only retry recovers all edges", async () => {
    const session = new FakeSession({ itemCount: 200, pairs: pairsOf(50), previewEdges: 10 });
    session.failEdgePages.remaining = 3;
    const base = session.props({ needItems: true });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: base,
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current).toMatchObject({
      hasItems: true, scan: { state: "complete" },
      edges: { loaded: 10, totalEdges: 50, complete: false, error: "edges down" },
    });

    rerender({ ...base, needItems: false });
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.counts?.edges.loaded).toBe(50));
    expect(result.current).toMatchObject({
      stage: "edgesOnly", hasItems: false, updating: false, scan: { state: "idle" },
      edges: { loaded: 50, totalEdges: 50, complete: true, error: null },
    });
    expect(result.current.model).toBe(result.current.counts?.model);
    expect(result.current.itemsById.size).toBe(0);
  });

  it("clears ready data on the first commit after the session ends", async () => {
    const session = new FakeSession({ itemCount: 10, pairs: pairsOf(1) });
    const commits: ReturnType<typeof useEvtxCorrelation>[] = [];
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => {
      const data = useEvtxCorrelation(props);
      useLayoutEffect(() => {
        if (props.status === null) commits.push(data);
      });
      return data;
    }, { initialProps: session.props({ needItems: true }) });
    await waitFor(() => expect(result.current.stage).toBe("ready"));

    rerender({ ...NONE, needItems: true });
    expect(commits[0]).toMatchObject({
      stage: "unavailable", builtFor: null, model: null, counts: null, hasItems: false, updating: false,
    });
  });

  it.each(["missing", "mismatched"])("marks both models updating while the page is %s and the old status remains", async (kind) => {
    const session = new FakeSession({ itemCount: 10, pairs: pairsOf(1) });
    const base = session.props({ needItems: true });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: base,
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const ready = result.current;

    const initialPage = kind === "missing" ? null : { ...session.page(), revision: session.revision + 1 };
    rerender({ ...base, initialPage, pending: true });
    expect(result.current.model).toBe(ready.model);
    expect(result.current.counts?.model).toBe(ready.counts?.model);
    expect(result.current).toMatchObject({
      stage: "pending", hasItems: true, updating: true, counts: { updating: true },
    });
  });

  it("clears the model when the data ends and no session is being built", async () => {
    const a = new FakeSession({ itemCount: 100, pairs: pairsOf(3) });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: a.props(),
    });
    await waitFor(() => expect(result.current.model).not.toBeNull());
    rerender({ ...NONE, pending: false });
    await waitFor(() => expect(result.current.stage).toBe("unavailable"));
    expect(result.current.model).toBeNull();
    expect(result.current.edges.totalEdges).toBeNull();
  });

  it("throws away a run the session outlived: its late reply is never shown", async () => {
    const stale = new FakeSession({
      itemCount: 100,
      pairs: pairsOf(40),
      previewEdges: 5,
      id: "00000000-0000-4000-8000-0000000008a1",
    });
    const fresh = new FakeSession({ itemCount: 100, pairs: pairsOf(2), id: "00000000-0000-4000-8000-0000000008a2" });
    stale.edgeGate = gate();
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: stale.props(),
    });
    await waitFor(() => expect(stale.edgeCalls).toHaveLength(1));
    rerender(fresh.props());
    await waitFor(() => expect(result.current.builtFor).toBe(`${fresh.id}:1`));
    act(() => stale.edgeGate?.open());
    await act(async () => undefined);
    expect(result.current.builtFor).toBe(`${fresh.id}:1`);
    expect(result.current.model?.counts.exact).toBe(2);
    expect(result.current.edges.totalEdges).toBe(2);
  });

  it("does not relabel stale unplaced origins when a replacement interrupts an origin retry", async () => {
    const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1, unplacedCount: 1 });
    const two = new FakeSession({ itemCount: 2_500, pairs: [[7, 1_300]], revision: 2, unplacedCount: 1 });
    one.failOriginReplies.remaining = 3;
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: one.props({ needItems: true }),
    });
    await waitFor(() => expect(result.current.scan.state).toBe("incomplete"));
    expect(result.current.unplaced.unplacedIds).toEqual(new Set(["item-10000"]));
    const attempts = one.originCalls.length;
    const late = gate();
    one.originGate = late;
    act(() => result.current.retry());
    await waitFor(() => expect(one.originCalls).toHaveLength(attempts + 1));

    const freshOrigin = itemAt(20_000).origin;
    const replacement = two.props({
      needItems: true,
      initialPage: {
        ...two.page(),
        unplacedPreview: [{ origin: freshOrigin, reason: "missingTimestamp", message: "message 20000" }],
      },
    });
    rerender({ ...replacement, initialPage: one.page() });
    await act(async () => { late.open(); await late.promise; });
    expect(result.current.builtFor).not.toBe(`${two.id}:2`);
    expect(two.originCalls).toHaveLength(0);

    rerender(replacement);
    await waitFor(() => expect(result.current.scan.state).toBe("complete"));
    expect(result.current.builtFor).toBe(`${two.id}:2`);
    expect(result.current.itemsById.has("item-1300")).toBe(true);
    expect(result.current.itemsById.has("item-1200")).toBe(false);
    expect(result.current.unplaced.unplacedIds).toEqual(new Set(["item-20000"]));
    const origins = requireFixture(result.current.origins);
    expect(origins.get("item-20000")).toEqual(freshOrigin);
    expect(origins.has("item-10000")).toBe(false);
  });

  it("starts a new scan for a new revision of the same session", async () => {
    const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1 });
    const two = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 2 });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: one.props({ needItems: true }),
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    rerender(two.props({ needItems: true }));
    await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:2`));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(two.originCalls).toHaveLength(1);
  });

  it("stops quietly when unmounted in the middle of a scan", async () => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]] });
    session.originGate = gate();
    const props = session.props({ needItems: true });
    const { result, unmount } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("scanning"));
    unmount();
    session.originGate.open();
    await act(async () => undefined);
    expect(session.originCalls).toHaveLength(1);
  });
});

describe("a failure that is not a load result", () => {
  /** Deps whose sleep throws on the given 1-based calls and otherwise returns at once. */
  function throwing(session: FakeSession, ...calls: number[]): Partial<CorrelationLoadDeps> {
    let count = 0;
    return {
      ...session.deps(),
      sleep: async () => {
        count += 1;
        if (calls.includes(count)) throw new Error("boom");
      },
    };
  }

  it("is shown, not swallowed", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
    const props = session.props({ deps: throwing(session, 1) });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.error).toBe("boom"));
  });

  it.each(["ready", "edgesOnly", "pending"])("starts a direct revision change from %s without publishing the prior stage or error", async (stage) => {
    const first = new FakeSession({ itemCount: 50, pairs: [[1, 2]], revision: 1 });
    const next = new FakeSession({ itemCount: 50, pairs: [[3, 4]], revision: 2 });
    const commits: ReturnType<typeof useEvtxCorrelation>[] = [];
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => {
      const data = useEvtxCorrelation(props);
      useLayoutEffect(() => {
        if (props.status?.revision === next.revision) commits.push(data);
      });
      return data;
    }, {
      initialProps: first.props({
        needItems: true,
        deps: stage === "ready" ? first.deps() : throwing(first, stage === "edgesOnly" ? 2 : 1),
      }),
    });
    await waitFor(() => expect(result.current).toMatchObject({
      stage, error: stage === "ready" ? null : "boom",
    }));
    const previous = result.current.model;

    rerender(next.props({ needItems: true }));
    await waitFor(() => expect(result.current.builtFor).toBe(`${next.id}:2`));
    expect(commits[0]).toMatchObject({
      stage: "pending", error: null, nextScan: null, updating: previous !== null,
    });
    expect(commits[0]?.model).toBe(previous);
  });

  it("clears a pending replacement error when Retry starts, before counts publish", async () => {
    const first = new FakeSession({ itemCount: 50, pairs: [[1, 2]], revision: 1 });
    const replacement = new FakeSession({ itemCount: 50, pairs: [[3, 4], [5, 6]], revision: 2 });
    const retryYield = gate();
    let replacementYields = 0;
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: first.props({ needItems: true }),
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const previousModel = result.current.model;
    const previousKey = `${first.id}:${first.revision}`;

    rerender(replacement.props({
      needItems: true,
      deps: {
        ...replacement.deps(),
        sleep: async () => {
          replacementYields += 1;
          if (replacementYields === 1) throw new Error("replacement yield failed");
          if (replacementYields === 2) await retryYield.promise;
        },
      },
    }));
    await waitFor(() => expect(result.current.error).toBe("replacement yield failed"));
    expect(result.current).toMatchObject({ stage: "pending", updating: true, hasItems: true });

    act(() => result.current.retry());
    await waitFor(() => expect(replacementYields).toBe(2));
    expect(result.current).toMatchObject({ stage: "pending", updating: true, hasItems: true, nextScan: null });
    expect(result.current.model).toBe(previousModel);
    expect(result.current.counts?.builtFor).toBe(previousKey);
    expect.soft(result.current.error).toBeNull();

    act(() => retryYield.open());
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.builtFor).toBe(`${replacement.id}:${replacement.revision}`);
  });

  it("is gone once a retry with only counts consumers publishes fresh counts (J2)", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2], [3, 4]] });
    const props = session.props({ deps: throwing(session, 1), needItems: false });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.error).toBe("boom"));
    expect(result.current.counts).toBeNull();

    act(() => result.current.retry());
    await waitFor(() => expect(result.current.counts?.model.counts.exact).toBe(2));
    expect(result.current.error).toBeNull();
    expect(result.current.stage).toBe("edgesOnly");
  });

  it("is gone when a live-tail revision publishes its counts (J2)", async () => {
    const one = new FakeSession({ itemCount: 50, pairs: [[1, 2]], revision: 1 });
    const two = new FakeSession({ itemCount: 50, pairs: [[1, 2], [3, 4], [5, 6]], revision: 2 });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: one.props({ deps: throwing(one, 1) }),
    });
    await waitFor(() => expect(result.current.error).toBe("boom"));
    rerender(two.props());
    await waitFor(() => expect(result.current.counts?.builtFor).toBe(`${two.id}:2`));
    expect(result.current.counts?.model.counts.exact).toBe(3);
    expect(result.current.error).toBeNull();
  });

  it("is gone when the counts of the session are reused after it (J2)", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
    // Call 1 builds the counts, call 2 is the scan's yield: it throws, so the error is set after
    // the counts are already cached.
    const base = session.props({ deps: throwing(session, 2), needItems: false });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: base,
    });
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    rerender({ ...base, needItems: true });
    await waitFor(() => expect(result.current.error).toBe("boom"));
    expect(result.current).toMatchObject({
      stage: "edgesOnly",
      nextScan: null,
      counts: {
        builtFor: `${session.id}:${session.revision}`,
        model: { counts: { exact: 1 } },
      },
    });

    rerender({ ...base, needItems: false });
    await waitFor(() => expect(result.current.error).toBeNull());
    expect(result.current.stage).toBe("edgesOnly");
  });

  it("is gone when the session ends and the next is being built (J2)", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
    const base = session.props({ deps: throwing(session, 2), needItems: true });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: base,
    });
    await waitFor(() => expect(result.current.error).toBe("boom"));
    expect(result.current.counts).not.toBeNull();
    rerender({ ...NONE, pending: true });
    await waitFor(() => expect(result.current.stage).toBe("pending"));
    // The models of the old session stay, marked updating; the old run's message does not.
    expect(result.current.model).not.toBeNull();
    expect(result.current.updating).toBe(true);
    expect(result.current.error).toBeNull();
  });

  it("clears the error on the first retry commit and retains the same revision's model", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
    const props = session.props({ deps: throwing(session, 2), needItems: true });
    let captureNextCommit = false;
    const retryCommits: ReturnType<typeof useEvtxCorrelation>[] = [];
    const { result } = renderHook(() => {
      const data = useEvtxCorrelation(props);
      useLayoutEffect(() => {
        if (captureNextCommit) {
          retryCommits.push(data);
          captureNextCommit = false;
        }
      });
      return data;
    });
    await waitFor(() => expect(result.current.error).toBe("boom"));
    const previous = result.current.model;
    expect(previous).not.toBeNull();

    captureNextCommit = true;
    await act(async () => result.current.retry());
    expect(retryCommits[0]?.model).toBe(previous);
    expect(retryCommits[0]?.error).toBeNull();
  });

  it("is replaced by a full model's success too", async () => {
    const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
    const props = session.props({ deps: throwing(session, 2), needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.error).toBe("boom"));
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.error).toBeNull();
  });
});
