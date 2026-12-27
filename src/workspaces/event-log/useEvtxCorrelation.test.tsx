/**
 * The shared correlation data: when it loads, what it keeps, what it throws away.
 *
 * `FakeSession` answers the paged queries from arrays and records every call. A gate lets a test
 * hold one reply open while the session changes underneath it.
 */
import { useLayoutEffect } from "react";
import { requireFixture } from "../../test-utils/require-fixture";
import { act, cleanup, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type {
  EventLogAnalysisEdgePage,
  EventLogAnalysisSessionStatus,
  EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { buildCorrelationChains } from "./evtx-correlation-chains";
import { buildDockModel } from "./evtx-correlation-dock-model";
import { eventItem, recordFor } from "./evtx-correlation-test-fixtures";
import type { CorrelationLoadDeps } from "./evtx-correlation-load";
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
        message: "", reason: "missingTimestamp" as const,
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

  it("withholds a partially read duplicate origin when the continuation fails", async () => {
    const session = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], unplacedCount: 1 });
    const completed = requireFixture(session.items[5]);
    const partial = requireFixture(session.items[1_200]);
    const continuation = gate();
    const props = session.props({
      needItems: true,
      initialPage: {
        ...session.page(),
        unplacedPreview: [{ origin: partial.origin, message: null, reason: "missingTimestamp" }],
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
      checkedIds: 1, totalIds: 2, retainedItems: 2,
    }));
    // Before a detail scan finishes, counts do not offer placed markers or actions.
    expect(result.current.hasItems).toBe(false);
    expect(result.current.itemsById.size).toBe(0);

    act(() => continuation.open());
    await waitFor(() => expect(result.current.scan.state).toBe("incomplete"));
    expect(result.current.scan).toMatchObject({
      progress: { checkedIds: 1, totalIds: 2, retainedItems: 2 },
      stoppedBy: "error",
      error: "duplicate continuation down",
    });
    expect(result.current.model?.chains[0]?.memberIds).toEqual(["item-5"]);
    expect(result.current.model?.chains[0]?.unresolvedMemberIds).toEqual(["item-1200"]);
    expect([...result.current.itemsById.keys()]).toEqual(["item-5"]);
    expect([...requireFixture(result.current.origins).keys()]).toEqual(["item-5"]);
    expect(result.current.unplaced.scanComplete).toBe(false);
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

  it("withholds stale input records while a previous full model remains visible after new counts arrive", async () => {
    const one = new FakeSession({ itemCount: 2, pairs: [[0, 1]] });
    const two = new FakeSession({ id: "00000000-0000-4000-8000-0000000008a2", itemCount: 2, pairs: [[0, 1]] });
    const first = one.props({ needItems: true, inputRecords: [recordFor(1), recordFor(2)] });
    const next = two.props({ needItems: false, inputRecords: [recordFor(1), recordFor(2)] });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: first,
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const full = result.current.model;
    expect(result.current.inputRecords).toBe(first.inputRecords);

    rerender({ ...first, needItems: false });
    rerender(next);
    await waitFor(() => expect(result.current.counts?.builtFor).toBe(`${two.id}:1`));
    expect(result.current).toMatchObject({ stage: "edgesOnly", builtFor: `${one.id}:1`, updating: true });
    expect(result.current.model).toBe(full);
    expect.soft(result.current.inputRecords).toHaveLength(0);

    rerender({ ...next, needItems: true });
    await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:1`));
    expect(result.current.updating).toBe(false);
    expect(result.current.inputRecords).toBe(next.inputRecords);
    rerender({ ...next, needItems: true, inputRecords: [recordFor(1), recordFor(2)] });
    expect(result.current.inputRecords).toBe(next.inputRecords);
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

  describe("the counts carry the gaps and the scope of their own run (#842, F2)", () => {
    const fanOut = (id: string): TimelineCoverageGap => ({
      source: id,
      reason: "exact UserId identity group exceeds the 256-member correlation limit",
    });
    const scope = (visibleCount: number) => ({ visibleCount, loadedCount: 10, textLogCount: 2 });

    it("exposes them with no scan, beside the counts-only model", async () => {
      const session = new FakeSession({
        itemCount: 50,
        pairs: [[1, 2]],
        gaps: [fanOut("item-30")],
        totalCoverageGaps: 1,
      });
      const props = session.props({ scope: scope(4) });
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
      expect(result.current.counts?.gaps).toEqual({
        originIds: new Set(["item-30"]),
        global: false,
        previewCut: false,
      });
      expect(result.current.counts?.scope).toEqual(scope(4));
    });

    it("are the newest session's while the full model on show is an older session's", async () => {
      const one = new FakeSession({
        itemCount: 2_500,
        pairs: [[5, 1_200]],
        revision: 1,
        gaps: [fanOut("item-7")],
        totalCoverageGaps: 1,
      });
      const two = new FakeSession({
        itemCount: 2_500,
        pairs: [[5, 1_200], [7, 1_300]],
        revision: 2,
        gaps: [],
        totalCoverageGaps: 0,
      });
      const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
        initialProps: one.props({ needItems: true, scope: scope(3) }),
      });
      await waitFor(() => expect(result.current.stage).toBe("ready"));
      two.originGate = gate();
      const secondInputs = [recordFor(5), recordFor(7)];
      const replacement = two.props({ needItems: true, scope: scope(7), inputRecords: secondInputs });
      rerender(replacement);
      await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
      // The full model on show, and everything read beside it, is revision 1's.
      expect(result.current.updating).toBe(true);
      expect(result.current.gaps.originIds.has("item-7")).toBe(true);
      expect(result.current.scope).toEqual(scope(3));
      // The counts are revision 2's, and so are their gaps and their scope.
      expect(result.current.counts?.builtFor).toBe(`${two.id}:2`);
      expect(result.current.counts?.updating).toBe(false);
      expect(result.current.counts?.gaps.originIds.size).toBe(0);
      expect(result.current.counts?.gaps.previewCut).toBe(false);
      expect(result.current.counts?.scope).toEqual(scope(7));
      expect(result.current.counts?.inputRecords).toBe(secondInputs);
      expect(result.current.inputRecords).not.toBe(secondInputs);

      // An arrival outside the brush increases the loaded count without changing revision 2.
      const scopeAfterArrival = { ...scope(7), loadedCount: 11 };
      rerender({ ...replacement, scope: scopeAfterArrival });
      expect(result.current.builtFor).toBe(`${one.id}:1`);
      expect(result.current.scope).toEqual(scope(3));
      expect.soft(result.current.counts?.scope).toEqual(scopeAfterArrival);

      act(() => two.originGate?.open());
      await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:2`));
      expect(result.current.scope).toEqual(scopeAfterArrival);
      expect(result.current.counts?.scope).toEqual(scopeAfterArrival);
    });

    it("keep an earlier session's own gaps and scope, marked updating, while the next is loaded", async () => {
      const one = new FakeSession({ itemCount: 50, pairs: [[1, 2]], revision: 1, gaps: [fanOut("item-30")], totalCoverageGaps: 1 });
      const two = new FakeSession({ itemCount: 50, pairs: [[1, 2]], revision: 2, previewEdges: 0 });
      const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
        initialProps: one.props({ scope: scope(4) }),
      });
      await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
      two.edgeGate = gate();
      rerender(two.props({ scope: scope(9) }));
      await waitFor(() => expect(result.current.counts?.updating).toBe(true));
      expect(result.current.counts?.builtFor).toBe(`${one.id}:1`);
      expect(result.current.counts?.gaps.originIds.has("item-30")).toBe(true);
      expect(result.current.counts?.scope).toEqual(scope(4));
      act(() => two.edgeGate?.open());
      await waitFor(() => expect(result.current.counts?.builtFor).toBe(`${two.id}:2`));
      expect(result.current.counts?.scope).toEqual(scope(9));
      expect(result.current.counts?.gaps.originIds.size).toBe(0);
    });

    it("say the scope is not known when the caller did not give it, and are null before any session", async () => {
      const session = new FakeSession({ itemCount: 50, pairs: [[1, 2]] });
      const props = session.props({ scope: null });
      const { result } = renderHook(() => useEvtxCorrelation(props));
      await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
      expect(result.current.counts?.scope).toBeNull();
      expect(renderHook(() => useEvtxCorrelation(NONE)).result.current.counts).toBeNull();
    });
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

describe("a session that changes", () => {
  const pairsOf = (count: number): [number, number][] =>
    Array.from({ length: count }, (_, i) => [i * 2, i * 2 + 1]);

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
        unplacedPreview: [{ origin: freshOrigin, reason: "missingTimestamp", message: itemAt(20_000).message }],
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

describe("the unplaced list (Phase 10b)", () => {
  /** The first reply with its OWN counts replaced, and a status that says something else. */
  function withTotals(
    session: FakeSession,
    totals: { page?: unknown; status?: number },
    overrides: Partial<UseEvtxCorrelationOptions> = {},
  ): UseEvtxCorrelationOptions {
    const base = session.props(overrides);
    return {
      ...base,
      status: { ...(base.status as EventLogAnalysisSessionStatus), totalUnplaced: totals.status ?? 0 },
      initialPage: {
        ...(base.initialPage as EventLogAnalysisTimelinePage),
        totalUnplaced: totals.page as number,
      },
    };
  }

  it("is null with no session: there is no run, which is not a run whose count is unknown", () => {
    expect(UNAVAILABLE_CORRELATION.unplacedList).toBeNull();
    const { result } = renderHook(() => useEvtxCorrelation(NONE));
    expect(result.current.unplacedList).toBeNull();
    expect(result.current.counts).toBeNull();
  });

  it("is a list with an unknown count, not null, for a run whose count was not trusted and whose preview is empty", async () => {
    // The shape that must not read as a counted zero, and must not read as no run either.
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 0 });
    const props = withTotals(session, { page: Number.NaN, status: 0 });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.unplacedList).toEqual({ items: [], total: null });
    expect(result.current.counts?.unplacedList).toEqual({ items: [], total: null });
    // And a counted zero is a different value, which is what lets a consumer tell them apart.
    const countedProps = session.props();
    const counted = renderHook(() => useEvtxCorrelation(countedProps));
    await waitFor(() => expect(counted.result.current.stage).toBe("edgesOnly"));
    expect(counted.result.current.unplacedList).toEqual({ items: [], total: 0 });
  });

  it.each(["session", "revision"])("rejects unplaced evidence from a different %s", async (mismatch) => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], revision: 2, unplacedCount: 2 });
    const initialPage = session.page();
    if (mismatch === "session") initialPage.sessionId = "00000000-0000-4000-8000-0000000008a2";
    else initialPage.revision = 1;
    initialPage.unplacedPreview = initialPage.unplacedPreview.map((entry, index) => ({
      ...entry,
      origin: itemAt(20_000 + index).origin,
    }));
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: session.props({ initialPage, needItems: true }),
    });
    expect(result.current).toEqual({ ...UNAVAILABLE_CORRELATION, retry: expect.any(Function) });
    expect(session.edgeCalls).toHaveLength(0);
    expect(session.originCalls).toHaveLength(0);

    const valid = session.page();
    rerender(session.props({ initialPage: valid, needItems: true }));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const key = `${session.id}:${session.revision}`;
    const list = { items: valid.unplacedPreview, total: 2 };
    expect(result.current.builtFor).toBe(key);
    expect(result.current.counts?.builtFor).toBe(key);
    expect(result.current.unplacedList).toEqual(list);
    expect(result.current.counts?.unplacedList).toEqual(list);
    expect(result.current.unplaced.unplacedListComplete).toBe(true);
    expect(result.current.unplaced.unplacedIds).toEqual(new Set(["item-10000", "item-10001"]));
    const origins = requireFixture(result.current.origins);
    for (const { origin } of valid.unplacedPreview) {
      expect(origins.get(timelineOriginId(origin))).toEqual(origin);
    }
    for (const { origin } of initialPage.unplacedPreview) {
      expect(origins.has(timelineOriginId(origin))).toBe(false);
    }
  });

  it("carries the first reply's preview and its own count, on the model and on the counts", async () => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 3, totalUnplaced: 8 });
    // The props are made once: the hook keys what it loads on the identity of the first reply.
    const edgesOnlyProps = session.props();
    const edgesOnly = renderHook(() => useEvtxCorrelation(edgesOnlyProps));
    await waitFor(() => expect(edgesOnly.result.current.stage).toBe("edgesOnly"));
    expect(edgesOnly.result.current.counts?.unplacedList.items).toHaveLength(3);
    expect(edgesOnly.result.current.counts?.unplacedList.total).toBe(8);
    // Counts-only: the model-side field is the same page's, so a consumer of either reads one list.
    expect(edgesOnly.result.current.unplacedList?.total).toBe(8);

    const fullProps = session.props({ needItems: true });
    const full = renderHook(() => useEvtxCorrelation(fullProps));
    await waitFor(() => expect(full.result.current.stage).toBe("ready"));
    expect(full.result.current.unplacedList?.items).toHaveLength(3);
    expect(full.result.current.unplacedList?.total).toBe(8);
    expect(full.result.current.counts?.unplacedList.total).toBe(8);
  });

  it.each([
    { status: 1, preview: 0, absolute: false },
    { status: 0, preview: 1, absolute: false },
    { status: 0, preview: 0, absolute: true },
  ])("qualifies dock absence for page zero, status $status and preview $preview", async ({ status, preview, absolute }) => {
    const record = recordFor(1);
    const centerMs = record.timestampEpoch;
    const session = new FakeSession({ itemCount: 1, pairs: [], unplacedCount: preview });
    session.items[0] = eventItem(1, centerMs);
    const loadedCount = 1 + Math.max(status, preview);
    const props = withTotals(session, { page: 0, status }, {
      inputRecords: [record],
      scope: { visibleCount: loadedCount, loadedCount, textLogCount: 0 },
    });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    const counts = result.current.counts;
    expect(counts?.unplacedList.total).toBe(absolute ? 0 : null);
    expect(counts?.unplacedList.items).toHaveLength(preview);
    const model = buildDockModel({
      record, counts, unreadSources: false,
      window: {
        sessionKey: `${session.id}:${session.revision}`, centerMs, halfWidthMs: 75_000,
        startMs: centerMs - 75_000, endMs: centerMs + 75_000, items: session.items,
        windowItems: 1, omittedItems: 0, complete: true, stoppedBy: null, error: null,
        retainedBytes: 1_000, calls: 1,
      },
    });
    if (model.kind !== "ready") throw new Error(`Unexpected dock state: ${model.kind}`);
    expect(model.paired).toBe(true);
    expect(model.empty?.absolute).toBe(absolute);
    if (!absolute) expect(model.empty?.text).toMatch(/^No other visible sources/);
  });

  it("takes the count from the SAME page as the preview, not from the status", async () => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 2 });
    const props = withTotals(session, { page: 40, status: 9 });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("edgesOnly"));
    expect(result.current.unplacedList?.total).toBe(40);
    expect(result.current.counts?.unplacedList.total).toBe(40);
  });

  it.each([false, true])("keeps Not placed available when only the page says zero (details=%s)", async (needItems) => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 0 });
    const props = withTotals(session, { page: 0, status: 1 }, { needItems });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe(needItems ? "ready" : "edgesOnly"));
    expect(result.current.unplacedList?.total).toBeNull();
    expect(result.current.counts?.unplacedList.total).toBeNull();
    expect(result.current.unplaced.unplacedListComplete).toBe(false);
  });

  it("displays the page preview but withholds complete membership when counts disagree", async () => {
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 2 });
    const props = withTotals(session, { page: 2, status: 5 }, { needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.unplacedList?.items).toHaveLength(2);
    expect(result.current.unplacedList?.total).toBe(2);
    expect(result.current.unplaced.unplacedListComplete).toBe(false);
    // The page counts 5 and holds 2: not complete. A status that says 2 must not prove it.
    const cutProps = withTotals(session, { page: 5, status: 2 }, { needItems: true });
    const cut = renderHook(() => useEvtxCorrelation(cutProps));
    await waitFor(() => expect(cut.result.current.stage).toBe("ready"));
    expect(cut.result.current.unplaced.unplacedListComplete).toBe(false);
  });

  it.each([
    ["not a number", Number.NaN],
    ["negative", -1],
    ["fractional", 1.5],
    ["infinite", Number.POSITIVE_INFINITY],
    ["missing", undefined],
    ["a string", "2"],
  ])("reads a page count that is %s as unknown, never 0, and proves nothing complete", async (_why, bad) => {
    // The status counts 2 and the preview holds 2: against the status alone the list would be
    // "complete". The page's own count is what is untrusted, so nothing is proven.
    const session = new FakeSession({ itemCount: 10, pairs: [[1, 2]], unplacedCount: 2 });
    const props = withTotals(session, { page: bad, status: 2 }, { needItems: true });
    const { result } = renderHook(() => useEvtxCorrelation(props));
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    expect(result.current.unplacedList?.total).toBeNull();
    expect(result.current.counts?.unplacedList.total).toBeNull();
    expect(result.current.unplacedList?.items).toHaveLength(2);
    expect(result.current.unplaced.unplacedListComplete).toBe(false);
  });

  it("keeps the list of the model on show while a newer session is built, and the newest in counts (G5)", async () => {
    const one = new FakeSession({ itemCount: 2_500, pairs: [[5, 1_200]], revision: 1, unplacedCount: 2 });
    const two = new FakeSession({
      itemCount: 2_500,
      pairs: [[5, 1_200]],
      revision: 2,
      unplacedCount: 5,
      totalUnplaced: 70,
    });
    const { result, rerender } = renderHook((props: UseEvtxCorrelationOptions) => useEvtxCorrelation(props), {
      initialProps: one.props({ needItems: true }),
    });
    await waitFor(() => expect(result.current.stage).toBe("ready"));
    const shown = result.current.unplacedList;
    expect(shown?.total).toBe(2);

    two.originGate = gate();
    rerender(two.props({ needItems: true }));
    await waitFor(() => expect(result.current.nextScan?.state).toBe("running"));
    expect(result.current.updating).toBe(true);
    // The model on show is revision 1's, so its list is; revision 2's list is in the counts.
    expect(result.current.unplacedList).toBe(shown);
    expect(result.current.counts?.unplacedList.total).toBe(70);
    expect(result.current.counts?.unplacedList.items).toHaveLength(5);

    act(() => two.originGate?.open());
    await waitFor(() => expect(result.current.builtFor).toBe(`${two.id}:2`));
    expect(result.current.unplacedList?.total).toBe(70);
  });
});
