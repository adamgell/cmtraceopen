/**
 * Loading edges and linked items from an analysis session.
 *
 * `FakeSession` answers the two paged queries from in-memory arrays with the same shapes and
 * invariants the decoders in lib/commands.ts enforce (nextOffset, offsets, per-page totals), and
 * records every call, so a test can say what was NOT asked as well as what was.
 */
import { act, renderHook, waitFor } from "@testing-library/react";
import { requireFixture } from "../../test-utils/require-fixture";
import { useEvtxCorrelation } from "./useEvtxCorrelation";
import { describe, expect, it, vi } from "vitest";
import { EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE, InvalidCommandResponseError } from "../../lib/commands";
import type {
  EventLogAnalysisEdgePage,
  EventLogAnalysisSessionStatus,
  EventLogAnalysisTimelineOrigins,
  EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import { buildCorrelationChains } from "./evtx-correlation-chains";
import { recordFor } from "./evtx-correlation-test-fixtures";
import { classifyCoverageGaps, gapsClearCompleteness } from "./evtx-correlation-gaps";
import {
  CORRELATION_EDGE_PAGE_SIZE,
  CorrelationLoadCancelled,
  conflictingOriginIds,
  type OrdinalOwner,
  edgeEndpointIds,
  knownTotal,
  loadAnalysisEdges,
  loadGapSources,
  loadLinkedItems,
  modelEdgeTotal,
  type CorrelationLoadDeps,
} from "./evtx-correlation-load";
import {
  EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT,
  EVENT_LOG_TIMELINE_PAGE_SIZE,
} from "./evtx-timeline-paging";
import { timelineOriginId, type TimelineCorrelationEdge, type TimelineItem } from "./unified-timeline";

const SESSION = "00000000-0000-4000-8000-000000000839";

function itemAt(index: number): TimelineItem {
  return {
    timestampMs: 1_000 * index,
    severity: "info",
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
      eventId: 100,
      recordId: index + 1,
    },
  };
}

function edgeAt(index: number, from = `item-${index * 2}`, to = `item-${index * 2 + 1}`): TimelineCorrelationEdge {
  return {
    id: `edge-${index}`,
    fromId: from,
    toId: to,
    key: { kind: "activityId", value: `k${index}` },
    strength: "exact",
    confidence: "high",
    candidateIds: [],
    evidence: [
      { originId: from, field: "activityId", value: `k${index}` },
      { originId: to, field: "activityId", value: `k${index}` },
    ],
    coverage: { state: "covered" },
  };
}

interface FakeOptions {
  itemCount: number;
  edgeCount: number;
  /** How many edges the first page's preview carries. */
  previewEdges?: number;
  revision?: number;
}

class FakeSession {
  readonly items: TimelineItem[];
  readonly edges: TimelineCorrelationEdge[];
  readonly originCalls: { ids: readonly string[]; offset: number; occurrenceOffset: number }[] = [];
  readonly edgeCalls: { offset: number; limit: number }[] = [];
  /** Reply tampering, by call index (0-based among that query's calls). */
  failOrigins = new Map<number, Error | ((page: EventLogAnalysisTimelineOrigins) => EventLogAnalysisTimelineOrigins)>();
  failEdges = new Map<number, Error | ((page: EventLogAnalysisEdgePage) => EventLogAnalysisEdgePage)>();
  readonly revision: number;
  readonly previewEdges: number;

  constructor(options: FakeOptions) {
    this.items = Array.from({ length: options.itemCount }, (_, i) => itemAt(i));
    this.edges = Array.from({ length: options.edgeCount }, (_, i) => edgeAt(i));
    this.revision = options.revision ?? 1;
    this.previewEdges = options.previewEdges ?? options.edgeCount;
  }

  status(): EventLogAnalysisSessionStatus {
    return {
      sessionId: SESSION,
      revision: this.revision,
      totalItems: this.items.length,
      eventItems: this.items.length,
      logItems: 0,
      totalUnplaced: 0,
      totalEdges: this.edges.length,
      totalCoverageGaps: 0,
      finalized: true,
    };
  }

  page(offset: number, limit: number): EventLogAnalysisTimelinePage {
    const slice = this.items.slice(offset, offset + limit);
    const end = offset + slice.length;
    const { finalized: _finalized, ...status } = this.status();
    return {
      ...status,
      offset,
      nextOffset: end < this.items.length ? end : null,
      serializedBytes: Math.max(1, slice.length * 100),
      items: slice,
      unplacedPreview: [],
      edgesPreview: offset === 0 ? this.edges.slice(0, this.previewEdges) : [],
      coverageGapsPreview: [],
      coverageGapSources: null,
    };
  }

  deps(): CorrelationLoadDeps {
    let indexed: Map<string, TimelineItem> | undefined;
    return {
      queryOriginItems: async (sessionId, revision, ids, offset, occurrenceOffset) => {
        const call = this.originCalls.length;
        this.originCalls.push({ ids, offset, occurrenceOffset });
        const tamper = this.failOrigins.get(call);
        if (tamper instanceof Error) throw tamper;
        expect([sessionId, revision]).toEqual([SESSION, this.revision]);
        const byId = indexed ??= new Map(this.items.map((item) => [timelineOriginId(item.origin), item]));
        const requested = ids.slice(offset);
        const items = requested.flatMap((id) => {
          const item = byId.get(id);
          return item === undefined ? [] : [item];
        });
        const page: EventLogAnalysisTimelineOrigins = {
          sessionId, revision, offset, occurrenceOffset, items,
          nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null,
          notFoundIds: requested.filter((id) => !byId.has(id)),
          serializedBytes: Math.max(1, requested.length * 100),
        };
        return tamper ? tamper(page) : page;
      },
      queryEdgePage: async (sessionId, offset, limit) => {
        const call = this.edgeCalls.length;
        this.edgeCalls.push({ offset, limit });
        const tamper = this.failEdges.get(call);
        if (tamper instanceof Error) throw tamper;
        expect(sessionId).toBe(SESSION);
        const slice = this.edges.slice(offset, offset + limit);
        const end = offset + slice.length;
        const page: EventLogAnalysisEdgePage = {
          sessionId: SESSION,
          revision: this.revision,
          offset,
          nextOffset: end < this.edges.length ? end : null,
          totalEdges: this.edges.length,
          edges: slice,
          serializedBytes: Math.max(1, slice.length * 50),
        };
        return tamper ? tamper(page) : page;
      },
      sleep: this.sleep,
    };
  }

  readonly sleeps: number[] = [];
  readonly sleep = async (ms: number) => {
    this.sleeps.push(ms);
  };
}

const never = () => false;

describe("knownTotal and modelEdgeTotal", () => {
  it("trusts only a non-negative safe integer", () => {
    expect(knownTotal(0)).toBe(0);
    expect(knownTotal(7)).toBe(7);
    for (const bad of [-1, 1.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 2, "3", null, undefined]) {
      expect(knownTotal(bad), String(bad)).toBeNull();
    }
  });

  it("gives the model a non-finite total for an unknown one, never 0", () => {
    expect(modelEdgeTotal(null)).toBeNaN();
    expect(modelEdgeTotal(0)).toBe(0);
    expect(modelEdgeTotal(5)).toBe(5);
  });
});

describe("edgeEndpointIds", () => {
  it("names both endpoints and every candidate of an ambiguous relation, once", () => {
    const ids = edgeEndpointIds([
      edgeAt(0, "a", "b"),
      { ...edgeAt(1, "a", "c"), candidateIds: ["b", "d"] },
      { ...edgeAt(2, "e", "f"), toId: null },
    ]);
    // The third relation has no second endpoint, so only "e" is named.
    expect([...ids].sort()).toEqual(["a", "b", "c", "d", "e"]);
  });
});

describe("loadGapSources", () => {
  const session = new FakeSession({ itemCount: 101, edgeCount: 0, revision: 7 });
  const status = { ...session.status(), totalCoverageGaps: 104 };
  const origins = session.items.map(({ origin }) => ({ source: timelineOriginId(origin) }));
  const first = { sources: origins.slice(0, 100), totalSources: 103 };
  const next = {
    sessionId: SESSION, revision: 7, offset: 100, totalSources: 103,
    sources: [{ source: "timeline-item-projection" }],
  };
  const candidate = requireFixture(origins[100]);
  const last = { ...next, offset: 101, sources: [candidate, { source: "correlation" }] };

  function load(queryGapSources: Required<CorrelationLoadDeps>["queryGapSources"], prefix = first) {
    return loadGapSources(status, prefix, { ...session.deps(), queryGapSources }, never, 0);
  }

  it("does not sleep or query when already cancelled", async () => {
    const sleep = vi.fn(session.sleep);
    const queryGapSources = vi.fn();
    const deps = { ...session.deps(), sleep, queryGapSources };
    await expect(loadGapSources(status, first, deps, () => true, 25))
      .rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(sleep).not.toHaveBeenCalled();
    expect(queryGapSources).not.toHaveBeenCalled();
  });

  it("rejects a complete source list when cancelled during the settle delay", async () => {
    const complete = { ...first, sources: [...first.sources, ...next.sources, ...last.sources] };
    const sleep = vi.fn(session.sleep);
    const queryGapSources = vi.fn();
    const deps = { ...session.deps(), sleep, queryGapSources };
    const isCancelled = () => sleep.mock.calls.length > 0;
    await expect(loadGapSources(status, complete, deps, isCancelled, 25))
      .rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(sleep.mock.calls).toEqual([[25]]);
    expect(queryGapSources).not.toHaveBeenCalled();
  });

  it.each([
    { source: "correlation", global: true },
    { source: "timeline-message-projection", global: false },
  ])("resolves the final candidate and $source after a 100-source prefix", async ({ source, global }) => {
    const prefix = [...first.sources, ...next.sources];
    const partial = classifyCoverageGaps(prefix, first.totalSources);
    expect(partial).toMatchObject({ global: false, previewCut: true });
    expect(gapsClearCompleteness(partial)).toBe(true);

    const finalPage = { ...last, sources: [candidate, { source }] };
    const query = vi.fn().mockResolvedValueOnce(next).mockResolvedValueOnce(finalPage);
    const loaded = await load(query);
    expect(query.mock.calls).toEqual([[SESSION, 7, 100], [SESSION, 7, 101]]);
    expect(loaded).toEqual({ sources: [...prefix, ...finalPage.sources], totalSources: 103 });
    if (!loaded || typeof loaded === "string") throw new Error("Expected complete source evidence");
    const gaps = classifyCoverageGaps(loaded.sources, loaded.totalSources);
    expect(gaps).toEqual({
      global, previewCut: false, originIds: new Set(origins.map((row) => row.source)),
    });
    expect(gapsClearCompleteness(gaps)).toBe(global);
  });

  it.each([
    { problem: "wrong session", change: { sessionId: "00000000-0000-4000-8000-000000000960" } },
    { problem: "wrong revision", change: { revision: 8 } },
    { problem: "wrong offset", change: { offset: 100 } },
    { problem: "changed total", change: { totalSources: 104 } },
    { problem: "repeated prefix source", change: { sources: [candidate, requireFixture(origins[0])] } },
    { problem: "repeated continuation source", change: { sources: [candidate, ...next.sources] } },
  ])("rejects the final page with a $problem", async ({ change }) => {
    const query = vi.fn().mockResolvedValueOnce(next).mockResolvedValueOnce({ ...last, ...change });
    expect(await load(query)).toBe("rejected");
    expect(query).toHaveBeenCalledTimes(2);
  });

  it.each([
    { problem: "duplicate name", change: { sources: [requireFixture(origins[1]), ...first.sources.slice(1)] } },
    { problem: "empty name", change: { sources: [{ source: "" }, ...first.sources.slice(1)] } },
    { problem: "total below the prefix length", change: { totalSources: 99 } },
    { problem: "unknown total", change: { totalSources: Number.NaN } },
    { problem: "fractional total", change: { totalSources: 102.5 } },
  ])("keeps coverage unknown without paging a first prefix with a $problem", async ({ change }) => {
    const query = vi.fn().mockResolvedValueOnce(next).mockResolvedValueOnce(last);
    expect(await load(query, { ...first, ...change })).toBeNull();
    expect(query).not.toHaveBeenCalled();
  });
});

describe("loadAnalysisEdges", () => {
  const edgeByteLimit = 24 * 1024 * 1024;

  it("stops at the edge byte budget even when the preview holds every edge", async () => {
    const session = new FakeSession({ itemCount: 2, edgeCount: 1 });
    session.edges[0] = { ...edgeAt(0), id: "é".repeat(edgeByteLimit / 2) };
    const loaded = await loadAnalysisEdges({
      status: session.status(), initialPage: session.page(0, 1000),
      isCancelled: never, deps: session.deps(),
    });
    expect(loaded.edges.length).toBe(0);
    expect(loaded).toMatchObject({ complete: false, totalEdges: 1, stoppedBy: "budget" });
    expect(loaded.error).toMatch(/budget|limit/i);
    expect(session.edgeCalls).toEqual([]);
  });

  it.each([
    { overBy: 0, total: 5, kept: 5 },
    { overBy: 1, total: 6, kept: 3 },
  ])("counts the UTF-8 preview and prior pages when a page ends $overBy bytes past the edge byte budget", async ({ overBy, total, kept }) => {
    const session = new FakeSession({ itemCount: 12, edgeCount: total, previewEdges: 1 });
    session.edges[0] = { ...edgeAt(0), id: "é" };
    const initialPage = session.page(0, 1000);
    const previewBytes = new TextEncoder().encode(JSON.stringify(initialPage.edgesPreview)).length;
    const pageLimit = 8 * 1024 * 1024;
    for (const call of [0, 1]) {
      session.failEdges.set(call, (page) => ({
        ...page, edges: page.edges.slice(0, 1), nextOffset: page.offset + 1,
        serializedBytes: pageLimit,
      }));
    }
    session.failEdges.set(2, (page) => ({
      ...page, edges: page.edges.slice(0, 2), nextOffset: total === 5 ? null : 5,
      serializedBytes: edgeByteLimit - 2 * pageLimit - previewBytes + overBy,
    }));
    const loaded = await loadAnalysisEdges({
      status: session.status(), initialPage, isCancelled: never, deps: session.deps(),
    });
    expect(session.edgeCalls.map(({ offset }) => offset)).toEqual([1, 2, 3]);
    expect(loaded.edges).toEqual(session.edges.slice(0, kept));
    expect(loaded).toMatchObject({ totalEdges: total, complete: kept === total, stoppedBy: overBy ? "budget" : null });
    expect(loaded.error).toEqual(overBy ? expect.stringMatching(/budget|limit/i) : null);
  });

  it("makes no call when the preview holds every edge the same reply counts", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 4 });
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(session.edgeCalls).toEqual([]);
    expect(loaded).toMatchObject({ totalEdges: 4, complete: true, stoppedBy: null, error: null });
    expect(loaded.edges).toEqual(session.edges);
  });

  it("is complete with no edges when the session holds none, which is a total of 0 it was told", async () => {
    const session = new FakeSession({ itemCount: 3, edgeCount: 0 });
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(loaded).toEqual({ edges: [], totalEdges: 0, complete: true, stoppedBy: null, error: null });
  });

  it("treats a missing session as unknown, with no total and no call", async () => {
    const session = new FakeSession({ itemCount: 3, edgeCount: 5, previewEdges: 2 });
    for (const [status, initialPage] of [
      [null, session.page(0, 1000)],
      [session.status(), null],
      [null, null],
    ] as const) {
      const loaded = await loadAnalysisEdges({
        status,
        initialPage,
        isCancelled: never,
        deps: session.deps(),
      });
      expect(loaded).toEqual({ edges: [], totalEdges: null, complete: false, stoppedBy: null, error: null });
      // The model reads that as an incomplete input, not as a complete empty one.
      const model = buildCorrelationChains({
        items: [],
        timelineEdges: loaded.edges,
        totalTimelineEdges: modelEdgeTotal(loaded.totalEdges),
        findings: [],
      });
      expect(model.edgeInputComplete).toBe(false);
    }
    expect(session.edgeCalls).toEqual([]);
  });

  it("does not use a first page that belongs to another revision", async () => {
    const session = new FakeSession({ itemCount: 3, edgeCount: 2 });
    const loaded = await loadAnalysisEdges({
      status: { ...session.status(), revision: 2 },
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(loaded).toEqual({ edges: [], totalEdges: null, complete: false, stoppedBy: null, error: null });
  });

  it("reads a total that is not a count as unknown and never as complete or as 0", async () => {
    const session = new FakeSession({ itemCount: 3, edgeCount: 2 });
    for (const bad of [Number.NaN, -3, 2.5, Infinity]) {
      const loaded = await loadAnalysisEdges({
        status: session.status(),
        initialPage: { ...session.page(0, 1000), totalEdges: bad },
        isCancelled: never,
        deps: session.deps(),
      });
      expect(loaded.totalEdges, String(bad)).toBeNull();
      expect(loaded.stoppedBy, String(bad)).toBeNull();
      expect(loaded.complete, String(bad)).toBe(false);
      expect(session.edgeCalls).toEqual([]);
      const model = buildCorrelationChains({
        items: [],
        timelineEdges: loaded.edges,
        totalTimelineEdges: modelEdgeTotal(loaded.totalEdges),
        findings: [],
      });
      expect(model.edgeInputComplete, String(bad)).toBe(false);
      expect(model.unloadedEdgeCount, String(bad)).toBe(0);
    }
  });

  it("pages the rest from the end of the preview, in order, until the reply says it is done", async () => {
    const session = new FakeSession({
      itemCount: 10,
      edgeCount: CORRELATION_EDGE_PAGE_SIZE * 2 + 110,
      previewEdges: 100,
    });
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(session.edgeCalls).toEqual([
      { offset: 100, limit: CORRELATION_EDGE_PAGE_SIZE },
      { offset: 1100, limit: CORRELATION_EDGE_PAGE_SIZE },
      { offset: 2100, limit: CORRELATION_EDGE_PAGE_SIZE },
    ]);
    expect(loaded.edges).toEqual(session.edges);
    expect(loaded).toMatchObject({ complete: true, totalEdges: session.edges.length, stoppedBy: null, error: null });
  });

  it("pages from 0 when the preview came back empty but the session counts edges", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 5, previewEdges: 0 });
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(session.edgeCalls).toEqual([{ offset: 0, limit: CORRELATION_EDGE_PAGE_SIZE }]);
    expect(loaded.complete).toBe(true);
  });

  describe("keeps the first timeline reply's edge total throughout paging", () => {
    const load = (session: FakeSession, status = session.status()) =>
      loadAnalysisEdges({
        status,
        initialPage: session.page(0, 1000),
        isCancelled: never,
        deps: session.deps(),
      });

    const expectVerifiedPrefix = async (session: FakeSession, kept: number) => {
      const loaded = await load(session);
      expect(loaded).toMatchObject({ complete: false, totalEdges: 4, error: expect.any(String) });
      expect(loaded.edges).toEqual(session.edges.slice(0, kept));
      const model = buildCorrelationChains({
        items: [],
        timelineEdges: loaded.edges,
        totalTimelineEdges: modelEdgeTotal(loaded.totalEdges),
        findings: [],
      });
      expect(model.edgeInputComplete).toBe(false);
      expect(model.unloadedEdgeCount).toBe(4 - kept);
    };

    it("stays incomplete when a terminal page shrinks the total to its own end offset", async () => {
      const session = new FakeSession({ itemCount: 8, edgeCount: 4, previewEdges: 1 });
      session.failEdges.set(0, (page) => ({
        ...page, edges: page.edges.slice(0, 1), nextOffset: 2,
      }));
      session.failEdges.set(1, (page) => ({
        ...page, edges: page.edges.slice(0, 1), totalEdges: 3, nextOffset: null,
      }));
      await expectVerifiedPrefix(session, 2);
      expect(session.edgeCalls.map(({ offset }) => offset)).toEqual([1, 2]);
    });

    it.each([5, Number.NaN, Infinity, -1, 3.5, Number.MAX_SAFE_INTEGER + 1])(
      "keeps only the preview when the first continuation reports a growing or invalid total of %s",
      async (totalEdges) => {
        const session = new FakeSession({ itemCount: 8, edgeCount: 4, previewEdges: 1 });
        session.failEdges.set(0, (page) => ({
          ...page, edges: page.edges.slice(0, 1), totalEdges, nextOffset: 2,
        }));
        await expectVerifiedPrefix(session, 1);
        expect(session.edgeCalls.map(({ offset }) => offset)).toEqual([1]);
      },
    );

    it("completes when the pages agree even if the session header counts only the preview", async () => {
      const session = new FakeSession({ itemCount: 8, edgeCount: 4, previewEdges: 1 });
      const loaded = await load(session, { ...session.status(), totalEdges: 1 });
      expect(loaded).toEqual({ edges: session.edges, totalEdges: 4, complete: true, stoppedBy: null, error: null });
      expect(session.edgeCalls.map(({ offset }) => offset)).toEqual([1]);
    });
  });

  it("stops on a reply for another revision, keeps what it had, and is not complete", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 50, previewEdges: 10 });
    session.failEdges.set(0, (page) => ({ ...page, revision: 9 }));
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(loaded.edges).toHaveLength(10);
    expect(loaded.complete).toBe(false);
    expect(loaded.error).toBe("The event-log analysis session changed while paging.");
    // The total is the one the preview came with, not 0 and not the stale reply's.
    expect(loaded.totalEdges).toBe(50);
  });

  it("stops on a reply for another offset", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 50, previewEdges: 10 });
    session.failEdges.set(0, (page) => ({ ...page, offset: 0 }));
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(loaded.error).toBe("The event-log analysis returned the wrong page.");
    expect(loaded.edges).toHaveLength(10);
  });

  it("retries a failed page with the unified timeline's backoff and then succeeds", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 50, previewEdges: 10 });
    session.failEdges.set(0, new Error("busy"));
    session.failEdges.set(1, new Error("busy"));
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(session.sleeps).toEqual([100, 200]);
    expect(session.edgeCalls).toHaveLength(3);
    expect(loaded).toMatchObject({ complete: true, stoppedBy: null, error: null });
  });

  it("gives up after the retry limit, returns what it has, and says why", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 50, previewEdges: 10 });
    for (let call = 0; call <= EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT; call += 1) {
      session.failEdges.set(call, new Error("gone"));
    }
    const loaded = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    expect(session.edgeCalls).toHaveLength(EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT + 1);
    expect(loaded.edges).toHaveLength(10);
    expect(loaded).toMatchObject({ complete: false, stoppedBy: "error", error: "gone", totalEdges: 50 });
  });

  it("feeds the model so a short preview reads as paged and bounded, and a full load as complete", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 50, previewEdges: 10 });
    const shortOnly = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: { ...session.deps(), queryEdgePage: async () => Promise.reject(new Error("down")) },
    });
    const short = buildCorrelationChains({
      items: [],
      timelineEdges: shortOnly.edges,
      totalTimelineEdges: modelEdgeTotal(shortOnly.totalEdges),
      findings: [],
    });
    expect(short.edgeInputComplete).toBe(false);
    expect(short.unloadedEdgeCount).toBe(40);

    const full = await loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: never,
      deps: session.deps(),
    });
    const whole = buildCorrelationChains({
      items: [],
      timelineEdges: full.edges,
      totalTimelineEdges: modelEdgeTotal(full.totalEdges),
      findings: [],
    });
    expect(whole.edgeInputComplete).toBe(true);
    expect(whole.unloadedEdgeCount).toBe(0);
  });

  it("throws as cancelled, before any call and between pages", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 3000, previewEdges: 10 });
    await expect(
      loadAnalysisEdges({
        status: session.status(),
        initialPage: session.page(0, 1000),
        isCancelled: () => true,
        deps: session.deps(),
      }),
    ).rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(session.edgeCalls).toEqual([]);

    let cancelled = false;
    const deps = session.deps();
    const result = loadAnalysisEdges({
      status: session.status(),
      initialPage: session.page(0, 1000),
      isCancelled: () => cancelled,
      deps: {
        ...deps,
        queryEdgePage: async (...args) => {
          const page = await deps.queryEdgePage(...args);
          cancelled = true;
          return page;
        },
      },
    });
    await expect(result).rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(session.edgeCalls).toHaveLength(1);
  });
});

describe("a reply that arrives after the load was superseded is never returned", () => {
  it("rejects when edges are cancelled during their last call", async () => {
    const session = new FakeSession({ itemCount: 10, edgeCount: 50, previewEdges: 10 });
    let cancelled = false;
    const deps = session.deps();
    await expect(
      loadAnalysisEdges({
        status: session.status(),
        initialPage: session.page(0, 1000),
        isCancelled: () => cancelled,
        deps: {
          ...deps,
          queryEdgePage: async (...args) => {
            const page = await deps.queryEdgePage(...args);
            cancelled = true;
            return page;
          },
        },
      }),
    ).rejects.toBeInstanceOf(CorrelationLoadCancelled);
  });

  it("rejects when the scan is cancelled during its last call", async () => {
    const session = new FakeSession({ itemCount: 1_500, edgeCount: 0 });
    let cancelled = false;
    const deps = session.deps();
    await expect(
      loadLinkedItems({
        status: session.status(),
        initialPage: session.page(0, EVENT_LOG_TIMELINE_PAGE_SIZE),
        wantedIds: new Set(["item-1"]),
        isCancelled: () => cancelled,
        deps: {
          ...deps,
          queryOriginItems: async (...args) => {
            const page = await deps.queryOriginItems(...args);
            cancelled = true;
            return page;
          },
        },
      }),
    ).rejects.toBeInstanceOf(CorrelationLoadCancelled);
  });
});

it.each([
  ["1970-01-01T00:00:00Z", true, false],
  ["1970-01-01T00:00:00Z", false, true],
  ["2026-02-30T12:00:00Z", true, true],
  ["2026-02-30T12:00:00Z", false, false],
] as const)("checks event text %s without an epoch (placed: %s, disputed: %s)", (timestamp, placed, veto) => {
  const submitted = [{ ...recordFor(1), computer: "HOST", eventId: 100, timestampEpoch: null, timestamp }];
  const item = itemAt(0);
  if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
  item.origin.inputOrdinal = 0;
  const row = { origin: item.origin, message: item.message, reason: "missingTimestamp" as const };
  const disputed = new Set<number>();
  const result = conflictingOriginIds(placed ? [item] : [], placed ? [] : [row], [], undefined, disputed, undefined, submitted);
  expect(disputed.has(0)).toBe(veto);
  expect(result.disputedIds.has(item.origin.stableId)).toBe(veto);
  expect(result.disputedRows.has(row)).toBe(!placed && veto);
});

it.each([[0, 41], [41, 0]])("remembers placed PID %i across a missing PID before %i", (first, last) => {
  const owners = new Map<number, OrdinalOwner>();
  const disputed = new Set<number>();
  const submitted = [{ ...recordFor(1), computer: "HOST", eventId: 100, timestampEpoch: 0 }];
  for (const processId of [first, null, last]) {
    const item = itemAt(0);
    if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
    item.origin.inputOrdinal = 0;
    item.origin.processId = processId;
    const result = conflictingOriginIds([item], [], [], undefined, disputed, owners, submitted);
    expect(result.disputedIds).toEqual(new Set(processId === last ? ["item-0"] : []));
    expect(disputed).toEqual(new Set(processId === last ? [0] : []));
  }
});

it.each([
  { submittedPid: null, reads: [[0, false], [null, false], [41, true]] },
  { submittedPid: 41, reads: [[0, true], [null, true]] },
  { submittedPid: 0, reads: [[0, false], [null, false], [0, false]] },
] as const)("retains untimed PID evidence across reads with submitted PID $submittedPid", ({ submittedPid, reads }) => {
  const owners = new Map<number, OrdinalOwner>();
  const disputed = new Set<number>();
  const submitted = [{ ...recordFor(1), computer: "HOST", eventId: 100, timestampEpoch: null, processId: submittedPid }];
  const { origin, message } = itemAt(0);
  if (origin.kind !== "event") throw new Error("Expected an event fixture");
  for (const [processId, veto] of reads) {
    const row = { origin: { ...origin, inputOrdinal: 0, processId }, message, reason: "missingTimestamp" as const };
    const result = conflictingOriginIds([], [row], [], undefined, disputed, owners, submitted);
    expect.soft(result.disputedIds).toEqual(new Set(veto ? ["item-0"] : []));
    expect.soft(disputed).toEqual(new Set(veto ? [0] : []));
    expect.soft(result.disputedRows.has(row)).toBe(veto);
  }
});

describe("timed logInput claims", () => {
  const file = "IntuneManagementExtension.log";
  const record = {
    ...recordFor(1), originKind: "log" as const, sourceLabel: file, channel: file, timestampEpoch: 0,
  };
  const origin = {
    kind: "log" as const, file, source: file, line: 1, recordId: 1,
    component: record.provider, machine: record.computer, bundle: null,
  };
  const timed = {
    ...itemAt(0), origin, message: record.message, logInput: { kind: "record" as const, ordinal: 0 },
  };

  it("retains a repeated timed archive ID for retry while allowing a single row to replay", () => {
    const submitted = [recordFor(2), record, { ...record, id: 3 }];
    const owners = new Map<number, OrdinalOwner>();
    const disputed = new Set<number>();
    const read = (...rows: TimelineItem[]) =>
      conflictingOriginIds(rows, [], [], undefined, disputed, owners, submitted);
    const first = { ...timed, logInput: { ...timed.logInput, ordinal: 1 } };
    const twin = { ...timed, logInput: { ...timed.logInput, ordinal: 2 } };
    read(first);
    const replay = read({ ...first });
    expect(replay.duplicateOriginIds.size).toBe(0);
    expect(replay.disputedIds.size).toBe(0);
    expect(disputed.size).toBe(0);

    const both = read(first, twin);
    const id = timelineOriginId(origin);
    expect(both.duplicateOriginIds).toEqual(new Set([id]));
    expect(both.disputedIds).toEqual(new Set([id]));
  });

  it.each([[0, false], [1, true]] as const)(
    "checks timestamp %i against a timed archive record at epoch zero", (timestampMs, mismatch) => {
      const disputed = new Set<number>();
      conflictingOriginIds([{ ...timed, timestampMs }], [], [], undefined, disputed, new Map(), [record]);
      expect(disputed.has(0)).toBe(mismatch);
    },
  );

  it.each(["record", "entry"] as const)(
    "replays a timed %s and checks a later unplaced archive claim at the same position", (kind) => {
      const owners = new Map<number, OrdinalOwner>();
      const disputed = new Set<number>();
      const row = { ...timed, logInput: { kind, ordinal: 0 } };
      conflictingOriginIds([], [], [row], undefined, disputed, owners);
      conflictingOriginIds([], [], [{ ...row }], undefined, disputed, owners);
      expect(disputed.size).toBe(0);

      const untimed = { origin, message: timed.message, logInput: timed.logInput, reason: "missingTimestamp" as const };
      const later = conflictingOriginIds([], [untimed], [], undefined, disputed, owners);
      expect(disputed.has(0)).toBe(kind === "record");
      expect(later.disputedRows.has(untimed)).toBe(kind === "record");
    },
  );

  function lookup(logInput: { kind: "record" | "entry"; ordinal: number }, byteBudget = 100) {
    const session = new FakeSession({ itemCount: 2, edgeCount: 0 });
    const counts = { eventItems: 1, logItems: 1 };
    session.items[0] = timed;
    const initialPage = { ...session.page(0, 1), ...counts };
    const reply = { ...timed, logInput };
    session.items[0] = reply;
    return loadLinkedItems({
      status: { ...session.status(), ...counts }, initialPage, byteBudget,
      wantedIds: new Set([timelineOriginId(origin)]), isCancelled: never, deps: session.deps(),
    });
  }

  it.each([["record", 0, true], ["record", 1, false], ["entry", 0, false]] as const)(
    "checks lookup logInput %s %i against the same preview origin", async (kind, ordinal, matches) => {
      const loaded = await lookup({ kind, ordinal });
      expect(loaded).toMatchObject(matches
        ? { complete: true, stoppedBy: null, items: [timed], pendingIds: [] }
        : { complete: false, stoppedBy: "error", items: [], pendingIds: [timelineOriginId(origin)] });
    },
  );

  it("vetoes an earlier archive position without learning owners or PIDs from a rejected lookup page", async () => {
    const session = new FakeSession({ itemCount: 3, edgeCount: 0 });
    const counts = { logItems: 2, eventItems: 1 };
    const second = {
      ...timed, origin: { ...origin, line: 2, recordId: 2 }, logInput: { ...timed.logInput, ordinal: 1 },
    };
    const event = itemAt(2);
    if (event.origin.kind !== "event") throw new Error("Expected an event fixture");
    event.origin.inputOrdinal = 2;
    event.origin.processId = 41;
    session.items[0] = timed;
    session.items[1] = second;
    session.items[2] = event;
    const initialPage = { ...session.page(0, 2), ...counts };
    const wanted = session.items.map(({ origin }) => timelineOriginId(origin));
    session.failOrigins.set(0, (page) => ({ ...page, items: [timed], nextOffset: 1, omittedBy: "bytes" }));
    session.items[1] = { ...second, logInput: timed.logInput };
    const onOriginPage = vi.fn();
    const loaded = await loadLinkedItems({
      status: { ...session.status(), ...counts }, initialPage, wantedIds: new Set(wanted),
      deps: session.deps(), isCancelled: never, onOriginPage,
    });
    expect(loaded).toMatchObject({ stoppedBy: "error", checkedIds: 1, items: [timed], pendingIds: wanted.slice(1) });
    expect(onOriginPage).toHaveBeenCalledExactlyOnceWith([timed]);
    const submitted = [
      record, { ...record, id: 2, eventRecordId: 2, eventRecordIdText: "2" },
      { ...recordFor(3), computer: "HOST", eventId: 100, timestampEpoch: event.timestampMs },
    ];
    const disputed = new Set<number>();
    const owners = new Map<number, OrdinalOwner>();
    const result = conflictingOriginIds(
      loaded.items, [], initialPage.items, loaded.pendingOrdinals, disputed, owners, submitted,
    );
    expect(disputed.has(0)).toBe(true);
    expect(result.disputedIds.has(timelineOriginId(origin))).toBe(true);
    expect([...loaded.pendingOrdinals.values()].every((owner) => owner === null)).toBe(true);
    expect(owners.has(2)).toBe(false);
    expect(result.observedProcessIds.size).toBe(0);
  });

  it.each(["event", "log"] as const)("vetoes a %s position past the submitted records", (kind) => {
    const event = itemAt(0);
    if (event.origin.kind !== "event") throw new Error("Expected an event fixture");
    event.origin.inputOrdinal = 1;
    const row = kind === "event" ? event : { ...timed, logInput: { ...timed.logInput, ordinal: 1 } };
    const disputed = new Set<number>();
    const owners = new Map<number, OrdinalOwner>();
    const result = conflictingOriginIds([row], [], [], undefined, disputed, owners, [record]);
    expect(disputed).toEqual(new Set([1]));
    expect(result.disputedIds.has(timelineOriginId(row.origin))).toBe(true);
    expect(owners.has(1)).toBe(false);
  });

  it.each([1, 2])("retains timed archive disputes after %i partial lookup pages", async (pages) => {
    const session = new FakeSession({ itemCount: 4, edgeCount: 0 });
    const id = timelineOriginId(origin);
    const rows = [1, 2, 3].map((ordinal) => ({ ...timed, logInput: { ...timed.logInput, ordinal } }));
    session.items.splice(1, 3, ...rows);
    const counts = { eventItems: 1, logItems: 3 };
    const initialPage = { ...session.page(0, 1), ...counts };
    const submitted = [
      { ...recordFor(1), computer: "HOST", eventId: 100, timestampEpoch: 0 },
      ...[2, 3, 4].map((id) => ({ ...record, id })),
    ];
    const disputed = new Set<number>();
    const owners = new Map<number, OrdinalOwner>();
    for (let call = 0; call < pages; call++) {
      session.failOrigins.set(call, (page) => ({
        ...page, items: [requireFixture(rows[call])], nextOffset: 0, nextOccurrenceOffset: call + 1, omittedBy: "bytes",
      }));
    }
    session.failOrigins.set(pages, new InvalidCommandResponseError("invalid continuation"));
    const loaded = await loadLinkedItems({
      status: { ...session.status(), ...counts }, initialPage, wantedIds: new Set([id]),
      deps: session.deps(), isCancelled: never,
      onOriginPage: (items) => { conflictingOriginIds(items, [], [], undefined, disputed, owners, submitted); },
    });
    expect(session.originCalls.map((call) => call.occurrenceOffset)).toEqual(pages === 2 ? [0, 1, 2] : [0, 1]);
    expect(loaded).toMatchObject({ complete: false, stoppedBy: "error", items: [], pendingIds: [id] });
    expect(new Set(loaded.pendingOrdinals.keys())).toEqual(new Set(pages === 2 ? [1, 2] : [1]));
    const result = conflictingOriginIds(
      loaded.items, [], initialPage.items, loaded.pendingOrdinals, disputed, owners, submitted,
    );
    expect(result.disputedIds).toEqual(new Set(pages === 2 ? [id] : []));
  });

  it.each([1, 2])("checks the pending timed archive owner on retry at position %i", async (ordinal) => {
    const session = new FakeSession({ itemCount: 3, edgeCount: 1 });
    const id = timelineOriginId(origin);
    const event = requireFixture(session.items[0]);
    event.origin.machine = record.computer;
    const first = { ...timed, logInput: { ...timed.logInput, ordinal: 1 } };
    const twin = { ...timed, logInput: { ...timed.logInput, ordinal: 2 } };
    session.items.splice(1, 2, first, twin);
    session.edges[0] = edgeAt(0, timelineOriginId(event.origin), id);
    const counts = { eventItems: 1, logItems: 2 };
    session.failOrigins.set(0, (page) => ({
      ...page, items: [event, first], nextOffset: 1, nextOccurrenceOffset: 1, omittedBy: "bytes",
    }));
    session.failOrigins.set(1, new InvalidCommandResponseError("invalid continuation"));
    session.failOrigins.set(2, (page) => ({ ...page, items: [event, ordinal === 1 ? first : twin] }));
    const options = {
      status: { ...session.status(), ...counts }, initialPage: { ...session.page(0, 1), ...counts },
      inputRecords: [{ ...recordFor(1), eventId: 100, timestampEpoch: 0 }, { ...record, id: 2 }, { ...record, id: 3 }],
      scope: { visibleCount: 1, loadedCount: 1, visibleTextCount: 2, textLogCount: 0 },
      pending: false, needItems: true, deps: session.deps(),
    };
    const { result, unmount } = renderHook(() => useEvtxCorrelation(options));
    try {
      await waitFor(() => expect(result.current.scan.error).toBe("invalid continuation"));
      expect(result.current.itemsById.has(id)).toBe(false);
      act(() => result.current.retry());
      await waitFor(() => expect(result.current.scan.state).toBe("complete"));
      expect(session.originCalls.map((call) => call.occurrenceOffset)).toEqual([0, 1, 0]);
      expect(result.current.itemsById.get(id)?.logInput).toEqual({ kind: "record", ordinal });
      expect(result.current.duplicateOriginIds?.has(id)).toBe(ordinal === 2);
    } finally {
      unmount();
    }
  });

  it("keeps a pending timed archive claim when a validated lookup exceeds the byte budget", async () => {
    const loaded = await lookup({ ...timed.logInput }, 99);
    expect(loaded).toMatchObject({ stoppedBy: "budget", items: [], pendingIds: [timelineOriginId(origin)] });
    const disputed = new Set<number>();
    conflictingOriginIds([timed], [], [], loaded.pendingOrdinals, disputed);
    expect(disputed.size).toBe(0);
    const event = itemAt(1);
    if (event.origin.kind !== "event") throw new Error("Expected an event fixture");
    event.origin.inputOrdinal = 0;
    const result = conflictingOriginIds([event], [], [], loaded.pendingOrdinals);
    expect(result.disputedIds.has(event.origin.stableId)).toBe(true);
  });

  it("vetoes an event sharing a submitted position with a timed archive log", () => {
    const event = itemAt(0);
    if (event.origin.kind !== "event") throw new Error("Expected an event fixture");
    event.origin.inputOrdinal = 0;
    const result = conflictingOriginIds([event, timed]);
    expect(result.disputedIds.has(event.origin.stableId)).toBe(true);
  });
});

describe("loadLinkedItems", () => {
  it("looks up distant endpoints at the same revision and reports missing IDs", async () => {
    const session = new FakeSession({ itemCount: 100_001, edgeCount: 0, revision: 7 });
    const queryOriginItems = vi.fn().mockResolvedValue({
      sessionId: SESSION, revision: 7, offset: 0, occurrenceOffset: 0,
      nextOffset: null, nextOccurrenceOffset: 0, omittedBy: null,
      items: [session.items[100_000]], notFoundIds: ["absent"], serializedBytes: 500,
    });
    const loaded = await loadLinkedItems({
      status: session.status(),
      initialPage: session.page(0, EVENT_LOG_TIMELINE_PAGE_SIZE),
      wantedIds: new Set(["item-100000", "absent"]),
      isCancelled: never,
      deps: { ...session.deps(), queryOriginItems },
    });
    expect(queryOriginItems).toHaveBeenCalledExactlyOnceWith(SESSION, 7, ["item-100000", "absent"], 0, 0);
    expect(session.originCalls).toEqual([]);
    expect(loaded).toMatchObject({ complete: true, items: [session.items[100_000]], notFoundIds: ["absent"] });
  });

  const fromSession = (session: FakeSession, wanted: string[], input: Partial<Parameters<typeof loadLinkedItems>[0]> = {}) =>
    loadLinkedItems({
      status: session.status(),
      initialPage: session.page(0, EVENT_LOG_TIMELINE_PAGE_SIZE),
      wantedIds: new Set(wanted),
      isCancelled: never,
      deps: session.deps(),
      ...input,
    });

  it("reports 200,000 misses in request order from an empty exhaustive page without IPC", async () => {
    const session = new FakeSession({ itemCount: 0, edgeCount: 0 });
    const wanted = Array.from({ length: 200_000 }, (_, i) => `absent-${i}`);
    const { items, notFoundIds, pendingIds, ...result } = await fromSession(session, wanted);
    expect(session.originCalls.length).toBe(0);
    expect(session.edgeCalls.length).toBe(0);
    expect(result).toMatchObject({
      complete: true, stoppedBy: null, error: null, checkedIds: wanted.length, totalIds: wanted.length,
    });
    expect(result.retainedBytes).toBeLessThanOrEqual(24 * 1024 * 1024);
    expect(items.length).toBe(0);
    expect(pendingIds.length).toBe(0);
    expect(notFoundIds.length).toBe(wanted.length);
    expect(wanted.findIndex((id, i) => notFoundIds[i] !== id)).toBe(-1);
  });

  it("uses an exhaustive first page and reports missing IDs without another call", async () => {
    const session = new FakeSession({ itemCount: 50, edgeCount: 0 });
    const loaded = await fromSession(session, ["item-3", "absent", "item-7"]);
    expect(session.originCalls).toEqual([]);
    expect(loaded).toMatchObject({
      items: [session.items[3], session.items[7]],
      notFoundIds: ["absent"], pendingIds: [], complete: true, checkedIds: 3,
    });
  });

  it.each([2_000, 25_000, 50_000])("resolves 25,000 compact edges with %i distinct endpoints at the batch floor", async (distinct) => {
    const session = new FakeSession({ itemCount: 100_000, edgeCount: 0, previewEdges: 0 });
    const half = distinct / 2;
    const id = (n: number) => n === distinct - 1 ? "absent" : `item-${2 * n}`;
    for (let i = 0; i < 25_000; i++) {
      const left = i % half;
      const right = half + (left + Math.floor(i / half)) % half;
      session.edges.push(edgeAt(i, id(left), id(right)));
    }
    const deps = session.deps();
    const input = {
      status: session.status(), initialPage: session.page(0, EVENT_LOG_TIMELINE_PAGE_SIZE),
      isCancelled: never, deps,
    };
    const edges = await loadAnalysisEdges(input);
    expect(edges.complete).toBe(true);
    expect(session.edgeCalls).toHaveLength(Math.ceil(25_000 / CORRELATION_EDGE_PAGE_SIZE));
    const wantedIds = edgeEndpointIds(edges.edges);
    expect(wantedIds.size).toBe(distinct);
    const loaded = await loadLinkedItems({
      ...input, wantedIds,
      deps: { ...deps, queryOriginItems: async (...args) => {
        const page = await deps.queryOriginItems(...args);
        page.serializedBytes = new TextEncoder().encode(JSON.stringify(page)).length;
        return page;
      } },
    });
    expect(EVENT_LOG_TIMELINE_PAGE_SIZE).toBe(1_000);
    expect(CORRELATION_EDGE_PAGE_SIZE).toBe(1_000);
    expect(session.originCalls.length).toBe(Math.ceil(distinct / 10_000));
    expect(session.originCalls.every(({ ids }) => ids.length <= 10_000)).toBe(true);
    expect(loaded.items).toHaveLength(distinct - 1);
    expect(loaded).toMatchObject({
      checkedIds: distinct, totalIds: distinct, notFoundIds: ["absent"], pendingIds: [],
      complete: true, stoppedBy: null, error: null,
    });
    expect(loaded.retainedBytes).toBeLessThanOrEqual(24 * 1024 * 1024);
  });

  it("batches distinct origin IDs and reports progress against the requested total", async () => {
    const session = new FakeSession({ itemCount: 10_001, edgeCount: 0 });
    const wanted = session.items.map(({ origin }) => timelineOriginId(origin));
    const onProgress = vi.fn();
    const loaded = await fromSession(session, wanted, { onProgress });
    expect(session.originCalls.map(({ ids }) => ids.length)).toEqual([10_000, 1]);
    expect(loaded.items).toEqual(session.items);
    expect(loaded.complete).toBe(true);
    expect(onProgress.mock.calls.map(([p]) => p.checkedIds)).toEqual([10_000, 10_001]);
    expect(onProgress).toHaveBeenLastCalledWith({ checkedIds: 10_001, totalIds: 10_001, retainedItems: 10_001 });
  });

  it("splits escaped origin IDs before either continuation cursor can exceed 8 MiB", async () => {
    const session = new FakeSession({ itemCount: 1_001, edgeCount: 0, revision: Number.MAX_SAFE_INTEGER });
    const limit = 8 * 1024 * 1024;
    const bytes = (originIds: readonly string[]) => new TextEncoder().encode(JSON.stringify({
      sessionId: SESSION, revision: session.revision, originIds, offset: 0xffff_ffff, occurrenceOffset: 0xffff_ffff,
    })).length;
    // Each ID is 4 KiB in UTF-8. Each control character takes six JSON bytes.
    const control = String.fromCharCode(1);
    const wanted = Array.from({ length: 341 }, (_, i) => String(i).padStart(4_094, control) + "é");
    const fill = limit + 1 - bytes([...wanted, ""]);
    wanted.push(control.repeat(Math.floor(fill / 6)) + "x".repeat(fill % 6));
    expect(bytes(wanted)).toBe(limit + 1);
    const loaded = await fromSession(session, wanted);
    expect(session.originCalls.map(({ ids }) => ids.length)).toEqual([341, 1]);
    expect(session.originCalls.every(({ ids }) => bytes(ids) <= limit)).toBe(true);
    expect(loaded.complete).toBe(true);
    expect(loaded.checkedIds).toBe(wanted.length);
    expect(loaded.pendingIds).toEqual([]);
    expect(loaded.notFoundIds.length).toBe(wanted.length);
    expect(wanted.findIndex((id, i) => loaded.notFoundIds[i] !== id)).toBe(-1);
  });

  it.each(["rows", "bytes"] as const)("resumes duplicate occurrences across the %s cap", async (omittedBy) => {
    const session = new FakeSession({ itemCount: 2_500, edgeCount: 0 });
    const wanted = ["absent", "item-1", "item-2"];
    const original = requireFixture(session.items[1]);
    const duplicate = { ...original, timestampMs: original.timestampMs + 1 };
    const last = { ...original, timestampMs: original.timestampMs + 2 };
    session.failOrigins.set(0, (page) => ({
      ...page, items: [original], nextOffset: 1, nextOccurrenceOffset: 1, omittedBy,
    }));
    session.failOrigins.set(1, (page) => ({
      ...page, items: [duplicate], nextOffset: 1, nextOccurrenceOffset: 2, omittedBy,
    }));
    session.failOrigins.set(2, (page) => ({ ...page, items: [last, requireFixture(session.items[2])] }));
    const onProgress = vi.fn();
    const loaded = await fromSession(session, wanted, { onProgress });
    expect(session.originCalls).toEqual([
      { ids: wanted, offset: 0, occurrenceOffset: 0 },
      { ids: wanted, offset: 1, occurrenceOffset: 1 },
      { ids: wanted, offset: 1, occurrenceOffset: 2 },
    ]);
    expect(onProgress.mock.calls.map(([p]) => [p.checkedIds, p.retainedItems]))
      .toEqual([[1, 0], [1, 0], [3, 4]]);
    expect(loaded).toMatchObject({
      items: [original, duplicate, last, session.items[2]], notFoundIds: ["absent"],
      pendingIds: [], complete: true,
    });
  });

  describe("origin multiplicity", () => {
    function duplicateSession(index: number) {
      const session = new FakeSession({ itemCount: 2_500, edgeCount: 0 });
      const first = requireFixture(session.items[index]);
      const second = { ...first, timestampMs: first.timestampMs + 1 };
      session.items[index + 1] = second;
      return { session, first, second, id: timelineOriginId(first.origin) };
    }

    it.each([
      { name: "reversed hits", wanted: ["item-3", "item-4"], rows: [4, 3], missing: [] },
      { name: "split occurrences", wanted: ["item-1", "item-3"], rows: [1, 3, 2], missing: [] },
      { name: "reversed misses", wanted: ["absent-a", "item-3", "absent-b"], rows: [3], missing: ["absent-b", "absent-a"] },
    ])("discards an injected lookup with $name", async ({ wanted, rows, missing }) => {
      const { session } = duplicateSession(1);
      session.failOrigins.set(0, (page) => ({
        ...page, items: rows.map((i) => requireFixture(session.items[i])), notFoundIds: missing,
      }));
      const loaded = await fromSession(session, wanted);
      expect(loaded).toMatchObject({
        complete: false, stoppedBy: "error", checkedIds: 0, pendingIds: wanted, items: [], notFoundIds: [],
      });
      expect(session.originCalls).toHaveLength(1);
    });

    it.each([{ provider: "AnotherProvider" }, { inputOrdinal: 2 }, { processId: 42 }, { processId: 0 }])(
      "rejects a same-count preview substitution with %j before retaining any result", async (change) => {
        const session = new FakeSession({ itemCount: 2_500, edgeCount: 0 });
        const item = requireFixture(session.items[1]);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        const origin = { ...item.origin, inputOrdinal: 1, processId: 41 };
        session.items[1] = { ...item, origin };
        session.failOrigins.set(0, (page) => ({
          ...page, items: [{ ...item, origin: { ...origin, ...change } }],
        }));
        const wanted = [origin.stableId, "absent"];
        const onProgress = vi.fn();
        const loaded = await fromSession(session, wanted, { onProgress });
        expect(loaded).toMatchObject({
          complete: false, stoppedBy: "error", checkedIds: 0, pendingIds: wanted,
          items: [], notFoundIds: [], retainedBytes: 0,
        });
        expect(onProgress).not.toHaveBeenCalled();
        expect(session.originCalls).toHaveLength(1);
      },
    );

    it.each([
      [41, 41], [0, 0], [null, 41], [41, null], [null, null],
    ] as const)("accepts preview PID %s and preserves lookup PID %s", async (preview, lookup) => {
      const session = new FakeSession({ itemCount: 2, edgeCount: 0 });
      const item = requireFixture(session.items[0]);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      const origin = { ...item.origin, inputOrdinal: 0, processId: preview };
      session.items[0] = { ...item, origin };
      const initialPage = session.page(0, 1);
      session.items[0] = { ...item, origin: { ...origin, processId: lookup } };
      const loaded = await fromSession(session, [origin.stableId], { initialPage });
      expect(session.originCalls).toHaveLength(1);
      expect(loaded).toMatchObject({
        complete: true, checkedIds: 1, pendingIds: [],
        items: [{ origin: { inputOrdinal: 0, processId: lookup } }],
      });
    });

    function splitPreviewPair(secondOrdinal: number) {
      const { session, first, id } = duplicateSession(1);
      if (first.origin.kind !== "event") throw new Error("Expected an event fixture");
      const prior = requireFixture(session.items[0]);
      const left = { ...first, origin: { ...first.origin, inputOrdinal: 1 } };
      const right = { ...first, origin: { ...first.origin, inputOrdinal: secondOrdinal } };
      session.items[1] = left;
      session.items[2] = right;
      const wanted = [timelineOriginId(prior.origin), id];
      session.failOrigins.set(0, (page) => ({
        ...page, items: [prior, left], nextOffset: 1, nextOccurrenceOffset: 1, omittedBy: "bytes",
      }));
      return { session, wanted, id, left, right };
    }

    it.each(["budget", "error"] as const)("withholds an unfinished duplicate group on %s", async (stoppedBy) => {
      const { session, wanted, id } = splitPreviewPair(2);
      wanted.push("item-3");
      const attempts = stoppedBy === "error" ? EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT + 1 : 1;
      if (stoppedBy === "error") {
        for (let call = 1; call <= attempts; call++) session.failOrigins.set(call, new Error("down"));
      }
      const onProgress = vi.fn();
      // FakeSession charges 300 bytes for the first page and 200 for the continuation.
      const loaded = await fromSession(session, wanted, {
        initialPage: session.page(0, 1), byteBudget: 499, onProgress,
      });
      expect(session.originCalls.slice(1)).toEqual(
        Array.from({ length: attempts }, () => ({ ids: wanted, offset: 1, occurrenceOffset: 1 })),
      );
      expect(loaded).toMatchObject({
        complete: false, stoppedBy, error: stoppedBy === "error" ? "down" : null,
        items: [session.items[0]], notFoundIds: [], checkedIds: 1, totalIds: 3,
        pendingIds: [id, "item-3"], retainedBytes: 300,
      });
      expect(onProgress).toHaveBeenCalledExactlyOnceWith({ checkedIds: 1, totalIds: 3, retainedItems: 1 });
    });

    it("does not expose a duplicate group as a unique record when a continuation replays the first ordinal", async () => {
      const { session, wanted, id, left } = splitPreviewPair(2);
      session.failOrigins.set(1, (page) => ({ ...page, items: [left] }));
      const loaded = await fromSession(session, wanted);
      expect(loaded).toMatchObject({
        complete: false, stoppedBy: "error", checkedIds: 1, pendingIds: [id], notFoundIds: [],
      });
      expect(loaded.items.map(({ origin }) => timelineOriginId(origin))).toEqual([wanted[0]]);
      expect(session.originCalls).toHaveLength(2);
    });

    it.each([1, 2])("keeps both preview occurrences across pages with second ordinal %i despite message projection", async (ordinal) => {
      const { session, wanted, id, right } = splitPreviewPair(ordinal);
      session.failOrigins.set(1, (page) => ({
        ...page, items: [{ ...right, message: right.message.slice(0, 3), messageProjected: true }],
      }));
      const loaded = await fromSession(session, wanted);
      expect(loaded).toMatchObject({ complete: true, checkedIds: 2, pendingIds: [], stoppedBy: null });
      expect(loaded.items.map(({ origin }) => timelineOriginId(origin))).toEqual([wanted[0], id, id]);
      expect(loaded.items.slice(1).map(({ origin }) => origin.kind === "event" && origin.inputOrdinal))
        .toEqual([1, ordinal]);
    });

    it("accepts grouped occurrences and explicit misses in request order", async () => {
      const { session, first, second, id } = duplicateSession(1);
      const items = [first, second, requireFixture(session.items[3])];
      session.failOrigins.set(0, (page) => ({ ...page, items }));
      const loaded = await fromSession(session, ["absent-a", id, "item-3", "absent-b"]);
      expect(loaded).toMatchObject({
        complete: true, checkedIds: 4, pendingIds: [], items, notFoundIds: ["absent-a", "absent-b"],
      });
    });

    it("keeps an earlier batch but leaves an ID pending when lookup returns fewer occurrences than the preview", async () => {
      const { session, first, id } = duplicateSession(1);
      const previous = Array.from({ length: EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE }, (_, i) => itemAt(session.items.length + i));
      session.items.push(...previous);
      const wanted = previous.map(({ origin }) => timelineOriginId(origin));
      session.failOrigins.set(1, (page) => ({ ...page, items: [first] }));
      const onProgress = vi.fn();
      const loaded = await fromSession(session, [...wanted, id], { onProgress });
      expect(loaded).toMatchObject({
        complete: false, stoppedBy: "error", error: expect.any(String),
        checkedIds: previous.length, pendingIds: [id], notFoundIds: [],
      });
      expect(loaded.items).toEqual(previous);
      expect(onProgress.mock.calls.map(([p]) => p.checkedIds)).toEqual([previous.length]);
      expect(session.originCalls).toHaveLength(2);
    });

    it("accepts both preview occurrences across lookup pages only after the second arrives", async () => {
      const { session, first, second, id } = duplicateSession(1);
      session.failOrigins.set(0, (page) => ({
        ...page, items: [first], nextOffset: 0, nextOccurrenceOffset: 1, omittedBy: "bytes",
      }));
      session.failOrigins.set(1, (page) => ({ ...page, items: [second] }));
      const onProgress = vi.fn();
      const loaded = await fromSession(session, [id], { onProgress });
      expect(loaded).toMatchObject({
        complete: true, stoppedBy: null, error: null, checkedIds: 1,
        items: [first, second], pendingIds: [], notFoundIds: [],
      });
      expect(onProgress.mock.calls.map(([p]) => p.checkedIds)).toEqual([0, 1]);
    });

    it("rejects a continuation claiming an ID previously returned outside the preview is missing", async () => {
      const { session, first, id } = duplicateSession(EVENT_LOG_TIMELINE_PAGE_SIZE + 1);
      session.failOrigins.set(0, (page) => ({
        ...page, items: [first], nextOffset: 0, nextOccurrenceOffset: 1, omittedBy: "rows",
      }));
      session.failOrigins.set(1, (page) => ({ ...page, items: [], notFoundIds: [id] }));
      const onProgress = vi.fn();
      const loaded = await fromSession(session, [id], { onProgress });
      expect(loaded).toMatchObject({
        complete: false, stoppedBy: "error", error: expect.any(String),
        checkedIds: 0, pendingIds: [id], notFoundIds: [],
      });
      expect(onProgress.mock.calls.map(([p]) => p.checkedIds)).toEqual([0]);
      expect(session.originCalls).toHaveLength(2);
    });
  });

  it("does not retry a malformed origin reply", async () => {
    const session = new FakeSession({ itemCount: 2_500, edgeCount: 0 });
    const message = "Invalid event-log analysis response: originPage continuation";
    session.failOrigins.set(0, new InvalidCommandResponseError(message));
    const loaded = await fromSession(session, ["item-5", "absent"]);
    expect.soft(session.originCalls).toHaveLength(1);
    expect.soft(session.sleeps).toEqual([]);
    expect(loaded).toMatchObject({
      complete: false, stoppedBy: "error", error: message, checkedIds: 0,
      items: [], notFoundIds: [], pendingIds: ["item-5", "absent"],
    });
  });

  it("retries failed lookups and leaves unqueried IDs pending", async () => {
    const session = new FakeSession({ itemCount: 2_500, edgeCount: 0 });
    const attempts = EVENT_LOG_TIMELINE_AUTOMATIC_RETRY_LIMIT + 1;
    for (let index = 0; index < attempts; index += 1) {
      session.failOrigins.set(index, new Error("down"));
    }
    const loaded = await fromSession(session, ["item-5", "absent"]);
    expect(session.originCalls).toHaveLength(attempts);
    expect(loaded).toMatchObject({
      items: [], notFoundIds: [], pendingIds: ["item-5", "absent"], complete: false,
      stoppedBy: "error", error: "down",
    });
  });

  it.each([1, 3])("stops after retaining %i full origin replies at the client byte budget", async (pages) => {
    const pageBytes = 8 * 1024 * 1024;
    const checked = pages * 10_000;
    const session = new FakeSession({ itemCount: checked, edgeCount: 0 });
    const wanted = ["absent", ...session.items.map(({ origin }) => timelineOriginId(origin))];
    for (let i = 0; i < pages; i++) {
      session.failOrigins.set(i, (page) => ({ ...page, serializedBytes: pageBytes }));
    }
    const loaded = await fromSession(session, wanted, pages === 1 ? { byteBudget: pageBytes } : {});
    expect(session.originCalls.length).toBe(pages + 1);
    expect(loaded.checkedIds).toBe(checked);
    expect(loaded).toMatchObject({
      notFoundIds: ["absent"], pendingIds: wanted.slice(checked), complete: false,
      retainedBytes: pages * pageBytes, stoppedBy: "budget",
    });
    expect(loaded.items).toHaveLength(checked - 1);
  });

  it("makes no lookup for an empty request", async () => {
    const session = new FakeSession({ itemCount: 5_000, edgeCount: 0 });
    expect(await fromSession(session, [])).toMatchObject({ complete: true, checkedIds: 0 });
    expect(session.originCalls).toEqual([]);
  });

  it("stays incomplete when there is no matching initial session page", async () => {
    const session = new FakeSession({ itemCount: 50, edgeCount: 0 });
    for (const input of [
      { status: null },
      { initialPage: null },
      { status: { ...session.status(), revision: 4 } },
    ]) {
      expect(await fromSession(session, ["item-1"], input)).toMatchObject({
        complete: false, items: [], notFoundIds: [], pendingIds: ["item-1"],
      });
    }
    expect(session.originCalls).toEqual([]);
  });

  it("does not start when already cancelled", async () => {
    const session = new FakeSession({ itemCount: 5_000, edgeCount: 0 });
    await expect(fromSession(session, ["item-5"], { isCancelled: () => true }))
      .rejects.toBeInstanceOf(CorrelationLoadCancelled);
    expect(session.originCalls).toEqual([]);
  });

  const badPages: ((page: EventLogAnalysisTimelineOrigins) => EventLogAnalysisTimelineOrigins)[] = [
    (page) => ({ ...page, sessionId: "another-session" }),
    (page) => ({ ...page, revision: 9 }),
    (page) => ({ ...page, offset: 1 }),
    (page) => ({ ...page, occurrenceOffset: 1 }),
    (page) => ({ ...page, nextOffset: page.offset, omittedBy: "rows" }),
    (page) => ({ ...page, items: [] }),
    (page) => ({ ...page, notFoundIds: ["item-5"] }),
    (page) => ({ ...page, notFoundIds: ["unrequested"] }),
  ];
  it.each(badPages)("discards a mismatched or inconsistent origin reply", async (tamper) => {
    const session = new FakeSession({ itemCount: 2_500, edgeCount: 0 });
    session.failOrigins.set(0, tamper);
    const loaded = await fromSession(session, ["item-5"]);
    expect(loaded).toMatchObject({
      complete: false, stoppedBy: "error", items: [], notFoundIds: [], pendingIds: ["item-5"],
    });
    expect(session.originCalls).toHaveLength(1);
  });
});
