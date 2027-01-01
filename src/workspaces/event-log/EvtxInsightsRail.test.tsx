import { tokens } from "@fluentui/react-components";
import { act, cleanup, fireEvent, isInaccessible, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());

vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import {
  EvtxInsightsRail,
  quickFilterAfterEventIdClick,
  soleQuickFilterEventId,
} from "./EvtxInsightsRail";
import { DEFAULT_QUICK_FILTER, selectVisibleRecords, type EvtxQuickFilter } from "./evtx-filter";
import { evtxRailPanelId, evtxViewTabId, sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import { railChainsFor } from "./EvtxRailChains";
import { classifyCoverageGaps } from "./evtx-correlation-gaps";
import { originLookup } from "./evtx-origin-scope";
import { T0, eventItem, fixtureEdges, idsOf, makeCounts, makeData, numberOf, recordFor, rid, synthetic, type DataOptions } from "./evtx-correlation-test-fixtures";
import { timelineOriginId, type TimelineItem } from "./unified-timeline";
import { evtxMarkerFileKey } from "./evtx-marker-adapter";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { useMarkerStore } from "../../stores/marker-store";
import { useUiStore } from "../../stores/ui-store";
import { contrastRatio } from "../../lib/color-contrast";
import { getAllThemes } from "../../lib/themes";
import { buildEvtxVisualTokens, resolveToken } from "./evtx-visual-tokens";
import type { DiagnosisSummary, DiagnosisTextLogEvidence, EvtxRecord } from "./types";

const RECORD: EvtxRecord = {
  id: 1,
  eventRecordId: 101,
  timestamp: "2026-08-18T12:00:00Z",
  timestampEpoch: Date.parse("2026-08-18T12:00:00Z"),
  provider: "Example Provider",
  channel: "Application",
  eventId: 1000,
  level: "Error",
  computer: "TEST-PC",
  message: "Example event message",
  eventData: [],
  rawXml: "<Event />",
  sourceLabel: "sample.evtx",
};

const SUMMARY: DiagnosisSummary = {
  findings: [
    {
      findingId: "f-1",
      class: "confirmedFailure",
      severity: "error",
      confidence: "high",
      title: "Enrollment failed",
      summary: "The provider reported a failure.",
      evidence: [],
      evidenceOmitted: 0,
      coverageGaps: [],
      recommendedChecks: [],
    },
  ],
  evidence: [],
  coverageGaps: [],
  correlations: [],
  events: [],
  overview: {
    outcome: "confirmedFailure",
    headline: "Evidence contains confirmed operational failure(s).",
    findingCount: 1,
    actionableFindingCount: 1,
    coverageGapCount: 0,
    evidenceCount: 0,
    correlationCount: 0,
    errorTokenEventCount: 0,
  },
};

const tab = (name: string) => screen.getByRole("tab", { name });

describe("EvtxInsightsRail", () => {
  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
    useEvtxStore.setState({ records: [RECORD] });
    useMarkerStore.setState({
      markersByFile: new Map(),
      loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]),
    });
  });

  afterEach(cleanup);

  it("lists Insights, Chains and Details in order and opens Chains on request", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    const list = screen.getByRole("tablist", { name: "Rail tabs" });
    const chains = tab("Chains");
    expect(within(list).getAllByRole("tab")).toEqual([tab("Insights 1"), chains, tab("Details")]);
    expect(tab("Insights 1")).toHaveAttribute("aria-selected", "true");
    expect(chains).toHaveAttribute("aria-selected", "false");
    expect(tab("Details")).toHaveAttribute("aria-selected", "false");

    fireEvent.click(chains);

    expect(useEvtxLayoutStore.getState().railTab).toBe("chains");
    expect(chains).toHaveAttribute("aria-selected", "true");
    const panel = screen.getByRole("tabpanel", { name: "Chains" });
    expect(panel).toBeVisible();
    expect(panel).toHaveAttribute("id", evtxRailPanelId("chains"));
    expect(panel).toHaveAttribute("aria-labelledby", chains.id);
    expect(chains).toHaveAttribute("aria-controls", panel.id);
    expect(screen.getByLabelText("Operational diagnosis", { selector: "section" })).not.toBeVisible();
  });

  it("counts actionable findings from the authoritative total on the Insights tab", () => {
    render(
      <EvtxInsightsRail
        summary={{ ...SUMMARY, overview: { ...SUMMARY.overview, actionableFindingCount: 712 } }}
        records={[RECORD]}
      />,
    );
    expect(tab("Insights 712")).toBeInTheDocument();
  });

  describe("Review unplaced lines", () => {
    const records = [{ ...RECORD, timestamp: "", timestampEpoch: null }];
    const line = "1 timeline item could not be placed: no timestamp";
    const review = { name: "Review unplaced lines" };

    beforeEach(() => {
      useEvtxStore.setState({ records });
      useEvtxCorrelationStore.getState().selectChain("saved-chain");
    });
    afterEach(() => { useEvtxCorrelationStore.getState().selectChain(null); });

    it("opens the unplaced pane from zero correlations and preserves the chain and rail tab", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={records} unplacedLine={line} />);
      const card = within(screen.getByRole("region", { name: "Correlations" }));
      expect(card.getByText(line)).toBeVisible();
      fireEvent.click(card.getByRole("button", review));
      expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "insights" });
      expect(useEvtxCorrelationStore.getState()).toMatchObject({ unplacedOpen: true, selectedChainId: "saved-chain" });
    });

    it.each(["current", "filtered", "stale", "empty"] as const)("reviews unplaced lines from the Chains card (%s)", (mode) => {
      const summary = mode === "empty" ? null : line;
      const data = makeData({
        items: [], edges: [], updating: mode === "stale",
        unplacedList: { items: [], total: summary ? 1 : 0 },
        unplaced: { unplacedListComplete: !summary },
      });
      data.inputRecords = records;
      const chains = railChainsFor(data, !data.updating, { missing: false, filtered: mode === "filtered" }, summary);
      useEvtxLayoutStore.setState({ railTab: "chains" });
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} unplacedLine={summary} />);
      const panel = within(screen.getByRole("tabpanel", { name: /^Chains/ }));
      if (mode === "stale" || mode === "empty") {
        expect(panel.queryByRole("article", { name: "Not placed" })).toBeNull();
        expect(panel.queryByText(line)).toBeNull();
        expect(panel.queryByRole("button", review)).toBeNull();
        expect(panel.getByRole("status")).toHaveTextContent(mode === "stale" ? /Updating correlation/ : /No linked events/);
        return;
      }
      expect(tab("Chains")).toHaveAttribute("aria-selected", "true");
      expect(panel.getByRole("status")).toHaveTextContent("No chains were found among the edges that were loaded.");
      if (mode === "filtered") expect(panel.getByText("Correlation is limited to the current filters.")).toBeVisible();
      const card = panel.getByRole("article", { name: "Not placed" });
      expect(card).toBeVisible();
      expect(panel.getAllByText(line)).toHaveLength(1);
      expect(within(card).getByText(line)).toBeVisible();
      const button = within(card).getByRole("button", review);
      expect(button).toBeInstanceOf(HTMLButtonElement);
      expect(button.tabIndex).toBe(0);
      button.focus();
      expect(button).toHaveFocus();
      // jsdom does not synthesize a native button's Enter click.
      if (fireEvent.keyDown(button, { key: "Enter" })) fireEvent.click(button, { detail: 0 });
      expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "chains" });
      expect(useEvtxCorrelationStore.getState()).toMatchObject({ unplacedOpen: true, selectedChainId: "saved-chain" });
    });

    it.each(["insights", "chains"] as const)(
      "opens a current unplaced preview despite a budget-limited linked lookup from %s", (railTab) => {
        const target = { ...recordFor(1), timestamp: "", timestampEpoch: null };
        const timed = recordFor(2);
        const input = [timed, target];
        const placed = eventItem(2, timed.timestampEpoch);
        const row = { origin: { ...eventItem(1, T0).origin, inputOrdinal: 1 },
          message: target.message, reason: "missingTimestamp" as const };
        const preview = { items: [row], total: 1 };
        useEvtxStore.setState({ records: input, selectedRecordId: target.id });
        useEvtxLayoutStore.setState({ activeView: "table", railTab });
        const rail = (list: DataOptions["unplacedList"], stale = false) => {
          const data = makeData({
            items: [placed], edges: fixtureEdges("exactPair"), updating: stale, unplacedList: list,
            unplaced: { scanComplete: false, unplacedListComplete: list === preview,
              unplacedIds: new Set(list === preview ? [rid(1)] : []) },
            scan: { state: "incomplete", stoppedBy: "budget", error: null,
              progress: { checkedIds: 1, totalIds: 2, retainedItems: 1 } },
          });
          const chains = railChainsFor({ ...data, inputRecords: input,
            origins: list === preview ? originLookup([placed], [row]) : null,
          }, !stale, { missing: false, filtered: false }, line);
          return <EvtxInsightsRail summary={SUMMARY} records={input} chains={chains}
            unplacedLine={line} unplacedListUpdating={stale} />;
        };
        const { rerender } = render(rail(null));
        expect(screen.queryByRole("button", review)).toBeNull();
        rerender(rail({ items: [], total: null }));
        expect(screen.queryByRole("button", review)).toBeNull();
        rerender(rail(preview, true));
        expect(screen.queryByRole("button", review)).toBeNull();
        rerender(rail(preview));
        const card = railTab === "chains" ? screen.getByRole("article", { name: "Not placed" })
          : screen.getByRole("region", { name: "Correlations" });
        expect(within(card).getByText(line)).toBeVisible();
        if (railTab === "chains") {
          expect(screen.getByRole("button", { name: "Retry" })).toBeVisible();
          expect(screen.getByRole("article", { name: /, Exact,/ })).not.toHaveAttribute("aria-current");
        }
        fireEvent.click(within(card).getByRole("button", review));
        expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab });
        expect(useEvtxCorrelationStore.getState()).toMatchObject({ unplacedOpen: true, selectedChainId: "saved-chain" });
        expect(useEvtxStore.getState().selectedRecordId).toBe(target.id);
      },
    );

    it("omits the empty card without an unplaced line", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={records} unplacedLine={null} />);
      expect(screen.queryByRole("region", { name: "Correlations" })).toBeNull();
      expect(screen.queryByRole("button", review)).toBeNull();
    });

    it.each([
      ["pending", "review"], ["replaced inputs", "review"],
      ["pending", "outside"], ["replaced inputs", "outside"],
    ] as const)("withdraws the action for a stale diagnosis (%s, focus on %s)", (state, owner) => {
      render(<button type="button">Outside Insights</button>);
      const outside = screen.getByRole("button", { name: "Outside Insights" });
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={records} unplacedLine={line} />);
      const button = screen.getByRole("button", review);
      expect(button).toBeVisible();
      button.focus();
      expect(button).toHaveFocus();
      if (owner === "outside") {
        outside.focus();
        expect(outside).toHaveFocus();
      }
      rerender(state === "pending"
        ? <EvtxInsightsRail summary={null} records={records} pending />
        : <EvtxInsightsRail summary={SUMMARY} records={[...records]} unplacedLine={line} />);
      expect(screen.getByText("Enrollment failed")).toBeInTheDocument();
      expect(screen.queryByRole("button", review)).toBeNull();
      expect(owner === "review" ? tab("Insights") : outside).toHaveFocus();
      expect(useEvtxLayoutStore.getState().activeView).toBe("table");
      expect(useEvtxCorrelationStore.getState().unplacedOpen).toBe(false);
    });
  });

  it("shows no count while the diagnosis is pending", () => {
    render(<EvtxInsightsRail summary={null} records={[]} />);
    expect(tab("Insights")).toBeInTheDocument();
  });

  it("renders the diagnosis under Insights and the record under Details", () => {
    useEvtxStore.setState({ selectedRecordId: RECORD.id });
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
    expect(screen.queryByRole("region", { name: "Event log details" })).toBeNull();

    fireEvent.click(tab("Event 1000"));

    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(screen.getByRole("region", { name: "Event log details" })).toBeInTheDocument();
    // Insights stays mounted but hidden, so its state survives.
    expect(screen.getByLabelText("Operational diagnosis", { selector: "section" })).not.toBeVisible();
    const panel = document.getElementById(evtxRailPanelId("details")) as HTMLElement;
    expect(panel).toHaveAttribute("aria-labelledby", tab("Event 1000").id);
    expect(tab("Event 1000")).toHaveAttribute("aria-controls", panel.id);
  });

  it('labels the Details tab "Event {id}" while a Windows event is selected', () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    expect(tab("Details")).toBeInTheDocument();

    act(() => useEvtxStore.setState({ selectedRecordId: RECORD.id }));

    expect(tab("Event 1000")).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Details" })).toBeNull();

    act(() => useEvtxStore.setState({ selectedRecordId: null }));
    expect(tab("Details")).toBeInTheDocument();
  });

  it("distinguishes a context read and rebuilding analysis from unavailable or untimed Details", async () => {
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const timed = recordFor(1);
    const untimed = { ...recordFor(2), timestamp: "", timestampEpoch: null };
    const records = [timed, untimed];
    const item = eventItem(1, timed.timestampEpoch);
    if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
    const items = [{ ...item, origin: { ...item.origin, inputOrdinal: 0 } }];
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: 1 };
    useEvtxStore.setState({ records, selectedRecordId: timed.id });
    useEvtxLayoutStore.setState({ railTab: "details" });
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => ({
        ...status, sessionId, startMs, endMs, items, offset: 0, nextOffset: null,
        windowItems: 1, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 512,
      }),
    );
    const context = () => screen.getByRole("region", { name: "Context ±5 min" });
    vi.useFakeTimers();
    try {
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={records} contextStatus={status} />);
      expect(context()).toHaveTextContent("Reading context…");
      expect.soft(context()).toHaveAttribute("aria-busy", "true");
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      expect(within(context()).getByRole("listitem", { current: true })).toBeVisible();
      expect(context()).not.toHaveAttribute("aria-busy", "true");
      const reads = query.mock.calls.length;
      rerender(<EvtxInsightsRail summary={null} records={records} pending contextStatus={status} />);
      expect.soft(context()).toHaveAttribute("aria-busy", "true");
      expect.soft(context()).toHaveTextContent("Updating event analysis…");
      expect.soft(context()).not.toHaveTextContent(/unavailable|Reading context/i);
      expect(within(context()).queryByRole("listitem")).toBeNull();
      act(() => useEvtxStore.setState({ selectedRecordId: untimed.id }));
      expect(context()).toHaveTextContent(/no usable timestamp/i);
      expect(context()).not.toHaveAttribute("aria-busy", "true");
      act(() => useEvtxStore.setState({ selectedRecordId: timed.id }));
      rerender(<EvtxInsightsRail summary={null} records={records} />);
      expect(context()).toHaveTextContent("Event analysis is currently unavailable.");
      expect(context()).not.toHaveAttribute("aria-busy", "true");
      expect(within(context()).queryByRole("listitem")).toBeNull();
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      expect(query).toHaveBeenCalledTimes(reads);
    } finally {
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it("follows a record selection made elsewhere: the Details tab opens", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    act(() => selectRecordAndShowDetails(RECORD.id));

    expect(tab("Event 1000")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("Example event message")).toBeInTheDocument();
  });

  it("closing the details returns to Insights and clears the selection", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    act(() => selectRecordAndShowDetails(RECORD.id));

    fireEvent.click(screen.getByRole("button", { name: "Close details" }));

    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(tab("Insights 1")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
  });

  it("moves focus to the Insights tab when Close removes the focused button", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    act(() => selectRecordAndShowDetails(RECORD.id));
    const close = screen.getByRole("button", { name: "Close details" });
    close.focus();

    fireEvent.click(close);

    expect(tab("Insights 1")).toHaveFocus();
  });

  describe("Chains steps", () => {
    function show(options: DataOptions, current = true) {
      const records = options.items.flatMap(({ origin, timestampMs, message }) => origin.kind === "event"
        ? [{ ...recordFor(origin.recordId), timestampEpoch: timestampMs, message }] : []);
      useEvtxStore.setState({ records, timeZoneMode: "utc" });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      const data = { ...makeData(options), inputRecords: records };
      const chains = railChainsFor(data, current, { missing: false, filtered: false }, null);
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} />);
      return within(screen.getByRole("tabpanel", { name: /^Chains/ }));
    }

    function positionedPair(): DataOptions {
      // Submission order differs from the recorded time order of the two steps.
      const items = [2, 1].map((n, inputOrdinal) => {
        const item = eventItem(n, T0 + n * 1_000);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal } };
      });
      return { items, edges: fixtureEdges("exactPair") };
    }

    it.each(["edgesOnly", "scanning", "stale", "partial", "ambiguous"] as const)(
      "shows only verified positive link counts on the Chains tab before items arrive (%s)", (mode) => {
        const edges = mode === "ambiguous" ? fixtureEdges("group3")
          : [...fixtureEdges("pairAndGroupDisjoint"), ...fixtureEdges("secondaryPair", 10)];
        const records = idsOf(edges).map(id => recordFor(numberOf(id)));
        useEvtxStore.setState({ records });
        const data = makeData({
          items: [], edges, hasItems: false, stage: mode === "edgesOnly" ? "edgesOnly" : "scanning",
          updating: mode === "stale", totalEdges: edges.length + Number(mode === "partial"),
        });
        data.inputRecords = records;
        const chains = railChainsFor(data, !data.updating, { missing: false, filtered: false }, null);
        render(<EvtxInsightsRail summary={SUMMARY} records={records} chains={chains} />);
        if (mode === "edgesOnly" || mode === "scanning") {
          expect(screen.getByRole("region", { name: "Operational diagnosis" })).toHaveTextContent("1 exact · 1 candidate · 1 ambiguous");
          expect(tab("Chains 2")).toBeVisible();
        } else {
          expect(tab("Chains")).toBeVisible();
        }
      },
    );

    it.each(["fresh", "stale", "edge error", "scan error"] as const)(
      "keeps verified Insights counts separate from a limited item scan (%s)", (mode) => {
        const pair = positionedPair();
        const records = [recordFor(2), recordFor(1)];
        useEvtxStore.setState({ records });
        const data = makeData({
          ...pair, items: pair.items.slice(0, 1),
          scan: { state: "incomplete", stoppedBy: mode === "scan error" ? "error" : "budget",
            error: mode === "scan error" ? "Lookup failed" : null,
            progress: { checkedIds: 1, totalIds: 2, retainedItems: 1 } },
          unplaced: { scanComplete: false },
          updating: mode === "stale",
          edgeState: { error: mode === "edge error" ? "Edge read failed" : null },
        });
        data.inputRecords = records;
        const chains = railChainsFor(data, !data.updating, { missing: false, filtered: false }, null);
        expect(chains.canCount).toBe(false);
        render(<EvtxInsightsRail summary={SUMMARY} records={records} chains={chains} />);
        expect(tab("Insights 1")).toHaveAttribute("aria-selected", "true");
        expect(tab(mode === "fresh" ? "Chains 1" : "Chains")).toBeVisible();
        const diagnosis = screen.getByRole("region", { name: "Operational diagnosis" });
        expect(within(diagnosis).queryByRole("button", { name: "Open correlation view" })).toBeNull();
        if (mode === "fresh") expect(diagnosis).toHaveTextContent("1 exact · 0 candidate · 0 ambiguous");
        else expect(within(diagnosis).queryByRole("region", { name: "Correlations" })).toBeNull();
      },
    );

    it.each([false, true])("reports distinct affected origins in Chains (cut preview: %s)", cut => {
      const sources = [{ source: rid(1) }, { source: rid(2) }, { source: "timeline-item-projection" }];
      const gaps = classifyCoverageGaps(sources, cut ? 40 : sources.length);
      const panel = show({ ...positionedPair(), gaps });
      expect(panel.getByText(cut
        ? "More coverage gaps may exist than are listed, so some entries may not have been correlated and chains may be incomplete."
        : "Coverage gaps mean some entries may not have been correlated.")).toBeVisible();
      const count = cut ? "At least 2" : "2";
      expect(panel.getByText(`${count} events could not be fully correlated, so links involving them may be missing.`)).toBeVisible();
    });

    it.each(["unknown only", "unknown and known", "disputed and known"] as const)(
      "counts only attributable affected origins in Chains (%s)", mode => {
        const pair = positionedPair();
        const disputed = mode === "disputed and known";
        const items = disputed ? [...pair.items, eventItem(2, T0 + 3_000)] : pair.items;
        const sources = [{ source: disputed ? rid(2) : rid(999) }];
        if (mode !== "unknown only") sources.push({ source: rid(1) });
        const panel = show({ ...pair, items, gaps: classifyCoverageGaps(sources, sources.length) });
        expect(panel.getByText("Coverage gaps mean some entries may not have been correlated.")).toBeVisible();
        const affected = panel.queryByText(/could not be fully correlated/);
        if (mode === "unknown only") expect(affected).toBeNull();
        else expect(affected).toHaveTextContent(
          "At least 1 event could not be fully correlated, so links involving it may be missing.",
        );
      },
    );

    it("reports a lower bound for affected origins under global correlation projection", () => {
      const sources = [{ source: rid(1) }, { source: "timeline-correlation-projection" }];
      const gaps = classifyCoverageGaps(sources, sources.length);
      expect(gaps).toMatchObject({ global: true, previewCut: false, originIds: new Set([rid(1)]) });
      const panel = show({ ...positionedPair(), gaps });
      expect(panel.getByText(
        "At least 1 event could not be fully correlated, so links involving it may be missing.",
      )).toBeVisible();
    });

    it.each([false, true])("counts mixed affected origins by submitted archive position (disputed: %s)", disputed => {
      const file = "agent.log";
      const event = recordFor(1);
      const target = { ...recordFor(7), id: 42, originKind: "log" as const, eventId: 0, provider: "",
        computer: "", sourceLabel: file, channel: file, message: "line 7" };
      const inputRecords = [event, target];
      const item = eventItem(1, event.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      const placed = { ...item, origin: { ...item.origin, inputOrdinal: 0 } };
      const log: TimelineItem = {
        origin: { kind: "log", file, source: file, line: 7, recordId: 7, component: null, machine: null, bundle: null },
        logInput: { kind: "record", ordinal: 1 }, timestampMs: target.timestampEpoch, severity: "info", message: target.message,
      };
      const id = timelineOriginId(log.origin);
      const sources = [{ source: rid(1) }, { source: id }];
      const data = makeData({
        items: [placed, log], edges: [synthetic("archive", rid(1), id, "candidate")],
        scope: { visibleCount: 1, loadedCount: 1, visibleTextCount: 1, textLogCount: 0 },
        gaps: classifyCoverageGaps(sources, sources.length),
      });
      expect(data.origins?.get(id)).toEqual(log.origin);
      const chains = railChainsFor({ ...data, inputRecords, currentDisputedOrdinals: new Set(disputed ? [1] : []) },
        true, { missing: false, filtered: false }, null);
      useEvtxStore.setState({ sourceMode: "files", records: inputRecords });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      render(<EvtxInsightsRail summary={null} records={inputRecords} chains={chains} />);
      const panel = within(screen.getByRole("tabpanel", { name: /^Chains/ }));
      expect(panel.getByText(disputed
        ? "At least 1 event could not be fully correlated, so links involving it may be missing."
        : "2 entries could not be fully correlated, so links involving them may be missing.")).toBeVisible();
    });

    it("shows only the two link strengths in one accessible Chains legend for a pair", () => {
      const panel = show(positionedPair());
      const legend = panel.getByRole("group", { name: /legend/i });
      const exact = within(legend).getByText("Exact match");
      const candidate = within(legend).getByText("Candidate identity");
      for (const label of [exact, candidate]) {
        expect(label).toBeVisible();
        expect(isInaccessible(label)).toBe(false);
      }
      expect(legend).toHaveTextContent(/^Exact match\s*Candidate identity$/);
      expect(panel.queryByText(/not linked/i)).toBeNull();
      expect(legend.querySelectorAll("svg")).toHaveLength(2);
      const solid = exact.querySelector('svg[aria-hidden="true"] line');
      expect(solid).toHaveAttribute("stroke-width", "2.5");
      expect(solid).not.toHaveAttribute("stroke-dasharray");
      const dashed = candidate.querySelector('svg[aria-hidden="true"] line');
      expect(dashed).toHaveAttribute("stroke-width", "1.5");
      expect(dashed).toHaveAttribute("stroke-dasharray", "5 4");

      fireEvent.click(tab("Details"));
      const details = screen.getByRole("tabpanel", { name: "Details" });
      expect(details).toHaveTextContent("Select a record to view details.");
      expect(within(details).queryByRole("group", { name: /legend/i })).toBeNull();
      expect(details).not.toHaveTextContent(/Exact match|Candidate identity|Not linked/);
    });

    it.each([
      ["updating", /^Updating correlation/],
      ["empty", /^No linked events/],
      ["unresolved", /^No exact or candidate links/],
    ] as const)("leaves Chains summaries to the active Correlation view (%s)", (mode, text) => {
      useEvtxLayoutStore.setState({ activeView: "table" });
      const edges = mode === "unresolved" ? fixtureEdges("group3") : [];
      const items = edges.length ? idsOf(edges).map(id => eventItem(numberOf(id), T0 + numberOf(id) * 1_000))
        : [eventItem(1, T0)];
      const scope = { visibleCount: items.length, loadedCount: items.length, visibleTextCount: 0, textLogCount: 0 };
      const panel = show({ items, edges, scope, updating: mode === "updating" }, mode !== "updating");
      expect(panel.getByRole("status")).toHaveTextContent(text);

      act(() => useEvtxLayoutStore.setState({ activeView: "correlation" }));
      const summary = panel.getByText(text);
      expect(summary).toBeVisible();
      expect(isInaccessible(summary)).toBe(false);
      expect(panel.queryByRole("status")).toBeNull();
      expect(summary.closest('[aria-live]:not([aria-live="off"]), [role="status"], [role="alert"], [role="log"], output')).toBeNull();
    });

    it("omits the strength legend when the ready model has no chains", () => {
      const panel = show({ items: [eventItem(1, T0)], edges: [] });
      expect(panel.getByRole("status")).toHaveTextContent(/No linked events|No chains were found/);
      expect(panel.queryByRole("group", { name: /legend/i })).toBeNull();
      expect(panel.queryByText(/Exact match|Candidate identity|Not linked/)).toBeNull();
    });

    it.each(getAllThemes())("keeps both EVT outlines at 3:1 on the selected Exact card in $id", (theme) => {
      const { themeId } = useUiStore.getState();
      useUiStore.setState({ themeId: theme.id });
      try {
        useEvtxStore.setState({ selectedRecordId: 1 });
        const card = show(positionedPair()).getByRole("article");
        expect(within(card).getByText("Exact")).toBeVisible();
        expect(card).toHaveAttribute("aria-current", "true");
        expect(card).toHaveAccessibleName(/, contains the selected entry$/);
        const visuals = buildEvtxVisualTokens(theme);
        expect(card.style.backgroundColor).toBe(visuals.selection.background);
        const badge = within(card).getByText("Exact");
        // Match the selected Correlation row. The normal Exact fill is identical to the card.
        expect(badge.style.backgroundColor).toBe(tokens.colorNeutralBackground1);
        expect(contrastRatio(
          resolveToken(badge.style.color, theme),
          resolveToken(badge.style.backgroundColor, theme),
        )).toBeGreaterThanOrEqual(4.5);
        const dots = within(card).getAllByRole("img", { name: "Information" });
        expect(dots).toHaveLength(2);
        for (const dot of dots) expect(dot.style.outline).toBe(`1px solid ${visuals.markOutline("selected")}`);
        const chips = within(card).getAllByRole("img", { name: "Windows event" });
        expect(chips).toHaveLength(2);
        for (const chip of chips) {
          expect(chip).toHaveTextContent("EVT");
          expect(chip.style.outlineStyle).toBe("solid");
          expect(chip.style.outlineWidth).toBe("1px");
          expect(chip.style.outlineOffset).toBe("-1px");
          expect(chip).toHaveAttribute("title", "Windows event");
          expect(chip.style.outlineColor).toBe(visuals.markOutline("selected"));
          expect(contrastRatio(
            resolveToken(chip.style.outlineColor, theme),
            resolveToken(card.style.backgroundColor, theme),
          )).toBeGreaterThanOrEqual(3);
        }
      } finally {
        act(() => useUiStore.setState({ themeId }));
      }
    });

    it.each(["verified", "other twin", "disputed", "outside dispute", "duplicate origin", "standalone",
      "missing position", "wrong time", "wrong file", "replacement"])(
      "marks only the verified timed archive chain in a reordered grid (%s)", (mode) => {
        const file = "agent.log";
        const target = { ...recordFor(7), id: 42, originKind: "log" as const, eventId: 0, provider: "",
          computer: "", sourceLabel: file, channel: file, message: "line 7" };
        const twin = { ...target, id: 43 };
        const event = recordFor(1);
        const inputRecords = [event, target, twin, recordFor(2), recordFor(3)];
        const records = [...inputRecords].reverse().map(row => mode === "replacement" && row === target ? { ...row } : row);
        useEvtxStore.setState({ sourceMode: "files", records, selectedRecordId: mode === "other twin" ? twin.id : target.id });
        useEvtxLayoutStore.setState({ railTab: "chains" });
        const log: TimelineItem = {
          origin: { kind: "log", file, source: mode === "wrong file" ? "other.log" : file, line: 7,
            recordId: 7, component: null, machine: null, bundle: null },
          timestampMs: target.timestampEpoch + (mode === "wrong time" ? 1 : 0), severity: "info", message: target.message,
          ...(mode === "missing position" ? {} : { logInput: { kind: mode === "standalone" ? "entry" as const : "record" as const, ordinal: 1 } }),
        };
        const id = timelineOriginId(log.origin);
        const data = makeData({
          items: [...[1, 2, 3].map(n => eventItem(n, recordFor(n).timestampEpoch)), log],
          edges: [synthetic("other", rid(2), rid(3)), synthetic("archive", rid(1), id, "candidate")],
          scope: { visibleCount: 3, loadedCount: 3, visibleTextCount: 2, textLogCount: mode === "standalone" ? 2 : 0 },
        });
        const chains = railChainsFor({ ...data, inputRecords,
          currentDisputedOrdinals: new Set(mode === "disputed" ? [1] : []),
          duplicateOriginIds: new Set(mode === "duplicate origin" ? [id] : []),
        }, true, { missing: false, filtered: false }, null);
        render(<EvtxInsightsRail summary={SUMMARY} records={inputRecords} chains={chains}
          disputedOrdinals={new Set([mode === "outside dispute" ? 1 : 2])} />);
        const panel = within(screen.getByRole("tabpanel", { name: /^Chains/ }));
        const card = panel.getByRole("article", { name: /^101 · message 1/ });
        expect(panel.getByRole("article", { name: /^102 · message 2/ })).not.toHaveAttribute("aria-current");
        if (mode === "verified") {
          expect(card).toHaveAttribute("aria-current", "true");
          expect(card).toHaveAccessibleName(/contains the selected entry$/);
        } else {
          expect(card).not.toHaveAttribute("aria-current");
          expect(card).not.toHaveAccessibleName(/contains the selected entry/);
        }
        expect(within(card).getByRole("button", { name: "Open in correlation view: 101 · message 1" })).toBeVisible();
        fireEvent.click(within(card).getByRole("button", { name: "Show in table: 101 · message 1" }));
        const scope = useEvtxStore.getState().recordScope;
        const verified = mode === "verified" || mode === "other twin";
        expect(scope?.kind).toBe("chain");
        expect(scope?.records.has(event)).toBe(true);
        expect(scope?.records.has(twin)).toBe(false);
        expect(scope?.records.has(target)).toBe(verified);
        expect(scope?.records.size).toBe(verified ? 2 : 1);
        expect(scope?.counts.ambiguous).toBe(0);
        if (mode === "replacement") {
          expect((scope?.counts.unresolved ?? 0) + (scope?.counts.notLoaded ?? 0)).toBe(1);
        } else {
          expect(scope?.counts.notLoaded).toBe(0);
          expect(scope?.counts.unresolved ?? 0).toBe(verified ? 0 : 1);
        }
      },
    );

    it.each([
      ["record", "grouped"], ["entry", "grouped"], ["entry", "correlation"],
    ] as const)("scopes a text-only chain by submitted position (%s, %s)", (kind, activeView) => {
      const file = "agent.log";
      const original = (n: number) => ({ ...recordFor(n), originKind: "log" as const, eventId: 0,
        provider: "", computer: "", channel: file, sourceLabel: file });
      const originals = [original(7), original(8)] as const;
      const twin = { ...originals[0], id: 42 };
      const inputRecords = [...originals, twin];
      const items = originals.map(({ eventRecordId, timestampEpoch, message }, ordinal): TimelineItem => ({
        origin: { kind: "log", file, source: file, line: eventRecordId, recordId: eventRecordId,
          component: null, machine: null, bundle: null },
        logInput: { kind, ordinal }, timestampMs: timestampEpoch, severity: "info", message,
      }));
      const [first, second] = items;
      if (!first || !second) throw new Error("Expected both log items");
      const edges = [synthetic("logs", timelineOriginId(first.origin), timelineOriginId(second.origin))];
      const scope = { visibleCount: 0, loadedCount: 0, visibleTextCount: 3, textLogCount: kind === "entry" ? 2 : 0 };
      const data = { ...makeData({ items, edges, scope }), inputRecords };
      const chains = railChainsFor(data, true, { missing: false, filtered: false }, null);
      useEvtxStore.setState({ sourceMode: "files", records: [...inputRecords].reverse(),
        selectedChannels: new Set([file]), timeWindow: "all" });
      useEvtxLayoutStore.setState({ activeView, railTab: "chains" });
      render(<EvtxInsightsRail summary={null} records={inputRecords} chains={chains} />);
      const card = within(screen.getByRole("article"));
      fireEvent.click(card.getByRole("button", { name: "Show in table: agent.log · line 7 · message 7" }));
      const applied = useEvtxStore.getState().recordScope;
      if (kind === "entry") {
        expect(applied).toBeNull();
        expect(useEvtxLayoutStore.getState().activeView).toBe(activeView);
        const alert = card.getByRole("alert");
        expect(alert).toHaveTextContent("2 entries of this chain could not be matched to a record.");
        expect(alert).not.toHaveTextContent(/not loaded/i);
        return;
      }
      expect(useEvtxLayoutStore.getState().activeView).toBe("table");
      expect(applied?.records.size).toBe(2);
      for (const row of originals) expect(applied?.records.has(row)).toBe(true);
      expect(applied?.records.has(twin)).toBe(false);
      expect(applied?.references).toHaveLength(2);
      expect(applied?.counts.unresolved ?? 0).toBe(0);
    });

    it.each(["verified", "duplicate", "incomplete", "disputed", "missing position"])(
      "marks only a verified unplaced Windows member's chain without adding a timed step (%s)", (mode) => {
        const pair = positionedPair();
        const [placed, untimed] = pair.items;
        if (!placed || untimed?.origin.kind !== "event") throw new Error("Expected the positioned pair");
        const target = { ...recordFor(1), timestamp: "", timestampEpoch: null };
        const records = [recordFor(2), target];
        const { inputOrdinal, ...fields } = untimed.origin;
        if (inputOrdinal === undefined) throw new Error("Expected the untimed fixture to have an input ordinal");
        const origin = mode === "missing position" ? fields : untimed.origin;
        const row = { origin, message: target.message, reason: "missingTimestamp" as const };
        const rows = mode === "duplicate"
          ? [row, { ...row, origin: { ...fields, inputOrdinal: 2 } }] : [row];
        if (mode === "duplicate") records.push({ ...target, id: 42 });
        const complete = mode !== "incomplete";
        const data = makeData({
          ...pair, items: [placed], unplacedList: { items: rows, total: complete ? rows.length : null },
          unplaced: { scanComplete: true, unplacedListComplete: complete, unplacedIds: new Set([rid(1)]) },
        });
        const chains = railChainsFor({ ...data, inputRecords: records,
          origins: complete ? originLookup([placed], rows) : null,
          currentDisputedOrdinals: new Set(mode === "disputed" ? [inputOrdinal] : []),
        }, true, { missing: false, filtered: false }, null);
        useEvtxStore.setState({ records, selectedRecordId: target.id });
        useEvtxLayoutStore.setState({ railTab: "chains" });
        const { rerender } = render(<EvtxInsightsRail summary={null} records={records} chains={chains} />);
        const card = () => within(screen.getByRole("tabpanel", { name: /^Chains/ })).getByRole("article");
        expect(within(card()).getByRole("listitem")).toHaveTextContent(placed.message);
        if (mode === "verified") {
          expect(card()).toHaveAttribute("aria-current", "true");
          expect(card()).toHaveAccessibleName(/, contains the selected entry$/);
          const disputedOrdinals = new Set([inputOrdinal]);
          const rail = (input: readonly EvtxRecord[]) => (
            <EvtxInsightsRail summary={null} records={input} chains={chains} disputedOrdinals={disputedOrdinals} />
          );
          // The same ordinal belongs to a different record in the reordered input.
          rerender(rail([...records].reverse()));
          expect(card()).toHaveAttribute("aria-current", "true");
          expect(card()).toHaveAccessibleName(/, contains the selected entry$/);
          rerender(rail(records));
          expect(within(card()).getByRole("listitem")).toHaveTextContent(placed.message);
        }
        expect(card()).not.toHaveAttribute("aria-current");
        expect(card()).not.toHaveAccessibleName(/contains the selected entry/);
      },
    );

    it.each(["placed", "unplaced"])("reveals the selected %s Windows member's chain beyond 100 stronger pairs", mode => {
      const [placed, untimed] = positionedPair().items;
      if (!placed || untimed?.origin.kind !== "event") throw new Error("Expected the positioned pair");
      const target = { ...recordFor(1), timestamp: "", timestampEpoch: null };
      const extra = Array.from({ length: 200 }, (_, i) => recordFor(i + 3));
      const records = [recordFor(2), target, ...extra];
      const items = [placed, ...extra.map((record, i) => {
        const item = eventItem(record.id, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event");
        return { ...item, origin: { ...item.origin, inputOrdinal: i + 2 } };
      })];
      const edges = Array.from({ length: 100 }, (_, i) => synthetic(`pair-${i}`, rid(2 * i + 3), rid(2 * i + 4)));
      const rows = [{ origin: untimed.origin, message: target.message, reason: "missingTimestamp" as const }];
      const data = makeData({
        items, edges: [...edges, synthetic("tail", rid(1), rid(2), "candidate")],
        scope: { visibleCount: records.length, loadedCount: records.length, textLogCount: 0 },
        unplacedList: { items: rows, total: 1 },
        unplaced: { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set([rid(1)]) },
      });
      expect(data.model?.chains).toHaveLength(100);
      expect(data.model?.beyondCap).toMatchObject([{ strength: "candidate", members: [rid(1), rid(2)] }]);
      const chains = railChainsFor({ ...data, inputRecords: records, origins: originLookup(items, rows) },
        true, { missing: false, filtered: false }, null);
      useEvtxStore.setState({ records, selectedRecordId: mode === "placed" ? 2 : target.id, timeZoneMode: "utc" });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} />);
      const card = screen.getByRole("article", { current: true });
      expect(card).toHaveAccessibleName(/102 · message 2, Candidate, 2 entries, partial, contains the selected entry$/);
      const step = within(card).getByRole("listitem");
      expect(step).toHaveTextContent(placed.message);
      expect(step).toHaveTextContent("10:20:02");
      expect(within(card).getByRole("button", { name: /^Open in correlation view:/ })).toBeEnabled();
      expect(within(card).getByRole("button", { name: /^Show in table:/ })).toBeEnabled();
    });

    it.each(["matching UTC", "off by 1 ms", "invalid text"])("checks recovered Windows time before marking a placed chain (%s)", mode => {
      const pair = positionedPair();
      const [placed] = pair.items;
      if (!placed) throw new Error("Expected a placed event");
      const timestamp = mode === "invalid text" ? "invalid"
        : new Date(placed.timestampMs + Number(mode === "off by 1 ms")).toISOString();
      const target = { ...recordFor(2), timestampEpoch: null, timestamp };
      const records = [target, recordFor(1)];
      const data = { ...makeData(pair), inputRecords: records };
      const chains = railChainsFor(data, true, { missing: false, filtered: false }, null);
      useEvtxStore.setState({ records, selectedRecordId: target.id });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} />);
      const card = screen.getByRole("article");
      expect(within(card).getAllByRole("listitem")).toHaveLength(2);
      if (mode === "matching UTC") {
        expect(card).toHaveAttribute("aria-current", "true");
        expect(card).toHaveAccessibleName(/contains the selected entry$/);
      } else {
        expect(card).not.toHaveAttribute("aria-current");
        expect(card).not.toHaveAccessibleName(/contains the selected entry/);
      }
    });

    it("marks and scopes the submitted Windows event past an identical loaded twin", () => {
      const cited = recordFor(2);
      const twin = { ...cited, id: 42 };
      const peer = recordFor(1);
      const inputRecords = [cited, peer];
      useEvtxStore.setState({ records: [twin, cited, peer], selectedRecordId: twin.id });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      const data = makeData({ ...positionedPair(), scope: { visibleCount: 2, loadedCount: 3, textLogCount: 0 } });
      const chains = railChainsFor({ ...data, inputRecords }, true, { missing: false, filtered: true }, null);
      render(<EvtxInsightsRail summary={null} records={inputRecords} chains={chains} />);
      const panel = within(screen.getByRole("tabpanel", { name: /^Chains/ }));
      expect(panel.getByRole("article")).not.toHaveAttribute("aria-current");
      expect(panel.getByRole("article")).not.toHaveAccessibleName(/contains the selected entry/);
      act(() => useEvtxStore.setState({ selectedRecordId: cited.id }));
      const card = panel.getByRole("article", { current: true });
      expect(card).toHaveAccessibleName(/contains the selected entry$/);
      fireEvent.click(within(card).getByRole("button", { name: /^Show in table:/ }));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.kind).toBe("chain");
      expect(scope?.records.size).toBe(2);
      expect(scope?.records.has(cited)).toBe(true);
      expect(scope?.records.has(peer)).toBe(true);
      expect(scope?.records.has(twin)).toBe(false);
      expect(scope?.counts.ambiguous).toBe(0);
    });

    it("withdraws the selected Chain only when its submitted event is disputed outside the lookup", () => {
      const pair = positionedPair();
      const records = [recordFor(2), recordFor(1)];
      useEvtxStore.setState({ records, selectedRecordId: 1 });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      const data = { ...makeData(pair), inputRecords: records };
      const chains = railChainsFor(data, true, { missing: false, filtered: false }, null);
      const rail = (ordinal: number) => (
        <EvtxInsightsRail summary={SUMMARY} records={records} chains={chains} disputedOrdinals={new Set([ordinal])} />
      );
      const { rerender } = render(rail(0));
      const card = () => within(screen.getByRole("tabpanel", { name: /^Chains/ })).getByRole("article");
      expect(card()).toHaveAttribute("aria-current", "true");
      rerender(rail(1));
      expect(card()).not.toHaveAttribute("aria-current");
      expect(card()).not.toHaveAccessibleName(/contains the selected entry/);
      expect(within(card()).getAllByRole("listitem")).toHaveLength(2);
    });

    it("withholds the selection when the steps are loaded but the origin lookup is unavailable", () => {
      useEvtxStore.setState({ selectedRecordId: 1 });
      const card = show({ ...positionedPair(), unplaced: { unplacedListComplete: false } }).getByRole("article");
      expect(within(card).getAllByRole("listitem")).toHaveLength(2);
      expect(card).not.toHaveAttribute("aria-current");
      expect(card).not.toHaveAccessibleName(/contains the selected entry/);
    });

    it.each(["exact", "candidate"] as const)("shows %s steps in recorded time order with kind, level and message", (strength) => {
      const file = "C:\\Logs\\AppEnforce.log";
      const line: TimelineItem = {
        timestampMs: T0 + 3_000, severity: "warning", message: "log line 9",
        origin: { kind: "log", file, component: null, line: 9, source: file, machine: null, bundle: null, recordId: 9 },
      };
      const id = timelineOriginId(line.origin);
      const panel = show({
        items: [eventItem(1, T0 + 6_000, "info", "last ok"), line, eventItem(3, T0, "error", "first failed")],
        edges: [synthetic("e1", rid(1), id, strength), synthetic("e2", id, rid(3), strength)],
      });
      const card = within(panel.getByRole("article"));
      const steps = within(card.getByRole("list")).getAllByRole("listitem");
      expect(steps).toHaveLength(3);
      const expected = [
        ["10:20:00", "Error", "Windows event", "EVT", "first failed"],
        ["10:20:03", "Warning", "Text log line", "LOG", "log line 9"],
        ["10:20:06", "Information", "Windows event", "EVT", "last ok"],
      ] as const;
      expected.forEach(([clock, level, kind, chip, message], index) => {
        const step = steps[index];
        if (!step) throw new Error("Missing chain step");
        const row = within(step);
        expect(row.getByText(clock)).toBeVisible();
        expect(row.getByRole("img", { name: level })).toBeVisible();
        expect(row.getByRole("img", { name: kind })).toHaveTextContent(chip);
        expect(row.getByText(message)).toBeVisible();
      });
    });

    it("names linked cards and their steps and explains recorded order even without ties", () => {
      const panel = show({
        items: [1, 2, 3, 4].map(n => eventItem(n, T0 + n * 1_000)),
        edges: [synthetic("a", rid(1), rid(2)), synthetic("b", rid(3), rid(4), "candidate"),
          synthetic("c", rid(4), rid(5), "candidate")],
      });
      const exact = panel.getByRole("article", { name: /101 · message 1/ });
      const candidate = panel.getByRole("article", { name: /103 · message 3/ });
      expect.soft(exact).toHaveAccessibleName(/\bExact\b/i);
      expect.soft(exact).toHaveAccessibleName(/2 entries/);
      expect.soft(exact).not.toHaveAccessibleName(/partial|no loaded timeline position/i);
      expect.soft(candidate).toHaveAccessibleName(/\bCandidate\b/i);
      expect.soft(candidate).toHaveAccessibleName(/3 entries/);
      expect.soft(candidate).toHaveAccessibleName(/partial|1 of 3 entries has no loaded timeline position/i);
      for (const [card, title] of [[exact, /101 · message 1/], [candidate, /103 · message 3/]] as const) {
        const steps = within(card).getByRole("list");
        expect.soft(steps).toHaveAccessibleName(title);
        expect.soft(steps).toHaveAccessibleName(/recorded time order/i);
      }
      expect(panel.getByText(/recorded time order does not imply cause/i)).toBeVisible();
    });

    it("renders six steps without reading the seventh message from an assembled chain", () => {
      const ids = Array.from({ length: 100 }, (_, i) => i + 1);
      const records = ids.map(recordFor);
      const data = makeData({
        edges: ids.slice(1).map((n) => synthetic(`e${n}`, rid(n - 1), rid(n))),
        items: ids.map((n) => eventItem(n, T0 + n * 1_000)),
      });
      const chains = railChainsFor({ ...data, inputRecords: records }, true, { missing: false, filtered: false }, null);
      const seventh = data.itemsById.get(rid(7));
      if (!seventh) throw new Error("Missing seventh chain member");
      const read = vi.fn().mockReturnValue(seventh.message);
      Object.defineProperty(seventh, "message", { get: read });
      useEvtxStore.setState({ records, timeZoneMode: "utc" });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} />);
      const card = within(screen.getByRole("article"));
      expect(card.getAllByRole("listitem")).toHaveLength(6);
      expect(card.getByText("message 6")).toBeVisible();
      expect(card.getByText("+94 more")).toBeVisible();
      expect(read).not.toHaveBeenCalled();
    });

    it("flags only the projected step when a genuine message has identical text", () => {
      const message = "Message omitted by the analysis transport limit";
      const panel = show({
        edges: fixtureEdges("exactPair"),
        items: [
          { ...eventItem(1, T0, "info", message), messageProjected: true },
          { ...eventItem(2, T0 + 1_000, "info", message), messageProjected: false },
        ],
      });
      const [projected, genuine] = within(panel.getByRole("article")).getAllByRole("listitem");
      if (!projected || !genuine) throw new Error("Missing chain steps");
      expect(within(projected).getByText(message)).toBeVisible();
      expect(within(genuine).getByText(message)).toBeVisible();
      const flag = within(projected).getByText("Projected message");
      expect(flag).toBeVisible();
      expect(isInaccessible(flag)).toBe(false);
      expect(within(genuine).queryByText("Projected message")).toBeNull();
    });

    it.each([
      [1, "verified"], [100, "verified"], [100, "recoverable time"],
      [100, "wrong provider"], [100, "invalid position"],
    ] as const)("checks a selected Windows pair with neither endpoint timed after %i stronger pairs (peer: %s)", (count, peer) => {
      const rows = positionedPair().items.map(({ origin, message }, index) => ({
        origin: index === 0 && peer === "invalid position" && origin.kind === "event"
          ? { ...origin, inputOrdinal: count * 2 + 2 } : origin,
        message, reason: "missingTimestamp" as const,
      }));
      const untimed = [2, 1].map(id => ({
        ...recordFor(id), timestampEpoch: null,
        timestamp: id === 2 && peer === "recoverable time" ? new Date(T0 + 2_000).toISOString() : "",
        ...(id === 2 && peer === "wrong provider" ? { provider: "Other provider" } : {}),
      }));
      const extra = Array.from({ length: count * 2 }, (_, i) => recordFor(i + 3));
      const records = [...untimed, ...extra];
      const items = extra.map((record, i) => {
        const item = eventItem(record.id, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event");
        return { ...item, origin: { ...item.origin, inputOrdinal: i + 2 } };
      });
      const edges = Array.from({ length: count }, (_, i) => synthetic(`pair-${i}`, rid(2 * i + 3), rid(2 * i + 4)));
      const data = makeData({
        items, edges: [...edges, synthetic("tail", rid(1), rid(2), "candidate")],
        scope: { visibleCount: records.length, loadedCount: records.length, textLogCount: 0 },
        unplacedList: { items: rows, total: 2 },
        unplaced: { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set([rid(1), rid(2)]) },
      });
      if (count === 100) expect(data.model?.beyondCap).toMatchObject([{ strength: "candidate", members: [rid(1), rid(2)] }]);
      const chains = railChainsFor({ ...data, inputRecords: records, origins: originLookup(items, rows) },
        true, { missing: false, filtered: false }, null);
      useEvtxStore.setState({ records, selectedRecordId: 1, timeZoneMode: "utc" });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} />);
      if (peer !== "verified") {
        expect(screen.queryByRole("article", { current: true })).toBeNull();
        expect(screen.queryByRole("article", { name: /Candidate, 2 entries/ })).toBeNull();
        return;
      }
      const card = screen.getByRole("article", { current: true });
      expect(card).toHaveAccessibleName(/Candidate, 2 entries, partial, contains the selected entry$/);
      expect(within(card).getByText("No loaded timeline position")).toBeVisible();
      expect(within(card).queryByRole("listitem")).toBeNull();
      expect(card).not.toHaveTextContent(/\d{2}:\d{2}:\d{2}/);
    });

    it("counts only loaded steps beyond six and keeps missing positions separate", () => {
      const ids = Array.from({ length: 9 }, (_, i) => i + 1);
      const panel = show({
        edges: ids.slice(1).map((n) => synthetic(`e${n}`, rid(n - 1), rid(n))),
        items: ids.slice(0, 8).reverse().map((n) => eventItem(n, T0 + n * 1_000)),
      });
      const card = within(panel.getByRole("article"));
      const steps = within(card.getByRole("list")).getAllByRole("listitem");
      expect(steps).toHaveLength(6);
      steps.forEach((step, index) => expect(step).toHaveTextContent(`message ${index + 1}`));
      expect(card.getByText("+2 more")).toBeVisible();
      expect(card.getByText(/1 of 9 entries has no loaded timeline position/)).toBeVisible();
      expect(card.queryByText(/no timestamp/i)).toBeNull();
    });

    it.each([
      ["exact", false], ["candidate", false], ["exact", true], ["candidate", true],
    ] as const)("requires both endpoint citations for %s keys and steps (complete: %s)", (strength, complete) => {
      const edge = synthetic("pair", rid(1), rid(2), strength);
      if (!complete) edge.evidence = edge.evidence.slice(0, 1);
      const panel = show({ ...positionedPair(), edges: [edge] });
      const card = panel.getByRole("article");
      const reason = "Ordered steps are hidden because at least one pair lacks a verified observation citing both entries.";
      if (complete) {
        expect(within(card).getByTitle(edge.key.value)).toBeVisible();
        expect(within(card).getAllByRole("listitem")).toHaveLength(2);
        expect(within(card).queryByText(reason)).toBeNull();
        return;
      }
      expect(within(card).queryByTitle(edge.key.value)).toBeNull();
      expect(card).not.toHaveTextContent(/ActivityId|key-pair/);
      expect.soft(within(card).queryByRole("list")).toBeNull();
      expect(within(card).getByText(reason)).toBeVisible();
    });

    it("shows only supported keys on a complete pair with the full first value in its tooltip", () => {
      const first = synthetic("aa-0123456789", rid(1), rid(2));
      const second = synthetic("bb-0123456789", rid(1), rid(2));
      second.evidence = second.evidence.map(row => ({ ...row, field: "relatedActivityId" as const }));
      const unsupported = synthetic("00-0123456789", rid(1), rid(2));
      const panel = show({
        ...positionedPair(), edges: [{ ...unsupported, evidence: [] }, first, second],
      });
      const card = panel.getByRole("article");
      expect(within(card).getAllByRole("listitem")).toHaveLength(2);
      expect(within(card).getByTitle(first.key.value)).toHaveTextContent("key-aa…56789");
      expect(card).toHaveTextContent(/key:? ActivityId key-aa…56789 and 1 more/i);
      expect(within(card).queryByTitle(unsupported.key.value)).toBeNull();
      expect(card).not.toHaveTextContent("key-00");
    });

    it("states that there are no exact or candidate links when only an ambiguous group was found", () => {
      const edges = fixtureEdges("group3");
      const panel = show({ edges, items: idsOf(edges).map(id => eventItem(numberOf(id), T0 + numberOf(id) * 1_000)) });
      const card = panel.getByRole("article", { name: /^Ambiguous,/i });
      expect(within(card).getByRole("button", { name: /^Open in correlation view: Ambiguous,/i })).toBeVisible();
      expect(within(card).queryByRole("button", { name: /^Show in table/ })).toBeNull();
      expect(panel.getByText(/no exact or candidate links/i)).toBeVisible();
    });

    it.each([false, true])("qualifies coverage-blocked results in Chains (also exact: %s)", alsoExact => {
      const edges = [...fixtureEdges("gappedPair"), ...(alsoExact ? fixtureEdges("exactPair", 10) : [])];
      const panel = show({ edges, items: idsOf(edges).map(id => eventItem(numberOf(id), T0 + numberOf(id) * 1_000)) });
      const card = panel.getByRole("article", { name: /^Coverage blocked,/i });
      expect(card).toHaveTextContent(/coverage gap stops a link/i);
      expect(within(card).getByRole("button", { name: /^Open in correlation view: Coverage blocked,/i })).toBeEnabled();
      expect(within(card).queryByRole("button", { name: /^Show in table/ })).toBeNull();
      expect(tab(alsoExact ? "Chains 1" : "Chains")).toBeVisible();
      expect(panel.queryByText(/No linked events|^No exact or candidate links\.$/i)).toBeNull();
      if (alsoExact) expect(panel.queryByText(/no exact or candidate links/i)).toBeNull();
      else expect(panel.getByRole("status")).toHaveTextContent(
        "No exact or candidate links in the loaded results.",
      );
    });

    it("groups chain articles in a named list with the strongest first", () => {
      const edges = [...fixtureEdges("secondaryPair", 10), ...fixtureEdges("pairAndGroupDisjoint")];
      const panel = show({ edges, items: idsOf(edges).map(id => eventItem(numberOf(id), T0 + numberOf(id) * 1_000)) });
      expect(panel.queryByText(/no exact or candidate links/i)).toBeNull();
      const list = panel.getByRole("list", { name: /chains.*strongest first/i });
      const rows = within(list).getAllByRole("listitem").filter(row => within(row).queryByRole("article") !== null);
      expect(rows.map(row => within(row).getByRole("article"))).toEqual([
        panel.getByRole("article", { name: /, Exact,/i }),
        panel.getByRole("article", { name: /, Candidate,/i }),
        panel.getByRole("article", { name: /^Ambiguous,/i }),
      ]);
    });

    it("withholds steps for ambiguous, blocked, unsupported and unpositioned rows", () => {
      const edges = [
        ...fixtureEdges("pairAndGroupDisjoint").map((edge) => edge.strength === "exact" ? { ...edge, evidence: [] } : edge),
        ...fixtureEdges("gappedPair", 10),
      ];
      const panel = show({
        edges: [...edges, ...fixtureEdges("exactPair", 20)],
        items: idsOf(edges).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000)),
      });
      const cards = panel.getAllByRole("article");
      expect(cards).toHaveLength(4);
      expect(panel.getByText("Ambiguous")).toBeVisible();
      expect(panel.getByText("Coverage blocked")).toBeVisible();
      expect(panel.getByRole("article", { name: /ambiguous/i })).toHaveTextContent(/No single link between two of them is established/i);
      expect(panel.getByRole("article", { name: /coverage blocked/i })).toHaveTextContent(/coverage gap stops a link/i);
      expect(panel.getByText(/does not establish an exact link/)).toBeVisible();
      expect(panel.getByText("No loaded timeline position")).toBeVisible();
      for (const card of cards) expect(within(card).queryByRole("list")).toBeNull();
      expect(panel.queryByText(/no timestamp/i)).toBeNull();
    });

    it.each([
      ["group3", "ambiguous", "Ambiguous", false],
      ["gappedPair", "coverageBlocked", "Coverage blocked", false],
      ["group3", "ambiguous", "Ambiguous", true],
      ["gappedPair", "coverageBlocked", "Coverage blocked", true],
    ] as const)("opens the %s explanation and highlights only the strongest matching card (%s, %s, same title: %s)", (fixture, strength, badge, sameTitle) => {
      const group = fixtureEdges(fixture);
      const [shared, only] = idsOf(group).map(numberOf);
      if (shared === undefined || only === undefined) throw new Error("Expected two group members");
      const edges = [...group, synthetic("overlap", rid(99), rid(shared))];
      const records = idsOf(edges).map(id => recordFor(numberOf(id)));
      const items = records.map((row, inputOrdinal) => {
        const item = eventItem(row.id, row.timestampEpoch, row.id === (sameTitle ? shared : 99) ? "error" : "info");
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal } };
      });
      const data = { ...makeData({ items, edges }), inputRecords: records };
      const target = data.model?.chains.find(chain => chain.strength === strength);
      if (!target?.title) throw new Error("Expected a titled group");
      const chains = railChainsFor(data, true, { missing: false, filtered: false }, null);
      useEvtxStore.setState({ records, selectedRecordId: shared });
      useEvtxLayoutStore.setState({ railTab: "chains", activeView: "table" });
      render(<button role="tab" id={evtxViewTabId("correlation")}>Correlation</button>);
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} />);
      const panel = within(screen.getByRole("tabpanel", { name: /^Chains/ }));
      const card = panel.getByRole("article", { name: `${badge}, ${target.title}` });
      const exactTitle = sameTitle ? target.title : "199 · message 99";
      const exact = panel.getByRole("article", { current: true });
      expect(exact).toHaveAccessibleName(`${exactTitle}, Exact, 2 entries, contains the selected entry`);
      expect(exact).toHaveAttribute("aria-current", "true");
      expect(card).not.toHaveAttribute("aria-current");
      act(() => useEvtxStore.setState({ selectedRecordId: only }));
      expect.soft(card).toHaveAttribute("aria-current", "true");
      expect.soft(card).toHaveAccessibleName(/contains the selected entry$/);
      expect(exact).not.toHaveAttribute("aria-current");
      expect(within(card).queryByRole("list")).toBeNull();
      expect(within(card).queryByRole("button", { name: /^Show in table/ })).toBeNull();
      expect(exact).toContainElement(panel.getByRole("button", { name: `Open in correlation view: ${exactTitle}` }));
      const open = panel.getByRole("button", { name: `Open in correlation view: ${badge}, ${target.title}` });
      expect(card).toContainElement(open);
      const previous = useEvtxCorrelationStore.getState();
      try {
        act(() => previous.showUnplaced());
        open.focus();
        fireEvent.click(open);
        expect(useEvtxCorrelationStore.getState()).toMatchObject({ selectedChainId: target.id, unplacedOpen: false });
        expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "chains" });
        expect(useEvtxStore.getState()).toMatchObject({ selectedRecordId: only, recordScope: null });
        expect(tab("Correlation")).toHaveFocus();
      } finally {
        act(() => useEvtxCorrelationStore.setState(previous));
      }
    });

    function expectLookupProgress(panel: HTMLElement, view: "table" | "correlation", checkedIds: number) {
      expect(panel).toHaveAttribute("aria-busy", "true");
      const phrase = screen.getByText(/Looking up/i);
      expect(phrase.textContent).toBe("Looking up timeline origins...");
      const count = screen.getByText(/^\d+ of 2$/);
      expect(count.textContent).toBe(`${checkedIds} of 2`);
      for (const part of [phrase, count]) {
        expect(part).toBeVisible();
        expect(isInaccessible(part)).toBe(false);
        expect(part.closest('[aria-busy="true"]')).toBeNull();
      }
      const live = '[aria-live]:not([aria-live="off"]), [role="status"], [role="alert"], [role="log"], output';
      expect(count.closest(live)).toBeNull();
      if (view === "correlation") {
        expect(screen.queryByRole("status")).toBeNull();
        expect(phrase.closest(live)).toBeNull();
        return null;
      }
      const status = screen.getByRole("status");
      expect(status).toBeVisible();
      expect(status).toContainElement(phrase);
      expect(status.textContent).toBe("Looking up timeline origins...");
      expect(status.getAttribute("aria-live") ?? "polite").toBe("polite");
      return status;
    }

    function pairRail() {
      const records = [recordFor(2), recordFor(1)];
      useEvtxStore.setState({ records });
      useEvtxLayoutStore.setState({ railTab: "chains" });
      const data = { ...makeData(positionedPair()), inputRecords: records };
      const rail = (current: boolean) => {
        const chains = railChainsFor(data, current, { missing: false, filtered: false }, null);
        return <EvtxInsightsRail summary={null} records={records} chains={chains} />;
      };
      return { data, rail };
    }

    function expectWaitingSummary(panel: HTMLElement, strength: "exact" | "candidate") {
      expect(tab("Chains 1")).toBeVisible();
      expect(within(panel).getByText(new RegExp(`\\b1 ${strength}\\b`, "i"))).toBeVisible();
      expect(panel).toHaveTextContent(/waiting|loading|being read|being verified|until .*loaded/i);
      expect(panel).not.toHaveTextContent(/message \d+|ActivityId|No linked events|No chains were found/i);
      expect(within(panel).queryByRole("article")).toBeNull();
      expect(within(panel).queryByRole("button")).toBeNull();
      expect(panel.querySelector('[aria-live]:not([aria-live="off"]), [role="status"], [role="alert"], [role="log"], output')).toBeNull();
    }

    it("keeps the current unplaced summary readable during an ambiguous-only lookup", () => {
      const edges = fixtureEdges("group3");
      const ids = idsOf(edges);
      const records = [...ids.map(id => recordFor(numberOf(id))),
        { ...recordFor(99), timestamp: "", timestampEpoch: null }];
      const line = "1 timeline item could not be placed: no timestamp";
      useEvtxStore.setState({ records });
      useEvtxLayoutStore.setState({ railTab: "chains", activeView: "table" });
      const data = makeData({
        items: [], edges, hasItems: false, stage: "scanning", scan: { state: "idle" },
        unplacedList: { items: [], total: 1 }, unplaced: { unplacedListComplete: false },
        nextScan: { state: "running", stoppedBy: null, error: null,
          progress: { checkedIds: 1, totalIds: ids.length, retainedItems: 0 } },
      });
      data.inputRecords = records;
      const chains = railChainsFor(data, true, { missing: false, filtered: false }, line);
      render(<EvtxInsightsRail summary={null} records={records} chains={chains} unplacedLine={line} />);
      const panel = screen.getByRole("tabpanel", { name: /^Chains/ });
      expect(panel).toHaveAttribute("aria-busy", "true");
      expect(tab("Chains")).toBeVisible();
      expect(within(panel).queryByRole("article")).toBeNull();
      expect(within(panel).queryByRole("button")).toBeNull();
      expect(panel).not.toHaveTextContent(/No linked events|No chains were found|message \d+|ActivityId/i);
      expect(within(panel).getByText(line)).toBeVisible();
    });

    it.each(["pending", "failed"])("keeps verified lookup counts readable with a %s diagnosis at the rail boundary", (state) => {
      const { data } = pairRail();
      useEvtxLayoutStore.setState({ activeView: "table" });
      const scanning = makeData({
        items: [], edges: positionedPair().edges, hasItems: false, stage: "scanning", scan: { state: "idle" },
        nextScan: { state: "running", stoppedBy: null, error: null,
          progress: { checkedIds: 1, totalIds: 2, retainedItems: 0 } },
      });
      scanning.inputRecords = data.inputRecords;
      const chains = railChainsFor(scanning, true, { missing: false, filtered: false }, null);
      render(<EvtxInsightsRail summary={null} records={data.inputRecords} chains={chains}
        pending={state === "pending"} error={state === "failed" ? "Diagnosis failed" : null} />);
      const panel = screen.getByRole("tabpanel", { name: /^Chains/ });
      expectLookupProgress(panel, "table", 1);
      expectWaitingSummary(panel, "exact");
    });

    it.each(["current", "stale", "partial"])("shows replacement lookup progress only for current inputs while retaining older detail (%s counts)", (mode) => {
      const { data } = pairRail();
      useEvtxLayoutStore.setState({ activeView: "table" });
      const edges = fixtureEdges("secondaryPair", 10);
      const line = "1 timeline item could not be placed: no timestamp";
      const records = [...idsOf(edges).map(id => recordFor(numberOf(id))),
        { ...recordFor(99), timestamp: "", timestampEpoch: null }];
      useEvtxStore.setState({ records });
      const chains = railChainsFor({
        ...data, stage: "scanning", updating: true,
        counts: makeCounts({ items: [], edges, builtFor: "session:2", updating: mode === "stale",
          totalEdges: edges.length + Number(mode === "partial") }),
        nextScan: { state: "running", stoppedBy: null, error: null,
          progress: { checkedIds: 1, totalIds: 2, retainedItems: 0 } },
      }, false, { missing: false, filtered: false }, line);
      render(<EvtxInsightsRail summary={null} records={records} chains={chains}
        unplacedLine={line} unplacedListUpdating />);
      const panel = screen.getByRole("tabpanel", { name: /^Chains/ });
      expect(within(panel).queryByRole("article")).toBeNull();
      expect(within(panel).queryByRole("button")).toBeNull();
      expect(panel).not.toHaveTextContent(/1 exact|message \d+|ActivityId/i);
      if (mode !== "stale") expectLookupProgress(panel, "table", 1);
      if (mode === "current") {
        expectWaitingSummary(panel, "candidate");
        expect(within(panel).getByText(line)).toBeVisible();
      } else {
        expect(within(panel).queryByText(line)).toBeNull();
        expect(tab("Chains")).toBeVisible();
        expect(panel).not.toHaveTextContent(/1 candidate/i);
      }
      if (mode === "stale") {
        expect(panel).not.toHaveAttribute("aria-busy", "true");
        expect(screen.queryByText(/Looking up/i)).toBeNull();
        expect(screen.queryByText(/^\d+ of 2$/)).toBeNull();
        expect(screen.getByRole("status")).toHaveTextContent(/^Updating correlation\.\.\.$/);
      }
    });

    it.each(["table", "correlation"] as const)("keeps lookup counts out of live regions and clears progress when items arrive (%s)", (view) => {
      const { data, rail } = pairRail();
      useEvtxLayoutStore.setState({ activeView: view });
      const line = "1 timeline item could not be placed: no timestamp";
      const records = [...data.inputRecords, { ...recordFor(9), timestamp: "", timestampEpoch: null }];
      useEvtxStore.setState({ records });
      const page = (checkedIds: number) => {
        const scanning = makeData({
          items: [], edges: positionedPair().edges, hasItems: false, stage: "scanning", scan: { state: "idle" },
          unplacedList: { items: [], total: 1 }, unplaced: { unplacedListComplete: false },
          nextScan: { state: "running", stoppedBy: null, error: null,
            progress: { checkedIds, totalIds: 2, retainedItems: 0 } },
        });
        scanning.inputRecords = records;
        const chains = railChainsFor(scanning, true, { missing: false, filtered: false }, line);
        return <EvtxInsightsRail summary={null} records={records} chains={chains} unplacedLine={line} />;
      };
      const { rerender } = render(page(1));
      const panel = screen.getByRole("tabpanel", { name: /^Chains/ });
      const status = expectLookupProgress(panel, view, 1);
      expect(screen.queryByText(/Reading correlation edges/i)).toBeNull();
      expectWaitingSummary(panel, "exact");
      expect(within(panel).getByText(line)).toBeVisible();
      rerender(page(2));
      expect(expectLookupProgress(panel, view, 2)).toBe(status);
      expectWaitingSummary(panel, "exact");
      expect(within(panel).getByText(line)).toBeVisible();
      act(() => useEvtxStore.setState({ records: [...data.inputRecords] }));
      rerender(rail(true));
      expect(within(panel).queryByText(line)).toBeNull();
      expect(panel).not.toHaveAttribute("aria-busy", "true");
      expect(screen.queryByText(/Looking up/i)).toBeNull();
      expect(screen.queryByText(/^\d+ of 2$/)).toBeNull();
      expect(screen.queryByRole("status")).toBeNull();
      expect(within(panel).getByRole("article")).toBeVisible();
    });

    it("leaves the shared build error announcement to the active Correlation view", async () => {
      const { UNAVAILABLE_CORRELATION } = await import("./useEvtxCorrelation");
      const { data } = pairRail();
      const retry = vi.fn();
      const failed = { ...UNAVAILABLE_CORRELATION, stage: "pending" as const, error: "Build failed", retry };
      const chains = railChainsFor(failed, false, { missing: false, filtered: false }, null);
      useEvtxLayoutStore.setState({ activeView: "table" });
      render(<EvtxInsightsRail summary={null} records={data.inputRecords} chains={chains} />);
      const panel = within(screen.getByRole("tabpanel", { name: /^Chains/ }));
      const message = "Correlation could not be built: Build failed";
      expect(panel.getByRole("alert")).toHaveTextContent(message);

      act(() => useEvtxLayoutStore.setState({ activeView: "correlation" }));
      const error = panel.getByText(message);
      expect(error).toBeVisible();
      expect(isInaccessible(error)).toBe(false);
      expect(panel.queryByRole("alert")).toBeNull();
      expect(error.closest('[aria-live]:not([aria-live="off"]), [role="status"], [role="alert"], [role="log"], output')).toBeNull();
      const button = panel.getByRole("button", { name: "Retry" });
      expect(button).toBeVisible();
      fireEvent.click(button);
      expect(retry).toHaveBeenCalledTimes(1);
    });

    it.each(["build", "read", "budget", "stale"] as const)("offers Chains Retry only for a current interruption (%s)", async (mode) => {
      const { UNAVAILABLE_CORRELATION } = await import("./useEvtxCorrelation");
      const { data } = pairRail();
      const retry = vi.fn(() => document.activeElement);
      const pending = { ...UNAVAILABLE_CORRELATION, stage: "pending" as const, retry };
      const pair = positionedPair();
      const interrupted = mode === "budget" ? { ...makeData({
        ...pair, items: pair.items.slice(0, 1), retry, unplaced: { scanComplete: false },
        scan: { state: "incomplete", stoppedBy: "budget", error: null,
          progress: { checkedIds: 1, totalIds: 2, retainedItems: 1 } },
      }), inputRecords: data.inputRecords } : { ...data, retry, edges: { ...data.edges, complete: false, error: "Edge read failed" } };
      const rail = (state: typeof UNAVAILABLE_CORRELATION) => {
        const chains = railChainsFor(state, state.builtFor !== null && !state.updating, { missing: false, filtered: false }, null);
        return <EvtxInsightsRail summary={null} records={data.inputRecords} chains={chains} />;
      };
      const { rerender } = render(rail(mode === "build" ? { ...pending, error: "Build failed" }
        : mode === "stale" ? { ...interrupted, stage: "pending", updating: true } : interrupted));
      const panel = screen.getByRole("tabpanel", { name: /^Chains/ });
      const action = { name: "Retry" };
      if (mode === "stale") {
        expect(within(panel).queryByRole("button", action)).toBeNull();
        expect(retry).not.toHaveBeenCalled();
        return;
      }
      expect(panel).not.toHaveAttribute("aria-busy", "true");
      const button = within(panel).getByRole("button", action);
      button.focus();
      expect(button).toHaveFocus();
      fireEvent.click(button);
      expect(retry).toHaveBeenCalledTimes(1);
      expect(retry.mock.results[0]?.value).toBe(panel);
      rerender(rail(pending));
      expect(within(panel).queryByRole("button", action)).toBeNull();
      expect(panel).toHaveFocus();
      rerender(rail(data));
      expect(within(panel).getByRole("article")).toBeVisible();
      expect(within(panel).queryByRole("button", action)).toBeNull();
      expect(panel).toHaveFocus();
    });

    it.each(["Show in table", "Open in correlation view", "outside"])(
      "preserves focus when refreshing Chains with focus on %s", (owner) => {
        const { rail } = pairRail();
        render(<button type="button">Outside Chains</button>);
        const outside = screen.getByRole("button", { name: "Outside Chains" });
        const { rerender } = render(rail(true));
        const action = screen.getByRole("button", { name: `${owner === "outside" ? "Show in table" : owner}: 101 · message 1` });
        action.focus();
        expect(action).toHaveFocus();
        if (owner === "outside") {
          outside.focus();
          expect(outside).toHaveFocus();
        }
        rerender(rail(false));
        const panel = screen.getByRole("tabpanel", { name: "Chains" });
        expect(panel).toBeVisible();
        expect(action).not.toBeInTheDocument();
        expect(tab("Chains")).toHaveAttribute("aria-selected", "true");
        expect(owner === "outside" ? outside : panel).toHaveFocus();
      },
    );

    it.each(["blur", "background"])("leaves focus alone when refreshing Chains after %s", (mode) => {
      const { rail } = pairRail();
      const { rerender } = render(rail(true));
      const action = screen.getByRole("button", { name: "Show in table: 101 · message 1" });
      action.focus();
      expect(action).toHaveFocus();
      if (mode === "blur") action.blur();
      const active = vi.spyOn(document, "hasFocus").mockReturnValue(mode !== "background");
      try {
        rerender(rail(false));
        expect(action).not.toBeInTheDocument();
        expect(screen.getByRole("tabpanel", { name: "Chains" })).toBeVisible();
        expect(document.activeElement).toBe(document.body);
      } finally {
        active.mockRestore();
      }
    });

    it("skips hidden Chains cards and message reads across selection changes until the rail reopens", () => {
      const { data, rail } = pairRail();
      const first = data.itemsById.get(rid(1));
      if (!first) throw new Error("Missing first chain member");
      const read = vi.fn().mockReturnValue(first.message);
      Object.defineProperty(first, "message", { get: read });
      useEvtxLayoutStore.getState().setPanel("insights", false);
      render(rail(true));
      act(() => useEvtxStore.setState({ selectedRecordId: 1 }));
      expect.soft(document.getElementById(evtxRailPanelId("chains"))?.querySelector("article") ?? null).toBeNull();
      expect.soft(read).not.toHaveBeenCalled();
      expect(useEvtxLayoutStore.getState().railTab).toBe("chains");

      act(() => useEvtxLayoutStore.getState().setPanel("insights", true));
      const panel = screen.getByRole("tabpanel", { name: /^Chains/ });
      expect(within(panel).getByRole("article")).toHaveAttribute("aria-current", "true");
      expect(within(panel).getByText("message 1")).toBeVisible();
      expect(read).toHaveBeenCalled();
    });

    it("withholds steps from a retained model while the next input loads", () => {
      const panel = show({
        items: [eventItem(1, T0), eventItem(2, T0 + 1_000)], edges: fixtureEdges("exactPair"), updating: true,
      }, false);
      expect(panel.getByRole("status")).toHaveTextContent("Updating correlation");
      expect(panel.queryByRole("listitem")).toBeNull();
      expect(panel.queryByText("message 1")).toBeNull();
    });
  });

  it("restores Chains without a count or an empty-result claim when analysis is unavailable", () => {
    useEvtxLayoutStore.setState({ railTab: "chains" });
    useEvtxStore.setState({ records: [] });
    render(<EvtxInsightsRail summary={null} records={[]} />);

    expect(tab("Chains")).toHaveAttribute("aria-selected", "true");
    expect(tab("Insights")).toHaveAttribute("aria-selected", "false");
    const panel = screen.getByRole("tabpanel", { name: "Chains" });
    expect(panel).toBeVisible();
    expect(panel).toHaveTextContent("No event analysis is available. Load events to see correlation.");
    expect(panel).not.toHaveTextContent("No linked events.");
    expect(within(panel).queryByRole("button", { name: /Open in correlation view/i })).toBeNull();
  });

  it("shows the empty details prompt when Details is opened with no selection", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    fireEvent.click(tab("Details"));
    expect(screen.getByText("Select a record to view details.")).toBeInTheDocument();
  });

  describe("archived text rows", () => {
    const text: EvtxRecord = {
      ...RECORD,
      id: 2,
      originKind: "log",
      sourceLabel: "ime.log",
      channel: "ime.log",
      level: "Information",
    };
    const mixed = [RECORD, text];

    describe("Show in table from a text-log finding", () => {
      const twin = { ...text, id: 42 };
      const submitted = [text, RECORD, twin];
      const location = { source: text.sourceLabel, filePath: text.sourceLabel, lineNumber: 101, entryId: 101 };
      const citation = { ...location, archiveRecordIndex: 0 };
      const unmatched = "This log entry could not be matched to a single table row.";
      const refused = "Could not verify a single visible table row when you tried to open it.";
      const show = { name: /^Show in table\b/ };

      const findingSummary = (value: DiagnosisTextLogEvidence): DiagnosisSummary => ({
        ...SUMMARY,
        findings: [{ ...SUMMARY.findings[0], evidence: [{ kind: "textLog", value }] }],
      });

      function renderFinding(value: DiagnosisTextLogEvidence, records = submitted) {
        const summary = findingSummary(value);
        useEvtxStore.setState({
          sourceMode: "files", records: [...records].reverse(), selectedRecordId: RECORD.id,
          selectedChannels: new Set([text.channel, RECORD.channel]), timeWindow: "all",
        });
        useEvtxLayoutStore.getState().setActiveView("grouped");
        render(<button role="tab" id={evtxViewTabId("table")}>Table</button>);
        return render(<EvtxInsightsRail summary={summary} records={records} />);
      }

      it("opens the submitted archive object through a projected path without displaying its position", () => {
        renderFinding({ ...citation, source: "[redacted]", filePath: "[redacted]" });
        const card = screen.getByRole("article", { name: "Enrollment failed" });
        expect(card).not.toHaveTextContent(/archiveRecordIndex|\b0\b/);
        const button = within(card).getByRole("button", show);
        expect(button).not.toHaveAccessibleName(/archiveRecordIndex|\b0\b/);
        fireEvent.click(button);
        expect(useEvtxStore.getState().selectedRecordId).toBe(text.id);
        expect(useEvtxStore.getState().recordScope).toBeNull();
        expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "table", railTab: "details" });
        expect(tab("Table")).toHaveFocus();
      });

      it.each([
        { reason: "standalone at the same location", value: location },
        { reason: "conflicting ID", value: { ...citation, entryId: 102 } },
        { reason: "conflicting line", value: { ...citation, lineNumber: 102 } },
        { reason: "Windows event at the cited position", value: { ...citation, archiveRecordIndex: 1 } },
        { reason: "fractional position", value: { ...citation, archiveRecordIndex: 0.5 } },
        { reason: "missing position in the array", value: { ...citation, archiveRecordIndex: 2 } },
      ])("withholds the action for $reason", ({ value }) => {
        renderFinding(value, [text, RECORD]);
        const card = screen.getByRole("article", { name: "Enrollment failed" });
        expect(card).toBeVisible();
        expect(screen.queryByRole("button", show)).toBeNull();
        expect(within(card).getByText(unmatched)).toBeVisible();
      });

      it("withholds the action for matching unsafe numeric IDs", () => {
        const entryId = Number.MAX_SAFE_INTEGER + 1;
        renderFinding({ ...citation, entryId, lineNumber: 0xffff_ffff }, [{ ...text, eventRecordId: entryId }, RECORD]);
        expect(screen.queryByRole("button", show)).toBeNull();
        expect(screen.getByText(unmatched)).toBeVisible();
      });

      it.each(["same target", "reordered twins", "missing position"])("keeps focus safe after refresh with %s", (change) => {
        const { rerender } = renderFinding(citation);
        const button = screen.getByRole("button", show);
        button.focus();
        expect(button).toHaveFocus();
        const records = change === "reordered twins" ? [twin, RECORD, text] : submitted;
        rerender(<EvtxInsightsRail summary={null} records={records} pending />);
        const pending = screen.getByRole("button", show);
        expect(pending).toHaveAttribute("aria-disabled", "true");
        expect(pending).toHaveFocus();
        fireEvent.click(pending);

        const summary = findingSummary(change === "missing position" ? location : citation);
        rerender(<EvtxInsightsRail summary={summary} records={records} />);
        const card = screen.getByRole("article", { name: "Enrollment failed" });
        if (change === "missing position") {
          expect(within(card).queryByRole("button", show)).toBeNull();
        } else {
          const current = within(card).getByRole("button", show);
          expect(current).not.toHaveAttribute("aria-disabled", "true");
          if (change === "same target") expect(current).toHaveFocus();
        }
        if (change !== "same target") expect.soft(card).toHaveFocus();
        expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
        expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "grouped", railTab: "insights" });
        expect(tab("Table")).not.toHaveFocus();
      });

      it("does not transfer a pointer press across a refresh to an identically labelled archive twin", () => {
        const { rerender } = renderFinding(citation);
        const pressed = screen.getByRole("button", show);
        fireEvent.pointerDown(pressed, { pointerId: 1, button: 0, buttons: 1 });
        pressed.focus();
        const records = [twin, RECORD, text];
        rerender(<EvtxInsightsRail summary={null} records={records} pending />);
        expect(pressed).toHaveFocus();
        expect(pressed).toHaveAttribute("aria-disabled", "true");

        rerender(<EvtxInsightsRail summary={findingSummary(citation)} records={records} />);
        const replacement = screen.getByRole("button", show);
        expect.soft(pressed).not.toBeInTheDocument();
        expect(replacement).not.toHaveAttribute("aria-disabled", "true");
        fireEvent.pointerUp(replacement, { pointerId: 1, button: 0, buttons: 0 });
        // JSDOM does not synthesize a click. Deliver the outstanding activation to the pressed node.
        fireEvent.click(pressed, { detail: 1 });
        expect.soft(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
        expect.soft(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "grouped", railTab: "insights" });
        expect.soft(screen.getByRole("article", { name: "Enrollment failed" })).toHaveFocus();

        fireEvent.pointerDown(replacement, { pointerId: 2, button: 0, buttons: 1 });
        fireEvent.pointerUp(replacement, { pointerId: 2, button: 0, buttons: 0 });
        fireEvent.click(replacement, { detail: 1 });
        expect(useEvtxStore.getState().selectedRecordId).toBe(twin.id);
        expect(tab("Table")).toHaveFocus();
      });

      it("describes the refused attempt in the past after the archive row becomes visible again", () => {
        renderFinding(citation);
        const card = within(screen.getByRole("article", { name: "Enrollment failed" }));
        const channels = useEvtxStore.getState().selectedChannels;
        act(() => useEvtxStore.setState({ selectedChannels: new Set([RECORD.channel]) }));
        fireEvent.click(card.getByRole("button", show));
        expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
        expect(card.getByRole("status")).toBeVisible();

        act(() => useEvtxStore.setState({ selectedChannels: channels }));
        expect.soft(card.getByRole("status")).toHaveTextContent(refused);
        fireEvent.click(card.getByRole("button", show));
        expect(useEvtxStore.getState().selectedRecordId).toBe(text.id);
        expect(tab("Table")).toHaveFocus();
      });

      it.each(["hidden", "hidden duplicate ID", "replaced", "updating"])("leaves the view and focus unchanged when the row is %s", (state) => {
        const { rerender } = renderFinding(citation);
        const button = screen.getByRole("button", show);
        button.focus();
        expect(button).toHaveFocus();
        if (state === "updating") {
          rerender(<EvtxInsightsRail summary={null} records={submitted} pending />);
          expect(screen.getByRole("button", show)).toHaveAttribute("aria-disabled", "true");
        } else if (state === "hidden") {
          act(() => useEvtxStore.setState({ selectedChannels: new Set([RECORD.channel]) }));
        } else if (state === "hidden duplicate ID") {
          act(() => useEvtxStore.setState({ records: [twin, RECORD, text, { ...text, channel: "Hidden.log" }] }));
        } else {
          act(() => useEvtxStore.setState({ records: [twin, RECORD, { ...text }] }));
        }
        const before = useEvtxStore.getState();
        const layout = useEvtxLayoutStore.getState();
        invoke.mockClear();
        const current = screen.getByRole("button", show);
        fireEvent.click(current);
        expect(current).toHaveFocus();
        expect(useEvtxStore.getState()).toBe(before);
        expect(useEvtxLayoutStore.getState()).toBe(layout);
        expect(invoke).not.toHaveBeenCalled();
        if (state !== "updating") {
          const card = within(screen.getByRole("article", { name: "Enrollment failed" }));
          expect(card.getByRole("status")).toHaveTextContent(refused);
        }
      });
    });

    it("shows only the Windows event when Top event IDs selects zero", () => {
      const event = { ...RECORD, eventId: 0 };
      const log = { ...text, eventId: 0 };
      const records = [event, log];
      useEvtxStore.setState({
        sourceMode: "files",
        records,
        selectedChannels: new Set(records.map((row) => row.channel)),
        timeWindow: "all",
      });
      render(<EvtxInsightsRail summary={SUMMARY} records={records} />);
      const button = screen.getByRole("button", { name: "Event ID 0, 1 event" });
      const visible = () => {
        const state = useEvtxStore.getState();
        return selectVisibleRecords({ ...state, scopeRecords: state.recordScope?.records ?? null });
      };
      expect(visible()).toEqual(records);
      fireEvent.click(button);
      expect(useEvtxStore.getState().quickFilter).toMatchObject({ mode: "eventIds", query: "0", action: "show" });
      expect(visible()).toEqual([event]);
      fireEvent.click(button);
      expect(visible()).toEqual(records);
    });

    it.each([
      ["log", "Jul 29 09:15:32", "Log entry", "Jul 29 09:15:32"],
      ["log", "", "Log entry", "Time unavailable"],
      ["event", "raw-timestamp-only", "Event 0", "Time unavailable"],
    ] as const)("labels a selected %s row with source stamp '%s'", (originKind, timestamp, label, time) => {
      const row: EvtxRecord = {
        ...(originKind === "log" ? text : RECORD),
        originKind,
        eventId: 0,
        timestamp,
        timestampEpoch: null,
      };
      useEvtxStore.setState({ sourceMode: "files", records: [row], selectedRecordId: row.id, timeZoneMode: "utc" });
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={[row]} />);
      const details = within(screen.getByRole("region", { name: "Event log details" }));
      expect.soft(screen.queryByRole("tab", { name: label })).toHaveAttribute("aria-selected", "true");
      expect.soft(details.queryByText(label)).toBeVisible();
      expect.soft(details.queryByText(time)).toBeVisible();
      if (originKind === "log") expect(details.queryByText("Event 0")).toBeNull();
    });

    it("counts text separately and keeps only events in the level mix and top IDs", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed });
      render(<EvtxInsightsRail summary={SUMMARY} records={mixed} />);

      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).toHaveTextContent("Scoped to 1 visible event");
      expect.soft(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
      const mix = screen.getByRole("region", { name: "Level mix" });
      expect.soft(within(mix).getByRole("img")).toHaveAccessibleName("Error 1");
      const ids = screen.getByRole("region", { name: "Top event IDs" });
      const row = within(ids).getByRole("listitem");
      expect(row).toHaveAttribute("data-event-id", "1000");
      expect(within(row).getByRole("button", { name: "Event ID 1000, 1 event" })).toBeVisible();
    });

    it("keeps the diagnosis scope for events, archived text and open logs until a rebuild completes", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed });
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={mixed} scopeLogCount={2} />,
      );
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      const scope = "Scoped to 1 visible event, 1 visible text row, 2 open log entries";
      expect.soft(diagnosis).toHaveTextContent(scope);

      act(() => useEvtxStore.setState({ sourceMode: null, records: [] }));
      rerender(<EvtxInsightsRail summary={null} records={[]} scopeLogCount={1} pending />);
      expect.soft(diagnosis).toHaveTextContent(scope);
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={[]} scopeLogCount={1} />);
      expect.soft(diagnosis).toHaveTextContent("Scoped to 1 open log entry");
      expect(diagnosis).not.toHaveTextContent(/visible events?|visible text rows?/);
    });

    it("distinguishes unavailable event counts from a filter hiding every loaded event", () => {
      useEvtxStore.setState({ sourceMode: "files", records: [text] });
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[text]} />);
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
      expect.soft(diagnosis).not.toHaveTextContent(/\d+ visible events?/);
      expect.soft(screen.queryByRole("region", { name: "Level mix" })).toBeNull();
      expect.soft(screen.queryByRole("region", { name: "Top event IDs" })).toBeNull();

      act(() => useEvtxStore.setState({ records: mixed }));
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={[text]} />);
      expect(diagnosis).toHaveTextContent("Scoped to 0 visible events");
      expect(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
    });

    it("excludes a matching text row from Same ID and omits the card for text selections", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed, selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={mixed} />);

      expect.soft(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent(/1 occurrence\b/);
      act(() => useEvtxStore.setState({ selectedRecordId: text.id }));
      expect(screen.getByRole("region", { name: "Event log details" })).toBeVisible();
      expect(screen.queryByRole("group", { name: "Same ID" })).toBeNull();
    });
  });

  describe("restart, rebuilds and cost", () => {
    const withGap: DiagnosisSummary = {
      ...SUMMARY,
      coverageGaps: [
        { id: "g", source: "x.log", state: "absent", detail: "Not captured.", evidence: [] },
      ],
      overview: { ...SUMMARY.overview, coverageGapCount: 1 },
    };

    it("keeps the diagnosis scope unknown after a failed read and shows zero after filtering", () => {
      const coverageOnly: DiagnosisSummary = {
        ...withGap,
        findings: [],
        overview: {
          ...withGap.overview,
          outcome: "insufficientEvidence",
          headline: "The log was not captured.",
          findingCount: 0,
          actionableFindingCount: 0,
        },
      };
      useEvtxStore.setState({ sourceMode: "files", records: [] });
      const { rerender } = render(<EvtxInsightsRail summary={coverageOnly} records={[]} />);
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).not.toHaveTextContent("Scoped to 0 visible events");
      expect.soft(diagnosis).toHaveTextContent(/event count unknown/i);

      act(() => useEvtxStore.setState({ records: [RECORD] }));
      rerender(<EvtxInsightsRail summary={{ ...coverageOnly }} records={[]} />);
      expect(diagnosis).toHaveTextContent("Scoped to 0 visible events");
    });

    it("opens on Insights after a restart that left the tab on Details with nothing selected", () => {
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
      expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
    });

    it("keeps Details when it was left on a record that is still selected", () => {
      useEvtxStore.setState({ selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    });

    const firstBatch = [{ ...RECORD, id: 2, eventRecordId: 102, eventId: 1001 }];

    function mountLoadingRail() {
      useEvtxStore.setState({ sourceMode: "live", isLoading: true, records: firstBatch, selectedRecordId: null });
      return render(<EvtxInsightsRail summary={null} records={firstBatch} pending />);
    }

    it("keeps Details when Application arrives before the selected System event on refresh", () => {
      const selected = { ...RECORD, channel: "System" };
      useEvtxStore.setState({ sourceMode: "live", records: [selected], selectedRecordId: selected.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      const initial = render(<EvtxInsightsRail summary={SUMMARY} records={[selected]} />);
      expect(tab("Event 1000")).toHaveAttribute("aria-selected", "true");
      initial.unmount();
      const { rerender } = mountLoadingRail();
      expect.soft(tab("Details")).toHaveAttribute("aria-selected", "true");
      const records = [...firstBatch, { ...selected, id: 3 }];
      act(() => useEvtxStore.setState({ records, selectedRecordId: 3, isLoading: false }));
      rerender(<EvtxInsightsRail summary={SUMMARY} records={records} />);
      expect(tab("Event 1000")).toHaveAttribute("aria-selected", "true");
      expect(screen.getByRole("region", { name: "Event log details" })).toBeVisible();
    });

    it("normalizes saved Details only when loading finishes without a selection", () => {
      useEvtxLayoutStore.setState({ railTab: "details" });
      mountLoadingRail();
      expect(tab("Details")).toHaveAttribute("aria-selected", "true");
      act(() => useEvtxStore.setState({ isLoading: false }));
      expect(tab("Insights")).toHaveAttribute("aria-selected", "true");
      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    });

    it("respects an explicit return to empty Details during loading", () => {
      useEvtxLayoutStore.setState({ railTab: "details" });
      mountLoadingRail();
      fireEvent.click(tab("Insights"));
      fireEvent.click(tab("Details"));
      act(() => useEvtxStore.setState({ isLoading: false }));
      expect(tab("Details")).toHaveAttribute("aria-selected", "true");
      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    });

    it("restores the Insights scroll offset after the rail is hidden and shown again", () => {
      render(<EvtxInsightsRail summary={withGap} records={[RECORD]} />);
      const panel = document.getElementById(evtxRailPanelId("insights")) as HTMLElement;
      panel.scrollTop = 180;
      fireEvent.scroll(panel);

      act(() => useEvtxLayoutStore.getState().setPanel("insights", false));
      // A browser drops the offset of a hidden element; jsdom does not, so do it here.
      panel.scrollTop = 0;
      act(() => useEvtxLayoutStore.getState().setPanel("insights", true));

      expect(panel.scrollTop).toBe(180);
    });

    it("states the scope the shown build was made from while a rebuild is pending", () => {
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
      const three = [RECORD, { ...RECORD, id: 2 }, { ...RECORD, id: 3 }];
      rerender(<EvtxInsightsRail summary={null} records={three} pending />);

      const section = screen.getByLabelText("Operational diagnosis");
      expect(section).toHaveTextContent("Scoped to 1 visible event");
      expect(section).not.toHaveTextContent("Scoped to 3");

      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={three} />);
      expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent(
        "Scoped to 3 visible events",
      );
    });

    it("keeps partial refresh counts out of the previous diagnosis", () => {
      vi.useFakeTimers();
      try {
        useEvtxStore.setState({ sourceMode: "live" });
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
        const partial = [...firstBatch, { ...RECORD, id: 3, eventRecordId: 103, eventId: 1001 }];
        act(() => useEvtxStore.setState({ isLoading: true, records: partial }));
        for (const records of [partial, []]) {
          rerender(<EvtxInsightsRail summary={null} records={records} pending />);
          act(() => void vi.advanceTimersByTime(75));
          expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent("Scoped to 1 visible event");
          expect.soft(screen.getByRole("region", { name: "Level mix" })).toHaveTextContent("Error 1");
          expect.soft(screen.getByRole("region", { name: "Top event IDs" })).not.toHaveTextContent("1001");
        }
        const complete = [...partial, RECORD];
        act(() => useEvtxStore.setState({ isLoading: false, records: complete }));
        rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={complete} />);
        act(() => void vi.advanceTimersByTime(75));
        expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent("Scoped to 3 visible events");
        expect(screen.getByRole("region", { name: "Level mix" })).toHaveTextContent("Error 3");
        expect(screen.getByRole("region", { name: "Top event IDs" })).toHaveTextContent("1001");
      } finally {
        vi.useRealTimers();
      }
    });

    it("suppresses the Details callout while a rebuild is pending", () => {
      const evidenceSummary: DiagnosisSummary = {
        ...SUMMARY,
        findings: [
          {
            ...SUMMARY.findings[0],
            evidence: [
              {
                kind: "event",
                value: {
                  source: RECORD.sourceLabel,
                  provider: RECORD.provider,
                  eventId: RECORD.eventId,
                  recordId: RECORD.eventRecordId,
                  inputRecordIndex: 0,
                  channel: RECORD.channel,
                  machine: "[host:0123456789abcdef]",
                },
              },
            ],
          },
        ],
      };
      useEvtxStore.setState({ selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      const { rerender } = render(<EvtxInsightsRail summary={evidenceSummary} records={[RECORD]} />);
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();

      rerender(<EvtxInsightsRail summary={null} records={[RECORD]} pending />);
      expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
    });

    it("keeps the open disclosures and the scroll position across a row click and back", () => {
      render(<EvtxInsightsRail summary={withGap} records={[RECORD]} />);
      fireEvent.click(screen.getByText(/Coverage gaps/, { selector: "summary" }));
      const panel = document.getElementById(evtxRailPanelId("insights")) as HTMLElement;
      panel.scrollTop = 240;
      fireEvent.scroll(panel);

      act(() => selectRecordAndShowDetails(RECORD.id));
      expect(panel).not.toBeVisible();
      act(() => useEvtxLayoutStore.getState().setRailTab("insights"));

      expect(
        (screen.getByText(/Coverage gaps/, { selector: "summary" }).closest("details") as HTMLDetailsElement).open,
      ).toBe(true);
      expect(panel.scrollTop).toBe(240);
    });

    it("keeps showing the previous diagnosis, marked as updating, while it rebuilds", () => {
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />,
      );
      rerender(<EvtxInsightsRail summary={null} records={[RECORD]} pending />);

      expect(screen.getByText("Enrollment failed")).toBeInTheDocument();
      expect(screen.getByRole("status")).toHaveTextContent("Updating diagnosis...");
      // The previous build's count is not shown as the new build's.
      expect(tab("Insights")).toBeInTheDocument();
      expect(screen.queryByRole("tab", { name: "Insights 1" })).toBeNull();
      expect(screen.getByRole("region", { name: "Level mix" })).toBeInTheDocument();
    });

    it("drops the previous diagnosis once the build fails, and says so", () => {
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
      rerender(
        <EvtxInsightsRail
          summary={null}
          records={[RECORD]}
          error="Operational diagnosis could not be built: boom"
        />,
      );

      expect(screen.queryByText("Enrollment failed")).toBeNull();
      expect(screen.getByRole("status")).toHaveTextContent(/^Diagnosis could not be built\.$/);
    });

    it("says there is nothing to diagnose when there is no input and no build running", () => {
      render(<EvtxInsightsRail summary={null} records={[]} />);
      expect(screen.getByRole("status")).toHaveTextContent(
        "There are no events or text logs to diagnose.",
      );
    });

    it("clears record cards immediately without flashing the old set on refill", () => {
      vi.useFakeTimers();
      try {
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
        const level = () => screen.queryByRole("region", { name: "Level mix" });
        const ids = () => screen.queryByRole("region", { name: "Top event IDs" });
        expect(level()).toHaveTextContent("Error 1");
        expect(ids()).toHaveTextContent("1000");

        rerender(<EvtxInsightsRail summary={null} records={[RECORD, { ...RECORD, id: 2 }]} pending />);
        act(() => void vi.advanceTimersByTime(20));
        rerender(<EvtxInsightsRail summary={null} records={[]} />);
        expect.soft(level()).toBeNull();
        expect.soft(ids()).toBeNull();

        const replacement: EvtxRecord = { ...RECORD, id: 3, level: "Warning", eventId: 42 };
        rerender(<EvtxInsightsRail summary={null} records={[replacement]} pending />);
        expect(level()?.textContent ?? "").not.toContain("Error");
        expect(ids()?.textContent ?? "").not.toContain("1000");
        act(() => void vi.advanceTimersByTime(75));
        expect(level()).toHaveTextContent("Warning 1");
        expect(ids()).toHaveTextContent("42");
        expect(ids()).not.toHaveTextContent("1000");
      } finally {
        vi.useRealTimers();
      }
    });

    it.each([
      ["Previous event", 0],
      ["Next event", 4],
    ] as const)("uses the current visible rows for %s before the cards update", (name, expectedId) => {
      vi.useFakeTimers();
      try {
        const start = RECORD.timestampEpoch;
        if (start === null) throw new Error("Expected a timestamp for the navigation fixture");
        const records = Array.from({ length: 5 }, (_, id) => ({
          ...RECORD,
          id,
          eventRecordId: RECORD.eventRecordId + id,
          timestampEpoch: start + id * 1000,
        }));
        useEvtxStore.setState({ records, selectedRecordId: 2, timeWindow: "all" });
        useEvtxLayoutStore.setState({ railTab: "details" });
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={records} />);

        const visible = [records[0], records[2], records[4]];
        rerender(<EvtxInsightsRail summary={null} records={visible} pending />);
        fireEvent.click(screen.getByRole("button", { name }));
        expect(useEvtxStore.getState().selectedRecordId).toBe(expectedId);
      } finally {
        vi.useRealTimers();
      }
    });

    it("debounces the record-derived cards by 75 ms", () => {
      vi.useFakeTimers();
      try {
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
        const level = () => screen.getByRole("region", { name: "Level mix" });
        expect(level()).toHaveTextContent("Error 1");

        rerender(
          <EvtxInsightsRail
            summary={SUMMARY}
            records={[RECORD, { ...RECORD, id: 2, level: "Warning" }]}
          />,
        );
        expect(level()).not.toHaveTextContent("Warning");
        act(() => void vi.advanceTimersByTime(74));
        expect(level()).not.toHaveTextContent("Warning");
        act(() => void vi.advanceTimersByTime(2));
        expect(level()).toHaveTextContent("Warning 1");
      } finally {
        vi.useRealTimers();
      }
    });

    it("keeps publishing while records change continuously, so a tail cannot starve the cards", () => {
      vi.useFakeTimers();
      try {
        const make = (count: number) =>
          Array.from({ length: count }, (_, index) => ({ ...RECORD, id: index + 1 }));
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={make(1)} />);
        const level = () => screen.getByRole("region", { name: "Level mix" });
        expect(level()).toHaveTextContent("Error 1");

        // A new batch every 20 ms for 300 ms: a trailing debounce would never publish.
        for (let step = 1; step <= 15; step += 1) {
          act(() => {
            rerender(<EvtxInsightsRail summary={SUMMARY} records={make(1 + step)} />);
            vi.advanceTimersByTime(20);
          });
        }
        // Several publishes happened during the burst: the cards show a count past the first
        // batch although the records are still changing.
        const during = Number(/Error (\d+)/.exec(level().textContent ?? "")?.[1]);
        expect(during).toBeGreaterThan(1);
        expect(during).toBeLessThan(16);
        act(() => void vi.advanceTimersByTime(80));
        expect(level()).toHaveTextContent("Error 16");
      } finally {
        vi.useRealTimers();
      }
    });

    it("skips the record-derived cards while the rail is hidden", () => {
      useEvtxLayoutStore.getState().setPanel("insights", false);
      render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
      expect(screen.queryByRole("region", { name: "Level mix" })).toBeNull();

      act(() => useEvtxLayoutStore.getState().setPanel("insights", true));
      expect(screen.getByRole("region", { name: "Level mix" })).toBeInTheDocument();
    });
  });
});

/**
 * Phase 6a (#834): the rail wires the panel's two actions to the stores. These use the real stores
 * and the real layout, with only the Tauri bridge mocked.
 */
describe("EvtxInsightsRail filter actions", () => {
  const loaded: EvtxRecord[] = [1, 2, 3, 4].map((n) => ({
    ...RECORD,
    id: n,
    eventRecordId: n,
    eventId: n <= 3 ? 1000 : 2000,
    timestampEpoch: n * 1000,
  }));
  const eventRef = (recordId: number) => ({
    kind: "event" as const,
    value: { source: "sample.evtx", provider: "Example Provider", eventId: 1000, recordId, inputRecordIndex: recordId - 1 },
  });
  const citing = (title: string, ...recordIds: number[]): DiagnosisSummary => ({
    ...SUMMARY,
    findings: [{ ...SUMMARY.findings[0], title, evidence: recordIds.map(eventRef) }],
  });
  const queries = () => invoke.mock.calls.filter(([name]) => name === "evtx_query_channels");

  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
    useEvtxStore.setState({
      records: loaded,
      sourceMode: "live",
      channels: [{ name: "Application", eventCount: 4, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      selectedChannels: new Set(["Application"]),
    });
    useMarkerStore.setState({ markersByFile: new Map(), loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]) });
  });
  afterEach(cleanup);

  describe("Filter to {n} events", () => {
    const citation = (inputRecordIndex: number | null): DiagnosisSummary => ({
      ...SUMMARY,
      findings: [{
        ...SUMMARY.findings[0],
        evidence: [{ kind: "event", value: { ...eventRef(1).value, inputRecordIndex } }],
      }],
    });

    it("focuses the card citing the selected twin when two findings share an ID", async () => {
      const first = { ...loaded[0], activityId: "activity-1" };
      const second = { ...first, id: 2, activityId: "activity-2", message: SUMMARY.findings[0].summary };
      const records = [first, second];
      const summary = {
        ...SUMMARY,
        findings: [citation(0).findings[0], citation(1).findings[0]],
        overview: { ...SUMMARY.overview, findingCount: 2, actionableFindingCount: 2 },
      };
      useEvtxStore.setState({ records });
      render(<EvtxInsightsRail summary={summary} records={records} />);
      act(() => selectRecordAndShowDetails(second.id));
      fireEvent.click(screen.getByRole("button", { name: /Part of finding/ }));
      const cards = screen.getAllByRole("article", { name: SUMMARY.findings[0].title });
      expect(cards).toHaveLength(2);
      await waitFor(() => expect(cards[1]).toHaveFocus());
      fireEvent.click(within(cards[1]).getByRole("button", { name: /Filter to 1 event/ }));
      expect([...(useEvtxStore.getState().recordScope?.records ?? [])]).toEqual([second]);
    });

    it("does not move focus into a replacement diagnosis that reuses the finding ID", async () => {
      const { rerender } = render(<EvtxInsightsRail summary={citation(0)} records={loaded} />);
      act(() => selectRecordAndShowDetails(loaded[0].id));
      fireEvent.click(screen.getByRole("button", { name: /Part of finding/ }));
      rerender(<EvtxInsightsRail summary={citation(0)} records={loaded} />);
      const insights = tab("Insights 1");
      insights.focus();
      await act(async () => {
        await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
      });
      expect(insights).toHaveFocus();
    });

    it("links only the submitted event past a hidden and a skipped display twin", () => {
      const cited = loaded[0];
      const hidden = { ...cited, id: 5 };
      const skipped = { ...cited, id: 6 };
      useEvtxStore.setState({ records: [hidden, skipped, cited] });
      render(<EvtxInsightsRail summary={citation(1)} records={[skipped, cited]} navigationRecords={[cited]} />);
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.records.size).toBe(1);
      expect(scope?.records.has(cited)).toBe(true);
      act(() => selectRecordAndShowDetails(cited.id));
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();
      for (const twin of [hidden, skipped]) {
        act(() => useEvtxStore.setState({ selectedRecordId: twin.id }));
        expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
      }
    });

    it("withholds both links when a unique display match has no submitted index", () => {
      render(<EvtxInsightsRail summary={citation(null)} records={loaded} />);
      expect(screen.queryByRole("button", { name: /Filter to/ })).toBeNull();
      act(() => selectRecordAndShowDetails(loaded[0].id));
      expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
    });

    it("keeps both finding actions after canceling a source picker with unchanged inputs", () => {
      render(<EvtxInsightsRail summary={citation(0)} records={loaded} />);
      act(() => { useEvtxStore.getState().beginSourceOpen().finish(); });
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      expect(useEvtxStore.getState().recordScope?.records.has(loaded[0])).toBe(true);
      act(() => selectRecordAndShowDetails(loaded[0].id));
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();
    });

    it("keeps the old citation disabled after a reorder even before pending is published", () => {
      vi.useFakeTimers();
      try {
        const summary = citation(0);
        const { rerender } = render(<EvtxInsightsRail summary={summary} records={loaded} />);
        const link = () => screen.getByRole("button", { name: /Filter to 1 event/ });
        expect(link()).not.toHaveAttribute("aria-disabled");
        const reordered = [...loaded].reverse();
        rerender(<EvtxInsightsRail summary={summary} records={reordered} />);
        expect(link()).toHaveAttribute("aria-disabled", "true");
        act(() => void vi.advanceTimersByTime(75));
        fireEvent.click(link());
        expect(useEvtxStore.getState().recordScope).toBeNull();
        act(() => selectRecordAndShowDetails(loaded[0].id));
        expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
      } finally {
        vi.useRealTimers();
      }
    });

    it("scopes the view to the events the finding names, keeps its title, and shows the Table", () => {
      useEvtxLayoutStore.getState().setActiveView("grouped");
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 1, 3)} records={loaded} />);

      fireEvent.click(screen.getByRole("button", { name: /Filter to 2 events/ }));

      const scope = useEvtxStore.getState().recordScope;
      expect(scope).toMatchObject({ kind: "finding", title: "Enrollment failed" });
      expect([...(scope?.records ?? [])]).toEqual([loaded[0], loaded[2]]);
      expect(useEvtxLayoutStore.getState().activeView).toBe("table");
      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    });

    it("sends no query: a record scope is local to the loaded events", async () => {
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 1)} records={loaded} />);
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      await act(async () => {
        await Promise.resolve();
      });
      expect(queries()).toHaveLength(0);
      expect(useEvtxStore.getState().isLoading).toBe(false);
    });

    it("keeps the finding's title in the scope when a rebuilt diagnosis drops the finding", () => {
      const { rerender } = render(
        <EvtxInsightsRail summary={citing("Enrollment failed", 1, 2)} records={loaded} />,
      );
      fireEvent.click(screen.getByRole("button", { name: /Filter to 2 events/ }));
      // The scoped rebuild finds nothing actionable.
      rerender(
        <EvtxInsightsRail
          summary={{ ...SUMMARY, findings: [], overview: { ...SUMMARY.overview, actionableFindingCount: 0 } }}
          records={[loaded[0], loaded[1]]}
        />,
      );
      expect(screen.queryByRole("button", { name: /Filter to/ })).toBeNull();
      expect(useEvtxStore.getState().recordScope?.title).toBe("Enrollment failed");
    });

    it("does not switch views when the store refuses the scope", () => {
      useEvtxLayoutStore.getState().setActiveView("grouped");
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 1)} records={loaded} />);
      act(() => useEvtxStore.setState({ isLoading: true }));
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      expect(useEvtxStore.getState().recordScope).toBeNull();
      expect(useEvtxLayoutStore.getState().activeView).toBe("grouped");
    });

    it("keeps what each cited event named, so a later change to the records is counted by event", async () => {
      // The two Application rows share coordinates. Only the second is cited.
      const a = { ...RECORD, id: 1, eventRecordId: 11, channel: "System", sourceLabel: "System.evtx" };
      const b1 = { ...RECORD, id: 2, eventRecordId: 12, sourceLabel: "x1.evtx" };
      const b2 = { ...RECORD, id: 3, eventRecordId: 12, sourceLabel: "x2.evtx" };
      const both = [a, b1, b2];
      const ref = (row: EvtxRecord, inputRecordIndex: number | null) => ({
        kind: "event" as const,
        value: { provider: row.provider, eventId: row.eventId, recordId: row.eventRecordId, source: row.sourceLabel, inputRecordIndex },
      });
      useEvtxStore.setState({
        records: both,
        channels: [
          { name: "Application", eventCount: 2, sourceType: "live" },
          { name: "System", eventCount: 1, sourceType: "live" },
        ],
        loadedChannels: new Set(["Application", "System"]),
        selectedChannels: new Set(["Application", "System"]),
      });
      invoke.mockImplementation(async (name: string, args?: Record<string, unknown>) =>
        name === "evtx_clear_channel" ? { channel: args?.channel, result: { status: "cleared" } } : null,
      );
      const summary: DiagnosisSummary = {
        ...SUMMARY,
        findings: [{ ...SUMMARY.findings[0], evidence: [ref(a, 0), ref(b2, 2), ref(b1, null)] }],
      };
      render(<EvtxInsightsRail summary={summary} records={both} />);

      fireEvent.click(screen.getByRole("button", { name: /Filter to 2 events/ }));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.references).toEqual([[a], [b2]]);
      expect(scope?.counts).toMatchObject({ notLoaded: 0, ambiguous: 0, unattributed: 1 });

      await act(async () => {
        await useEvtxStore.getState().clearChannel("Application", true);
      });
      const after = useEvtxStore.getState().recordScope;
      expect([...(after?.records ?? [])]).toEqual([a]);
      expect(after?.references).toEqual([[a], []]);
      expect(after?.counts).toMatchObject({ notLoaded: 1, ambiguous: 0, unattributed: 1 });
    });

    it("replaces a scope that was already set", () => {
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 2)} records={loaded} />);
      act(() => {
        useEvtxStore.getState().setRecordScope({
          kind: "finding",
          title: "Older",
          records: new Set([loaded[3]]),
          counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
        });
      });
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      expect(useEvtxStore.getState().recordScope?.title).toBe("Enrollment failed");
      expect([...(useEvtxStore.getState().recordScope?.records ?? [])]).toEqual([loaded[1]]);
    });
  });

  it("waits for a fresh summary after the submitted array changes", async () => {
    const summary = citing("Enrollment failed", 1);
    const replacement = [...loaded];
    const { rerender } = render(<EvtxInsightsRail summary={summary} records={loaded} />);
    const link = () => screen.getByRole("button", { name: /Filter to 1 event/ });
    expect(link()).not.toHaveAttribute("aria-disabled", "true");
    rerender(<EvtxInsightsRail summary={summary} records={replacement} />);
    expect(link()).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(link());
    expect(useEvtxStore.getState().recordScope).toBeNull();
    rerender(<EvtxInsightsRail summary={{ ...summary }} records={replacement} />);
    await waitFor(() => expect(link()).not.toHaveAttribute("aria-disabled", "true"));
    fireEvent.click(link());
    expect(useEvtxStore.getState().recordScope?.references).toEqual([[loaded[0]]]);
  });

  describe("Top event IDs", () => {
    const row = (name: string) => screen.getByRole("button", { name });
    const quick = () => useEvtxStore.getState().quickFilter;

    it("keeps retained record cards read-only until the replacement diagnosis arrives", async () => {
      const next = [{ ...RECORD, eventId: 42 }];
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      const original = quick();
      rerender(<EvtxInsightsRail summary={null} records={next} pending />);
      const top = screen.getByRole("region", { name: "Top event IDs" });
      fireEvent.click(within(top).getByText("1000"));
      expect(quick()).toEqual(original);
      expect(top).toHaveAttribute("aria-busy", "true");
      expect(screen.getByRole("region", { name: "Level mix" })).toHaveAttribute("aria-busy", "true");
      expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-disabled", "true");
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={next} />);
      expect(screen.queryByRole("button", { name: "Event ID 1000, 3 events" })).toBeNull();
      const fresh = await screen.findByRole("button", { name: "Event ID 42, 1 event" });
      expect(screen.getByRole("region", { name: "Top event IDs" })).not.toHaveAttribute("aria-busy");
      fireEvent.click(fresh);
      expect(quick()).toMatchObject({ mode: "eventIds", query: "42" });
    });

    it("allows the first batch of event IDs while the first diagnosis builds", () => {
      render(<EvtxInsightsRail summary={null} records={loaded} pending />);
      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(quick()).toMatchObject({ mode: "eventIds", query: "1000" });
    });

    it("preserves the focused ID when the first diagnosis arrives", () => {
      const { rerender } = render(<EvtxInsightsRail summary={null} records={loaded} pending />);
      const button = row("Event ID 1000, 3 events");
      button.focus();
      rerender(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      expect(button).toHaveFocus();
    });

    it("disables old IDs while the first diagnosis is still receiving batches", () => {
      vi.useFakeTimers();
      try {
        const { rerender } = render(<EvtxInsightsRail summary={null} records={loaded} pending />);
        const original = quick();
        rerender(<EvtxInsightsRail summary={null} records={[{ ...RECORD, eventId: 42 }]} pending />);
        const top = screen.getByRole("region", { name: "Top event IDs" });
        fireEvent.click(within(top).getByText("1000"));
        expect(quick()).toEqual(original);
        expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-disabled", "true");
        act(() => void vi.advanceTimersByTime(75));
        fireEvent.click(row("Event ID 42, 1 event"));
        expect(quick()).toMatchObject({ mode: "eventIds", query: "42" });
      } finally {
        vi.useRealTimers();
      }
    });

    it.each([
      { id: 1000, name: "Event ID 1000, 3 events" },
      { id: 2000, name: "Event ID 2000, 1 event" },
    ])("keeps keyboard focus while applying and clearing ID $id", ({ id, name }) => {
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      const button = row(name);
      button.focus();
      fireEvent.click(button);
      const filtered = loaded.filter((record) => record.eventId === id);
      rerender(<EvtxInsightsRail summary={null} records={filtered} pending />);
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute("aria-disabled", "true");
      fireEvent.click(button);
      expect(quick().query).toBe(String(id));
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={filtered} />);
      expect(button).toHaveFocus();
      expect(button).not.toHaveAttribute("aria-disabled");
      fireEvent.click(button);
      expect(quick().query).toBe("");
      rerender(<EvtxInsightsRail summary={null} records={loaded} pending />);
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute("aria-disabled", "true");
      fireEvent.click(button);
      expect(quick().query).toBe("");
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={loaded} />);
      expect(row(name)).toBe(button);
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute("aria-pressed", "false");
      expect(button).not.toHaveAttribute("aria-disabled");
    });

    it("applies the ID as an Event IDs quick filter that shows matches, without a query", async () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 1000, 3 events"));

      expect(quick()).toMatchObject({ mode: "eventIds", action: "show", query: "1000" });
      expect(useEvtxStore.getState().quickFilterDraft).toBeNull();
      await act(async () => {
        await Promise.resolve();
      });
      expect(queries()).toHaveLength(0);
      expect(useEvtxStore.getState().isLoading).toBe(false);
    });

    it("presses the row of the ID it applied, and clears the filter on a second click", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-pressed", "true");
      expect(row("Event ID 2000, 1 event")).toHaveAttribute("aria-pressed", "false");

      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(quick().query).toBe("");
      expect(quick().mode).toBe("eventIds");
      expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-pressed", "false");
    });

    it("replaces the quick filter that was there, keeping its scope, case and highlight settings", () => {
      act(() => {
        useEvtxStore.getState().setQuickFilter({
          ...DEFAULT_QUICK_FILTER,
          mode: "allWords",
          action: "hide",
          query: "noise words",
          scope: "visibleColumns",
          caseSensitive: true,
          highlight: false,
        });
      });
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 2000, 1 event"));
      expect(quick()).toEqual({
        mode: "eventIds",
        action: "show",
        query: "2000",
        scope: "visibleColumns",
        caseSensitive: true,
        highlight: false,
      });
    });

    it("discards a quick filter that was typed but not applied, and shows the ID instead", () => {
      act(() => {
        useEvtxStore.getState().setQuickFilter({ ...DEFAULT_QUICK_FILTER, mode: "fieldQuery", query: "level:erro" });
      });
      expect(useEvtxStore.getState().quickFilterDraft?.query).toBe("level:erro");
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(useEvtxStore.getState().quickFilterDraft).toBeNull();
      expect(quick()).toMatchObject({ mode: "eventIds", query: "1000" });
    });
  });

  describe("text logs", () => {
    const panelText = () => screen.getByLabelText("Operational diagnosis");

    it("says they are not scoped when the visible events are fewer than the loaded ones", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scopeLogCount={2} />);
      expect(panelText()).toHaveTextContent("Scoped to 2 visible events");
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
    });

    it("says nothing when every loaded event is visible, text logs or not", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} scopeLogCount={2} />);
      expect(panelText()).toHaveTextContent("Scoped to 4 visible events");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });

    it("keeps the open-log scope warning tied to the completed diagnosis across a brush change", () => {
      const narrowed = [loaded[1]];
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={narrowed} scopeLogCount={2} />,
      );
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      act(() => useEvtxStore.setState({ timeRange: { startMs: 2000, endMs: 3000 } }));
      rerender(<EvtxInsightsRail summary={null} records={narrowed} scopeLogCount={1} pending />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      const brushed = { ...SUMMARY };
      rerender(<EvtxInsightsRail summary={brushed} records={narrowed} scopeLogCount={1} />);
      expect(panelText()).toHaveTextContent("Scoped to 1 visible event, 1 open log entry");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
      act(() => useEvtxStore.setState({ timeRange: null }));
      rerender(<EvtxInsightsRail summary={null} records={narrowed} scopeLogCount={2} pending />);
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={narrowed} scopeLogCount={2} />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
    });

    it("states, with the build it came from, what the session held and how many events were loaded", () => {
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scopeLogCount={2} />,
      );
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      // The counts belong to the build, as the scope count does: new counts with the same summary do
      // not rewrite what that build was given.
      act(() => useEvtxStore.setState({ records: loaded.slice(0, 2) }));
      rerender(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scopeLogCount={0} />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      // A new build is made with what is true now: two events loaded, two visible, so nothing narrowed.
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={loaded.slice(0, 2)} scopeLogCount={2} />);
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });
  });
});

describe("soleQuickFilterEventId and quickFilterAfterEventIdClick", () => {
  const filter = (overrides: Partial<EvtxQuickFilter>): EvtxQuickFilter => ({
    ...DEFAULT_QUICK_FILTER,
    ...overrides,
  });

  it("names the one ID an Event IDs show filter has, and no other", () => {
    expect(soleQuickFilterEventId(filter({ mode: "eventIds", query: "4624" }))).toBe(4624);
    expect(soleQuickFilterEventId(filter({ mode: "eventIds", query: " 4624 " }))).toBe(4624);
    for (const query of ["4624,4625", "4620-4630", "4624 x", "", "abc"]) {
      expect(soleQuickFilterEventId(filter({ mode: "eventIds", query })), query).toBeNull();
    }
    expect(soleQuickFilterEventId(filter({ mode: "eventIds", query: "4624", action: "hide" }))).toBeNull();
    expect(soleQuickFilterEventId(filter({ mode: "oneString", query: "4624" }))).toBeNull();
  });

  it("replaces the filter with the ID, keeping the settings, and clears only the query on a repeat", () => {
    const shown = filter({ mode: "multipleWords", action: "hide", query: "noise", caseSensitive: true });
    expect(quickFilterAfterEventIdClick(shown, shown, 7036)).toEqual({
      ...shown,
      mode: "eventIds",
      action: "show",
      query: "7036",
    });
    const applied = filter({ mode: "eventIds", query: "7036", caseSensitive: true });
    expect(quickFilterAfterEventIdClick(applied, applied, 7036)).toEqual({ ...applied, query: "" });
    expect(quickFilterAfterEventIdClick(applied, applied, 7040)).toMatchObject({ query: "7040" });
  });

  it("clears the applied ID without discarding the edited scope, case or highlighting", () => {
    const applied = filter({ mode: "eventIds", query: "1000", scope: "allColumns", caseSensitive: false, highlight: true });
    const shown = filter({
      mode: "fieldQuery", query: "level:erro", action: "hide",
      scope: "visibleColumns", caseSensitive: true, highlight: false,
    });
    expect(quickFilterAfterEventIdClick(applied, shown, 1000)).toEqual({
      ...shown, mode: "eventIds", action: "show", query: "",
    });
  });

  it("takes the settings from the filter being edited when it differs from the applied one", () => {
    const applied = filter({ mode: "eventIds", query: "1", highlight: true });
    const shown = filter({ mode: "fieldQuery", query: "level:erro", highlight: false });
    expect(quickFilterAfterEventIdClick(applied, shown, 2)).toMatchObject({ query: "2", highlight: false });
  });
});
