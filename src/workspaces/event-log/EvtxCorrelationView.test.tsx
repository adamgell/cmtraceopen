/**
 * The Correlation view. The shapes come from the parser crate's own reducer
 * (`__fixtures__/correlation-edges.json`); synthetic edges cover what the engine cannot yet produce
 * (a long exact chain, a candidate chain, a missing edge total). The shared data is built with the
 * real chain model and handed to the view through its provider, so the hook is not under test here
 * (useEvtxCorrelation.test.tsx has it).
 */
import { Profiler } from "react";
import { requireFixture } from "../../test-utils/require-fixture";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { deferred } from "../../test-utils/deferred";
import { tokens } from "@fluentui/react-components";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

const indexBuilds = vi.hoisted(() => vi.fn());
vi.mock("./evtx-insights-data", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./evtx-insights-data")>();
  return {
    ...actual,
    buildEvidenceIndex: (...args: Parameters<typeof actual.buildEvidenceIndex>) => {
      indexBuilds();
      return actual.buildEvidenceIndex(...args);
    },
  };
});

import { contrastRatio } from "../../lib/color-contrast";
import { getAllThemes } from "../../lib/themes";
import { useMarkerStore } from "../../stores/marker-store";
import { useUiStore } from "../../stores/ui-store";
import EvtxCorrelationView, { CORRELATION_ANNOUNCE_MS } from "./EvtxCorrelationView";
import { scopeFailureText } from "./evtx-correlation-actions";
import viewSource from "./EvtxCorrelationView.tsx?raw";
import { buildCorrelationChains } from "./evtx-correlation-chains";
import { classifyCoverageGaps } from "./evtx-correlation-gaps";
import { linkPartnerCounts } from "./evtx-origin-links";
import { conflictingOriginIds } from "./evtx-correlation-load";
import { originLookup } from "./evtx-origin-scope";
import { openCorrelationView, useEvtxCorrelationStore } from "./evtx-correlation-store";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { pickRailTextColors } from "./evtx-rail-text";
import { useEvtxStore } from "./evtx-store";
import { allGroupKeys } from "./evtx-filter";
import { EvtxTimeline } from "./EvtxTimeline";
import { TIME_RANGE_SEPARATOR } from "./evtx-time";
import { buildEvtxVisualTokens, resolveToken } from "./evtx-visual-tokens";
import {
  EvtxCorrelationProvider,
  UNAVAILABLE_CORRELATION,
  type EvtxCorrelationData,
} from "./useEvtxCorrelation";
import {
  T0,
  eventItem,
  fixtureEdges,
  idsOf,
  makeCounts,
  makeData,
  numberOf,
  recordFor,
  rid,
  synthetic,
  type DataOptions,
} from "./evtx-correlation-test-fixtures";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineCorrelationEdge, type TimelineItem, type UnplacedItem } from "./unified-timeline";

const NO_UNPROVEN_CLAIM = /not placed|no timeline position|without a timeline position|no timestamp/i;

function show(data: EvtxCorrelationData, nearby?: readonly TimelineItem[]) {
  const view = (value: EvtxCorrelationData) => (
    <EvtxCorrelationProvider value={value}>
      <EvtxCorrelationView nearby={nearby} />
    </EvtxCorrelationProvider>
  );
  const result = render(view(data));
  return { ...result, update: (next: EvtxCorrelationData) => result.rerender(view(next)) };
}

/** An exact pair (1, 2), an ambiguous group of three (3 to 5), a candidate pair and a blocked pair. */
function mixedData(extra: Partial<DataOptions> = {}): EvtxCorrelationData {
  const edges = [
    ...fixtureEdges("pairAndGroupDisjoint"),
    ...fixtureEdges("secondaryPair", 10),
    ...fixtureEdges("gappedPair", 20),
  ];
  const items = idsOf(edges).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000));
  return makeData({ items, edges, ...extra });
}

function pairData(extra: Partial<DataOptions> = {}): EvtxCorrelationData {
  const edges = fixtureEdges("exactPair");
  const data = makeData({
    items: [eventItem(1, T0, "error", "first failed"), eventItem(2, T0 + 6_000, "info", "second ok")],
    edges,
    ...extra,
  });
  return { ...data, inputRecords: useEvtxStore.getState().records };
}

function positionedPairData(inputRecords: readonly ReturnType<typeof recordFor>[]): EvtxCorrelationData {
  const items = inputRecords.map(({ eventRecordId, timestampEpoch }, inputOrdinal) => {
    const item = eventItem(eventRecordId, timestampEpoch);
    if (item.origin.kind !== "event") throw new Error("Expected event fixture");
    return { ...item, origin: { ...item.origin, inputOrdinal } };
  });
  return { ...pairData({ items }), inputRecords };
}

function seedStore(records: EvtxRecord[] = []) {
  useEvtxStore.getState().reset();
  useEvtxStore.setState({ records, isLoading: false, timeZoneMode: "utc" });
}

const rows = () => screen.getAllByRole("option");
const rowTitles = () => rows().map((row) => row.getAttribute("data-chain-id"));
const status = () => screen.getByTestId("correlation-action-status");
const announcer = () => screen.getByTestId("correlation-announcer");
const alertText = () => screen.getByTestId("correlation-action-alert");

beforeEach(() => {
  localStorage.clear();
  useUiStore.setState({ themeId: "light" });
  useEvtxCorrelationStore.setState({ selectedChainId: null, unplacedOpen: false });
  useEvtxLayoutStore.setState({ activeView: "correlation" });
  seedStore();
  vi.mocked(writeText).mockReset();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

function watchConsoleErrors() {
  const errors = vi.spyOn(console, "error");
  onTestFinished(() => { errors.mockRestore(); });
  return errors;
}

function pressEnter(button: HTMLElement) {
  if (fireEvent.keyDown(button, { key: "Enter", code: "Enter" })) {
    // jsdom does not dispatch the native keyboard click.
    fireEvent.click(button, { detail: 0 });
  }
  fireEvent.keyUp(button, { key: "Enter", code: "Enter" });
}

/** Log lines with no timestamp, as the engine lists them. */
function unplacedLog(n: number): UnplacedItem {
  return {
    reason: "missingTimestamp",
    message: `line ${n}`,
    origin: {
      kind: "log",
      file: "C:\\Logs\\IntuneManagementExtension.log",
      component: null,
      line: n,
      source: "writer.cpp",
      machine: null,
      bundle: null,
      recordId: n,
    },
  };
}
const unplacedItems = (count: number) => Array.from({ length: count }, (_, i) => unplacedLog(i + 1));
const slider = () => screen.getByRole("slider", { name: "Zoom window of the lane plot" });
const axisLabels = () =>
  Array.from((document.querySelector("[data-axis]") as HTMLElement).children).map((node) => node.textContent);
const pinned = () => document.querySelectorAll("[data-pinned]").length;

describe("the overview strip in the view (spec 8.11)", () => {
  it("sits between the header (with its legend) and the lane plot, above the plot", () => {
    show(mixedData());
    const legend = screen.getByTestId("correlation-legend");
    const overview = screen.getByTestId("correlation-overview");
    const plot = screen.getByTestId("lane-plot");
    expect(legend.compareDocumentPosition(overview) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(overview.compareDocumentPosition(plot) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    // The marker-shape legend is in the detail header, as spec 8.11 places it.
    expect(legend).toHaveTextContent("Event");
    expect(legend).toHaveTextContent("Log line");
  });

  it("is not drawn before the entries are read, where there is no plot either", () => {
    show(pairData({ hasItems: false, stage: "edgesOnly" }));
    expect(screen.queryByTestId("correlation-overview")).toBeNull();
    expect(screen.queryByRole("slider")).toBeNull();
  });

  it("draws a bar for every chain with a position, and the selected chain's solid", () => {
    show(mixedData());
    const bars = document.querySelectorAll("[data-bar]");
    expect(bars).toHaveLength(rows().length);
    expect(document.querySelectorAll('[data-bar][data-selected="true"]')).toHaveLength(1);
  });

  it("describes both nonlinking groups as rows when the selected group has no position", () => {
    const ambiguous = fixtureEdges("pairAndGroupDisjoint").filter((edge) => edge.strength === "ambiguous");
    const data = makeData({
      edges: [...ambiguous, ...fixtureEdges("gappedPair", 20)],
      items: idsOf(ambiguous).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000)),
    });
    const blocked = requireFixture(requireFixture(data.model).chains.find((row) => row.strength === "coverageBlocked"));
    useEvtxCorrelationStore.setState({ selectedChainId: blocked.id });
    show(data);

    expect(screen.getByText(/chains . strongest first/i)).toHaveTextContent(
      /^0 chains.*1 ambiguous group.*1 coverage[ -]blocked group/i,
    );
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", blocked.id);
    const overview = screen.getByTestId("correlation-overview");
    const bars = overview.querySelectorAll("[data-bar]");
    expect(bars).toHaveLength(1);
    expect(bars[0]).toHaveAttribute("data-strength", "ambiguous");
    expect(overview).not.toHaveTextContent(/chain|link/i);
    expect(within(overview).getByTestId("overview-undrawn")).toHaveTextContent(
      "1 row has no loaded timeline position and is not drawn here.",
    );
    expect(within(overview).getByRole("img")).toHaveAccessibleName(
      "Span of 1 row. The selected row has no loaded timeline position, so there is no zoom window.",
    );
  });

  it("starts at the chain's default window, which the plot also uses", () => {
    show(mixedData());
    const before = axisLabels();
    expect(slider().getAttribute("aria-valuetext")).toMatch(/ to .*, 10 s wide$/);
    expect(before).toHaveLength(5);
    expect(screen.getByTestId("lane-plot")).toBeInTheDocument();
  });

  it("sets the lane window: moving the band pins the entries it leaves outside, and Home brings them back", () => {
    show(mixedData());
    const initial = axisLabels();
    expect(pinned()).toBe(0);
    for (let press = 0; press < 5; press += 1) fireEvent.keyDown(slider(), { key: "ArrowRight" });
    expect(axisLabels()).not.toEqual(initial);
    expect(pinned()).toBeGreaterThan(0);
    fireEvent.keyDown(slider(), { key: "Home" });
    expect(axisLabels()).toEqual(initial);
    expect(pinned()).toBe(0);
  });

  it("widens the lane window with Shift+Right, which the plot's ticks show, and cannot narrow below 10 s", () => {
    show(mixedData());
    const initial = axisLabels();
    fireEvent.keyDown(slider(), { key: "ArrowLeft", shiftKey: true });
    expect(slider().getAttribute("aria-valuetext")).toMatch(/, 10 s wide$/);
    expect(axisLabels()).toEqual(initial);
    fireEvent.keyDown(slider(), { key: "ArrowRight", shiftKey: true });
    // The first chain's window starts at the strip's start, so only its end can grow: 11 s.
    expect(slider().getAttribute("aria-valuetext")).toMatch(/, 11 s wide$/);
    expect(axisLabels()).not.toEqual(initial);
  });

  it("keeps the same chain's zoom through a visit to Not placed", () => {
    show(mixedData({ unplacedList: { items: unplacedItems(1), total: 1 } }));
    const list = screen.getByRole("listbox");
    const initial = axisLabels();
    for (let press = 0; press < 3; press += 1) fireEvent.keyDown(slider(), { key: "ArrowRight" });
    const moved = axisLabels();
    const band = slider().getAttribute("aria-valuetext");
    expect(moved).not.toEqual(initial);

    fireEvent.keyDown(list, { key: "End" });
    expect(screen.getByTestId("unplaced-pane")).toBeInTheDocument();
    expect(screen.queryByRole("slider")).toBeNull();
    fireEvent.keyDown(list, { key: "Home" });
    expect(axisLabels()).toEqual(moved);
    expect(slider().getAttribute("aria-valuetext")).toBe(band);

    fireEvent.keyDown(list, { key: "ArrowDown" });
    expect(slider().getAttribute("aria-valuetext")).not.toBe(band);
    fireEvent.keyDown(list, { key: "Home" });
    expect(axisLabels()).toEqual(initial);
  });

  it("starts the next chain from its own default, and so does coming back", () => {
    show(mixedData());
    const first = slider().getAttribute("aria-valuetext");
    for (let press = 0; press < 3; press += 1) fireEvent.keyDown(slider(), { key: "ArrowRight" });
    const moved = slider().getAttribute("aria-valuetext");
    expect(moved).not.toBe(first);
    fireEvent.click(requireFixture(rows()[1]));
    const second = slider().getAttribute("aria-valuetext");
    expect(second).not.toBe(moved);
    fireEvent.click(requireFixture(rows()[0]));
    expect(slider().getAttribute("aria-valuetext")).toBe(first);
  });

  it("follows the refreshed default after Escape cancels a band drag", () => {
    const edges = [...fixtureEdges("exactPair"), ...fixtureEdges("exactPair", 10)];
    const data = (start: number, builtFor: string) => makeData({
      edges, builtFor,
      items: [eventItem(1, start), eventItem(2, start + 1_000),
        eventItem(11, T0 + 20_000), eventItem(12, T0 + 21_000)],
    });
    const view = show(data(T0, "session:1"));
    const box = slider();
    box.getBoundingClientRect = () => new DOMRect(0, 0, 720, 48);
    const body = requireFixture(box.querySelector('[data-part="body"]'));
    const initial = axisLabels();
    fireEvent.pointerDown(body, { clientX: 100, button: 0, buttons: 1, isPrimary: true, pointerId: 1 });
    fireEvent.pointerMove(box, { clientX: 220, buttons: 1, pointerId: 1 });
    expect(axisLabels()).not.toEqual(initial);
    expect(fireEvent.keyDown(box, { key: "Escape" })).toBe(false);
    fireEvent.pointerUp(box, { clientX: 220, button: 0, pointerId: 1 });
    expect(axisLabels()).toEqual(initial);
    // The old range still fits, so clamping cannot account for the change.
    view.update(data(T0 - 2_000, "session:2"));
    expect(slider()).toHaveAttribute("aria-valuenow", String(T0 - 6_500));
    expect(axisLabels()).not.toEqual(initial);
  });

  it("resets the zoom when a different analysis reuses the same chain ID", () => {
    const { update } = show(mixedData({ builtFor: "work:a:1" }));
    const selected = () => screen.getByRole("option", { selected: true }).getAttribute("data-chain-id");
    const id = selected();
    const initial = axisLabels();
    const band = slider().getAttribute("aria-valuetext");
    for (let press = 0; press < 3; press += 1) fireEvent.keyDown(slider(), { key: "ArrowRight" });
    expect(axisLabels()).not.toEqual(initial);
    expect(slider().getAttribute("aria-valuetext")).not.toBe(band);

    update(mixedData({ builtFor: "work:b:1" }));
    expect(selected()).toBe(id);
    expect.soft(axisLabels()).toEqual(initial);
    expect(slider().getAttribute("aria-valuetext")).toBe(band);
  });

  it("shows the new analysis's default window from its first commit", () => {
    const snapshot = () => ({ ticks: axisLabels(), band: slider().getAttribute("aria-valuetext") });
    const commits: ReturnType<typeof snapshot>[] = [];
    const view = (builtFor: string) => (
      <EvtxCorrelationProvider value={mixedData({ builtFor })}>
        <Profiler id="correlation" onRender={() => { commits.push(snapshot()); }}>
          <EvtxCorrelationView />
        </Profiler>
      </EvtxCorrelationProvider>
    );
    const { rerender } = render(view("work:a:1"));
    const initial = snapshot();
    fireEvent.keyDown(slider(), { key: "ArrowRight" });
    const moved = snapshot();
    expect(moved.ticks).not.toEqual(initial.ticks);
    expect(moved.band).not.toBe(initial.band);

    commits.length = 0;
    rerender(view("work:a:2"));
    expect(commits[0]).toEqual(moved);
    expect(snapshot()).toEqual(moved);

    commits.length = 0;
    rerender(view("work:b:1"));
    expect(commits[0]).toEqual(initial);
  });

  it("retires a pending band press when the analysis changes and keeps keyboard focus", () => {
    const { update } = show(mixedData({ builtFor: "work:a:1" }));
    const initial = axisLabels();
    const box = slider();
    box.getBoundingClientRect = () => new DOMRect(0, 0, 720, 48);
    const body = requireFixture(box.querySelector('[data-part="body"]'));
    fireEvent.pointerDown(body, { clientX: 100, button: 0, buttons: 1, isPrimary: true, pointerId: 1 });
    expect(box).toHaveFocus();

    update(mixedData({ builtFor: "work:a:2" }));
    // An equivalent revision keeps the press active, so arrow keys are still ignored.
    expect(fireEvent.keyDown(slider(), { key: "ArrowRight" })).toBe(true);
    expect(axisLabels()).toEqual(initial);

    update(mixedData({ builtFor: "work:b:1" }));
    expect(slider()).toHaveFocus();
    fireEvent.pointerMove(slider(), { clientX: 220, buttons: 1, pointerId: 1 });
    const afterMove = axisLabels();
    expect.soft(afterMove).toEqual(initial);
    expect.soft(fireEvent.keyDown(slider(), { key: "ArrowRight" })).toBe(false);
    const afterKey = axisLabels();
    expect(afterKey).not.toEqual(afterMove);
    fireEvent.pointerUp(slider(), { clientX: 220, button: 0, pointerId: 1 });
    expect(axisLabels()).toEqual(afterKey);
    expect(slider()).toHaveFocus();
  });

  it("keeps the band, in absolute time, through a live rebuild of the same chain", () => {
    const view = show(mixedData());
    for (let press = 0; press < 3; press += 1) fireEvent.keyDown(slider(), { key: "ArrowRight" });
    const moved = slider().getAttribute("aria-valuetext");
    const movedAxis = axisLabels();
    const edges = [...fixtureEdges("pairAndGroupDisjoint"), ...fixtureEdges("secondaryPair", 10), ...fixtureEdges("gappedPair", 20)];
    const items = idsOf(edges).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000 + (numberOf(id) > 20 ? 10_000 : 0)));
    view.update(makeData({ edges, items, builtFor: "session:2" }));
    expect(axisLabels()).toEqual(movedAxis);
    expect(slider().getAttribute("aria-valuetext")).toBe(moved);
  });

  it.each(["owned", "outside"] as const)("respects slider focus when zoom disappears on a live refresh (%s)", (mode) => {
    render(<button type="button">Outside Correlation</button>);
    const outside = screen.getByRole("button", { name: "Outside Correlation" });
    const { update } = show(mixedData());
    const band = slider();
    band.focus();
    expect(band).toHaveFocus();
    if (mode === "outside") outside.focus();
    update(makeData({ items: [], edges: [], builtFor: "session:2" }));
    expect(band).not.toBeInTheDocument();
    const empty = screen.getByText("No correlation chains were found in this session.");
    expect(mode === "outside" ? outside : empty).toHaveFocus();
  });

  it("withholds zoom and lane ticks when the same chain loses every position", () => {
    const edges = [...fixtureEdges("exactPair"), ...fixtureEdges("exactPair", 10)];
    const other = [eventItem(11, T0 + 20_000), eventItem(12, T0 + 21_000)];
    const view = show(makeData({ edges, items: [eventItem(1, T0), eventItem(2, T0 + 1_000), ...other] }));
    const selected = () => screen.getByRole("option", { selected: true }).getAttribute("data-chain-id");
    const id = selected();
    const before = axisLabels();
    fireEvent.keyDown(slider(), { key: "ArrowRight" });
    expect(axisLabels()).not.toEqual(before);
    slider().focus();
    expect(slider()).toHaveFocus();

    view.update(makeData({
      edges, items: other, builtFor: "session:2",
      scan: { state: "incomplete" }, unplaced: { scanComplete: false },
    }));
    expect(selected()).toBe(id);
    expect(screen.getByTestId("partial-notice")).toBeInTheDocument();
    expect(document.querySelectorAll("[data-bar]")).toHaveLength(1);
    expect.soft(screen.queryByRole("slider")).toBeNull();
    expect(screen.getByRole("listbox")).toHaveFocus();
    expect.soft(document.querySelectorAll("[data-axis] > *")).toHaveLength(0);
    expect(screen.getByRole("img", { name: /selected row has no loaded timeline position/i })).toBeInTheDocument();
    view.update(makeData({
      edges, items: [eventItem(1, T0), eventItem(2, T0 + 1_000), ...other], builtFor: "session:3",
    }));
    expect(selected()).toBe(id);
    expect(slider()).toBeInTheDocument();
    expect(axisLabels()).toEqual(before);
  });

  it("writes nothing to the time range, whatever is done on the band", () => {
    const timeRange = { startMs: T0, endMs: T0 + 30_000 };
    useEvtxStore.setState({ timeRange });
    const original = useEvtxStore.getState().setTimeRange;
    const spy = vi.fn(original);
    useEvtxStore.setState({ setTimeRange: spy as typeof original });
    try {
      show(mixedData());
      for (const key of ["ArrowRight", "ArrowLeft", "Home", "Escape"]) {
        fireEvent.keyDown(slider(), { key });
        expect(useEvtxStore.getState().timeRange).toEqual(timeRange);
      }
      expect(spy).not.toHaveBeenCalled();
    } finally {
      useEvtxStore.setState({ setTimeRange: original });
    }
  });

  it("is untouched by the unplaced items, which are never positioned on any timeline", () => {
    const without = show(mixedData());
    const barsWithout = Array.from(document.querySelectorAll("[data-bar]")).map((bar) => bar.outerHTML);
    const markersWithout = Array.from(document.querySelectorAll("[data-marker]")).map((marker) => marker.getAttribute("data-marker"));
    expect(barsWithout.length).toBeGreaterThan(0);
    expect(markersWithout.length).toBeGreaterThan(0);
    without.unmount();
    show(mixedData({ unplacedList: { items: unplacedItems(5), total: 5 } }));
    expect(Array.from(document.querySelectorAll("[data-bar]")).map((bar) => bar.outerHTML)).toEqual(barsWithout);
    expect(Array.from(document.querySelectorAll("[data-marker]")).map((marker) => marker.getAttribute("data-marker"))).toEqual(markersWithout);
    expect(screen.getByTestId("lane-plot").textContent).not.toMatch(/IntuneManagementExtension/);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    expect(screen.getByTestId("unplaced-pane")).toBeInTheDocument();
    expect(screen.queryByTestId("correlation-overview")).toBeNull();
    expect(screen.queryByTestId("lane-plot")).toBeNull();
    expect(document.querySelectorAll("[data-bar], [data-marker]")).toHaveLength(0);
  });
});

describe("Not placed in Correlation", () => {
  it("requires Full before copying Not placed source metadata", async () => {
    vi.mocked(writeText).mockResolvedValue(undefined);
    show(pairData({ unplacedList: { items: [unplacedLog(7)], total: 1 } }));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    const pane = within(screen.getByTestId("unplaced-pane"));
    await copyFull(pane.getByRole("button", { name: "Copy as text" }));
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith(expect.stringContaining("(line 7)"));
  });

  it("keeps a newer Not placed request made during the first commit", () => {
    const original = { ...recordFor(3), timestampEpoch: null };
    const records = [recordFor(1), recordFor(2), original];
    seedStore(records);
    const origin = eventItem(3, T0).origin;
    if (origin.kind !== "event") throw new Error("Expected event fixture");
    const item: UnplacedItem = {
      reason: "missingTimestamp",
      origin: { ...origin, inputOrdinal: 2 },
      message: "Message omitted by the preview limit",
      messageProjected: true,
    };
    const data = pairData({ builtFor: "session:1", unplacedList: { items: [item], total: 1 } });
    render(
      <EvtxCorrelationProvider value={data}>
        <Profiler id="correlation" onRender={(_, phase) => {
          if (phase === "mount") useEvtxCorrelationStore.getState().showUnplaced();
        }}>
          <EvtxCorrelationView messageSource={{ key: "session:1", records, entries: [] }} />
        </Profiler>
      </EvtxCorrelationProvider>,
    );

    const option = screen.getByRole("option", { name: /^Not placed/ });
    expect.soft(useEvtxCorrelationStore.getState().unplacedOpen).toBe(true);
    expect.soft(option).toHaveAttribute("aria-selected", "true");
    expect.soft(screen.getByRole("listbox")).toHaveAttribute("aria-activedescendant", option.id);
    const pane = screen.getByTestId("unplaced-pane");
    fireEvent.click(within(pane).getByRole("button", { name: "Show full message" }));
    expect(within(pane).getByRole("region", { name: "Full message" })).toHaveTextContent(original.message);
  });

  it.each(["copy", "open", "outside", "dialog"] as const)("respects pane action focus across sessions (%s)", async (target) => {
    render(<button type="button">Outside Correlation</button>);
    const outside = screen.getByRole("button", { name: "Outside Correlation" });
    const session = (builtFor: string) => pairData({
      builtFor,
      unplacedList: {
        total: 1,
        items: [{
          reason: "missingTimestamp", message: "message 7",
          origin: {
            kind: "log", file: "C:\\Logs\\IntuneManagementExtension.log", line: 7, recordId: 7,
            source: "writer.cpp", component: null, machine: null, bundle: null,
          },
        }],
      },
    });
    const { update } = show(session("session:1"));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    const name = target === "open" ? /^Open in Log Viewer:/ : "Copy as text";
    const action = within(screen.getByTestId("unplaced-pane")).getByRole("button", { name });
    action.focus();
    expect(action).toHaveFocus();
    if (target === "outside") outside.focus();
    const refresh = () => update(session("other:1"));
    if (target === "dialog") await refreshWithCopyChoice(action, refresh);
    else refresh();
    expect(target === "outside" ? outside : screen.getByRole("listbox")).toHaveFocus();
  });

  it.each(["region", "hide", "outside"] as const)("withdraws stale original text and respects focus on refresh (%s)", (target) => {
    render(<button type="button">Outside Correlation</button>);
    const outside = screen.getByRole("button", { name: "Outside Correlation" });
    const original = { ...recordFor(3), timestampEpoch: null };
    const records = [recordFor(1), recordFor(2), original];
    seedStore(records);
    const item = {
      reason: "missingTimestamp" as const,
      origin: { ...eventItem(3, T0).origin, inputOrdinal: 2 },
      message: "Message omitted by the preview limit",
      messageProjected: true,
    };
    const data = { ...pairData({ builtFor: "session:1" }), unplacedList: { items: [item], total: 1 } };
    const view = (key: string, updating = false, value: EvtxCorrelationData = data) => (
      <EvtxCorrelationProvider value={{ ...value, updating }}>
        <EvtxCorrelationView messageSource={{ key, records, entries: [] }} />
      </EvtxCorrelationProvider>
    );
    const { rerender } = render(view("session:1"));
    const list = screen.getByRole("listbox");
    const option = within(list).getByRole("option", { name: /^Not placed \(1\)/ });
    fireEvent.keyDown(list, { key: "End" });
    expect(option).toHaveAttribute("aria-selected", "true");
    expect(list).toHaveAttribute("aria-activedescendant", option.id);
    expect(screen.queryByTestId("lane-plot")).toBeNull();
    const expand = { name: "Show full message" };
    for (const stale of [view("session:1", true), view("session:2")]) {
      rerender(view("session:1"));
      fireEvent.click(screen.getByRole("button", expand));
      const region = screen.getByRole("region", { name: "Full message" });
      const hide = screen.getByRole("button", { name: "Hide full message" });
      expect(region).toHaveTextContent(original.message);
      const owner = target === "hide" ? hide : region;
      owner.focus();
      expect(owner).toHaveFocus();
      if (target === "outside") outside.focus();
      rerender(stale);
      expect(region).not.toBeInTheDocument();
      expect(hide).not.toBeInTheDocument();
      expect(target === "outside" ? outside : list).toHaveFocus();
      expect(screen.getByText(item.message)).toBeVisible();
      expect(screen.queryByRole("button", expand)).toBeNull();
      expect(document.body.textContent).not.toContain(original.message);
    }
    rerender(view("session:1"));
    const button = screen.getByRole("button", expand);
    button.focus();
    expect(fireEvent.keyDown(button, { key: "Escape" })).toBe(false);
    expect(list).toHaveFocus();
    fireEvent.keyDown(list, { key: "ArrowUp" });
    expect(screen.queryByTestId("unplaced-pane")).toBeNull();
    expect(screen.getByTestId("lane-plot")).toBeInTheDocument();

    fireEvent.keyDown(list, { key: "End" });
    fireEvent.click(screen.getByRole("button", expand));
    const owner = target === "hide"
      ? screen.getByRole("button", { name: "Hide full message" })
      : screen.getByRole("region", { name: "Full message" });
    owner.focus();
    expect(owner).toHaveFocus();
    if (target === "outside") outside.focus();
    rerender(view("session:2", false, makeData({ items: [], edges: [], builtFor: "session:2" })));
    expect(screen.queryByRole("listbox")).toBeNull();
    const empty = screen.getByText("No correlation chains were found in this session.");
    if (target === "outside") expect(outside).toHaveFocus();
    else expect([empty, screen.getByTestId("correlation-view")]).toContain(document.activeElement);
  });

  it("announces once when an empty Not placed list returns the operator to a chain", () => {
    vi.useFakeTimers();
    const { update } = show(pairData({ builtFor: "session:1", unplacedList: { items: unplacedItems(1), total: 1 } }));
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    expect(screen.getByTestId("unplaced-pane")).toBeInTheDocument();
    const empty = { items: [], total: 0 };
    update(pairData({ builtFor: "session:2", unplacedList: empty }));
    expect(screen.queryByTestId("unplaced-pane")).toBeNull();
    expect(screen.getByRole("option", { selected: true })).toHaveAccessibleName(/^Exact/);
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent("Nothing is listed under Not placed any more, showing a chain");
    update(pairData({ builtFor: "session:3", unplacedList: empty }));
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).not.toHaveTextContent(/Not placed/);
  });

  describe("Not placed loss announcements", () => {
    const notice = "Nothing is listed under Not placed any more";
    const one = { items: unplacedItems(1), total: 1 };
    const none = { items: [], total: 0 };
    const settle = () => act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    const open = () => {
      fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
      expect(screen.getByTestId("unplaced-pane")).toBeInTheDocument();
    };

    it("announces a confirmed empty Not placed pane once while chain edges are partial", () => {
      vi.useFakeTimers();
      const initial = pairData({ builtFor: "session:1", unplacedList: one });
      const { update } = show(initial);
      open();
      update(pairData({
        builtFor: "session:2", unplacedList: none, unplaced: { unplacedListComplete: true },
        totalEdges: 2, edgeState: { error: "edges down", complete: false },
        scan: { state: "complete" }, updating: false,
      }));
      expect(screen.queryByTestId("unplaced-pane")).toBeNull();
      expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", requireFixture(initial.model?.chains[0]).id);
      settle();
      expect.soft(announcer().textContent).toBe(`1 chain. Correlation edges are partial. ${notice}, showing a chain`);
      update(pairData({ builtFor: "session:3", unplacedList: none }));
      settle();
      expect(announcer()).toHaveTextContent(/^1 chain$/);
    });

    it.each(["returns", "automatic", "explicit"] as const)("closes a confirmed empty pane without discarding a chain missing from partial edges (%s)", mode => {
      vi.useFakeTimers();
      const first = fixtureEdges("exactPair");
      const edges = [...first, ...fixtureEdges("exactPair", 10)];
      const firstItems = [eventItem(1, T0), eventItem(2, T0 + 1_000)];
      const items = [...firstItems, eventItem(11, T0 + 20_000), eventItem(12, T0 + 21_000)];
      const initial = makeData({ edges, items, builtFor: "session:1", unplacedList: one });
      const { update } = show(initial);
      const wanted = requireFixture(initial.model?.chains[1]);
      fireEvent.click(requireFixture(rows()[1]));
      open();
      expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);

      update(makeData({
        edges: first, items: firstItems, totalEdges: 2, builtFor: "session:2",
        edgeState: { error: "edges down", complete: false },
        unplacedList: none, unplaced: { unplacedListComplete: true },
        scan: { state: "complete" }, updating: false,
      }));
      expect.soft(useEvtxCorrelationStore.getState().unplacedOpen).toBe(false);
      expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);
      expect(screen.queryByRole("option", { selected: true })).toBeNull();
      if (mode !== "returns") {
        const complete = makeData({ edges: first, items: firstItems, builtFor: "session:3", unplacedList: none });
        const replacement = requireFixture(complete.model?.chains[0]).id;
        expect(replacement).not.toBe(wanted.id);
        update(complete);
        const selected = screen.getByRole("option", { selected: true });
        expect(selected).toHaveAttribute("data-chain-id", replacement);
        expect(announcer()).not.toHaveTextContent(notice);
        if (mode === "explicit") fireEvent.click(selected);
        settle();
        expect.soft(announcer().textContent).toBe(mode === "explicit" ? "1 chain" : `1 chain. ${notice}, showing a chain`);
        update(makeData({ edges: first, items: firstItems, builtFor: "session:4", unplacedList: none }));
        settle();
        expect(announcer()).toHaveTextContent(/^1 chain$/);
        return;
      }
      settle();
      expect.soft(announcer().textContent).toBe(`1 chain. Correlation edges are partial. ${notice}`);
      update(makeData({ edges, items, builtFor: "session:2", unplacedList: none }));
      settle();
      expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", wanted.id);
      expect(announcer()).toHaveTextContent(/^2 chains$/);
    });

    it("names no replacement when no chains remain", () => {
      vi.useFakeTimers();
      const { update } = show(makeData({ items: [], edges: [], builtFor: "session:1", unplacedList: one }));
      open();
      update(makeData({ items: [], edges: [], builtFor: "session:2", unplacedList: none }));
      expect(screen.queryByRole("listbox")).toBeNull();
      settle();
      expect(announcer()).toHaveTextContent(notice);
      expect(announcer()).not.toHaveTextContent(/showing/i);
    });

    it("retires the notice when the analysis ends before publication", () => {
      vi.useFakeTimers();
      const { update } = show(pairData({ builtFor: "session:1", unplacedList: one }));
      open();
      update(pairData({ builtFor: "session:2", unplacedList: none }));
      update(UNAVAILABLE_CORRELATION);
      settle();
      update(pairData({ builtFor: "session:3", unplacedList: none }));
      settle();
      expect(announcer()).toHaveTextContent(/^1 chain$/);
    });

    it.each([
      ["work:a:3", true],
      ["work:b:1", false],
    ] as const)("scopes pending loss to its analysis on refresh to %s", (builtFor, sameAnalysis) => {
      vi.useFakeTimers();
      const { update } = show(pairData({ builtFor: "work:a:1", unplacedList: one }));
      open();
      update(pairData({ builtFor: "work:a:2", unplacedList: none }));
      update(pairData({ builtFor, unplacedList: none }));
      settle();
      if (sameAnalysis) expect(announcer()).toHaveTextContent(notice);
      else expect(announcer()).toHaveTextContent(/^1 chain$/);
    });

    it("drops the pending notice when items return before publication", () => {
      vi.useFakeTimers();
      const { update } = show(pairData({ builtFor: "session:1", unplacedList: one }));
      open();
      update(pairData({ builtFor: "session:2", unplacedList: none }));
      expect(screen.queryByTestId("unplaced-pane")).toBeNull();
      update(pairData({ builtFor: "session:3", unplacedList: one }));
      settle();
      expect(screen.getByRole("option", { name: /^Not placed/ })).toBeVisible();
      expect(announcer()).toHaveTextContent(/^1 chain$/);
      update(pairData({ builtFor: "session:4", unplacedList: none }));
      settle();
      expect(announcer()).not.toHaveTextContent(notice);
    });

    it("retires a pending Not placed loss when the fallback chain opens externally", () => {
      vi.useFakeTimers();
      const { update } = show(pairData({ builtFor: "session:1", unplacedList: one }));
      open();
      const next = pairData({ builtFor: "session:2", unplacedList: none });
      update(next);
      const replacement = requireFixture(next.model?.chains[0]).id;
      expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", replacement);
      expect(announcer()).not.toHaveTextContent(notice);
      act(() => openCorrelationView(replacement));
      settle();
      expect.soft(announcer()).toHaveTextContent(/^1 chain$/);
      update(pairData({ builtFor: "session:3", unplacedList: none }));
      settle();
      expect(announcer()).toHaveTextContent(/^1 chain$/);

      update(pairData({ builtFor: "session:4", unplacedList: one }));
      open();
      update(pairData({ builtFor: "session:5", unplacedList: none }));
      settle();
      expect(announcer()).toHaveTextContent(`1 chain. ${notice}, showing a chain`);
    });

    it("announces a second loss after the operator reopens the pane", () => {
      vi.useFakeTimers();
      const { update } = show(pairData({ builtFor: "session:1", unplacedList: one }));
      open();
      update(pairData({ builtFor: "session:2", unplacedList: none }));
      settle();
      expect(announcer()).toHaveTextContent(`1 chain. ${notice}, showing a chain`);
      update(pairData({ builtFor: "session:3", unplacedList: one }));
      open();
      expect(announcer()).not.toHaveTextContent(notice);
      update(mixedData({ builtFor: "session:4", unplacedList: none }));
      settle();
      expect(announcer()).toHaveTextContent(/^2 chains/);
      expect(announcer()).toHaveTextContent(`${notice}, showing a chain`);
      update(mixedData({ builtFor: "session:5", unplacedList: none }));
      settle();
      expect(announcer()).not.toHaveTextContent(notice);
    });
  });

  it("can open an unknown count even when the model has no chains", () => {
    show({ ...makeData({ items: [], edges: [] }), unplacedList: { items: [], total: null } });
    fireEvent.click(screen.getByRole("option", { name: /^Not placed \(count unknown\)/ }));
    expect(screen.getByTestId("unplaced-pane")).toHaveTextContent("is not known");
    expect(screen.getAllByRole("status")).toHaveLength(2);
  });
});

describe("without a model", () => {
  it("says there is no analysis when none exists, and claims nothing", () => {
    show(UNAVAILABLE_CORRELATION);
    expect(screen.getByTestId("correlation-view")).toHaveTextContent("No event analysis is available");
    expect(announcer()).toHaveTextContent("No event analysis is available");
    expect(screen.queryByRole("listbox")).toBeNull();
    expect(document.body.textContent).not.toMatch(/\b0 chains\b/);
  });

  it("says edges are being read while a session is built, never '0 chains'", () => {
    show({ ...UNAVAILABLE_CORRELATION, stage: "pending" });
    expect(screen.getByTestId("correlation-view")).toHaveTextContent("Reading correlation edges");
    expect(announcer()).toHaveTextContent("Reading correlation edges");
    expect(document.body.textContent).not.toMatch(/\b0 chains\b/);
  });

  it.each(["owned", "outside", "blur", "background", "moved while pending", "empty to error"] as const)(
    "respects focus when a new arrival removes Retry without activation (%s)",
    (mode) => {
      const retry = vi.fn();
      const pending = { ...UNAVAILABLE_CORRELATION, stage: "pending" as const, retry };
      render(<button type="button">Outside Correlation</button>);
      const outside = screen.getByRole("button", { name: "Outside Correlation" });
      const { update } = show(pairData());
      screen.getByRole("listbox").focus();
      const active = vi.spyOn(document, "hasFocus").mockReturnValue(true);
      try {
        if (mode === "empty to error") {
          update(makeData({ items: [], edges: [], builtFor: "session:2" }));
          expect(screen.getByText("No correlation chains were found in this session.")).toHaveFocus();
        }
        update({ ...pending, error: "boom" });
        const button = screen.getByRole("button", { name: "Retry" });
        expect(button).toHaveFocus();
        if (mode === "outside") outside.focus();
        if (mode === "blur") button.blur();
        if (mode === "background") active.mockReturnValue(false);

        update(pending);
        expect(button).not.toBeInTheDocument();
        expect(retry).not.toHaveBeenCalled();
        if (mode === "moved while pending") outside.focus();
        active.mockReturnValue(true);
        update(makeData({ items: [], edges: [], builtFor: "session:3" }));
        const empty = screen.getByText("No correlation chains were found in this session.");
        if (mode === "owned" || mode === "empty to error") expect(empty).toHaveFocus();
        else if (mode === "outside" || mode === "moved while pending") expect(outside).toHaveFocus();
        else expect(document.activeElement).toBe(document.body);
      } finally {
        active.mockRestore();
      }
    },
  );

  it("keeps keyboard focus through a first-build retry and repeated failure", () => {
    const retry = vi.fn();
    const pending = { ...UNAVAILABLE_CORRELATION, stage: "pending" as const, retry };
    const retryButton = () => screen.getByRole("button", { name: "Retry" });
    render(<button type="button">Outside Correlation</button>);
    const outside = screen.getByRole("button", { name: "Outside Correlation" });
    const { update } = show(pending);
    outside.focus();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();

    update({ ...pending, error: "boom" });
    expect(screen.getByRole("alert")).toHaveTextContent("Correlation could not be built: boom");
    expect(outside).toHaveFocus();
    retryButton().focus();
    pressEnter(retryButton());
    expect(retry).toHaveBeenCalledTimes(1);

    update(pending);
    const focused = requireFixture(document.activeElement);
    expect(screen.getByTestId("correlation-view").contains(focused)).toBe(true);
    if (focused !== screen.queryByRole("button", { name: "Retry" })) {
      expect(focused).toHaveTextContent("Reading correlation edges");
    }

    update({ ...pending, error: "still down" });
    expect(screen.getByRole("alert")).toHaveTextContent("Correlation could not be built: still down");
    expect(retryButton()).toHaveFocus();
    pressEnter(retryButton());
    expect(retry).toHaveBeenCalledTimes(2);

    update(pending);
    outside.focus();
    update({ ...pending, error: "failed again" });
    expect(outside).toHaveFocus();
  });
});

describe("the chain list (spec 8.11)", () => {
  it.each([2, 0])("counts %i linked chains separately from nonlinking groups", (count) => {
    const data = count === 2 ? mixedData() : mixedData({
      edges: [
        ...fixtureEdges("pairAndGroupDisjoint").filter((edge) => edge.strength === "ambiguous"),
        ...fixtureEdges("gappedPair", 20),
      ],
    });
    show(data);
    const heading = screen.getByText(/chains . strongest first/i);
    expect(heading).toBeVisible();
    for (const summary of [heading, announcer()]) {
      expect(summary).toHaveTextContent(new RegExp(`^${count} chains`, "i"));
      expect(summary).toHaveTextContent(/1 ambiguous group/i);
      expect(summary).toHaveTextContent(/1 coverage[ -]blocked group/i);
    }
    expect(rows()).toHaveLength(count + 2);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    expect(rows()[count + 1]).toHaveAttribute("aria-selected", "true");
  });

  it.each(["owned", "outside", "blur", "background", "moved while pending", "direct"] as const)(
    "respects listbox focus when a pending update returns no chains (%s)",
    (mode) => {
      render(<button type="button">Outside Correlation</button>);
      const outside = screen.getByRole("button", { name: "Outside Correlation" });
      const { update } = show(pairData());
      const list = screen.getByRole("listbox");
      list.focus();
      expect(list).toHaveFocus();
      if (mode === "outside") outside.focus();
      if (mode === "blur") list.blur();
      const active = vi.spyOn(document, "hasFocus").mockReturnValue(mode !== "background");
      try {
        if (mode === "direct") {
          update({ ...pairData(), updating: true });
        } else {
          update({ ...UNAVAILABLE_CORRELATION, stage: "pending" });
          expect(list).not.toBeInTheDocument();
        }
        if (mode === "moved while pending") outside.focus();
        update(makeData({ items: [], edges: [], builtFor: "session:2" }));
        const empty = screen.getByText("No correlation chains were found in this session.");
        if (mode === "owned" || mode === "direct") expect(empty).toHaveFocus();
        else if (mode === "outside" || mode === "moved while pending") expect(outside).toHaveFocus();
        else expect(document.activeElement).toBe(document.body);
      } finally {
        active.mockRestore();
      }
    },
  );

  it("lists the rows in the model's own order, strongest first, in a labelled listbox", () => {
    const data = mixedData();
    show(data);
    const listbox = screen.getByRole("listbox", { name: "Correlation chains, strongest first" });
    expect(listbox).toBeInTheDocument();
    expect(rowTitles()).toEqual(requireFixture(data.model).chains.map((chain) => chain.id));
    const strengths = rows().map((row) => row.querySelector("[data-strength-badge]")?.getAttribute("data-strength-badge"));
    expect(strengths).toEqual(requireFixture(data.model).chains.map((chain) => chain.strength));
    expect(strengths).toEqual([...strengths].sort((a, b) => order(a) - order(b)));
    expect(screen.getByText(/Chains . strongest first/i)).toBeInTheDocument();
  });

  it("does not re-sort what the model ordered", () => {
    const data = mixedData();
    const reversedTitles = [...requireFixture(data.model).chains].map((chain) => chain.title).sort().reverse();
    show(data);
    const shown = rows().map((row) => row.getAttribute("data-chain-id"));
    expect(shown).toEqual(requireFixture(data.model).chains.map((chain) => chain.id));
    // The model's order is by strength, which is not the alphabetical order of the titles.
    expect(requireFixture(data.model).chains.map((chain) => chain.title)).not.toEqual(reversedTitles);
  });

  it("shows each row's badge, entry count from ALL members, title and span", () => {
    show(pairData());
    const row = requireFixture(rows()[0]);
    expect(within(row).getByText("Exact")).toBeInTheDocument();
    expect(within(row).getByText("2 entries")).toBeInTheDocument();
    expect(within(row).getByText("101 · first failed")).toBeInTheDocument();
    expect(within(row).getByText(/^10:20:00.10:20:06$/)).toBeInTheDocument();
  });

  it("names each option from its title, strength and entry count, and tells two untitled rows apart (P7)", () => {
    // Counts-only: no item was read, so both exact pairs are untitled.
    const edges = [...fixtureEdges("exactPair"), ...fixtureEdges("exactPair", 10)];
    const data = makeData({ items: [], edges, hasItems: false, stage: "edgesOnly" });
    show(data);
    const names = rows().map((row) => row.getAttribute("aria-label"));
    expect(rows().map((row) => row.textContent)).toEqual([expect.stringContaining("Untitled chain"), expect.stringContaining("Untitled chain")]);
    expect(new Set(names).size).toBe(2);
    const [first, second] = requireFixture(data.model).chains;
    expect(names).toEqual([
      `Exact, Untitled chain ${requireFixture(first).id}, 2 entries, partial`,
      `Exact, Untitled chain ${requireFixture(second).id}, 2 entries, partial`,
    ]);
    // The accessible name is what a screen reader reads, and what getByRole finds.
    expect(screen.getByRole("option", { name: requireFixture(names[1]) })).toBe(rows()[1]);
  });

  it("names a titled option by its title, and a partial one as partial", () => {
    show(pairData());
    expect(requireFixture(rows()[0]).getAttribute("aria-label")).toBe("Exact, 101 · first failed, 2 entries");
    cleanup();
    show(makeData({ items: [eventItem(1, T0)], edges: fixtureEdges("exactPair") }));
    expect(requireFixture(rows()[0]).getAttribute("aria-label")).toBe("Exact, 101 · message 1, 2 entries, partial");
  });

  it("selects the first chain by default and writes it to the transient store", async () => {
    const data = mixedData();
    show(data);
    expect(rows()[0]).toHaveAttribute("aria-selected", "true");
    expect(rows().filter((row) => row.getAttribute("aria-selected") === "true")).toHaveLength(1);
    await waitFor(() => expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(requireFixture(data.model?.chains[0]).id));
  });

  it("keeps a newer explicit chain request made during the first commit", () => {
    const data = mixedData();
    const wanted = requireFixture(data.model?.chains[1]);
    render(
      <EvtxCorrelationProvider value={data}>
        <Profiler id="correlation" onRender={(_, phase) => {
          if (phase === "mount") useEvtxCorrelationStore.getState().selectChain(wanted.id);
        }}>
          <EvtxCorrelationView />
        </Profiler>
      </EvtxCorrelationProvider>,
    );

    expect.soft(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);
    expect.soft(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", wanted.id);
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(requireFixture(wanted.title));
  });

  it("honours a chain selected from outside the view", () => {
    const data = mixedData();
    const wanted = requireFixture(data.model?.chains[2]).id;
    useEvtxCorrelationStore.setState({ selectedChainId: wanted });
    show(data);
    expect(rows()[2]).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("listbox")).toHaveAttribute("aria-activedescendant", requireFixture(rows()[2]).id);
  });

  it("scrolls only the chain list on remount and reorder", () => {
    const data = mixedData();
    const model = requireFixture(data.model);
    const lastIndex = model.chains.length - 1;
    const selected = requireFixture(model.chains[lastIndex]);
    const content = (value: EvtxCorrelationData | null) => (
      <>
        <button type="button">Outside the chain list</button>
        <div data-testid="correlation-scroll-ancestor">
          {value && <EvtxCorrelationProvider value={value}><EvtxCorrelationView /></EvtxCorrelationProvider>}
        </div>
      </>
    );
    const view = render(content(data));
    fireEvent.click(requireFixture(rows()[lastIndex]));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(selected.id);
    view.rerender(content(null));
    const focusTarget = screen.getByRole("button", { name: "Outside the chain list" });
    focusTarget.focus();
    const ancestor = screen.getByTestId("correlation-scroll-ancestor");
    ancestor.scrollTop = 17;

    let selectedOffset = 110;
    const isListbox = (element: Element) => element.getAttribute("role") === "listbox";
    const height = vi.spyOn(Element.prototype, "clientHeight", "get")
      .mockImplementation(function (this: Element) { return isListbox(this) ? 100 : 0; });
    const border = vi.spyOn(Element.prototype, "clientTop", "get")
      .mockImplementation(function (this: Element) { return isListbox(this) ? 4 : 0; });
    const rect = vi.spyOn(Element.prototype, "getBoundingClientRect")
      .mockImplementation(function (this: Element) {
        if (isListbox(this)) return new DOMRect(0, 100, 200, 112);
        const list = this.closest<HTMLElement>('[role="listbox"]');
        const offset = this.hasAttribute("data-unplaced-option") ? 210
          : this.getAttribute("data-chain-id") === selected.id ? selectedOffset : null;
        return list && offset !== null
          ? new DOMRect(0, 104 + offset - list.scrollTop, 200, 20)
          : new DOMRect();
      });
    const prototype = HTMLElement.prototype;
    const original = Object.getOwnPropertyDescriptor(prototype, "scrollIntoView");
    const scroll = vi.fn(() => { ancestor.scrollTop += 10; });
    Object.defineProperty(prototype, "scrollIntoView", { configurable: true, value: scroll });

    try {
      view.rerender(content(data));
      const list = screen.getByRole("listbox");
      expect(requireFixture(rows()[lastIndex])).toHaveAttribute("aria-selected", "true");
      // The inner viewport is 104–204. The row ends at 234.
      expect.soft(list.scrollTop).toBe(30);
      expect.soft(ancestor.scrollTop).toBe(17);
      expect(focusTarget).toHaveFocus();

      ancestor.scrollTop = 17;
      list.scrollTop = 65;
      selectedOffset = 45;
      const chains = [...model.chains.slice(0, -2), selected, requireFixture(model.chains[lastIndex - 1])];
      const reordered = { ...data, model: { ...model, chains } };
      view.rerender(content(reordered));
      expect(requireFixture(rows()[lastIndex - 1])).toHaveAttribute("data-chain-id", selected.id);
      // Reordering puts the row's top at 84, twenty pixels above the viewport.
      expect.soft(list.scrollTop).toBe(45);
      expect.soft(ancestor.scrollTop).toBe(17);
      expect(focusTarget).toHaveFocus();

      const withProgress = (checkedIds: number): EvtxCorrelationData => ({
        ...reordered,
        stage: "scanning",
        updating: true,
        nextScan: {
          state: "running", progress: { checkedIds, totalIds: 4, retainedItems: checkedIds },
          stoppedBy: null, error: null,
        },
      });
      view.rerender(content(withProgress(1)));
      list.scrollTop = 80;
      view.rerender(content(withProgress(2)));
      expect(screen.getByTestId("correlation-updating")).toHaveTextContent("2 of 4");
      expect(list.scrollTop).toBe(80);
      expect(focusTarget).toHaveFocus();
      expect(scroll).not.toHaveBeenCalled();

      view.rerender(content({ ...reordered, unplacedList: { items: unplacedItems(1), total: 1 } }));
      const option = within(list).getByRole("option", { name: /^Not placed/ });
      list.focus();
      fireEvent.keyDown(list, { key: "End" });
      expect(list).toHaveFocus();
      expect(option).toHaveAttribute("aria-selected", "true");
      expect(list).toHaveAttribute("aria-activedescendant", option.id);
      expect(list.scrollTop).toBe(130);
      expect(ancestor.scrollTop).toBe(17);
      expect(scroll).not.toHaveBeenCalled();
    } finally {
      rect.mockRestore();
      border.mockRestore();
      height.mockRestore();
      if (original) Object.defineProperty(prototype, "scrollIntoView", original);
      else Reflect.deleteProperty(prototype, "scrollIntoView");
    }
  });

  it("selects on click and moves the selection with the arrow keys, Home and End", () => {
    const data = mixedData();
    show(data);
    const ids = requireFixture(data.model).chains.map((chain) => chain.id);
    fireEvent.click(requireFixture(rows()[1]));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(ids[1]);
    const listbox = screen.getByRole("listbox");
    fireEvent.keyDown(listbox, { key: "ArrowDown" });
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(ids[2]);
    fireEvent.keyDown(listbox, { key: "ArrowUp" });
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(ids[1]);
    fireEvent.keyDown(listbox, { key: "End" });
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(ids[ids.length - 1]);
    fireEvent.keyDown(listbox, { key: "Home" });
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(ids[0]);
    expect(rows()[0]).toHaveAttribute("aria-selected", "true");
  });

  it("is one tab stop, and its Escape is spent here so the workspace does not clear the time range", () => {
    show(mixedData());
    const listbox = screen.getByRole("listbox");
    expect(listbox.tabIndex).toBe(0);
    for (const row of rows()) expect(row.tabIndex).toBeLessThan(0);
    expect(fireEvent.keyDown(listbox, { key: "Escape" })).toBe(false);
  });

  function positionedPairsOverCap() {
    const edges = Array.from({ length: 102 }, (_, i) => synthetic(`e${i}`, rid(2 * i + 1), rid(2 * i + 2)));
    const records = edges.flatMap(({ key }, i) => [2 * i + 1, 2 * i + 2].map(id => ({
      ...recordFor(id), activityId: key.value,
    })));
    const items = records.map(({ id, timestampEpoch, activityId }, inputOrdinal) => {
      const item = eventItem(id, timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      return { ...item, origin: { ...item.origin, inputOrdinal, activityId } };
    });
    const scope = { visibleCount: records.length, loadedCount: records.length, textLogCount: 0 };
    const data = { ...makeData({ items, edges, scope }), inputRecords: records,
      duplicateOriginIds: new Set<string>(), currentDisputedOrdinals: new Set([202]) };
    const target = requireFixture(makeData({ items, edges: edges.slice(100, 101) }).model?.chains[0]);
    return { records, items, edges, scope, data, target };
  }

  it("builds a deep-equal capped model when positioned items and edges arrive in reverse order", () => {
    const { items, edges, scope, data } = positionedPairsOverCap();
    expect(data.model?.omittedCount).toBe(2);
    const reversed = makeData({ items: [...items].reverse(), edges: [...edges].reverse(), scope });
    expect(reversed.model).toEqual(data.model);
  });

  it.each(["pending", "published"])("retires a %s loss when the 101st chain returns outside the cap", (speech) => {
    vi.useFakeTimers();
    const { records, items, edges, scope, data, target } = positionedPairsOverCap();
    useEvtxStore.setState({ records, selectedRecordId: 202 });
    useEvtxCorrelationStore.getState().selectChain(target.id);
    const { update } = show(data);
    const selected = () => screen.getByRole("option", { selected: true });
    const settle = () => act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    const loss = "Could not keep the previous selection";
    expect(selected()).toHaveAttribute("data-chain-id", target.id);

    const removed = makeData({ items, edges: edges.filter((_, i) => i !== 100), scope, builtFor: "session:2" });
    update({ ...removed, inputRecords: records, duplicateOriginIds: data.duplicateOriginIds,
      currentDisputedOrdinals: data.currentDisputedOrdinals });
    const replacement = requireFixture(removed.model?.chains[0]).id;
    expect(selected()).toHaveAttribute("data-chain-id", replacement);
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(loss);
    if (speech === "published") {
      settle();
      expect(announcer()).toHaveTextContent(loss);
    }

    update({ ...data, builtFor: "session:3", counts: { ...requireFixture(data.counts), builtFor: "session:3" } });
    expect(selected()).toHaveAttribute("data-chain-id", replacement);
    expect(rowTitles()).toEqual(requireFixture(data.model).chains.map(row => row.id));
    expect.soft(screen.getByTestId("correlation-notices")).not.toHaveTextContent(loss);
    expect.soft(announcer()).not.toHaveTextContent(loss);
    settle();
    expect(announcer()).toHaveTextContent(/^102 chains$/);
  });

  it("returns to the verified 101st chain when only Not placed disappears on refresh", () => {
    vi.useFakeTimers();
    const { records, data, target } = positionedPairsOverCap();
    useEvtxStore.setState({ records, selectedRecordId: 202 });
    useEvtxCorrelationStore.getState().selectChain(target.id);
    const { update } = show({ ...data, unplacedList: { items: unplacedItems(1), total: 1 } });
    const list = screen.getByRole("listbox");
    expect(within(list).getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    fireEvent.keyDown(list, { key: "End" });
    const copy = within(screen.getByTestId("unplaced-pane")).getByRole("button", { name: "Copy as text" });
    copy.focus();
    expect(copy).toHaveFocus();

    update({ ...data, builtFor: "session:2", counts: { ...requireFixture(data.counts), builtFor: "session:2" },
      unplacedList: { items: [], total: 0 } });
    expect(screen.queryByTestId("unplaced-pane")).toBeNull();
    const selected = within(list).getByRole("option", { selected: true });
    expect.soft(selected).toHaveAttribute("data-chain-id", target.id);
    expect(list).toHaveFocus();
    expect(list).toHaveAttribute("aria-activedescendant", selected.id);
    expect.soft(screen.getByRole("region", { name: "Sequence" })).toHaveTextContent("message 202");
    expect.soft(screen.getByTestId("correlation-notices")).not.toHaveTextContent("Could not keep the previous selection");
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent(/^102 chains\. Nothing is listed under Not placed any more, showing a chain$/);
  });

  it.each(["pending", "edgesOnly"] as const)("keeps the explicit 101st chain with retained same-revision detail during %s", (stage) => {
    const { records, data, target } = positionedPairsOverCap();
    useEvtxStore.setState({ records, selectedRecordId: 202 });
    useEvtxCorrelationStore.getState().selectChain(target.id);
    const { update } = show(data);
    const selected = () => screen.getByRole("option", { selected: true });
    expect(selected()).toHaveAttribute("data-chain-id", target.id);
    if (stage === "pending") {
      // The first page disappears, then its key returns before the loading effect runs.
      update({ ...data, stage, updating: true, counts: { ...requireFixture(data.counts), updating: true } });
    }
    update({ ...data, stage, updating: false, error: stage === "edgesOnly" ? "lookup failed" : null });
    if (stage === "edgesOnly") expect(screen.getByRole("alert")).toHaveTextContent("lookup failed");
    expect.soft(useEvtxCorrelationStore.getState()).toMatchObject({ selectedChainId: target.id, selectionSource: "explicit" });
    expect.soft(selected()).toHaveAttribute("data-chain-id", target.id);
    expect.soft(screen.getByTestId("correlation-notices")).not.toHaveTextContent("Could not keep the previous selection");
    update(data);
    expect(selected()).toHaveAttribute("data-chain-id", target.id);
    expect(screen.getByRole("region", { name: "Sequence" })).toHaveTextContent("message 202");
  });

  it.each([false, true])("rechecks Full copy of retained detail during retry (disputed member: %s)", async disputed => {
    const { records, data, target } = positionedPairsOverCap();
    seedStore(records);
    vi.mocked(writeText).mockResolvedValue(undefined);
    useEvtxCorrelationStore.getState().selectChain(target.id);
    const { update } = show(data);
    update({ ...data, stage: "scanning", currentDisputedOrdinals: new Set(disputed ? [202, 201] : [202]) });
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    expect(screen.getByRole("region", { name: "Sequence" })).toHaveTextContent("message 202");
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    if (!disputed || trigger.getAttribute("aria-disabled") !== "true") await copyFull(trigger);
    if (disputed) expect(writeText).not.toHaveBeenCalled();
    else expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 201[\s\S]*message 202/));
  });

  it.each([false, true])("rechecks evidence below the counts cap before Full copy (withdrawn key: %s)", async withdrawn => {
    const { resolveOmittedChain } = await import("./evtx-correlation-chains");
    const { records, items, edges, scope, target } = positionedPairsOverCap();
    const extra = synthetic("second-key", rid(201), rid(202));
    extra.key = { kind: "sessionId", value: "session-201" };
    extra.evidence = target.memberIds.map(originId => ({ originId, field: "sessionId", value: extra.key.value }));
    const both = [...edges, extra];
    seedStore(records);
    const data = { ...makeData({ items, edges: both, scope }), inputRecords: records };
    const selected = requireFixture(resolveOmittedChain(requireFixture(data.model), { chainId: target.id }, data.itemsById));
    expect(selected.keys).toHaveLength(2);
    const fresh = makeData({ items: [], edges: withdrawn ? edges : both, scope, hasItems: false, stage: "edgesOnly" });
    const model = requireFixture(fresh.model);
    expect(model.chains.some(row => row.id === target.id)).toBe(false);
    expect(model.linkedPairs).toContainEqual(expect.objectContaining({
      left: rid(201), right: rid(202), strength: selected.strength,
    }));
    useEvtxCorrelationStore.getState().selectChain(target.id);
    vi.mocked(writeText).mockResolvedValue(undefined);
    const { update } = show(data);
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    const dialog = openChainChoice(trigger);
    update({ ...data, stage: "scanning", counts: { ...requireFixture(data.counts), model, linkPartners: fresh.linkPartners } });
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    if (withdrawn) {
      expect(dialog).not.toBeInTheDocument();
      expect(trigger).toHaveAttribute("aria-disabled", "true");
      expect(writeText).not.toHaveBeenCalled();
    } else {
      await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
      expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("sessionId session-201"));
    }
  });

  it("keeps the 101st chain visible but excludes a newly disputed event from marker and table actions during retry", () => {
    const { records, data, target } = positionedPairsOverCap();
    seedStore(records);
    useEvtxLayoutStore.setState({ railTab: "insights" });
    useEvtxCorrelationStore.getState().selectChain(target.id);
    const { update } = show(data);
    // The retained origin for record 202 still claims input ordinal 201.
    update({ ...data, stage: "scanning", currentDisputedOrdinals: new Set([202, 201]) });
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    const activate = (id: number) => fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(id)}"]`)));
    activate(202);
    expect.soft(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect.soft(useEvtxLayoutStore.getState().railTab).toBe("insights");
    activate(201);
    expect(useEvtxStore.getState().selectedRecordId).toBe(201);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    const scope = requireFixture(useEvtxStore.getState().recordScope);
    expect([...scope.records].map(record => record.id)).toEqual([201]);
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
  });

  it("preserves the explicit 101st chain while retrying gap sources with complete detail from the same revision", () => {
    const { records, data, target } = positionedPairsOverCap();
    useEvtxStore.setState({ records, selectedRecordId: 202 });
    useEvtxCorrelationStore.getState().selectChain(target.id);
    const retry = vi.fn();
    const gaps = { ...classifyCoverageGaps([], 1), sourceLoadFailed: true };
    const failed = { ...data, gaps, counts: { ...requireFixture(data.counts), gaps }, retry };
    const { update } = show(failed);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledOnce();
    update({ ...failed, stage: "scanning", nextScan: null });
    expect.soft(useEvtxCorrelationStore.getState()).toMatchObject({ selectedChainId: target.id, selectionSource: "explicit" });
    expect.soft(screen.getByTestId("correlation-notices")).not.toHaveTextContent("Could not keep the previous selection");
    update(data);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    expect(screen.getByRole("region", { name: "Sequence" })).toHaveTextContent("message 202");
  });

  it("opens the verified selected chain beyond the first 100 rail cards without displacing a ranked row", async () => {
    const { EvtxInsightsRail } = await import("./EvtxInsightsRail");
    const { railChainsFor } = await import("./EvtxRailChains");
    const { records, data, target } = positionedPairsOverCap();
    const first = requireFixture(data.model).chains.map(({ id, title }) => ({ id, title }));
    expect(first).toHaveLength(100);
    const chains = railChainsFor(data, true, { missing: false, filtered: false }, null);
    const layout = useEvtxLayoutStore.getState();
    onTestFinished(() => { useEvtxLayoutStore.setState(layout); });
    useEvtxLayoutStore.setState({ activeView: "table", railTab: "chains", panels: { ...layout.panels, insights: true } });
    // Record 203 claims disputed input ordinal 202. Its chain cannot earn an extra card.
    useEvtxStore.setState({ records, selectedRecordId: 203 });
    function Views() {
      const active = useEvtxLayoutStore(s => s.activeView);
      return active === "correlation" ? <EvtxCorrelationView />
        : <EvtxInsightsRail summary={null} records={records} chains={chains} />;
    }
    render(<EvtxCorrelationProvider value={data}><Views /></EvtxCorrelationProvider>);
    const panel = screen.getByRole("tabpanel", { name: "Chains 102" });
    const titles = () => Array.from(panel.querySelectorAll("article"), card => card.getAttribute("aria-label"));
    const ranked = first.map(row => `${row.title}, Exact, 2 entries`);
    expect(titles()).toEqual(ranked);
    expect(panel.querySelector('article[aria-current="true"]')).toBeNull();
    expect(panel).toHaveTextContent(/2 omitted/);

    act(() => useEvtxStore.setState({ selectedRecordId: 202 }));
    expect(titles()).toEqual([...ranked, `${target.title}, Exact, 2 entries, contains the selected entry`]);
    expect(panel).toHaveAccessibleName("Chains 102");
    expect(panel).toHaveTextContent(/1 omitted/);
    const card = within(panel).getByRole("article", { current: true });
    fireEvent.click(within(card).getByRole("button", { name: `Open in correlation view: ${target.title}` }));
    expect(rowTitles()).toEqual([...first.map(row => row.id), target.id]);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    expect(screen.getByText(/chains . strongest first/i)).toHaveTextContent(/^102 chains/i);
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(/1 omitted/);
    const sequence = screen.getByRole("region", { name: "Sequence" });
    expect(sequence).toHaveTextContent("message 201");
    expect(sequence).toHaveTextContent("message 202");
    expect(useEvtxStore.getState().selectedRecordId).toBe(202);
  });

  it("caps at 100 rows and says how many the cap left out, apart from edges that were never loaded", () => {
    const edges: TimelineCorrelationEdge[] = [];
    const items: TimelineItem[] = [];
    for (let i = 0; i < 120; i += 1) {
      const a = 1 + i * 2;
      const b = 2 + i * 2;
      edges.push(synthetic(`e${i}`, rid(a), rid(b)));
      items.push(eventItem(a, T0 + i * 1_000), eventItem(b, T0 + i * 1_000 + 500));
    }
    show(makeData({ items, edges }));
    expect(rows()).toHaveLength(100);
    expect(announcer()).toHaveTextContent(/^120 chains/);
    expect(screen.getByText(/chains . strongest first/i)).toHaveTextContent(/^120 chains/i);
    const notices = screen.getByTestId("correlation-notices").textContent ?? "";
    expect(notices).toContain("Showing the first 100 of 120; 20 omitted.");
    expect(notices).not.toMatch(/paged and bounded/);
  });

  it("keeps the cap line and the paged-and-bounded line apart when both apply", () => {
    const edges: TimelineCorrelationEdge[] = [];
    const items: TimelineItem[] = [];
    for (let i = 0; i < 120; i += 1) {
      edges.push(synthetic(`e${i}`, rid(1 + i * 2), rid(2 + i * 2)));
      items.push(eventItem(1 + i * 2, T0 + i * 1_000), eventItem(2 + i * 2, T0 + i * 1_000 + 500));
    }
    show(makeData({ items, edges, totalEdges: 150 }));
    const lines = Array.from(screen.getByTestId("correlation-notices").querySelectorAll("li")).map((li) => li.textContent);
    expect(lines).toContain("Correlation details are paged and bounded: 30 correlation edges were not loaded, so chains may be incomplete.");
    expect(lines).toContain("Showing the first 100 of 120; 20 omitted.");
    expect(lines).toHaveLength(2 + 0 + (lines.length - 2));
  });

  it.each(["disputed", "independent", "empty"] as const)("qualifies a withheld relationship in the main view (%s)", mode => {
    const cited = synthetic("cited", rid(1), rid(2));
    const peer = { ...recordFor(2), activityId: "other", relatedActivityId: cited.key.value };
    const related = { ...cited, id: "related", evidence: cited.evidence.map(row =>
      row.originId === rid(2) ? { ...row, field: "relatedActivityId" as const } : row) };
    const items = mode === "empty" ? [] : [eventItem(1, T0), eventItem(2, T0 + 1_000)];
    const edges = mode === "empty" ? [] : mode === "independent" ? [cited, related] : [cited];
    const model = buildCorrelationChains({
      items, timelineEdges: edges, totalTimelineEdges: edges.length, findings: [],
      disputedCitation: ({ originId, field, value }) => originId === rid(2) &&
        ((field === "activityId" && value !== peer.activityId) ||
          (field === "relatedActivityId" && value !== peer.relatedActivityId)),
    });
    expect(model.edgeInputComplete).toBe(true);
    expect(model.linkedPairs).toHaveLength(mode === "independent" ? 1 : 0);
    const data = makeData({ items, edges });
    const linkPartners = linkPartnerCounts(model.linkedPairs);
    show({ ...data, model, linkPartners, counts: data.counts && { ...data.counts, model, linkPartners } });
    const absence = screen.queryByText("No correlation chains were found in this session.");
    if (mode === "disputed") {
      expect.soft(screen.getByText(/chains . strongest first/i)).not.toHaveTextContent(/^0 chains/i);
      expect.soft(announcer()).not.toHaveTextContent(/0 chains/i);
      expect.soft(announcer()).toHaveTextContent(/withheld.*conflict/i);
      expect.soft(absence).toBeNull();
      expect(screen.getByTestId("correlation-notices")).toHaveTextContent(/withheld.*conflict/i);
    } else {
      expect(screen.queryByTestId("correlation-notices")).toBeNull();
      expect(announcer()).toHaveTextContent(mode === "empty" ? /^0 chains$/ : /^1 chain$/);
      if (mode === "empty") expect(absence).toBeInTheDocument();
      else expect(model.linkedPairs[0]?.endpointObservations).toEqual([related.evidence]);
    }
  });

  it("says no chain was found without claiming the session has none when edges were not all loaded", () => {
    show(makeData({ items: [], edges: [], totalEdges: 5 }));
    expect(screen.getByText("No chains were found among the edges that were loaded.")).toBeInTheDocument();
    show(makeData({ items: [], edges: [], totalEdges: 0 }));
    expect(screen.getAllByText("No correlation chains were found in this session.").length).toBe(1);
  });

  it.each([
    ["per-origin gaps", classifyCoverageGaps([{ source: rid(1) }, { source: rid(2) }], 2), /coverage gaps?.*some entries/i],
    ["a global limit", classifyCoverageGaps([{ source: "correlation", reason: "edge budget" }], 1), /the engine limited correlation/i],
    ["an incomplete gap list", classifyCoverageGaps([], 40), /more coverage gaps may exist/i],
  ] as const)("announces the visible coverage warning for zero chains with %s", (_reason, gaps, warning) => {
    show(makeData({ items: [eventItem(1, T0), eventItem(2, T0)], edges: [], totalEdges: 0, gaps }));
    const notice = within(screen.getByTestId("correlation-notices")).getByText(warning);
    expect(announcer()).toHaveTextContent(`0 chains. ${notice.textContent}`);
  });

  it("announces only zero chains when all edges were loaded and coverage has no gaps", () => {
    show(makeData({ items: [], edges: [], totalEdges: 0 }));
    expect(announcer()).toHaveTextContent(/^0 chains$/);
  });

  it("qualifies an empty result when a group over 256 names only per-origin gaps", () => {
    const items = Array.from({ length: 257 }, (_, i) => eventItem(i + 10, T0));
    const sources = items.map((_, i) => ({ source: rid(i + 10) }));
    const gaps = classifyCoverageGaps(sources, sources.length);
    const scope = { visibleCount: items.length, loadedCount: items.length, textLogCount: 0 };
    const stray = eventItem(9, T0 + 3_000);
    const { update } = show(makeData({ items, edges: [], gaps, scope }), [stray]);
    expect(screen.queryByText("No correlation chains were found in this session.")).toBeNull();
    expect(screen.getByText("No chains were found among the edges that were loaded.")).toBeInTheDocument();
    const notices = screen.getByTestId("correlation-notices");
    expect(notices).toHaveTextContent(/coverage gaps?.*some entries/i);
    expect(notices).not.toHaveTextContent(/engine limited correlation|paged and bounded/i);

    update(pairData({ gaps }));
    expect(screen.queryByTestId("correlation-notices")).toBeNull();
    expect(screen.getByRole("group", { name: "Legend" })).toHaveTextContent("not linked (no line)");
  });

  it("marks a partial chain and counts its entries from every member (acceptance 11)", () => {
    // Member 2's item was never read: it is unresolved, not absent.
    const edges = fixtureEdges("exactPair");
    show(makeData({ items: [eventItem(1, T0)], edges }));
    const row = requireFixture(rows()[0]);
    expect(within(row).getByText("2 entries (partial)")).toBeInTheDocument();
    expect(screen.getByTestId("partial-notice")).toHaveTextContent(
      "1 of 2 entries has no loaded timeline position, so it is not drawn on the plot.",
    );
  });

  it("says an entry carries no timestamp only when the session proves it", () => {
    const edges = fixtureEdges("exactPair");
    const proven = { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set([rid(2)]) };
    show(makeData({ items: [eventItem(1, T0)], edges, unplaced: proven }));
    expect(screen.getByTestId("partial-notice")).toHaveTextContent(
      "1 of 2 entries carries no timestamp, so it is not placed on the plot.",
    );
    cleanup();
    show(makeData({ items: [eventItem(1, T0)], edges, unplaced: { ...proven, scanComplete: false } }));
    expect(screen.getByTestId("partial-notice").textContent).not.toMatch(NO_UNPROVEN_CLAIM);
  });
});

const order = (strength: string | null | undefined) =>
  ["exact", "candidate", "ambiguous", "coverageBlocked"].indexOf(strength ?? "");

describe("the selected chain's header and plot", () => {
  it("shows the title, strength, key kind and value, span and time zone", () => {
    show(pairData());
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("101 · first failed");
    expect(screen.getByText(/^key ActivityId/)).toBeInTheDocument();
    expect(document.body.textContent).toContain(`10:20:00${TIME_RANGE_SEPARATOR}10:20:06 (UTC)`);
  });

  it("shows the key kind even for a user or device id, and the full value in a tooltip", () => {
    const edge = synthetic("e1", rid(1), rid(2));
    edge.key = { kind: "userId", value: "S-1-5-21-1111111111-2222222222-3333333333-1001" };
    edge.evidence = edge.evidence.map((row) => ({ ...row, field: "userId", value: edge.key.value }));
    show(makeData({ items: [eventItem(1, T0), eventItem(2, T0 + 1_000)], edges: [edge] }));
    const header = screen.getByText(/^key UserId/);
    expect(header).toBeInTheDocument();
    const value = header.querySelector("span") as HTMLElement;
    expect(value.title).toBe("S-1-5-21-1111111111-2222222222-3333333333-1001");
    expect(value.textContent).toContain("…");
    expect(requireFixture(value.textContent).length).toBeLessThanOrEqual(12);
  });

  it("counts only plotted entries in the lane plot name for a partially loaded pair", () => {
    const { update } = show(pairData());
    expect(screen.getByRole("figure")).toHaveAccessibleName(/2 entries across 1 source[.]/);
    update(pairData({ items: [eventItem(1, T0)] }));
    const figure = screen.getByRole("figure");
    const sequence = screen.getByRole("region", { name: "Sequence" });
    expect(screen.getByRole("option", { selected: true })).toHaveTextContent("2 entries (partial)");
    expect(figure.querySelectorAll('[data-role="member"]')).toHaveLength(1);
    expect(within(sequence).getAllByRole("listitem")).toHaveLength(1);
    expect(figure).toHaveAccessibleName(/1 of 2 entries plotted across 1 source[.] Sequence lists 1 entry[.]/);
    expect(figure).not.toHaveAccessibleName(NO_UNPROVEN_CLAIM);
  });

  it("draws the plot with a legend and one connector for a backed exact edge", () => {
    const { update } = show(pairData());
    const figure = () => screen.getByRole("figure");
    expect.soft(figure()).toHaveAccessibleName(/^Lane plot for 101 · first failed: 2 entries across 1 source\./);
    expect(screen.getByRole("group", { name: "Legend" })).toBeInTheDocument();
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(1);

    const other = eventItem(2, T0 + 6_000);
    Object.assign(other.origin, { channel: "Application" });
    update(pairData({ items: [eventItem(1, T0), other] }));
    expect(figure()).toHaveAccessibleName(/: 2 entries across 2 sources\./);
  });

  it("lets the detail column scroll instead of squeezing the lane plot: its rows are max-content (Z1)", () => {
    // jsdom does no layout, so this pins the style; e2e/screenshots/event-logs.spec.ts measures the
    // plot in a browser at a window shorter than the column. A scroll container is a grid item whose
    // automatic minimum size is 0, so any row of the column that holds one must not be an `auto` row.
    show(pairData());
    const column = screen.getByTestId("correlation-detail");
    const plot = screen.getByTestId("lane-plot");
    expect(plot.parentElement).toBe(column);
    expect(column.style.display).toBe("grid");
    expect(column.style.overflowY).toBe("auto");
    expect(column.style.gridAutoRows).toBe("max-content");
    expect(plot.style.overflowY).toBe("auto");
    expect(plot.style.maxHeight).toBe("240px");
    // And the rule behind it, for whatever else is put in the column later.
    const scrollItems = Array.from(column.children).filter(
      (child) => !["", "visible"].includes((child as HTMLElement).style.overflowY),
    );
    expect(scrollItems).toContain(plot);
  });

  it("gives an ambiguous row markers and no connector, headed as not a link", () => {
    const data = mixedData();
    const ambiguous = requireFixture(data.model).chains.findIndex((chain) => chain.strength === "ambiguous");
    useEvtxCorrelationStore.setState({ selectedChainId: requireFixture(requireFixture(data.model).chains[ambiguous]).id });
    show(data);
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(0);
    expect(document.querySelectorAll("[data-marker]").length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "Why this is not a link" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Why these are linked" })).toBeNull();
  });

  it("names each marker by lane, entry, level, time, message, and how it is linked", () => {
    show(pairData());
    const first = requireFixture(document.querySelector<HTMLElement>(`[data-marker="${rid(1)}"]`));
    expect(first.getAttribute("aria-label")).toBe(
      "System, 101 · System, Error, 2026-10-06 10:20:00.000, first failed, linked by ActivityId (exact)",
    );
  });

  it("never reads a context marker's label as proof: production draws none", () => {
    show(pairData());
    expect(document.querySelectorAll('[data-role="nearby"]')).toHaveLength(0);
    expect(document.body.textContent).not.toMatch(/Not linked/);
  });

  it("explains in the plot area when the entries were not read, instead of drawing an empty plot", () => {
    show(pairData({ hasItems: false, stage: "edgesOnly" }));
    expect(screen.getByText("The entries of this chain were not read, so there is no plot or evidence table.")).toBeInTheDocument();
    expect(screen.queryByTestId("lane-plot")).toBeNull();
  });
});

describe("a 'Not linked' context marker through the view (decision A on #838, acceptance 2)", () => {
  const stray = () => eventItem(9, T0 + 3_000, "warning");
  const data = (extra: Partial<DataOptions> = {}) =>
    pairData({ items: [eventItem(1, T0), eventItem(2, T0 + 6_000), stray()], ...extra });
  const strayName = () => document.querySelector<HTMLElement>('[data-role="nearby"]')?.getAttribute("aria-label");

  it("says 'Not linked' only when every edge is loaded, nothing is narrowed and no gap names a limit", () => {
    show(data(), [stray()]);
    expect(strayName()).toContain("Not linked");
    expect(screen.getByRole("group", { name: "Legend" })).toHaveTextContent("not linked (no line)");
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(1);
  });

  it.each([
    ["edges were not all loaded", () => data({ totalEdges: 8 })],
    ["the view is narrowed", () => data({ scope: { visibleCount: 3, loadedCount: 9, textLogCount: 0 } })],
    ["the scope of the model is not known", () => data({ scope: null })],
    ["the engine limited correlation", () => data({ gaps: classifyCoverageGaps([{ source: "correlation", reason: "x" }], 1) })],
    ["a gap names the entry's own origin", () => data({ gaps: classifyCoverageGaps([{ source: rid(9), reason: "x" }], 1) })],
    ["a gap names a member of the chain", () => data({ gaps: classifyCoverageGaps([{ source: rid(1), reason: "alias" }], 1) })],
  ])("says 'No loaded link' instead when %s", (_why, makeDataFor) => {
    show(makeDataFor(), [stray()]);
    expect(strayName()).toContain("No loaded link");
    expect(strayName()).not.toContain("Not linked");
    expect(screen.getByRole("group", { name: "Legend" })).toHaveTextContent("no loaded link (no line)");
  });

  it("draws none by default, which is what the workspace passes", () => {
    show(data());
    expect(document.querySelectorAll('[data-role="nearby"]')).toHaveLength(0);
  });
});

describe("the notices", () => {
  it("states the paged-and-bounded shortfall as a count when edges were not all loaded", () => {
    show(pairData({ totalEdges: 12 }));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
      "Correlation details are paged and bounded: 11 correlation edges were not loaded, so chains may be incomplete.",
    );
  });

  it.each([
    ["not a number", Number.NaN],
    ["negative", -3],
    ["fractional", 1.5],
  ])("says the edge total is not known when it is %s, never 0 omitted (acceptance 5)", (_why, total) => {
    show(pairData({ totalEdges: total }));
    const text = screen.getByTestId("correlation-notices").textContent ?? "";
    expect(text).toContain("the number of correlation edges in this session is not known");
    expect(text).not.toMatch(/\b0 (correlation )?edges|0 omitted/);
  });

  it("is silent about edges when all were loaded", () => {
    show(pairData());
    expect(screen.queryByTestId("correlation-notices")).toBeNull();
  });

  it("shows the coverage-gap notice whenever the gaps clear completeness, and not otherwise", () => {
    show(pairData({ gaps: classifyCoverageGaps([{ source: "correlation", reason: "edge budget" }], 1) }));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
      "The engine limited correlation, so some entries may not have been correlated and chains may be incomplete.",
    );
    cleanup();
    show(pairData({ gaps: classifyCoverageGaps([], 40) }));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("More coverage gaps may exist than are listed");
    cleanup();
    show(pairData({ gaps: classifyCoverageGaps([{ source: rid(1), reason: "alias conflict" }], 1) }));
    expect(screen.queryByTestId("correlation-notices")).toBeNull();
  });

  it.each(["owned", "outside"] as const)("respects focus when an update removes read Retry without activation (%s)", (mode) => {
    const retry = vi.fn();
    const data = pairData({ edgeState: { error: "edges down", complete: false }, retry });
    render(<button type="button">Outside Correlation</button>);
    const outside = screen.getByRole("button", { name: "Outside Correlation" });
    const { update } = show(data);
    const button = screen.getByRole("button", { name: "Retry" });
    button.focus();
    expect(button).toHaveFocus();
    if (mode === "outside") outside.focus();

    update({ ...data, stage: "pending", updating: true });
    expect(button).not.toBeInTheDocument();
    expect(retry).not.toHaveBeenCalled();
    const list = screen.getByRole("listbox");
    expect(list).toHaveAttribute("aria-busy", "true");
    expect(mode === "owned" ? list : outside).toHaveFocus();
  });

  it("keeps keyboard focus in the view when a read retry removes its button", () => {
    const retry = vi.fn(() => document.activeElement);
    const { update } = show(pairData({ edgeState: { error: "edges down", complete: false }, retry }));
    const view = screen.getByRole("region", { name: "Correlation" });
    const button = screen.getByRole("button", { name: "Retry" });
    button.focus();
    expect(button).toHaveFocus();
    pressEnter(button);
    expect(retry).toHaveBeenCalledTimes(1);
    expect(retry.mock.results[0]?.value).toBe(view);
    update(pairData({ retry }));
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    expect(view).toHaveFocus();
  });

  it("shows a stopped read and an edge failure, each with a Retry that calls the hook's retry", () => {
    const retry = vi.fn();
    show(
      pairData({
        scan: { state: "incomplete", stoppedBy: "budget" },
        edgeState: { error: "edges down", complete: false },
        retry,
      }),
    );
    const text = screen.getByTestId("correlation-notices").textContent ?? "";
    expect(text).toContain("Reading the timeline stopped at its memory limit");
    expect(text).toContain("Loading correlation edges stopped on an error (edges down).");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it("offers a manual Retry when a continuation was rejected without a transport failure", () => {
    const retry = vi.fn();
    const gaps = { ...classifyCoverageGaps([{ source: rid(1) }], 2), sourcePageRejected: true };
    const { update } = show(pairData({ gaps, retry }));
    expect(screen.getByTestId("correlation-notices")).not.toHaveTextContent("after repeated attempts");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
    update(pairData({ retry }));
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  it("explains failed gap sources and offers Retry after an otherwise complete read", () => {
    const retry = vi.fn();
    const gaps = { ...classifyCoverageGaps([{ source: rid(1) }], 2), sourceLoadFailed: true };
    const { update } = show(pairData({ gaps, retry }));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(/could not load (all )?(coverage )?gap sources/i);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
    update(pairData({ retry }));
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    expect(screen.queryByTestId("correlation-notices")).toBeNull();
  });

  it.each([
    ["missing metadata", UNAVAILABLE_CORRELATION.gaps],
    ["a global limit", classifyCoverageGaps([{ source: "correlation" }], 2)],
    ["an empty prefix", classifyCoverageGaps([], 2)],
  ] as const)("offers no gap source Retry for %s", (_reason, gaps) => {
    show(pairData({ gaps }));
    expect(screen.getByTestId("correlation-notices")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });

  it("shows no Retry when nothing failed", () => {
    show(pairData());
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });
});

describe("the scope (decision 10, acceptance 15)", () => {
  it("states the visible count and that text logs are not scoped, under the rail's condition", () => {
    show(pairData({ scope: { visibleCount: 3, loadedCount: 9, textLogCount: 4 } }));
    const text = screen.getByTestId("correlation-notices").textContent ?? "";
    expect(text).toContain("Links and strengths are computed over the 3 events visible. Events outside the view can make an Exact link ambiguous.");
    expect(text).toContain("Text logs are not scoped.");
  });

  it("leaves out the text-log line when there are none, and both lines when nothing is narrowed", () => {
    show(pairData({ scope: { visibleCount: 3, loadedCount: 9, textLogCount: 0 } }));
    expect(screen.getByTestId("correlation-notices").textContent).not.toContain("Text logs are not scoped.");
    cleanup();
    show(pairData({ scope: { visibleCount: 9, loadedCount: 9, textLogCount: 4 } }));
    expect(screen.queryByTestId("correlation-notices")).toBeNull();
  });

  it("states the scope the shown model carries, which is the one of its own session (P5)", () => {
    show(pairData({ builtFor: "old:3", updating: true, scope: { visibleCount: 2, loadedCount: 9, textLogCount: 0 } }));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("computed over the 2 events visible");
  });

  it("says the scope is not known when it is not, instead of showing no disclosure", () => {
    show(pairData({ scope: null }));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
      "The events this model was built from are not known here, so events outside them may make an Exact link ambiguous.",
    );
  });
});

describe("the evidence and the sequence", () => {
  it("lists the entry and the key for every evidence row, which is what each connector is traced to", () => {
    show(pairData());
    const table = screen.getByRole("table");
    expect(within(table).getByRole("columnheader", { name: "Entry" })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Where the key appears" })).toBeInTheDocument();
    const body = within(table).getAllByRole("row").slice(1);
    expect(body.map((row) => row.textContent)).toEqual([
      expect.stringMatching(/^101 · System\s*activityId =/),
      expect.stringMatching(/^102 · System\s*activityId =/),
    ]);
    expect(screen.getByRole("heading", { name: "Why these are linked" })).toBeInTheDocument();
    // Both endpoints have a row in the table, and the one connector is drawn.
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(1);
    expect(body).toHaveLength(2);
  });

  it("orders the sequence by recorded time with the first absolute and later ones as offsets", () => {
    show(pairData());
    const entries = Array.from(document.querySelectorAll<HTMLElement>("[data-sequence-entry]"));
    expect(entries.map((li) => li.getAttribute("data-sequence-entry"))).toEqual([rid(1), rid(2)]);
    expect(requireFixture(entries[0]).textContent).toContain("2026-10-06 10:20:00.000");
    expect(requireFixture(entries[1]).textContent).toContain("+6 s");
    expect(screen.getByText("Ordered by recorded time. Order is not evidence of cause.")).toBeInTheDocument();
  });

  it.each([
    ["xy", "…"],
    ["x", "x"],
  ])("limits Sequence and marker previews to 140 code points with suffix %s", (suffix, ending) => {
    const prefix = `${"a".repeat(138)}😀`;
    const preview = prefix + ending;
    show(pairData({ items: [eventItem(1, T0, "error", prefix + suffix), eventItem(2, T0 + 6_000)] }));
    const marker = requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`));
    expect.soft(marker.getAttribute("aria-label")).toContain(`, ${preview}, `);
    const sequence = screen.getByRole("region", { name: "Sequence" });
    expect(within(sequence).getByText(preview)).toBeInTheDocument();
  });

  it("weights the highest-severity entry 600, with the level as a word and an icon", () => {
    show(pairData());
    const [first, second] = Array.from(document.querySelectorAll<HTMLElement>("[data-sequence-entry]")) as [HTMLElement, HTMLElement];
    expect(first.style.fontWeight).toBe("600");
    expect(second.style.fontWeight).toBe("400");
    expect(first).toHaveTextContent("Error");
    expect(first.querySelector("svg[aria-hidden='true']")).not.toBeNull();
  });

  it("flags entries with the same timestamp and says their order is not established", () => {
    const edges = fixtureEdges("exactPair");
    show(makeData({ items: [eventItem(1, T0), eventItem(2, T0)], edges }));
    expect(screen.getByText(/same timestamp as the entry above; their order is not established/)).toBeInTheDocument();
  });

  describe.each([
    ["Why these are linked", "tbody tr", 438],
    ["Sequence", "[data-sequence-entry]", 220],
  ] as const)("reader focus in %s after Show all", (name, selector, total) => {
    it.each(["shorter", "empty", "outside"] as const)("respects focus when entry 201 disappears (%s)", (mode) => {
      const items = Array.from({ length: 220 }, (_, i) => eventItem(i + 1, T0 + i * 1_000));
      const edges = Array.from({ length: 219 }, (_, i) => synthetic(`e${i + 2}`, rid(i + 1), rid(i + 2)));
      render(<button type="button">Outside Correlation</button>);
      const outside = screen.getByRole("button", { name: "Outside Correlation" });
      const { update } = show(makeData({ items, edges }));
      const section = screen.getByRole("region", { name });
      const button = within(section).getByRole("button", { name: `Show all ${total}` });
      const selected = useEvtxCorrelationStore.getState().selectedChainId;
      expect(section.querySelectorAll(selector)).toHaveLength(200);
      button.focus();
      expect(button).toHaveFocus();
      pressEnter(button);
      expect(button).not.toBeInTheDocument();
      expect(section.querySelectorAll(selector)).toHaveLength(total);
      expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(selected);
      expect(useEvtxStore.getState().selectedRecordId).toBeNull();
      const entry = requireFixture(section.querySelectorAll(selector)[200]);
      expect(entry).toHaveFocus();
      if (mode === "outside") outside.focus();

      update(mode === "empty" ? makeData({ items: [], edges: [] }) : pairData());
      expect(entry).not.toBeInTheDocument();
      if (mode === "outside") expect(outside).toHaveFocus();
      else if (mode === "empty") expect(screen.getByText("No correlation chains were found in this session.")).toHaveFocus();
      else expect(screen.getByRole("listbox")).toHaveFocus();
    });
  });

  it("shows the first 200 entries and the rest after 'Show all'", () => {
    const items: TimelineItem[] = [];
    const edges: TimelineCorrelationEdge[] = [];
    for (let i = 1; i <= 220; i += 1) {
      items.push(eventItem(i, T0 + i * 1_000));
      if (i > 1) edges.push(synthetic(`e${i}`, rid(i - 1), rid(i)));
    }
    show(makeData({ items, edges }));
    expect(document.querySelectorAll("[data-sequence-entry]")).toHaveLength(200);
    const button = screen.getByRole("button", { name: "Show all 220" });
    button.focus();
    expect(button).toHaveFocus();
    const hasFocus = vi.spyOn(document, "hasFocus").mockReturnValue(false);
    try {
      fireEvent.click(button);
      expect(document.activeElement).toBe(document.body);
    } finally {
      hasFocus.mockRestore();
    }
    expect(document.querySelectorAll("[data-sequence-entry]")).toHaveLength(220);
    expect(screen.queryByRole("button", { name: "Show all 220" })).toBeNull();
  });

  it("says how many entries the plot's marker cap left undrawn, listed in Sequence (acceptance 22)", () => {
    const items: TimelineItem[] = [];
    const edges: TimelineCorrelationEdge[] = [];
    for (let i = 1; i <= 160; i += 1) {
      items.push(eventItem(i, T0 + i * 1_000));
      if (i > 1) edges.push(synthetic(`e${i}`, rid(i - 1), rid(i)));
    }
    show(makeData({ items, edges }));
    expect(screen.getByTestId("plot-omission").textContent).toContain("10 entries are listed in Sequence but not drawn");
    expect(document.querySelectorAll('[data-role="member"]')).toHaveLength(150);
  });
});

describe("Filter table to chain (acceptance 6 to 8)", () => {
  function armTable() {
    const tab = document.createElement("button");
    tab.id = evtxViewTabId("table");
    document.body.appendChild(tab);
    return tab;
  }

  it("applies a chain scope with its title, references and counts, then switches to Table and focuses its tab", () => {
    seedStore([recordFor(1), recordFor(2), recordFor(3)]);
    const tab = armTable();
    show(pairData());
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    const scope = useEvtxStore.getState().recordScope;
    expect(scope?.kind).toBe("chain");
    expect(scope?.title).toBe("101 · first failed");
    expect([...(scope?.records ?? [])].map((record) => record.eventRecordId).sort()).toEqual([1, 2]);
    expect(scope?.references).toHaveLength(2);
    expect(scope?.references?.every((reference) => reference.length === 1)).toBe(true);
    expect(scope?.counts).toMatchObject({ notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false });
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
    expect(tab).toHaveFocus();
    tab.remove();
  });

  it("passes the references, so a pruned reference is counted by reference (6a record 24)", () => {
    seedStore([recordFor(1), recordFor(2)]);
    show(pairData());
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    const scope = requireFixture(useEvtxStore.getState().recordScope);
    expect(scope.references).toBeDefined();
    // One member's record leaves: the scope keeps its other reference and counts the one that left.
    act(() => useEvtxStore.setState({ records: [recordFor(1)] }));
    const kept = useEvtxStore.getState().recordScope;
    expect(kept?.references).toHaveLength(2);
  });

  it("marks a chain scope bounded when its edges were not all loaded, in the chain's words", () => {
    seedStore([recordFor(1), recordFor(2)]);
    show(pairData({ totalEdges: 40 }));
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    expect(useEvtxStore.getState().recordScope?.counts.bounded).toBe(true);
  });

  it("stays on the Correlation view, and says why, when the scope could not be applied", () => {
    seedStore([]);
    const tab = armTable();
    show(pairData());
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    expect(useEvtxStore.getState().recordScope).toBeNull();
    expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
    expect(tab).not.toHaveFocus();
    // A table that was not filtered is a failure of the operator's action: an alert, not a status.
    expect(alertText()).toHaveTextContent("2 events of this chain are not loaded.");
    expect(status()).toHaveTextContent("");
    tab.remove();
  });

  it("does not say 'no loaded events' when entries could not be looked for", () => {
    seedStore([recordFor(1), recordFor(2)]);
    // Neither member's item was read: they are unresolved, so nothing is known about their records.
    show(makeData({ items: [], edges: fixtureEdges("exactPair"), hasItems: true }));
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    expect(useEvtxStore.getState().recordScope).toBeNull();
    const text = alertText().textContent ?? "";
    expect(text).toContain("2 entries of this chain could not be matched to a record.");
    expect(text).not.toMatch(/no loaded events?/i);
    expect(text).not.toMatch(/not loaded/i);
  });

  it("says events are still loading rather than that the chain has none", () => {
    seedStore([recordFor(1), recordFor(2)]);
    useEvtxStore.setState({ isLoading: true });
    show(pairData());
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    expect(alertText()).toHaveTextContent("events are still loading");
    expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
  });

  it("cannot be used before the entries are read, or while the model is being rebuilt", () => {
    seedStore([recordFor(1), recordFor(2)]);
    show(pairData({ hasItems: false, stage: "edgesOnly" }));
    const filter = screen.getByRole("button", { name: "Filter table to chain" });
    expect(filter).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(filter);
    expect(useEvtxStore.getState().recordScope).toBeNull();
    cleanup();
    show(pairData({ updating: true }));
    expect(screen.getByRole("button", { name: "Filter table to chain" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("button", { name: "Copy as text" })).toHaveAttribute("aria-disabled", "true");
  });

  describe("scopeFailureText", () => {
    const counts = { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false };
    it("never says 'no loaded events' for any counts", () => {
      for (const unresolved of [0, 1, 4]) {
        for (const notLoaded of [0, 2]) {
          const text = scopeFailureText({ ...counts, unresolved, notLoaded }, false);
          expect(text).not.toMatch(/no loaded events?/i);
        }
      }
    });
    it("keeps unresolved apart from not loaded", () => {
      expect(scopeFailureText({ ...counts, unresolved: 2 }, false)).not.toMatch(/not loaded/);
      expect(scopeFailureText({ ...counts, notLoaded: 2 }, false)).toMatch(/not loaded/);
    });
    it("has a reason even when every count is 0", () => {
      expect(scopeFailureText(counts, false)).toBe("The table was not filtered: this chain names no event it can show.");
    });
  });
});

function expandedPairData() {
  return pairData({
    builtFor: "session:2",
    scope: { visibleCount: 3, loadedCount: 9, textLogCount: 0 },
    edges: [...fixtureEdges("exactPair"), ...fixtureEdges("secondaryPair", 1)],
    items: [eventItem(1, T0, "error", "first failed"), eventItem(2, T0 + 6_000, "info", "second ok"), eventItem(3, T0 + 9_000)],
  });
}

describe("marker link evidence", () => {
  const marker = (n: number) => requireFixture(document.querySelector(`[data-marker="${rid(n)}"]`));

  it.each(["unrelated", "missing"])("drops the exact link when pair evidence is %s", (state) => {
    const { update } = show(pairData());
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(1);
    for (const n of [1, 2]) {
      expect(marker(n)).toHaveAccessibleName(/linked by ActivityId \(exact\)$/);
    }

    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    edge.evidence = state === "missing" ? [] : [{ ...requireFixture(edge.evidence[0]), originId: rid(3) }];
    update(pairData({ edges: [edge] }));
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(0);
    for (const n of [1, 2]) {
      expect(marker(n)).toHaveAccessibleName(new RegExp(`${100 + n} · System`));
      expect.soft(marker(n)).not.toHaveAccessibleName(/linked (?:by|to|with)|ActivityId|\(exact\)/i);
    }
  });

  async function copyPair(edges: TimelineCorrelationEdge[]) {
    vi.mocked(writeText).mockResolvedValueOnce(undefined);
    show(pairData({ edges }));
    await copyFull();
    await waitFor(() => expect(status()).toHaveTextContent("Copied the chain as text."));
    expect(writeText).toHaveBeenCalledTimes(1);
    return requireFixture(vi.mocked(writeText).mock.calls[0])[0];
  }

  it.each(["missing", "unrelated"])("omits pair keys and match claims when evidence is %s", async (state) => {
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    edge.evidence = state === "missing" ? [] : [{ ...requireFixture(edge.evidence[0]), originId: rid(3) }];
    const copied = await copyPair([edge]);
    expect.soft(screen.queryByText(/^key /)).toBeNull();
    expect.soft(copied).not.toMatch(/^Key:/m);
    for (const text of [screen.getByTestId("correlation-detail").textContent, copied]) {
      expect.soft(text).toContain("No evidence row was loaded");
      expect.soft(text).not.toMatch(/ActivityId|matches across|identifier values link|Why these are linked/i);
    }
  });

  it.each(["supported", "mixed"])("keeps only evidenced pair keys on screen and in copied text (%s)", async (state) => {
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    const edges = [edge];
    if (state === "mixed") {
      const reverse = synthetic("ba", rid(2), rid(1));
      reverse.key = { kind: "sessionId", value: edge.key.value };
      reverse.evidence = [];
      edges.push(reverse);
    }
    const copied = await copyPair(edges);
    expect.soft(screen.queryByText(/^key ActivityId/)).toBeInTheDocument();
    expect.soft(copied.split("\n")).toContain(`Key: activityId ${edge.key.value}`);
    for (const text of [screen.getByTestId("correlation-detail").textContent, copied]) {
      expect.soft(text).toContain("One ActivityId value matches across 2 entries");
      expect.soft(text).toContain(`activityId = ${edge.key.value}`);
      expect.soft(text).not.toMatch(/SessionId|and 1 more|2 identifier values link/i);
    }
  });

  it.each([
    { from: 1, to: 2, kind: "activityId", peer: "relatedActivityId", label: "ActivityId" },
    { from: 2, to: 1, kind: "relatedActivityId", peer: "activityId", label: "RelatedActivityId" },
  ] as const)("keeps $kind on its supported observation when the reverse has no evidence", async ({ from, to, kind, peer, label }) => {
    const observed = synthetic("ab", rid(from), rid(to));
    const { value } = observed.key;
    observed.key = { kind, value };
    observed.evidence = [{ originId: rid(to), field: peer, value }];
    const empty = synthetic("ba", rid(to), rid(from));
    empty.key = { kind: peer, value };
    empty.evidence = [];

    const copied = await copyPair(from === 1 ? [observed, empty] : [empty, observed]);
    expect.soft(screen.queryByText(/^key /)?.textContent).toBe(`key ${label} ${value}`);
    expect.soft(copied.split("\n")).toContain(`Key: ${kind} ${value}`);
    for (const n of [1, 2]) {
      expect.soft(marker(n)).toHaveAccessibleName(new RegExp(`linked by ${label} [(]exact[)]$`));
    }
    for (const text of [screen.getByTestId("correlation-detail").textContent, copied]) {
      expect.soft(text).toContain(`One ${label} value matches across 2 entries`);
      expect.soft(text).toContain(`${peer} = ${value}`);
    }
  });

  it("keeps only the supported candidate link at the shared marker", () => {
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    edge.evidence = [];
    show(makeData({
      items: [eventItem(1, T0), eventItem(2, T0 + 6_000), eventItem(3, T0 + 9_000)],
      edges: [edge, ...fixtureEdges("secondaryPair", 1)],
    }));
    expect.soft(marker(1)).not.toHaveAccessibleName(/linked (?:by|to|with)|ActivityId|secondary identifier/i);
    expect.soft(marker(2)).not.toHaveAccessibleName(/ActivityId|exact/i);
    for (const n of [2, 3]) {
      expect.soft(marker(n)).toHaveAccessibleName(/linked by secondary identifier \(candidate\)$/);
    }
  });
});

it("names only the identifiers evidenced at each marker in a mixed chain", () => {
  show(expandedPairData());
  const label = (n: number) => requireFixture(document.querySelector(`[data-marker="${rid(n)}"]`)).getAttribute("aria-label");
  expect([label(1), label(3)]).toEqual([
    expect.stringMatching(/linked by ActivityId \(exact\)$/),
    expect.stringMatching(/linked by secondary identifier \(candidate\)$/),
  ]);
  expect(label(2)).toContain("ActivityId");
  expect(label(2)).toContain("secondary identifier");
  expect(label(2)).toContain("(exact and candidate)");
});

function openChainChoice(trigger = screen.getByRole("button", { name: "Copy as text" })) {
  const writes = vi.mocked(writeText).mock.calls.length;
  fireEvent.click(trigger);
  expect(writeText).toHaveBeenCalledTimes(writes);
  return screen.getByRole("dialog", { name: /copy/i });
}

async function refreshWithCopyChoice(trigger: HTMLElement, refresh: () => void) {
  const dialog = openChainChoice(trigger);
  const cancel = within(dialog).getByRole("button", { name: "Cancel" });
  await waitFor(() => expect(cancel).toHaveFocus());
  refresh();
  await waitFor(() => expect(dialog).not.toBeInTheDocument());
  expect(writeText).not.toHaveBeenCalled();
}

async function copyFull(trigger?: HTMLElement) {
  const dialog = openChainChoice(trigger);
  await act(async () => {
    fireEvent.click(within(dialog).getByRole("button", { name: "Full" }));
  });
}

describe("Copy as text", () => {
  it.each(["", " \t\u2003"])("omits a blank ambiguous key %j from the header and confirmed copy", async (value) => {
    const edges = fixtureEdges("pairAndGroupDisjoint").filter((edge) => edge.strength === "ambiguous");
    for (const edge of edges) {
      edge.key = { kind: "activityId", value };
      edge.evidence = edge.evidence.map((row) => ({ ...row, field: "activityId", value }));
    }
    const items = idsOf(edges).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000));
    vi.mocked(writeText).mockResolvedValueOnce(undefined);
    show(makeData({ items, edges }));
    expect.soft(screen.queryByText(/^key ActivityId/)).toBeNull();
    expect(document.querySelectorAll("line[data-connector]")).toHaveLength(0);
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    trigger.focus();
    pressEnter(trigger);
    const dialog = screen.getByRole("dialog", { name: /copy/i });
    expect(dialog).toHaveAccessibleDescription(/Full includes unmasked identifiers.*secrets/i);
    expect(writeText).not.toHaveBeenCalled();
    const full = within(dialog).getByRole("button", { name: "Full" });
    full.focus();
    await act(async () => { pressEnter(full); });
    expect(writeText).toHaveBeenCalledTimes(1);
    const copied = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    expect.soft(copied).not.toMatch(/^Reported key \(no link\):/m);
    for (const text of [screen.getByTestId("correlation-detail").textContent, copied]) {
      expect.soft(text).not.toMatch(/includes ActivityId|Different identifiers group/);
      expect(text).toContain("No single link between two of them is established.");
    }
  });

  it.each(["Cancel", "Escape"])("dismisses the privacy choice with %s without copying", async (action) => {
    show(pairData());
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    const ipc = vi.mocked(invoke).mockClear();
    const dialog = openChainChoice(trigger);
    const controls = within(dialog);
    expect(dialog).toHaveAccessibleDescription(/Full includes unmasked identifiers.*secrets/i);
    expect(controls.getByText(/Full includes unmasked identifiers/i)).toBeVisible();
    expect(controls.queryByRole("button", { name: "Masked" })).toBeNull();
    expect(controls.getByRole("button", { name: "Full" })).toBeVisible();
    const cancel = controls.getByRole("button", { name: "Cancel" });
    await waitFor(() => expect(cancel).toHaveFocus());
    if (action === "Escape") fireEvent.keyDown(cancel, { key: "Escape", code: "Escape" });
    else fireEvent.click(cancel);
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(trigger).toHaveFocus();
    expect(writeText).not.toHaveBeenCalled();
    expect(ipc).not.toHaveBeenCalled();
  });

  it("requests confirmation for each copy of the original visible preview", async () => {
    const guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const first = eventItem(1, T0, "info", `${guid} ${"x".repeat(103)}PRIVATE`);
    if (first.origin.kind !== "event") throw new Error("Expected an event");
    first.origin.enrollmentId = guid;
    const preview = `${guid} ${"x".repeat(102)}…`;
    const items = [first, eventItem(2, T0 + 6_000, "error", "Auto MDM Enroll: Failed"),
      eventItem(3, T0 + 7_000, "info", "outside-pair-evidence")];
    vi.mocked(writeText).mockResolvedValue(undefined);
    show(pairData({ items, totalEdges: 30, scope: { visibleCount: 3, loadedCount: 9, textLogCount: 0 } }));
    const sequence = screen.getByRole("region", { name: "Sequence" });
    expect(within(sequence).getByText(preview)).toBeVisible();
    const ipc = vi.mocked(invoke).mockClear();
    const dialog = openChainChoice();
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
    expect(writeText).toHaveBeenCalledTimes(1);
    const full = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    expect(full).toContain(preview);
    await copyFull();
    expect(writeText).toHaveBeenCalledTimes(2);
    const second = requireFixture(vi.mocked(writeText).mock.calls[1])[0];
    expect(second).toBe(full);
    for (const text of [full, second]) {
      expect(text).toContain("Key: activityId x");
      expect(text).toContain("computed over the 3 events visible");
      expect(text).toContain("Correlation details are paged and bounded");
      expect(text).not.toMatch(/PRIVATE|outside-pair-evidence/);
    }
    expect(within(sequence).getByText(preview)).toBeVisible();
    expect(ipc).not.toHaveBeenCalled();
  });

  it.each([
    ["stable", "positioned"], ["entries", "positioned"], ["loading", "positioned"], ["source", "positioned"],
    ["stable", "unresolved"], ["entries", "unresolved"],
    ["stable", "unpositioned"], ["entries", "unpositioned"],
  ] as const)("rechecks the open text log before Full confirmation (%s, %s)", async (change, position) => {
    const unresolved = position === "unresolved";
    const { useLogStore } = await import("../../stores/log-store");
    const previous = useLogStore.getState();
    onTestFinished(() => { useLogStore.setState(previous); });
    const { origin, message } = unplacedLog(7);
    if (origin.kind !== "log") throw new Error("Expected a log fixture");
    const timestamp = recordFor(7).timestampEpoch;
    const entry = {
      id: origin.recordId, lineNumber: origin.line, message, component: origin.component, timestamp,
      timestampDisplay: null, severity: "Info", thread: null, threadDisplay: null, sourceFile: origin.source,
      format: "Ccm", filePath: origin.file, timezoneOffset: null,
    } as const;
    useLogStore.setState({
      entries: [entry], activeSource: { kind: "file", path: origin.file }, sourceOpenMode: null, isLoading: false,
    });
    const event = recordFor(1);
    seedStore([event]);
    vi.mocked(writeText).mockResolvedValue(undefined);
    const items = [eventItem(1, event.timestampEpoch)];
    const log: TimelineItem = { origin, timestampMs: timestamp, severity: "info", message };
    if (!unresolved) items.push(position === "positioned"
      ? { ...log, logInput: { kind: "entry", ordinal: 0 } }
      : log);
    const data = pairData({
      items, edges: [synthetic("open-log", rid(1), timelineOriginId(origin))],
      scope: { visibleCount: 1, loadedCount: 1, textLogCount: 1 },
      scan: unresolved ? { state: "incomplete", stoppedBy: "budget" } : {},
      unplaced: { scanComplete: !unresolved },
      unplacedList: { items: [], total: 0 },
    });
    show(data);
    if (unresolved) expect(data.model?.chains[0]?.unresolvedMemberIds).toEqual([timelineOriginId(origin)]);
    else expect(within(screen.getByRole("region", { name: "Sequence" })).getByText(message)).toBeVisible();
    const dialog = openChainChoice();
    const full = within(dialog).getByRole("button", { name: "Full" });
    await act(async () => {
      if (change === "entries") useLogStore.setState({ entries: [{ ...entry, message: unplacedLog(8).message }] });
      if (change === "loading") useLogStore.setState({ isLoading: true });
      if (change === "source") useLogStore.setState({ activeSource: null });
      expect(full).toBeInTheDocument();
      fireEvent.click(full);
    });
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    if (change === "stable") {
      const expected = unresolved ? "Reading the timeline stopped at its memory limit" : message;
      expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining(expected));
    } else expect(writeText).not.toHaveBeenCalled();
  });

  it.each(["stable", "records", "generation", "loading", "time zone"] as const)("rechecks the live source before Full confirmation (%s)", async change => {
    const records = [recordFor(1), recordFor(2)];
    seedStore(records);
    vi.mocked(writeText).mockResolvedValue(undefined);
    show(positionedPairData(records));
    const selected = useEvtxCorrelationStore.getState().selectedChainId;
    expect(selected).not.toBeNull();
    const generation = useEvtxStore.getState().loadGeneration;
    const dialog = openChainChoice();
    const full = within(dialog).getByRole("button", { name: "Full" });
    await act(async () => {
      // Confirm before React can reconcile the open dialog with the new store state.
      if (change === "records") useEvtxStore.setState({ records: records.map(row => ({ ...row, message: "replacement" })) });
      if (change === "generation") useEvtxStore.getState().beginSourceOpen().finish();
      if (change === "loading") useEvtxStore.setState({ isLoading: true });
      if (change === "time zone") useEvtxStore.setState({ timeZoneMode: "local" });
      expect(useEvtxStore.getState().loadGeneration).toBe(generation + Number(change === "generation"));
      expect(useEvtxStore.getState().isLoading).toBe(change === "loading");
      expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(selected);
      expect(full).toBeInTheDocument();
      fireEvent.click(full);
    });
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    if (change === "stable") {
      expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 1[\s\S]*message 2/));
    } else expect(writeText).not.toHaveBeenCalled();
  });

  it.each([
    ["bridge", false], ["unrelated", false], ["bridge", true], ["unrelated", true],
  ] as const)("rechecks the selected copy after a %s field dispute (pending write: %s)", async (kind, pending) => {
    const bridge = kind === "bridge";
    const records = [1, 2, 3, 4].map(id => ({ ...recordFor(id), activityId: "x" }));
    seedStore(records);
    const items = records.map(({ id, timestampEpoch, activityId }, inputOrdinal) => {
      const item = eventItem(id, timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      return { ...item, origin: { ...item.origin, inputOrdinal, activityId } };
    });
    const edges = [...fixtureEdges("exactPair"), ...fixtureEdges("exactPair", bridge ? 1 : 2)];
    const gaps = { ...classifyCoverageGaps([], 1), sourceLoadFailed: true };
    const data = pairData({ items, edges, gaps });
    const reduced = pairData({ items, edges: edges.slice(0, 1), gaps });
    const selected = requireFixture(data.model?.chains.find(row => row.memberIds.includes(rid(1))));
    const surviving = requireFixture(reduced.model?.chains[0]);
    expect(surviving.id).toBe(selected.id);
    if (bridge) expect(selected.memberIds).toContain(rid(3));
    else expect(surviving).toEqual(selected);
    useEvtxCorrelationStore.getState().selectChain(selected.id);
    const { update } = show(bridge ? { ...data, stage: "scanning" } : data);
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    const dialog = openChainChoice(trigger);
    const full = within(dialog).getByRole("button", { name: "Full" });
    const write = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(write.promise);
    if (pending) {
      fireEvent.click(full);
      expect(writeText).toHaveBeenCalledOnce();
    }
    const latest = requireFixture(reduced.counts);
    const counts = { ...requireFixture(data.counts), model: latest.model, linkPartners: latest.linkPartners };
    // A gap retry retains the old detail. A ready refresh rebuilds both models over the same items.
    update(bridge ? { ...data, stage: "scanning", counts }
      : { ...data, model: reduced.model, linkPartners: reduced.linkPartners, counts });
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(selected.id);
    if (!pending && bridge) {
      expect(dialog).not.toBeInTheDocument();
      expect(trigger).toHaveAttribute("aria-disabled", "true");
      expect(writeText).not.toHaveBeenCalled();
      return;
    }
    if (!pending) {
      expect(dialog).toBeInTheDocument();
      fireEvent.click(full);
      expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 1[\s\S]*message 2/));
    }
    await act(async () => { write.resolve(undefined); await write.promise; });
    if (bridge) expect(status()).toBeEmptyDOMElement();
    else expect(status()).toHaveTextContent("Copied the chain as text.");
  });

  it.each([
    [true, false], [false, false], [true, true], [false, true],
  ] as const)("rechecks a changed coverage reason for Full copy (selected: %s, pending: %s)", async (selected, pending) => {
    const edges = [...fixtureEdges("gappedPair"), ...fixtureEdges("gappedPair", 10)];
    const items = idsOf(edges).map(id => eventItem(numberOf(id), T0 + numberOf(id) * 1_000));
    const build = (changed: number) => makeData({ items, edges: edges.map((edge, index) => ({
      ...edge, coverage: { state: "gap" as const, gap: { source: edge.fromId,
        reason: index === changed ? "channel unavailable" : "log truncated" } },
    })) });
    const data = build(-1);
    const first = requireFixture(edges[0]);
    const target = requireFixture(data.model?.chains.find(row => row.memberIds.includes(first.fromId)));
    expect(target.strength).toBe("coverageBlocked");
    useEvtxCorrelationStore.getState().selectChain(target.id);
    const { update } = show(data);
    const write = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(write.promise);
    const dialog = openChainChoice();
    const full = within(dialog).getByRole("button", { name: "Full" });
    if (pending) fireEvent.click(full);
    const next = build(selected ? 0 : 1);
    update({ ...data, model: next.model, counts: next.counts });
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(target.id);
    expect(screen.getByTestId("correlation-detail")).toHaveTextContent(selected ? "channel unavailable" : "log truncated");
    if (!pending && selected) {
      expect(dialog).not.toBeInTheDocument();
      expect(writeText).not.toHaveBeenCalled();
      return;
    }
    if (!pending) {
      expect(dialog).toBeInTheDocument();
      fireEvent.click(full);
    }
    expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("log truncated"));
    await act(async () => { write.resolve(undefined); await write.promise; });
    if (selected) expect(status()).toBeEmptyDOMElement();
    else expect(status()).toHaveTextContent("Copied the chain as text.");
  });

  it.each([
    ["ambiguous", "matching", false], ["ambiguous", "unrelated", true],
    ["ambiguous", "selected", false], ["ambiguous", "selected", true],
    ["coverageBlocked", "matching", false], ["coverageBlocked", "unrelated", true],
    ["coverageBlocked", "selected", false], ["coverageBlocked", "selected", true],
  ] as const)("rechecks retained %s warnings before Full copy (%s counts, omitted: %s)", async (strength, change, omitted) => {
    const group = (offset: number, changed: boolean) => {
      if (strength === "coverageBlocked") {
        return fixtureEdges("gappedPair", offset).map(edge => ({
          ...edge, coverage: { state: "gap" as const, gap: { source: edge.fromId,
            reason: changed ? "channel unavailable" : "log truncated" } },
        }));
      }
      const value = changed ? "replacement-activity" : "original-activity";
      const edges = fixtureEdges("pairAndGroupDisjoint", offset).filter(edge => edge.strength === "ambiguous");
      for (const edge of edges) {
        edge.key = { kind: "activityId", value };
        edge.evidence = edge.evidence.map(row => ({ ...row, field: "activityId", value }));
      }
      return edges;
    };
    const prefix = Array.from({ length: omitted ? 100 : 0 }, (_, i) =>
      synthetic(`prefix-${i}`, rid(100 + 2 * i), rid(101 + 2 * i)));
    const original = group(0, false);
    const edges = [...prefix, ...original, ...group(10, false)];
    const items = idsOf(edges).map(id => eventItem(numberOf(id), T0 + numberOf(id) * 1_000));
    const data = makeData({ items, edges });
    const target = requireFixture(makeData({ items, edges: original }).model?.chains[0]);
    expect(target.strength).toBe(strength);
    useEvtxCorrelationStore.getState().selectChain(target.id);
    vi.mocked(writeText).mockResolvedValue(undefined);
    const { update } = show(data);
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    const dialog = openChainChoice(trigger);
    const counts = makeCounts({ items: [], edges: [
      ...prefix, ...group(0, change === "selected"), ...group(10, change === "unrelated"),
    ] });
    expect(counts.model.chains.some(row => row.id === target.id)).toBe(!omitted);
    if (omitted) expect(counts.model.beyondCap?.some(row => row.id === target.id)).toBe(true);
    update({ ...data, stage: "scanning", counts });
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", target.id);
    const warning = strength === "ambiguous" ? "ActivityId original-activity" : "log truncated";
    expect(screen.getByTestId("correlation-detail")).toHaveTextContent(warning);
    if (change === "selected") {
      expect.soft(dialog).not.toBeInTheDocument();
      expect.soft(trigger).toHaveAttribute("aria-disabled", "true");
      if (dialog.isConnected) await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
      expect(writeText).not.toHaveBeenCalled();
      return;
    }
    expect(dialog).toBeInTheDocument();
    expect(writeText).not.toHaveBeenCalled();
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
    expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining(warning));
    expect(requireFixture(vi.mocked(writeText).mock.calls[0])[0]).toContain(strength === "ambiguous"
      ? "No single link between two of them is established." : "A coverage gap stops a link");
  });

  it.each(["chain", "model"])("retires an open privacy choice when the %s changes", async (change) => {
    const data = change === "chain" ? mixedData() : pairData();
    const { update } = show(data);
    const selected = useEvtxCorrelationStore.getState().selectedChainId;
    const dialog = openChainChoice();
    const full = within(dialog).getByRole("button", { name: "Full" });
    if (change === "chain") {
      const other = requireFixture(data.model?.chains[1]);
      act(() => useEvtxCorrelationStore.getState().selectChain(other.id));
      expect(useEvtxCorrelationStore.getState().selectedChainId).not.toBe(selected);
    } else {
      update(pairData({ items: [eventItem(1, T0, "error", "Auto MDM Enroll: Failed"), eventItem(2, T0 + 6_000)] }));
      expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(selected);
    }
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    await act(async () => { fireEvent.click(full); });
    expect(writeText).not.toHaveBeenCalled();
  });

  it.each([
    { outcome: "success", region: status, message: "Copied the chain as text." },
    { outcome: "failure", region: alertText, message: "Copy failed: clipboard denied" },
  ])("announces a repeated clipboard $outcome in the mounted live region", async ({ outcome, region, message }) => {
    if (outcome === "success") vi.mocked(writeText).mockResolvedValueOnce(undefined);
    else vi.mocked(writeText).mockRejectedValueOnce(new Error("clipboard denied"));
    show(mixedData());
    const button = screen.getByRole("button", { name: "Copy as text" });
    await copyFull(button);
    await waitFor(() => expect(region()).toHaveTextContent(message));
    const mounted = region();
    const repeat = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(repeat.promise);

    const changes: string[] = [];
    const observer = new MutationObserver((records) => {
      for (const record of records) {
        record.removedNodes.forEach((node) => changes.push(`removed ${node.textContent}`));
        record.addedNodes.forEach((node) => changes.push(`added ${node.textContent}`));
      }
    });
    observer.observe(mounted, { childList: true, subtree: true });
    try {
      await copyFull(button);
      expect(writeText).toHaveBeenCalledTimes(2);
      expect.soft(mounted).toBeEmptyDOMElement();
      await act(async () => {
        if (outcome === "success") repeat.resolve(undefined);
        else repeat.reject(new Error("clipboard denied"));
        await repeat.promise.catch(() => undefined);
      });
      await waitFor(() => expect(changes).toEqual([`removed ${message}`, `added ${message}`]));
      expect(region()).toBe(mounted);
      expect(mounted).toHaveTextContent(message);
    } finally {
      observer.disconnect();
    }

    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    expect(status()).toBeEmptyDOMElement();
    expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
  });

  it.each([
    { timing: "settled", outcome: "success" },
    { timing: "settled", outcome: "failure" },
    { timing: "late", outcome: "success" },
    { timing: "late", outcome: "failure" },
  ])("discards a $timing clipboard $outcome when new evidence retains the chain ID", async ({ timing, outcome }) => {
    const copy = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(copy.promise);
    const { update } = show(pairData());
    const selected = useEvtxCorrelationStore.getState().selectedChainId;
    expect(selected).not.toBeNull();
    await copyFull();
    expect(writeText).toHaveBeenCalledTimes(1);
    const settle = async () => {
      await act(async () => {
        if (outcome === "success") copy.resolve(undefined);
        else copy.reject(new Error("clipboard denied"));
        await copy.promise.catch(() => undefined);
      });
    };
    if (timing === "settled") {
      await settle();
      if (outcome === "success") expect(status()).toHaveTextContent("Copied the chain as text.");
      else expect(alertText()).toHaveTextContent("Copy failed: clipboard denied");
    }
    update(expandedPairData());
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(selected);
    expect(document.querySelectorAll("[data-sequence-entry]")).toHaveLength(3);
    if (timing === "late") await settle();
    expect(status()).toBeEmptyDOMElement();
    expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
  });
  it.each([
    {
      scenario: "mixed candidate chain",
      edges: [...fixtureEdges("exactPair"), ...fixtureEdges("secondaryPair", 1)],
      expected: "At least one pair in this chain of 3 entries has a candidate link. The chain remains unconfirmed.",
      overclaim: "A secondary identifier matches across 3 entries",
    },
    {
      scenario: "overlapping groups",
      edges: fixtureEdges("sharedMember"),
      expected: "Different identifiers group these 5 entries. No single link between two of them is established." +
        " A coverage gap indicates incomplete evidence for this group.",
      overclaim: "5 entries share more than one identifier value",
    },
    {
      scenario: "partially loaded overlapping groups",
      edges: fixtureEdges("sharedMember").slice(0, 2),
      totalEdges: fixtureEdges("sharedMember").length,
      expected: "The ambiguous group of 5 entries includes ActivityId x. No single link between two of them is established." +
        " A coverage gap indicates incomplete evidence for this group.",
      overclaim: "5 entries share ActivityId x",
    },
  ])("limits the explanation to the evidence for $scenario on screen and in copied text", async ({ edges, totalEdges, expected, overclaim }) => {
    vi.mocked(writeText).mockResolvedValue(undefined);
    const items = idsOf(edges).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000));
    show(makeData({ items, edges, totalEdges }));
    await copyFull();
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const text = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    expect(text).not.toContain(overclaim);
    expect(text).toContain(expected);
    expect(screen.getByText(expected)).toBeVisible();
    expect(screen.queryByText(overclaim, { exact: false })).toBeNull();
  });

  it("copies the visible preview and only the selected pair's evidence", async () => {
    vi.mocked(writeText).mockResolvedValueOnce(undefined);
    const edge = requireFixture(fixtureEdges("exactPair")[0]);
    const unrelated = "outside-pair-evidence";
    edge.evidence.push({ originId: rid(3), field: "activityId", value: unrelated });
    const prefix = `${"a".repeat(138)}😀`;
    const tail = "hidden-message-suffix";
    const items = [eventItem(1, T0, "error", `${prefix}x${tail}`), eventItem(2, T0 + 6_000), eventItem(3, T0 + 7_000)];
    show(pairData({ items, edges: [edge] }));
    const sequence = screen.getByRole("region", { name: "Sequence" });
    expect(within(sequence).getByText(`${prefix}…`)).toBeVisible();
    expect.soft(document.body.textContent).not.toContain(unrelated);

    await copyFull();
    await waitFor(() => expect(status()).toHaveTextContent("Copied the chain as text."));
    expect(writeText).toHaveBeenCalledTimes(1);
    const text = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    const table = screen.getByRole("table");
    for (const label of ["101 · System", "102 · System"]) {
      expect(within(table).getByText(label)).toBeVisible();
      expect(text).toContain(`${label}: activityId = ${edge.key.value}`);
    }
    expect.soft(text).toContain(`${prefix}…`);
    expect.soft(text).not.toContain(tail);
    expect.soft(text).not.toContain(unrelated);
  });

  it("shows the copied coverage warning only while the affected exact chain is selected", async () => {
    vi.mocked(writeText).mockResolvedValue(undefined);
    const gaps = classifyCoverageGaps([{ source: rid(1), reason: "alias conflict" }], 1);
    show(mixedData({ gaps }));
    const warning = "A coverage gap affects an entry in this chain, so some links may be missing.";
    await copyFull();
    await waitFor(() => expect(status()).toHaveTextContent("Copied the chain as text."));
    expect(writeText).toHaveBeenCalledTimes(1);
    const text = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    expect(text).toContain("Exact: ");
    expect(text).toContain(warning);
    expect(screen.queryByTestId("correlation-notices")).toBeNull();
    expect.soft(screen.getByTestId("correlation-detail")).toHaveTextContent(warning);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "ArrowDown" });
    expect(screen.getByTestId("correlation-detail")).not.toHaveTextContent(warning);
  });

  it("copies the selected chain's text and says so", async () => {
    vi.mocked(writeText).mockResolvedValue(undefined);
    show(pairData());
    await copyFull();
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const text = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    expect(text).toContain("Exact: 101 · first failed");
    expect(text).toContain("Sequence (ordered by recorded time; order is not evidence of cause)");
    await waitFor(() => expect(status()).toHaveTextContent("Copied the chain as text."));
    expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
  });

  it.each([1, 2])("rechecks an open Full choice against an incomplete unplaced preview on retry (disputed ordinal %i)", async ordinal => {
    const first = recordFor(1);
    seedStore([first, ...[2, 3].map(id => ({ ...recordFor(id), timestamp: "", timestampEpoch: null }))]);
    const placed = eventItem(1, first.timestampEpoch);
    const { origin } = eventItem(2, T0);
    if (placed.origin.kind !== "event" || origin.kind !== "event") throw new Error("Expected event fixtures");
    const preview: UnplacedItem = {
      reason: "missingTimestamp", message: "message 2", origin: { ...origin, inputOrdinal: 1 },
    };
    const data = pairData({
      items: [{ ...placed, origin: { ...placed.origin, inputOrdinal: 0 } }],
      scope: { visibleCount: 3, loadedCount: 3, textLogCount: 0 },
      unplacedList: { items: [preview], total: 2 },
      unplaced: { scanComplete: true, unplacedListComplete: false, unplacedIds: new Set([rid(2)]) },
    });
    expect(data.origins).toBeNull();
    expect(data.itemsById.has(rid(2))).toBe(false);
    vi.mocked(writeText).mockResolvedValue(undefined);
    const { update } = show(data);
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    const dialog = openChainChoice(trigger);
    update({ ...data, stage: "scanning", currentDisputedOrdinals: new Set([ordinal]) });
    if (ordinal === 1) {
      await waitFor(() => expect(dialog).not.toBeInTheDocument());
      expect(trigger).toHaveAttribute("aria-disabled", "true");
      expect(trigger).toHaveAttribute("title", "An entry in this chain has conflicting evidence.");
      expect(writeText).not.toHaveBeenCalled();
      return;
    }
    await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
    expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("Key: activityId x"));
  });

  it.each([
    ["selected recovered", false], ["selected recovered", true],
    ["unrelated recovered", false], ["unrelated recovered", true],
    ["failed again", false], ["failed again", true],
  ] as const)("rechecks Full copy while gap sources retry (%s, pending write: %s)", async (change, pending) => {
    const prefix = [{ source: rid(8) }];
    const failed = () => ({ ...classifyCoverageGaps(prefix, 2), sourceLoadFailed: true });
    const data = pairData({ gaps: failed(), stage: "scanning" });
    const { update } = show(data);
    const trigger = screen.getByRole("button", { name: "Copy as text" });
    const dialog = openChainChoice(trigger);
    const full = within(dialog).getByRole("button", { name: "Full" });
    const write = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(write.promise);
    if (pending) fireEvent.click(full);
    // The hook publishes the source result before the additional origin lookup finishes.
    const recovered = change !== "failed again";
    const gaps = recovered
      ? classifyCoverageGaps([...prefix, { source: rid(change === "selected recovered" ? 2 : 9) }], 2)
      : failed();
    const counts = { ...requireFixture(data.counts), gaps };
    update({ ...data, counts });
    expect(screen.getByRole("region", { name: "Sequence" })).toHaveTextContent("first failed");
    if (recovered) {
      expect(trigger).toHaveAttribute("aria-disabled", "true");
      expect.soft(trigger).toHaveAttribute("title", "Coverage changed. Wait for the chain to refresh.");
    }
    if (!pending && recovered) {
      expect(dialog).not.toBeInTheDocument();
      expect(writeText).not.toHaveBeenCalled();
      return;
    }
    if (!pending) {
      expect(dialog).toBeInTheDocument();
      expect(writeText).not.toHaveBeenCalled();
      fireEvent.click(full);
    }
    expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringContaining(
      "Could not load all coverage gap sources after repeated attempts",
    ));
    await act(async () => { write.resolve(undefined); await write.promise; });
    if (recovered) expect(status()).toBeEmptyDOMElement();
    else expect(status()).toHaveTextContent("Copied the chain as text.");
  });

  it.each(["placed", "unresolved", "unrelated", "already affected"] as const)(
    "checks the retained chain's coverage disclosure before Full copy (%s)", async mode => {
      const gaps = classifyCoverageGaps([{ source: rid(mode === "already affected" ? 1 : 8) }], 1);
      const data = pairData({
        gaps, stage: "scanning",
        ...(mode === "unresolved" ? { items: [eventItem(1, T0)] } : {}),
      });
      const chain = requireFixture(data.model?.chains[0]);
      expect(chain.unresolvedMemberIds.includes(rid(2))).toBe(mode === "unresolved");
      vi.mocked(writeText).mockResolvedValue(undefined);
      const { update } = show(data);
      const trigger = screen.getByRole("button", { name: "Copy as text" });
      const dialog = openChainChoice(trigger);
      // Neither list has a general warning. Only the selected chain's disclosure can change.
      const current = classifyCoverageGaps([{ source: rid(mode === "unrelated" ? 9 : 2) }], 1);
      update({ ...data, counts: { ...requireFixture(data.counts), gaps: current } });
      if (mode === "placed" || mode === "unresolved") {
        expect(dialog).not.toBeInTheDocument();
        expect(trigger).toHaveAttribute("aria-disabled", "true");
        expect(trigger).toHaveAttribute("title", "Coverage changed. Wait for the chain to refresh.");
        expect(writeText).not.toHaveBeenCalled();
        return;
      }
      expect(dialog).toBeInTheDocument();
      expect(writeText).not.toHaveBeenCalled();
      await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
      expect(writeText).toHaveBeenCalledOnce();
      const text = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
      expect(text.includes("A coverage gap affects an entry in this chain")).toBe(mode === "already affected");
    },
  );

  describe("chain copy feedback", () => {
    const scope = { visibleCount: 2, loadedCount: 2, textLogCount: 0 };
    const warning = "Events outside the view can make an Exact link ambiguous.";

    it.each(["settled", "pending"])("discards %s clipboard success when only unplaced-list completeness changes", async (timing) => {
      const copy = deferred<void>();
      vi.mocked(writeText).mockReturnValueOnce(copy.promise);
      const data = pairData({
        items: [eventItem(1, T0)],
        unplaced: { scanComplete: true, unplacedListComplete: true, unplacedIds: new Set([rid(2)]) },
      });
      const { update } = show(data);
      expect(screen.getByTestId("partial-notice")).toHaveTextContent("carries no timestamp");
      await copyFull();
      expect(requireFixture(vi.mocked(writeText).mock.calls[0])[0]).toContain("carries no timestamp");
      const settle = () => act(async () => { copy.resolve(undefined); await copy.promise; });
      if (timing === "settled") {
        await settle();
        expect(status()).toHaveTextContent("Copied the chain as text.");
      }
      update({ ...data, unplaced: { ...data.unplaced, unplacedListComplete: false } });
      expect(screen.getByTestId("partial-notice")).toHaveTextContent("has no loaded timeline position");
      if (timing === "pending") await settle();
      expect(writeText).toHaveBeenCalledTimes(1);
      expect(status()).toBeEmptyDOMElement();
    });

    it.each(["success", "failure"])("clears a settled %s only when the copied disclosure changes", async (outcome) => {
      if (outcome === "success") vi.mocked(writeText).mockResolvedValueOnce(undefined);
      else vi.mocked(writeText).mockRejectedValueOnce(new Error("clipboard denied"));
      const data = pairData({ scope: { ...scope, loadedCount: 3 } });
      const { update } = show(data);
      const region = outcome === "success" ? status : alertText;
      const message = outcome === "success" ? "Copied the chain as text." : "Copy failed: clipboard denied";
      await copyFull();
      await waitFor(() => expect(region()).toHaveTextContent(message));
      update({ ...data, scope: { ...scope, loadedCount: 4 } });
      expect(screen.getByTestId("correlation-notices")).toHaveTextContent(warning);
      expect(region()).toHaveTextContent(message);
      update({ ...data, scope });
      expect(screen.queryByTestId("correlation-notices")).toBeNull();
      expect(status()).toBeEmptyDOMElement();
      expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
    });

    it.each(["scope", "time zone"])("discards a rejected repeat after only the %s changes and copies the current text", async (change) => {
      const repeat = deferred<void>();
      vi.mocked(writeText).mockResolvedValueOnce(undefined).mockReturnValueOnce(repeat.promise).mockResolvedValueOnce(undefined);
      const data = pairData({ scope });
      const { update } = show(data);
      const button = screen.getByRole("button", { name: "Copy as text" });
      await copyFull(button);
      await waitFor(() => expect(status()).toHaveTextContent("Copied the chain as text."));
      await copyFull(button);
      expect(writeText).toHaveBeenCalledTimes(2);
      expect.soft(status()).toBeEmptyDOMElement();
      const previous = requireFixture(vi.mocked(writeText).mock.calls[1])[0];
      expect(previous).not.toContain(warning);
      expect(previous).toMatch(/^Time zone: UTC$/m);
      if (change === "scope") update({ ...data, scope: { ...scope, loadedCount: 3 } });
      else act(() => useEvtxStore.setState({ timeZoneMode: "local" }));
      await act(async () => {
        repeat.reject(new Error("stale clipboard failure"));
        await repeat.promise.catch(() => undefined);
      });
      expect.soft(status()).toBeEmptyDOMElement();
      expect.soft(screen.queryByTestId("correlation-action-alert")).toBeNull();

      await copyFull(button);
      await waitFor(() => expect(status()).toHaveTextContent("Copied the chain as text."));
      expect(writeText).toHaveBeenCalledTimes(3);
      const current = requireFixture(vi.mocked(writeText).mock.calls[2])[0];
      if (change === "scope") expect(current).toContain(warning);
      else expect(current).toMatch(/^Time zone: UTC[+-]/m);
      expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
      if (change === "scope") update(data);
      else act(() => useEvtxStore.setState({ timeZoneMode: "utc" }));
      expect(status()).toBeEmptyDOMElement();
    });

    it("keeps unrelated marker replies and table filter failures across scope changes", () => {
      const data = pairData({ scope });
      const { update } = show(data);
      fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
      expect(status()).toHaveTextContent("No loaded event matches this entry, so no record is selected.");
      update({ ...data, scope: { ...scope, loadedCount: 3 } });
      expect(status()).toHaveTextContent("No loaded event matches this entry, so no record is selected.");
      fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
      expect(alertText()).toHaveTextContent("2 events of this chain are not loaded.");
      update(data);
      expect(alertText()).toHaveTextContent("2 events of this chain are not loaded.");
    });
  });

  it.each([2, 3])("checks pending clipboard feedback after a scope update to %i loaded events", async (loadedCount) => {
    const copy = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(copy.promise);
    const scope = { visibleCount: 2, loadedCount: 2, textLogCount: 0 };
    const data = pairData({ scope });
    const { update } = show(data);
    const warning = "Events outside the view can make an Exact link ambiguous.";
    await copyFull();
    expect(writeText).toHaveBeenCalledOnce();
    expect(requireFixture(vi.mocked(writeText).mock.calls[0])[0]).not.toContain(warning);

    update({ ...data, scope: { ...scope, loadedCount } });
    if (loadedCount === 3) expect(screen.getByTestId("correlation-notices")).toHaveTextContent(warning);
    else expect(screen.queryByTestId("correlation-notices")).toBeNull();
    await act(async () => {
      copy.resolve(undefined);
      await copy.promise;
    });
    if (loadedCount === 3) expect(status()).toBeEmptyDOMElement();
    else expect(status()).toHaveTextContent("Copied the chain as text.");
    expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
  });

  it("includes the scope and edge notices in the copy, so a paste cannot read as more certain", async () => {
    vi.mocked(writeText).mockResolvedValue(undefined);
    show(pairData({ totalEdges: 30, scope: { visibleCount: 3, loadedCount: 9, textLogCount: 0 } }));
    await copyFull();
    await waitFor(() => expect(writeText).toHaveBeenCalled());
    const text = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    expect(text).toContain("computed over the 3 events visible");
    expect(text).toContain("Correlation details are paged and bounded");
  });

  it.each<[Partial<DataOptions>, string]>([
    [{ gaps: classifyCoverageGaps([{ source: "correlation", reason: "limit" }], 1) }, "The engine limited correlation"],
    [{ gaps: classifyCoverageGaps([], 40) }, "More coverage gaps may exist"],
    [{ scan: { state: "incomplete", stoppedBy: "budget" } }, "Reading the timeline stopped at its memory limit"],
  ])("keeps the displayed warning in copied evidence (%s)", async (input, warning) => {
    vi.mocked(writeText).mockResolvedValue(undefined);
    show(pairData(input));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(warning);
    await copyFull();
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    expect(vi.mocked(writeText).mock.calls[0]?.[0]).toContain(warning);
  });

  it.each(["success", "failure"])("ignores a late clipboard %s after a source generation change", async outcome => {
    const records = [recordFor(1), recordFor(2)];
    seedStore(records);
    const copy = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(copy.promise);
    show(positionedPairData(records));
    const generation = useEvtxStore.getState().loadGeneration;
    const selected = useEvtxCorrelationStore.getState().selectedChainId;
    await copyFull();
    expect(writeText).toHaveBeenCalledOnce();
    act(() => { useEvtxStore.getState().beginSourceOpen().finish(); });
    expect(useEvtxStore.getState().loadGeneration).toBe(generation + 1);
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(selected);
    await act(async () => {
      if (outcome === "success") copy.resolve(undefined);
      else copy.reject(new Error("clipboard denied"));
      await copy.promise.catch(() => undefined);
    });
    expect(status()).toBeEmptyDOMElement();
    expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
  });

  it.each(["success", "failure"])("ignores a late clipboard %s after selecting another chain", async (outcome) => {
    const copy = deferred<void>();
    vi.mocked(writeText).mockReturnValueOnce(copy.promise);
    show(mixedData());
    const original = useEvtxCorrelationStore.getState().selectedChainId;
    await copyFull();
    expect(writeText).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    expect(useEvtxCorrelationStore.getState().selectedChainId).not.toBe(original);
    await act(async () => {
      if (outcome === "success") copy.resolve(undefined);
      else copy.reject(new Error("clipboard denied"));
      await copy.promise.catch(() => undefined);
    });
    expect(status()).toBeEmptyDOMElement();
    expect(screen.queryByTestId("correlation-action-alert")).toBeNull();
  });

  it("reports a failed copy visibly", async () => {
    vi.mocked(writeText).mockRejectedValue(new Error("clipboard denied"));
    show(pairData());
    await copyFull();
    await waitFor(() => expect(alertText()).toHaveTextContent("Copy failed: clipboard denied"));
    expect(status()).toHaveTextContent("");
  });
});

describe("the evidence index (P8)", () => {
  beforeEach(() => indexBuilds.mockClear());

  it("is not built while the view is open, nor when loaded records change under it", () => {
    seedStore([recordFor(1), recordFor(2)]);
    show(pairData());
    expect(indexBuilds).not.toHaveBeenCalled();
    for (let batch = 3; batch <= 8; batch += 1) {
      act(() => useEvtxStore.setState({ records: [recordFor(1), recordFor(2), recordFor(batch)] }));
    }
    expect(indexBuilds).not.toHaveBeenCalled();
  });

  it("does not navigate to a unique field match without a verified input position", () => {
    const inputs = [recordFor(1), recordFor(2)];
    seedStore(inputs);
    useEvtxLayoutStore.setState({ railTab: "insights" });
    const items = inputs.map((record) => eventItem(record.eventRecordId, record.timestampEpoch));
    show(pairData({ items }));
    expect(indexBuilds).not.toHaveBeenCalled();
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(2)}"]`)));
    expect(indexBuilds).toHaveBeenCalledTimes(1);
    expect.soft(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect.soft(useEvtxLayoutStore.getState().railTab).toBe("insights");
    expect(status()).toHaveTextContent("The original input record could not be verified");
  });

  it("opens a verified session object when it is loaded again before the click", () => {
    const inputs = [recordFor(2), recordFor(1)];
    seedStore([requireFixture(inputs[1])]);
    show(positionedPairData(inputs));
    act(() => useEvtxStore.setState({ records: [...inputs].reverse() }));
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(2)}"]`)));
    expect(indexBuilds).not.toHaveBeenCalled();
    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
  });

  it("builds the field index once on chain filtering and checks current membership", () => {
    const inputs = [recordFor(1), recordFor(2)];
    seedStore([requireFixture(inputs[0])]);
    show({ ...pairData(), inputRecords: inputs });
    act(() => useEvtxStore.setState({ records: inputs }));
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    expect(indexBuilds).toHaveBeenCalledTimes(1);
    expect([...(useEvtxStore.getState().recordScope?.records ?? [])].map((r) => r.eventRecordId).sort()).toEqual([1, 2]);
  });
});

describe("selecting a timed archive row from the plot", () => {
  const line = unplacedLog(7);
  if (line.origin.kind !== "log") throw new Error("Expected a log fixture");
  const origin = { ...line.origin, source: line.origin.file };
  const logId = timelineOriginId(origin);
  const target = {
    ...recordFor(7), id: 42, originKind: "log" as const, eventId: 0, provider: "", computer: "",
    sourceLabel: origin.file, channel: origin.file, message: line.message,
  };

  const archived = { kind: "record", ordinal: 1 } as const;
  function showPlot(
    archives: EvtxRecord[],
    logInput: UnplacedItem["logInput"],
    overrides: Partial<EvtxCorrelationData> = {},
    competingLog = false,
  ) {
    const event = recordFor(1);
    const inputRecords = [event, ...archives];
    seedStore([...inputRecords].reverse());
    useEvtxLayoutStore.setState({ railTab: "insights" });
    const log: TimelineItem = {
      origin, timestampMs: target.timestampEpoch, severity: "info", message: line.message,
      ...(logInput ? { logInput } : {}),
    };
    const items = [eventItem(1, event.timestampEpoch), log];
    if (competingLog) {
      // A different origin ID claims the same submitted record as the plotted line.
      items.push({ ...log, origin: { ...origin, line: 8, recordId: 8 }, message: unplacedLog(8).message });
    }
    const currentDisputedOrdinals = new Set<number>();
    const { duplicateOriginIds } = conflictingOriginIds(
      items, [], [], undefined, currentDisputedOrdinals, new Map(), inputRecords,
    );
    const data = makeData({
      items, edges: [synthetic("added-log", rid(1), logId)],
      scope: { visibleCount: 1, loadedCount: 1, visibleTextCount: archives.length,
        textLogCount: logInput?.kind === "entry" ? logInput.ordinal + 1 : 0 },
    });
    const snapshot = { ...data, inputRecords, currentDisputedOrdinals, duplicateOriginIds, ...overrides };
    return { snapshot, update: show(snapshot).update };
  }

  const archiveMarker = () => requireFixture(document.querySelector<HTMLButtonElement>('button[data-marker][data-kind="log"]'));

  function plot(...args: Parameters<typeof showPlot>) {
    showPlot(...args);
    return archiveMarker();
  }

  it.each([["pointer", true], ["Space", true], ["pointer", false], ["Space", false]] as const)(
    "checks a held archive marker press with %s across a rerender (new session %s)", (gesture, refresh) => {
      const twin = { ...target, id: 43 };
      const { snapshot, update } = showPlot([target, twin], archived, { builtFor: "work:a:1" });
      const space = gesture === "Space";
      const key = { key: " ", code: "Space" };
      const pointer = { pointerId: 1, pointerType: "mouse", isPrimary: true, button: 0 };
      const press = () => {
        const start = archiveMarker();
        const down = space ? fireEvent.keyDown(start, key) : fireEvent.pointerDown(start, { ...pointer, buttons: 1 });
        return () => {
          const end = archiveMarker();
          const up = space ? fireEvent.keyUp(end, key) : fireEvent.pointerUp(end, { ...pointer, buttons: 0 });
          // jsdom omits the click generated by a completed native button gesture.
          if (start === end && start.isConnected && start === archiveMarker() &&
              (!space || (down && up && document.activeElement === start))) {
            fireEvent.click(start, { detail: space ? 0 : 1 });
          }
        };
      };
      act(() => archiveMarker().focus());
      const release = press();
      expect(useEvtxStore.getState().selectedRecordId).toBeNull();
      if (refresh) {
        update({ ...snapshot, updating: true });
        update({ ...snapshot, builtFor: "work:b:1", inputRecords: [requireFixture(snapshot.inputRecords[0]), twin, target] });
      } else {
        update({ ...snapshot });
      }
      expect(archiveMarker()).toHaveFocus();
      release();
      expect(useEvtxStore.getState().selectedRecordId).toBe(refresh ? null : target.id);
      if (!refresh) return;
      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
      expect(archiveMarker()).toHaveFocus();
      const releaseFresh = press();
      releaseFresh();
      expect(useEvtxStore.getState().selectedRecordId).toBe(twin.id);
      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    },
  );

  it("cancels repeated Space on a replacement archive marker until a fresh press", () => {
    const twin = { ...target, id: 43 };
    const { snapshot, update } = showPlot([target, twin], archived, { builtFor: "work:a:1" });
    const key = { key: " ", code: "Space" };
    const first = archiveMarker();
    act(() => first.focus());
    expect(fireEvent.keyDown(first, key)).toBe(true);
    expect.soft(fireEvent.keyDown(first, { ...key, repeat: true })).toBe(false);
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(first).toHaveFocus();
    update({ ...snapshot, updating: true });
    update({ ...snapshot, builtFor: "work:b:1", inputRecords: [requireFixture(snapshot.inputRecords[0]), twin, target] });
    const next = archiveMarker();
    expect(next).not.toBe(first);
    expect(next).toHaveFocus();

    const finish = (repeat: boolean) => {
      const down = fireEvent.keyDown(next, { ...key, repeat });
      const up = fireEvent.keyUp(next, key);
      // jsdom omits the native click following an uncancelled Space gesture.
      if (down && up && document.activeElement === next) fireEvent.click(next, { detail: 0 });
      return down;
    };
    expect.soft(finish(true)).toBe(false);
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    expect(next).toHaveFocus();
    expect(finish(false)).toBe(true);
    expect(useEvtxStore.getState().selectedRecordId).toBe(twin.id);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
  });

  it("opens Details for the unique submitted archive object in a reordered grid", () => {
    fireEvent.click(plot([target], archived));
    expect(useEvtxStore.getState().selectedRecordId).toBe(target.id);
    expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "details" });
    expect(status()).toBeEmptyDOMElement();
  });

  it.each([1, 2])("selects the identical archive row at submitted position %i", (ordinal) => {
    const twin = { ...target, id: 43 };
    fireEvent.click(plot([target, twin], { kind: "record", ordinal }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(ordinal === 1 ? target.id : twin.id);
    expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "details" });
  });

  it.each([
    ["missing position", undefined],
    ["standalone entry at the same ordinal", { kind: "entry", ordinal: 1 }],
    ["out-of-range position", { kind: "record", ordinal: 2 }],
    ["position belonging to a Windows event", { kind: "record", ordinal: 0 }],
  ] as const)("withholds a unique field match with a %s", (_reason, logInput) => {
    fireEvent.click(plot([target], logInput));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "insights" });
    expect(status()).not.toBeEmptyDOMElement();
  });

  it("withholds a plotted log when a different timed origin claims its submitted position", () => {
    fireEvent.click(plot([target], archived, {}, true));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "insights" });
    expect(status()).not.toBeEmptyDOMElement();
  });

  it.each(["disputed position", "duplicate origin", "invalid decimal", "different time", "replacement"])(
    "leaves a timed archive marker unselected with a %s", (reason) => {
      const row = reason === "invalid decimal" ? { ...target, eventRecordIdText: "8" }
        : reason === "different time" ? { ...target, timestampEpoch: target.timestampEpoch + 1 } : target;
      const marker = plot([row], archived, {
        ...(reason === "disputed position" ? { currentDisputedOrdinals: new Set([1]) } : {}),
        ...(reason === "duplicate origin" ? { duplicateOriginIds: new Set([logId]) } : {}),
      });
      if (reason === "replacement") {
        act(() => useEvtxStore.setState({ records: [{ ...target }, recordFor(1)] }));
      }
      fireEvent.click(marker);
      expect(useEvtxStore.getState().selectedRecordId).toBeNull();
      expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "insights" });
      expect(status()).not.toBeEmptyDOMElement();
    },
  );

  it("reports an unverified standalone position outside the submitted entry count", () => {
    fireEvent.click(plot([], { kind: "entry", ordinal: 1 }, {
      scope: { visibleCount: 1, loadedCount: 1, visibleTextCount: 0, textLogCount: 1 },
    }));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "insights" });
    expect(status()).toHaveTextContent(/could not be verified/i);
    expect(status()).not.toHaveTextContent(/standalone log line has no record/i);
  });

  it("explains why a standalone log marker selects no grid row", () => {
    fireEvent.click(plot([], { kind: "entry", ordinal: 0 }));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "insights" });
    expect(status()).toHaveTextContent(/no record to select|no record in the grid/i);
  });
});

describe("selecting an entry's record from the plot", () => {
  it("distinguishes identical event markers by verified identity or Sequence position", () => {
    const first = { ...recordFor(1), id: 71 };
    const second = {
      ...recordFor(2), id: 42, eventId: first.eventId, timestampEpoch: first.timestampEpoch, message: first.message,
    };
    // Session input order differs from Sequence order for these tied timestamps.
    const records = [second, first];
    seedStore(records);
    const items = records.map((record, inputOrdinal) => {
      const item = eventItem(record.eventRecordId, record.timestampEpoch, "info", record.message);
      if (item.origin.kind !== "event") throw new Error("Expected event fixture");
      return { ...item, origin: { ...item.origin, eventId: record.eventId, inputOrdinal } };
    });
    show(pairData({ items }));
    const plot = within(screen.getByRole("figure"));
    expect(plot.getAllByRole("button")).toHaveLength(2);
    for (const [index, record] of [first, second].entries()) {
      const marker = requireFixture(document.querySelector<HTMLButtonElement>(`[data-marker="${rid(record.eventRecordId)}"]`));
      const identity = new RegExp(`(?:Sequence entry ${index + 1}|Record ?ID ${record.eventRecordId})(?![0-9])`, "i");
      expect.soft(marker).toHaveAccessibleName(identity);
      expect.soft(marker.title).toMatch(identity);
      expect(marker).toHaveAccessibleName(marker.title);
      expect.soft(plot.getAllByRole("button", { name: marker.title })).toHaveLength(1);
      fireEvent.click(marker);
      expect(useEvtxStore.getState().selectedRecordId).toBe(record.id);
    }
  });

  it("names both marker offsets when the local hour repeats", () => {
    const start = Date.UTC(2026, 10, 1, 5, 30);
    const end = start + 3_600_000;
    const offset = vi.spyOn(Date.prototype, "getTimezoneOffset").mockImplementation(function (this: Date) {
      return this.getTime() < end ? 240 : 300;
    });
    const hour = vi.spyOn(Date.prototype, "getHours").mockReturnValue(1);
    const minute = vi.spyOn(Date.prototype, "getMinutes").mockReturnValue(30);
    try {
      useEvtxStore.setState({ timeZoneMode: "local" });
      show(pairData({ items: [eventItem(1, start), eventItem(2, end)] }));
      for (const [id, zone] of [[1, "UTC-04:00"], [2, "UTC-05:00"]] as const) {
        const marker = document.querySelector(`[data-marker="${rid(id)}"]`);
        if (!marker) throw new Error("Missing clock-change marker");
        const clock = `01:30:00.000 (${zone})`;
        expect.soft(marker.getAttribute("aria-label")).toContain(clock);
        expect.soft(marker.getAttribute("title")).toContain(clock);
      }
    } finally {
      minute.mockRestore();
      hour.mockRestore();
      offset.mockRestore();
    }
  });

  it("keeps Details for a unique marker in a collapsed table group until filtered out", async () => {
    const records = [recordFor(1), recordFor(2)];
    seedStore(records);
    useEvtxStore.setState({
      selectedChannels: new Set(["System"]),
      loadedChannels: new Set(["System"]),
      timeWindow: "all",
      groupBy: ["channel"],
      collapsedGroups: allGroupKeys(records, ["channel"]),
    });
    useEvtxLayoutStore.setState({ railTab: "insights" });
    const errors = watchConsoleErrors();
    const ipc = vi.mocked(invoke).mockClear().mockResolvedValueOnce(null);
    onTestFinished(() => { ipc.mockReset(); });
    await act(async () => {
      render(<div hidden><EvtxTimeline nowEpoch={T0} /></div>);
    });
    expect(ipc.mock.calls[0]?.[0]).toBe("load_markers");
    show(positionedPairData(records));
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(2)}"]`)));
    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");

    act(() => useEvtxStore.setState({ filterEventIds: "101" }));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    await waitFor(() => expect(useMarkerStore.getState().loadingFiles.size).toBe(0));
    expect(errors).not.toHaveBeenCalled();
  });

  it("retains both candidate origins and excludes an ambiguous stable ID from itemsById", () => {
    const item = eventItem(1, T0);
    if (item.origin.kind !== "event") throw new Error("Expected event fixture");
    const other = { ...item, origin: { ...item.origin, provider: `${item.origin.provider}-other` } };
    const data = pairData({ items: [item, other, eventItem(2, T0 + 6000)] });

    expect(data.origins?.get(rid(1))).toHaveLength(2);
    expect(data.itemsById.has(rid(1))).toBe(false);
  });

  it("resolves identical duplicates like a single event", () => {
    const item = eventItem(1, T0);
    const data = pairData({ items: [item, eventItem(1, T0), eventItem(2, T0 + 6000)] });

    expect(data.origins?.get(rid(1))).toEqual(pairData({}).origins?.get(rid(1)));
    expect(data.itemsById.get(rid(1))).toEqual(item);
  });

  it("reports unknown origins when the unplaced list is incomplete", () => {
    const data = pairData({ unplaced: { unplacedListComplete: false } });

    expect(data.origins).toBeNull();
  });

  it.each(["conflicting", "unknown", "missing"])("does not select a preferred marker with %s origins", (state) => {
    const records = [recordFor(1), recordFor(2)];
    seedStore(records);
    useEvtxLayoutStore.setState({ railTab: "insights" });
    const data = positionedPairData(records);
    const item = requireFixture(data.itemsById.get(rid(1)));
    if (item.origin.kind !== "event") throw new Error("Expected event fixture");
    const other = { ...item, origin: { ...item.origin, provider: "Other" } };
    const origins = state === "unknown" ? null : state === "missing" ? new Map() : originLookup([item, other], []);
    const { update } = show({ ...data, origins });
    const activate = () => fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    activate();
    expect.soft(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect.soft(useEvtxLayoutStore.getState().railTab).toBe("insights");
    update({ ...data, origins: originLookup([item, { ...item }], []) });
    activate();
    expect(useEvtxStore.getState().selectedRecordId).toBe(1);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
  });

  it.each(["matching UTC", "off by 1 ms", "unknown offset"])("checks recovered Windows time when activating a positioned marker (%s)", mode => {
    const first = { ...recordFor(1), id: 71 };
    const second = recordFor(2);
    const iso = new Date(first.timestampEpoch + Number(mode === "off by 1 ms")).toISOString();
    const submitted = { ...first, timestampEpoch: null, timestamp: mode === "unknown offset" ? iso.replace("Z", "-00:00") : iso };
    const records = [submitted, second];
    seedStore(records);
    useEvtxLayoutStore.setState({ railTab: "insights" });
    show({ ...positionedPairData([first, second]), inputRecords: records });

    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    const matches = mode === "matching UTC";
    expect.soft(useEvtxStore.getState().selectedRecordId).toBe(matches ? submitted.id : null);
    expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: matches ? "details" : "insights" });
    if (!matches) expect(status()).toHaveTextContent("The original input record could not be verified");
  });

  it.each([1_000, -2])("refuses a verified input position when the marker is one millisecond later (%i ms)", (timestampEpoch) => {
    const first = { ...recordFor(1), timestampEpoch };
    const second = { ...recordFor(2), timestampEpoch: 0 };
    const records = [first, second];
    seedStore(records);
    useEvtxLayoutStore.setState({ railTab: "insights" });
    const data = positionedPairData([{ ...first, timestampEpoch: first.timestampEpoch + 1 }, second]);
    show({ ...data, inputRecords: records });

    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    expect.soft(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect.soft(useEvtxLayoutStore.getState().railTab).toBe("insights");
    expect.soft(status()).toHaveTextContent("The original input record could not be verified");

    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(2)}"]`)));
    expect(useEvtxStore.getState().selectedRecordId).toBe(second.id);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
  });

  it("does not open replacement records through a stale marker while updating", () => {
    seedStore([{ ...recordFor(2), id: 77, message: "replacement export", timestampEpoch: T0 + 90_000 }]);
    useEvtxLayoutStore.setState({ railTab: "insights" });
    show(pairData({ builtFor: "old:1", updating: true }));
    const marker = document.querySelector(`[data-marker="${rid(2)}"]`);
    if (!marker) throw new Error("Missing retained marker");
    fireEvent.click(marker);
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
  });

  it("selects and scopes only the submitted representative of identical event copies", () => {
    const first = { ...recordFor(1), id: 71, activityId: "x" };
    const second = { ...first, id: 42 };
    const partner = { ...recordFor(2), id: 93, activityId: "x" };
    seedStore([first, partner, second]);
    // Native correlation keeps one representative of identical copies. Its submitted
    // ordinal differs from its current grid position and its place in the sequence.
    const inputRecords = [partner, second, first];
    const items = [second, first, partner].map((record) => {
      const item = eventItem(record.eventRecordId, record.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected event fixture");
      return { ...item, origin: {
        ...item.origin, inputOrdinal: inputRecords.indexOf(record),
        stableId: record === first ? `${rid(1)}-1` : item.origin.stableId,
        recordIdText: String(record.eventRecordId), activityId: record.activityId,
      } };
    });
    show({ ...pairData({ items }), inputRecords });

    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    expect(useEvtxStore.getState().selectedRecordId).toBe(second.id);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    const scope = requireFixture(useEvtxStore.getState().recordScope);
    expect(scope.kind).toBe("chain");
    expect(scope.records.size).toBe(2);
    expect(scope.records.has(second)).toBe(true);
    expect(scope.records.has(partner)).toBe(true);
    expect(scope.records.has(first)).toBe(false);
    expect(scope.counts.ambiguous).toBe(0);
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
  });

  it("refuses to navigate to a replacement with identical fields", () => {
    seedStore([recordFor(1)]);
    show(pairData());
    act(() => useEvtxStore.setState({ records: [{ ...recordFor(1), id: 77 }] }));
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(status()).toHaveTextContent("The original input record could not be verified");
    fireEvent.click(screen.getByRole("button", { name: "Filter table to chain" }));
    expect(alertText()).toHaveTextContent("1 entry of this chain could not be matched to a record.");
    expect(alertText()).not.toHaveTextContent("was not read");
  });

  it("selects nothing and says why when no loaded record matches, or several do", () => {
    seedStore([]);
    const view = show(pairData());
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(status()).toHaveTextContent("No loaded event matches this entry, so no record is selected.");
    act(() => seedStore([recordFor(1), { ...recordFor(1), id: 77 }]));
    view.update(pairData({ builtFor: "twins:1" }));
    fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(1)}"]`)));
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(status()).toHaveTextContent("2 loaded events match this entry, so none is selected.");
  });

  it.each(["empty", "edgesOnly", "outside", "blur"] as const)("respects marker focus when the whole plot unmounts (%s)", (mode) => {
    seedStore([recordFor(1)]);
    useEvtxLayoutStore.setState({ railTab: "insights" });
    render(<button type="button">Outside the view</button>);
    const outside = screen.getByRole("button", { name: "Outside the view" });
    const { update } = show(pairData());
    const marker = requireFixture(document.querySelector<HTMLButtonElement>(`[data-marker="${rid(1)}"]`));
    act(() => marker.focus());
    expect(marker).toHaveFocus();
    if (mode === "outside") outside.focus();
    if (mode === "blur") marker.blur();
    update(mode === "edgesOnly" ? pairData({ hasItems: false, stage: "edgesOnly" }) : makeData({ items: [], edges: [] }));
    expect(marker).not.toBeInTheDocument();
    expect(screen.queryByTestId("lane-plot")).toBeNull();
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    if (mode === "outside") expect(outside).toHaveFocus();
    else if (mode === "blur") expect(document.activeElement).toBe(document.body);
    else if (mode === "edgesOnly") expect(screen.getByRole("listbox")).toHaveFocus();
    else expect(screen.getByText("No correlation chains were found in this session.")).toHaveFocus();
  });

  it("moves focus back to the chain list on Escape, without clearing a time range", () => {
    useEvtxStore.setState({ timeRange: { startMs: T0, endMs: T0 + 10_000 } });
    show(pairData());
    const marker = requireFixture(document.querySelector<HTMLElement>(`[data-marker="${rid(1)}"]`));
    const errors = watchConsoleErrors();
    act(() => marker.focus());
    const notCancelled = fireEvent.keyDown(marker, { key: "Escape" });
    expect(notCancelled).toBe(false);
    expect(screen.getByRole("listbox")).toHaveFocus();
    expect(useEvtxStore.getState().timeRange).not.toBeNull();
    expect(errors).not.toHaveBeenCalled();
  });
});

/**
 * Spec 10: one polite status, throttled to 5 s. The view has exactly two live regions in every
 * state: the throttled announcer, which says everything unsolicited, and one reply to the
 * operator's own action (which expects an answer at once). A failure is an alert. The scan's
 * progress line is a plain line: it changes with every page read.
 */
describe("the live regions (spec 10)", () => {
  const regions = () => screen.getAllByRole("status").map((node) => node.getAttribute("data-testid"));
  const TWO = ["correlation-announcer", "correlation-action-status"];
  const running = {
    state: "running" as const,
    progress: { checkedIds: 500, totalIds: 2_000, retainedItems: 10 },
    stoppedBy: null,
    error: null,
  };

  it.each([
    ["no session", () => UNAVAILABLE_CORRELATION],
    ["a session being built", () => ({ ...UNAVAILABLE_CORRELATION, stage: "pending" as const })],
    ["a failure with no model", () => ({ ...UNAVAILABLE_CORRELATION, stage: "pending" as const, error: "boom" })],
    ["a full model", () => pairData()],
    ["a model with no chain", () => makeData({ items: [], edges: [], totalEdges: 0 })],
    ["a counts-only model", () => pairData({ hasItems: false, stage: "edgesOnly" })],
    ["a scan in flight", () => pairData({ stage: "scanning", nextScan: running, updating: true })],
    ["a stopped read and an edge failure", () => pairData({ scan: { state: "incomplete", stoppedBy: "budget" }, edgeState: { error: "edges down" } })],
    ["a model with a failure that is not a load result", () => pairData({ error: "boom" })],
  ])("has exactly the announcer and the action reply as status regions with %s", (_why, makeFor) => {
    show(makeFor());
    expect([...regions()].sort()).toEqual([...TWO].sort());
    expect(document.querySelectorAll('[aria-live]').length).toBeLessThanOrEqual(2);
  });

  it("keeps both regions after an action failed, which adds an alert and no third status", async () => {
    vi.mocked(writeText).mockRejectedValue(new Error("clipboard denied"));
    show(pairData());
    await copyFull();
    await waitFor(() => expect(alertText()).toBeInTheDocument());
    expect([...regions()].sort()).toEqual([...TWO].sort());
  });

  it("does not make the progress line a live region, nor put it inside one", () => {
    show(pairData({ stage: "scanning", nextScan: running, updating: true }));
    const line = screen.getByTestId("correlation-updating");
    expect(line).toHaveTextContent("Looking up 500 of 2,000 timeline origins...");
    expect(line.getAttribute("role")).toBeNull();
    expect(line.getAttribute("aria-live")).toBeNull();
    expect(line.closest('[role="status"], [role="alert"], [role="log"], [aria-live]')).toBeNull();
  });

  it("announces at most once inside 5 s however many pages the scan reads", () => {
    vi.useFakeTimers();
    const data = (checkedIds: number) =>
      pairData({
        stage: "scanning",
        updating: true,
        nextScan: { ...running, progress: { checkedIds, totalIds: 101_000, retainedItems: 10 } },
      });
    const view = show(data(1_000));
    const live = '[role="status"], [role="alert"], [role="log"], [aria-live]';
    const observer = new MutationObserver(() => undefined);
    observer.observe(screen.getByTestId("correlation-view"), { subtree: true, childList: true, characterData: true });
    let announcements = 0;
    for (let page = 2; page <= 101; page += 1) {
      view.update(data(page * 1_000));
      act(() => {
        vi.advanceTimersByTime(40);
      });
      announcements += observer
        .takeRecords()
        .filter((record) => {
          const element = record.target instanceof Element ? record.target : record.target.parentElement;
          return element?.closest(live) != null;
        }).length;
    }
    observer.disconnect();
    expect(screen.getByTestId("correlation-updating")).toHaveTextContent("Looking up 101,000 of 101,000");
    expect(announcements).toBeLessThanOrEqual(1);
  });

  it("announces that the view is updating, not how far the scan has got", () => {
    show(pairData({ stage: "scanning", nextScan: running, updating: true }));
    expect(announcer().textContent).toBe("1 chain. Updating");
    expect(status().closest('[aria-busy="true"]')).toBeNull();
    expect(announcer().closest('[aria-busy="true"]')).toBeNull();
    expect(screen.getByRole("listbox")).toHaveAttribute("aria-busy", "true");
  });

  it("keeps the failure alert outside the busy region during an update", () => {
    show(pairData({ stage: "scanning", nextScan: running, updating: true, error: "boom" }));
    expect(screen.getByRole("alert").closest('[aria-busy="true"]')).toBeNull();
  });

  it("says an action's reply in the action region and nothing else of it", async () => {
    vi.mocked(writeText).mockResolvedValue(undefined);
    show(pairData());
    await copyFull();
    await waitFor(() => expect(status()).toHaveTextContent("Copied the chain as text."));
    expect(announcer().textContent).not.toContain("Copied");
  });
});

describe("a model that is being rebuilt (acceptance 18)", () => {
  it("shows the previous model as updating and never pairs it with a newer session's numbers", () => {
    show(pairData({ builtFor: "old:1", updating: true, scope: { visibleCount: 2, loadedCount: 2, textLogCount: 0 }, nextScan: { state: "running", progress: { checkedIds: 500, totalIds: 2000, retainedItems: 10 }, stoppedBy: null, error: null } }));
    expect(screen.getByTestId("correlation-updating")).toHaveTextContent("Updating correlation...");
    expect(screen.getByTestId("correlation-updating")).toHaveTextContent("Looking up 500 of 2,000 timeline origins...");
    expect(screen.getByRole("listbox")).toHaveAttribute("aria-busy", "true");
    expect(rows()).toHaveLength(1);
  });

  it("shows a generic lookup message until the replacement reports progress", () => {
    show(pairData({
      builtFor: "old:1",
      stage: "scanning",
      updating: true,
      scan: { state: "complete", progress: { checkedIds: 2, totalIds: 2, retainedItems: 2 } },
      nextScan: { state: "running", progress: null, stoppedBy: null, error: null },
    }));

    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("101 · first failed");
    expect(screen.getByTestId("correlation-updating")).toHaveTextContent(
      /^Updating correlation\.\.\. Looking up timeline origins\.\.\.$/,
    );
  });

  it.each([
    ["edgesOnly", false],
    ["edgesOnly", true],
    ["pending", true],
  ] as const)("offers Retry after a settled lookup exception (stage=%s, retained detail=%s)", (stage, retainedDetail) => {
    const retry = vi.fn();
    const current = pairData({
      builtFor: "current:1",
      stage: "edgesOnly",
      hasItems: false,
      scan: { state: "idle" },
    });
    const previous = pairData({ builtFor: "old:1", stage, updating: true });
    const data = retainedDetail
      ? { ...previous, counts: stage === "pending" ? previous.counts : current.counts }
      : current;
    seedStore([recordFor(2)]);
    show({ ...data, nextScan: null, error: "lookup yield failed", retry });

    expect(screen.getByRole("alert")).toHaveTextContent("Correlation could not be updated: lookup yield failed");
    expect(screen.queryByText(/Looking up .*timeline origins/)).toBeNull();
    expect(screen.getByRole("button", { name: "Filter table to chain" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("button", { name: "Copy as text" })).toHaveAttribute("aria-disabled", "true");
    if (retainedDetail) {
      expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent("101 · first failed");
      fireEvent.click(requireFixture(document.querySelector(`[data-marker="${rid(2)}"]`)));
      expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    }

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["Filter table to chain", "owned"],
    ["Filter table to chain", "outside"],
    ["Copy as text", "owned"],
    ["Copy as text", "outside"],
    ["Copy as text", "dialog"],
  ])("respects %s focus when a refresh removes all chains (%s)", async (name, mode) => {
    render(<button type="button">Outside Correlation</button>);
    const outside = screen.getByRole("button", { name: "Outside Correlation" });
    const { update } = show(pairData());
    const action = screen.getByRole("button", { name });
    action.focus();
    expect(action).toHaveFocus();
    if (mode === "outside") outside.focus();
    const refresh = () => update(makeData({ items: [], edges: [], builtFor: "session:2" }));
    if (mode === "dialog") await refreshWithCopyChoice(action, refresh);
    else refresh();
    expect(action).not.toBeInTheDocument();
    const empty = screen.getByText("No correlation chains were found in this session.");
    expect(mode === "outside" ? outside : empty).toHaveFocus();
  });

  it.each(["Show all 438", "Show all 220"])("returns focus to the list when %s disappears before activation", (name) => {
    const items = Array.from({ length: 220 }, (_, i) => eventItem(i + 1, T0 + i * 1_000));
    const edges = Array.from({ length: 219 }, (_, i) => synthetic(`e${i + 2}`, rid(i + 1), rid(i + 2)));
    const { update } = show(makeData({ items, edges }));
    const button = screen.getByRole("button", { name });
    button.focus();
    expect(button).toHaveFocus();
    update(pairData({ builtFor: "session:2" }));
    expect(button).not.toBeInTheDocument();
    expect(screen.getByRole("listbox")).toHaveFocus();
  });

  it.each(["counts-only", "interrupted", "lookup exception"])("preserves a selected chain outside the %s row cap during retry", (mode) => {
    vi.useFakeTimers();
    // Equal-width ids sort in the opposite order from the loaded timestamps.
    const edges = Array.from({ length: 102 }, (_, i) =>
      synthetic(`e${i}`, rid(1000 + i * 2), rid(1001 + i * 2)),
    );
    const items = idsOf(edges).map((id) => eventItem(numberOf(id), T0 - numberOf(id) * 1_000));
    const retry = vi.fn();
    const partial = makeData({ edges, items: items.slice(1), scan: { state: "incomplete" }, retry });
    const { update } = show(partial);
    const choice = requireFixture(partial.model?.chains[1]);
    const wanted = choice.id;
    fireEvent.click(requireFixture(rows()[1]));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);

    const counts = makeData({ edges, items: [], hasItems: false, stage: "edgesOnly", scan: { state: "idle" } });
    const attempts: EvtxCorrelationData[] = mode !== "interrupted"
      ? [counts, { ...counts, stage: "scanning" }]
      : [makeData({
          edges, items: [], hasItems: true, stage: "ready", retry,
          scan: { state: "incomplete", stoppedBy: "budget" },
          unplaced: { scanComplete: false },
        })];
    if (mode === "lookup exception") {
      attempts.push({ ...counts, nextScan: null, error: "boom", retry });
    }
    for (const attempt of attempts) {
      update(attempt);
      act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
      expect.soft(announcer()).not.toHaveTextContent("Could not keep the previous selection");
      expect(rowTitles()).not.toContain(wanted);
      expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Showing the first 100 of 102; 2 omitted.");
      expect.soft(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted);
      expect.soft(screen.getByTestId("correlation-notices")).not.toHaveTextContent("Could not keep the previous selection");
      expect.soft(screen.queryByRole("option", { selected: true })).toBeNull();
      expect.soft(screen.getByRole("listbox")).not.toHaveAttribute("aria-activedescendant");
      const detail = within(screen.getByTestId("correlation-detail"));
      expect.soft(detail.queryByRole("heading", { level: 2 })).toBeNull();
      expect.soft(detail.queryByRole("region", { name: "Sequence" })).toBeNull();
    }

    if (mode === "lookup exception") {
      expect(screen.getByRole("alert")).toHaveTextContent("Correlation could not be updated: boom");
    }
    if (mode !== "counts-only") {
      fireEvent.click(screen.getByRole("button", { name: "Retry" }));
      expect(retry).toHaveBeenCalledTimes(2);
    }

    const expectSelection = (chain: typeof choice) => {
      const row = screen.getByRole("option", { selected: true });
      expect(row).toHaveAttribute("data-chain-id", chain.id);
      expect(screen.getByRole("listbox")).toHaveAttribute("aria-activedescendant", row.id);
      expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(requireFixture(chain.title));
      expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(chain.id);
    };
    update(makeData({ edges, items }));
    expectSelection(choice);
    expect(screen.getByTestId("correlation-notices")).not.toHaveTextContent("Could not keep the previous selection");

    const remaining = makeData({
      edges: edges.filter((edge) => !choice.memberIds.includes(edge.fromId)),
      items,
      builtFor: "session:2",
    });
    update(remaining);
    expect(rowTitles()).not.toContain(wanted);
    expectSelection(requireFixture(remaining.model?.chains[0]));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Could not keep the previous selection");
  });

  it("suspends earlier loss notices while a later revision has partial edges", async () => {
    vi.useFakeTimers();
    vi.mocked(writeText).mockResolvedValue(undefined);
    const first = fixtureEdges("exactPair");
    const edges = [...first, ...fixtureEdges("exactPair", 10)];
    const firstItems = [eventItem(1, T0), eventItem(2, T0 + 1_000)];
    const items = [...firstItems, eventItem(11, T0 + 20_000), eventItem(12, T0 + 21_000)];
    const initial = makeData({ edges, items, builtFor: "session:1" });
    const { update } = show(initial);
    const current = requireFixture(initial.model?.chains[0]);
    const original = requireFixture(initial.model?.chains[1]);
    fireEvent.click(requireFixture(rows()[1]));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(original.id);

    update(makeData({ edges: first, items: firstItems, builtFor: "session:2" }));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(current.id);
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Could not keep the previous selection");
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent("Could not keep the previous selection");

    const retry = vi.fn();
    update(makeData({
      edges: first, items: firstItems, totalEdges: 2, builtFor: "session:3",
      edgeState: { error: "edges down", complete: false },
      scan: { state: "complete" }, updating: false, retry,
    }));
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", current.id);
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(current.id);
    const notices = screen.getByTestId("correlation-notices");
    expect(notices).toHaveTextContent("Loading correlation edges stopped on an error (edges down).");
    expect.soft(notices).not.toHaveTextContent("Could not keep the previous selection");
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent("Correlation edges are partial");
    expect.soft(announcer()).not.toHaveTextContent("Could not keep the previous selection");

    await copyFull();
    expect(writeText).toHaveBeenCalledTimes(1);
    const text = requireFixture(vi.mocked(writeText).mock.calls[0])[0];
    expect(text).toContain(`Exact: ${requireFixture(current.title)}`);
    expect(text).toContain("Correlation details are paged and bounded");

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
    update(makeData({ edges, items, builtFor: "session:3" }));
    expect(rowTitles()).toContain(original.id);
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(current.id);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", current.id);
    expect(screen.queryByText(/^Could not keep the previous selection/)).toBeNull();
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).not.toHaveTextContent("Could not keep the previous selection");
  });

  it("preserves the saved chain through a partial edge refresh and retry", () => {
    vi.useFakeTimers();
    const first = fixtureEdges("exactPair");
    const edges = [...first, ...fixtureEdges("exactPair", 10)];
    const firstItems = [eventItem(1, T0), eventItem(2, T0 + 1_000)];
    const items = [...firstItems, eventItem(11, T0 + 20_000), eventItem(12, T0 + 21_000)];
    const initial = makeData({ edges, items, builtFor: "session:1" });
    const { update } = show(initial);
    const wanted = requireFixture(initial.model?.chains[1]);
    fireEvent.click(requireFixture(rows()[1]));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);

    const retry = vi.fn();
    update(makeData({
      edges: first, items: firstItems, totalEdges: 2, builtFor: "session:2",
      edgeState: { error: "edges down", complete: false },
      scan: { state: "complete" }, updating: false, retry,
    }));
    expect(rowTitles()).toEqual([requireFixture(initial.model?.chains[0]).id]);
    const notices = screen.getByTestId("correlation-notices");
    expect(notices).toHaveTextContent("Loading correlation edges stopped on an error (edges down).");
    expect.soft(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);
    expect.soft(screen.queryByRole("option", { selected: true })).toBeNull();
    expect.soft(screen.getByRole("listbox")).not.toHaveAttribute("aria-activedescendant");
    expect.soft(screen.queryByRole("button", { name: "Copy as text" })).toBeNull();
    expect.soft(screen.queryByRole("button", { name: "Filter table to chain" })).toBeNull();
    expect.soft(notices).not.toHaveTextContent("Could not keep the previous selection");
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent("Correlation edges are partial");
    expect.soft(announcer()).not.toHaveTextContent("Could not keep the previous selection");

    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledTimes(1);
    update(makeData({ edges, items, builtFor: "session:2" }));
    const restored = screen.getByRole("option", { selected: true });
    expect(restored).toHaveAttribute("data-chain-id", wanted.id);
    expect(screen.getByRole("listbox")).toHaveAttribute("aria-activedescendant", restored.id);
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(requireFixture(wanted.title));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);
  });

  it("withholds unrelated detail while the saved chain is absent from the retained model", () => {
    const current = mixedData({ builtFor: "new:1" });
    const wanted = requireFixture(current.model?.chains[1]);
    useEvtxCorrelationStore.setState({ selectedChainId: wanted.id });
    const { update } = show(pairData({ builtFor: "old:1", stage: "pending", updating: true }));
    expect(rowTitles()).not.toContain(wanted.id);
    expect(rows()).toHaveLength(1);
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);
    const list = screen.getByRole("listbox");
    expect(list).toHaveAttribute("aria-busy", "true");
    expect.soft(screen.queryByRole("option", { selected: true })).toBeNull();
    expect.soft(list).not.toHaveAttribute("aria-activedescendant");
    const detail = within(screen.getByTestId("correlation-detail"));
    expect.soft(detail.queryByRole("heading", { level: 2 })).toBeNull();
    expect.soft(detail.queryByRole("region", { name: "Sequence" })).toBeNull();
    expect.soft(detail.queryByTestId("lane-plot")).toBeNull();
    expect(announcer()).not.toHaveTextContent("Could not keep the previous selection");

    update(current);
    const restored = screen.getByRole("option", { selected: true });
    expect(restored).toHaveAttribute("data-chain-id", wanted.id);
    expect(screen.getByRole("listbox")).toHaveAttribute("aria-activedescendant", restored.id);
    expect(screen.getByRole("heading", { level: 2 })).toHaveTextContent(requireFixture(wanted.title));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(wanted.id);
  });

  it.each([true, false])("withdraws the lost-selection notice when the original chain returns (updating=%s)", (updating) => {
    vi.useFakeTimers();
    const view = show(mixedData());
    fireEvent.keyDown(screen.getByRole("listbox"), { key: "End" });
    const original = useEvtxCorrelationStore.getState().selectedChainId;
    expect(original).toBeTruthy();
    view.update(mixedData({ edges: fixtureEdges("pairAndGroupDisjoint"), updating }));
    expect(rowTitles()).not.toContain(original);
    const retained = useEvtxCorrelationStore.getState().selectedChainId;
    if (updating) {
      expect(retained).toBe(original);
    } else {
      expect(retained).not.toBe(original);
      expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Could not keep the previous selection");
    }
    view.update(mixedData({ builtFor: "restored:1" }));
    expect(rowTitles()).toContain(original);
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(retained);
    expect.soft(screen.queryByText(/^Could not keep the previous selection/)).toBeNull();
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).not.toHaveTextContent("Could not keep the previous selection");
  });

  it("describes the selection fallback when a connected log changes the chain ID but the event pair remains", async () => {
    const { timelineOriginId } = await import("./unified-timeline");
    vi.useFakeTimers();
    const items = [eventItem(1, T0), eventItem(2, T0 + 1_000)];
    const edges = fixtureEdges("exactPair");
    const initial = makeData({ items, edges });
    const { update } = show(initial);
    const original = requireFixture(initial.model?.chains[0]).id;
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(original);

    const origin = unplacedLog(1).origin;
    const logId = timelineOriginId(origin);
    expect(logId < rid(1)).toBe(true);
    const expanded = makeData({
      items: [...items, { origin, timestampMs: T0 + 2_000, severity: "info", message: "connected log line" }],
      edges: [...edges, synthetic("added-log", rid(2), logId)],
      builtFor: "session:2",
      scope: { visibleCount: 2, loadedCount: 2, textLogCount: 1 },
    });
    expect(expanded.model?.linkedPairs).toContainEqual(requireFixture(initial.model?.linkedPairs[0]));
    const first = requireFixture(expanded.model?.chains[0]);
    expect(first.id).not.toBe(original);
    update(expanded);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", first.id);
    const sequence = within(screen.getByRole("region", { name: "Sequence" }));
    for (const message of ["message 1", "message 2", "connected log line"]) {
      expect(sequence.getByText(message)).toBeVisible();
    }
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    const notice = screen.getByTestId("correlation-notices");
    expect(notice).toBeVisible();
    for (const region of [notice, announcer()]) {
      expect.soft(region).toHaveTextContent("Could not keep the previous selection. Another row was selected automatically");
      expect.soft(region).not.toHaveTextContent("no longer present");
    }
  });

  function expectAutomaticSelectionNotice() {
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    const notice = screen.getByTestId("correlation-notices");
    expect(notice).toBeVisible();
    for (const region of [notice, announcer()]) {
      expect.soft(region).toHaveTextContent("Could not keep the previous selection. Another row was selected automatically");
      expect.soft(region).not.toHaveTextContent("Showing the first available chain");
    }
  }

  const snapshot = (builtFor: string, offsets: number[]) => {
    const edges = offsets.flatMap((offset) => fixtureEdges("exactPair", offset));
    const items = idsOf(edges).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000));
    return makeData({ builtFor, edges, items });
  };

  it.each([
    ["pending", false], ["published", false], ["original returns", false],
    ["pending", true], ["published", true], ["original returns", true], ["ended", true],
  ] as const)("handles a delayed selection after an empty revision (%s, retry=%s)", (mode, retry) => {
    vi.useFakeTimers();
    const settle = () => act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    const { update } = show(snapshot("session:1", [10]));
    update(snapshot("session:2", []));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBeNull();
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Could not keep the previous selection.");
    if (mode === "published") {
      settle();
      expect(announcer()).toHaveTextContent(/^0 chains\. Could not keep the previous selection\.?$/);
    }

    if (retry) {
      update({ ...UNAVAILABLE_CORRELATION, stage: "pending" });
      settle();
      expect(announcer()).toHaveTextContent(/^Reading correlation edges/);
      expect(announcer()).not.toHaveTextContent("Could not keep the previous selection");
      expect(screen.queryByTestId("correlation-notices")).toBeNull();
      if (mode === "ended") update(UNAVAILABLE_CORRELATION);
    }
    const next = snapshot("session:3", [mode === "original returns" ? 10 : 20]);
    update(next);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", requireFixture(next.model?.chains[0]).id);
    settle();
    const message = "Could not keep the previous selection. Another row was selected automatically";
    if (mode === "pending") expect(announcer()).toHaveTextContent(message);
    else expect(announcer()).toHaveTextContent(/^1 chain$/);
    if (mode === "original returns" || mode === "ended") expect(screen.queryByText(/^Could not keep the previous selection/)).toBeNull();
    else expect(screen.getByTestId("correlation-notices")).toHaveTextContent(message);
  });

  it("retires the automatic selection notice when the fallback chain itself opens externally", () => {
    vi.useFakeTimers();
    const initial = snapshot("session:1", [10]);
    const { update } = show(initial);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", requireFixture(initial.model?.chains[0]).id);

    const next = snapshot("session:2", [20]);
    const replacement = requireFixture(next.model?.chains[0]).id;
    update(next);
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", replacement);
    expectAutomaticSelectionNotice();

    act(() => openCorrelationView(replacement));
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", replacement);
    expect.soft(screen.queryByText(/^Could not keep the previous selection/)).toBeNull();
    expect.soft(announcer()).not.toHaveTextContent("Could not keep the previous selection");
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent(/^1 chain$/);
  });

  it("retires the automatic selection notice when another chain opens externally", () => {
    vi.useFakeTimers();
    const initial = snapshot("session:1", [10, 20, 30]);
    const { update } = show(initial);
    const lost = requireFixture(initial.model?.chains[1]).id;
    fireEvent.click(requireFixture(rows()[1]));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(lost);

    const remaining = snapshot("session:2", [10, 30]);
    const replacement = requireFixture(remaining.model?.chains[0]).id;
    const other = requireFixture(remaining.model?.chains[1]).id;
    update(remaining);
    expect(rowTitles()).not.toContain(lost);
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(replacement);
    expectAutomaticSelectionNotice();
    update(snapshot("session:3", [10, 30]));
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(replacement);
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    const notice = screen.getByTestId("correlation-notices");
    expect(notice).toBeVisible();
    expect(notice).toHaveTextContent("Could not keep the previous selection. Another row was selected automatically.");
    expect(announcer()).toHaveTextContent(/^2 chains$/);

    for (const id of [other, replacement]) {
      act(() => openCorrelationView(id));
      expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", id);
      expect.soft(screen.queryByText(/^Could not keep the previous selection/)).toBeNull();
      act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
      expect.soft(announcer()).not.toHaveTextContent("Could not keep the previous selection");
    }
  });

  it("describes automatic selection after the retained row moves to second place", () => {
    vi.useFakeTimers();
    useEvtxCorrelationStore.setState({ selectedChainId: "gone" });
    const items = [eventItem(1, T0), eventItem(2, T0 + 1_000)];
    const edges = fixtureEdges("exactPair");
    const { update } = show(makeData({ items, edges }));
    const selected = requireFixture(useEvtxCorrelationStore.getState().selectedChainId);
    expect(rows()[0]).toHaveAttribute("data-chain-id", selected);
    expect(rows()[0]).toHaveAttribute("aria-selected", "true");
    update(makeData({
      items: [eventItem(3, T0 - 2_000), eventItem(4, T0 - 1_000), ...items],
      edges: [...edges, synthetic("earlier", rid(3), rid(4))],
      builtFor: "session:2",
    }));
    expect(rows()).toHaveLength(2);
    expect(rows()[1]).toHaveAttribute("data-chain-id", selected);
    expect(rows()[1]).toHaveAttribute("aria-selected", "true");
    expectAutomaticSelectionNotice();
  });

  it("describes automatic selection of an ambiguous group when there are zero chains", () => {
    vi.useFakeTimers();
    const { update } = show(pairData());
    const edges = fixtureEdges("pairAndGroupDisjoint").filter((edge) => edge.strength === "ambiguous");
    const items = idsOf(edges).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000));
    const data = makeData({ items, edges, builtFor: "session:2" });
    update(data);
    const group = requireFixture(data.model?.chains[0]);
    expect(group.strength).toBe("ambiguous");
    expect(screen.getByRole("option", { selected: true })).toHaveAttribute("data-chain-id", group.id);
    expect(screen.getByText(/chains . strongest first/i)).toHaveTextContent(/^0 chains.*1 ambiguous group/i);
    expectAutomaticSelectionNotice();
    expect(announcer()).toHaveTextContent(/^0 chains.*1 ambiguous group/i);
  });

  it("replaces a selection that is gone once the model is current, and says so", async () => {
    useEvtxCorrelationStore.setState({ selectedChainId: "gone" });
    const data = pairData();
    show(data);
    expect(rows()[0]).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(requireFixture(data.model?.chains[0]).id));
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent(
      "Could not keep the previous selection. Another row was selected automatically.",
    );
  });
});

describe("the live region (acceptance 22)", () => {
  it.each(["new:1", "old:2"])("withdraws the prior chain count when the displayed model changes to %s", (builtFor) => {
    vi.useFakeTimers();
    const view = show(pairData({ builtFor: "old:1" }));
    view.update(pairData({ builtFor: "old:1", updating: true }));
    expect(announcer().textContent).toBe("1 chain");
    view.update(makeData({ items: [], edges: [], builtFor }));
    expect(screen.getByText("No correlation chains were found in this session.")).toBeInTheDocument();
    expect(announcer()).not.toHaveTextContent("1 chain");
    expect(useEvtxCorrelationStore.getState().selectedChainId).toBeNull();
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent(/^0 chains\. Could not keep the previous selection\.?$/);
    expect(screen.getByTestId("correlation-notices")).toHaveTextContent("Could not keep the previous selection.");
    view.update(makeData({ items: [], edges: [], builtFor: "old:3" }));
    act(() => { vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS); });
    expect(announcer()).toHaveTextContent(/^0 chains$/);
  });

  it("announces the chain count, then not again for 5 s whatever changes", () => {
    vi.useFakeTimers();
    const one = pairData();
    const view = show(one);
    const announcer = () => screen.getByTestId("correlation-announcer");
    expect(announcer()).toHaveTextContent("1 chain");
    expect(announcer()).toHaveAttribute("aria-live", "polite");
    expect(announcer()).toHaveAttribute("role", "status");
    view.update(mixedData());
    act(() => {
      vi.advanceTimersByTime(CORRELATION_ANNOUNCE_MS - 1);
    });
    expect(announcer()).toHaveTextContent("1 chain");
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(announcer().textContent).toMatch(/^2 chains/);
    expect(announcer()).toHaveTextContent(/1 ambiguous group/i);
    expect(announcer()).toHaveTextContent(/1 coverage[ -]blocked group/i);
  });

  it("says when the edges are partial", () => {
    show(pairData({ totalEdges: 9 }));
    expect(screen.getByTestId("correlation-announcer")).toHaveTextContent("1 chain. Correlation edges are partial");
  });
});

describe("text and colors", () => {
  it("makes no statement that an entry is not placed without proof", () => {
    show(mixedData({ unplaced: { scanComplete: false } }));
    expect(document.body.textContent).not.toMatch(NO_UNPROVEN_CLAIM);
  });

  it("takes every size from the log list font size", () => {
    useUiStore.setState({ logListFontSize: 20 });
    show(pairData());
    const title = screen.getByRole("heading", { level: 2 });
    expect(title.style.fontSize).toBe("21px");
    const errors = watchConsoleErrors();
    act(() => useUiStore.setState({ logListFontSize: 13 }));
    expect(errors).not.toHaveBeenCalled();
  });

  it("has no color literal, and uses no tertiary text color where it can miss 4.5:1", () => {
    expect(viewSource).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(viewSource).not.toMatch(/\brgba?\(|\bhsla?\(/);
    expect(viewSource).not.toMatch(/colorNeutralForeground3\b/);
  });
});

/**
 * Contrast in all seven themes (spec 10). Pairs are measured on resolved theme colors and the
 * painted element's own color is compared with the same token. A selected row's own fill is read
 * back too; the list surface and the card surface a pair sits on are not.
 */
describe.each(getAllThemes().map((theme) => [theme.id, theme] as const))(
  "chain list contrast in the %s theme",
  (id, theme) => {
    const r = (token: string) => resolveToken(token, theme);
    const atLeast = (label: string, a: string, b: string, minimum: number) => {
      expect(contrastRatio(r(a), r(b)), `${id}: ${label}`).toBeGreaterThanOrEqual(minimum);
    };

    beforeEach(() => {
      useUiStore.setState({ themeId: theme.id });
    });

    it("reads a selected row at 4.5:1 in the selection foreground, and its Exact badge on the surface fill", () => {
      const visuals = buildEvtxVisualTokens(theme);
      atLeast("selected row text", visuals.selection.foreground, visuals.selection.background, 4.5);
      atLeast("exact badge text on the surface", visuals.strengths.exact.foreground, tokens.colorNeutralBackground1, 4.5);
      atLeast("exact badge border on the surface", visuals.strengths.exact.border, tokens.colorNeutralBackground1, 3);
      atLeast("selection edge on the surface", visuals.selection.border, tokens.colorNeutralBackground1, 3);
      // On an unselected row the Exact badge keeps its own fill on the list surface (Background2).
      atLeast("exact badge border on the list surface", visuals.strengths.exact.border, tokens.colorNeutralBackground2, 3);
      atLeast("exact badge text on its own fill", visuals.strengths.exact.foreground, visuals.strengths.exact.background, 4.5);
      // The badge on its own fill is 1.00:1 against the selection fill, which is why it is not used there.
      expect(contrastRatio(r(visuals.strengths.exact.background), r(visuals.selection.background))).toBeLessThan(1.1);
      show(mixedData());
      const selected = requireFixture(rows()[0]);
      expect(selected.style.color).toBe(visuals.selection.foreground);
      expect(selected.style.backgroundColor).toBe(visuals.selection.background);
      const badge = requireFixture(selected.querySelector<HTMLElement>("[data-strength-badge]"));
      expect(badge.getAttribute("data-strength-badge")).toBe("exact");
      expect(badge.style.backgroundColor).toBe(tokens.colorNeutralBackground1);
      expect(badge.style.color).toBe(visuals.strengths.exact.foreground);
    });

    it("keeps every other badge readable on its own fill and on both list surfaces", () => {
      const visuals = buildEvtxVisualTokens(theme);
      for (const strength of ["candidate", "ambiguous", "coverageBlocked"] as const) {
        const badge = visuals.strengths[strength];
        atLeast(`${strength} text`, badge.foreground, badge.background, 4.5);
        atLeast(`${strength} border on the list`, badge.border, tokens.colorNeutralBackground2, 3);
        atLeast(`${strength} border on a selected row`, badge.border, visuals.selection.background, 3);
      }
      // The rows the first test cannot reach: every badge not on a selected row keeps its own text
      // color and border, read back below. Its fill is not read back for these rows.
      show(mixedData());
      const unselected = rows().filter((row) => row.getAttribute("aria-selected") === "false");
      expect(unselected.length).toBeGreaterThan(0);
      for (const row of unselected) {
        const badge = requireFixture(row.querySelector<HTMLElement>("[data-strength-badge]"));
        const strength = badge.getAttribute("data-strength-badge") as keyof typeof visuals.strengths;
        const asPainted = (color: string) => {
          const probe = document.createElement("span");
          probe.style.color = color;
          return probe.style.color;
        };
        expect(badge.style.color).toBe(asPainted(visuals.strengths[strength].foreground));
        // The whole border, read back the way the browser normalizes a shorthand.
        const probe = document.createElement("span");
        probe.style.border = `1px ${visuals.strengths[strength].borderStyle} ${visuals.strengths[strength].border}`;
        expect(badge.style.border).toBe(probe.style.border);
      }
    });

    it("reads the level word of a Sequence entry at 4.5:1 on its card, in the level's own text color", () => {
      const visuals = buildEvtxVisualTokens(theme);
      for (const level of ["Critical", "Error", "Warning", "Information", "Verbose"] as const) {
        atLeast(`${level} word`, visuals.levels[level].textColor, tokens.colorNeutralBackground1, 4.5);
      }
      show(pairData());
      const entries = Array.from(document.querySelectorAll<HTMLElement>("[data-sequence-entry]"));
      const word = (entry: HTMLElement, text: string) =>
        requireFixture(Array.from(entry.querySelectorAll<HTMLElement>("span")).find((span) => span.textContent?.trim() === text));
      // The browser reads a hex color back as rgb(), so the token is read back the same way.
      const asPainted = (color: string) => {
        const probe = document.createElement("span");
        probe.style.color = color;
        return probe.style.color;
      };
      expect(word(requireFixture(entries[0]), "Error").style.color).toBe(asPainted(visuals.levels.Error.textColor));
      expect(word(requireFixture(entries[1]), "Information").style.color).toBe(asPainted(visuals.levels.Information.textColor));
    });

    it("reads the list's titles and captions at 4.5:1 on the list surface", () => {
      const rail = pickRailTextColors(theme);
      atLeast("title", rail.primary, tokens.colorNeutralBackground2, 4.5);
      atLeast("caption and eyebrow", rail.secondary, tokens.colorNeutralBackground2, 4.5);
      atLeast("detail caption", rail.cardSecondary, tokens.colorNeutralBackground1, 4.5);
      show(mixedData());
      const unselected = requireFixture(rows().find((row) => row.getAttribute("aria-selected") === "false"));
      expect(unselected.style.color).toBe(rail.primary);
    });
  },
);
