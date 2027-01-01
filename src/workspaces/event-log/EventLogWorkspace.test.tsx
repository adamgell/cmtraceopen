import { Profiler } from "react";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { save } from "@tauri-apps/plugin-dialog";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const virtualizerState = vi.hoisted(() => ({
  measured: [] as HTMLElement[],
  measuredSizes: new Map<number, number>(),
  items: [] as Array<{ index: number; size: number; start: number; end: number; key: string | number }>,
  initialItems: [] as Array<{ index: number; size: number; start: number; end: number; key: string | number }>,
  totalSize: 0,
  resizedSizes: new Map<number, number>(),
  measureCalls: 0,
  resizeObserverCalls: 0,
  cacheResetCalls: 0,
  resizeItemCalls: 0,
  visibleStart: 0,
  visibleCount: null as number | null,
  scrollToIndex: vi.fn(),
  recalculate: () => undefined,
  // Every row, record or group, carries its border-box height (spec D1), so a measured row is the
  // height it declares.
  measureElementSize: (element: HTMLElement) => Number.parseFloat(element.style.height),
  resizeItem: (index: number, size: number) => {
    virtualizerState.resizeItemCalls += 1;
    virtualizerState.resizedSizes.set(index, size);
    virtualizerState.measuredSizes.set(index, size);
    virtualizerState.recalculate();
  },
  measure: () => {
    virtualizerState.cacheResetCalls += 1;
    virtualizerState.measuredSizes.clear();
    virtualizerState.resizedSizes.clear();
    virtualizerState.recalculate();
  },
  measureElement: (
    element: HTMLElement | null,
    entry?: { borderBoxSize?: Array<{ blockSize: number }> }
  ) => {
    virtualizerState.measureCalls += 1;
    if (!element) return;
    const index = Number(element.dataset.index);
    const observedSize = entry?.borderBoxSize?.[0]?.blockSize;
    if (observedSize !== undefined) {
      virtualizerState.resizeItem(index, observedSize);
      return;
    }
    if (!virtualizerState.measured.includes(element)) {
      virtualizerState.measured.push(element);
    }
    if (!Object.prototype.hasOwnProperty.call(element, "getBoundingClientRect")) {
      Object.defineProperty(element, "getBoundingClientRect", {
        configurable: true,
        value: () => ({ height: virtualizerState.measureElementSize(element) }),
      });
    }
    virtualizerState.resizeItem(
      index,
      virtualizerState.measureElementSize(element)
    );
  },
  notifyResize: () => {
    for (const element of virtualizerState.measured) {
      virtualizerState.resizeObserverCalls += 1;
      virtualizerState.measureElement(element, {
        borderBoxSize: [
          { blockSize: virtualizerState.measureElementSize(element) },
        ],
      });
    }
  },
}));
const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
function configureInvoke() {
  invoke.mockImplementation(async (command: string) => {
    if (command === "load_markers") return null;
    return undefined;
  });
}

// Captured so a test can stream record batches the way the backend does.
const listeners = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return Promise.resolve(() => undefined);
  }),
}));
vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({
    count,
    estimateSize,
    getItemKey,
  }: {
    count: number;
    estimateSize: (index: number) => number;
    getItemKey?: (index: number) => string | number;
  }) => {
    const measuredSize = (index: number) =>
      virtualizerState.resizedSizes.get(index) ??
      virtualizerState.measuredSizes.get(index) ??
      estimateSize(index);
    const getTotalSize = () => {
      let totalSize = 0;
      for (let index = 0; index < count; index += 1) totalSize += measuredSize(index);
      virtualizerState.totalSize = totalSize;
      return virtualizerState.totalSize;
    };
    const startIndex = virtualizerState.visibleStart;
    const end = Math.min(count, startIndex + (virtualizerState.visibleCount ?? count));
    const getVirtualItems = () => {
      let start = 0;
      const items = Array.from({ length: end }, (_, index) => {
        const size = measuredSize(index);
        const item = {
          index,
          size,
          start,
          end: start + size,
          key: getItemKey?.(index) ?? index,
        };
        start += size;
        return item;
      }).slice(Math.max(0, startIndex - 1)); // Include one overscan row above the viewport.
      if (
        virtualizerState.initialItems.length === 0 &&
        virtualizerState.measuredSizes.size === 0 &&
        virtualizerState.resizedSizes.size === 0
      ) {
        virtualizerState.initialItems = items;
      }
      virtualizerState.items = items;
      return items;
    };
    virtualizerState.recalculate = () => {
      getTotalSize();
      getVirtualItems();
    };
    return {
      range: startIndex < end ? { startIndex, endIndex: end - 1 } : null,
      getTotalSize,
      getVirtualItems,
      measureElement: virtualizerState.measureElement,
      resizeItem: virtualizerState.resizeItem,
      measure: virtualizerState.measure,
      scrollToIndex: virtualizerState.scrollToIndex,
    };
  },
}));
import {
  getLogDetailsLineHeight,
  getLogListMetrics,
  MAX_LOG_DETAILS_FONT_SIZE,
  MAX_LOG_LIST_FONT_SIZE,
  MIN_LOG_DETAILS_FONT_SIZE,
  MIN_LOG_LIST_FONT_SIZE,
} from "../../lib/log-accessibility";
import { useMarkerStore } from "../../stores/marker-store";
import { useUiStore } from "../../stores/ui-store";
import { deferred } from "../../test-utils/deferred";
import { sourceKeyOf, useEvtxStore } from "./evtx-store";
import { useSavedFilterStore } from "./evtx-filter-store";
import { sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { sanitizeCriteria } from "./evtx-saved-filters";
import { showArchiveRecord } from "./evtx-select-record";
import { DEFAULT_QUICK_FILTER, EVTX_LEVELS } from "./evtx-filter";
import { useEvtxViewStore } from "./evtx-views-store";
import { defaultColumnConfig, visibleColumns } from "./evtx-columns";
import { EventLogWorkspace } from "./EventLogWorkspace";
import { ChannelPicker } from "./ChannelPicker";
import { EvtxDetailPane } from "./EvtxDetailPane";
import { EvtxFilterBar } from "./EvtxFilterBar";
import { EvtxViewBar } from "./EvtxViewBar";
import { requireSelector } from "./evtx-test-dom";
import { EvtxTimeline } from "./EvtxTimeline";
import { evtxRowMinWidth } from "./EvtxTimelineRow";
import { SourcePicker } from "./SourcePicker";
import {
  MAX_EXPORT_CHUNK_BYTES,
  MAX_EXPORT_CHUNK_RECORDS,
} from "./evtx-export";
import { eventLogWorkspace } from "./index";
import { openEventLogSource } from "./open-event-log-source";
import type { EvtxParseResult, EvtxRecord } from "./types";

const RECORD: EvtxRecord = {
  id: 1,
  eventRecordId: 101,
  timestamp: "2026-08-18T12:00:00Z",
  timestampEpoch: 1,
  provider: "Example Provider",
  channel: "Application",
  eventId: 42,
  level: "Information",
  computer: "TEST-PC",
  message: "Example event message",
  eventData: [{ name: "Detail", value: "Value" }],
  rawXml: "<Event />",
  sourceLabel: "sample.evtx",
};

function setListFontSize(fontSize: number) {
  act(() => {
    useUiStore.getState().setLogListFontSize(fontSize);
  });
}

function setDetailsFontSize(fontSize: number) {
  act(() => {
    useUiStore.getState().setLogDetailsFontSize(fontSize);
  });
}

function seedEventLog() {
  useEvtxStore.setState({
    records: [RECORD],
    channels: [
      {
        name: "Application",
        eventCount: 1,
        sourceType: { file: { path: "sample.evtx" } },
      },
    ],
    selectedChannels: new Set(["Application"]),
    loadedChannels: new Set(["Application"]),
    sourceMode: "files",
    timeWindow: "all",
    selectedRecordId: RECORD.id,
  });
}

function recordGridRows(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>("[data-evtx-marker-key]"));
}

function resetVirtualizerState() {
  virtualizerState.measured.length = 0;
  virtualizerState.items.length = 0;
  virtualizerState.initialItems.length = 0;
  virtualizerState.measuredSizes.clear();
  virtualizerState.visibleStart = 0;
  virtualizerState.visibleCount = null;
  virtualizerState.measureCalls = 0;
  virtualizerState.cacheResetCalls = 0;
  virtualizerState.resizeObserverCalls = 0;
  virtualizerState.resizeItemCalls = 0;
  virtualizerState.scrollToIndex.mockClear();
  virtualizerState.resizedSizes.clear();
  virtualizerState.totalSize = 0;
}

describe("event-viewer shared font metrics", () => {
  beforeEach(() => {
    configureInvoke();
    useEvtxStore.getState().reset();
    resetVirtualizerState();
    useUiStore.getState().resetLogAccessibilityPreferences();
  });

  afterEach(() => {
    cleanup();
  });

  it("keeps table swatches in channel pane order through filtering and excludes archived text", () => {
    seedEventLog();
    const service = "Fabrikam/Operational";
    const text = "bundle.zip::logs/app.log";
    const names = [service, text, RECORD.channel];
    useEvtxStore.setState({
      channels: names.map((name) => ({
        name,
        eventCount: 1,
        sourceType: { file: { path: "sample.evtx" } },
      })),
      records: [
        { ...RECORD, id: 2, channel: service },
        { ...RECORD, id: 3, channel: text, sourceLabel: text, originKind: "log" },
        RECORD,
      ],
      loadedChannels: new Set(names),
      selectedChannels: new Set([service, text]),
      selectedRecordId: null,
      groupBy: [],
    });
    render(<><ChannelPicker /><EvtxTimeline /></>);
    fireEvent.change(screen.getByPlaceholderText("Filter channels..."), {
      target: { value: "Fabrikam" },
    });
    const checkbox = screen.getByRole("checkbox", { name: `Select ${service}` });
    const paneColor = (checkbox.nextElementSibling as HTMLElement).style.backgroundColor;
    expect(paneColor).not.toBe("");
    const swatch = (channel: string) => screen
      .getByRole("gridcell", { name: `Channel: ${channel}` })
      .querySelector<HTMLElement>("[data-evtx-channel-swatch]");
    expect(swatch(text)).toBeNull();
    expect(swatch(service)?.style.backgroundColor).toBe(paneColor);
  });

  function archiveTextRow(id: number): EvtxRecord {
    const file = "bundle.zip::logs/app.log";
    return { ...RECORD, id, eventRecordId: id, channel: file, sourceLabel: file, originKind: "log" };
  }

  it.each([
    { label: "one event", records: [RECORD], title: "1 record" },
    { label: "two archived lines", records: [archiveTextRow(2), archiveTextRow(3)], title: "2 records" },
    { label: "an event and an archived line", records: [RECORD, archiveTextRow(2)], title: "2 records" },
  ])("counts $label as records in the Table group tooltip", ({ records, title }) => {
    seedEventLog();
    const channels = new Set(records.map((record) => record.channel));
    useEvtxStore.setState({
      records, selectedChannels: channels, loadedChannels: new Set(channels),
      selectedRecordId: records[0].id, groupBy: ["level"],
    });
    const timeline = render(<EvtxTimeline />);
    const group = timeline.getByRole("row", { expanded: true });
    expect(within(group).getByText(`(${records.length})`)).toBeVisible();
    act(() => group.focus());
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    expect(group).toHaveAttribute("aria-expanded", "false");
    expect(group).toHaveFocus();
    expect(group).toHaveAttribute("title", title);
  });

  it("uses valid grid ownership for flat and grouped rows", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: ["level"] });
    // One cell per column: the row carries no marker cell (spec 8.7).
    const columnCount = visibleColumns(defaultColumnConfig()).length;

    const grouped = render(<EvtxTimeline />);
    const treegrid = grouped.getByRole("treegrid", {
      name: "Event log timeline - 1 records",
    });
    expect(treegrid).toHaveAttribute("aria-rowcount", "3");
    expect(treegrid).toHaveAttribute("aria-colcount", String(columnCount));

    const [headerRow, groupRow, recordRow] = within(treegrid).getAllByRole("row");
    expect(headerRow).toHaveAttribute("aria-rowindex", "1");
    expect(within(headerRow).getByRole("columnheader", { name: "Event Time" })).toBeVisible();
    const [groupCell] = within(groupRow).getAllByRole("gridcell");
    const recordCells = within(recordRow).getAllByRole("gridcell");
    expect(groupRow).toHaveAttribute("aria-rowindex", "2");
    expect(groupRow).toHaveAttribute("aria-level", "1");
    expect(groupRow).toHaveAttribute("aria-expanded", "true");
    expect(groupRow.firstElementChild).toBe(groupCell);
    expect(groupCell).toHaveAttribute("aria-colindex", "1");
    expect(groupCell).toHaveAttribute("aria-colspan", String(columnCount));
    expect(recordRow).toHaveAttribute("aria-rowindex", "3");
    expect(recordRow).toHaveAttribute("aria-level", "2");
    expect(recordRow).toHaveAttribute("aria-selected", "true");
    expect(recordCells).toHaveLength(columnCount);
    recordCells.forEach((cell, index) => {
      expect(cell).toHaveAttribute("aria-colindex", String(index + 1));
    });
    expect(recordRow.firstElementChild).toBe(recordCells[0]);
    expect(recordCells[0]).toHaveAccessibleName(/^Level:/);
    // Tagging and bookmarking are the `t` and `b` keys on the row and the Details pane's buttons.
    expect(within(recordRow).queryAllByRole("button")).toHaveLength(0);

    fireEvent.click(groupRow);
    expect(groupRow).toHaveAttribute("aria-expanded", "false");
    expect(treegrid).toHaveAttribute("aria-rowcount", "2");
    grouped.unmount();

    useEvtxStore.setState({ groupBy: [], selectedRecordId: RECORD.id });
    const flat = render(<EvtxTimeline />);
    const grid = flat.getByRole("grid", {
      name: "Event log timeline - 1 records",
    });
    const [flatHeader, flatRow] = within(grid).getAllByRole("row");
    const flatCells = within(flatRow).getAllByRole("gridcell");
    expect(grid).toHaveAttribute("aria-rowcount", "2");
    expect(grid).toHaveAttribute("aria-colcount", String(columnCount));
    expect(flatHeader).toHaveAttribute("aria-rowindex", "1");
    expect(within(flatHeader).getByRole("columnheader", { name: "Event Time" })).toBeVisible();
    expect(flatRow).toHaveAttribute("aria-rowindex", "2");
    expect(flatRow).toHaveAttribute("aria-selected", "true");
    expect(flatRow).not.toHaveAttribute("aria-level");
    expect(flatCells).toHaveLength(columnCount);
    expect(flatRow.firstElementChild).toBe(flatCells[0]);
  });

  function renderTwoEventGroups(selectedRecordId: number) {
    seedEventLog();
    useEvtxStore.setState({
      records: [1, 2].map((id) => ({ ...RECORD, id, eventRecordId: id, eventId: id })),
      selectedRecordId,
      groupBy: ["eventId"],
      sortField: "eventId",
      sortDirection: "asc",
    });
    return render(<EvtxTimeline nowEpoch={1_000_000} />);
  }

  it("returns the Tab stop to the selected event when ungrouping removes the active header", () => {
    const timeline = renderTwoEventGroups(2);
    const selected = timeline.getByRole("row", { selected: true });
    const [, group] = timeline.getAllByRole("row", { expanded: true });
    act(() => selected.focus());
    fireEvent.keyDown(selected, { key: "ArrowUp" });
    expect(group).toHaveFocus();
    expect(group).toHaveAttribute("tabindex", "0");

    act(() => useEvtxStore.setState({ groupBy: [] }));

    const [first, second] = recordGridRows(timeline.container);
    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
    expect(second).toHaveAttribute("aria-selected", "true");
    expect(second).toHaveAttribute("tabindex", "0");
    expect(first).toHaveAttribute("tabindex", "-1");
  });

  it("restores the Tab stop when selection returns from an event in a collapsed group", () => {
    const timeline = renderTwoEventGroups(1);
    const selected = timeline.getByRole("row", { selected: true });
    const [, group] = timeline.getAllByRole("row", { expanded: true });
    act(() => selected.focus());
    fireEvent.keyDown(selected, { key: "ArrowDown" });
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    expect(group).toHaveAttribute("aria-expanded", "false");
    expect(group).toHaveFocus();
    expect(group).toHaveAttribute("tabindex", "0");
    expect(selected).toHaveAttribute("aria-selected", "true");

    act(() => useEvtxStore.getState().setSelectedRecordId(2));
    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
    expect(timeline.queryByRole("row", { selected: true })).toBeNull();
    virtualizerState.scrollToIndex.mockClear();
    act(() => useEvtxStore.getState().setSelectedRecordId(1));
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledExactlyOnceWith(1, { align: "auto" });

    expect(selected).toHaveAttribute("aria-selected", "true");
    expect(selected).toHaveAttribute("tabindex", "0");
    expect(group).toHaveAttribute("tabindex", "-1");
  });

  it("keeps the focused group header as the Tab stop across a clock tick", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: ["level"] });
    const timeline = render(<EvtxTimeline nowEpoch={1_000_000} />);
    const child = timeline.getByRole("row", { selected: true });
    const group = timeline.getByRole("row", { expanded: true });
    act(() => child.focus());
    fireEvent.keyDown(child, { key: "ArrowUp" });
    expect(group).toHaveFocus();
    expect(group).toHaveAttribute("tabindex", "0");

    timeline.rerender(<EvtxTimeline nowEpoch={1_030_000} />);

    expect(group).toHaveFocus();
    expect(group).toHaveAttribute("tabindex", "0");
    expect(child).toHaveAttribute("aria-selected", "true");
    expect(child).toHaveAttribute("tabindex", "-1");
  });

  it("keeps the header as the Tab stop when a collapsed selection is renumbered", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: ["level"] });
    const timeline = render(<EvtxTimeline />);
    const group = timeline.getByRole("row", { expanded: true });
    const marker = timeline.getByRole("row", { selected: true }).dataset.evtxMarkerKey;
    act(() => group.focus());
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    expect(group).toHaveAttribute("aria-expanded", "false");

    virtualizerState.scrollToIndex.mockClear();
    const renumbered = { ...RECORD, id: RECORD.id + 1 };
    act(() => useEvtxStore.setState({ records: [renumbered], selectedRecordId: renumbered.id }));
    timeline.rerender(<EvtxTimeline nowEpoch={1_030_000} />);
    fireEvent.keyDown(group, { key: "ArrowRight" });
    expect(virtualizerState.scrollToIndex).not.toHaveBeenCalled();

    const child = timeline.getByRole("row", { selected: true });
    expect(child.dataset.evtxMarkerKey).toBe(marker);
    expect(group).toHaveFocus();
    expect(group).toHaveAttribute("tabindex", "0");
    expect(child).toHaveAttribute("tabindex", "-1");
  });

  it("keeps the focused header in view when re-expanding a group with an offscreen selection", () => {
    seedEventLog();
    const records = Array.from({ length: 32 }, (_, index) => ({
      ...RECORD, id: index + 1, eventRecordId: index + 1, eventId: index + 1,
    }));
    useEvtxStore.setState({
      records, selectedRecordId: records.length, groupBy: ["level"], sortField: "eventId", sortDirection: "asc",
    });
    virtualizerState.visibleCount = 2;
    virtualizerState.visibleStart = records.length - 1;
    const timeline = render(<EvtxTimeline />);
    const selected = timeline.getByRole("row", { selected: true });

    virtualizerState.visibleStart = 0;
    timeline.rerender(<EvtxTimeline />);
    expect(selected).not.toBeInTheDocument();
    const group = timeline.getByRole("row", { expanded: true });
    expect(group).toHaveAttribute("tabindex", "0");
    act(() => group.focus());
    virtualizerState.scrollToIndex.mockClear();
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    expect(group).toHaveAttribute("aria-expanded", "false");
    fireEvent.keyDown(group, { key: "ArrowRight" });
    expect(group).toHaveAttribute("aria-expanded", "true");
    expect(group).toHaveFocus();
    expect(useEvtxStore.getState().selectedRecordId).toBe(records.length);
    expect(virtualizerState.scrollToIndex).not.toHaveBeenCalled();

    fireEvent.keyDown(group, { key: "ArrowDown" });
    expect(useEvtxStore.getState().selectedRecordId).toBe(1);
    expect(timeline.getByRole("row", { selected: true })).toHaveFocus();
  });

  it("moves focus to the remounted child after re-expanding a group", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: ["level"] });
    const timeline = render(<EvtxTimeline />);
    const group = timeline.getByRole("row", { expanded: true });
    const child = timeline.getByRole("row", { selected: true });
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledWith(1, { align: "auto" });
    act(() => child.focus());
    fireEvent.keyDown(child, { key: "Home" });
    expect(group).toHaveFocus();
    virtualizerState.scrollToIndex.mockClear();
    fireEvent.keyDown(group, { key: "ArrowLeft" });
    expect(child).not.toBeInTheDocument();
    fireEvent.keyDown(group, { key: "ArrowRight" });
    expect(group).toHaveAttribute("aria-expanded", "true");
    expect(group).toHaveFocus();
    expect(virtualizerState.scrollToIndex).not.toHaveBeenCalled();

    fireEvent.keyDown(group, { key: "ArrowDown" });

    expect(timeline.getByRole("row", { selected: true })).toHaveFocus();
  });

  it.each(["grid", "treegrid"] as const)("keeps one Tab stop when scrolling the selected event out of the %s", (role) => {
    seedEventLog();
    useEvtxStore.setState({
      records: [1, 2, 3, 4, 5, 6].map((id) => ({ ...RECORD, id, eventRecordId: id, eventId: id })),
      groupBy: role === "treegrid" ? ["eventId"] : [],
      sortField: "eventId",
      sortDirection: "asc",
    });
    virtualizerState.visibleCount = 2;
    const timeline = render(<EvtxTimeline />);
    const tabStops = () => timeline.container.querySelectorAll<HTMLElement>('[tabindex="0"]');
    const selected = timeline.getByRole("row", { selected: true });
    expect(tabStops()).toHaveLength(1);
    expect(tabStops()[0]).toBe(selected);

    virtualizerState.visibleStart = role === "grid" ? 1 : 2;
    timeline.rerender(<EvtxTimeline />);
    expect(selected).toBeInTheDocument();
    expect(selected).toHaveAttribute("aria-selected", "true");
    expect(selected).toHaveAttribute("tabindex", "-1");
    expect(tabStops()).toHaveLength(1);
    expect(tabStops()[0]).toHaveAttribute("data-index", String(virtualizerState.visibleStart));

    virtualizerState.visibleStart = 4;
    timeline.rerender(<EvtxTimeline />);
    expect(selected).not.toBeInTheDocument();
    expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
    const firstVirtualRow = timeline.container.querySelector('[role="row"][data-index]');
    expect(firstVirtualRow).toHaveAttribute("data-index", "3");
    expect(tabStops()).toHaveLength(1);
    expect(tabStops()[0]).toHaveAttribute("data-index", "4");
    act(() => tabStops()[0].focus());
    expect(tabStops()[0]).toHaveFocus();
    expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
    const focused = tabStops()[0];
    timeline.rerender(<EvtxTimeline nowEpoch={1_030_000} />);
    expect(focused).toHaveFocus();
    fireEvent.keyDown(focused, { key: "ArrowDown" });
    expect(virtualizerState.scrollToIndex).toHaveBeenLastCalledWith(5, { align: "auto" });
    expect(useEvtxStore.getState().selectedRecordId).toBe(role === "grid" ? 6 : 3);
    expect(timeline.getByRole("row", { selected: true })).toHaveFocus();
  });

  it.each(["distinct", "identical"] as const)("visits each retained event with a reused record number in the flat grid (%s)", (kind) => {
    seedEventLog();
    const earlier = { ...RECORD, eventRecordId: 42, timestampEpoch: 1000, message: "Earlier event" };
    const next = kind === "identical"
      ? { ...earlier, id: 2 }
      : { ...earlier, id: 2, timestampEpoch: 2000, message: "Later event" };
    useEvtxStore.setState({
      records: [earlier, next, { ...RECORD, id: 3, eventRecordId: 43, timestampEpoch: 3000 }],
      groupBy: [],
      sortField: "time",
      sortDirection: "asc",
    });
    const timeline = render(<EvtxTimeline />);
    const [first, second] = recordGridRows(timeline.container);
    expect(first.dataset.evtxMarkerKey === second.dataset.evtxMarkerKey).toBe(kind === "identical");
    act(() => first.focus());
    fireEvent.keyDown(first, { key: "ArrowDown" });
    expect(useEvtxStore.getState().selectedRecordId).toBe(next.id);
    expect(second).toHaveFocus();
    expect(new Set(virtualizerState.items.map((item) => item.key)).size).toBe(3);
  });

  it("keeps tagging and bookmarking reachable by key and from the Details pane, with no button on the row", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: [] });
    useMarkerStore.setState({ markersByFile: new Map() });

    try {
      const view = render(
        <>
          <EvtxTimeline />
          <EvtxDetailPane />
        </>
      );
      const row = recordGridRows(view.container)[0];
      expect(within(row).queryAllByRole("button")).toHaveLength(0);
      expect(row).not.toHaveAttribute("data-marker-category");

      // The Details pane's button is the pointer route.
      fireEvent.click(screen.getByRole("button", { name: "Tag event" }));
      expect(screen.getByRole("button", { name: "Remove event tag" })).toHaveAttribute(
        "aria-pressed",
        "true"
      );
      // The row shows the marker in its left slot and in its description, with no button.
      expect(row).toHaveAttribute("data-marker-category");
      expect(row.style.borderLeft).toMatch(/^4px solid /);
      expect(row).toHaveAttribute("aria-description", expect.stringContaining("Tagged"));

      // The b key on the focused row is the keyboard route; it replaces the tag with a bookmark.
      fireEvent.keyDown(row, { key: "b" });
      expect(screen.getByRole("button", { name: "Remove bookmark" })).toHaveAttribute(
        "aria-pressed",
        "true"
      );
      expect(row).toHaveAttribute("data-marker-category", "bookmark");
      fireEvent.keyDown(row, { key: "t" });
      expect(screen.getByRole("button", { name: "Remove event tag" })).toBeInTheDocument();
      expect(within(row).queryAllByRole("button")).toHaveLength(0);
    } finally {
      useMarkerStore.setState({ markersByFile: new Map() });
    }
  });

  it("gives group header rows the record rows' minimum width, so the band spans every column", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: ["level"] });
    const minWidth = `${evtxRowMinWidth(
      defaultColumnConfig(),
      visibleColumns(defaultColumnConfig())
    )}px`;

    const view = render(<EvtxTimeline />);
    const [groupRow, recordRow] = within(view.getByRole("rowgroup")).getAllByRole("row");
    expect(groupRow).toHaveAttribute("aria-expanded");
    expect(groupRow.style.minWidth).toBe(minWidth);
    expect(recordRow.style.minWidth).toBe(minWidth);
    expect(minWidth).toBe("772px");
    view.unmount();
  });

  describe("the grid with a transient time range or record scope", () => {
    const events = [1, 2, 3, 4].map(
      (n): EvtxRecord => ({
        ...RECORD,
        id: n,
        eventRecordId: 100 + n,
        timestampEpoch: n * 1000,
        message: `event number ${n}`,
      }),
    );
    const seedFour = () => {
      seedEventLog();
      useEvtxStore.setState({ records: events, selectedRecordId: null });
    };
    const shownMessages = (root: HTMLElement) =>
      recordGridRows(root).map((row) => /event number \d/.exec(row.textContent ?? "")?.[0]);

    it("shows every event without either", () => {
      seedFour();
      const grid = render(<EvtxTimeline />);
      expect(grid.getByRole("grid", { name: "Event log timeline - 4 records" })).toBeInTheDocument();
      expect(shownMessages(grid.container)).toHaveLength(4);
    });

    it("restores the selected event's Tab stop when the time brush clears", () => {
      seedEventLog();
      const records = events.slice(0, 2);
      useEvtxStore.setState({
        records, selectedRecordId: records[1].id, groupBy: [], sortField: "time", sortDirection: "asc",
      });
      const grid = render(<EvtxTimeline selectionRecords={records} />);
      expect(recordGridRows(grid.container)[1]).toHaveAttribute("tabindex", "0");

      act(() => { useEvtxStore.getState().setTimeRange({ startMs: 1000, endMs: 2000 }); });
      expect(shownMessages(grid.container)).toEqual(["event number 1"]);
      expect(useEvtxStore.getState().selectedRecordId).toBe(records[1].id);
      virtualizerState.scrollToIndex.mockClear();
      act(() => { useEvtxStore.getState().setTimeRange(null); });
      expect(virtualizerState.scrollToIndex).toHaveBeenCalledExactlyOnceWith(1, { align: "auto" });

      const [first, second] = recordGridRows(grid.container);
      expect(second).toHaveAttribute("aria-selected", "true");
      expect(second).toHaveAttribute("tabindex", "0");
      expect(first).toHaveAttribute("tabindex", "-1");
    });

    it("shows only the events in the time range", () => {
      seedFour();
      act(() => {
        useEvtxStore.getState().setTimeRange({ startMs: 2000, endMs: 4000 });
      });
      const grid = render(<EvtxTimeline />);
      expect(grid.getByRole("grid", { name: "Event log timeline - 2 records" })).toBeInTheDocument();
      expect(shownMessages(grid.container)).toEqual(["event number 2", "event number 3"]);
    });

    it("shows only the scoped events, and follows a change of the scope", () => {
      seedFour();
      const scope = (...picked: EvtxRecord[]) => ({
        kind: "finding" as const,
        title: "A finding",
        records: new Set(picked),
        counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
      });
      act(() => {
        useEvtxStore.getState().setRecordScope(scope(events[0], events[3]));
      });
      const grid = render(<EvtxTimeline />);
      expect(shownMessages(grid.container)).toEqual(["event number 1", "event number 4"]);
      act(() => {
        useEvtxStore.getState().setRecordScope(scope(events[2]));
      });
      expect(shownMessages(grid.container)).toEqual(["event number 3"]);
      act(() => {
        useEvtxStore.getState().setRecordScope(null);
      });
      expect(shownMessages(grid.container)).toHaveLength(4);
    });
  });

  it("names channel-folder disclosure and selection controls", () => {
    useEvtxStore.setState({
      channels: [
        {
          name: "Contoso",
          eventCount: 1,
          sourceType: { file: { path: "sample.evtx" } },
        },
        {
          name: "Contoso/Operational",
          eventCount: 1,
          sourceType: { file: { path: "sample.evtx" } },
        },
        {
          name: "Fabrikam/Operational",
          eventCount: 1,
          sourceType: { file: { path: "sample.evtx" } },
        },
      ],
      selectedChannels: new Set<string>(),
      loadedChannels: new Set<string>(),
      sourceMode: "files",
    });

    render(<ChannelPicker />);

    const appServicesDisclosure = screen.getByRole("button", {
      name: "Expand Applications and Services Logs",
    });
    expect(appServicesDisclosure).toHaveAttribute("aria-expanded", "false");

    fireEvent.click(appServicesDisclosure);

    const providerDisclosure = screen.getByRole("button", {
      name: "Expand Contoso",
    });
    expect(providerDisclosure).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("checkbox", { name: "Select Contoso" })).not.toBeChecked();

    fireEvent.click(providerDisclosure);
    expect(providerDisclosure).toHaveAccessibleName("Collapse Contoso");
    expect(providerDisclosure).toHaveAttribute("aria-expanded", "true");
  });

  it("keeps row, virtualizer, pickers, filter, and detail metrics aligned at persisted limits", async () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: ["level"] });

    setListFontSize(MIN_LOG_LIST_FONT_SIZE);
    setDetailsFontSize(MIN_LOG_DETAILS_FONT_SIZE);
    const smallList = getLogListMetrics(MIN_LOG_LIST_FONT_SIZE);
    const smallDetailLineHeight = getLogDetailsLineHeight(MIN_LOG_DETAILS_FONT_SIZE);

    const source = render(<SourcePicker />);
    const sourceHeading = screen.getByText("Event Log Viewer") as HTMLElement;
    expect(sourceHeading.style.fontSize).toBe(`${smallList.fontSize + 5}px`);
    source.unmount();

    const channel = render(<ChannelPicker />);
    const channelTree = screen.getByText("Application").closest("label")!.parentElement as HTMLElement;
    const channelRow = screen.getByText("Application").closest("label") as HTMLElement;
    expect(channelTree.style.fontSize).toBe(`${smallList.fontSize}px`);
    expect(channelRow.style.height).toBe(`${smallList.rowHeight}px`);
    expect(screen.getByPlaceholderText("Filter channels...").style.fontSize).toBe(
      `${smallList.fontSize}px`
    );
    expect(screen.getByRole("button", { name: "Select all" }).style.fontSize).toBe(
      `${smallList.fontSize}px`
    );
    channel.unmount();

    const filter = render(<EvtxFilterBar nowEpoch={Date.now()} />);
    // Spec 7.1: level toggles are f - 2, the other filter controls f - 1.
    expect(screen.getByRole("button", { name: "Toggle Critical events" }).style.fontSize).toBe(
      `${Math.max(10, smallList.fontSize - 2)}px`
    );
    expect(screen.getByRole("textbox", { name: "Search events" }).style.fontSize).toBe(
      `${Math.max(11, smallList.fontSize - 1)}px`
    );
    fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
    const smallPopover = within(await screen.findByRole("dialog", { name: "More filters" }));
    expect(smallPopover.getByPlaceholderText("Event IDs (comma sep.)").style.fontSize).toBe(
      `${Math.max(11, smallList.fontSize - 1)}px`
    );
    expect(smallPopover.getAllByRole("combobox")[0].style.fontSize).toBe(
      `${Math.max(11, smallList.fontSize - 1)}px`
    );
    filter.unmount();
    const timeline = render(<EvtxTimeline />);
    const [groupRow, recordRow] = within(timeline.getByRole("rowgroup")).getAllByRole("row");
    expect(recordRow.style.fontSize).toBe(`${smallList.fontSize}px`);
    expect(recordRow.style.lineHeight).toBe(`${smallList.rowLineHeight}px`);
    expect(virtualizerState.measured).toContain(recordRow);
    expect(virtualizerState.items[1]).toMatchObject({
      index: 1,
      size: smallList.rowHeight,
      start: smallList.rowHeight,
    });
    expect(virtualizerState.totalSize).toBe(
      smallList.rowHeight * 2
    );
    expect(groupRow.style.boxSizing).toBe("border-box");
    expect(groupRow.style.height).toBe(`${smallList.rowHeight}px`);
    groupRow.focus();
    fireEvent.keyDown(groupRow, { key: "ArrowDown" });
    expect(recordRow).toHaveFocus();
    timeline.unmount();

    const detail = render(<EvtxDetailPane />);
    const detailRoot = detail.container.firstElementChild as HTMLElement;
    expect(detailRoot.style.fontSize).toBe(`${MIN_LOG_DETAILS_FONT_SIZE}px`);
    // The root no longer scrolls; the body under the fixed header does.
    expect((detailRoot.lastElementChild as HTMLElement).style.overflow).toBe("auto");
    expect(detailRoot.style.lineHeight).toBe(`${smallDetailLineHeight}px`);
    detail.unmount();

    setListFontSize(MAX_LOG_LIST_FONT_SIZE);
    setDetailsFontSize(MIN_LOG_DETAILS_FONT_SIZE);
    const largeList = getLogListMetrics(MAX_LOG_LIST_FONT_SIZE);

    const sourceLarge = render(<SourcePicker />);
    expect((screen.getByText("Event Log Viewer") as HTMLElement).style.fontSize).toBe(
      `${largeList.fontSize + 5}px`
    );
    sourceLarge.unmount();

    const channelLarge = render(<ChannelPicker />);
    const largeChannelRow = screen.getByText("Application").closest("label") as HTMLElement;
    expect(largeChannelRow.style.height).toBe(`${largeList.rowHeight}px`);
    expect(screen.getByPlaceholderText("Filter channels...").style.fontSize).toBe(
      `${largeList.fontSize}px`
    );
    expect(screen.getByRole("button", { name: "Select all" }).style.fontSize).toBe(
      `${largeList.fontSize}px`
    );
    channelLarge.unmount();

    const filterLarge = render(<EvtxFilterBar nowEpoch={Date.now()} />);
    expect(screen.getByRole("button", { name: "Toggle Critical events" }).style.fontSize).toBe(
      `${Math.max(10, largeList.fontSize - 2)}px`
    );
    expect(screen.getByRole("textbox", { name: "Search events" }).style.fontSize).toBe(
      `${Math.max(11, largeList.fontSize - 1)}px`
    );
    fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
    const largePopover = within(await screen.findByRole("dialog", { name: "More filters" }));
    expect(largePopover.getByPlaceholderText("Event IDs (comma sep.)").style.fontSize).toBe(
      `${Math.max(11, largeList.fontSize - 1)}px`
    );
    expect(largePopover.getAllByRole("combobox")[0].style.fontSize).toBe(
      `${Math.max(11, largeList.fontSize - 1)}px`
    );
    filterLarge.unmount();

    virtualizerState.resizedSizes.clear();
    virtualizerState.measuredSizes.clear();
    virtualizerState.measured.length = 0;
    virtualizerState.items.length = 0;
    const timelineLarge = render(<EvtxTimeline />);
    const [groupRowLarge, recordRowLarge] = within(timelineLarge.getByRole("rowgroup")).getAllByRole("row");
    expect(recordRowLarge.style.lineHeight).toBe(`${largeList.rowLineHeight}px`);
    expect(virtualizerState.measured).toContain(recordRowLarge);
    expect(virtualizerState.items[1]).toMatchObject({
      index: 1,
      size: largeList.rowHeight,
      start: largeList.rowHeight,
    });
    expect(virtualizerState.totalSize).toBe(
      largeList.rowHeight * 2
    );
    groupRowLarge.focus();
    fireEvent.keyDown(groupRowLarge, { key: "ArrowDown" });
    expect(recordRowLarge).toHaveFocus();
    timelineLarge.unmount();

    const detailLarge = render(<EvtxDetailPane />);
    const detailRootLarge = detailLarge.container.firstElementChild as HTMLElement;
    expect(detailRootLarge.style.fontSize).toBe(`${MIN_LOG_DETAILS_FONT_SIZE}px`);
    expect(detailRootLarge.style.lineHeight).toBe(`${smallDetailLineHeight}px`);
    expect((detailRootLarge.lastElementChild as HTMLElement).style.overflow).toBe("auto");

    setDetailsFontSize(MAX_LOG_DETAILS_FONT_SIZE);
    expect(detailRootLarge.style.fontSize).toBe(`${MAX_LOG_DETAILS_FONT_SIZE}px`);
    expect(detailRootLarge.style.lineHeight).toBe(
      `${getLogDetailsLineHeight(MAX_LOG_DETAILS_FONT_SIZE)}px`
    );
    expect((detailRootLarge.lastElementChild as HTMLElement).style.overflow).toBe("auto");
    detailLarge.unmount();

    expect(useUiStore.getState().logListFontSize).toBe(MAX_LOG_LIST_FONT_SIZE);
    expect(useUiStore.getState().logDetailsFontSize).toBe(MAX_LOG_DETAILS_FONT_SIZE);
    const persisted = JSON.parse(localStorage.getItem("cmtraceopen-ui-preferences") ?? "{}") as {
      state?: { logListFontSize?: number; logDetailsFontSize?: number };
    };
    expect(persisted.state?.logListFontSize).toBe(MAX_LOG_LIST_FONT_SIZE);
    expect(persisted.state?.logDetailsFontSize).toBe(MAX_LOG_DETAILS_FONT_SIZE);
  });
  it("updates mounted list controls, rows, and virtualizer when persisted list size changes", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: ["level"] });
    setListFontSize(MIN_LOG_LIST_FONT_SIZE);

    const channel = render(<ChannelPicker />);
    const channelInput = channel.getByPlaceholderText("Filter channels...") as HTMLInputElement;
    const channelRow = channel.getByText("Application").closest("label") as HTMLElement;
    const filter = render(<EvtxFilterBar nowEpoch={Date.now()} />);
    const filterButton = filter.getByRole("button", { name: "Toggle Critical events" });
    const timeline = render(<EvtxTimeline />);
    const recordRow = recordGridRows(timeline.container)[0];
    const initialMeasureCalls = virtualizerState.measureCalls;
    const smallList = getLogListMetrics(MIN_LOG_LIST_FONT_SIZE);
    expect(virtualizerState.initialItems[1].size).toBe(
      smallList.rowHeight
    );

    expect(channelInput.style.fontSize).toBe(`${MIN_LOG_LIST_FONT_SIZE}px`);
    expect(channelRow.style.height).toBe(
      `${getLogListMetrics(MIN_LOG_LIST_FONT_SIZE).rowHeight}px`
    );
    expect(virtualizerState.initialItems[0].size).toBe(smallList.rowHeight);
    const initialResizeObserverCalls = virtualizerState.resizeObserverCalls;
    const initialResizeItemCalls = virtualizerState.resizeItemCalls;
    setListFontSize(MAX_LOG_LIST_FONT_SIZE);
    virtualizerState.notifyResize();
    const largeList = getLogListMetrics(MAX_LOG_LIST_FONT_SIZE);
    expect(virtualizerState.measureCalls).toBeGreaterThan(initialMeasureCalls);
    expect(virtualizerState.resizeObserverCalls).toBeGreaterThan(initialResizeObserverCalls);
    expect(virtualizerState.resizeItemCalls).toBeGreaterThan(initialResizeItemCalls);

    expect(channel.getByPlaceholderText("Filter channels...")).toBe(channelInput);
    expect(channelInput.style.fontSize).toBe(`${MAX_LOG_LIST_FONT_SIZE}px`);
    expect(channelRow.style.height).toBe(`${largeList.rowHeight}px`);
    expect(filter.getByRole("button", { name: "Toggle Critical events" })).toBe(filterButton);
    expect(filterButton.style.fontSize).toBe(`${MAX_LOG_LIST_FONT_SIZE - 2}px`);
    expect(recordGridRows(timeline.container)[0]).toBe(recordRow);
    expect(recordRow.style.fontSize).toBe(`${MAX_LOG_LIST_FONT_SIZE}px`);
    expect(recordRow.style.lineHeight).toBe(`${largeList.rowLineHeight}px`);
    expect(virtualizerState.resizedSizes.get(0)).toBe(largeList.rowHeight);
    expect(virtualizerState.resizedSizes.get(1)).toBe(
      largeList.rowHeight
    );
    expect(virtualizerState.items[1].start).toBe(largeList.rowHeight);
    expect(virtualizerState.totalSize).toBe(
      largeList.rowHeight * 2
    );
  });
  it("updates connected rows while estimating offscreen rows after a font change", () => {
    seedEventLog();
    useEvtxStore.setState({
      records: [
        RECORD,
        { ...RECORD, id: 2, eventRecordId: 2, eventId: 43, message: "Second event" },
      ],
      groupBy: ["level"],
    });
    virtualizerState.visibleCount = 2;
    setListFontSize(MIN_LOG_LIST_FONT_SIZE);

    const timeline = render(<EvtxTimeline />);
    expect(recordGridRows(timeline.container)).toHaveLength(1);
    const initialResizeItemCalls = virtualizerState.resizeItemCalls;
    setListFontSize(MAX_LOG_LIST_FONT_SIZE);
    virtualizerState.resizedSizes.clear();
    virtualizerState.measuredSizes.clear();
    virtualizerState.items.length = 0;
    virtualizerState.totalSize = 0;
    virtualizerState.notifyResize();
    const largeList = getLogListMetrics(MAX_LOG_LIST_FONT_SIZE);
    expect(virtualizerState.resizeItemCalls).toBeGreaterThan(initialResizeItemCalls);
    expect(virtualizerState.resizedSizes.get(0)).toBe(largeList.rowHeight);

    expect(virtualizerState.resizedSizes.get(1)).toBe(
      largeList.rowHeight
    );
    expect(virtualizerState.resizedSizes.has(2)).toBe(false);
    expect(virtualizerState.items).toHaveLength(2);
    expect(virtualizerState.totalSize).toBe(
      largeList.rowHeight * 3,
    );
  });
  it("retains the column header when no loaded records match", async () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: [], sortField: "time", sortDirection: "desc" });

    const timeline = render(<EvtxTimeline />);
    expect(within(timeline.getByRole("grid")).getAllByRole("row")).toHaveLength(2);

    await act(async () => {
      useEvtxStore.setState({ filterSearch: "no such event in the seeded log" });
    });

    expect(timeline.getByText("No records match the current filters.")).toBeVisible();
    const grid = timeline.getByRole("grid");
    expect(grid).toHaveAttribute("aria-rowcount", "1");
    const header = within(grid).getByRole("row");
    expect(header).toHaveAttribute("aria-rowindex", "1");
    expect(within(header).getByRole("columnheader", { name: "Event Time" })).toHaveAttribute(
      "aria-sort",
      "descending",
    );
  });

  it("mounts the column header as the first grid row, sized from the same metrics", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: [], sortField: "time", sortDirection: "desc" });
    setListFontSize(MIN_LOG_LIST_FONT_SIZE);

    const timeline = render(<EvtxTimeline />);
    const grid = timeline.getByRole("grid");
    const [header] = within(grid).getAllByRole("row");
    const timeHeader = within(header).getByRole("columnheader", { name: "Event Time" });
    expect(header).toHaveAttribute("aria-rowindex", "1");
    expect(grid).toHaveAttribute("aria-rowcount", "2");
    expect(within(grid).getAllByRole("row")).toHaveLength(2);
    expect(timeHeader).toHaveAttribute("aria-sort", "descending");
    expect(header.style.height).toBe(
      `${getLogListMetrics(MIN_LOG_LIST_FONT_SIZE).headerLineHeight + 2}px`
    );

    setListFontSize(MAX_LOG_LIST_FONT_SIZE);
    expect(header.style.height).toBe(
      `${getLogListMetrics(MAX_LOG_LIST_FONT_SIZE).headerLineHeight + 2}px`
    );

    act(() => {
      useEvtxStore.setState({ sortDirection: "asc" });
    });
    expect(timeHeader).toHaveAttribute("aria-sort", "ascending");
    timeline.unmount();
  });
  it("announces the active Provider sort and keeps row navigation after column changes", () => {
    seedEventLog();
    useEvtxStore.setState({
      records: [
        { ...RECORD, provider: "Zulu" },
        { ...RECORD, id: 2, eventRecordId: 2, provider: "Alpha" },
      ],
      groupBy: [],
      sortField: "provider",
      sortDirection: "asc",
    });
    const timeline = render(<EvtxTimeline />);
    const grid = timeline.getByRole("grid");
    act(() => {
      useEvtxStore.setState({
        columnConfig: { order: ["provider", "eventId", "message"], widths: { provider: 210 } },
      });
    });

    expect(within(grid).queryByRole("columnheader", { name: "Event Time" })).toBeNull();
    const provider = within(grid).getByRole("columnheader", { name: "Provider" });
    expect(provider).toHaveAttribute("aria-colindex", "1");
    expect(provider.style.width).toBe("210px");
    const [first, second] = recordGridRows(timeline.container);
    expect(first).toHaveTextContent("Alpha");
    act(() => first.focus());
    fireEvent.keyDown(first, { key: "ArrowDown" });
    expect(second).toHaveFocus();
    expect(provider).toHaveAttribute("aria-sort", "ascending");
    expect(grid.querySelectorAll("[aria-sort]")).toHaveLength(1);
  });
  it("describes the active Provider sort while its column is hidden", () => {
    seedEventLog();
    useEvtxStore.setState({
      records: [
        { ...RECORD, provider: "Zulu", message: "First captured" },
        { ...RECORD, id: 2, eventRecordId: 2, provider: "Alpha", message: "Second captured" },
      ],
      groupBy: [],
      sortField: "provider",
      sortDirection: "asc",
    });
    const timeline = render(<EvtxTimeline />);
    const name = "Event log timeline - 2 records";
    const grid = timeline.getByRole("grid", { name });
    const provider = () => within(grid).queryByRole("columnheader", { name: "Provider" });
    expect(provider()).toHaveAttribute("aria-sort", "ascending");
    expect(grid).not.toHaveAccessibleDescription();

    act(() => useEvtxStore.getState().toggleColumnVisible("provider"));
    const checkHidden = (direction: string, first: string) => {
      expect(grid).toHaveAccessibleName(name);
      expect(provider()).toBeNull();
      expect(grid.querySelector("[aria-sort]")).toBeNull();
      expect(grid.querySelectorAll('[tabindex="0"]')).toHaveLength(1);
      expect(recordGridRows(grid)[0]).toHaveTextContent(first);
      expect.soft(grid).toHaveAccessibleDescription(`Sorted by Provider, ${direction}.`);
    };
    checkHidden("ascending", "Second captured");
    act(() => useEvtxStore.getState().setSortDirection("desc"));
    checkHidden("descending", "First captured");

    act(() => useEvtxStore.getState().toggleColumnVisible("provider"));
    expect(provider()).toHaveAttribute("aria-sort", "descending");
    expect(grid.querySelectorAll("[aria-sort]")).toHaveLength(1);
    expect(grid).not.toHaveAccessibleDescription();
  });

  it("keeps the header over its columns when the grid scrolls sideways", () => {
    seedEventLog();
    useEvtxStore.setState({ groupBy: [] });

    const timeline = render(<EvtxTimeline />);
    const header = timeline.container.querySelector<HTMLElement>("[data-evtx-table-header]")!;
    const scroller = timeline.getByRole("rowgroup");
    expect(header.style.getPropertyValue("--evtx-header-offset")).toBe("");

    scroller.scrollLeft = 120;
    fireEvent.scroll(scroller);
    expect(header.style.getPropertyValue("--evtx-header-offset")).toBe("-120px");

    scroller.scrollLeft = 0;
    fireEvent.scroll(scroller);
    expect(header.style.getPropertyValue("--evtx-header-offset")).toBe("0px");
    timeline.unmount();
  });
  it("keeps a 100,000-record view addressable with a bounded DOM window", () => {
    seedEventLog();
    const records = Array.from({ length: 100_000 }, (_, index) => ({
      ...RECORD,
      id: index + 1,
      eventRecordId: index + 1,
      timestampEpoch: index + 1,
      message: `Event ${index + 1}`,
    }));
    useEvtxStore.setState({
      records,
      channels: [
        {
          name: "Application",
          eventCount: records.length,
          sourceType: { file: { path: "sample.evtx" } },
        },
      ],
      groupBy: [],
      sortField: "time",
      sortDirection: "asc",
      selectedRecordId: 1,
    });
    virtualizerState.visibleCount = 20;

    const timeline = render(<EvtxTimeline nowEpoch={100_001} />);
    const grid = timeline.getByRole("grid", {
      name: "Event log timeline - 100000 records",
    });
    const rows = recordGridRows(timeline.container);

    expect(grid).toHaveAttribute("aria-rowcount", "100001");
    expect(rows).toHaveLength(20);
    expect(virtualizerState.items).toHaveLength(20);
    expect(rows[0]).toHaveAttribute("data-index", "0");
    expect(rows[0]).toHaveAttribute("aria-rowindex", "2");

    fireEvent.keyDown(rows[0], { key: "End" });

    expect(virtualizerState.scrollToIndex).toHaveBeenLastCalledWith(99_999, {
      align: "auto",
    });
    expect(useEvtxStore.getState().selectedRecordId).toBe(100_000);
  });
  it("keeps the virtualizer cache when a clock tick leaves row identities unchanged", () => {
    seedEventLog();
    const timeline = render(<EvtxTimeline nowEpoch={1_000_000} />);
    const initialCacheResetCalls = virtualizerState.cacheResetCalls;

    timeline.rerender(<EvtxTimeline nowEpoch={1_030_000} />);

    expect(virtualizerState.cacheResetCalls).toBe(initialCacheResetCalls);
  });
  it("remeasures a record after a group header shifts its row index", () => {
    seedEventLog();
    setListFontSize(MIN_LOG_LIST_FONT_SIZE);

    const timeline = render(<EvtxTimeline />);
    const recordRow = recordGridRows(timeline.container)[0];
    act(() => {
      useEvtxStore.setState({ groupBy: ["level"] });
    });
    expect(recordGridRows(timeline.container)[0]).toBe(recordRow);
    expect(recordRow.getAttribute("role")).toBe("row");

    setListFontSize(MAX_LOG_LIST_FONT_SIZE);
    const largeList = getLogListMetrics(MAX_LOG_LIST_FONT_SIZE);
    expect(virtualizerState.resizedSizes.get(1)).toBe(
      largeList.rowHeight
    );
    expect(virtualizerState.resizedSizes.get(0)).toBe(largeList.rowHeight);
    timeline.unmount();
  });
  it("clears a measured row cache when that row becomes offscreen", () => {
    seedEventLog();
    useEvtxStore.setState({
      records: [RECORD, { ...RECORD, id: 2, eventRecordId: 2 }],
      groupBy: [],
    });
    virtualizerState.visibleCount = 2;
    setListFontSize(MIN_LOG_LIST_FONT_SIZE);

    const timeline = render(<EvtxTimeline />);
    expect(within(timeline.getByRole("rowgroup")).getAllByRole("row")).toHaveLength(2);
    expect(virtualizerState.measuredSizes.has(1)).toBe(true);
    const initialCacheResetCalls = virtualizerState.cacheResetCalls;

    virtualizerState.visibleCount = 1;
    setListFontSize(MAX_LOG_LIST_FONT_SIZE);
    const largeList = getLogListMetrics(MAX_LOG_LIST_FONT_SIZE);

    expect(virtualizerState.cacheResetCalls).toBeGreaterThan(initialCacheResetCalls);
    expect(virtualizerState.measuredSizes.has(1)).toBe(false);
    expect(virtualizerState.resizedSizes.has(1)).toBe(false);
    expect(virtualizerState.items).toHaveLength(1);
    expect(virtualizerState.totalSize).toBe(
      largeList.rowHeight * 2
    );
    timeline.unmount();
  });
  it("uses the connected DOM height for an empty hidden-level row", () => {
    seedEventLog();
    useEvtxStore.setState((state) => ({
      records: [{ ...RECORD, message: "" }],
      columnConfig: {
        ...state.columnConfig,
        order: state.columnConfig.order.filter((id) => id !== "level"),
      },
      groupBy: [],
    }));
    setListFontSize(MIN_LOG_LIST_FONT_SIZE);

    const timeline = render(<EvtxTimeline />);
    const row = within(timeline.getByRole("rowgroup")).getByRole("row");
    Object.defineProperty(row, "getBoundingClientRect", {
      configurable: true,
      value: () => ({ height: 5 }),
    });

    setListFontSize(MAX_LOG_LIST_FONT_SIZE);

    expect(virtualizerState.resizedSizes.get(0)).toBe(5);
    expect(virtualizerState.totalSize).toBe(5);
  });
  it("sizes a record row from the metrics whether or not the level column is shown", () => {
    seedEventLog();
    useEvtxStore.setState((state) => ({
      columnConfig: {
        ...state.columnConfig,
        order: state.columnConfig.order.filter((id) => id !== "level"),
      },
      groupBy: ["level"],
    }));
    setListFontSize(MIN_LOG_LIST_FONT_SIZE);

    const timeline = render(<EvtxTimeline />);
    expect(recordGridRows(timeline.container)).toHaveLength(1);
    expect(virtualizerState.initialItems[1].size).toBe(
      getLogListMetrics(MIN_LOG_LIST_FONT_SIZE).rowHeight
    );

    setListFontSize(MAX_LOG_LIST_FONT_SIZE);
    const largeList = getLogListMetrics(MAX_LOG_LIST_FONT_SIZE);

    expect(virtualizerState.resizedSizes.get(0)).toBe(largeList.rowHeight);
    expect(virtualizerState.resizedSizes.get(1)).toBe(
      largeList.rowHeight
    );
    expect(virtualizerState.totalSize).toBe(
      largeList.rowHeight * 2
    );
  });
});

function fixtureRecord(secondsFromNoon = 0): EvtxRecord {
  const timestampEpoch = Date.UTC(2026, 0, 15, 12, 0, secondsFromNoon);
  return {
    id: 0,
    eventRecordId: 42,
    timestamp: new Date(timestampEpoch).toISOString(),
    timestampEpoch,
    provider: "Application Error",
    channel: "Application",
    eventId: 1000,
    level: "Error",
    computer: "PC01",
    message: "Faulting application name: setup.exe",
    eventData: [{ name: "AppName", value: "setup.exe" }],
    rawXml: "<Event><System><EventID>1000</EventID></System></Event>",
    sourceLabel: "Application.evtx",
  };
}

function seedFixtureEvents() {
  useEvtxStore.setState({
    records: [fixtureRecord()],
    channels: [
      { name: "Application", eventCount: 1, sourceType: "live" },
      { name: "System", eventCount: 0, sourceType: "live" },
      {
        name: "Microsoft-Windows-AAD/Operational",
        eventCount: 0,
        sourceType: "live",
      },
    ],
    sourceMode: "live",
    // A live source whose first load has completed (the store records this as a load ends).
    completedSourceKey: sourceKeyOf({ sourceMode: "live", remoteMachine: null, sourcePaths: [] }),
    isLoading: false,
    loadError: null,
    coverageGaps: [],
    selectedChannels: new Set([
      "Application",
      "System",
      "Microsoft-Windows-AAD/Operational",
    ]),
    loadedChannels: new Set(["Application"]),
    filterLevels: new Set(EVTX_LEVELS),
    filterEventIds: "",
    filterSearch: "",
    timeWindow: "all",
    timeZoneMode: "local",
    columnConfig: defaultColumnConfig(),
    groupBy: [],
    collapsedGroups: new Set(),
    sortField: "time",
    sortDirection: "asc",
    selectedRecordId: null,
  });
}

const exportStatus = () => requireSelector("[data-evtx-export-status]");

describe("EventLogWorkspace fixtures", () => {
  beforeEach(() => {
    invoke.mockReset();
    configureInvoke();
    useEvtxStore.getState().reset();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    resetVirtualizerState();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    useEvtxStore.getState().reset();
  });

  it("announces a failed remote enumeration once while the source picker is visible", async () => {
    const machine = "lab-host";
    const reason = "remote source access denied";
    const line = `${machine}: ${reason}`;
    invoke.mockImplementation(async (command: string) => {
      if (command === "evtx_enumerate_remote_channels") throw { kind: "accessDenied", reason };
      return undefined;
    });
    render(<EventLogWorkspace />);
    const announcer = requireSelector("[data-coverage-announcer]");
    await act(async () => { await useEvtxStore.getState().enumerateRemoteChannels(machine); });

    expect(useEvtxStore.getState().sourceMode).toBeNull();
    expect(screen.getByRole("button", { name: "Open .evtx files..." })).toBeVisible();
    expect(screen.getByText(line, { selector: "li" })).toBeVisible();
    const announcements = Array.from(document.querySelectorAll('[aria-live="polite"], [role="status"]'))
      .filter((region) => region.textContent?.includes(line));
    expect(announcements).toHaveLength(1);
    expect(announcements[0]).toBe(announcer);
    expect(announcer.textContent).toBe(line);
  });

  it.each([false, true])("keeps archive inventory separate from unread coverage (refused=%s)", async (refused) => {
    const sha256 = "a".repeat(64);
    const source = "bundle.zip::logs/link.bin";
    const reason = `unsupported binary member retained as inventory (sha256:${sha256})`;
    const gap = { source, kind: "unsupported", reason };
    const archiveMembers = [
      { path: "bundle.zip::logs", kind: "directory", outcome: "inventoryOnly" },
      { path: "bundle.zip::logs/app.reg", kind: "registry", outcome: "inventoryOnly", sha256 },
      { path: "bundle.zip::logs/app.bin", kind: "binary", outcome: "inventoryOnly", sha256 },
      ...(refused ? [{ path: source, kind: "binary", outcome: "unsupported" }] : []),
    ];
    invoke.mockResolvedValueOnce({
      records: [], channels: [], totalRecords: 0, parseErrors: refused ? 1 : 0,
      archiveMembers,
      coverageGaps: refused ? [gap] : [],
      errorMessages: refused ? [`${source}: ${reason}`] : [],
    });
    await useEvtxStore.getState().parseFiles(["bundle.zip"]);
    expect(useEvtxStore.getState().coverageDetails).toEqual(refused ? [gap] : []);
    expect(useEvtxStore.getState().archiveMembers).toEqual(archiveMembers);
    render(<EventLogWorkspace />);
    const title = `Archive member provenance (${archiveMembers.length})`;
    const member = "bundle.zip::logs: directory inventory only";
    const rail = requireSelector('[data-evtx-region="rail"]');
    expect(rail).toBeVisible();
    expect(within(rail).getByText(title)).toBeInTheDocument();
    expect(within(rail).getByText(member)).toBeInTheDocument();
    expect(document.querySelector("[data-coverage-banner] [data-archive-provenance]")).toBeNull();
    if (refused) {
      const banner = within(requireSelector("[data-coverage-banner]"));
      expect(banner.getByText("1 gap in this view")).toBeVisible();
      expect(banner.getByText(`${source}: ${reason}`)).toBeVisible();
      expect(requireSelector("[data-coverage-announcer]")).toHaveTextContent(`${source}: ${reason}`);
    } else {
      expect(document.querySelector("[data-coverage-banner]")).toBeNull();
    }

    act(() => useEvtxLayoutStore.getState().setPanel("insights", false));
    expect(rail).not.toBeVisible();
    const grid = within(requireSelector("[data-coverage-banner]"));
    expect(grid.getByText(title)).toBeInTheDocument();
    expect(grid.getByText(member)).toBeInTheDocument();
    if (refused) {
      expect(grid.getByText("1 gap in this view")).toBeVisible();
      expect(grid.getByText(`${source}: ${reason}`)).toBeVisible();
    } else {
      expect(grid.getByText("3 archive members in this view")).toBeVisible();
      expect(grid.queryByText(/\bgaps? in this view/)).not.toBeInTheDocument();
    }
  });

  it("keeps archived text out of chart channel counts and pane color positions", async () => {
    const log = "a.zip::agent.log";
    const names = [log, "Zeta"];
    useEvtxStore.setState({
      sourceMode: "files", timeWindow: "all",
      channels: names.map((name) => ({ name, eventCount: 1, sourceType: { file: { path: name } } })),
      loadedChannels: new Set(names), selectedChannels: new Set(names),
      records: [
        { ...RECORD, channel: "Zeta", sourceLabel: "Zeta" },
        { ...RECORD, id: 2, channel: log, sourceLabel: log, originKind: "log" },
      ],
    });
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: "Charts" }));
    try {
      const charts = await screen.findByTestId("evtx-charts-view", {}, { timeout: 10_000 });
      expect(charts).toHaveTextContent("1 channel · 1 text log");
      expect(charts.querySelectorAll('[data-bar="channel"]')).toHaveLength(1);
      const swatch = requireSelector('[data-channel-row="Zeta"] label input + span');
      const bar = requireSelector('[data-bar="channel"]');
      expect(getComputedStyle(bar).backgroundColor).toBe(getComputedStyle(swatch).backgroundColor);
    } finally {
      fireEvent.click(screen.getByRole("tab", { name: "Table" }));
    }
  });

  it("shows the Windows Logs / Applications tree with select controls", () => {
    seedFixtureEvents();
    render(<EventLogWorkspace />);

    expect(screen.getByText("Windows Logs")).toBeInTheDocument();
    expect(screen.getByText("Applications and Services Logs")).toBeInTheDocument();
    expect(screen.getByPlaceholderText("Filter channels...")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Select all" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Deselect all" })).toBeInTheDocument();
    expect(screen.getAllByText("Application").length).toBeGreaterThan(0);
  });

  it("keeps a counted Security lane after a retained partial read and a failed retry", async () => {
    seedFixtureEvents();
    useEvtxStore.setState({
      records: [],
      channels: [{ name: "Security", eventCount: 1, sourceType: "live" }],
      selectedChannels: new Set(["Security"]),
      loadedChannels: new Set<string>(),
    });
    const record = {
      ...fixtureRecord(),
      channel: "Security",
      provider: "Microsoft-Windows-Security-Auditing",
      eventId: 4624,
      level: "Information",
      message: "Successful logon",
      eventData: [],
      rawXml: "",
      sourceLabel: "Live",
    };
    const latestFailure = {
      source: "Security",
      kind: "accessDenied",
      reason: "Access is denied.",
      unreadChannel: "Security",
    };
    let attempt = 0;
    invoke.mockImplementation(async (command: string, args: { requestId: string; channels: string[] }) => {
      if (command === "load_markers") return null;
      if (command !== "evtx_query_channels") return undefined;
      expect(args.channels).toEqual(["Security"]);
      const { requestId } = args;
      const channel = "Security";
      const firstRead = ++attempt === 1;
      const count = firstRead ? 1 : 0;
      if (firstRead) {
        listeners.get("evtx-record-batch")?.({
          payload: { requestId, channel, sequence: 0, records: [record] },
        });
      }
      listeners.get("evtx-record-stream-complete")?.({
        payload: { requestId, channel, sequenceCount: count, totalRecords: count },
      });
      return {
        records: [],
        channels: [{ name: channel, eventCount: count, sourceType: "live" }],
        totalRecords: count,
        parseErrors: firstRead ? 0 : 1,
        errorMessages: [],
        coverageGaps: firstRead
          ? [{ source: channel, kind: "cancelled", reason: "operator stopped the load" }]
          : [latestFailure],
      };
    });

    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("button", { name: "Load 1" }));
    const retry = await screen.findByRole("button", { name: "Load 1" });
    expect(useEvtxStore.getState().records).toEqual([expect.objectContaining(record)]);
    expect(useEvtxStore.getState().loadedChannels.has("Security")).toBe(false);
    const [retained] = useEvtxStore.getState().records;

    fireEvent.click(retry);
    await screen.findByText("Security: Access is denied.");
    expect(attempt).toBe(2);
    expect(useEvtxStore.getState().records).toHaveLength(1);
    expect(useEvtxStore.getState().records[0]).toBe(retained);
    expect(useEvtxStore.getState().coverageDetails).toContainEqual(latestFailure);

    fireEvent.click(screen.getByRole("tab", { name: "Timeline" }));
    const figure = await screen.findByRole("figure", { name: /^Events by provider / });
    fireEvent.click(within(figure).getByRole("combobox", { name: "Lanes" }));
    fireEvent.click(screen.getByRole("option", { name: "Channel" }));
    const lanes = within(within(figure).getByRole("list", { name: "Lanes" })).getAllByRole("listitem");
    expect(lanes).toHaveLength(1);
    expect(lanes[0]).toHaveTextContent("Security");
    expect(lanes[0]).toHaveTextContent("1 event");
    expect(within(figure).queryByRole("list", { name: "Unread channels" })).not.toBeInTheDocument();
    const retryNote = `The latest read of Security failed. Previously read events are still available. ${latestFailure.reason}`;
    const readFailures = () => within(figure).getByRole("list", { name: "Channel read failures" });
    const scroller = figure.querySelector("[data-evtx-swimlane-scroller]");
    expect(scroller).toContainElement(readFailures());
    expect(readFailures()).toHaveTextContent(retryNote);

    act(() => useEvtxStore.getState().setFilterSearch("no-matching-security-record"));
    await waitFor(() => expect(within(figure).queryByRole("list", { name: "Lanes" })).not.toBeInTheDocument());
    expect(within(figure).queryByRole("list", { name: "Unread channels" })).not.toBeInTheDocument();
    expect(scroller).toContainElement(readFailures());
    expect(readFailures()).toBeVisible();
    expect(readFailures()).toHaveTextContent(retryNote);
  });

  it("keeps a later source load error visible while prior events remain loaded", () => {
    seedFixtureEvents();
    render(<EventLogWorkspace />);
    expect(recordGridRows(document.body)).toHaveLength(1);

    const message =
      "No .evtx files were found. Source diagnostics: C:/protected/Security.evtx: Access is denied";
    act(() => {
      useEvtxStore.getState().setLoadError(message);
    });

    expect(screen.getByText(message)).toHaveAttribute("role", "alert");
    expect(recordGridRows(document.body)).toHaveLength(1);
  });

  it("announces a denied Clear once across a queued criteria refresh", async () => {
    const channel = { name: "Application", eventCount: 0, sourceType: "live" } as const;
    const message = "Application clear denied";
    const clear = deferred<void>();
    const refresh = deferred<EvtxParseResult>();
    useEvtxStore.setState({
      sourceMode: "live",
      channels: [channel],
      selectedChannels: new Set([channel.name]),
      loadedChannels: new Set([channel.name]),
    });
    invoke.mockImplementation(async (command: string) => {
      if (command === "evtx_clear_channel") {
        await clear.promise;
        return { channel: channel.name, result: { status: "denied", detail: message } };
      }
      if (command === "evtx_query_channels") return refresh.promise;
      return undefined;
    });
    const clearAlerts = () => screen.queryAllByRole("alert").filter((node) => node.textContent?.includes(message));
    // Hold the queued refresh until the pane has rendered the denial.
    const opening = useEvtxStore.getState().beginSourceOpen();
    render(<EventLogWorkspace />);
    const select = screen.getByRole("combobox", { name: "Channel to clear" });
    fireEvent.change(select, { target: { value: channel.name } });
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    fireEvent.click(await screen.findByRole("button", { name: "Clear channel" }));
    await act(async () => {
      useEvtxStore.getState().setFilterEventIds("1000");
      clear.resolve(undefined);
    });
    await waitFor(() => expect(select).toBeEnabled());
    expect(select).toBeVisible();
    expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
    const beforeRefresh = clearAlerts().length;
    await act(async () => { opening.finish(); });
    expect(await screen.findByText("Loading event logs...")).toBeVisible();
    expect(select).not.toBeInTheDocument();
    const duringRefresh = clearAlerts().length;
    const query = invoke.mock.calls.find(([name]) => name === "evtx_query_channels");
    const complete = listeners.get("evtx-record-stream-complete");
    if (!query || !complete) throw new Error("Missing live query or stream listener");
    await act(async () => {
      complete({ payload: { requestId: query[1].requestId, channel: channel.name, sequenceCount: 0, totalRecords: 0 } });
      refresh.resolve({ records: [], channels: [channel], totalRecords: 0, parseErrors: 0, errorMessages: [] });
    });
    expect(await screen.findByRole("combobox", { name: "Channel to clear" })).toBeVisible();
    expect([beforeRefresh, duringRefresh, clearAlerts().length]).toEqual([1, 1, 1]);
  });

  it.each(["denied", "rejected"])("shows a %s Clear alongside a failed remote refetch until the source changes", async (kind) => {
    const refresh = deferred<never>();
    const channel = "Application";
    const machine = "lab-host";
    const clearMessage = kind === "denied" ? "Application clear denied" : "Command 'evtx_clear_channel' failed.";
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: machine,
      channels: [{ name: channel, eventCount: 1, sourceType: { remote: { machine } } }],
      selectedChannels: new Set([channel]),
      loadedChannels: new Set([channel]),
    });
    invoke.mockImplementation(async (command: string) => {
      if (command === "evtx_clear_channel") {
        if (kind === "rejected") throw new Error("RPC unavailable");
        return { channel, result: { status: "denied", detail: clearMessage } };
      }
      if (command === "evtx_query_remote_channels") return refresh.promise;
      if (command === "evtx_enumerate_remote_channels") return [];
      return undefined;
    });
    const clear = useEvtxStore.getState().clearChannel(channel, true);
    useEvtxStore.getState().setFilterEventIds("1000");
    if (kind === "rejected") await expect(clear).rejects.toThrow(clearMessage);
    else await expect(clear).resolves.toMatchObject({ status: "denied" });
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_query_remote_channels", expect.objectContaining({ machine, channels: [channel] }),
    ));
    render(<EventLogWorkspace />);
    expect(screen.getByRole("alert")).toHaveTextContent(clearMessage);

    await act(async () => { refresh.reject(new Error("access denied")); });
    expect(await screen.findByRole("button", { name: "Open .evtx files..." })).toBeVisible();
    expect(useEvtxStore.getState().deferredClearError).toEqual({ channel, message: clearMessage });
    const alerts = screen.getAllByRole("alert").map((node) => node.textContent).join("\n");
    expect(alerts).toContain("lab-host/Application: access denied");
    expect(alerts).toContain(`${channel}: ${clearMessage}`);
    expect(alerts.split(clearMessage)).toHaveLength(2);

    await act(async () => { await useEvtxStore.getState().enumerateRemoteChannels("new-host"); });
    expect(useEvtxStore.getState().deferredClearError).toBeNull();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("keeps the empty live refetch stoppable after a source fails to open", async () => {
    const channel = { name: "Application", eventCount: 0, sourceType: "live" } as const;
    const query = deferred<EvtxParseResult>();
    const message = "expansion unavailable";
    invoke.mockImplementation(async (command: string) => {
      if (command === "evtx_query_channels") return query.promise;
      if (command === "evtx_expand_sources") return Promise.reject(message);
      return undefined;
    });
    useEvtxStore.setState({
      channels: [channel],
      loadedChannels: new Set([channel.name]),
      sourceMode: "live",
    });
    const refetch = useEvtxStore.getState().refreshLoadedChannels();
    const queryCall = invoke.mock.calls.find(([command]) => command === "evtx_query_channels");
    if (!queryCall) throw new Error("Missing live refetch");
    const { requestId } = queryCall[1];
    render(<EventLogWorkspace />);
    expect(screen.getByText("Loading event logs...")).toBeVisible();

    await act(async () => {
      await expect(openEventLogSource({ kind: "folder", path: "/logs/unavailable" }))
        .rejects.toThrow(message);
    });

    expect(screen.getByText("Loading event logs...")).toBeVisible();
    const alert = screen.getByText(message, { selector: '[role="alert"]' });
    expect(alert).toHaveTextContent(message);
    expect(alert).toBeVisible();
    const stop = screen.getByRole("button", { name: "Stop load" });
    expect(stop).toBeVisible();
    await act(async () => {
      fireEvent.click(stop);
    });
    expect(invoke).toHaveBeenCalledWith("evtx_cancel_channel_query", { requestId });
    expect(useEvtxStore.getState().isLoading).toBe(true);

    const complete = listeners.get("evtx-record-stream-complete");
    if (!complete) throw new Error("Missing live query completion listener");
    await act(async () => {
      complete({
        payload: { channel: channel.name, requestId, sequenceCount: 0, totalRecords: 0 },
      });
      query.resolve({
        records: [],
        channels: [channel],
        totalRecords: 0,
        parseErrors: 0,
        errorMessages: [],
      });
      await refetch;
    });

    expect(useEvtxStore.getState().isLoading).toBe(false);
    expect(screen.queryByRole("button", { name: "Stop load" })).not.toBeInTheDocument();
    expect(screen.getByText(message, { selector: '[role="alert"]' })).toBeVisible();
  });

  describe("the transient time range and its Escape key", () => {
    // The Time chip names the year of a range that is not in the current one, so the clock is pinned
    // for the labels below. Only Date is faked: timers stay real.
    beforeEach(() => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(Date.parse("2026-10-16T12:00:00.000Z"));
    });
    afterEach(() => {
      vi.useRealTimers();
    });

    const SEP = "\u2013";
    const RANGE = {
      startMs: Date.parse("2026-01-15T11:00:00.000Z"),
      endMs: Date.parse("2026-01-15T13:00:00.000Z"),
    };
    const pressEscape = (target: Element | Window = document.body) =>
      fireEvent.keyDown(target, { key: "Escape" });
    /** Seeds the fixture, renders the workspace, then sets the range through the store. */
    const renderWithRange = () => {
      seedFixtureEvents();
      useEvtxStore.setState({ timeZoneMode: "utc" });
      const view = render(<EventLogWorkspace />);
      act(() => {
        expect(useEvtxStore.getState().setTimeRange(RANGE)).toBe(true);
      });
      return view;
    };
    const chipText = () =>
      document.querySelector("[data-evtx-chip='timeRange'] span")?.textContent ?? null;

    it("shows the Time chip for the range, in the selected zone", () => {
      renderWithRange();
      expect(chipText()).toBe(`Time: brushed 11:00${SEP}13:00`);
    });

    it("clears the range on Escape, and says it handled the key", () => {
      renderWithRange();
      expect(pressEscape()).toBe(false);
      expect(useEvtxStore.getState().timeRange).toBeNull();
      expect(chipText()).toBeNull();
    });

    it("leaves the key alone when there is no range", () => {
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      expect(pressEscape()).toBe(true);
    });

    it("does not clear the record scope", () => {
      renderWithRange();
      const [first] = useEvtxStore.getState().records;
      act(() => {
        useEvtxStore.getState().setRecordScope({
          kind: "finding",
          title: "A finding",
          records: new Set([first]),
          counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
        });
      });
      pressEscape();
      expect(useEvtxStore.getState().timeRange).toBeNull();
      expect(useEvtxStore.getState().recordScope).not.toBeNull();
      pressEscape();
      expect(useEvtxStore.getState().recordScope).not.toBeNull();
    });

    it("leaves the range alone while a control is being typed into", () => {
      renderWithRange();
      const search = screen.getByRole("textbox", { name: "Search events" });
      search.focus();
      expect(pressEscape(search)).toBe(true);
      expect(useEvtxStore.getState().timeRange).toEqual(RANGE);
    });

    it.each(["combobox", "textbox", "searchbox", "spinbutton"])(
      "leaves the range alone while focus is in an element with the %s role",
      (role) => {
        renderWithRange();
        const control = document.createElement("div");
        control.setAttribute("role", role);
        control.tabIndex = 0;
        document.body.appendChild(control);
        try {
          control.focus();
          expect(control).toHaveFocus();
          expect(pressEscape(control)).toBe(true);
          expect(useEvtxStore.getState().timeRange).toEqual(RANGE);
        } finally {
          control.remove();
        }
      },
    );

    it("leaves the range alone while focus is in a contenteditable element", () => {
      renderWithRange();
      const editor = document.createElement("div");
      editor.setAttribute("contenteditable", "true");
      // jsdom does not compute isContentEditable from the attribute, so state the property it reads.
      Object.defineProperty(editor, "isContentEditable", { value: true });
      document.body.appendChild(editor);
      try {
        expect(pressEscape(editor)).toBe(true);
        expect(useEvtxStore.getState().timeRange).toEqual(RANGE);
      } finally {
        editor.remove();
      }
    });

    it("clears the range when focus is in a button or a link, which are not for typing", () => {
      renderWithRange();
      const button = document.createElement("button");
      document.body.appendChild(button);
      try {
        button.focus();
        pressEscape(button);
      } finally {
        button.remove();
      }
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    it("leaves the range alone while a native dialog is open", () => {
      renderWithRange();
      const dialog = document.createElement("dialog");
      dialog.setAttribute("open", "");
      document.body.appendChild(dialog);
      try {
        expect(pressEscape()).toBe(true);
        expect(useEvtxStore.getState().timeRange).toEqual(RANGE);
      } finally {
        dialog.remove();
      }
      // The same dialog closed (no open attribute) no longer holds the key.
      const closed = document.createElement("dialog");
      document.body.appendChild(closed);
      try {
        pressEscape();
      } finally {
        closed.remove();
      }
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    it("leaves the range alone while a modal dialog is open", () => {
      renderWithRange();
      const dialog = document.createElement("div");
      dialog.setAttribute("role", "dialog");
      dialog.setAttribute("aria-modal", "true");
      document.body.appendChild(dialog);
      try {
        expect(pressEscape()).toBe(true);
        expect(useEvtxStore.getState().timeRange).toEqual(RANGE);
      } finally {
        dialog.remove();
      }
      pressEscape();
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    describe("focus when Escape clears the range under a focused control", () => {
      const search = () => screen.getByRole("textbox", { name: "Search events" });
      const removeTime = () => screen.getByRole("button", { name: `Remove Time: brushed 11:00${SEP}13:00` });
      const scopeIt = () => {
        const [first] = useEvtxStore.getState().records;
        act(() => {
          useEvtxStore.getState().setRecordScope({
            kind: "finding",
            title: "A finding",
            records: new Set([first]),
            counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
          });
        });
      };

      it("moves to the search box when Escape on the Time chip's remove button removes the whole row", () => {
        renderWithRange();
        removeTime().focus();
        expect(removeTime()).toHaveFocus();
        fireEvent.keyDown(removeTime(), { key: "Escape" });
        expect(useEvtxStore.getState().timeRange).toBeNull();
        expect(screen.queryByRole("list", { name: "Active filters" })).toBeNull();
        expect(search()).toHaveFocus();
      });

      it("moves to the next chip's remove button when another chip is left", () => {
        renderWithRange();
        scopeIt();
        removeTime().focus();
        fireEvent.keyDown(removeTime(), { key: "Escape" });
        expect(screen.getByRole("button", { name: "Remove Finding: A finding" })).toHaveFocus();
      });

      it("moves to the search box when Escape on Clear all removes the last clearable chip", () => {
        renderWithRange();
        const clearAll = screen.getByRole("button", { name: "Clear all" });
        clearAll.focus();
        fireEvent.keyDown(clearAll, { key: "Escape" });
        expect(useEvtxStore.getState().timeRange).toBeNull();
        expect(screen.queryByRole("button", { name: "Clear all" })).toBeNull();
        expect(search()).toHaveFocus();
      });

      it("moves to the search box when a cleared channel prunes the focused Finding chip's scope to nothing", async () => {
        renderWithRange();
        act(() => {
          useEvtxStore.getState().setTimeRange(null);
        });
        scopeIt();
        invoke.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
          if (command === "evtx_clear_channel") return { channel: args?.channel, result: { status: "cleared" } };
          if (command === "load_markers") return null;
          return undefined;
        });
        const removeScope = screen.getByRole("button", { name: "Remove Finding: A finding" });
        removeScope.focus();
        expect(removeScope).toHaveFocus();

        await act(async () => {
          await useEvtxStore.getState().clearChannel("Application", true);
        });

        expect(useEvtxStore.getState().recordScope).toBeNull();
        expect(search()).toHaveFocus();
      });
    });

    it("steps aside for an Escape that something else has already used", () => {
      renderWithRange();
      const used = (event: Event) => event.preventDefault();
      document.addEventListener("keydown", used);
      try {
        pressEscape();
        expect(useEvtxStore.getState().timeRange).toEqual(RANGE);
      } finally {
        document.removeEventListener("keydown", used);
      }
      pressEscape();
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    it("lets the More filters popover have the first Escape, and clears the range with the next", async () => {
      renderWithRange();
      fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
      const dialog = await screen.findByRole("dialog", { name: "More filters" });

      // The popover handles the key and prevents its default, so the workspace steps aside.
      fireEvent.keyDown(dialog, { key: "Escape" });
      await waitFor(() => expect(screen.queryByRole("dialog", { name: "More filters" })).toBeNull());
      expect(useEvtxStore.getState().timeRange).toEqual(RANGE);

      pressEscape();
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    it("stops listening when the workspace unmounts", () => {
      const view = renderWithRange();
      view.unmount();
      expect(pressEscape()).toBe(true);
      expect(useEvtxStore.getState().timeRange).toEqual(RANGE);
    });

    it("counts untimed events and archived text as hidden rows in the Time chip", () => {
      seedFixtureEvents();
      const timed = fixtureRecord();
      const untimed = { ...timed, id: 1, eventRecordId: 43, timestamp: "", timestampEpoch: null, message: "no clock" };
      const recovered = { ...untimed, id: 3, eventRecordId: 45, timestamp: "2026-01-15T14:30:00.000+02:00", message: "recovered at 12:30 UTC" };
      const log = "bundle.zip::agent.log";
      const names = [timed.channel, log];
      useEvtxStore.setState({
        sourceMode: "files",
        timeZoneMode: "utc",
        channels: names.map(name => ({ name, eventCount: name === log ? 1 : 3, sourceType: { file: { path: name } } })),
        loadedChannels: new Set(names), selectedChannels: new Set(names),
        records: [timed, untimed, { ...untimed, id: 2, eventRecordId: 44, originKind: "log", channel: log, sourceLabel: log,
          timestamp: recovered.timestamp, eventId: 0, rawXml: "", eventData: [], message: "archived text" }, recovered],
      });
      render(<EventLogWorkspace />);
      expect(recordGridRows(document.body)).toHaveLength(4);
      act(() => {
        expect(useEvtxStore.getState().setTimeRange(RANGE)).toBe(true);
      });
      const visible = recordGridRows(document.body);
      expect(visible).toHaveLength(2);
      expect(visible[0]).toHaveTextContent(timed.message);
      expect(visible[1]).toHaveTextContent(recovered.message);
      expect(screen.getByText(`Time: brushed 11:00${SEP}13:00`)).toHaveAttribute(
        "title",
        `Time: brushed 11:00${SEP}13:00 (UTC)\n2 rows without a timestamp are hidden by this range`,
      );
    });
  });

  it("offers CSV, TSV, JSON, and Event XML export of visible events", () => {
    seedFixtureEvents();
    render(<EventLogWorkspace />);

    fireEvent.click(
      screen.getByTitle(
        "Export the events currently shown, using the same filters as the list"
      )
    );

    expect(screen.getByText("CSV")).toBeInTheDocument();
    expect(screen.getByText("TSV")).toBeInTheDocument();
    expect(screen.getByText("JSON")).toBeInTheDocument();
    expect(screen.getByText("Event XML")).toBeInTheDocument();
  });

  it("exports the records selected by the workspace clock snapshot", async () => {
    const nowEpoch = Date.parse("2026-08-18T13:00:00.000Z");
    const boundaryRecord = {
      ...RECORD,
      timestamp: "2026-08-18T12:00:00.001Z",
      timestampEpoch: nowEpoch - 60 * 60 * 1000 + 1,
    };
    seedEventLog();
    useEvtxStore.setState({ records: [boundaryRecord], timeWindow: "1h" });
    vi.spyOn(Date, "now").mockReturnValue(nowEpoch + 2);
    vi.mocked(save).mockResolvedValue("/tmp/events.json");
    invoke.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
      if (command === "evtx_create_export_session") {
        return {
          sessionId: "export-clock-snapshot",
          nextSequence: 0,
          receivedRecords: 0,
          receivedBytes: 0,
          expectedRecords: args?.expectedRecords,
        };
      }
      if (command === "evtx_append_export_chunk") {
        const payload = atob(args?.payloadBase64 as string);
        return {
          sessionId: "export-clock-snapshot",
          nextSequence: (args?.sequence as number) + 1,
          receivedRecords: payload.split("\n").length - 1,
          receivedBytes: payload.length,
          expectedRecords: 1,
        };
      }
      if (command === "evtx_finalize_export_session") {
        return { sessionId: "export-clock-snapshot", records: 1, bytes: 128 };
      }
      if (command === "load_markers") return null;
      return undefined;
    });

    render(<EvtxViewBar nowEpoch={nowEpoch} />);
    await selectExportFormat("JSON");
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_create_export_session",
      expect.objectContaining({ format: "json", destination: "/tmp/events.json", expectedRecords: 1, privacy: "full" }),
    ));

    await waitFor(() =>
      expect(invoke).toHaveBeenCalledWith(
        "evtx_append_export_chunk",
        expect.objectContaining({ sequence: 0, payloadBase64: expect.any(String) }),
      ),
    );
    const append = invoke.mock.calls.find(([command]) => command === "evtx_append_export_chunk");
    const transported = JSON.parse(
      atob((append?.[1] as { payloadBase64: string }).payloadBase64).trimEnd(),
    );
    expect(transported).toEqual(boundaryRecord);
    expect(invoke).not.toHaveBeenCalledWith("evtx_export_records", expect.anything());
  });

  it("streams thousands of only the filtered records in visible sort order", async () => {
    const records = Array.from({ length: 2_505 }, (_, index): EvtxRecord => ({
      ...RECORD,
      id: index + 1,
      eventRecordId: index + 1,
      timestampEpoch: index + 1,
      channel: index % 5 === 0 ? "System" : "Application",
      level: index % 7 === 0 ? "Warning" : "Error",
      message: index % 11 === 0 ? `drop-${index}` : `keep-${index}`,
    }));
    const expected = records
      .filter(
        (record) =>
          record.channel === "Application" &&
          record.level === "Error" &&
          record.message.includes("keep"),
      )
      .sort((left, right) => right.id - left.id);
    seedEventLog();
    useEvtxStore.setState({
      records,
      selectedChannels: new Set(["Application"]),
      filterLevels: new Set(["Error"]),
      filterSearch: "keep",
      sortField: "time",
      sortDirection: "desc",
      timeWindow: "all",
    });
    vi.mocked(save).mockResolvedValue("/tmp/events.json");
    let receivedRecords = 0;
    let receivedBytes = 0;
    invoke.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
      if (command === "evtx_create_export_session") {
        return {
          sessionId: "large-visible-export",
          nextSequence: 0,
          receivedRecords: 0,
          receivedBytes: 0,
          expectedRecords: args?.expectedRecords,
        };
      }
      if (command === "evtx_append_export_chunk") {
        const payload = atob(args?.payloadBase64 as string);
        receivedRecords += payload.split("\n").length - 1;
        receivedBytes += payload.length;
        return {
          sessionId: "large-visible-export",
          nextSequence: (args?.sequence as number) + 1,
          receivedRecords,
          receivedBytes,
          expectedRecords: expected.length,
        };
      }
      if (command === "evtx_finalize_export_session") {
        return {
          sessionId: "large-visible-export",
          records: receivedRecords,
          bytes: 9_999,
        };
      }
      if (command === "load_markers") return null;
      return undefined;
    });

    render(<EvtxViewBar nowEpoch={Date.now()} />);
    await selectExportFormat("JSON", "Full");
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_create_export_session",
      expect.objectContaining({ format: "json", destination: "/tmp/events.json", expectedRecords: expected.length, privacy: "full" }),
    ));

    // The visible status; the same text is also announced through a hidden live region.
    await waitFor(() =>
      expect(exportStatus()).toHaveTextContent(
        `Exported ${expected.length.toLocaleString()} events (9,999 bytes)`,
      ),
    );
    const appendCalls = invoke.mock.calls.filter(
      ([command]) => command === "evtx_append_export_chunk",
    );
    expect(appendCalls.length).toBeGreaterThan(1);
    const binary = appendCalls
      .map(([, args]) => atob((args as { payloadBase64: string }).payloadBase64))
      .join("");
    const transported = new TextDecoder()
      .decode(Uint8Array.from(binary, (character) => character.charCodeAt(0)))
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line) as EvtxRecord);
    expect(transported.map((record) => record.id)).toEqual(
      expected.map((record) => record.id),
    );
    for (const [, args] of appendCalls) {
      const payload = atob((args as { payloadBase64: string }).payloadBase64);
      expect(payload.length).toBeLessThanOrEqual(MAX_EXPORT_CHUNK_BYTES);
      expect(payload.split("\n").length - 1).toBeLessThanOrEqual(
        MAX_EXPORT_CHUNK_RECORDS,
      );
    }
    expect(invoke).not.toHaveBeenCalledWith("evtx_export_records", expect.anything());
  });

  // A saved capture is measured from its own end (owner ruling b), so its window does not follow the
  // clock. A live source is, and the window advances when the records refresh.
  it("advances relative time windows of a live source when the loaded records refresh", async () => {
    vi.useFakeTimers();
    const nowEpoch = Date.parse("2026-08-18T13:00:00.000Z");
    vi.setSystemTime(nowEpoch);
    try {
      seedEventLog();
      useEvtxStore.setState({
        records: [
          {
            ...RECORD,
            timestamp: "2026-08-18T12:00:00.001Z",
            timestampEpoch: nowEpoch - 60 * 60 * 1000 + 1,
          },
        ],
        sourceMode: "live",
        timeWindow: "1h",
      });
      render(<EventLogWorkspace />);
      expect(recordGridRows(document.body).length).toBeGreaterThan(0);

      await act(async () => {
        vi.advanceTimersByTime(30_000);
        await Promise.resolve();
      });
      expect(recordGridRows(document.body).length).toBeGreaterThan(0);

      act(() =>
        useEvtxStore.setState((state) => ({ records: [...state.records] })),
      );
      expect(recordGridRows(document.body)).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not advance the relative window of a saved capture with the clock", async () => {
    vi.useFakeTimers();
    const nowEpoch = Date.parse("2026-08-18T13:00:00.000Z");
    vi.setSystemTime(nowEpoch);
    try {
      seedEventLog();
      useEvtxStore.setState({
        records: [
          {
            ...RECORD,
            timestamp: "2026-08-18T12:00:00.001Z",
            timestampEpoch: nowEpoch - 60 * 60 * 1000 + 1,
          },
        ],
        sourceMode: "files",
        timeWindow: "1h",
      });
      render(<EventLogWorkspace />);
      expect(recordGridRows(document.body).length).toBeGreaterThan(0);

      await act(async () => {
        vi.advanceTimersByTime(3 * 60 * 60 * 1000);
        await Promise.resolve();
      });
      act(() => useEvtxStore.setState((state) => ({ records: [...state.records] })));
      // Three hours later the capture's last hour is still its last hour.
      expect(recordGridRows(document.body).length).toBeGreaterThan(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    "column order",
    "display time zone",
    "event text search",
    "quick filter",
    "selected channels",
    "loading status",
  ] as const)(
    "keeps the relative time snapshot when %s changes",
    async (presentation) => {
      const complete = listeners.get("evtx-record-stream-complete");
      if (!complete) throw new Error("Missing event stream completion listener");
      vi.useFakeTimers();
      const snapshotTime = Date.parse("2026-08-18T13:00:00.000Z");
      const laterTime = snapshotTime + 30_000;
      vi.setSystemTime(snapshotTime);
      try {
        seedFixtureEvents();
        useEvtxStore.setState({
          records: [
            {
              ...RECORD,
              timestamp: "2026-08-18T12:00:00.001Z",
              timestampEpoch: snapshotTime - 60 * 60 * 1000 + 1,
            },
          ],
          timeWindow: "1h",
        });
        render(<EventLogWorkspace />);

        const originalRecords = useEvtxStore.getState().records;
        const snapshotLabel = `Last hour · as of ${new Date(snapshotTime).toLocaleString()}`;
        expect(screen.getByText(snapshotLabel)).toBeVisible();
        expect(recordGridRows(document.body)).toHaveLength(1);

        vi.setSystemTime(laterTime);
        if (presentation === "display time zone" || presentation === "quick filter") {
          fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
        }
        switch (presentation) {
          case "column order":
            act(() => useEvtxStore.getState().moveColumnBy("level", 1));
            expect(useEvtxStore.getState().columnConfig.order.slice(0, 2)).toEqual([
              "timestamp",
              "level",
            ]);
            break;
          case "display time zone":
            fireEvent.click(screen.getByTitle(/Click for UTC/));
            expect(useEvtxStore.getState().timeZoneMode).toBe("utc");
            break;
          case "event text search":
            fireEvent.change(screen.getByRole("textbox", { name: "Search events" }), {
              target: { value: "Example" },
            });
            expect(useEvtxStore.getState().filterSearch).toBe("Example");
            break;
          case "quick filter":
            fireEvent.change(screen.getByRole("textbox", { name: "Quick filter query" }), {
              target: { value: "Example" },
            });
            expect(useEvtxStore.getState().quickFilter.query).toBe("Example");
            break;
          case "selected channels":
            act(() => useEvtxStore.getState().toggleChannel("System"));
            expect(useEvtxStore.getState().selectedChannels.has("System")).toBe(false);
            break;
          case "loading status":
            act(() => useEvtxStore.setState({ isLoading: true }));
            expect(useEvtxStore.getState().isLoading).toBe(true);
            expect(screen.getByText(snapshotLabel)).toBeVisible();
            act(() => useEvtxStore.setState({ isLoading: false }));
            break;
        }

        expect(recordGridRows(document.body)).toHaveLength(1);
        expect(screen.getByText(snapshotLabel)).toBeVisible();

        expect(useEvtxStore.getState().records).toBe(originalRecords);
        const [boundary] = originalRecords;
        invoke.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
          if (command === "load_markers") return null;
          if (command !== "evtx_query_channels") return undefined;
          complete({ payload: { channel: boundary.channel, requestId: args?.requestId, sequenceCount: 0, totalRecords: 1 } });
          return { records: [boundary], channels: [], coverageGaps: [] };
        });
        await act(async () => {
          const refresh = useEvtxStore.getState().refreshLoadedChannels();
          // Run the stream's terminal grace timer against the same clock as Date.now().
          await vi.advanceTimersByTimeAsync(100);
          await refresh;
        });
        expect(invoke).toHaveBeenCalledWith("evtx_query_channels", expect.objectContaining({ channels: [boundary.channel] }));
        const state = useEvtxStore.getState();
        expect(state.loadError).toBeNull();
        expect(state.loadedChannels.has(boundary.channel)).toBe(true);
        expect(state.records.map((row) => row.eventRecordId)).toEqual([boundary.eventRecordId]);
        expect(recordGridRows(document.body)).toHaveLength(0);
        expect(screen.getByText(`Last hour · as of ${new Date(laterTime).toLocaleString()}`)).toBeVisible();

        const windowChangeTime = laterTime + 30_000;
        vi.setSystemTime(windowChangeTime);
        act(() => useEvtxStore.setState({ timeWindow: "24h" }));
        expect(recordGridRows(document.body)).toHaveLength(1);
        expect(screen.getByText(`Last 24 hours · as of ${new Date(windowChangeTime).toLocaleString()}`)).toBeVisible();
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it("gives level filters descriptive state to keyboard and screen-reader users", () => {
    seedFixtureEvents();
    render(<EventLogWorkspace />);

    const errorToggle = screen.getByRole("button", { name: "Toggle Error events" });
    expect(errorToggle).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(errorToggle);
    expect(errorToggle).toHaveAttribute("aria-pressed", "false");
  });

  // A live re-query empties the records (refreshLoadedChannels). The full-screen spinner belongs to
  // a source's first load only: every later refresh keeps the view bar, the filter row, the chip
  // row, the channel pane and the rail mounted, so the toggle that was just pressed keeps its focus
  // and an open popover stays open.
  describe("a live re-query", () => {
    const pendingQuery = () =>
      invoke.mockImplementation(async (command: string) => {
        if (command === "evtx_query_channels") return new Promise(() => undefined);
        if (command === "load_markers") return null;
        return undefined;
      });

    it("keeps the filter row mounted, and focus on the pressed toggle", async () => {
      pendingQuery();
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      // Toggling Information changes what the service is asked for, so this one re-queries.
      const information = screen.getByRole("button", { name: "Toggle Information events" });
      information.focus();
      expect(information).toHaveFocus();

      fireEvent.click(information);

      await waitFor(() =>
        expect(invoke).toHaveBeenCalledWith("evtx_query_channels", expect.anything()),
      );
      expect(useEvtxStore.getState().isLoading).toBe(true);
      expect(useEvtxStore.getState().records).toEqual([]);
      expect(screen.queryByText("Loading event logs...")).toBeNull();
      expect(screen.getByRole("button", { name: "Toggle Information events" })).toBe(information);
      expect(information).toHaveFocus();
      expect(screen.getByRole("group", { name: "Level" })).toHaveAttribute("aria-busy", "true");
      expect(document.querySelector("[data-evtx-region='view-bar']")).not.toBeNull();
      expect(document.querySelector("[data-evtx-region='channels']")).not.toBeNull();
    });

    it("shows the row's busy state once the first batch streams in", async () => {
      pendingQuery();
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      fireEvent.click(screen.getByRole("button", { name: "Toggle Information events" }));
      await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(true));

      // A batch lands while the query is still running.
      act(() => useEvtxStore.setState({ records: [fixtureRecord()] }));

      expect(screen.getByRole("group", { name: "Level" })).toHaveAttribute("aria-busy", "true");
      expect(screen.getByRole("progressbar", { name: "Reloading events" })).toBeInTheDocument();
      // Counts are unknown, not the batch's partial totals.
      expect(screen.getByRole("button", { name: "Toggle Error events" })).toHaveAccessibleDescription(
        /count not available/i,
      );
      expect(document.querySelector("[data-evtx-filter-count]")).toBeNull();
    });

    it("does not re-query for a toggle that leaves the server filter alone", async () => {
      pendingQuery();
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      const verbose = screen.getByRole("button", { name: "Toggle Verbose events" });
      verbose.focus();
      fireEvent.click(verbose);
      await act(async () => {
        await Promise.resolve();
      });
      expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
      expect(useEvtxStore.getState().isLoading).toBe(false);
      expect(verbose).toHaveAttribute("aria-pressed", "false");
      expect(verbose).toHaveFocus();
    });

    it("keeps More filters open while Event IDs are typed, and sends one query when they are committed", async () => {
      pendingQuery();
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
      const dialog = await screen.findByRole("dialog", { name: "More filters" });
      const eventIds = within(dialog).getByRole("textbox", { name: "Event IDs" });
      eventIds.focus();

      for (const typed of ["4", "46", "462", "4624"]) {
        fireEvent.change(eventIds, { target: { value: typed } });
      }
      await act(async () => {
        await Promise.resolve();
      });
      // Nothing is sent per keystroke.
      expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
      expect(useEvtxStore.getState().filterEventIds).toBe("");

      fireEvent.keyDown(eventIds, { key: "Enter" });
      await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(true));

      const calls = invoke.mock.calls.filter(([name]) => name === "evtx_query_channels");
      expect(calls).toHaveLength(1);
      expect(calls[0][1].filter.eventIds).toEqual([{ kind: "single", id: 4624 }]);
      expect(useEvtxStore.getState().filterEventIds).toBe("4624");
      // The popover and the field survived the re-query.
      expect(screen.getByRole("dialog", { name: "More filters" })).toBeInTheDocument();
      expect(screen.getByRole("textbox", { name: "Event IDs" })).toBe(eventIds);
      expect(eventIds).toHaveFocus();
    });

    function renderWithSpinnerProbe() {
      let watched: HTMLElement | null = null;
      let seen = false;
      const { container } = render(
        <Profiler id="event-log-workspace" onRender={() => {
          if (watched?.textContent?.includes("Loading event logs...")) seen = true;
        }}>
          <EventLogWorkspace />
        </Profiler>,
      );
      return {
        start: () => {
          seen = false;
          watched = container;
        },
        finish: () => {
          watched = null;
          return seen;
        },
      };
    }

    it("detects a spinner committed and removed before the next microtask", async () => {
      const probe = renderWithSpinnerProbe();
      probe.start();
      act(() => useEvtxStore.setState({
        sourceMode: "live", records: [], isLoading: true,
        channels: [{ name: "Application", eventCount: 0, sourceType: "live" }],
      }));
      expect(screen.getByText("Loading event logs...")).toBeVisible();
      act(() => useEvtxStore.setState({ isLoading: false }));
      expect(screen.queryByText("Loading event logs...")).toBeNull();
      await Promise.resolve();
      expect(probe.finish()).toBe(true);
    });

    it("never brings the full-screen spinner back when a change made during the first live load is replayed", async () => {
      // A real first load: Application streams in and finishes while System is still reading, the
      // operator widens the window from the enabled Time window, and the load then ends. The replay
      // starts in the same tick the load ends, and the rows must stay mounted through it.
      const release = deferred<void>();
      let released = false;
      const streamed = (args: { requestId: string; channels: string[] }) => {
        const channel = args.channels[0];
        listeners.get("evtx-record-batch")?.({
          payload: {
            requestId: args.requestId,
            channel,
            sequence: 0,
            records: [{ ...RECORD, id: 1, eventRecordId: 1, channel }],
          },
        });
        listeners.get("evtx-record-stream-complete")?.({
          payload: { requestId: args.requestId, channel, sequenceCount: 1, totalRecords: 1 },
        });
        return {
          records: [],
          channels: [{ name: channel, eventCount: 1, sourceType: "live" as const }],
          totalRecords: 1,
          parseErrors: 0,
          errorMessages: [],
        };
      };
      invoke.mockImplementation(async (command: string, args: { requestId: string; channels: string[] }) => {
        if (command === "load_markers") return null;
        if (command === "evtx_enumerate_channels") {
          return ["Application", "System"].map((name) => ({
            name,
            eventCount: 1,
            sourceType: "live" as const,
            enabledState: "enabled" as const,
          }));
        }
        if (command !== "evtx_query_channels") return undefined;
        const reply = streamed(args);
        if (args.channels[0] === "System" && !released) await release.promise;
        return reply;
      });

      const probe = renderWithSpinnerProbe();
      act(() => {
        void useEvtxStore.getState().enumerateChannels();
      });
      // Application's records have landed, so the rows are mounted while System is still reading.
      const group = await screen.findByRole("group", { name: "Level" });
      expect(useEvtxStore.getState().isLoading).toBe(true);

      probe.start();

      fireEvent.click(screen.getByRole("combobox", { name: "Time window" }));
      fireEvent.click(await screen.findByRole("option", { name: "Last 7 days" }));
      expect(useEvtxStore.getState().timeWindow).toBe("7d");

      released = true;
      release.resolve();
      await waitFor(() =>
        expect(invoke.mock.calls.filter(([name]) => name === "evtx_query_channels")).toHaveLength(4),
      );
      await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
      expect(probe.finish()).toBe(false);
      expect(screen.getByRole("group", { name: "Level" })).toBe(group);
    });

    it("still shows the full-screen spinner on a source's first load", () => {
      useEvtxStore.setState({
        sourceMode: "live",
        records: [],
        channels: [{ name: "Application", eventCount: 0, sourceType: "live" }],
        isLoading: true,
      });
      render(<EventLogWorkspace />);
      expect(screen.getByText("Loading event logs...")).toBeInTheDocument();
      expect(screen.queryByRole("group", { name: "Level" })).toBeNull();
    });

    it("keeps the rows mounted for a refetch after a first load that found nothing", async () => {
      pendingQuery();
      useEvtxStore.setState({
        sourceMode: "live",
        records: [],
        channels: [{ name: "Application", eventCount: 0, sourceType: "live" }],
        selectedChannels: new Set(["Application"]),
        loadedChannels: new Set<string>(),
        isLoading: true,
      });
      render(<EventLogWorkspace />);
      expect(screen.getByText("Loading event logs...")).toBeInTheDocument();

      // The first load completes: the channel is loaded and holds nothing in the window.
      act(() => useEvtxStore.setState({ isLoading: false, loadedChannels: new Set(["Application"]) }));
      const information = screen.getByRole("button", { name: "Toggle Information events" });
      information.focus();

      // The operator corrects the filter that found nothing: the refetch must not swap the view out.
      fireEvent.click(information);
      await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(true));
      expect(screen.queryByText("Loading event logs...")).toBeNull();
      expect(screen.getByRole("button", { name: "Toggle Information events" })).toBe(information);
      expect(information).toHaveFocus();
    });

    it("shows the first-load spinner when the source changes in one batch with isLoading", () => {
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      expect(screen.getByRole("group", { name: "Level" })).toBeInTheDocument();

      // What a file parse does to the store at its start: no source and loading, in one set().
      act(() =>
        useEvtxStore.setState({
          sourceMode: null,
          records: [],
          channels: [],
          loadedChannels: new Set<string>(),
          isLoading: true,
        }),
      );
      expect(screen.getByText("Loading event logs...")).toBeInTheDocument();
      expect(screen.queryByRole("group", { name: "Level" })).toBeNull();
    });

    it("goes through the transition the store really makes for a machine change: no source, then a first load", () => {
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      expect(screen.getByRole("group", { name: "Level" })).toBeInTheDocument();

      // enumerateRemoteChannels first clears the source (nothing loading), then enumerateChannels
      // starts the remote load. Two store updates, not one.
      act(() =>
        useEvtxStore.setState({
          remoteMachine: null,
          channels: [],
          records: [],
          sourceMode: null,
          selectedChannels: new Set<string>(),
          loadedChannels: new Set<string>(),
          isLoading: false,
        }),
      );
      expect(screen.queryByRole("group", { name: "Level" })).toBeNull();
      expect(screen.queryByText("Loading event logs...")).toBeNull();

      act(() =>
        useEvtxStore.setState({
          remoteMachine: "SRV01",
          sourceMode: "live",
          channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
          isLoading: true,
        }),
      );
      expect(screen.getByText("Loading event logs...")).toBeInTheDocument();
      expect(screen.queryByRole("group", { name: "Level" })).toBeNull();

      act(() => useEvtxStore.setState({ isLoading: false, loadedChannels: new Set(["Application"]) }));
      expect(screen.getByRole("group", { name: "Level" })).toBeInTheDocument();
    });

    it("pins the source key: a machine change in one batch with isLoading is a new source", () => {
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      expect(screen.getByRole("group", { name: "Level" })).toBeInTheDocument();

      act(() =>
        useEvtxStore.setState({
          remoteMachine: "SRV01",
          records: [],
          loadedChannels: new Set<string>(),
          isLoading: true,
        }),
      );
      expect(screen.getByText("Loading event logs...")).toBeInTheDocument();

      act(() => useEvtxStore.setState({ isLoading: false, loadedChannels: new Set(["Application"]) }));
      expect(screen.getByRole("group", { name: "Level" })).toBeInTheDocument();
      // And the next refetch for this machine keeps it mounted.
      act(() => useEvtxStore.setState({ isLoading: true, records: [], loadedChannels: new Set<string>() }));
      expect(screen.queryByText("Loading event logs...")).toBeNull();
      expect(screen.getByRole("group", { name: "Level" })).toHaveAttribute("aria-busy", "true");
    });

    it("goes back to the first-load spinner once the source is reset", async () => {
      seedFixtureEvents();
      render(<EventLogWorkspace />);
      expect(screen.getByRole("group", { name: "Level" })).toBeInTheDocument();

      act(() => useEvtxStore.getState().reset());
      act(() =>
        useEvtxStore.setState({
          sourceMode: "live",
          channels: [{ name: "Application", eventCount: 0, sourceType: "live" }],
          isLoading: true,
        }),
      );

      expect(screen.getByText("Loading event logs...")).toBeInTheDocument();
      expect(screen.queryByRole("group", { name: "Level" })).toBeNull();
    });
  });

  it("mounts the chip row under the filter row with the workspace's visible and loaded counts", () => {
    seedFixtureEvents();
    useEvtxStore.setState({ filterSearch: "no event says this" });
    render(<EventLogWorkspace />);

    const filterRow = document.querySelector("[data-evtx-region='filter-row']");
    const chipRow = document.querySelector("[data-evtx-region='chip-row']");
    if (!filterRow) throw new Error("Missing filter-row region");
    if (!chipRow) throw new Error("Missing chip-row region");
    expect(screen.getByRole("button", { name: "Remove Search: no event says this" })).toBeInTheDocument();
    // Directly after the filter row, above the body.
    expect(filterRow.nextElementSibling).toBe(chipRow);
    // The search removes the only loaded event from view: 0 shown of 1 loaded, not a bare 0.
    expect(chipRow.querySelector("[data-evtx-filter-count]")?.textContent).toBe("Showing 0 of 1");

    fireEvent.click(screen.getByRole("button", { name: "Clear all" }));
    expect(document.querySelector("[data-evtx-region='chip-row']")).toBeNull();
  });

  it("identifies invalid ordinary and quick Event ID filters", async () => {
    seedFixtureEvents();
    useEvtxStore.setState((state) => ({
      filterEventIds: "1000,broken",
      quickFilter: {
        ...state.quickFilter,
        mode: "eventIds",
        query: "1000,broken",
      },
    }));
    render(<EvtxFilterBar nowEpoch={Date.now()} />);
    // Event IDs and the quick filter live in the More filters popover, one open away.
    fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
    await screen.findByRole("dialog", { name: "More filters" });

    const eventIds = screen.getByRole("textbox", { name: "Event IDs" });
    expect(eventIds).toHaveAttribute("aria-invalid", "true");
    expect(eventIds).toHaveAccessibleDescription("Invalid Event IDs");

    const quickEventIds = screen.getByRole("textbox", { name: "Quick filter query" });
    expect(quickEventIds).toHaveAttribute("aria-invalid", "true");
    expect(quickEventIds).toHaveAccessibleDescription("Invalid quick Event IDs");

    expect(screen.getByRole("alert", { name: "Invalid Event IDs" })).toBeVisible();
    expect(screen.getByRole("alert", { name: "Invalid quick Event IDs" })).toBeVisible();

    fireEvent.change(eventIds, { target: { value: "1000" } });
    fireEvent.change(quickEventIds, { target: { value: "1000" } });

    expect(eventIds).toHaveAttribute("aria-invalid", "false");
    expect(quickEventIds).toHaveAttribute("aria-invalid", "false");
    expect(screen.queryByRole("alert", { name: "Invalid Event IDs" })).toBeNull();
    expect(screen.queryByRole("alert", { name: "Invalid quick Event IDs" })).toBeNull();
  });

  it("keeps Event Time and visible row order synchronized across midnight", async () => {
    seedFixtureEvents();
    const earlier = fixtureRecord();
    const timestamp = "2026-01-16T00:05:00.000Z";
    const later = {
      ...earlier, id: 1, eventRecordId: 43, timestamp,
      timestampEpoch: Date.parse(timestamp), message: "After midnight",
    };
    useEvtxStore.setState({ records: [later, earlier] });
    render(<><EvtxFilterBar nowEpoch={Date.now()} /><EvtxTimeline /></>);
    const grid = screen.getByRole("grid");
    const header = within(grid).getByRole("columnheader", { name: "Event Time" });
    fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
    const dialog = await screen.findByRole("dialog", { name: "More filters" });
    const button = within(dialog).getByRole("button", { name: "Change sort direction to descending" });
    const assertOrder = (direction: string, first: string, second: string) => {
      expect(header).toHaveAttribute("aria-sort", direction);
      const rows = recordGridRows(grid);
      expect(rows).toHaveLength(2);
      expect(rows[0]).toHaveTextContent(first);
      expect(rows[1]).toHaveTextContent(second);
    };
    assertOrder("ascending", earlier.message, later.message);
    expect(button).toBeInstanceOf(HTMLButtonElement);
    button.focus();
    expect(button).toHaveFocus();
    fireEvent.click(button, { detail: 0 });
    expect(button).toHaveAccessibleName("Change sort direction to ascending");
    assertOrder("descending", later.message, earlier.message);
    expect(button).toHaveFocus();
    fireEvent.click(button, { detail: 0 });
    assertOrder("ascending", earlier.message, later.message);
  });

  it("names the sort-direction action that the button will perform", async () => {
    seedFixtureEvents();
    render(<EvtxFilterBar nowEpoch={Date.now()} />);
    fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
    await screen.findByRole("dialog", { name: "More filters" });

    const changeToDescending = screen.getByTitle(
      "Change sort direction to descending",
    );
    expect(changeToDescending).toHaveAttribute(
      "aria-label",
      "Change sort direction to descending",
    );
    fireEvent.click(changeToDescending);

    expect(useEvtxStore.getState().sortDirection).toBe("desc");
    expect(changeToDescending).toHaveAttribute(
      "aria-label",
      "Change sort direction to ascending",
    );
    expect(changeToDescending).toHaveAttribute(
      "title",
      "Change sort direction to ascending",
    );
  });

  it("shows event detail and Event Data in the rail, with the XML on its own sub-tab", () => {
    seedFixtureEvents();
    render(<EventLogWorkspace />);

    fireEvent.click(requireSelector("[data-evtx-marker-key]"));

    // A row click switches the rail to Details; the tab now reads "Event {id}".
    expect(screen.getByRole("tab", { name: "Event 1000" })).toHaveAttribute("aria-selected", "true");
    const detail = screen.getByRole("region", { name: "Event log details" });
    expect(within(detail).getByText("Event 1000")).toBeInTheDocument();
    expect(
      within(detail).getAllByText("Faulting application name: setup.exe").length
    ).toBeGreaterThan(0);
    expect(within(detail).getByText("Event Data")).toBeInTheDocument();
    expect(within(detail).getByText("AppName")).toBeInTheDocument();
    expect(within(detail).getAllByText("Application Error").length).toBeGreaterThan(0);

    fireEvent.click(within(detail).getByRole("tab", { name: "XML" }));
    expect(screen.getByText(/<EventID>1000<\/EventID>/)).toBeInTheDocument();
  });

  it("keeps Details navigation available for rows displayed during a live query", () => {
    seedFixtureEvents();
    const [first] = useEvtxStore.getState().records;
    const second = { ...first, id: first.id + 1, eventRecordId: first.eventRecordId + 1 };
    useEvtxStore.setState({ records: [first, second], isLoading: true });
    render(<EventLogWorkspace />);
    expect(recordGridRows(document.body)).toHaveLength(2);
    fireEvent.click(requireSelector("[data-evtx-marker-key]"));
    expect(useEvtxStore.getState().selectedRecordId).toBe(first.id);
    const detail = screen.getByRole("region", { name: "Event log details" });
    const next = within(detail).getByRole("button", { name: /\bnext\b/i });
    expect(next).toBeEnabled();
    fireEvent.click(next);
    expect(useEvtxStore.getState().selectedRecordId).toBe(second.id);
  });

  it("reopens a hidden rail on Details when a row is clicked, even from the Insights tab", () => {
    seedFixtureEvents();
    useEvtxLayoutStore.setState({ panels: { channels: true, insights: false, dock: false } });
    render(<EventLogWorkspace />);
    const rail = document.querySelector<HTMLElement>('[data-evtx-region="rail"]');
    expect(rail).not.toBeVisible();

    fireEvent.click(requireSelector("[data-evtx-marker-key]"));

    expect(rail).toBeVisible();
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
  });

  it("re-clicking the selected row keeps it selected and brings Details back, from Insights and from a hidden rail", () => {
    seedFixtureEvents();
    render(<EventLogWorkspace />);
    const rail = document.querySelector<HTMLElement>('[data-evtx-region="rail"]');
    const firstRow = () => requireSelector("[data-evtx-marker-key]");

    fireEvent.click(firstRow());
    const selectedId = useEvtxStore.getState().selectedRecordId;
    expect(selectedId).not.toBeNull();

    act(() => useEvtxLayoutStore.getState().setRailTab("insights"));
    fireEvent.click(firstRow());
    expect(useEvtxStore.getState().selectedRecordId).toBe(selectedId);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");

    act(() => {
      useEvtxLayoutStore.getState().setRailTab("insights");
      useEvtxLayoutStore.getState().setPanel("insights", false);
    });
    expect(rail).not.toBeVisible();
    fireEvent.keyDown(firstRow(), { key: "Enter" });
    expect(useEvtxStore.getState().selectedRecordId).toBe(selectedId);
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(rail).toBeVisible();
  });

  it("moves the selection with the arrow keys without switching the rail tab or reopening a hidden rail", () => {
    seedFixtureEvents();
    const [only] = useEvtxStore.getState().records;
    useEvtxStore.setState({
      records: [only, { ...only, id: only.id + 1, eventRecordId: only.eventRecordId + 1 }],
    });
    render(<EventLogWorkspace />);
    fireEvent.click(requireSelector("[data-evtx-marker-key]"));
    const first = useEvtxStore.getState().selectedRecordId;
    act(() => {
      useEvtxLayoutStore.getState().setRailTab("insights");
      useEvtxLayoutStore.getState().setPanel("insights", false);
    });

    const row = requireSelector("[data-evtx-marker-key]");
    row.focus();
    fireEvent.keyDown(row, { key: "ArrowDown" });

    expect(useEvtxStore.getState().selectedRecordId).not.toBe(first);
    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    expect(useEvtxLayoutStore.getState().panels.insights).toBe(false);
  });

  it("keeps Grouped navigation during a tail merge without scrolling a renumbered selection", () => {
    seedFixtureEvents();
    const [first] = useEvtxStore.getState().records;
    const second = { ...fixtureRecord(1), id: 1, eventRecordId: first.eventRecordId + 1 };
    useEvtxStore.setState({ records: [first, second] });
    render(<EventLogWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: "Grouped" }));
    const grid = within(screen.getByRole("grid", { name: /^Grouped events/ }));
    fireEvent.click(grid.getByRole("button", { name: /^Event ID 1000,/ }));
    fireEvent.click(screen.getAllByTestId("evtx-grouped-item-message")[0]);
    const detail = within(screen.getByRole("region", { name: "Event log details" }));
    const next = () => detail.getByRole("button", { name: "Next event" });
    expect(useEvtxStore.getState().selectedRecordId).toBe(second.id);
    expect(next()).not.toHaveAttribute("aria-disabled", "true");
    virtualizerState.scrollToIndex.mockClear();

    // A live merge reuses the record objects while inserting older rows.
    const earlier = { ...fixtureRecord(-1), id: 0, eventRecordId: 1, channel: "Unselected" };
    act(() => {
      first.id = 1;
      second.id = 2;
      useEvtxStore.setState({ records: [earlier, first, second], selectedRecordId: second.id });
    });
    expect.soft(next()).not.toHaveAttribute("aria-disabled", "true");
    expect.soft(virtualizerState.scrollToIndex).not.toHaveBeenCalled();
    fireEvent.click(next());
    expect(useEvtxStore.getState().selectedRecordId).toBe(first.id);
    act(() => useEvtxStore.setState({ records: [first] }));
    expect(detail.getByRole("button", { name: "Previous event" })).toHaveAttribute("aria-disabled", "true");
  });

  it("defers a Details selection until Table is visible and scrolls to it only once", () => {
    seedFixtureEvents();
    const [first] = useEvtxStore.getState().records;
    const second = { ...fixtureRecord(1), id: first.id + 1, eventRecordId: first.eventRecordId + 1 };
    const third = { ...fixtureRecord(2), id: first.id + 2, eventRecordId: first.eventRecordId + 2 };
    useEvtxStore.setState({ records: [first, second, third] });
    virtualizerState.visibleCount = 1;
    render(<EventLogWorkspace />);
    fireEvent.click(requireSelector("[data-evtx-marker-key]"));
    expect(useEvtxStore.getState().selectedRecordId).toBe(first.id);
    const table = requireSelector('[data-evtx-view="table"]');
    const switchTo = (name: string) => fireEvent.click(screen.getByRole("tab", { name }));
    switchTo("Grouped");
    expect(table).not.toBeVisible();
    const grid = within(screen.getByRole("grid", { name: /^Grouped events/ }));
    fireEvent.click(grid.getByRole("button", { name: /^Event ID 1000,/ }));
    virtualizerState.scrollToIndex.mockClear();

    const detail = screen.getByRole("region", { name: "Event log details" });
    // Grouped is newest first (third, second, first), with a heading at index zero.
    fireEvent.click(within(detail).getByRole("button", { name: "Previous event" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(second.id);
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledExactlyOnceWith(2, { align: "auto" });
    virtualizerState.scrollToIndex.mockClear();

    switchTo("Table");
    expect(table).toBeVisible();
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledExactlyOnceWith(1, { align: "auto" });
    switchTo("Grouped");
    switchTo("Table");
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledTimes(1);
  });

  it.each(["table", "correlation"] as const)("reveals an offscreen selection once on repeated archive navigation from %s", (view) => {
    const log = "bundle.zip::agent.log";
    const target: EvtxRecord = {
      ...RECORD, id: 2, eventRecordId: 7, originKind: "log", sourceLabel: log, channel: log,
      timestamp: "", timestampEpoch: null, eventId: 0, rawXml: "",
    };
    const names = [RECORD.channel, log];
    useEvtxStore.setState({
      sourceMode: "files", timeWindow: "all", records: [RECORD, target], selectedRecordId: null,
      channels: names.map((name) => ({ name, eventCount: 1, sourceType: { file: { path: name } } })),
      loadedChannels: new Set(names), selectedChannels: new Set(names),
      groupBy: [], sortField: "channel", sortDirection: "asc",
    });
    render(<EventLogWorkspace />);
    const layout = useEvtxLayoutStore.getState();
    const scroll = virtualizerState.scrollToIndex;
    act(() => { expect(showArchiveRecord(target)).toBe(true); });
    expect(scroll).toHaveBeenCalledExactlyOnceWith(1, { align: "auto" });
    scroll.mockClear();

    // Leave the selected second row outside the mock viewport.
    virtualizerState.visibleCount = 1;
    act(() => layout.setRailWidth(400));
    expect(virtualizerState.items.map((item) => item.index)).toEqual([0]);
    act(() => { expect(showArchiveRecord({ ...target })).toBe(false); });
    act(() => layout.setActiveView("correlation"));
    act(() => layout.setActiveView("table"));
    act(() => layout.setActiveView(view));
    expect(useEvtxStore.getState().selectedRecordId).toBe(target.id);
    expect(scroll).not.toHaveBeenCalled();

    act(() => { expect(showArchiveRecord(target)).toBe(true); });
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
    expect(scroll).toHaveBeenCalledExactlyOnceWith(1, { align: "auto" });
    act(() => layout.setRailWidth(360));
    act(() => layout.setActiveView("correlation"));
    act(() => layout.setActiveView("table"));
    expect(scroll).toHaveBeenCalledTimes(1);
  });

  it("scrolls an externally selected row into view again after selection was cleared", () => {
    seedFixtureEvents();
    const [only] = useEvtxStore.getState().records;
    useEvtxStore.setState({ selectedRecordId: null });
    render(<EventLogWorkspace />);

    virtualizerState.scrollToIndex.mockClear();
    act(() => useEvtxStore.getState().setSelectedRecordId(only.id));
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledWith(0, { align: "auto" });

    virtualizerState.scrollToIndex.mockClear();
    act(() => useEvtxStore.setState({ selectedRecordId: null }));
    expect(virtualizerState.scrollToIndex).not.toHaveBeenCalled();
    act(() => useEvtxStore.getState().setSelectedRecordId(only.id));
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledWith(0, { align: "auto" });
  });

  it("scrolls a selection made outside the grid into view, but not when a live-tail renumber only changes the ids", () => {
    seedFixtureEvents();
    const [only] = useEvtxStore.getState().records;
    const two = [only, { ...only, id: only.id + 1, eventRecordId: only.eventRecordId + 1 }];
    useEvtxStore.setState({ records: two, selectedRecordId: null });
    render(<EventLogWorkspace />);

    // Previous and Next select from outside the grid: the row is brought into view.
    virtualizerState.scrollToIndex.mockClear();
    act(() => useEvtxStore.getState().setSelectedRecordId(1));
    expect(virtualizerState.scrollToIndex).toHaveBeenCalledTimes(1);

    // A tail batch with an older record renumbers every id; the selected record is the same
    // record at a new id, so nothing scrolls.
    virtualizerState.scrollToIndex.mockClear();
    if (only.timestampEpoch === null) throw new Error("Expected a timed fixture record before live-tail renumbering");
    const older = { ...only, eventRecordId: only.eventRecordId - 10, timestampEpoch: only.timestampEpoch - 1000 };
    const renumbered = [older, only, two[1]].map((record, index) => ({ ...record, id: index }));
    act(() => useEvtxStore.setState({ records: renumbered, selectedRecordId: 2 }));
    expect(virtualizerState.scrollToIndex).not.toHaveBeenCalled();
  });

  async function chooseFormatOnly(label: string) {
    fireEvent.click(
      screen.getByTitle("Export the events currently shown, using the same filters as the list"),
    );
    fireEvent.click(await screen.findByRole("menuitem", { name: label }));
  }

  async function selectExportFormat(label: string, choice: "Full" | "Cancel" = "Full") {
    const priorSaves = vi.mocked(save).mock.calls.length;
    await chooseFormatOnly(label);
    expect(save).toHaveBeenCalledTimes(priorSaves);
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveAccessibleDescription(/Full includes unmasked identifiers.*secrets/i);
    const button = (name: string) => within(dialog).getByRole("button", { name });
    expect(within(dialog).queryByRole("button", { name: "Masked" })).toBeNull();
    expect(button("Full")).toBeVisible();
    await waitFor(() => expect(button("Cancel")).toHaveFocus());
    expect(save).toHaveBeenCalledTimes(priorSaves);
    expect(invoke).not.toHaveBeenCalledWith("evtx_create_export_session", expect.anything());
    await act(async () => { fireEvent.click(button(choice)); });
  }

  // The shared dialog mock is not reset between tests in this file, and these tests judge the guard
  // by how many dialogs were opened, so each one starts from a clean history.
  const dialogMock = () => {
    const dialog = vi.mocked(save);
    dialog.mockReset();
    return dialog;
  };

  it.each(["CSV", "TSV", "JSON", "Event XML", "HTML", "Raw Event XML"])("cancels %s before the native picker", async (label) => {
    seedEventLog();
    dialogMock().mockResolvedValue(null);
    render(<EvtxViewBar nowEpoch={Date.now()} />);
    await selectExportFormat(label, "Cancel");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(save).not.toHaveBeenCalled();
    expect(invoke).not.toHaveBeenCalledWith("evtx_create_export_session", expect.anything());
    await selectExportFormat(label);
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
  });

  it("skips privacy and the picker when no events match", async () => {
    seedEventLog();
    useEvtxStore.setState({ filterSearch: "no-matching-event" });
    dialogMock().mockResolvedValue(null);
    render(<EvtxViewBar nowEpoch={Date.now()} />);
    await chooseFormatOnly("JSON");
    expect(exportStatus()).toHaveTextContent("Nothing to export");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(save).not.toHaveBeenCalled();
    expect(invoke).not.toHaveBeenCalledWith("evtx_create_export_session", expect.anything());
  });

  it("opens one save dialog when a second export is asked for before the first resolves", async () => {
    seedEventLog();
    const dialog = Promise.withResolvers<string | null>();
    dialogMock().mockImplementation(() => dialog.promise);
    render(<EvtxViewBar nowEpoch={Date.now()} />);

    await selectExportFormat("JSON");
    await chooseFormatOnly("JSON");

    expect(screen.queryByRole("dialog")).toBeNull();
    expect(save).toHaveBeenCalledTimes(1);

    await act(async () => {
      dialog.resolve(null);
    });
  });

  it("allows another export after the save dialog is dismissed", async () => {
    seedEventLog();
    dialogMock().mockResolvedValue(null);
    render(<EvtxViewBar nowEpoch={Date.now()} />);

    await selectExportFormat("JSON", "Full");
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));

    await selectExportFormat("JSON");

    await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
  });

  it("allows another export after the save dialog itself fails", async () => {
    seedEventLog();
    dialogMock()
      .mockRejectedValueOnce(new Error("dialog unavailable"))
      .mockResolvedValue(null);
    render(<EvtxViewBar nowEpoch={Date.now()} />);

    await selectExportFormat("JSON");
    await waitFor(() =>
      expect(screen.getByText("Export failed: dialog unavailable")).toBeInTheDocument(),
    );

    await selectExportFormat("JSON");

    await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
  });

  it("completes an export after an earlier attempt failed", async () => {
    seedEventLog();
    dialogMock()
      .mockRejectedValueOnce(new Error("dialog unavailable"))
      .mockResolvedValue("/tmp/events.json");
    invoke.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
      if (command === "evtx_create_export_session") {
        return {
          sessionId: "retry-export",
          nextSequence: 0,
          receivedRecords: 0,
          receivedBytes: 0,
          expectedRecords: args?.expectedRecords,
        };
      }
      if (command === "evtx_append_export_chunk") {
        const payload = atob(args?.payloadBase64 as string);
        return {
          sessionId: "retry-export",
          nextSequence: (args?.sequence as number) + 1,
          receivedRecords: payload.split("\n").length - 1,
          receivedBytes: payload.length,
          expectedRecords: 1,
        };
      }
      if (command === "evtx_finalize_export_session") {
        return { sessionId: "retry-export", records: 1, bytes: 128 };
      }
      if (command === "load_markers") return null;
      return undefined;
    });
    render(<EvtxViewBar nowEpoch={Date.now()} />);

    await selectExportFormat("JSON");
    await waitFor(() =>
      expect(screen.getByText("Export failed: dialog unavailable")).toBeInTheDocument(),
    );

    await selectExportFormat("JSON");

    await waitFor(() => expect(exportStatus()).toHaveTextContent(/^Exported /));
  });

  it("keeps a running export as the only one, with the control unavailable while it runs", async () => {
    seedEventLog();
    dialogMock().mockResolvedValue("/tmp/events.json");
    let sessions = 0;
    const held = Promise.withResolvers<never>();
    invoke.mockImplementation(async (command: string) => {
      if (command === "evtx_create_export_session") {
        sessions += 1;
        // Held open: the export never finishes, which is the state the guard exists for.
        return held.promise;
      }
      if (command === "load_markers") return null;
      return undefined;
    });
    render(<EvtxViewBar nowEpoch={Date.now()} />);

    await selectExportFormat("JSON");
    await waitFor(() => expect(sessions).toBe(1));
    await waitFor(() =>
      expect(
        screen.getByTitle("Export the events currently shown, using the same filters as the list"),
      ).toBeDisabled(),
    );

    fireEvent.click(
      screen.getByTitle("Export the events currently shown, using the same filters as the list"),
    );

    expect(save).toHaveBeenCalledTimes(1);
    expect(sessions).toBe(1);
  });
});

describe("the view strip in the workspace (#848)", () => {
  const AAD = "Microsoft-Windows-AAD/Operational";
  const DMEDP = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin";
  const RANGE = {
    startMs: Date.parse("2026-01-15T11:00:00.000Z"),
    endMs: Date.parse("2026-01-15T13:00:00.000Z"),
  };
  const strip = () => document.querySelector<HTMLElement>("[data-evtx-region='view-strip']");
  const triageCard = () => screen.getByRole("button", { name: "Enrollment triage" });

  const eventAt = (channel: string, provider: string, eventId: number, level: EvtxRecord["level"], id: number): EvtxRecord => ({
    ...fixtureRecord(),
    id,
    eventRecordId: 100 + id,
    channel,
    provider,
    eventId,
    level,
  });

  beforeEach(() => {
    invoke.mockReset();
    configureInvoke();
    localStorage.clear();
    useEvtxViewStore.setState({ views: [] });
    useEvtxStore.getState().reset();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    resetVirtualizerState();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    useEvtxStore.getState().reset();
  });

  it("is mounted above the view bar, and the view bar and filter row follow it", () => {
    seedFixtureEvents();
    render(<EventLogWorkspace />);
    const bar = requireSelector("[data-evtx-region='view-bar']");
    const filterRow = requireSelector("[data-evtx-region='filter-row']");
    const viewStrip = requireSelector("[data-evtx-region='view-strip']");
    expect(viewStrip.compareDocumentPosition(bar) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(bar.compareDocumentPosition(filterRow) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(viewStrip.parentElement).toBe(bar.parentElement);
    expect(screen.getByRole("tablist", { name: "Layout" })).toBeInTheDocument();
    expect(screen.getByRole("toolbar", { name: "Views" })).toBeInTheDocument();
  });

  it("is absent where there is no event data: on the source picker and on the first-load spinner", () => {
    const view = render(<EventLogWorkspace />);
    expect(strip()).toBeNull();
    view.unmount();

    useEvtxStore.setState({ sourceMode: "live", isLoading: true, records: [], channels: [] });
    render(<EventLogWorkspace />);
    expect(screen.getByText("Loading event logs...")).toBeInTheDocument();
    expect(strip()).toBeNull();
  });

  it("applies Enrollment triage to the grid: the union of its three selections, and nothing else", () => {
    const records = [
      eventAt(DMEDP, "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider", 75, "Information", 0),
      eventAt(DMEDP, "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider", 76, "Error", 1),
      eventAt(DMEDP, "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider", 72, "Information", 2),
      eventAt(AAD, "Microsoft-Windows-AAD", 1098, "Warning", 3),
      eventAt(AAD, "Microsoft-Windows-AAD", 1104, "Information", 4),
      eventAt("System", "Microsoft-Windows-DNS-Client", 1014, "Warning", 5),
      eventAt("System", "Service Control Manager", 7036, "Information", 6),
      eventAt("Application", "Application Error", 1000, "Error", 7),
    ];
    useEvtxStore.setState({
      records,
      sourceMode: "files",
      channels: [DMEDP, AAD, "System", "Application"].map((name) => ({
        name,
        eventCount: 2,
        sourceType: { file: { path: `${name.replace(/\W/g, "_")}.evtx` } },
      })),
      loadedChannels: new Set([DMEDP, AAD, "System", "Application"]),
      selectedChannels: new Set([DMEDP, AAD, "System", "Application"]),
      completedSourceKey: sourceKeyOf({ sourceMode: "files", remoteMachine: null, sourcePaths: [] }),
      isLoading: false,
      timeWindow: "all",
    });
    render(<EventLogWorkspace />);
    const readout = () => document.querySelector("[data-evtx-filter-count]")?.textContent;
    // No filter is applied, so the chip row, and its readout, are not shown yet.
    expect(readout()).toBeUndefined();

    fireEvent.click(triageCard());

    // 75, 76, the AAD warning and DNS-Client 1014. Not 72, not AAD information, not the rest.
    expect(readout()).toBe("Showing 4 of 8");
    expect(triageCard()).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("list", { name: "Active filters" })).toHaveTextContent("Channels: 3 of 4");
    expect(screen.getByRole("list", { name: "Active filters" })).toHaveTextContent("Search: channel:DeviceManagement");
    expect(strip()).toHaveTextContent("Source: PC01 · files");
  });

  describe("Escape, with the strip's menu and dialog (the workspace clears a brushed range on Escape)", () => {
    const RANGE_CHIP = "[data-evtx-chip='timeRange']";
    const withRange = () => {
      seedFixtureEvents();
      useEvtxStore.setState({ timeZoneMode: "utc" });
      render(<EventLogWorkspace />);
      act(() => {
        expect(useEvtxStore.getState().setTimeRange(RANGE)).toBe(true);
      });
      expect(document.querySelector(RANGE_CHIP)).not.toBeNull();
    };

    it("keeps the range when Escape closes a card's menu, and clears it on the next Escape", async () => {
      withRange();
      fireEvent.contextMenu(triageCard());
      expect(await screen.findByRole("menu")).toBeInTheDocument();
      triageCard().focus();
      expect(fireEvent.keyDown(triageCard(), { key: "Escape" })).toBe(false);
      await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
      expect(useEvtxStore.getState().timeRange).not.toBeNull();
      expect(document.querySelector(RANGE_CHIP)).not.toBeNull();

      expect(fireEvent.keyDown(document.body, { key: "Escape" })).toBe(false);
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    it("keeps the range when Escape is pressed on a menu item, where the focus is once the menu opens (T8)", async () => {
      withRange();
      fireEvent.contextMenu(triageCard());
      const menu = await screen.findByRole("menu");
      const first = within(menu).getAllByRole("menuitem")[0];
      // Opening moves the focus to the first item, so this is where Escape normally arrives.
      await waitFor(() => expect(first).toHaveFocus());
      expect(useEvtxStore.getState().timeRange).not.toBeNull();

      // The menu uses the key (default prevented), so the workspace's listener leaves the range.
      expect(fireEvent.keyDown(first, { key: "Escape" })).toBe(false);
      await waitFor(() => expect(screen.queryByRole("menu")).toBeNull());
      expect(useEvtxStore.getState().timeRange).not.toBeNull();
      expect(document.querySelector(RANGE_CHIP)).not.toBeNull();
      await waitFor(() => expect(triageCard()).toHaveFocus());

      // With no menu open the next Escape is the workspace's own.
      expect(fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" })).toBe(false);
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    it("keeps the range when Escape cancels the New view dialog", async () => {
      withRange();
      fireEvent.click(screen.getByRole("button", { name: "New view" }));
      const dialog = await screen.findByRole("dialog", { name: "New view" });
      fireEvent.keyDown(within(dialog).getByRole("textbox", { name: /Name/ }), { key: "Escape" });
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
      expect(useEvtxStore.getState().timeRange).not.toBeNull();
    });

    it("clears the range when a view is applied, as a load does", () => {
      withRange();
      fireEvent.click(triageCard());
      expect(useEvtxStore.getState().timeRange).toBeNull();
      expect(document.querySelector(RANGE_CHIP)).toBeNull();
    });
  });
});

describe("Event Log Viewer preview badge", () => {
  beforeEach(() => {
    configureInvoke();
    useEvtxStore.getState().reset();
    resetVirtualizerState();
    useUiStore.getState().resetLogAccessibilityPreferences();
  });

  it("registry labels the workspace as preview", () => {
    expect(eventLogWorkspace.label).toBe("Event Log Viewer (Preview)");
    expect(eventLogWorkspace.statusLabel).toBe("Event Log (Preview)");
  });
  it("shows a Preview badge in the filter bar with events loaded", () => {
    seedEventLog();
    render(<EventLogWorkspace />);

    expect(screen.getByText("Preview")).toBeInTheDocument();
  });
});

// A saved filter can activate a time window on a file capture. The filter bar then exposes it.
describe("a saved filter's window in files mode", () => {
  const HOUR = 60 * 60 * 1000;
  const END = Date.parse("2026-08-10T12:00:00.000Z");
  const at = (id: number, epoch: number, level: EvtxRecord["level"] = "Information"): EvtxRecord => ({
    ...RECORD,
    id,
    eventRecordId: 100 + id,
    timestampEpoch: epoch,
    timestamp: new Date(epoch).toISOString(),
    level,
  });

  beforeEach(() => {
    configureInvoke();
    localStorage.clear();
    useEvtxStore.getState().reset();
    useSavedFilterStore.setState({ savedFilters: [] });
    useEvtxLayoutStore.setState({ ...sanitizeLayout(undefined), activeView: "charts" });
    resetVirtualizerState();
    useUiStore.getState().resetLogAccessibilityPreferences();
  });

  afterEach(() => {
    cleanup();
    useSavedFilterStore.setState({ savedFilters: [] });
  });

  it("reaches the comparison: Compare becomes available and is measured from the capture's end", async () => {
    // A capture of one channel that spans the previous 24 h of its own end and reaches it, far from
    // the clock now: a comparison measured from the clock could not cover it.
    useEvtxStore.setState({
      records: [
        at(1, END - 48 * HOUR, "Error"),
        at(2, END - 30 * HOUR),
        at(3, END - 24 * HOUR - 1),
        at(4, END - 2 * HOUR, "Error"),
        at(5, END),
      ],
      channels: [{ name: "Application", eventCount: 5, sourceType: { file: { path: "sample.evtx" } } }],
      selectedChannels: new Set(["Application"]),
      loadedChannels: new Set<string>(),
      sourceMode: "files",
      timeWindow: "all",
      timeZoneMode: "utc",
      isLoading: false,
    });
    useSavedFilterStore.getState().save(
      "Last day",
      sanitizeCriteria({
        beforeLoad: {
          levels: [...EVTX_LEVELS],
          eventIds: "",
          timeWindow: "24h",
          selectedChannels: ["Application"],
        },
        onLoad: { search: "", quickFilter: DEFAULT_QUICK_FILTER },
        afterLoad: { groupBy: [] },
      }),
    );
    render(<EventLogWorkspace />);

    // A fresh files load is at All time: Compare is offered, disabled, and the window control is
    // not shown for a saved capture.
    const compare = await screen.findByRole(
      "button",
      { name: "Compare with previous period" },
      { timeout: 10_000 },
    );
    expect(compare).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByTestId("comparison-disabled-reason")).toHaveTextContent(
      "All time has no previous period.",
    );
    expect(screen.queryByRole("combobox", { name: "Time window" })).toBeNull();

    // Apply the saved filter through the filter bar's own Saved list.
    fireEvent.click(screen.getByRole("button", { name: /^More filters/ }));
    const dialog = await screen.findByRole("dialog", { name: "More filters" });
    fireEvent.click(within(dialog).getByRole("combobox", { name: "Saved filters" }));
    fireEvent.click(await screen.findByRole("option", { name: "Last day" }));
    fireEvent.keyDown(dialog, { key: "Escape" });

    await waitFor(() => expect(useEvtxStore.getState().timeWindow).toBe("24h"));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Compare with previous period" })).not.toHaveAttribute("aria-disabled", "true"),
    );
    // The saved window is visible so the operator can change or clear it.
    const timeWindow = screen.getByRole("combobox", { name: "Time window" });
    expect(timeWindow).toBeEnabled();
    expect(timeWindow).toHaveTextContent(/^Last 24 hours/);

    fireEvent.click(screen.getByRole("button", { name: "Compare with previous period" }));
    // The previous 24 h before the capture's last 24 h, from the capture's end and not the clock.
    expect(
      await screen.findByText(
        "Comparing with 2026-08-08 12:00:00.000 to 2026-08-09 11:59:59.999 (UTC)",
        {},
        { timeout: 10_000 },
      ),
    ).toBeInTheDocument();
  }, 30_000);
});
