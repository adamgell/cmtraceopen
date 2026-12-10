import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { LogListView } from "./LogListView";
import { useFilterStore } from "../../stores/filter-store";
import { useLogStore } from "../../stores/log-store";
import { useMarkerStore } from "../../stores/marker-store";
import { useUiStore } from "../../stores/ui-store";
import type { LogEntry } from "../../types/log";

const scrollToIndex = vi.fn();

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({ count, estimateSize }: { count: number; estimateSize: () => number }) => ({
    getTotalSize: () => count * estimateSize(),
    getVirtualItems: () =>
      Array.from({ length: count }, (_, index) => ({
        index,
        size: estimateSize(),
        start: index * estimateSize(),
      })),
    scrollToIndex,
  }),
}));

const { menuItemNew, popup } = vi.hoisted(() => ({
  menuItemNew: vi.fn(async (item: { id: string }) => item),
  popup: vi.fn(async () => undefined),
}));

vi.mock("@tauri-apps/api/menu", () => ({
  MenuItem: { new: menuItemNew },
  PredefinedMenuItem: { new: vi.fn(async (item: { item: string }) => item) },
  Menu: { new: vi.fn(async () => ({ popup })) },
}));

function makeEntry(id: number, message = `Policy evaluation ${id} completed`): LogEntry {
  return {
    id,
    lineNumber: id * 10,
    message,
    component: "AppEnforce",
    timestamp: Date.parse("2026-07-26T12:00:00Z") + id * 1000,
    timestampDisplay: `2026-07-26 12:00:${String(id).padStart(2, "0")}.000`,
    severity: id === 3 ? "Error" : "Info",
    thread: 1000 + id,
    threadDisplay: String(1000 + id),
    sourceFile: null,
    format: "Ccm",
    filePath: "C:/Windows/CCM/Logs/AppEnforce.log",
    timezoneOffset: null,
  };
}

function seedEntries(count = 5) {
  useLogStore.setState({
    activeSource: { kind: "file", path: "C:/Windows/CCM/Logs/AppEnforce.log" },
    sourceOpenMode: "single-file",
    openFilePath: "C:/Windows/CCM/Logs/AppEnforce.log",
    selectedSourceFilePath: "C:/Windows/CCM/Logs/AppEnforce.log",
    entries: Array.from({ length: count }, (_, i) => makeEntry(i + 1)),
    activeColumns: ["severity", "dateTime", "message"],
    correlatedEntries: [],
    mergedTabState: null,
    selectedId: null,
    highlightText: "",
    highlightCaseSensitive: false,
    isPaused: false,
    findMatchIds: [],
    pendingScrollTarget: null,
  });
}

describe("LogListView selection and jump fixtures", () => {
  beforeEach(() => {
    scrollToIndex.mockReset();
    menuItemNew.mockClear();
    popup.mockClear();
    useLogStore.getState().clear();
    useUiStore.setState(useUiStore.getInitialState(), true);
    useFilterStore.setState(useFilterStore.getInitialState(), true);
    useMarkerStore.setState({
      markersByFile: new Map(),
      loadingFiles: new Set(),
      createdTimestamps: new Map(),
      loadMarkers: vi.fn().mockResolvedValue(undefined),
      saveMarkers: vi.fn().mockResolvedValue(undefined),
      toggleMarker: vi.fn(),
      setMarkerCategory: vi.fn(),
    });
    useUiStore.setState({ showDetails: true, showInfoPane: true, columnWidths: {}, columnOrder: null });
    seedEntries();
  });

  afterEach(() => {
    cleanup();
  });

  it("virtualizes rows and selects a clicked entry", () => {
    render(<LogListView />);
    fireEvent.click(screen.getByText("Policy evaluation 2 completed"));
    expect(useLogStore.getState().selectedId).toBe(2);
    expect(screen.getByText("Policy evaluation 2 completed").closest("[role='option']")).toHaveAttribute(
      "data-selected",
      "true",
    );
  });

  it("toggles additive selection with Ctrl/Cmd+click", () => {
    render(<LogListView />);
    fireEvent.click(screen.getByText("Policy evaluation 1 completed"));
    fireEvent.click(screen.getByText("Policy evaluation 3 completed"), { metaKey: true });
    fireEvent.click(screen.getByText("Policy evaluation 4 completed"), { ctrlKey: true });
    expect(screen.getByText("Policy evaluation 4 completed").closest("[role='option']")).toHaveAttribute(
      "data-selected",
      "true",
    );
    expect(screen.getByText("Policy evaluation 1 completed").closest("[role='option']")).toHaveStyle({
      outline: "1px solid rgba(59, 130, 246, 0.5)",
    });
  });

  it("expands a Shift-click range and excludes rows outside the range", () => {
    render(<LogListView />);
    fireEvent.click(screen.getByText("Policy evaluation 1 completed"));
    fireEvent.click(screen.getByText("Policy evaluation 3 completed"), { metaKey: true });
    fireEvent.click(screen.getByText("Policy evaluation 5 completed"), { shiftKey: true });

    expect(screen.getByText("Policy evaluation 5 completed").closest("[role='option']")).toHaveStyle({
      outline: "1px solid rgba(59, 130, 246, 0.5)",
    });
    expect(screen.getByText("Policy evaluation 3 completed").closest("[role='option']")).toHaveStyle({
      outline: "1px solid rgba(59, 130, 246, 0.5)",
    });
    expect(screen.getByText("Policy evaluation 2 completed").closest("[role='option']")).not.toHaveStyle({
      outline: "1px solid rgba(59, 130, 246, 0.5)",
    });
  });
  it.each([{ metaKey: true }, { ctrlKey: true }])(
    "selects every displayed row on select-all (%o)",
    (modifier) => {
      render(<LogListView />);
      const list = screen.getByRole("listbox", { name: "Log entries" });
      fireEvent.keyDown(list, { key: "a", ...modifier });
      for (const id of [1, 2, 3, 4, 5]) {
        expect(screen.getByText(`Policy evaluation ${id} completed`).closest("[role='option']")).toHaveStyle({
          outline: "1px solid rgba(59, 130, 246, 0.5)",
        });
      }
    },
  );

  it("consumes a matching pending scroll target and selects the exact line", () => {
    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({
        filePath: "C:/Windows/CCM/Logs/AppEnforce.log",
        lineNumber: 30,
      });
    });
    expect(useLogStore.getState().selectedId).toBe(3);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("selects the requested file's exact line in an aggregate with repeated line numbers", () => {
    const target = makeEntry(3);
    const otherFile = { ...makeEntry(2), lineNumber: 30, filePath: "C:/Windows/CCM/Logs/AppDiscovery.log" };
    useLogStore.setState({
      activeSource: { kind: "folder", path: "C:/Windows/CCM/Logs" },
      sourceOpenMode: "aggregate-folder",
      openFilePath: null,
      entries: [otherFile, target],
    });
    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({ filePath: target.filePath, lineNumber: 30 });
    });
    expect(useLogStore.getState().selectedId).toBe(target.id);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("withholds the file action when a merged row menu opens before React renders its rollover", async () => {
    const original = makeEntry(3, "Original active row");
    const active = { ...original, sourceFile: original.filePath };
    const { filePath } = active;
    const entries = [active];
    useLogStore.setState({
      sourceOpenMode: "merged",
      entries,
      mergedTabState: {
        sourceFilePaths: [filePath],
        colorAssignments: {},
        fileVisibility: { [filePath]: true },
        mergedEntries: entries,
        nextEntryId: active.id + 1,
        cacheKey: filePath,
      },
    });
    render(<LogListView />);
    const previousRow = screen.getByText(active.message);
    const replacement = { ...active, message: "Replacement active row" };

    await act(async () => {
      useLogStore.getState().resetMergedEntries(filePath, [replacement], null, {
        path: "C:/Windows/CCM/Logs/AppEnforce.lo_",
        identity: "retired-identity",
      });
      expect(useLogStore.getState().entries).not.toContain(active);
      expect(screen.queryByText(replacement.message)).toBeNull();
      fireEvent.contextMenu(previousRow);
    });

    await waitFor(() => expect(popup).toHaveBeenCalledOnce());
    expect(menuItemNew.mock.calls.map(([item]) => item.id)).toContain("copy-message");
    expect(menuItemNew.mock.calls.map(([item]) => item.id)).not.toContain("open-source-file");

    menuItemNew.mockClear();
    fireEvent.contextMenu(screen.getByText(replacement.message));
    await waitFor(() => expect(popup).toHaveBeenCalledTimes(2));
    expect(menuItemNew.mock.calls.map(([item]) => item.id)).toContain("open-source-file");
  });

  it("routes the active path to its replacement row without matching retired coordinates", () => {
    const retired = makeEntry(3, "Retired generation");
    const archivePath = "C:/Windows/CCM/Logs/AppEnforce.lo_";
    const replacement = { ...makeEntry(4, "Replacement generation"), lineNumber: retired.lineNumber };
    const { filePath, lineNumber } = retired;
    const rows = [
      { ...retired, retiredSource: { path: archivePath, identity: "archive-identity" } },
      replacement,
    ];
    useLogStore.setState({
      sourceOpenMode: "merged",
      entries: rows,
      mergedTabState: {
        sourceFilePaths: [filePath],
        colorAssignments: {},
        fileVisibility: { [filePath]: true },
        mergedEntries: rows,
        nextEntryId: replacement.id + 1,
        cacheKey: filePath,
      },
    });
    render(<LogListView />);

    act(() => useLogStore.getState().setPendingScrollTarget({ filePath, lineNumber }));
    expect(useLogStore.getState().selectedId).toBe(replacement.id);

    act(() => useLogStore.getState().setPendingScrollTarget({ filePath: archivePath, lineNumber }));
    expect(useLogStore.getState().selectedId).toBe(replacement.id);
    expect(screen.getByRole("status", { name: "Go to log line" })).toHaveTextContent("not in the current source");

    act(() => {
      useLogStore.getState().selectEntry(null);
      useLogStore.getState().setPendingScrollTarget({ filePath, lineNumber: lineNumber + 10 });
    });
    expect(useLogStore.getState().selectedId).toBeNull();
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("honors the merged tab's file visibility for exact navigation", () => {
    const target = makeEntry(3);
    const otherFile = { ...makeEntry(2), lineNumber: 30, filePath: "C:/Windows/CCM/Logs/AppDiscovery.log" };
    const rows = [otherFile, target];
    const paths = [otherFile.filePath, target.filePath];
    useLogStore.setState({
      sourceOpenMode: "merged",
      openFilePath: otherFile.filePath,
      entries: rows,
      mergedTabState: {
        sourceFilePaths: paths,
        colorAssignments: {},
        fileVisibility: { [otherFile.filePath]: true, [target.filePath]: true },
        mergedEntries: rows,
        nextEntryId: target.id + 1,
        cacheKey: paths.join("|"),
      },
    });
    render(<LogListView />);
    const requestLine = () => useLogStore.getState().setPendingScrollTarget({
      filePath: target.filePath,
      lineNumber: target.lineNumber,
    });

    act(requestLine);
    expect(useLogStore.getState().selectedId).toBe(target.id);

    act(() => useLogStore.getState().setFileVisibility(target.filePath, false));
    act(requestLine);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useLogStore.getState().selectedId).toBeNull();
    expect(screen.getByRole("status", { name: "Go to log line" })).toHaveTextContent("hidden by the current view");
  });

  it("leaves a Log Viewer target alone when showing a Timeline data source", () => {
    const target = makeEntry(3);
    const timelineRows = [target];
    const selectEntry = vi.fn();
    useLogStore.getState().setPendingScrollTarget({ filePath: target.filePath, lineNumber: target.lineNumber });

    render(<LogListView dataSource={{
      useEntries: () => timelineRows,
      useSelectedId: () => null,
      useHighlightText: () => "",
      useHighlightCaseSensitive: () => false,
      useIsPaused: () => false,
      useFindMatchIds: () => null,
      selectEntry,
    }} />);

    expect(selectEntry).not.toHaveBeenCalled();
    expect(useLogStore.getState().pendingScrollTarget).toMatchObject({ filePath: target.filePath, lineNumber: 30 });
  });

  it("reports when a target is filtered and never jumps to a nearby visible line", () => {
    useFilterStore.getState().setFilteredIds(new Set([4, 5]));
    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({
        filePath: "C:/Windows/CCM/Logs/AppEnforce.log",
        lineNumber: 30,
      });
    });
    expect(useLogStore.getState().selectedId).toBeNull();
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(screen.getByRole("status", { name: "Go to log line" })).toHaveTextContent("hidden by the current view");
  });

  it("clears an absent target before the requested source is opened later", () => {
    const previousEntries = useLogStore.getState().entries;
    const requestedPath = "C:/Windows/CCM/Logs/AppEnforce.log";
    useLogStore.setState({ openFilePath: "C:/Windows/CCM/Logs/AppDiscovery.log", entries: [] });
    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({ filePath: requestedPath, lineNumber: 30 });
    });
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(screen.getByRole("status", { name: "Go to log line" })).toHaveTextContent("not in the current source");
    act(() => {
      useLogStore.setState({ openFilePath: requestedPath, entries: previousEntries });
    });
    expect(useLogStore.getState().selectedId).toBeNull();
  });

  it("does not use a target queued against a previous snapshot of the same file", () => {
    const target = useLogStore.getState().entries[2];
    useLogStore.getState().setPendingScrollTarget({ filePath: target.filePath, lineNumber: target.lineNumber });
    useLogStore.getState().setEntries([makeEntry(3, "Reopened source")]);

    render(<LogListView />);

    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useLogStore.getState().selectedId).toBeNull();
  });

  it("disarms a jump when the unmounted viewer leaves and restores a cached entry array", () => {
    const state = useLogStore.getState();
    const cached = state.entries;
    const target = cached[2];
    state.setPendingScrollTarget({ filePath: target.filePath, lineNumber: target.lineNumber });
    state.setEntries([makeEntry(3, "A different source snapshot")]);
    state.setEntries(cached);

    render(<LogListView />);

    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(useLogStore.getState().selectedId).toBeNull();
  });

  it("waits for the active filter on the current snapshot before selecting", () => {
    const target = useLogStore.getState().entries[2];
    useFilterStore.getState().setClauses([{ field: "Message", op: "Contains", value: "Policy" }]);
    useFilterStore.getState().setFilteredIds(new Set([target.id]));
    useLogStore.getState().setEntries([makeEntry(3, "Reopened source")]);

    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({ filePath: target.filePath, lineNumber: target.lineNumber });
    });

    expect(useLogStore.getState().selectedId).toBeNull();
    expect(useLogStore.getState().pendingScrollTarget).toMatchObject({ filePath: target.filePath, lineNumber: 30 });
    expect(screen.getByRole("status", { name: "Go to log line" })).toHaveTextContent("Filters are applying");

    act(() => useFilterStore.getState().setFilteredIds(new Set([target.id])));

    expect(useLogStore.getState().selectedId).toBe(target.id);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(screen.queryByRole("status", { name: "Go to log line" })).toBeNull();
  });

  it("waits for stale Quick Stats filter IDs to clear even without filter clauses", () => {
    const target = makeEntry(3, "Reopened source");
    useFilterStore.getState().setFilteredIds(new Set([2]));
    useLogStore.getState().setEntries([target]);
    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({ filePath: target.filePath, lineNumber: target.lineNumber });
    });

    expect(useLogStore.getState().selectedId).toBeNull();
    expect(useLogStore.getState().pendingScrollTarget).toMatchObject({ filePath: target.filePath, lineNumber: 30 });
    act(() => useFilterStore.getState().setFilteredIds(null));

    expect(useLogStore.getState().selectedId).toBe(target.id);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("keeps a pending jump across a live append in the same source", () => {
    const target = useLogStore.getState().entries[2];
    useFilterStore.getState().setClauses([{ field: "Message", op: "Contains", value: "Policy" }]);
    useFilterStore.getState().setIsFiltering(true);
    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({ filePath: target.filePath, lineNumber: target.lineNumber });
      useLogStore.getState().appendEntries([makeEntry(6)]);
    });

    expect(useLogStore.getState().pendingScrollTarget).toMatchObject({ filePath: target.filePath, lineNumber: 30 });
    act(() => {
      useFilterStore.getState().setFilteredIds(new Set([target.id, 6]));
      useFilterStore.getState().setIsFiltering(false);
    });

    expect(useLogStore.getState().selectedId).toBe(target.id);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it.each([
    { source: "another file", rotatesTarget: false },
    { source: "the target file", rotatesTarget: true },
  ])("handles aggregate rollover of $source while a jump waits for filtering", ({ rotatesTarget }) => {
    const folder = "C:/Windows/CCM/Logs";
    const target = makeEntry(3);
    const otherFile = {
      ...makeEntry(2),
      filePath: `${folder}/Archive/AppEnforce.log`,
      lineNumber: target.lineNumber,
    };
    const rotated = rotatesTarget ? target : otherFile;
    const replacement = { ...rotated, message: "Policy evaluation after rollover" };
    useLogStore.setState({
      activeSource: { kind: "folder", path: folder },
      sourceOpenMode: "aggregate-folder",
      openFilePath: null,
      selectedSourceFilePath: null,
      entries: [otherFile, target],
    });
    useFilterStore.getState().setClauses([{ field: "Message", op: "Contains", value: "Policy" }]);
    useFilterStore.getState().setIsFiltering(true);
    render(<LogListView />);

    const request = { filePath: target.filePath, lineNumber: target.lineNumber };
    act(() => useLogStore.getState().setPendingScrollTarget(request));
    expect(useLogStore.getState().selectedId).toBeNull();
    expect(useLogStore.getState().pendingScrollTarget).toMatchObject(request);

    act(() => useLogStore.getState().resetAggregateEntries(rotated.filePath, [replacement]));
    const updatedRows = useLogStore.getState().entries;
    expect(updatedRows.find((entry) => entry.filePath === rotated.filePath)).toMatchObject({
      lineNumber: target.lineNumber,
      message: replacement.message,
    });
    act(() => {
      useFilterStore.getState().setFilteredIds(new Set(updatedRows.map((entry) => entry.id)));
      useFilterStore.getState().setIsFiltering(false);
    });

    expect(useLogStore.getState().selectedId).toBe(rotatesTarget ? null : target.id);
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
  });

  it("reports failure when the current filter cannot settle a pending jump", () => {
    const target = makeEntry(3);
    useFilterStore.getState().setClauses([{ field: "Message", op: "Contains", value: "Policy" }]);
    useFilterStore.getState().setIsFiltering(true);
    render(<LogListView />);
    act(() => {
      useLogStore.getState().setPendingScrollTarget({ filePath: target.filePath, lineNumber: target.lineNumber });
    });

    act(() => {
      useFilterStore.getState().setFilterError("Test filter failed");
      useFilterStore.getState().setIsFiltering(false);
    });

    expect(useLogStore.getState().selectedId).toBeNull();
    expect(useLogStore.getState().pendingScrollTarget).toBeNull();
    expect(screen.getByRole("status", { name: "Go to log line" })).toHaveTextContent("filter could not be applied");
  });

  it("follows live tail to the last row when not paused", () => {
    render(<LogListView />);
    act(() => {
      useLogStore.setState({
        entries: [...useLogStore.getState().entries, makeEntry(6)],
      });
    });
    expect(scrollToIndex).toHaveBeenCalledWith(5, { align: "end" });
  });
});
