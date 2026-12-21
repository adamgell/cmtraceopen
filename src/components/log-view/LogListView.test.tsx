import { act, cleanup, fireEvent, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { LogListView } from "./LogListView";
import { formatLogEntryTimestamp } from "../../lib/date-time-format";
import { mergeEntries } from "../../lib/merge-entries";
import { firewallEntry } from "../../test-utils/firewall";
import { useFilterStore } from "../../stores/filter-store";
import { useLogStore } from "../../stores/log-store";
import { useMarkerStore } from "../../stores/marker-store";
import { useUiStore } from "../../stores/ui-store";
import type { LogEntry, LogSource } from "../../types/log";

const calcAutoFitWidthMock = vi.fn();

// Null means "every row is mounted", which is what the other tests assume. A
// number restricts the window to the first N rows, so a test can scroll the
// selection out of it.
const virtualWindow = vi.hoisted(() => ({ limit: null as number | null }));

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({
    count,
    estimateSize,
  }: {
    count: number;
    estimateSize: () => number;
  }) => ({
    getTotalSize: () => count * estimateSize(),
    getVirtualItems: () =>
      Array.from(
        { length: virtualWindow.limit === null ? count : Math.min(count, virtualWindow.limit) },
        (_, index) => ({
          index,
          size: estimateSize(),
          start: index * estimateSize(),
        }),
      ),
    scrollToIndex: vi.fn(),
  }),
}));

vi.mock("../../lib/column-config", async () => {
  const actual = await vi.importActual<typeof import("../../lib/column-config")>(
    "../../lib/column-config"
  );

  return {
    ...actual,
    calcAutoFitWidth: (...args: Parameters<typeof actual.calcAutoFitWidth>) =>
      calcAutoFitWidthMock(...args),
  };
});

vi.mock("./LogRow", () => ({
  LogRow: ({
    entry,
    rowDomId,
    onToggleMarker,
  }: {
    entry: LogEntry;
    rowDomId: string;
    onToggleMarker?: (filePath: string, lineId: number) => void;
  }) => (
    <div id={rowDomId} className="log-row" data-time={formatLogEntryTimestamp(entry) ?? ""}>
      <button
        aria-label={`Toggle marker ${entry.id}`}
        onClick={() => onToggleMarker?.(entry.filePath, entry.id)}
      />
      {entry.message}
    </div>
  ),
}));

vi.mock("./SectionDividerRow", () => ({
  SectionDividerRow: ({ entry }: { entry: LogEntry }) => <div>{entry.message}</div>,
}));

vi.mock("./MergeLegendBar", () => ({
  MergeLegendBar: () => null,
}));

vi.mock("../../hooks/use-context-menu", () => ({
  useContextMenu: () => ({
    showContextMenu: vi.fn(),
  }),
}));

function makeEntry(id: number, filePath: string, message = "log entry"): LogEntry {
  return {
    id,
    lineNumber: id,
    message,
    component: null,
    timestamp: 0,
    timestampDisplay: "2026-07-10 00:00:00",
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Timestamped",
    filePath,
    timezoneOffset: null,
  };
}

function getSourcePath(source: LogSource): string {
  return source.kind === "known" ? source.defaultPath : source.path;
}

function setLogViewState(
  source: LogSource,
  entries: LogEntry[],
  mode: "single-file" | "aggregate-folder"
) {
  const sourcePath = getSourcePath(source);

  useLogStore.setState({
    activeSource: source,
    sourceOpenMode: mode,
    openFilePath: mode === "single-file" ? sourcePath : null,
    selectedSourceFilePath: mode === "single-file" ? sourcePath : null,
    entries,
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

describe("LogListView", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    calcAutoFitWidthMock.mockReset();
    localStorage.clear();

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

    useUiStore.setState({
      showDetails: true,
      columnWidths: {},
      columnOrder: null,
    });
  });

  afterEach(() => {
    virtualWindow.limit = null;
    cleanup();
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
  });

  it("retries auto-sizing when a pending timer is cancelled by a dependency change", () => {
    calcAutoFitWidthMock.mockReturnValue(920);

    setLogViewState(
      { kind: "file", path: "/logs/alpha.log" },
      [makeEntry(1, "/logs/alpha.log", "first message")],
      "single-file"
    );

    render(<LogListView />);

    act(() => {
      useUiStore.setState({ logListFontSize: useUiStore.getState().logListFontSize + 1 });
    });

    act(() => {
      vi.advanceTimersByTime(100);
    });

    expect(calcAutoFitWidthMock).toHaveBeenCalledTimes(1);
    expect(useUiStore.getState().columnWidths.message).toBe(920);
  });

  it("treats each aggregate folder load as a distinct auto-size attempt", () => {
    calcAutoFitWidthMock.mockReturnValueOnce(920).mockReturnValueOnce(980);

    render(<LogListView />);

    act(() => {
      setLogViewState(
        { kind: "folder", path: "/logs/folder-a" },
        [makeEntry(1, "/logs/folder-a/a.log", "folder a")],
        "aggregate-folder"
      );
    });

    act(() => {
      vi.advanceTimersByTime(100);
    });

    expect(useUiStore.getState().columnWidths.message).toBe(920);

    act(() => {
      useUiStore.getState().resetColumnWidths();
      setLogViewState(
        { kind: "folder", path: "/logs/folder-b" },
        [makeEntry(2, "/logs/folder-b/b.log", "folder b")],
        "aggregate-folder"
      );
    });

    expect(useUiStore.getState().columnWidths.message).toBeUndefined();

    act(() => {
      vi.advanceTimersByTime(100);
    });

    expect(calcAutoFitWidthMock).toHaveBeenCalledTimes(2);
    expect(useUiStore.getState().columnWidths.message).toBe(980);
  });

  it("flushes a dirty marker when the view unmounts before the debounce", () => {
    const filePath = "/logs/unmount.log";
    const saveMarkers = vi.fn().mockResolvedValue(undefined);
    useMarkerStore.setState({ saveMarkers });
    setLogViewState(
      { kind: "file", path: filePath },
      [makeEntry(1, filePath)],
      "single-file",
    );

    const view = render(<LogListView />);
    fireEvent.click(view.getByRole("button", { name: "Toggle marker 1" }));
    expect(saveMarkers).not.toHaveBeenCalled();

    view.unmount();

    expect(saveMarkers).toHaveBeenCalledTimes(1);
    expect(saveMarkers).toHaveBeenCalledWith(filePath);
  });

  it("coalesces marker edits and does not save the flushed file again on unmount", () => {
    const filePath = "/logs/coalesced.log";
    const saveMarkers = vi.fn().mockResolvedValue(undefined);
    useMarkerStore.setState({ saveMarkers });
    setLogViewState(
      { kind: "file", path: filePath },
      [makeEntry(1, filePath)],
      "single-file",
    );

    const view = render(<LogListView />);
    const toggle = view.getByRole("button", { name: "Toggle marker 1" });
    fireEvent.click(toggle);
    fireEvent.click(toggle);
    act(() => vi.advanceTimersByTime(1_000));

    expect(saveMarkers).toHaveBeenCalledTimes(1);
    expect(saveMarkers).toHaveBeenCalledWith(filePath);
    view.unmount();
    expect(saveMarkers).toHaveBeenCalledTimes(1);
  });

  it("flushes each dirty marker file once when the view unmounts", () => {
    const firstPath = "/logs/first.log";
    const secondPath = "/logs/second.log";
    const saveMarkers = vi.fn().mockResolvedValue(undefined);
    useMarkerStore.setState({ saveMarkers });
    setLogViewState(
      { kind: "folder", path: "/logs" },
      [makeEntry(1, firstPath), makeEntry(2, secondPath)],
      "aggregate-folder",
    );

    const view = render(<LogListView />);
    fireEvent.click(view.getByRole("button", { name: "Toggle marker 1" }));
    fireEvent.click(view.getByRole("button", { name: "Toggle marker 2" }));
    view.unmount();

    expect(saveMarkers).toHaveBeenCalledTimes(2);
    expect(saveMarkers).toHaveBeenNthCalledWith(1, firstPath);
    expect(saveMarkers).toHaveBeenNthCalledWith(2, secondPath);
  });
  it("keeps unplaced merged firewall rows last in file order on descending Date/Time", () => {
    const local = ["2042-04-05 01:00:00", "2042-04-05 23:00:00"].map(
      (timestampDisplay, index) => firewallEntry({
        id: index + 1, lineNumber: index + 4, timestampDisplay, message: `local:${index + 4}`,
      }),
    );
    const entries = mergeEntries({
      app: [makeEntry(1, "/logs/app.log", "epoch"), { ...makeEntry(2, "/logs/app.log", "later"), timestamp: 5 }],
      local,
    });
    useLogStore.setState({ sourceOpenMode: "merged", entries, activeColumns: ["dateTime", "message"] });
    const view = render(<LogListView />);
    const sort = view.getByTitle("Sort by Date/Time");
    fireEvent.click(sort);
    fireEvent.click(sort);
    expect(Array.from(view.container.querySelectorAll(".log-row"), (row) => row.textContent))
      .toEqual(["later", "epoch", "local:4", "local:5"]);
    expect(view.getByText("local:4")).toHaveAttribute("data-time", local[0].timestampDisplay);
  });

  it("keeps single-file continuations with epoch zero and yearless Syslog during Date/Time sorts", () => {
    const path = "/logs/app.log";
    const literal = "Jan 15 14:30:00";
    const row = (id: number, message: string, timestamp: number | null, timestampDisplay: string | null = null) => ({
      ...makeEntry(id, path, message), timestamp, timestampDisplay,
    });
    setLogViewState({ kind: "file", path }, [
      row(0, "banner line", null),
      row(1, "epoch", 0),
      row(2, "epoch detail", null),
      row(3, "yearless", null, literal),
      row(4, "yearless detail", null),
      row(5, "later", 1_000),
    ], "single-file");
    const view = render(<LogListView />);
    const sort = view.getByTitle("Sort by Date/Time");
    const order = () => Array.from(view.container.querySelectorAll(".log-row"), (row) => row.textContent);
    fireEvent.click(sort);
    const ascending = order();
    fireEvent.click(sort);
    expect([ascending, order()]).toEqual([
      ["banner line", "epoch", "epoch detail", "later", "yearless", "yearless detail"],
      ["later", "banner line", "epoch", "epoch detail", "yearless", "yearless detail"],
    ]);
    expect(view.getByText("epoch").getAttribute("data-time")).toBeTruthy();
    expect(view.getByText("yearless")).toHaveAttribute("data-time", literal);
    for (const message of ["banner line", "epoch detail", "yearless detail"]) {
      expect(view.getByText(message)).toHaveAttribute("data-time", "");
    }
    act(() => useFilterStore.getState().setFilteredIds(new Set([0, 1, 2, 4, 5])));
    expect(view.queryByText("yearless")).toBeNull();
    expect(order()).toEqual(["later", "banner line", "epoch", "epoch detail", "yearless detail"]);
    fireEvent.click(sort);
    expect(order()).toEqual(["banner line", "epoch", "epoch detail", "later", "yearless detail"]);
  });

  it("keeps merged continuations attached when sorting by Date/Time", () => {
    const rows = (file: string, times: (number | null)[]) =>
      times.map((timestamp, index) => ({
        ...makeEntry(index + 1, `/logs/${file}.log`, `${file}:${index + 1}`),
        timestamp,
        timestampDisplay: null,
      }));
    const entries = mergeEntries({
      app: rows("app", [null, 1_000, null, 3_000, null]),
      ime: rows("ime", [-1, 0, 1_000, 2_000]),
      notes: rows("notes", [null, null]),
    });
    useLogStore.setState({
      sourceOpenMode: "merged",
      entries,
      activeColumns: ["severity", "dateTime", "message"],
    });
    const view = render(<LogListView />);
    const sort = view.getByTitle("Sort by Date/Time");
    const order = () => Array.from(view.container.querySelectorAll(".log-row"),
      (row) => row.textContent);
    const early = ["app:1", "app:2", "app:3", "ime:3"];
    const late = ["app:4", "app:5"];
    const undated = ["notes:1", "notes:2"];
    const ascending = ["ime:1", "ime:2", ...early, "ime:4", ...late, ...undated];
    const descending = [...late, "ime:4", ...early, "ime:2", "ime:1", ...undated];
    expect(order()).toEqual(ascending);
    fireEvent.click(sort);
    const first = order();
    fireEvent.click(sort);
    expect([first, order()]).toEqual([ascending, descending]);
    for (const message of ["app:1", "app:3", "app:5", ...undated]) {
      expect(view.getByText(message)).toHaveAttribute("data-time", "");
    }
    expect(view.getByText("app:2").getAttribute("data-time")).toBeTruthy();
  });

  it("names the active row when it is inside the virtual window", () => {
    virtualWindow.limit = null;
    const entries = [1, 2, 3, 4, 5].map((n) => makeEntry(n, "/logs/alpha.log"));
    setLogViewState({ kind: "file", path: "/logs/alpha.log" }, entries, "single-file");
    useLogStore.setState({ selectedId: entries[4].id });

    const { container } = render(<LogListView />);

    const active = container.querySelector("[aria-activedescendant]");
    expect(active?.getAttribute("aria-activedescendant")).toBe(
      `log-list-row-${entries[4].id}`,
    );
  });

  it("omits aria-activedescendant when the selected row is outside the virtual window", () => {
    // Only rows 0 and 1 are mounted, so row 4's element does not exist. Naming it
    // would leave a screen reader with a reference to nothing.
    virtualWindow.limit = 2;
    const entries = [1, 2, 3, 4, 5].map((n) => makeEntry(n, "/logs/alpha.log"));
    setLogViewState({ kind: "file", path: "/logs/alpha.log" }, entries, "single-file");
    useLogStore.setState({ selectedId: entries[4].id });

    const { container } = render(<LogListView />);

    expect(container.querySelector("[aria-activedescendant]")).toBeNull();
  });

});
