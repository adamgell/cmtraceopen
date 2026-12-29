/**
 * The channel pane, the Add log source menu, the helper, the real loaders and the real stores
 * together. Only the Tauri bridge and the native dialog are replaced.
 *
 * This is the acceptance path of spec 8.19: a text log opened from the pane shows up in "Also
 * correlating" with its count, and the note says what the session is given.
 */
import { act, cleanup, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LogEntry, ParseResult } from "../../types/log";

const commands = vi.hoisted(() => ({ overrides: {} as Record<string, ReturnType<typeof vi.fn>> }));
const dialog = vi.hoisted(() => ({ open: vi.fn() }));

vi.mock("../../lib/commands", async (importOriginal) => {
  const original = await importOriginal<typeof import("../../lib/commands")>();
  commands.overrides = {
    getKnownLogSources: vi.fn().mockResolvedValue([]),
    inspectPathKind: vi.fn().mockResolvedValue("file"),
    listLogSourceFolder: vi.fn(),
    openLogFile: vi.fn(),
    openLogSourceFile: vi.fn(),
    parseFilesBatch: vi.fn(),
    parseRegistryFile: vi.fn(),
    allocateTailWatchEpoch: vi.fn().mockResolvedValue(2),
    startTail: vi.fn(),
    pauseTail: vi.fn().mockResolvedValue(undefined),
    resumeTail: vi.fn().mockResolvedValue(undefined),
    stopTail: vi.fn().mockResolvedValue(undefined),
  };
  return { ...original, ...commands.overrides };
});
vi.mock("@tauri-apps/plugin-dialog", () => dialog);
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(() => Promise.resolve(() => {})),
}));

const { ChannelPicker } = await import("./ChannelPicker");
const { useFileWatcher } = await import("../../hooks/use-file-watcher");
const { loadLogSource } = await import("../../lib/log-source");
const { deferred } = await import("../../test-utils/deferred");

function WatchedPicker() {
  useFileWatcher();
  return <ChannelPicker />;
}
const { useEvtxStore } = await import("./evtx-store");
const { useLogStore } = await import("../../stores/log-store");
const { useUiStore } = await import("../../stores/ui-store");
const { clearAllTabSnapshots } = await import("../../lib/tab-snapshot-cache");

function entry(filePath: string, line: number): LogEntry {
  return {
    id: line,
    lineNumber: line,
    message: `line ${line}`,
    component: null,
    timestamp: 1_000 + line,
    timestampDisplay: null,
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: "ccmutillib.cpp",
    format: "Ccm",
    filePath,
    timezoneOffset: null,
  };
}

function parsed(filePath: string, lines: number): ParseResult {
  return {
    entries: Array.from({ length: lines }, (_, index) => entry(filePath, index + 1)),
    formatDetected: "Ccm",
    parserSelection: {
      parser: "ccm",
      implementation: "ccm",
      provenance: "dedicated",
      parseQuality: "structured",
      recordFraming: "physicalLine",
      dateOrder: null,
    },
    totalLines: lines,
    parseErrors: 0,
    filePath,
    fileSize: 1,
    modifiedUnixMs: null,
    byteOffset: 0,
  };
}

const IME = "C:\\ProgramData\\Microsoft\\IntuneManagementExtension\\Logs\\IntuneManagementExtension.log";
const MSI = "C:\\Windows\\Temp\\msi-verbose.log";
const CBS = "D:\\bundle\\CBS.log";

/** Counts per file, in the section's own words. */
const LINES: Record<string, number> = { [IME]: 3, [MSI]: 1, [CBS]: 2 };

async function add(label: "Add log file\u2026" | "Add log folder\u2026", picked: unknown) {
  dialog.open.mockResolvedValueOnce(picked);
  fireEvent.click(screen.getByRole("button", { name: "Add log source\u2026" }));
  await act(async () => {
    fireEvent.click(screen.getByRole("menuitem", { name: label }));
  });
}

const section = () => screen.getByRole("region", { name: "Also correlating" });

beforeEach(() => {
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      disconnect() {}
      unobserve() {}
    },
  );
  useEvtxStore.setState({
    records: [],
    channels: [{ name: "System", eventCount: 0, sourceType: "live", enabledState: "enabled" }],
    selectedChannels: new Set<string>(),
    loadedChannels: new Set<string>(),
    sourceMode: "live",
    timeWindow: "24h",
    isLoading: false,
    loadError: null,
  } as never);
  useLogStore.getState().clear();
  clearAllTabSnapshots();
  useUiStore.setState(useUiStore.getInitialState(), true);
  useUiStore.setState({ currentPlatform: "windows", themeId: "light" });
  commands.overrides.openLogSourceFile.mockImplementation(async (source: { path: string }) =>
    parsed(source.path, LINES[source.path] ?? 1),
  );
  commands.overrides.parseFilesBatch.mockImplementation(async (paths: string[]) =>
    paths.map((path) => parsed(path, LINES[path] ?? 1)),
  );
});

afterEach(() => {
  cleanup();
  useEvtxStore.setState({ timeRange: null, filterSearch: "", filterSearchDraft: null });
  vi.unstubAllGlobals();
  clearAllTabSnapshots();
});

describe("adding a text log from the channel pane", () => {
  it("lists the new log with its entry count", async () => {
    render(<ChannelPicker />);
    expect(within(section()).queryByText(/entr/)).not.toBeInTheDocument();

    await add("Add log file\u2026", [IME]);

    expect(within(section()).getByText("IntuneManagementExtension.log")).toBeInTheDocument();
    expect(within(section()).getByText("3 entries")).toBeInTheDocument();
    expect(within(section()).getByText("Correlating: active log source only")).toBeInTheDocument();
  });

  it("makes a second log the active source: the first leaves the list, and the note says why", async () => {
    render(<ChannelPicker />);
    await add("Add log file\u2026", [IME]);
    await add("Add log file\u2026", [MSI]);

    // Spec 8.19 as written. Merging the two is a separate decision, so this pins the literal model.
    expect(within(section()).getByText("msi-verbose.log")).toBeInTheDocument();
    expect(within(section()).getByText("1 entry")).toBeInTheDocument();
    expect(within(section()).queryByText("IntuneManagementExtension.log")).not.toBeInTheDocument();
    expect(within(section()).getByText("Correlating: active log source only")).toBeInTheDocument();
  });

  it("lists every file of a multi-select, including one from another drive", async () => {
    render(<ChannelPicker />);

    await add("Add log file\u2026", [IME, MSI, CBS]);

    const list = within(section());
    expect(list.getByText("IntuneManagementExtension.log")).toBeInTheDocument();
    expect(list.getByText("msi-verbose.log")).toBeInTheDocument();
    expect(list.getByText("CBS.log")).toBeInTheDocument();
    expect(list.getAllByText(/entr/).map((node) => node.textContent)).toEqual([
      "2 entries",
      "3 entries",
      "1 entry",
    ]);
  });

  it("counts only entries inside the brush and updates a rejected add's status when cleared", async () => {
    render(<ChannelPicker />);
    await add("Add log file\u2026", [IME, MSI, CBS]);
    const pane = within(section());
    const { setTimeRange } = useEvtxStore.getState();
    act(() => { setTimeRange({ startMs: 1_002, endMs: 1_003 }); });
    await add("Add log file\u2026", ["C:\\exports\\Policy.reg"]);

    expect(pane.getByRole("alert")).toHaveTextContent("Policy.reg is a registry file");
    expect.soft(pane.getByRole("status")).toHaveTextContent("2 text logs are now correlated.");
    expect.soft(pane.queryByTitle(MSI)).not.toBeInTheDocument();
    expect.soft(pane.getByTitle(IME)).toHaveTextContent("1 entry");
    expect.soft(pane.getByTitle(CBS)).toHaveTextContent("1 entry");

    act(() => { setTimeRange(null); });
    expect(pane.getByRole("status")).toHaveTextContent("3 text logs are now correlated.");
    expect(pane.getByTitle(IME)).toHaveTextContent("3 entries");
    expect(pane.getByTitle(MSI)).toHaveTextContent("1 entry");
    expect(pane.getByTitle(CBS)).toHaveTextContent("2 entries");
  });

  it("lists only logs matched by the applied source query", async () => {
    render(<ChannelPicker />);
    await add("Add log file\u2026", [IME, CBS]);
    const pane = within(section());
    act(() => useEvtxStore.getState().setFilterSearch("source:cbs.log"));
    expect(pane.getByTitle(CBS)).toHaveTextContent("2 entries");
    expect(pane.queryByTitle(IME)).not.toBeInTheDocument();
  });

  it("counts the retired file separately from its active log before and after clearing a source query", async () => {
    const active = "C:\\Logs\\app.log";
    const retired = `${active}.1`;
    useLogStore.setState({
      sourceOpenMode: "merged",
      entries: [
        { ...entry(active, 1), retiredSource: { path: retired, identity: "test-archive" } },
        entry(active, 2),
      ],
    });
    const { setFilterSearch } = useEvtxStore.getState();
    setFilterSearch("source:app.log.1");
    render(<ChannelPicker />);
    await add("Add log file\u2026", ["C:\\exports\\Policy.reg"]);
    const pane = within(section());
    expect(pane.getByRole("status")).toHaveTextContent("1 text log is now correlated.");
    expect.soft(pane.queryByTitle(active)).not.toBeInTheDocument();
    expect.soft(pane.queryByText("app.log.1")).toBeInTheDocument();
    expect.soft(pane.queryByTitle(retired)?.textContent).toContain("1 entry");

    act(() => setFilterSearch(""));
    expect.soft(pane.getByRole("status")).toHaveTextContent("2 text logs are now correlated.");
    expect.soft(pane.queryByTitle(active)?.textContent).toContain("1 entry");
    expect.soft(pane.queryByTitle(retired)?.textContent).toContain("1 entry");
  });

  it("does not count a rotated file as an open tab included in the merge", () => {
    const { openTabs, activeTabIndex } = useUiStore.getState();
    const tabs = ["app.log", "b.log", "app.log.1"].map((fileName) => ({
      id: fileName, fileName, filePath: `c:/LOGS/${fileName}`, fileKind: "log" as const,
      scrollPosition: 0, selectedLineId: null, sourceContext: null,
    }));
    const active = "C:\\Logs\\app.log";
    const retired = `${active}.1`;
    useLogStore.setState({
      sourceOpenMode: "merged",
      entries: [
        { ...entry(active, 1), retiredSource: { path: retired, identity: "test-archive" } },
        entry(active, 2), entry("C:\\Logs\\b.log", 3),
      ],
    });
    try {
      useUiStore.setState({ openTabs: tabs, activeTabIndex: 0 });
      render(<ChannelPicker />);
      const pane = within(section());
      expect(pane.getByTitle(retired)).toHaveTextContent("1 entry");
      expect.soft(pane.getByText(/^Correlating:/)).toHaveTextContent("Correlating: selected logs only");

      act(() => useUiStore.setState({ openTabs: tabs.slice(0, 2) }));
      expect(pane.getByText(/^Correlating:/)).toHaveTextContent("Correlating: all open logs");
      expect(pane.getByTitle(retired)).toHaveTextContent("1 entry");
    } finally {
      act(() => useUiStore.setState({ openTabs, activeTabIndex }));
    }
  });

  it("announces the failed add and still lists the earlier correlated log", async () => {
    render(<ChannelPicker />);
    await add("Add log file\u2026", [IME]);
    commands.overrides.openLogSourceFile.mockRejectedValueOnce(new Error("The file is locked."));

    await add("Add log file\u2026", [MSI]);

    expect(within(section()).getByRole("alert").textContent).toBe(
      "Could not add msi-verbose.log: The file is locked.",
    );
    expect(within(section()).getByRole("status")).toHaveTextContent("1 text log is now correlated.");
    expect(within(section()).getByText("IntuneManagementExtension.log")).toBeInTheDocument();
    expect(within(section()).getByText("3 entries")).toBeInTheDocument();
  });

  function mockAliasFolder(cbsWatch: { firewallSessionId: string } | { ordinaryTailSeed: string }) {
    const folder = "D:\\bundle";
    const oldPath = CBS.toUpperCase();
    useLogStore.getState().registerFirewallSource({
      ...parsed(oldPath, 2), firewallSessionId: "existing-firewall",
    });
    expect(useLogStore.getState().beginFirewallWatch(oldPath, 1)).toBeDefined();
    commands.overrides.listLogSourceFolder.mockResolvedValueOnce({
      entries: ["msi-verbose.log", "CBS.log", "Dns.EVTX"].map((name) => ({
        name, path: `${folder}\\${name}`, isDir: false,
      })),
    });
    commands.overrides.parseFilesBatch.mockImplementationOnce(async (paths: string[]) =>
      paths.map((path) => ({
        ...parsed(path, LINES[path] ?? 1),
        ...(path === CBS ? cbsWatch : { ordinaryTailSeed: path }),
      })),
    );
    return folder;
  }

  it.each(["epoch", "listener"])("reports a rejected %s before folder watches start", async (pending) => {
    const folder = mockAliasFolder({ firewallSessionId: "fresh-firewall" });
    const ready = deferred<never>();
    if (pending === "epoch") {
      commands.overrides.allocateTailWatchEpoch.mockReturnValueOnce(ready.promise);
    } else {
      const { listen } = await import("@tauri-apps/api/event");
      vi.mocked(listen).mockReturnValueOnce(ready.promise);
    }
    renderHook(useFileWatcher);
    render(<ChannelPicker />);
    await add("Add log folder\u2026", folder);
    const pane = within(section());
    const status = pane.getByRole("status");
    await waitFor(() => expect(status).toHaveTextContent("Not read: Dns.EVTX."));
    expect(status).not.toHaveTextContent("Live updates");
    expect(useLogStore.getState().firewallSources[CBS.toUpperCase()]).toMatchObject({ active: false, displaced: true });
    expect(useLogStore.getState().firewallSources[CBS]).toMatchObject({ active: false, sessionId: "fresh-firewall" });
    const other = `${folder}\\msi-verbose.log`;
    if (pending === "listener") {
      act(() => useLogStore.getState().beginOrdinaryWatches(new Map([[other, 5]])));
    }
    const before = useLogStore.getState();
    expect(before.sourceStatus.kind).toBe("loaded");
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      await act(async () => { ready.reject(new Error("private native diagnostic")); });
    } finally {
      error.mockRestore();
    }

    const after = useLogStore.getState();
    expect(commands.overrides.startTail).not.toHaveBeenCalled();
    expect(after.entries).toBe(before.entries);
    expect(after.ordinaryWatchEpochs).toEqual(before.ordinaryWatchEpochs);
    expect(after.firewallSources).toEqual(before.firewallSources);
    const notice = pending === "epoch"
      ? "Live updates did not start for msi-verbose.log, CBS.log. Reopen the affected logs to resume."
      : "Live updates did not start for CBS.log. Restart CMTrace Open, then reopen the log.";
    expect.soft(after.sourceStatus).toEqual({
      ...before.sourceStatus, detail: `${before.sourceStatus.detail} ${notice}`,
    });
    expect(status).toHaveTextContent(notice);
    expect(status).toHaveTextContent("Not read: Dns.EVTX.");
    expect(status).toHaveTextContent("2 text logs are now correlated.");
    expect(status).not.toHaveTextContent(/bundle|private native diagnostic|Parsed in/i);
    expect(pane.getByRole("alert")).toBeEmptyDOMElement();
  });

  it.each(["dismiss", "replace"])("announces a late watch rejection until %s", async (action) => {
    const folder = mockAliasFolder({ ordinaryTailSeed: CBS });
    const start = deferred<void>();
    commands.overrides.startTail.mockImplementation((path: string) =>
      path === CBS ? start.promise : Promise.resolve(),
    );
    render(<WatchedPicker />);
    await add("Add log folder\u2026", folder);

    const pane = within(section());
    const status = pane.getByRole("status");
    await waitFor(() => {
      expect(status).toHaveTextContent("Not read: Dns.EVTX.");
      expect(useLogStore.getState().ordinaryWatchEpochs.has(CBS)).toBe(true);
    });
    expect(status).toHaveTextContent("2 text logs are now correlated.");
    expect(status).not.toHaveTextContent("Live updates");
    const dismiss = pane.getByRole("button", { name: "Dismiss" });
    dismiss.focus();

    await act(async () => { start.reject(new Error("private native diagnostic")); });

    expect(useLogStore.getState().ordinaryWatchEpochs.has(CBS)).toBe(false);
    expect(status).toHaveTextContent("Live updates did not start for CBS.log. Reopen the log to resume.");
    expect(status).not.toHaveTextContent(/msi-verbose|bundle|private native diagnostic|Parsed in/i);
    expect(status).toHaveTextContent("Not read: Dns.EVTX.");
    expect(status).toHaveTextContent("2 text logs are now correlated.");
    expect(pane.getByRole("alert")).toBeEmptyDOMElement();
    expect(dismiss).toHaveFocus();

    if (action === "dismiss") {
      const { sourceStatus } = useLogStore.getState();
      expect(sourceStatus.detail).toContain("Parsed in");
      fireEvent.click(dismiss);
      expect(status).toBeEmptyDOMElement();
      expect(useLogStore.getState().sourceStatus).toEqual(sourceStatus);
      expect(pane.getByRole("button", { name: "Add log source\u2026" })).toHaveFocus();
    } else {
      await act(async () => { await loadLogSource({ kind: "file", path: IME }); });
      expect(pane.getByText("IntuneManagementExtension.log")).toBeInTheDocument();
      expect(pane.getByRole("status")).not.toHaveTextContent("Live updates");
    }
  });

  it("announces a failed start again after reopening a log with no add notice", async () => {
    renderHook(useFileWatcher);
    const { rerender } = render(<ChannelPicker />);
    for (const epoch of [3, 4]) {
      const pane = within(section());
      const status = pane.getByRole("status");
      const start = deferred<void>();
      commands.overrides.allocateTailWatchEpoch.mockResolvedValueOnce(epoch);
      commands.overrides.openLogSourceFile.mockResolvedValueOnce({
        ...parsed(CBS, 2), ordinaryTailSeed: `seed-${epoch}`,
      });
      commands.overrides.startTail.mockReturnValueOnce(start.promise);
      await add("Add log file\u2026", [CBS]);
      await waitFor(() => expect(useLogStore.getState().ordinaryWatchEpochs.get(CBS)).toBe(epoch));
      expect(status).toBeEmptyDOMElement();

      await act(async () => { start.reject(new Error("private native diagnostic")); });

      expect(status).toHaveTextContent("Live updates did not start for CBS.log.");
      expect(status).toHaveTextContent("1 text log is now correlated.");
      const { sourceStatus } = useLogStore.getState();
      expect(sourceStatus.detail).toContain("Live updates did not start for CBS.log.");
      fireEvent.click(pane.getByRole("button", { name: "Dismiss" }));
      expect(status).toBeEmptyDOMElement();

      rerender(<ChannelPicker key={epoch} />);
      expect(status).not.toBeInTheDocument();
      expect(within(section()).getByRole("status")).toBeEmptyDOMElement();
      expect(within(section()).queryByRole("button", { name: "Dismiss" })).not.toBeInTheDocument();
      expect(useLogStore.getState().sourceStatus).toEqual(sourceStatus);
    }
  });

  it("refuses a registry file before anything loads", async () => {
    render(<ChannelPicker />);

    await add("Add log file\u2026", ["C:\\exports\\Policy.reg"]);

    expect(screen.getByRole("alert")).toHaveTextContent("Policy.reg is a registry file");
    expect(commands.overrides.openLogSourceFile).not.toHaveBeenCalled();
    expect(useLogStore.getState().entries).toEqual([]);
  });
});
