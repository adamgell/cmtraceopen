import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as tauriCore from "@tauri-apps/api/core";
import { StrictMode } from "react";
import type { FilterClause } from "../dialogs/FilterDialog";
import { deferred } from "../../test-utils/deferred";

const logRenderer = vi.hoisted(() => ({ throws: false }));
const diffRenderer = vi.hoisted(() => ({ throws: false }));
vi.mock("../log-view/LogListView", () => ({
  LogListView: () => {
    const filePath = useLogStore((state) => state.openFilePath);
    if (logRenderer.throws || filePath === "/logs/broken.log") {
      throw new Error("log rendering failed");
    }
    return <div>log content</div>;
  },
}));

vi.mock("../registry-view/RegistryViewer", () => ({
  RegistryViewer: () => {
    const filePath = useRegistryStore((state) => state.registryData?.filePath);
    if (filePath === "/logs/broken.reg") throw new Error("registry rendering failed");
    return <div>registry content</div>;
  },
}));

vi.mock("../log-view/DiffView", () => ({
  DiffView: () => {
    const diffState = useLogStore((state) => state.diffState);
    if (diffRenderer.throws) throw new Error("comparison rendering failed");
    return diffState ? <div>comparison content</div> : null;
  },
}));

// The status bar and workspaces lazily subscribe to native events; this test
// only exercises view routing.
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

// jsdom has no OS plugin; the toolbar maps the host platform to a workspace set.
vi.mock("@tauri-apps/plugin-os", () => ({
  platform: () => "macos",
}));

// The drag-drop hook binds to a native window that does not exist in jsdom.
vi.mock("@tauri-apps/api/webviewWindow", () => ({
  getCurrentWebviewWindow: () => ({
    onDragDropEvent: vi.fn().mockResolvedValue(() => undefined),
  }),
}));

import { AppShell } from "./AppShell";
import { useLogStore } from "../../stores/log-store";
import { useFilterStore } from "../../stores/filter-store";
import { useUiStore } from "../../stores/ui-store";
import * as logSource from "../../lib/log-source";
import { useRegistryStore } from "../../stores/registry-store";
import { clearAllTabSnapshots, setCachedTabSnapshot } from "../../lib/tab-snapshot-cache";

const comparisonA = { filePath: "/logs/a.log", label: "a.log" };
const comparisonB = { filePath: "/logs/b.log", label: "b.log" };

function createComparison() {
  for (const source of [comparisonA, comparisonB]) {
    setCachedTabSnapshot(source.filePath, {
      entries: [], formatDetected: null, parserSelection: null,
      totalLines: 0, byteOffset: 0, selectedSourceFilePath: source.filePath,
      sourceOpenMode: "single-file", activeColumns: [],
    });
  }
  useLogStore.getState().createDiff(comparisonA, comparisonB);
}

describe("AppShell workspace routing", () => {
  beforeEach(() => {
    logRenderer.throws = false;
    diffRenderer.throws = false;
    clearAllTabSnapshots();
    vi.spyOn(logSource, "switchToTab").mockResolvedValue(undefined);
    vi.stubGlobal("ResizeObserver", class {
      observe() {}
      disconnect() {}
    });
    useLogStore.getState().clear();
    useFilterStore.getState().clearFilter();
    useRegistryStore.getState().clear();
    useUiStore.setState(useUiStore.getInitialState(), true);
    useUiStore.setState({ currentPlatform: "macos" });
  });

  it("applies an identical set of fresh clauses to the current navigation snapshot", async () => {
    const invoke = vi.spyOn(tauriCore, "invoke").mockImplementation(async (command) =>
      command === "apply_filter" ? [7] : undefined
    );
    const clauses: FilterClause[] = [{ field: "Message", op: "Contains", value: "Policy" }];
    useFilterStore.getState().setClauses(clauses);
    await act(async () => { render(<AppShell />); });
    expect(useFilterStore.getState().filteredInput?.clauses).toBe(clauses);

    const reapplied = clauses.map((clause) => ({ ...clause }));
    await act(async () => useFilterStore.getState().setClauses(reapplied));

    expect(useFilterStore.getState().filteredInput?.clauses).toBe(reapplied);
    expect(invoke.mock.calls.filter(([command]) => command === "apply_filter")).toHaveLength(2);
  });

  it("releases a pending filter when revisiting a completed source snapshot", async () => {
    const firstFilter = deferred<number[]>();
    const otherFilter = deferred<number[]>();
    const refreshedOtherFilter = deferred<number[]>();
    const responses = [firstFilter, otherFilter, refreshedOtherFilter];
    let requests = 0;
    vi.spyOn(tauriCore, "invoke").mockImplementation((command) => {
      if (command !== "apply_filter") return Promise.resolve(undefined);
      const response = responses[requests];
      if (!response) throw new Error("Unexpected filter request");
      requests += 1;
      return response.promise;
    });
    const firstEntries = useLogStore.getState().entries;
    const otherEntries: typeof firstEntries = [];
    const clauses: FilterClause[] = [{ field: "Message", op: "Contains", value: "Policy" }];
    useFilterStore.getState().setClauses(clauses);

    await act(async () => { render(<StrictMode><AppShell /></StrictMode>); });
    expect(requests).toBe(1);
    await act(async () => firstFilter.resolve([]));
    const completed = useFilterStore.getState();
    expect(completed.filteredInput?.entries).toBe(firstEntries);

    await act(async () => useLogStore.getState().setEntries(otherEntries));
    expect(requests).toBe(2);
    expect(useFilterStore.getState().isFiltering).toBe(true);

    await act(async () => useLogStore.getState().setEntries(firstEntries));
    expect(useFilterStore.getState().isFiltering).toBe(false);
    expect(useFilterStore.getState().filteredInput).toBe(completed.filteredInput);
    expect(useFilterStore.getState().filteredIds).toBe(completed.filteredIds);

    await act(async () => useLogStore.getState().setEntries(otherEntries));
    expect(requests).toBe(3);

    await act(async () => otherFilter.resolve([8]));
    expect(useFilterStore.getState().isFiltering).toBe(true);
    expect(useFilterStore.getState().filteredInput).toBe(completed.filteredInput);
    expect(useFilterStore.getState().filteredIds).toBe(completed.filteredIds);

    await act(async () => refreshedOtherFilter.resolve([9]));
    expect(useFilterStore.getState().isFiltering).toBe(false);
    expect(useFilterStore.getState().filteredInput?.entries).toBe(otherEntries);
    expect(useFilterStore.getState().filteredIds).toEqual(new Set([9]));
  });

  it("clears an unrelated filter error when revisiting a completed source snapshot", async () => {
    const otherFilter = deferred<number[]>();
    const responses = [Promise.resolve([7]), otherFilter.promise];
    let requests = 0;
    vi.spyOn(tauriCore, "invoke").mockImplementation((command) => {
      if (command !== "apply_filter") return Promise.resolve(undefined);
      const response = responses[requests++];
      if (!response) throw new Error("Unexpected filter request");
      return response;
    });
    const firstEntries = useLogStore.getState().entries;
    const otherEntries: typeof firstEntries = [];
    const clauses: FilterClause[] = [{ field: "Message", op: "Contains", value: "Policy" }];
    useFilterStore.getState().setClauses(clauses);

    await act(async () => { render(<AppShell />); });
    const completed = useFilterStore.getState();
    expect(completed.filteredInput?.entries).toBe(firstEntries);

    await act(async () => useLogStore.getState().setEntries(otherEntries));
    await act(async () => otherFilter.reject(new Error("Other log filter failed")));
    expect(useFilterStore.getState().filterError).toBe("Other log filter failed");
    expect(useFilterStore.getState().filterErrorInput?.entries).toBe(otherEntries);

    await act(async () => useLogStore.getState().setEntries(firstEntries));
    expect(useFilterStore.getState().filteredIds).toBe(completed.filteredIds);
    expect(useFilterStore.getState().filterError).toBeNull();
    expect(useFilterStore.getState().filterErrorInput).toBeNull();
    expect(requests).toBe(2);
  });

  it("does not restore a filter from an IPC response that settles after Clear", async () => {
    let finishFilter: (ids: number[]) => void = () => {};
    const pending = new Promise<number[]>((resolve) => { finishFilter = resolve; });
    vi.spyOn(tauriCore, "invoke").mockImplementation((command) =>
      command === "apply_filter" ? pending : Promise.resolve(undefined)
    );
    useFilterStore.getState().setClauses([{ field: "Message", op: "Contains", value: "Policy" }]);
    await act(async () => { render(<AppShell />); });
    expect(useFilterStore.getState().isFiltering).toBe(true);

    await act(async () => useFilterStore.getState().clearFilter());
    await act(async () => finishFilter([7]));

    expect(useFilterStore.getState().filteredIds).toBeNull();
    expect(useFilterStore.getState().filteredInput).toBeNull();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    clearAllTabSnapshots();
  });

  it("contains a failed log renderer and recovers when switching workspace", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    logRenderer.throws = true;
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");
    await act(async () => useUiStore.getState().setActiveWorkspace("macos-jamf"));
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
  });

  it("recovers by opening another file in the log-only workspace", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    useUiStore.getState().setEnabledWorkspaces(["log"]);
    useLogStore.getState().setOpenFilePath("/logs/broken.log");
    useUiStore.getState().openTab("/logs/broken.log", "broken.log");
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");
    expect(screen.getByRole("alert").textContent).toContain("Open another file");

    await act(async () => {
      // File loading publishes the new source before opening its tab.
      useLogStore.getState().setOpenFilePath("/logs/healthy.log");
      useUiStore.getState().openTab("/logs/healthy.log", "healthy.log");
    });

    expect(useUiStore.getState().activeView).toBe("log");
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("log content")).toBeTruthy();
  });

  it("recovers after a healthy tab finishes loading without changing workspace", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    useUiStore.getState().openTab("/logs/healthy.log", "healthy.log");
    useUiStore.getState().openTab("/logs/broken.log", "broken.log");
    useLogStore.getState().setOpenFilePath("/logs/broken.log");
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");

    await act(async () => useUiStore.getState().switchTab(0));
    // A tab selection precedes the async loader replacing the broken source.
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");
    await act(async () => useLogStore.getState().setOpenFilePath("/logs/healthy.log"));

    expect(useUiStore.getState().activeView).toBe("log");
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("log content")).toBeTruthy();

    await act(async () => {
      useUiStore.getState().switchTab(1);
      useLogStore.getState().setOpenFilePath("/logs/broken.log");
    });
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");
    await act(async () => {
      useUiStore.getState().switchTab(0);
      useLogStore.getState().setOpenFilePath("/logs/healthy.log");
    });
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("log content")).toBeTruthy();
  });

  it("recovers when closing the failed file in the log-only workspace", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    useUiStore.getState().setEnabledWorkspaces(["log"]);
    useLogStore.getState().setOpenFilePath("/logs/broken.log");
    useUiStore.getState().openTab("/logs/broken.log", "broken.log");
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");

    await act(async () => useUiStore.getState().closeTab(0));

    expect(useUiStore.getState().activeView).toBe("log");
    expect(useUiStore.getState().openTabs).toHaveLength(0);
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("log content")).toBeTruthy();
  });

  it("loads a healthy successor when closing the failed first tab", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.mocked(logSource.switchToTab).mockImplementation(async (filePath) => {
      // Model completion of the native file read after tab selection.
      await Promise.resolve();
      useLogStore.getState().setOpenFilePath(filePath);
    });
    useUiStore.getState().setEnabledWorkspaces(["log"]);
    useUiStore.getState().openTab("/logs/broken.log", "broken.log");
    useUiStore.getState().openTab("/logs/healthy.log", "healthy.log");
    useUiStore.getState().switchTab(0);
    useLogStore.getState().setOpenFilePath("/logs/broken.log");
    await act(async () => { render(<AppShell />); });
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");

    await act(async () => useUiStore.getState().closeTab(0));

    expect(useUiStore.getState().activeView).toBe("log");
    expect(useUiStore.getState().activeTabIndex).toBe(0);
    expect(useLogStore.getState().openFilePath).toBe("/logs/healthy.log");
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("log content")).toBeTruthy();
  });

  it("recovers when registry data arrives after the selected file changes", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const registryData = {
      keys: [], filePath: "/logs/broken.reg", fileSize: 0,
      totalKeys: 0, totalValues: 0, parseErrors: 0,
    };
    useRegistryStore.getState().setRegistryData(registryData);
    useUiStore.getState().setEnabledWorkspaces(["log"]);
    useUiStore.getState().openTab("/logs/healthy.reg", "healthy.reg", null, "registry");
    useUiStore.getState().openTab("/logs/broken.reg", "broken.reg", null, "registry");
    useLogStore.getState().setOpenFilePath("/logs/broken.reg");
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("registry rendering failed");

    await act(async () => {
      useUiStore.getState().switchTab(0);
      // Registry tab loading publishes the path before awaiting its data.
      useLogStore.getState().setOpenFilePath("/logs/healthy.reg");
    });
    expect(screen.getByRole("alert").textContent).toContain("registry rendering failed");
    await act(async () => {
      useRegistryStore.getState().setRegistryData({ ...registryData, filePath: "/logs/healthy.reg" });
    });

    expect(useUiStore.getState().activeView).toBe("log");
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("registry content")).toBeTruthy();
  });

  it("recovers when recreating a failed comparison with the same sources", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    diffRenderer.throws = true;
    createComparison();
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("comparison rendering failed");

    // A replacement that still fails must remain contained, without a retry loop.
    await act(async () => createComparison());
    expect(screen.getByRole("alert").textContent).toContain("comparison rendering failed");
    diffRenderer.throws = false;
    await act(async () => createComparison());

    expect(useLogStore.getState().openFilePath).toBeNull();
    expect(useUiStore.getState().activeView).toBe("log");
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("comparison content")).toBeTruthy();
  });

  it("recovers when closing a failed comparison", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    diffRenderer.throws = true;
    createComparison();
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("comparison rendering failed");

    await act(async () => useLogStore.getState().closeDiff());

    expect(useLogStore.getState().openFilePath).toBeNull();
    expect(useLogStore.getState().diffState).toBeNull();
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("log content")).toBeTruthy();
  });

  it("recovers a failed log renderer when creating a comparison", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    logRenderer.throws = true;
    render(<AppShell />);
    expect(screen.getByRole("alert").textContent).toContain("log rendering failed");

    await act(async () => createComparison());

    expect(useLogStore.getState().openFilePath).toBeNull();
    expect(screen.queryByTestId("workspace-error-boundary")).toBeNull();
    expect(screen.getByText("comparison content")).toBeTruthy();
  });

  it("keeps the macOS JAMF workspace active when a log opens from its log list", async () => {
    useUiStore.getState().setActiveWorkspace("macos-jamf");
    render(<AppShell />);

    // A file selected in the workspace's own log list loads it and opens a tab.
    await act(async () => {
      useUiStore
        .getState()
        .openTab("/var/log/jamf/install.log", "install.log");
    });

    const state = useUiStore.getState();
    expect(state.openTabs).toHaveLength(1);
    expect(state.activeWorkspace).toBe("macos-jamf");
    expect(state.activeView).toBe("macos-jamf");
  });
});
