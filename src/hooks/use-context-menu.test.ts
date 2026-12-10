import { describe, expect, it, vi, beforeEach } from "vitest";
import type { LogEntry } from "../types/log";

const menuItemNew = vi.hoisted(
  () => vi.fn(async (opts: { id: string; text: string; action?: () => void }) => opts),
);
const predefinedNew = vi.hoisted(() => vi.fn(async (opts: { item: string }) => opts));
const menuNew = vi.hoisted(() =>
  vi.fn(async ({ items }: { items: unknown[] }) => ({
    items,
    popup: vi.fn(async () => undefined),
  })),
);

vi.mock("@tauri-apps/api/menu", () => ({
  MenuItem: { new: menuItemNew },
  PredefinedMenuItem: { new: predefinedNew },
  Menu: { new: menuNew },
}));

const writeText = vi.hoisted(() => vi.fn(async (_text: string) => undefined));

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({
  writeText,
}));

const invoke = vi.hoisted(() => vi.fn(async (_command: string, _payload: unknown) => undefined));

vi.mock("@tauri-apps/api/core", () => ({ invoke }));

import { useContextMenu } from "./use-context-menu";
import { act, renderHook, waitFor } from "@testing-library/react";
import { useLogStore } from "../stores/log-store";
import { useFilterStore } from "../stores/filter-store";
import { useMarkerStore } from "../stores/marker-store";

function entry(overrides: Partial<LogEntry> = {}): LogEntry {
  return {
    id: 4,
    lineNumber: 40,
    message: "Install failed 0x80070005 for app Contoso VPN",
    component: "AppEnforce",
    timestamp: Date.parse("2026-07-26T12:00:03Z"),
    timestampDisplay: "2026-07-26 12:00:03.000",
    severity: "Error",
    thread: 1004,
    threadDisplay: "1004",
    sourceFile: "appexecmgr.cpp",
    format: "Ccm",
    filePath: "C:/Windows/CCM/Logs/AppEnforce.log",
    timezoneOffset: null,
    errorCodeSpans: [
      {
        start: 15,
        end: 25,
        codeHex: "0x80070005",
        codeDecimal: "2147942405",
        description: "Access is denied.",
        category: "Win32",
        outcome: "failure",
      },
    ],
    ...overrides,
  };
}

function seedMergedRows(entries: LogEntry[]) {
  const paths = [...new Set(entries.map((row) => row.filePath))];
  useLogStore.setState({
    sourceOpenMode: "merged",
    entries,
    mergedTabState: {
      sourceFilePaths: paths,
      colorAssignments: {},
      fileVisibility: Object.fromEntries(paths.map((path) => [path, true])),
      mergedEntries: entries,
      nextEntryId: Math.max(...entries.map((row) => row.id)) + 1,
      cacheKey: paths.join(","),
    },
  });
}

describe("useContextMenu", () => {
  beforeEach(() => {
    menuItemNew.mockClear();
    predefinedNew.mockClear();
    menuNew.mockClear();
    writeText.mockClear();
    invoke.mockClear();
    useLogStore.getState().clear();
    useFilterStore.getState().clearFilter();
    useMarkerStore.setState({
      markersByFile: new Map(),
      categories: [
        { id: "bug", label: "Bug", color: "#ef4444" },
        { id: "investigate", label: "Investigate", color: "#60a5fa" },
        { id: "confirmed", label: "Confirmed", color: "#4ade80" },
      ],
    });
  });

  it("builds copy, filter, jump, marker, error lookup, and reveal items", async () => {
    const { result } = renderHook(() => useContextMenu(false));
    await result.current.showContextMenu(entry(), {
      preventDefault: vi.fn(),
    } as unknown as React.MouseEvent);

    const labels = menuItemNew.mock.calls.map((call) => call[0].text);
    expect(labels).toEqual(
      expect.arrayContaining([
        "Copy Line",
        "Copy Message",
        "Copy Timestamp",
        "Jump to Line…",
        "Mark as Bug",
        "Mark as Investigate",
        "Mark as Confirmed",
        "Error Lookup: 0x80070005",
        "Open Source File",
      ]),
    );
    expect(labels.some((label) => label.startsWith("Include:"))).toBe(true);
    expect(labels.some((label) => label.startsWith("Exclude:"))).toBe(true);
    expect(menuNew).toHaveBeenCalled();
  });

  it("withholds Open Source File for a retired row while preserving the active row's action", async () => {
    const activePath = "C:/Windows/CCM/Logs/AppEnforce.log";
    const active = entry({ sourceFile: activePath });
    const retired = entry({
      sourceFile: activePath,
      retiredSource: { path: "C:/Windows/CCM/Logs/AppEnforce.lo_", identity: "retired-identity" },
    });
    const { result } = renderHook(() => useContextMenu(false));
    const event = { preventDefault: vi.fn() } as unknown as React.MouseEvent;

    await result.current.showContextMenu(retired, event);
    expect(menuItemNew.mock.calls.map(([item]) => item.id)).not.toContain("open-source-file");
    expect(menuItemNew.mock.calls.map(([item]) => item.id)).toContain("copy-message");

    menuItemNew.mockClear();
    await result.current.showContextMenu(active, event);
    const open = menuItemNew.mock.calls.find(([item]) => item.id === "open-source-file")?.[0];
    expect(open?.action).toBeTypeOf("function");
    open?.action?.();
    expect(invoke).toHaveBeenCalledWith("reveal_in_file_manager", { path: activePath });
  });

  it("ignores a previously opened row menu after that merged row retires", async () => {
    const active = entry({ sourceFile: "C:/Windows/CCM/Logs/AppEnforce.log" });
    const path = active.filePath;
    seedMergedRows([active]);
    const { result } = renderHook(() => useContextMenu(true));
    await result.current.showContextMenu(active, { preventDefault: vi.fn() } as unknown as React.MouseEvent);
    const open = menuItemNew.mock.calls.find(([item]) => item.id === "open-source-file")?.[0];
    expect(open?.action).toBeTypeOf("function");

    act(() => useLogStore.getState().resetMergedEntries(path, [], null, {
      path: "C:/Windows/CCM/Logs/AppEnforce.lo_",
      identity: "retired-identity",
    }));
    expect(useLogStore.getState().entries[0].retiredSource?.identity).toBe("retired-identity");
    open?.action?.();
    expect(invoke).not.toHaveBeenCalled();
  });

  it("reveals a merged source after its current row receives a continuation", async () => {
    const active = entry({ sourceFile: "C:/Windows/CCM/Logs/AppEnforce.log" });
    seedMergedRows([active]);
    const { result } = renderHook(() => useContextMenu(true));
    await result.current.showContextMenu(active, { preventDefault: vi.fn() } as unknown as React.MouseEvent);
    const open = menuItemNew.mock.calls.find(([item]) => item.id === "open-source-file")?.[0];
    expect(open?.action).toBeTypeOf("function");

    act(() => useLogStore.getState().amendMergedEntry(active.filePath, {
      entryId: active.id,
      entryLineNumber: active.lineNumber,
      continuationStartLine: active.lineNumber + 1,
      continuationEndLine: active.lineNumber + 1,
      messageUtf16Start: active.message.length,
      messageSuffix: "\ncontinued",
      errorCodeSpans: [],
    }));
    expect(useLogStore.getState().entries[0].message).toContain("\ncontinued");
    open?.action?.();
    expect(invoke).toHaveBeenCalledWith("reveal_in_file_manager", { path: active.sourceFile });
  });

  it("jumps within the current merged file when retired and sibling rows share its line", async () => {
    const active = entry({ id: 8 });
    const laterInFile = entry({ id: 9, lineNumber: active.lineNumber + 10 });
    const sibling = entry({ id: 7, filePath: "C:/Windows/CCM/Logs/Other.log" });
    const retired = entry({
      id: 6,
      retiredSource: { path: "C:/Windows/CCM/Logs/AppEnforce.lo_", identity: "retired-identity" },
    });
    seedMergedRows([retired, sibling, laterInFile, active]);
    const { result } = renderHook(() => useContextMenu(true));
    await result.current.showContextMenu(active, { preventDefault: vi.fn() } as unknown as React.MouseEvent);
    const jump = menuItemNew.mock.calls.find(([item]) => item.id === "jump-to-line")?.[0];
    expect(jump?.action).toBeTypeOf("function");
    const prompt = vi.spyOn(window, "prompt").mockReturnValue(String(active.lineNumber));
    try {
      jump?.action?.();
      await waitFor(() => expect(useLogStore.getState().selectedId).toBe(active.id));
    } finally {
      prompt.mockRestore();
    }
  });

  it("ignores a pending Jump to Line prompt after the merged tab is replaced", async () => {
    const active = entry();
    seedMergedRows([active]);
    const { result } = renderHook(() => useContextMenu(true));
    await result.current.showContextMenu(active, { preventDefault: vi.fn() } as unknown as React.MouseEvent);
    const jump = menuItemNew.mock.calls.find(([item]) => item.id === "jump-to-line")?.[0];
    expect(jump?.action).toBeTypeOf("function");
    const prompt = vi.spyOn(window, "prompt").mockReturnValue(String(active.lineNumber));
    vi.useFakeTimers();
    try {
      jump?.action?.();
      seedMergedRows([{ ...active, message: "Replacement tab" }]);
      vi.runOnlyPendingTimers();
      expect(prompt).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
      prompt.mockRestore();
    }
  });

  it("runs copy and include-filter actions for the selected entry", async () => {
    const selectedEntry = entry();
    const { result } = renderHook(() => useContextMenu(false));
    await result.current.showContextMenu(selectedEntry, {
      preventDefault: vi.fn(),
    } as unknown as React.MouseEvent);

    const copyMessage = menuItemNew.mock.calls.find(
      ([opts]) => opts.id === "copy-message",
    )?.[0];
    const includeFilter = menuItemNew.mock.calls.find(
      ([opts]) => opts.id === "include-filter",
    )?.[0];

    expect(copyMessage?.action).toBeTypeOf("function");
    expect(includeFilter?.action).toBeTypeOf("function");

    copyMessage?.action?.();
    expect(writeText).toHaveBeenCalledWith(selectedEntry.message);

    includeFilter?.action?.();
    expect(useFilterStore.getState().clauses).toEqual([
      { field: "Message", value: selectedEntry.message, op: "Contains" },
    ]);
  });
});
