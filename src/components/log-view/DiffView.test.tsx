import { firewallEntry } from "../../test-utils/firewall";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { classifyEntries, getDiffDisplayEntries } from "../../lib/diff-entries";
import { useLogStore } from "../../stores/log-store";
import type { LogEntry } from "../../types/log";
import { createTestVirtualizer } from "../../test-utils/virtualizer";
import { DiffView } from "./DiffView";

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: (options: { count: number }) => createTestVirtualizer(options),
}));

function entry(id: number, message: string, filePath: string): LogEntry {
  return {
    id,
    lineNumber: id,
    message,
    component: "CIAgent",
    timestamp: id,
    timestampDisplay: "2026-08-29 12:00:00.000",
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Ccm",
    filePath,
    timezoneOffset: null,
  };
}

describe("DiffView (LOG-017)", () => {
  beforeEach(() => {
    useLogStore.getState().clear();
  });

  afterEach(() => {
    cleanup();
  });

  it("orders unified rows chronologically with each continuation beside its record", () => {
    const parent = { ...entry(1, "parent", "a.log"), timestamp: 5 };
    const continuation = { ...entry(2, "continuation", "a.log"), timestamp: null, timestampDisplay: null };
    const early = { ...entry(10, "early", "b.log"), timestamp: 3 };
    const late = { ...entry(11, "late", "b.log"), timestamp: 6 };
    const entriesA = [parent, continuation];
    for (const entriesB of [[early], [early, late]]) {
      const rows = getDiffDisplayEntries({
        mode: "two-file",
        sourceA: { filePath: "a.log", label: "a" },
        sourceB: { filePath: "b.log", label: "b" },
        displayMode: "unified",
        entriesA,
        entriesB,
        ...classifyEntries(entriesA, entriesB),
      });
      expect(rows.map((row) => row.id)).toEqual(entriesB.length === 1 ? [10, 1, 2] : [10, 1, 2, 11]);
      expect(rows[1]).toBe(parent);
      expect(rows[2]).toBe(continuation);
      expect(continuation.timestamp).toBeNull();
    }
  });

  it("shows common/only-A/only-B counts and switches to unified", () => {
    const entriesA = [
      entry(1, "only in A", "C:/logs/a.log"),
      entry(2, "shared line", "C:/logs/a.log"),
    ];
    const entriesB = [
      entry(10, "only in B", "C:/logs/b.log"),
      entry(11, "shared line", "C:/logs/b.log"),
    ];
    const classified = classifyEntries(entriesA, entriesB);
    useLogStore.setState({
      diffState: {
        mode: "two-file",
        sourceA: { filePath: "C:/logs/a.log", label: "a.log" },
        sourceB: { filePath: "C:/logs/b.log", label: "b.log" },
        displayMode: "side-by-side",
        entriesA,
        entriesB,
        ...classified,
      },
    });

    render(<DiffView />);

    expect(screen.getByText(/Diff: a.log vs b.log/)).toBeVisible();
    expect(screen.getByText("1 common")).toBeVisible();
    expect(screen.getByText("1 only A")).toBeVisible();
    expect(screen.getByText("1 only B")).toBeVisible();
    expect(screen.getByRole("button", { name: "Side-by-side" })).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(screen.getByRole("button", { name: "Unified" }));
    expect(useLogStore.getState().diffState?.displayMode).toBe("unified");

    fireEvent.click(screen.getByRole("button", { name: "Close diff" }));
    expect(useLogStore.getState().diffState).toBeNull();
  });

  it("keeps Unified and Find in the same order for continuations, ties and yearless rows", () => {
    const parent = { ...entry(10, "parent", "mixed.log"), timestamp: 5 };
    const continuation = { ...entry(11, "continuation", "mixed.log"), timestamp: null, timestampDisplay: null };
    const yearless = { ...entry(12, "host daemon: request complete", "mixed.log"), timestamp: null, timestampDisplay: "Jul 29 09:15:32" };
    const equal = { ...entry(1, "shared line", "b.log"), timestamp: 5 };
    const late = { ...entry(2, "warning: retry scheduled", "b.log"), timestamp: 6 };
    const zero = { ...entry(3, "service started", "b.log"), timestamp: 0 };
    const unknown = { ...entry(4, "only in B", "b.log"), timestamp: null, timestampDisplay: yearless.timestampDisplay };
    const entriesA = [parent, continuation, yearless];
    const entriesB = [equal, late, zero, unknown];
    useLogStore.setState({
      sourceOpenMode: "diff",
      findQuery: "CIAgent",
      diffState: {
        mode: "two-file",
        sourceA: { filePath: "mixed.log", label: "mixed.log" },
        sourceB: { filePath: "b.log", label: "b.log" },
        displayMode: "side-by-side",
        entriesA,
        entriesB,
        ...classifyEntries(entriesA, entriesB),
      },
    });
    useLogStore.getState().recomputeFindMatches();
    render(<DiffView />);
    fireEvent.click(screen.getByRole("button", { name: "Unified" }));

    const expected = [zero, parent, continuation, equal, late, yearless, unknown];
    expect(useLogStore.getState().findMatchIds).toEqual(expected.map(row => row.id));
    expected.forEach((row, index) => {
      expect(screen.getByText(row.message).closest("[data-index]")).toHaveAttribute("data-index", String(index));
    });
    expect(continuation.timestamp).toBeNull();
  });

  it("orders dated rows even when a yearless Syslog record separates them", () => {
    // Use the messages from the mixed timestamp corpus in an out-of-order file.
    const path = "mixed.log";
    const later = { ...entry(1, "warning: retry scheduled", path), timestamp: 2 };
    const syslog = {
      ...entry(2, "host daemon: request complete", path),
      timestamp: null,
      timestampDisplay: "Jul 29 09:15:32",
    };
    const earlier = { ...entry(3, "service started", path), timestamp: 1 };
    const entriesA = [later, syslog, earlier];
    useLogStore.setState({
      diffState: {
        mode: "two-file",
        sourceA: { filePath: path, label: path },
        sourceB: { filePath: "other.log", label: "other.log" },
        displayMode: "unified",
        entriesA,
        entriesB: [],
        ...classifyEntries(entriesA, []),
      },
    });

    render(<DiffView />);

    expect(screen.getByText(earlier.message).closest("[data-index]")).toHaveAttribute("data-index", "0");
    expect(screen.getByText(later.message).closest("[data-index]")).toHaveAttribute("data-index", "1");
    expect(screen.getByText(syslog.timestampDisplay).closest("[data-index]")).toHaveAttribute("data-index", "2");
  });
});

it("preserves literal firewall time in diff rows", () => {
  const entriesA = [firewallEntry({ timestampDisplay: "2042-03-09 02:30:00" })];
  useLogStore.setState({ diffState: { mode: "two-file", sourceA: { filePath: "a.log", label: "a" }, sourceB: { filePath: "b.log", label: "b" }, displayMode: "side-by-side", entriesA, entriesB: [], ...classifyEntries(entriesA, []) } });
  render(<DiffView />);
  expect(screen.getByText("2042-03-09 02:30:00")).toBeVisible();
});
