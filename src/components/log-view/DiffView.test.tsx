import { firewallEntry } from "../../test-utils/firewall";
import { tokens } from "@fluentui/react-components";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { classifyEntries } from "../../lib/diff-entries";
import { useLogStore } from "../../stores/log-store";
import type { LogEntry } from "../../types/log";
import { createTestVirtualizer } from "../../test-utils/virtualizer";
import { DiffView } from "./DiffView";
import { InfoPane } from "./InfoPane";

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
        selectedEntry: null,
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

  function seedComparisonWithCollidingOrdinaryId() {
    const comparisonRow = entry(1, "only in A", "C:/logs/a.log");
    const entriesA = [comparisonRow];
    const entriesB = [entry(10, "only in B", "C:/logs/b.log")];
    const ordinaryRow = entry(comparisonRow.id, "shared line", "C:/logs/b.log");
    useLogStore.setState({
      entries: [ordinaryRow],
      sourceOpenMode: "diff",
      activeColumns: ["message"],
      diffState: {
        mode: "two-file",
        sourceA: { filePath: comparisonRow.filePath, label: "a.log" },
        sourceB: { filePath: ordinaryRow.filePath, label: "b.log" },
        displayMode: "side-by-side",
        selectedEntry: null,
        entriesA,
        entriesB,
        ...classifyEntries(entriesA, entriesB),
      },
    });
    return { comparisonRow, ordinaryRow };
  }

  it("keeps both selections through an ordinary reset and Find refresh", () => {
    const { comparisonRow, ordinaryRow } = seedComparisonWithCollidingOrdinaryId();
    render(<DiffView />);
    const selectedBackground = "background-color: " + tokens.colorBrandBackground;
    const row = () => screen.getByText(comparisonRow.message);

    fireEvent.click(row());
    expect(row().parentElement).toHaveAttribute("style", expect.stringContaining(selectedBackground));

    const resetRow = { ...ordinaryRow, id: 20 };
    const selectedSourceRow = { ...ordinaryRow, message: "source selection" };
    act(() => {
      useLogStore.setState({ selectedId: selectedSourceRow.id, preDiffSourceOpenMode: "single-file" });
      useLogStore.getState().resetEntries([selectedSourceRow, resetRow]);
    });
    expect(row().parentElement).toHaveAttribute("style", expect.stringContaining(selectedBackground));

    act(() => {
      useLogStore.setState({ findQuery: resetRow.message });
      useLogStore.getState().recomputeFindMatches();
    });
    expect(useLogStore.getState().findMatchIds).toEqual([resetRow.id]);
    expect(useLogStore.getState().selectedId).toBe(selectedSourceRow.id);
    act(() => {
      const state = useLogStore.getState();
      state.findNext("toolbar");
      state.findPrevious("toolbar");
    });
    expect(useLogStore.getState().selectedId).toBe(selectedSourceRow.id);
    expect(row().parentElement).toHaveAttribute("style", expect.stringContaining(selectedBackground));

    fireEvent.click(screen.getByRole("button", { name: "Unified" }));
    expect(row().parentElement).toHaveAttribute("style", expect.stringContaining(selectedBackground));
    fireEvent.click(row());
    expect(row().parentElement).not.toHaveAttribute("style", expect.stringContaining(selectedBackground));
    fireEvent.click(screen.getByRole("button", { name: "Close diff" }));
    expect(useLogStore.getState().selectedId).toBe(selectedSourceRow.id);
    act(() => useLogStore.getState().findNext("toolbar"));
    expect(useLogStore.getState().selectedId).toBe(resetRow.id);
  });

  it("shows the clicked comparison snapshot message in Information Details", () => {
    const { comparisonRow, ordinaryRow } = seedComparisonWithCollidingOrdinaryId();
    const comparison = within(render(<DiffView />).container);
    const details = within(render(<InfoPane />).container);

    fireEvent.click(comparison.getByText(comparisonRow.message));

    expect(details.getByText(comparisonRow.message)).toBeVisible();
    expect(details.queryByText(ordinaryRow.message)).not.toBeInTheDocument();
  });
});

it("preserves literal firewall time in diff rows", () => {
  const entriesA = [firewallEntry({ timestampDisplay: "2042-03-09 02:30:00" })];
  useLogStore.setState({ diffState: { mode: "two-file", sourceA: { filePath: "a.log", label: "a" }, sourceB: { filePath: "b.log", label: "b" }, displayMode: "side-by-side", selectedEntry: null, entriesA, entriesB: [], ...classifyEntries(entriesA, []) } });
  render(<DiffView />);
  expect(screen.getByText("2042-03-09 02:30:00")).toBeVisible();
});
