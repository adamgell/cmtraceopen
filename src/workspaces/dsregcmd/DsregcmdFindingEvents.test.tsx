import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { EventLogCorrelationLink } from "../../types/event-log";
import { DsregcmdWorkspace } from "./DsregcmdWorkspace";
import { useDsregcmdStore } from "./dsregcmd-store";
import { analysisResult, eventLogAnalysis, sourceContext } from "./dsregcmd-test-fixtures";

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({ count }: { count: number }) => ({
    getVirtualItems: () =>
      Array.from({ length: count }, (_, index) => ({
        index,
        key: index,
        start: index * 28,
        size: 28,
      })),
    getTotalSize: () => count * 28,
    measureElement: vi.fn(),
    scrollToIndex: vi.fn(),
  }),
}));

afterEach(() => {
  cleanup();
  useDsregcmdStore.getState().clear();
});

function renderFinding(mode: "linked" | "multiple" | "unmatched" | "absent") {
  const result = analysisResult();
  const [finding] = result.diagnostics;
  const logs = eventLogAnalysis();
  finding.relatedErrorCodes = ["0x80070005"];
  logs.entries[0].message = "PRT refresh failed: 0x80070005";
  const link: EventLogCorrelationLink = {
    eventLogEntryId: logs.entries[0].id,
    linkedDiagnosticId: finding.id,
    linkedIntuneEventId: null,
    correlationKind: "ErrorCodeMatch",
    timeDeltaSecs: null,
  };
  logs.correlationLinks = [
    { ...link, eventLogEntryId: 999 },
    { ...link, linkedDiagnosticId: result.diagnostics[1].id },
    { ...link, linkedDiagnosticId: null },
    { ...link, correlationKind: "TimeWindowChannelMatch", timeDeltaSecs: 0 },
  ];
  if (mode === "linked") logs.correlationLinks.push(link, { ...link });
  if (mode === "multiple") {
    const [entry] = logs.entries;
    logs.entries = [{ ...entry, id: 7, eventId: 7007 }, entry, { ...entry, id: 8, eventId: 8008 }];
    logs.totalEntryCount = logs.errorEntryCount = 3;
    logs.channelSummaries[0].entryCount = logs.channelSummaries[0].errorCount = 3;
    logs.correlationLinks.push({ ...link, eventLogEntryId: 8 }, link);
  }
  result.eventLogAnalysis = mode === "absent" ? null : logs;
  const store = useDsregcmdStore.getState();
  store.setResults(finding.evidence.join("\n"), result, sourceContext());
  store.setEventLogFilterSeverity("Warning");
  store.setEventLogFilterChannel("SystemLog");
  render(<DsregcmdWorkspace />);
  const card = screen.getAllByRole("article").find((node) => within(node).queryByText(finding.title));
  if (!card) throw new Error(`Missing finding ${finding.id}`);
  return within(card);
}

it("counts a linked entry once and opens it even when its ID is zero", () => {
  const card = renderFinding("linked");
  const action = card.getByRole("button", { name: /^View 1 linked event$/i });
  action.focus();
  expect(document.activeElement).toBe(action);
  fireEvent.click(action);
  expect(screen.getByText("Back to analysis")).toBeInTheDocument();
  expect(useDsregcmdStore.getState().selectedEventLogEntryId).toBe(0);
  expect(useDsregcmdStore.getState().eventLogFilterSeverity).toBe("All");
});

it("opens logs without claiming a stale, unrelated or time-only match", () => {
  const card = renderFinding("unmatched");
  expect(card.queryByText(/linked events?/i)).toBeNull();
  fireEvent.click(card.getByRole("button", { name: /^Open event logs$/i }));
  expect(screen.getByText("Back to analysis")).toBeInTheDocument();
  expect(useDsregcmdStore.getState().selectedEventLogEntryId).toBeNull();
});

it("shows just the linked rows in analysis order until Show all events", () => {
  const card = renderFinding("multiple");
  fireEvent.click(card.getByRole("button", { name: "View 2 linked events" }));
  expect(screen.getByRole("button", { name: "Back to analysis" })).toHaveFocus();
  expect(screen.getByText("2 of 3 entries")).toBeInTheDocument();
  expect(screen.queryByText("7007")).toBeNull();
  expect(screen.getByText("8008")).toBeInTheDocument();
  expect(screen.getByText("Provider:")).toBeInTheDocument();
  expect(useDsregcmdStore.getState().selectedEventLogEntryId).toBe(0);
  const second = screen.getByRole("button", { name: /8008/ });
  expect(second.tagName).toBe("BUTTON");
  expect(second).toHaveAttribute("aria-expanded", "false");
  second.focus();
  expect(second).toHaveFocus();
  fireEvent.click(second);
  expect(second).toHaveAttribute("aria-expanded", "true");
  expect(useDsregcmdStore.getState().selectedEventLogEntryId).toBe(8);
  const showAll = screen.getByRole("button", { name: "Show all events" });
  showAll.focus();
  fireEvent.click(showAll);
  expect(screen.getByRole("combobox", { name: /^Channel:?$/i })).toHaveFocus();
  expect(screen.getByRole("combobox", { name: /^Severity:?$/i })).toBeInTheDocument();
  expect(screen.getByText("3 of 3 entries")).toBeInTheDocument();
  expect(screen.getByText("7007")).toBeInTheDocument();
});

it("returns focus to the originating finding after Back", () => {
  const action = renderFinding("multiple").getByRole("button", { name: "View 2 linked events" });
  action.focus();
  fireEvent.click(action);
  const back = screen.getByRole("button", { name: "Back to analysis" });
  expect(back).toHaveFocus();
  const focus = vi.spyOn(HTMLElement.prototype, "focus");
  try {
    fireEvent.click(back);
    const trigger = screen.getByRole("button", { name: "View 2 linked events" });
    expect(trigger).toHaveFocus();
    // Resizing while the log is open can move this card outside the old viewport.
    const index = focus.mock.contexts.lastIndexOf(trigger);
    expect(index).toBeGreaterThanOrEqual(0);
    expect(focus.mock.calls[index][0]?.preventScroll).not.toBe(true);
  } finally {
    focus.mockRestore();
  }
});

it.each([true, false])("clears stale channel and severity on a new capture (clear first %s)", (clear) => {
  const store = useDsregcmdStore.getState();
  store.setResults("AzureAdJoined : YES", analysisResult(), sourceContext());
  store.setEventLogFilterChannel("SystemLog");
  store.setEventLogFilterSeverity("Warning");
  if (clear) store.clear();
  store.setResults("AzureAdJoined : YES", analysisResult(), sourceContext());
  expect(useDsregcmdStore.getState()).toMatchObject({
    eventLogFilterChannel: "All",
    eventLogFilterSeverity: "All",
  });
});

it("does not pull focus back to a finding after explicit section navigation", () => {
  render(<button onClick={() => useDsregcmdStore.getState().navigateToSection("overview")}>Go to overview</button>);
  const card = renderFinding("multiple");
  fireEvent.click(card.getByRole("button", { name: "View raw lines" }));
  expect(screen.getByRole("region", { name: "Raw input" })).toContainElement(document.activeElement as HTMLElement);
  fireEvent.click(card.getByRole("button", { name: "View 2 linked events" }));
  const overview = screen.getByRole("button", { name: "Go to overview" });
  overview.focus();
  fireEvent.click(overview);
  expect(screen.getByRole("button", { name: "View 2 linked events" })).not.toHaveFocus();
  expect(screen.queryByRole("region", { name: "Raw input" })).toBeNull();
  expect(document.activeElement?.closest('[aria-label="Raw input"]')).toBeNull();
  expect(useDsregcmdStore.getState().activeSection).toBe("overview");
  expect(useDsregcmdStore.getState().linkedEventIds).toBeNull();
});

it("offers no event action without an event analysis", () => {
  expect(renderFinding("absent").queryByText(/open event logs|linked events?/i)).toBeNull();
});
