import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { getAllThemes } from "../../lib/themes";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SysmonWorkspace } from "./SysmonWorkspace";
import { useSysmonStore } from "./sysmon-store";
import { useUiStore } from "../../stores/ui-store";
import type { SysmonAnalysisResult, SysmonEvent } from "./types";

vi.mock("../../hooks/use-app-actions", () => ({
  useAppActions: () => ({
    commandState: { canRefresh: false },
    refreshActiveSource: vi.fn(),
  }),
}));

vi.mock("../../lib/commands", () => ({
  analyzeSysmonLogs: vi.fn(),
}));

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

function event(): SysmonEvent {
  return {
    id: 1,
    eventId: 1,
    eventType: "ProcessCreate",
    eventTypeDisplay: "Process Create",
    severity: "Info",
    timestamp: "2026-01-15T12:00:00.000Z",
    timestampMs: Date.parse("2026-01-15T12:00:00.000Z"),
    computer: "PC01",
    recordId: 1,
    image: "C:\\Windows\\System32\\cmd.exe",
    message: "Process Create",
    sourceFile: "Sysmon.evtx",
  };
}

function analysis(): SysmonAnalysisResult {
  return {
    events: [event()],
    summary: {
      totalEvents: 1,
      eventTypeCounts: [],
      uniqueProcesses: 1,
      uniqueComputers: 1,
      earliestTimestamp: null,
      latestTimestamp: null,
      sourceFiles: ["Sysmon.evtx"],
      parseErrors: 0,
    },
    config: {
      schemaVersion: "4.90",
      hashAlgorithms: "SHA256",
      found: true,
      lastConfigChange: null,
      configurationXml: "<Sysmon schemaversion=\"4.90\" />",
      sysmonVersion: "15.14",
      activeEventTypes: [],
    },
    dashboard: {
      timelineMinute: [],
      timelineHourly: [],
      timelineDaily: [],
      topProcesses: [],
      topDestinations: [],
      topPorts: [],
      topDnsQueries: [],
      securityEvents: {
        totalWarnings: 0,
        totalErrors: 0,
        eventsByType: [],
      },
      topTargetFiles: [],
      topRegistryKeys: [],
    },
    sourcePath: "C:\\temp\\Sysmon.evtx",
  };
}

afterEach(() => {
  cleanup();
  useSysmonStore.getState().clear();
  useUiStore.setState(useUiStore.getInitialState(), true);
});

beforeEach(() => {
  useSysmonStore.getState().clear();
  useUiStore.setState(useUiStore.getInitialState(), true);
  useUiStore.setState({ currentPlatform: "windows" });
});

describe("SysmonWorkspace fixtures", () => {
  it.each(getAllThemes())("keeps Sysmon severity colors paired in $id", ({ id, severityPalette }) => {
    const labels = [["Error", "error"], ["Warning", "warning"], ["Info", "info"]] as const;
    useUiStore.setState({ themeId: id });
    useSysmonStore.getState().setResults({
      ...analysis(),
      events: labels.map(([severity], index) => ({ ...event(), id: index + 1, severity })),
    });
    render(<SysmonWorkspace />);
    fireEvent.click(screen.getByRole("tab", { name: /Events/ }));

    for (const [label, kind] of labels) {
      const row = screen.getByRole("button", { name: new RegExp(label) });
      const pair = severityPalette[kind];
      for (const selected of [false, true]) {
        if (selected) fireEvent.click(row);
        expect(row).toHaveAttribute("aria-selected", String(selected));
        expect(within(row).getByText(label)).toHaveStyle({
          color: pair.text,
          backgroundColor: pair.background,
        });
      }
    }
  });

  it("SYSMON-001 shows the empty analyze state then dashboard after a result", () => {
    render(<SysmonWorkspace />);

    expect(screen.getByText("Sysmon Log Viewer")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open .evtx files..." })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "This computer" })).toBeInTheDocument();

    cleanup();
    useSysmonStore.getState().setResults(analysis());
    render(<SysmonWorkspace />);

    expect(screen.getByRole("tab", { name: "Dashboard" })).toBeInTheDocument();
    expect(screen.getByText("Total Events")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Refresh" })).toBeInTheDocument();
  });

  it("SYSMON-002 switches Dashboard, Events, Summary, and Configuration", () => {
    useSysmonStore.getState().setResults(analysis());
    render(<SysmonWorkspace />);

    expect(screen.getByRole("tab", { name: "Dashboard" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByText("Total Events")).toBeInTheDocument();
    expect(screen.getByText("Security Alerts")).toBeInTheDocument();
    expect(screen.getByText("Top Processes")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Events/ }));
    expect(screen.getByLabelText("Search events")).toBeInTheDocument();
    expect(screen.getByText(/Type:/)).toBeInTheDocument();
    expect(screen.getByText(/Severity:/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Summary" }));
    expect(screen.getByText("Sysmon Analysis Summary")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Configuration" }));
    expect(screen.getByText("Sysmon Configuration")).toBeInTheDocument();
    expect(screen.getByText("Schema Version")).toBeInTheDocument();
    expect(screen.getByText("Configuration Details (from Event ID 16)")).toBeInTheDocument();
  });
});
