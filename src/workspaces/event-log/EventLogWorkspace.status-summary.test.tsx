/**
 * EventLogWorkspace publishes the grid's counts for the global status bar (spec 8.14): the rows it
 * already computed, keyed by load generation, withheld while a query runs or when nothing was
 * read, and cleared on unmount. It also names the analysis session on screen for the correlation
 * counts. The last tests render the real grid beside the real StatusBar.
 */
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";

vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({ writeText: vi.fn() }));

const table = vi.hoisted(() => ({
  visibleRows: 0, edges: vi.fn(), sources: vi.fn(), origins: vi.fn(), timeline: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", async (importOriginal) => {
  const core = await importOriginal<typeof import("@tauri-apps/api/core")>();
  return {
    ...core,
    invoke: (...args: Parameters<typeof core.invoke>) =>
      args[0] === "load_markers" ? Promise.resolve(null) : core.invoke(...args),
  };
});
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));
vi.mock("../../lib/commands", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../lib/commands")>()),
  closeEventLogAnalysisSession: vi.fn().mockResolvedValue(undefined),
  queryEventLogAnalysisTimeline: table.timeline,
  queryEventLogAnalysisEdges: table.edges,
  queryEventLogAnalysisGapSources: table.sources,
  queryEventLogAnalysisTimelineOrigins: table.origins,
}));
vi.mock("./event-analysis-session", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./event-analysis-session")>()),
  buildEventLogAnalysisSession: vi.fn(() => new Promise(() => undefined)),
  EventLogAnalysisCancelled: class EventLogAnalysisCancelled extends Error {},
}));
// jsdom has no layout. Only the Links test needs actual rows in the viewport.
vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({ count }: { count: number }) => ({
    getVirtualItems: () => Array.from({ length: Math.min(count, table.visibleRows) },
      (_, index) => ({ index, key: index, start: index * 24, size: 24 })),
    getTotalSize: () => 0,
    measureElement: () => undefined,
    resizeItem: () => undefined,
    measure: () => undefined,
    scrollToIndex: () => undefined,
  }),
}));
vi.mock("./SourcePicker", () => ({ SourcePicker: () => null }));
vi.mock("./ChannelPicker", () => ({ ChannelPicker: () => null }));
vi.mock("./EvtxFilterBar", () => ({ EvtxFilterBar: () => null }));
vi.mock("./EvtxCoverageBanner", () => ({ EvtxCoverageBanner: () => null }));

import { StatusBar } from "../../components/layout/StatusBar";
import { useLogStore } from "../../stores/log-store";
import { useUiStore } from "../../stores/ui-store";
import { EventLogWorkspace } from "./EventLogWorkspace";
import { buildEventLogAnalysisSession } from "./event-analysis-session";
import { sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { selectVisibleRecords } from "./evtx-filter";
import { defaultColumnConfig } from "./evtx-columns";
import { eventItem, fixtureEdges, recordFor, rid, synthetic } from "./evtx-correlation-test-fixtures";
import { timelineOriginId } from "./unified-timeline";
import { useEvtxStore } from "./evtx-store";
import {
  summarizeEvtxCorrelationStatus,
  useEvtxCorrelationStatusStore,
  useEvtxVisibleSummaryStore,
} from "./evtx-status-summary";
import type { EvtxLevel, EvtxRecord } from "./types";

let nextRecordId = 0;
const HOUR_MS = 60 * 60 * 1000;

/** Placeholder machine and provider names only. */
function record(
  level: EvtxLevel,
  options: { channel?: string; ageMs?: number } = {},
): EvtxRecord {
  nextRecordId += 1;
  return {
    id: nextRecordId,
    eventRecordId: nextRecordId,
    timestamp: "2026-10-10T12:00:00Z",
    timestampEpoch: Date.now() - (options.ageMs ?? 0),
    provider: "Contoso-Provider",
    channel: options.channel ?? "Application",
    eventId: 1000 + nextRecordId,
    level,
    computer: "CONTOSO-PC01",
    message: `event ${nextRecordId}`,
    eventData: [],
    rawXml: "<Event />",
    sourceLabel: "sample.evtx",
  };
}

function archivedTextLog(label: string): EvtxRecord {
  return { ...record("Information", { channel: label }), originKind: "log", sourceLabel: label };
}

const LEVELS: EvtxLevel[] = ["Critical", "Error", "Warning", "Information"];

function loadFiles(records: EvtxRecord[]) {
  useEvtxStore.setState({
    records,
    channels: [
      {
        name: "Application",
        eventCount: records.length,
        sourceType: { file: { path: "C:\\Evidence\\Application.evtx" } },
      },
    ],
    selectedChannels: new Set(records.map((r) => r.channel)),
    isLoading: false,
    sourceMode: "files",
    timeWindow: "all",
  });
}

function logEntry(id: number, filePath: string) {
  return {
    id,
    lineNumber: id,
    message: `line ${id}`,
    component: null,
    timestamp: null,
    timestampDisplay: null,
    severity: "Info" as const,
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Timestamped" as const,
    filePath,
    timezoneOffset: null,
  };
}

const visibleSummary = () => useEvtxVisibleSummaryStore.getState().summary;
const correlation = () => useEvtxCorrelationStatusStore.getState();

describe("EventLogWorkspace status summary", () => {
  beforeEach(() => {
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
    useLogStore.setState({ entries: [], activeSource: null, sourceOpenMode: "merged" });
    useEvtxVisibleSummaryStore.setState({ summary: null });
    useEvtxCorrelationStatusStore.setState({ analysis: null, status: null });
    useUiStore.setState(useUiStore.getInitialState(), true);
    useUiStore.setState({ activeView: "event-log", activeWorkspace: "event-log" });
    vi.mocked(buildEventLogAnalysisSession).mockImplementation(
      () => new Promise(() => undefined),
    );
    loadFiles(LEVELS.map((level) => record(level)));
  });

  afterEach(cleanup);

  it("publishes the visible rows, the errors and warnings among them, and the loaded counts", () => {
    render(<EventLogWorkspace />);

    expect(visibleSummary()).toEqual({
      generation: useEvtxStore.getState().loadGeneration,
      textLogs: 0,
      events: { visible: 4, loaded: 4, channels: 1, errors: 2, warnings: 1 },
    });
  });

  it("publishes the rows the grid selects, not the loaded events, when a filter narrows them", () => {
    render(<EventLogWorkspace />);
    act(() => useEvtxStore.setState({ filterLevels: new Set<EvtxLevel>(["Error"]) }));

    const state = useEvtxStore.getState();
    const gridRows = selectVisibleRecords({
      records: state.records,
      selectedChannels: state.selectedChannels,
      filterLevels: state.filterLevels,
      nowEpoch: Date.now(),
      filterEventIds: state.filterEventIds,
      filterSearch: state.filterSearch,
      quickFilter: state.quickFilter,
      visibleColumns: state.columnConfig.order,
      timeZoneMode: state.timeZoneMode,
      timeWindow: state.timeWindow,
      timeRange: state.timeRange,
      scopeRecords: state.recordScope?.records ?? null,
    });
    expect(gridRows).toHaveLength(1);
    expect(visibleSummary()?.events).toMatchObject({
      visible: gridRows.length,
      loaded: 4,
      errors: 1,
      warnings: 0,
    });
  });

  describe("channels", () => {
    it("counts the event channels that loaded, not the parse result's channel list", () => {
      const archivedLog = archivedTextLog("C:\\Evidence\\AgentExecutor.log");
      useEvtxStore.setState({
        records: [
          record("Warning", { channel: "System" }),
          record("Information", { channel: "System" }),
          archivedLog,
        ],
        // The files held System twice, Application with no records, and a text log.
        channels: ["System", "System", "Application", archivedLog.channel].map((name) => ({
          name,
          eventCount: 1,
          sourceType: { file: { path: `C:\\Evidence\\${name}.evtx` } },
        })),
        selectedChannels: new Set(["System", "Application", archivedLog.channel]),
      });
      render(<EventLogWorkspace />);

      expect(visibleSummary()?.events).toMatchObject({ visible: 3, loaded: 3, channels: 1 });
    });

    it("counts the channels whose load completed in live mode", () => {
      useEvtxStore.setState({
        sourceMode: "live",
        loadedChannels: new Set(["Application", "System", "Setup"]),
      });
      render(<EventLogWorkspace />);

      expect(visibleSummary()?.events).toMatchObject({ channels: 3 });
    });
  });

  describe("text logs", () => {
    it("counts the log-store files after the same scoping the analysis session gets", () => {
      useLogStore.setState({
        entries: [
          logEntry(1, "C:\\Logs\\Intune\\a.log"),
          logEntry(2, "C:\\Logs\\Intune\\a.log"),
          logEntry(3, "C:\\Logs\\Intune\\b.log"),
          logEntry(4, "C:\\Logs\\Other\\c.log"),
        ],
        sourceOpenMode: "single-file",
        activeSource: { kind: "folder", path: "C:\\Logs\\Intune" },
      });
      render(<EventLogWorkspace />);

      expect(visibleSummary()).toMatchObject({ textLogs: 2 });
    });

    it("adds the distinct archived text-log sources, once even when a file is also open", () => {
      useLogStore.setState({
        entries: [logEntry(1, "C:\\Evidence\\ime.log")],
        sourceOpenMode: "merged",
      });
      loadFiles([
        record("Warning", { channel: "System" }),
        archivedTextLog("C:\\Evidence\\ime.log"),
        archivedTextLog("C:\\Evidence\\ime.log"),
        archivedTextLog("C:\\Evidence\\AgentExecutor.log"),
      ]);
      render(<EventLogWorkspace />);

      expect(visibleSummary()).toMatchObject({ textLogs: 2, events: { channels: 1 } });
    });
  });

  describe("withheld summary", () => {
    it("publishes nothing while a query runs and publishes again when it settles", () => {
      render(<EventLogWorkspace />);
      expect(visibleSummary()).not.toBeNull();

      act(() => useEvtxStore.setState({ isLoading: true }));
      // The grid has no rows while loading, which must not read as "0 events".
      expect(visibleSummary()).toBeNull();

      act(() => useEvtxStore.setState({ isLoading: false }));
      expect(visibleSummary()?.events).toMatchObject({ visible: 4, loaded: 4 });
    });

    it("acknowledges partial events in Charts after a stopped live read", async () => {
      useEvtxLayoutStore.getState().setActiveView("charts");
      useEvtxStore.setState({
        sourceMode: "live",
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        records: [record("Warning")],
        loadedChannels: new Set(),
        coverageGaps: ["Application: operator stopped the load after 1 event was fetched (the channel may hold more)"],
      });
      render(<EventLogWorkspace />);

      expect(visibleSummary()).toBeNull();
      const status = await screen.findByText(/Event counts are unknown/i);
      expect(status).toHaveAttribute("role", "status");
      expect(status).toHaveTextContent(/partial results/i);
      expect(status).not.toHaveTextContent(/No Windows event data is available/i);
      expect(screen.queryByText(/No events to chart/)).toBeNull();
    });

    it("publishes nothing for a live load in which no channel completed", async () => {
      useEvtxLayoutStore.getState().setActiveView("charts");
      // Every core-channel query was refused: the source stays "live" with no loaded channel,
      // and the error and warning counts are unknown, not zero.
      useEvtxStore.setState({
        sourceMode: "live",
        records: [],
        loadedChannels: new Set(),
        coverageGaps: ["Security: access denied"],
      });
      render(<EventLogWorkspace />);

      expect(visibleSummary()).toBeNull();
      expect(await screen.findByText(/Event counts are unknown/i)).toHaveAttribute("role", "status");
      expect(screen.queryByText(/No events to chart/)).toBeNull();

      act(() => useEvtxStore.setState({ loadedChannels: new Set(["Application"]) }));
      expect(visibleSummary()?.events).toMatchObject({ visible: 0, loaded: 0, channels: 1 });
      const charts = within(screen.getByRole("tabpanel", { name: "Charts" }));
      expect(await charts.findByText(/No events to chart/)).toBeVisible();
      expect(screen.queryByText(/Event counts are unknown/i)).toBeNull();
    });

    it("publishes nothing for a files load that produced no records", async () => {
      useEvtxLayoutStore.getState().setActiveView("charts");
      // A folder of corrupt files: only per-file errors came back.
      useEvtxStore.setState({
        sourceMode: "files",
        records: [],
        coverageGaps: ["C:\\Evidence\\System.evtx: file is corrupt"],
      });
      render(<EventLogWorkspace />);

      expect(visibleSummary()).toBeNull();
      expect(await screen.findByText(/Event counts are unknown/i)).toHaveAttribute("role", "status");
      expect(screen.queryByText(/No events to chart/)).toBeNull();
    });

    it("publishes only the text-log count for a files source with no event record", () => {
      // The files held no event record, so the event, channel, error and warning counts are
      // unknown. Printing "0 channels" would read as "this source has no event channels".
      loadFiles([archivedTextLog("C:\\Evidence\\ime.log")]);
      render(<EventLogWorkspace />);

      expect(document.querySelector('[data-evtx-region="histogram"]')).toBeNull();
      expect(screen.queryByText(/No events to chart/)).toBeNull();
      expect(visibleSummary()).toEqual({
        generation: useEvtxStore.getState().loadGeneration,
        textLogs: 1,
        events: null,
      });
    });

    it("keeps a confirmed empty EVTX beside a readable archived text log", () => {
      const event = "bundle.zip::System.evtx";
      const text = "bundle.zip::logs/app.log";
      loadFiles([archivedTextLog(text)]);
      useEvtxStore.setState({
        channels: [
          { name: event, eventCount: 0, sourceType: { file: { path: event } } },
          { name: text, eventCount: 1, sourceType: { file: { path: text } } },
        ],
        selectedChannels: new Set([event, text]),
        coverageDetails: [{ source: event, kind: "empty", reason: "source produced no readable records" }],
      });
      render(<EventLogWorkspace />);
      expect(document.querySelector('[data-evtx-region="histogram"]')).toHaveTextContent("No events to chart.");
    });

    it("withholds the event counts for an archive whose evtx files failed beside a readable text log", async () => {
      useEvtxLayoutStore.getState().setActiveView("charts");
      useEvtxStore.setState({
        records: [archivedTextLog("C:\\Evidence\\AgentExecutor.log")],
        selectedChannels: new Set(["C:\\Evidence\\AgentExecutor.log"]),
        coverageGaps: [
          "C:\\Evidence\\System.evtx: file is corrupt",
          "C:\\Evidence\\Application.evtx: file is corrupt",
        ],
      });
      render(
        <>
          <EventLogWorkspace />
          <StatusBar />
        </>,
      );

      expect(visibleSummary()).toMatchObject({ textLogs: 1, events: null });
      expect(screen.getByTestId("status-bar-left").textContent).toBe("Files · 1 text log");
      expect(await screen.findByText(/No Windows events were read/i)).toBeVisible();
      expect(document.querySelector('[data-evtx-region="histogram"]')).toBeNull();
      for (const id of ["events", "errors", "warnings", "critical"]) {
        expect(screen.queryByTestId(`kpi-value-${id}`)).toBeNull();
      }
    });

    it("publishes the event counts as soon as one event record is read beside the text logs", async () => {
      useEvtxLayoutStore.getState().setActiveView("charts");
      loadFiles([
        archivedTextLog("C:\\Evidence\\ime.log"),
        { ...record("Error", { channel: "System" }) },
      ]);
      render(<EventLogWorkspace />);

      expect(visibleSummary()).toMatchObject({
        textLogs: 1,
        events: { visible: 2, loaded: 2, channels: 1, errors: 1 },
      });
      expect(await screen.findByTestId("kpi-value-events")).toHaveTextContent(/^2$/);
      expect(screen.getByTestId("kpi-value-errors")).toHaveTextContent(/^1$/);
      act(() => useEvtxStore.setState({ filterSearch: "no such message" }));
      const charts = within(screen.getByRole("tabpanel", { name: "Charts" }));
      expect(await charts.findByText(/No events to chart/)).toBeVisible();
    });
  });

  it("keys the summary by load generation and republishes under the next one", () => {
    render(<EventLogWorkspace />);
    const first = useEvtxStore.getState().loadGeneration;
    expect(visibleSummary()?.generation).toBe(first);

    act(() => useEvtxStore.setState({ loadGeneration: first + 1 }));
    expect(visibleSummary()?.generation).toBe(first + 1);
  });

  describe("correlation counts", () => {
    const complete = {
      counts: { exact: 2, candidate: 1, ambiguous: 0, coverageBlocked: 0 },
      edgeInputComplete: true,
    };
    const sessionResult = (sessionId: string, revision: number) => ({
      status: {
        sessionId,
        revision,
        totalItems: 0,
        eventItems: 0,
        logItems: 0,
        totalUnplaced: 0,
        totalEdges: 0,
        totalCoverageGaps: 0,
        finalized: true,
      },
      initialPage: {},
      diagnosis: {
        findings: [],
        evidence: [],
        coverageGaps: [],
        correlations: [],
        events: [],
        overview: {
          outcome: "noFindings" as const,
          headline: "No issues found",
          findingCount: 0,
          actionableFindingCount: 0,
          coverageGapCount: 0,
          evidenceCount: 0,
          correlationCount: 0,
          errorTokenEventCount: 0,
        },
      },
    });

    it.each(["matching", "wrong kind", "outside input", "mixed conflict", "mixed unrelated", "paged conflict", "paged unrelated"] as const)(
      "withdraws only disputed archive actions when correlation rejects a reply (%s)", async (kind) => {
        onTestFinished(() => { vi.mocked(buildEventLogAnalysisSession).mockReset(); });
        const mixed = kind.startsWith("mixed");
        const paged = kind.startsWith("paged");
        const wrongCount = kind === "wrong kind" || paged;
        const events = mixed ? [recordFor(1), recordFor(2), recordFor(3)] : [recordFor(1)];
        const position = events.length;
        const archive = { ...archivedTextLog("archive.zip::agent.log"), id: 7, eventRecordId: 7, eventId: 0,
          timestampEpoch: null, timestamp: "" };
        loadFiles([...events, archive]);
        const result = sessionResult("00000000-0000-4000-8000-000000000970", 1);
        const items = (wrongCount ? [1, 2] : [1]).map((n) => {
          const item = eventItem(n, recordFor(n).timestampEpoch);
          return { ...item, origin: { ...item.origin, inputOrdinal: kind === "outside input" || (kind === "paged unrelated" && n === 2) ? 2 : n - 1 } };
        });
        const eventItems = wrongCount ? 2 : events.length;
        const status = { ...result.status, totalItems: eventItems, eventItems, totalUnplaced: wrongCount ? 0 : 1,
          totalEdges: mixed ? 1 : 0 };
        if (paged) {
          table.visibleRows = 2;
          onTestFinished(() => { table.visibleRows = 0; table.timeline.mockReset(); });
          table.timeline.mockReset().mockResolvedValue({
            ...status, offset: 1, nextOffset: null, serializedBytes: 1_024, items: items.slice(1),
            edgesPreview: [], unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          });
        }
        if (mixed) {
          table.origins.mockReset().mockResolvedValue({
            sessionId: status.sessionId, revision: status.revision, offset: 0, occurrenceOffset: 0,
            nextOffset: null, nextOccurrenceOffset: 0, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
            items: events.slice(1).map(({ eventRecordId, timestampEpoch }) => {
              const item = eventItem(eventRecordId, timestampEpoch);
              if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
              const inputOrdinal = eventRecordId === 3 ? 4 : kind === "mixed conflict" ? position : 1;
              return { ...item, origin: { ...item.origin, inputOrdinal } };
            }),
          });
        }
        vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
          ...result, status, initialPage: {
            ...status, offset: 0, nextOffset: mixed || paged ? 1 : null, serializedBytes: 4_096, items: items.slice(0, paged ? 1 : items.length),
            edgesPreview: mixed ? fixtureEdges("exactPair", 1) : [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
            unplacedPreview: wrongCount ? [] : [{
              reason: "missingTimestamp", message: archive.message, logInput: { kind: "record", ordinal: position },
              origin: { kind: "log", file: archive.sourceLabel, source: archive.sourceLabel, line: 7,
                recordId: 7, component: archive.provider, machine: archive.computer, bundle: null },
            }],
          },
          diagnosis: {
            ...result.diagnosis,
            overview: { ...result.diagnosis.overview, outcome: "confirmedFailure", headline: "Enrollment failed",
              findingCount: 1, actionableFindingCount: 1, evidenceCount: 1 },
            findings: [{
              findingId: "f-1", class: "confirmedFailure", severity: "error", confidence: "high",
              title: "Enrollment failed", summary: "The provider reported a failure.",
              evidence: [{ kind: "textLog", value: { archiveRecordIndex: position, source: archive.sourceLabel,
                filePath: archive.sourceLabel, entryId: 7, lineNumber: 7 } }],
              evidenceOmitted: 0, coverageGaps: [], recommendedChecks: [],
            }],
          },
        });
        render(<EventLogWorkspace />);
        const finding = within(await screen.findByRole("article", { name: "Enrollment failed" }, { timeout: 3_000 }));
        if (mixed) {
          fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
          const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
          expect(await panel.findByRole("button", { name: /Retry/i }, { timeout: 3_000 })).toBeVisible();
          expect(table.origins).toHaveBeenCalledWith(status.sessionId, 1, [rid(2), rid(3)], 0, 0);
        }
        if (paged) {
          const timeline = within(screen.getByRole("region", { name: "Unified timeline entries" }));
          expect(await timeline.findByText("message 2")).toBeVisible();
          expect(table.timeline).toHaveBeenCalledWith(status.sessionId, 1, expect.any(Number));
        }
        const show = finding.queryByRole("button", { name: /^Show in table\b/ });
        if (kind === "wrong kind" || kind.endsWith("conflict")) expect(show).toBeNull();
        else expect(show).toBeVisible();
      },
    );

    it.each([
      ["complete", 1], ["complete", 2], ["partial", 0], ["partial", 2],
      ["retained", 0], ["retained", 2], ["retained hidden", 0], ["retained hidden", 2],
      ["later page", 1], ["later page", 2], ["copy warning", 2],
      ["chain filter", 1], ["chain filter", 2],
    ] as const)("withdraws archive text only for a competing Table ordinal (%s, %i)", async (mode, ordinal) => {
      const copyWarning = mode === "copy warning";
      const filterChain = mode === "chain filter";
      const paged = mode === "later page" || copyWarning || filterChain;
      const partial = mode !== "complete" && !paged;
      const prior = mode.startsWith("retained") ? [recordFor(3), recordFor(4)] : null;
      if (!prior) vi.useFakeTimers();
      table.visibleRows = 3;
      onTestFinished(() => {
        vi.mocked(buildEventLogAnalysisSession).mockReset();
        table.visibleRows = 0;
        vi.useRealTimers();
      });
      const first = recordFor(1);
      const second = recordFor(2);
      if (copyWarning) second.processId = null;
      // A partial lookup returns rid(1) first, but the earlier timeline event is rid(2).
      if (partial) [first.timestampEpoch, second.timestampEpoch] = [second.timestampEpoch, first.timestampEpoch];
      const events = [first, second];
      const archive = { ...archivedTextLog("archive.zip::agent.log"), timestamp: "", timestampEpoch: null, eventId: 0 };
      // The edge joins events 1 and 2. The archive precedes the third submitted event.
      const extra = copyWarning || filterChain ? [recordFor(3)] : [];
      const submitted = [...events, archive, ...extra];
      loadFiles(prior ?? submitted);
      const initialColumns = defaultColumnConfig();
      useEvtxStore.setState({ columnConfig: paged || mode === "retained hidden"
        ? { ...initialColumns, order: initialColumns.order.filter((id) => id !== "links") } : initialColumns });
      if (prior) {
        useEvtxLayoutStore.getState().setActiveView("correlation");
        const previous = sessionResult("00000000-0000-4000-8000-000000000839", 1);
        const status = { ...previous.status, totalItems: 2, eventItems: 2, totalEdges: 1 };
        vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
          ...previous, status, initialPage: {
            ...status, offset: 0, nextOffset: null, serializedBytes: 4_096,
            items: prior.map((row) => eventItem(row.eventRecordId, row.timestampEpoch)),
            edgesPreview: fixtureEdges("exactPair", 2), unplacedPreview: [], coverageGapsPreview: [],
            coverageGapSources: { sources: [], totalSources: 0 },
          },
        });
      }
      const claimant = partial ? 0 : copyWarning ? 2 : 1;
      const items = [...events, ...extra].map((record, index) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        if (copyWarning && record === second) item.origin.processId = 41;
        const inputOrdinal = !filterChain && index === claimant ? ordinal : submitted.indexOf(record);
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText } };
      });
      const result = sessionResult("00000000-0000-4000-8000-000000000970", 1);
      const edgesPreview = mode === "later page" ? [] : fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: items.length, eventItems: items.length, totalEdges: edgesPreview.length, totalUnplaced: 1 };
      const preview = "Message omitted by the analysis transport limit";
      const queueReplacement = () => vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
        ...result, status,
        diagnosis: {
          ...result.diagnosis,
          overview: { ...result.diagnosis.overview, outcome: "confirmedFailure", headline: "Enrollment failed",
            findingCount: 1, actionableFindingCount: 1, evidenceCount: 1 },
          findings: [{
            findingId: "f-1", class: "confirmedFailure", severity: "error", confidence: "high",
            title: "Enrollment failed", summary: "The provider reported a failure.",
            evidence: [{ kind: "textLog", value: { archiveRecordIndex: 2, source: "[redacted]", filePath: "[redacted]",
              entryId: archive.eventRecordId, lineNumber: archive.eventRecordId } }],
            evidenceOmitted: 0, coverageGaps: [], recommendedChecks: [],
          }],
        },
        initialPage: {
          ...status, offset: 0, nextOffset: 1, serializedBytes: 4_096,
          items: partial ? items.slice(1) : items.slice(0, 1),
          edgesPreview, coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          unplacedPreview: [{
            reason: "missingTimestamp", message: preview, messageProjected: true, logInput: { kind: "record", ordinal: 2 },
            origin: { kind: "log", file: archive.sourceLabel, source: archive.sourceLabel, line: archive.eventRecordId,
              recordId: archive.eventRecordId, component: archive.provider, machine: archive.computer, bundle: null },
          }],
        },
      });
      let deliverPage!: () => void;
      table.timeline.mockReset().mockReturnValue(new Promise((resolve) => {
        deliverPage = () => resolve({
          ...status, offset: 1, nextOffset: null, serializedBytes: 1_024,
          items: items.slice(1).map((item) => filterChain && item.origin.stableId === rid(2)
            ? { ...item, origin: { ...item.origin, inputOrdinal: ordinal } } : item),
          edgesPreview: [], unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        });
      }));
      const lookup = {
        sessionId: status.sessionId, revision: status.revision, offset: 0, occurrenceOffset: 0,
        nextOffset: partial ? 1 : null, nextOccurrenceOffset: 0, items: items.slice(0, partial ? 1 : 2),
        notFoundIds: [], omittedBy: partial ? "rows" : null, serializedBytes: 1_024,
      };
      let finishLookup!: () => void;
      table.origins.mockReset().mockReturnValueOnce(copyWarning
        ? new Promise((resolve) => { finishLookup = () => resolve(lookup); })
        : Promise.resolve(lookup)).mockReturnValue(new Promise(() => undefined));
      if (!prior) queueReplacement();
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      if (prior) {
        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        expect(await panel.findByRole("option", { name: /^Exact, .*2 entries$/ }, { timeout: 3_000 })).toBeVisible();
        expect(panel.getByRole("region", { name: "Sequence" })).toHaveTextContent("message 4");
        vi.useFakeTimers();
        queueReplacement();
        act(() => loadFiles([...events, archive]));
      }
      await advance(150);
      const timeline = () => within(screen.getByRole("region", { name: "Unified timeline entries" }));
      const full = () => timeline().queryByRole("region", { name: "Full message" });
      const finding = () => within(screen.getByRole("article", { name: "Enrollment failed" }));
      const show = { name: /^Show in table\b/ };
      expect(table.origins).not.toHaveBeenCalled();
      if (!prior) {
        expect(finding().getByRole("button", show)).not.toHaveAttribute("aria-disabled", "true");
        expect(table.timeline).toHaveBeenCalledWith(status.sessionId, 1, expect.any(Number));
        act(() => timeline().getByRole("button", { name: "Show full message" }).click());
        expect(full()?.textContent).toBe(archive.message);
      }

      if (paged) {
        expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
        expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
        expect(timeline().getAllByText("Loading timeline row…")).toHaveLength(items.length - 1);
        await act(async () => deliverPage());
      }
      await advance(1_500);
      if (!paged) expect(table.origins).toHaveBeenNthCalledWith(1, status.sessionId, status.revision, [rid(1), rid(2)], 0, 0);
      if (paged) {
        expect(timeline().getByText(second.message)).toBeVisible();
      } else if (partial) {
        expect(table.origins).toHaveBeenNthCalledWith(2, status.sessionId, status.revision, [rid(1), rid(2)], 1, 0);
      } else {
        const links = (n: number) => within(screen.getByRole("row", { name: new RegExp(`message ${n}`) }))
          .getByRole("gridcell", { name: /^Links:/ });
        expect(links(1)).toHaveTextContent(/^1$/);
        expect(links(2).textContent).toBe(ordinal === 2 ? "?" : "1");
      }
      if (prior) {
        expect(correlation().analysis).toMatchObject({ sessionId: status.sessionId, revision: 1 });
        expect(screen.getByRole("tabpanel", { name: "Correlation" })).toBeVisible();
        expect(table.timeline).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, expect.any(Number));
        fireEvent.click(screen.getByRole("tab", { name: "Table" }));
        await advance(150);
        expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
        if (mode === "retained hidden") expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
        const open = timeline().queryByRole("button", { name: "Show full message" });
        if (open) fireEvent.click(open);
        if (ordinal === 2) expect.soft(timeline().queryByText(archive.message)).toBeNull();
      }
      const expectCurrentMessage = () => {
        if (ordinal !== 2) {
          expect(finding().getByRole("button", show)).not.toHaveAttribute("aria-disabled", "true");
          expect(full()?.textContent).toBe(archive.message);
        } else {
          expect.soft(finding().queryByRole("button", show)).toBeNull();
          expect.soft(full()).toBeNull();
          expect.soft(timeline().queryByRole("button", { name: /full message/i })).toBeNull();
          expect.soft(timeline().queryByText(preview)).toBeVisible();
        }
      };
      expectCurrentMessage();
      const columns = useEvtxStore.getState().columnConfig;
      act(() => useEvtxStore.setState({
        columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") },
      }));
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      expectCurrentMessage();
      if (paged) {
        vi.useRealTimers();
        const { useEvtxCorrelationStore } = await import("./evtx-correlation-store");
        const previous = useEvtxCorrelationStore.getState();
        onTestFinished(() => { useEvtxCorrelationStore.setState(previous); });
        fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        if (filterChain) {
          fireEvent.click(await panel.findByRole("option", { name: /^Exact, .*2 entries$/ }, { timeout: 3_000 }));
          const filter = () => panel.getByRole("button", { name: "Filter table to chain" });
          await waitFor(() => expect(filter()).not.toHaveAttribute("aria-disabled", "true"), { timeout: 3_000 });
          expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, status.revision, [rid(1), rid(2)], 0, 0);
          expect(table.timeline).toHaveBeenCalledTimes(1);
          fireEvent.click(filter());
          const scope = useEvtxStore.getState().recordScope;
          expect(scope?.kind).toBe("chain");
          expect(scope?.records.has(first)).toBe(true);
          expect.soft(scope?.records.has(second)).toBe(ordinal === 1);
          expect.soft(scope?.records.size).toBe(ordinal === 1 ? 2 : 1);
          expect(scope?.counts.unresolved ?? 0).toBe(ordinal === 1 ? 0 : 1);
          return;
        }
        fireEvent.click(await panel.findByRole("option", { name: /^Not placed \(1\)/ }, { timeout: 3_000 }));
        const listbox = panel.getByRole("listbox");
        if (copyWarning) {
          await waitFor(() => expect(table.origins).toHaveBeenCalledExactlyOnceWith(
            status.sessionId, status.revision, [rid(1), rid(2)], 0, 0,
          ), { timeout: 3_000 });
          expect(listbox).toHaveAttribute("aria-busy", "true");
          expect(listbox).toHaveTextContent("No loaded timeline position");
        } else {
          await waitFor(() => expect(listbox).not.toHaveAttribute("aria-busy", "true"), { timeout: 3_000 });
        }
        const list = within(panel.getByRole("list", { name: "Unplaced entries" }));
        const row = within(list.getByRole("listitem"));
        expect(row.getByText(preview)).toBeVisible();
        if (ordinal === 2) {
          expect.soft(row.queryByRole("button", show)).toBeNull();
          expect.soft(row.queryByRole("button", { name: /full message/i })).toBeNull();
          expect.soft(row.queryByText(archive.message)).toBeNull();
        } else {
          expect(row.getByRole("button", show)).not.toHaveAttribute("aria-disabled", "true");
          fireEvent.click(row.getByRole("button", { name: "Show full message" }));
          expect(row.getByRole("region", { name: "Full message" }).textContent).toBe(archive.message);
        }
        if (copyWarning) {
          vi.mocked(writeText).mockClear();
          const pane = within(panel.getByRole("region", { name: "Items without a timestamp" }));
          fireEvent.click(pane.getByRole("button", { name: "Copy as text" }));
          const warning = { name: /Copy unplaced list as text/i };
          const dialog = screen.getByRole("dialog", warning);
          expect(dialog).toHaveAccessibleDescription(/Full includes unmasked identifiers.*secrets/i);
          expect(writeText).not.toHaveBeenCalled();
          await act(async () => finishLookup());
          await waitFor(() => expect(listbox).not.toHaveAttribute("aria-busy", "true"));
          expect(listbox).toBeInTheDocument();
          expect(listbox).not.toHaveTextContent("No loaded timeline position");
          expect(writeText).not.toHaveBeenCalled();
          expect(screen.getByRole("dialog", warning)).toBe(dialog);
          expect(dialog).toBeVisible();
        }
      }
      expect(table.origins).toHaveBeenCalledTimes(mode === "later page" ? 0 : partial ? 2 : 1);
      expect(table.timeline).toHaveBeenCalledTimes(1);
    });

    it.each([
      ["complete", 1], ["complete", 2], ["partial", 1], ["hidden", 1],
    ] as const)("withdraws only a disputed archive finding outside the preview (%s, %i placed claims)", async (mode, claims) => {
      const partial = mode === "partial";
      const hidden = mode === "hidden";
      vi.useFakeTimers();
      table.visibleRows = 5;
      onTestFinished(() => { table.visibleRows = 0; vi.useRealTimers(); });
      const events = [1, 2, 3].map(recordFor);
      const logs = ["agent.log", "other.log"].map((name) => ({
        ...archivedTextLog(name), timestamp: "", timestampEpoch: null, eventId: 0,
      }));
      loadFiles([...events, ...logs]);
      const columns = defaultColumnConfig();
      const withoutLinks = { ...columns, order: columns.order.filter((id) => id !== "links") };
      useEvtxStore.setState({ columnConfig: hidden ? withoutLinks : columns });
      const items = events.map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText } };
      });
      const sessionId = "00000000-0000-4000-8000-000000000970";
      const reply = (revision: number): Awaited<ReturnType<typeof buildEventLogAnalysisSession>> => {
        const result = sessionResult(sessionId, revision);
        const status = { ...result.status, totalItems: 3, eventItems: 3, totalEdges: 1, totalUnplaced: 2 };
        return {
          status,
          diagnosis: {
            ...result.diagnosis,
            overview: { ...result.diagnosis.overview, outcome: "confirmedFailure", headline: "Enrollment failed",
              findingCount: 1, actionableFindingCount: 1, evidenceCount: 2 },
            findings: [{
              findingId: "f-1", class: "confirmedFailure", severity: "error", confidence: "high",
              title: "Enrollment failed", summary: "The provider reported a failure.",
              evidence: logs.map((log, index) => ({ kind: "textLog" as const, value: {
                archiveRecordIndex: 3 + index, source: log.sourceLabel, filePath: "[redacted]",
                entryId: log.eventRecordId, lineNumber: log.eventRecordId,
              } })),
              evidenceOmitted: 0, coverageGaps: [], recommendedChecks: [],
            }],
          },
          initialPage: {
            ...status, offset: 0, nextOffset: revision === 1 ? 1 : null, serializedBytes: 4_096,
            items: revision === 1 ? items.slice(0, 1).map((item) => hidden
              ? { ...item, origin: { ...item.origin, inputOrdinal: 3 } } : item) : items,
            unplacedPreview: [],
            edgesPreview: fixtureEdges("exactPair", 1), coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          },
        };
      };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce(reply(1)).mockResolvedValueOnce(reply(2));
      table.timeline.mockReset().mockReturnValue(new Promise(() => undefined));
      const linked = items.slice(1, partial ? 2 : 3);
      table.origins.mockReset().mockResolvedValueOnce({
        sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: partial ? 1 : null, nextOccurrenceOffset: 0,
        items: linked.map((item, index) => index < linked.length - claims ? item
          : { ...item, origin: { ...item.origin, inputOrdinal: 3 } }),
        notFoundIds: [], omittedBy: partial ? "rows" : null, serializedBytes: 1_024,
      }).mockReturnValue(new Promise(() => undefined));
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      const card = () => within(screen.getByRole("article", { name: "Enrollment failed" }));
      const target = { name: /^Show in table: .*agent\.log/ };
      const other = { name: /^Show in table: .*other\.log/ };
      const expectDispute = () => {
        expect.soft(card().queryByRole("button", target)).toBeNull();
        expect(card().getByRole("button", other)).not.toHaveAttribute("aria-disabled", "true");
      };
      await advance(150);
      if (hidden) {
        expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
        expectDispute();
      } else {
        expect(card().getByRole("button", target)).not.toHaveAttribute("aria-disabled", "true");
      }
      expect(table.origins).not.toHaveBeenCalled();
      await advance(1_500);
      if (!hidden) {
        expect(table.origins).toHaveBeenNthCalledWith(1, sessionId, 1, [rid(2), rid(3)], 0, 0);
        if (partial) {
          expect(table.origins).toHaveBeenNthCalledWith(2, sessionId, 1, [rid(2), rid(3)], 1, 0);
        }
        expectDispute();
        act(() => useEvtxStore.setState({ columnConfig: withoutLinks }));
      }
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      expectDispute();
      // Rebuild with a new event object, keeping the cited archive objects and positions unchanged.
      act(() => useEvtxStore.setState({ records: [recordFor(1), ...events.slice(1), ...logs] }));
      await advance(150);
      expect(correlation().analysis).toMatchObject({ sessionId, revision: 2 });
      expect(card().getByRole("button", target)).not.toHaveAttribute("aria-disabled", "true");
      expect(table.origins).toHaveBeenCalledTimes(hidden ? 0 : partial ? 2 : 1);
    });

    it.each([
      [10, "lookup pair"], [12, "lookup pair"], [12, "preview pair"],
      [12, "preview"], [12, "lookup"], [12, "pending"], [12, "pending after owner"],
      [12, "preview PID conflict", { page: 0, window: 41, preferred: false }],
      [12, "preview PID match", { page: 0, window: 0, preferred: true }],
      [12, "preview PID missing", { page: null, window: 41, preferred: true }],
      [12, "preview PID absent in window", { page: 0, window: null, preferred: true }],
    ] as const)("rechecks Details tie preference for disputed ordinal %i (%s)", async (
      ordinal, mode, pid?: { page: number | null; window: number | null; preferred: boolean },
    ) => {
      const firstPage = mode.startsWith("preview");
      const pending = mode.startsWith("pending");
      const edgeOffset = pid || mode === "pending after owner" ? 13 : 1;
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const center = recordFor(1).timestampEpoch;
      // With a known owner, the preview contains all thirteen ties. The lookup endpoints follow that window.
      const records = Array.from({ length: edgeOffset === 13 ? 15 : 13 }, (_, i) => ({
        ...recordFor(i + 1), timestampEpoch: i < 13 ? center : center + 10_000,
        processId: null,
      }));
      const items = records.map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        if (pid && inputOrdinal === ordinal) item.origin.processId = pid.window;
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText } };
      });
      const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
      const status = { ...result.status, totalItems: items.length, eventItems: items.length, totalEdges: 1 };
      const claim = (item: (typeof items)[number]) => ({ ...item, origin: { ...item.origin, inputOrdinal: ordinal } });
      const preview = firstPage && !pid
        ? items.slice(0, mode === "preview" ? 1 : 2).map(claim)
        : items.slice(0, edgeOffset).map((item, i) => pid && i === ordinal
          ? { ...item, origin: { ...item.origin, processId: pid.page } } : item);
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: preview.length, serializedBytes: 4_096, items: preview, unplacedPreview: [],
          edgesPreview: fixtureEdges("exactPair", edgeOffset), coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      table.timeline.mockReset().mockReturnValue(new Promise(() => undefined));
      table.origins.mockReset().mockResolvedValueOnce({
        sessionId: status.sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: pending ? 1 : null, nextOccurrenceOffset: 0,
        items: items.slice(edgeOffset, edgeOffset + (pending ? 1 : 2))
          .map((item, i) => i === 0 || mode === "lookup pair" ? claim(item) : item),
        notFoundIds: [], omittedBy: pending ? "rows" : null, serializedBytes: 1_024,
      }).mockReturnValue(new Promise(() => undefined));
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockResolvedValue({
        ...status, startMs: center - 5_000, endMs: center + 5_000, items: items.slice(0, 13), offset: 0, nextOffset: null,
        windowItems: 13, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 4_096,
      });
      vi.useFakeTimers();
      onTestFinished(() => { query.mockRestore(); vi.useRealTimers(); });
      loadFiles(records);
      const columns = defaultColumnConfig();
      const hidden = { ...columns, order: columns.order.filter((id) => id !== "links") };
      useEvtxStore.setState({ selectedRecordId: 13, columnConfig: hidden });
      useEvtxLayoutStore.getState().setRailTab("details");
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      const check = (preferred: boolean) => {
        const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
        const rows = context.getAllByRole("listitem");
        expect(rows).toHaveLength(12);
        expect.soft(rows[11]).toHaveTextContent(preferred ? "message 13" : "message 12");
        expect.soft(context.queryByRole("listitem", { current: true })).toBe(preferred ? rows[11] : null);
        expect(useEvtxStore.getState().selectedRecordId).toBe(13);
      };
      await advance(150);
      await advance(1_500);
      expect(table.origins).not.toHaveBeenCalled();
      if (firstPage) {
        expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
        check(pid?.preferred ?? false);
        expect(query).toHaveBeenCalledTimes(1);
        expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
        return;
      }
      check(true);
      act(() => useEvtxStore.setState({ columnConfig: columns }));
      await advance(1_500);
      const ids = [rid(edgeOffset + 1), rid(edgeOffset + 2)];
      expect(table.origins).toHaveBeenNthCalledWith(1, status.sessionId, 1, ids, 0, 0);
      if (pending) expect(table.origins).toHaveBeenNthCalledWith(2, status.sessionId, 1, ids, 1, 0);
      check(ordinal !== 12);
      act(() => useEvtxStore.setState({ columnConfig: hidden }));
      await advance(1_500);
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      check(ordinal !== 12);
      expect(query).toHaveBeenCalledTimes(1);
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
      expect(table.origins).toHaveBeenCalledTimes(pending ? 2 : 1);
    });

    it.each([
      [0, 41, false], [41, 41, true], [null, 41, true], [0, null, true],
    ] as const)("rechecks Details tie after late Links PID %s against window PID %s", async (linksPid, windowPid, preferred) => {
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const center = recordFor(1).timestampEpoch;
      const records = Array.from({ length: 13 }, (_, i) => ({
        ...recordFor(i + 1), timestampEpoch: center, processId: null,
      }));
      const items = records.map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, center);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: {
          ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText,
          processId: inputOrdinal === 12 ? windowPid : null,
        } };
      });
      const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
      const status = { ...result.status, totalItems: 13, eventItems: 13, totalEdges: 1 };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: 12, serializedBytes: 4_096, items: items.slice(0, 12), unplacedPreview: [],
          edgesPreview: fixtureEdges("exactPair", 11), coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      table.timeline.mockReset().mockReturnValue(new Promise(() => undefined));
      table.origins.mockReset().mockResolvedValueOnce({
        sessionId: status.sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
        items: items.slice(11).map((item) => item.origin.inputOrdinal === 12
          ? { ...item, origin: { ...item.origin, processId: linksPid } } : item),
        notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
      });
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockResolvedValue({
        ...status, startMs: center - 5_000, endMs: center + 5_000, items, offset: 0, nextOffset: null,
        windowItems: 13, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 4_096,
      });
      vi.useFakeTimers();
      onTestFinished(() => { query.mockRestore(); vi.useRealTimers(); });
      loadFiles(records);
      const columns = defaultColumnConfig();
      const hidden = { ...columns, order: columns.order.filter((id) => id !== "links") };
      useEvtxStore.setState({ selectedRecordId: 13, columnConfig: hidden });
      useEvtxLayoutStore.getState().setRailTab("details");
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      const check = (current: boolean) => {
        const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
        const rows = context.getAllByRole("listitem");
        expect(rows).toHaveLength(12);
        expect.soft(rows[11]).toHaveTextContent(current ? "message 13" : "message 12");
        expect.soft(context.queryByRole("listitem", { current: true })).toBe(current ? rows[11] : null);
        expect(useEvtxStore.getState().selectedRecordId).toBe(13);
      };
      await advance(150);
      await advance(1_500);
      expect(table.origins).not.toHaveBeenCalled();
      check(true);
      act(() => useEvtxStore.setState({ columnConfig: columns }));
      await advance(1_500);
      expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, [rid(12), rid(13)], 0, 0);
      check(preferred);
      act(() => useEvtxStore.setState({ columnConfig: hidden }));
      await advance(1_500);
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      check(preferred);
      expect(query).toHaveBeenCalledTimes(1);
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
      expect(table.origins).toHaveBeenCalledTimes(1);
    });

    it.each([
      [0, 41, null, false], [0, 0, null, true], [0, null, null, true], [null, 41, null, true],
      [0, 41, { totalItems: 14, eventItems: 14, nextOffset: 13 }, true],
      [0, 41, { eventItems: 12, logItems: 1 }, true],
      [0, 41, { totalUnplaced: 1 }, true],
      [0, 41, { totalEdges: 1 }, true],
      [0, 41, { totalCoverageGaps: 1 }, true],
    ] as const)("checks Table PID %s against Details PID %s with page overrides %j", async (pagePid, windowPid, mismatch, preferred) => {
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const center = recordFor(1).timestampEpoch;
      const records = Array.from({ length: 13 }, (_, i) => ({
        ...recordFor(i + 1), timestampEpoch: center, processId: null,
      }));
      const items = records.map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, center);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText,
          processId: inputOrdinal === 12 ? windowPid : null } };
      });
      const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
      const status = { ...result.status, totalItems: 13, eventItems: 13 };
      const common = { ...status, serializedBytes: 4_096, edgesPreview: [], unplacedPreview: [],
        coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 } };
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
        ...result, status, initialPage: { ...common, offset: 0, nextOffset: 12, items: items.slice(0, 12) },
      });
      table.origins.mockReset();
      table.timeline.mockReset().mockResolvedValue({
        ...common, offset: 12, nextOffset: null, ...mismatch,
        items: items.slice(12).map((item) => ({ ...item, origin: { ...item.origin, processId: pagePid } })),
      });
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockResolvedValue({
        ...status, startMs: center - 5_000, endMs: center + 5_000, items, offset: 0, nextOffset: null,
        windowItems: 13, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 4_096,
      });
      vi.useFakeTimers();
      table.visibleRows = 13;
      onTestFinished(() => {
        table.visibleRows = 0;
        table.timeline.mockReset();
        query.mockRestore();
        vi.useRealTimers();
      });
      loadFiles(records);
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") } });
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      await advance(150);
      await advance(1_500);
      expect(table.timeline).toHaveBeenCalledWith(status.sessionId, 12, expect.any(Number));
      const timeline = within(screen.getByRole("region", { name: "Unified timeline entries" }));
      if (mismatch === null) expect(timeline.getByText("message 13")).toBeVisible();
      else expect.soft(timeline.queryByText("message 13")).toBeNull();
      expect(query).not.toHaveBeenCalled();
      act(() => {
        useEvtxStore.setState({ selectedRecordId: 13 });
        useEvtxLayoutStore.getState().setRailTab("details");
      });
      await advance(1_500);
      const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
      const rows = context.getAllByRole("listitem");
      expect(rows).toHaveLength(12);
      expect(rows[11]).toHaveTextContent(preferred ? "message 13" : "message 12");
      expect(context.queryByRole("listitem", { current: true })).toBe(preferred ? rows[11] : null);
      expect(useEvtxStore.getState().selectedRecordId).toBe(13);
      expect(query).toHaveBeenCalledTimes(1);
      expect(table.origins).not.toHaveBeenCalled();
    });

    it.each([
      "neither", "dock", "details", "submitted", "blank submitted", "conflicting citation", "shifted Details",
      "Table activity", "Table flag", "Table match",
      41, 42, "selected PID missing", "preview PID only", "selected start missing", "preview start only",
    ] as const)("shares identity disputes across Details and the dock (%s)", async (flag) => {
      const missingPid = flag === "selected PID missing" ? 0 : flag === "preview PID only" ? 1 : -1;
      const missingStart = flag === "selected start missing" ? 0 : flag === "preview start only" ? 1 : -1;
      const previewPid = typeof flag === "number" ? flag : missingPid >= 0 || missingStart >= 0 ? 42 : null;
      const start = "2026-10-06T10:19:00Z";
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const center = recordFor(1).timestampEpoch;
      const records = Array.from({ length: 12 }, (_, i) => ({
        ...recordFor(i + 1), timestampEpoch: center + i * 100,
        activityId: previewPid === null && i < 2 ? "x" : null,
        processStartTime: previewPid !== null && i < 2 && i !== missingStart ? start : null,
        processId: previewPid !== null && i < 2 && i !== missingPid ? 42 : null,
      }));
      const items = records.map(({ id, timestampEpoch, activityId, processId, processStartTime, eventRecordIdText }, inputOrdinal) => {
        const item = eventItem(id, timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, activityId, processId, processStartTime, recordIdText: eventRecordIdText } };
      });
      const sessionId = "00000000-0000-4000-8000-000000000843";
      const publish = (revision: number) => {
        const edges = fixtureEdges("exactPair");
        const preview = laterPage && revision === 1 ? items.slice(0, 1)
          : previewPid === null ? items : items.slice(0, 2).map((item, index) => ({
          ...item, origin: { ...item.origin, processId: index === 0 ? 42 : previewPid, processStartTime: start },
        }));
        if (previewPid !== null) {
          for (const edge of edges) {
            edge.key = { kind: "processStart", value: `42|${start}` };
            edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: edge.key.kind, value: edge.key.value }));
          }
        }
        if (preview.length < items.length) {
          table.origins.mockReset().mockResolvedValueOnce({
            sessionId, revision, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
            items: items.slice(0, 2), notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
          });
        }
        if (flag === "conflicting citation" && revision === 1) {
          edges[0].evidence.push({ originId: rid(2), field: "activityId", value: "y" });
        }
        const result = sessionResult(sessionId, revision);
        const status = { ...result.status, totalItems: 12, eventItems: 12, totalEdges: edges.length };
        vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
          ...result, status, initialPage: {
            ...status, offset: 0, nextOffset: preview.length < items.length ? preview.length : null,
            serializedBytes: 4_096, items: preview, edgesPreview: edges,
            unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          },
        });
        return status;
      };
      const laterPage = flag === "Table activity" || flag === "Table flag" || flag === "Table match";
      let status = publish(1);
      let deliverPage!: () => void;
      if (laterPage) {
        table.visibleRows = items.length;
        onTestFinished(() => { table.visibleRows = 0; table.timeline.mockReset(); table.origins.mockReset(); });
        const change = flag === "Table flag" ? { identityConflicts: ["activityId"] }
          : { activityId: flag === "Table activity" ? "y" : "x" };
        table.timeline.mockReset().mockReturnValue(new Promise(resolve => {
          deliverPage = () => resolve({
            ...status, offset: 1, nextOffset: null, serializedBytes: 4_096,
            items: items.slice(1).map((item, i) => i === 0 ? { ...item, origin: { ...item.origin, ...change } } : item),
            edgesPreview: [], unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          });
        }));
      }
      let firstRead = true;
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
        async (_, startMs, endMs) => {
          const surface = endMs - startMs === 150_000 ? "dock" : "details";
          const shifted = surface === "details" && flag === "shifted Details";
          const rows = firstRead && (surface === flag || shifted) ? items.map(item => {
            if (item.origin.recordId !== 2) return item;
            return shifted ? { ...item, timestampMs: item.timestampMs + 1 }
              : { ...item, origin: { ...item.origin, identityConflicts: ["activityId"] } };
          }) : items;
          return { ...status, startMs, endMs, items: rows, offset: 0, nextOffset: null,
            windowItems: rows.length, omittedItems: 0, serializedBytes: 4_096,
            windowItemsBeforeCenter: rows.filter(item => item.timestampMs < (startMs + endMs) / 2).length };
        },
      );
      vi.useFakeTimers();
      onTestFinished(() => { query.mockRestore(); vi.useRealTimers(); });
      const submitted = flag === "submitted" ? "y" : flag === "blank submitted" ? " " : null;
      loadFiles(submitted === null ? records : records.map(row =>
        row.id === 2 ? { ...row, activityId: submitted } : row));
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ selectedRecordId: 1, columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } });
      const layout = useEvtxLayoutStore.getState();
      layout.setRailTab("details");
      layout.setPanel("dock", true);
      render(<EventLogWorkspace />);
      await act(async () => { await import("./EvtxCorrelationDock"); });
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      const check = (linked: boolean) => {
        const details = within(screen.getByRole("region", { name: "Context ±5 min" }));
        expect(details.getAllByRole("listitem")).toHaveLength(12);
        expect(details.getByRole("listitem", { current: true })).toHaveTextContent("message 1");
        expect(details.getByText("message 2")).toBeVisible();
        const dock = within(screen.getByRole("region", { name: "Correlation dock" }));
        const link = details.queryByRole("img", { name: "Exact link to selected event" });
        const badge = dock.queryByText("Exact");
        const open = dock.queryByRole("button", { name: "Open in Correlation view" });
        if (linked) {
          expect(link).toBeVisible();
          expect(badge).toBeVisible();
          expect(open).toBeEnabled();
        } else {
          expect.soft(link).toBeNull();
          expect.soft(badge).toBeNull();
          expect.soft(open).toBeNull();
        }
      };
      await advance(150);
      await advance(1_500);
      for (const width of [5_000, 75_000]) {
        expect(query).toHaveBeenCalledWith(sessionId, center - width, center + width, expect.any(Number));
      }
      if (previewPid !== null) {
        expect(table.origins).toHaveBeenCalledExactlyOnceWith(sessionId, 1, [rid(1), rid(2)], 0, 0);
        check(flag === 42);
        return;
      }
      if (laterPage) {
        expect(table.timeline).toHaveBeenCalledWith(sessionId, 1, expect.any(Number));
        expect(table.origins).toHaveBeenCalledExactlyOnceWith(sessionId, 1, [rid(1), rid(2)], 0, 0);
        check(true);
        await act(async () => deliverPage());
        const timeline = within(screen.getByRole("region", { name: "Unified timeline entries" }));
        expect(timeline.getByText("message 2")).toBeVisible();
      }
      const clean = flag === "neither" || flag === "Table match";
      check(clean);
      if (clean) return;
      firstRead = false;
      for (const id of [3, 1]) {
        act(() => useEvtxStore.getState().setSelectedRecordId(id));
        await advance(1_500);
      }
      expect(correlation().analysis).toMatchObject({ sessionId, revision: 1 });
      check(false);
      status = publish(2);
      act(() => useEvtxStore.getState().setSelectedRecordId(null));
      act(() => useEvtxStore.setState({ records: records.map(row => row.id === 12 ? { ...row } : row) }));
      await advance(150);
      expect(correlation().analysis).toMatchObject({ sessionId, revision: 2 });
      act(() => useEvtxStore.getState().setSelectedRecordId(1));
      await advance(1_500);
      check(true);
    });

    it.each([
      [null, false], ["initial page", false], ["first window", false], ["wider prefix", false],
      [null, true], ["initial page", true], ["first window", true],
    ] as const)("checks the initial page against a recovered Details timestamp with Links hidden (shifted source: %s, twins: %s)", async (shift, twins) => {
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const first = recordFor(1);
      const second = recordFor(2);
      const selected = { ...second, timestamp: new Date(second.timestampEpoch).toISOString(), timestampEpoch: null };
      const extra = twins ? [{ ...second, id: 3, message: recordFor(3).message }] : [];
      let probing = shift === "wider prefix";
      const older = probing ? [3, 4].map((id, i) => ({
        ...recordFor(id), timestampEpoch: second.timestampEpoch - 12_000 + i * 1_000,
      })) : [];
      const items = [...older, first, second, ...extra].map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch, "info", record.message);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText } };
      });
      const sessionId = "00000000-0000-4000-8000-000000000843";
      const shifted = twins
        ? [items[0], items[1], { ...items[2], origin: items[1].origin }]
        : items.map((item, i) => i === 1 ? { ...item, timestampMs: item.timestampMs + 1 } : item);
      const publish = (revision: number) => {
        const result = sessionResult(sessionId, revision);
        const status = { ...result.status, totalItems: items.length, eventItems: items.length };
        const preview = shift === "initial page" && revision === 1 ? shifted : items;
        vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
          ...result, status, initialPage: {
            ...status, offset: 0, nextOffset: null, serializedBytes: 1_024, items: preview, edgesPreview: [],
            unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          },
        });
        return status;
      };
      let status = publish(1);
      let windowRows = shift === "first window" ? shifted : items;
      const continuation = probing ? vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryTimelinePage")
        .mockRejectedValue(new Error("Window continuation failed")) : null;
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
        async (_, startMs, endMs) => {
          const rows = windowRows.filter(item => item.timestampMs >= startMs && item.timestampMs <= endMs);
          const wider = probing && rows.length === items.length;
          return {
            ...status, startMs, endMs, offset: windowRows.filter(item => item.timestampMs < startMs).length,
            items: wider ? [{ ...items[older.length + 1], timestampMs: items[0].timestampMs }] : rows,
            nextOffset: wider ? 1 : null, windowItems: rows.length, omittedItems: wider ? rows.length - 1 : 0,
            windowItemsBeforeCenter: rows.filter(item => item.timestampMs < (startMs + endMs) / 2).length, serializedBytes: 1_024,
          };
        },
      );
      vi.useFakeTimers();
      onTestFinished(() => { continuation?.mockRestore(); query.mockRestore(); vi.useRealTimers(); });
      table.origins.mockReset();
      loadFiles([...older, first, selected, ...extra]);
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ selectedRecordId: 2, columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } });
      useEvtxLayoutStore.getState().setRailTab("details");
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      const check = (current: number | null) => {
        const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
        const shown = context.getAllByRole("listitem");
        expect(shown).toHaveLength(probing ? items.length - older.length : items.length);
        const rows = shown.slice(probing ? 0 : older.length);
        expect(rows[0]).toHaveTextContent(first.message);
        expect(rows[1]).toHaveTextContent(second.message);
        if (twins) expect(rows[2]).toHaveTextContent(extra[0].message);
        if (current !== 1) {
          expect(within(rows[1]).getByText(!twins && windowRows === shifted ? "+1 ms" : "0 ms")).toBeVisible();
          if (twins) expect(within(rows[2]).getByText("0 ms")).toBeVisible();
        }
        expect.soft(context.queryByRole("listitem", { current: true })).toBe(current === null ? null : rows[current - 1]);
        if (current === null) expect.soft(context.queryByText("Selected")).toBeNull();
        expect(context.queryByRole("img", { name: /link to selected event/i })).toBeNull();
      };
      await advance(150);
      await advance(1_500);
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      if (continuation) {
        expect(query.mock.calls.map(([, start, end]) => (end - start) / 2)).toEqual([5_000, 30_000]);
        expect(continuation).toHaveBeenCalledWith(sessionId, 1, 3);
        const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
        expect(context.getByText("Read all entries within ±5 s. Wider read failed.")).toBeVisible();
        expect(context.queryByText(/closer entries may be missing|the read failed/i)).toBeNull();
      }
      check(shift ? null : 2);
      probing = false;
      windowRows = items;
      for (const id of twins ? [1, 2, 3] : [1, 2]) {
        act(() => useEvtxStore.getState().setSelectedRecordId(id));
        await advance(1_500);
        check(shift && id === 2 ? null : id);
      }
      expect(correlation().analysis).toMatchObject({ sessionId, revision: 1 });
      expect(table.origins).not.toHaveBeenCalled();
      if (!shift) return;
      status = publish(2);
      act(() => useEvtxStore.getState().setSelectedRecordId(null));
      act(() => useEvtxStore.setState({ records: [...older, { ...first }, selected, ...extra] }));
      await advance(150);
      expect(correlation().analysis).toMatchObject({ sessionId, revision: 2 });
      act(() => useEvtxStore.getState().setSelectedRecordId(2));
      await advance(1_500);
      check(2);
    });

    it.each([false, true])("marks only backed direct peers in Details with Table Links hidden (filtered: %s)", async (filtered) => {
      const { T0, synthetic } = await import("./evtx-correlation-test-fixtures");
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const records = Array.from({ length: 12 }, (_, i) => ({
        ...recordFor(i + 1), timestampEpoch: T0 + i * 100, processId: null,
        activityId: i < 2 ? "x" : null,
      }));
      const items = records.map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: {
          ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText,
          activityId: record.activityId, processId: record.id === 6 ? 0 : null,
        } };
      });
      // The window contradicts event 6's observed PID and gives event 7's position a second owner.
      const windowItems = items.map((item, i) => ({ ...item, origin: {
        ...item.origin, processId: i === 5 ? 41 : null, inputOrdinal: i === 11 ? 6 : i,
      } }));
      const unsupported = synthetic("one-sided", rid(2), rid(5));
      const edges = [
        ...fixtureEdges("exactPair"), ...fixtureEdges("secondaryPair", 1),
        synthetic("transitive", rid(3), rid(4)),
        { ...unsupported, evidence: unsupported.evidence.slice(0, 1) },
        synthetic("pid-conflict", rid(2), rid(6)), synthetic("ordinal-conflict", rid(2), rid(7)),
      ];
      const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
      const status = { ...result.status, totalItems: items.length, eventItems: items.length, totalEdges: edges.length };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, items, unplacedPreview: [],
          edgesPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      table.edges.mockReset().mockResolvedValue({ ...status, offset: 0, nextOffset: null, edges, serializedBytes: 4_096 });
      table.origins.mockReset();
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
        async (sessionId, startMs, endMs) => ({
          ...status, sessionId, startMs, endMs, items: windowItems, offset: 0, nextOffset: null,
          windowItems: windowItems.length, omittedItems: 0, serializedBytes: 4_096,
          windowItemsBeforeCenter: windowItems.filter((item) => item.timestampMs < (startMs + endMs) / 2).length,
        }),
      );
      vi.useFakeTimers();
      onTestFinished(() => { query.mockRestore(); vi.useRealTimers(); });
      loadFiles(filtered ? [...records, { ...recordFor(13), activityId: "x" }] : records);
      if (filtered) useEvtxStore.setState({ filterEventIds: "101-112" });
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ selectedRecordId: 2, columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") } });
      const layout = useEvtxLayoutStore.getState();
      layout.setRailTab("details");
      layout.setPanel("insights", false);
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      await advance(150);
      await advance(1_500);
      expect(buildEventLogAnalysisSession).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ records }));
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      expect(query).not.toHaveBeenCalled();
      expect(table.edges).not.toHaveBeenCalled();
      act(() => { useEvtxStore.getState().setSelectedRecordId(null); layout.setPanel("insights", true); });
      await advance(1_500);
      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
      expect(query).not.toHaveBeenCalled();
      expect(table.edges).not.toHaveBeenCalled();

      act(() => useEvtxStore.getState().setSelectedRecordId(2));
      await advance(150);
      await advance(1_500);
      const context = () => within(screen.getByRole("region", { name: "Context ±5 min" }));
      const rows = context().getAllByRole("listitem");
      expect(rows).toHaveLength(12);
      expect(context().getByRole("listitem", { current: true })).toBe(rows[1]);
      expect(within(rows[0]).getByRole("img", { name: "Exact link to selected event" })).toBeVisible();
      expect(within(rows[2]).getByRole("img", { name: "Candidate link to selected event" })).toBeVisible();
      const warning = context().queryByText(/computed over the 12 events visible\. Events outside the view can make an Exact link ambiguous\./);
      if (filtered) expect(warning).toBeVisible();
      else expect(warning).toBeNull();
      rows.forEach((row, i) => {
        expect(within(row).getByText(`message ${i + 1}`)).toBeVisible();
        if (i !== 0 && i !== 2) expect(within(row).getAllByRole("img")).toEqual([
          within(row).getByRole("img", { name: "Windows event" }),
        ]);
      });
      for (const id of [6, 7]) {
        act(() => useEvtxStore.getState().setSelectedRecordId(id));
        await advance(1_500);
        expect(within(context().getAllByRole("listitem")[id - 1]).getByText("0 ms")).toBeVisible();
        expect(context().queryByRole("listitem", { current: true })).toBeNull();
        expect(context().queryAllByRole("img", { name: /link to selected event/i })).toHaveLength(0);
      }
      expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "table", railTab: "details" });
      expect(query).toHaveBeenCalledTimes(3);
      expect(table.edges).toHaveBeenCalledTimes(1);
      expect(table.origins).not.toHaveBeenCalled();
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
    });

    it.each([
      ["matching", 0, "occurrence"],
      ["window", 1, "occurrence"], ["window", 2, "occurrence"], ["window", 3, "occurrence"],
      ["window flag", 1, "occurrence"], ["window flag", 2, "occurrence"],
      ["window machine", 1, "occurrence"],
      ["window pid", 1, "occurrence"], ["before lookup", 1, "occurrence"],
      ["before lookup", 2, "occurrence"], ["matching before lookup", 2, "occurrence"],
      ["unbound machine before lookup", 2, "occurrence"], ["matching unbound machine", 2, "occurrence"],
      ["unbound machine after lookup", 2, "occurrence"],
      ["unbound flag before lookup", 2, "occurrence"], ["matching unbound flag", 2, "occurrence"],
      ["edge before lookup", 2, "occurrence"], ["conflicting observations", 2, "activityId"],
      ["paged edge", 2, "occurrence"], ["matching paged edge", 2, "occurrence"],
      ["early page", 2, "occurrence"], ["matching early page", 2, "occurrence"],
      ["short edge", 2, "occurrence"], ["matching short edge", 2, "occurrence"],
      ["cancelled page", 2, "occurrence"], ["matching cancelled page", 2, "occurrence"],
      ["cancelled PID", 2, "occurrence"], ["matching cancelled PID", 2, "occurrence"],
      ["late window", 2, "occurrence"], ["matching late window", 2, "occurrence"],
      ["suppressed pair", 2, "occurrence"],
      ["process key", 2, "occurrence"], ["matching process key", 2, "occurrence"],
      ["conflicting citation", 2, "activityId"], ["matching citation", 0, "activityId"],
      ["offscreen flag", 1, "occurrence"],
      ["other pair", 3, "activityId"], ["prefix flag", 1, "occurrence"],
      ["first page", 1, "occurrence"], ["first page", 2, "occurrence"], ["first page", 3, "occurrence"],
      ["normalized", 0, "activityId"],
      ["origins", 1, "activityId"], ["origins", 2, "activityId"],
      ["origins", 2, "relatedActivityId"], ["origins", 3, "activityId"],
      ["submitted", 1, "activityId"], ["submitted", 2, "activityId"],
      ["submitted", 2, "relatedActivityId"], ["submitted", 3, "activityId"],
    ] as const)("checks Details activity claims against the paged lookup (%s, event %i, %s)", async (source, disputedId, field) => {
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const { synthetic } = await import("./evtx-correlation-test-fixtures");
      const directional = field !== "occurrence";
      // The parser groups both activity fields under one key but cites the field used at each endpoint.
      const candidate = synthetic("child", rid(2), rid(3), "candidate");
      candidate.confidence = "low";
      candidate.evidence[0].field = "relatedActivityId";
      const partial = source === "prefix flag";
      const lateWindow = source === "late window" || source === "matching late window";
      const lookupFirst = source === "unbound machine after lookup";
      const unboundMachine = lookupFirst || source === "unbound machine before lookup" || source === "matching unbound machine";
      const deferWindow = lateWindow || lookupFirst;
      const suppressedPair = source === "suppressed pair";
      const pidRetry = source === "cancelled PID" || source === "matching cancelled PID";
      const cancelledPage = pidRetry || lateWindow || source === "cancelled page" || source === "matching cancelled page";
      const shortEdge = cancelledPage || source === "short edge" || source === "matching short edge";
      let finishEdge!: () => void;
      const processKey = source === "process key" || source === "matching process key";
      const processStartTime = "1970-01-01T00:10:00Z";
      const early = suppressedPair || shortEdge || source === "early page" || source === "matching early page";
      const edgeOffset = suppressedPair ? 2 : early ? 0 : 1;
      const paged = early || source === "paged edge" || source === "matching paged edge";
      const unboundFlag = source === "unbound flag before lookup" || source === "matching unbound flag";
      const matching = source === "matching unbound flag" ||
        source === "matching before lookup" || source === "matching paged edge" || source === "matching early page" ||
        source === "matching short edge" || source === "matching cancelled page" || source === "matching process key" ||
        source === "matching late window" || source === "matching cancelled PID" || source === "matching unbound machine" || suppressedPair;
      const beforeLookup = source === "before lookup" || source === "edge before lookup" || (paged && !matching);
      const firstId = source === "other pair" ? 1 : source === "offscreen flag" ? 12
        : beforeLookup || matching || processKey || unboundMachine || unboundFlag ? 4 : 2;
      const outsidePreview = firstId === 4 && disputedId === 2;
      const linkedId = outsidePreview ? 1 : 2;
      const center = recordFor(firstId).timestampEpoch;
      const records = Array.from({ length: firstId === 12 || partial ? 13 : 12 }, (_, i) => ({
        ...(unboundFlag && i === 10 ? { ...recordFor(2), id: 11, message: recordFor(11).message } : recordFor(i + 1)),
        timestampEpoch: center + (i + 1 - firstId) * 100,
        ...(source === "window pid" && i === 0 ? { processId: null } : {}),
        ...(pidRetry && i === 1 ? { processId: null, activityId: "x" } : {}),
        ...(outsidePreview && !paged && source !== "edge before lookup" && i === 1 ? { activityId: "x" } : {}),
        ...(source === "normalized" && i < 3 ? {
          activityId: i === 2 ? candidate.key.value : "x",
          relatedActivityId: i === 1 ? candidate.key.value : null,
        } : {}),
        ...(source === "submitted" && i + 1 === disputedId ? { [field]: "different" } : {}),
      }));
      const items = records.map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: {
          ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText,
          ...(unboundFlag && record.id === 11 ? { stableId: `${rid(2)}-1` } : {}),
          activityId: record.id <= 2 ? (source === "normalized" ? " X... " : "x") : `activity-${record.id}`,
          ...(source === "window pid" && record.id === 1 ? { processId: 0 } : {}),
          ...(pidRetry && record.id === 2 ? { processId: 42 } : {}),
          ...(processKey && record.id <= 2 ? { processId: 123, processStartTime } : {}),
          ...(directional && record.id === 2 ? {
            relatedActivityId: source === "normalized" ? " KEY-CHILD. " : candidate.key.value,
          } : {}),
          ...(directional && record.id === 3 ? { activityId: candidate.key.value } : {}),
          ...(source === "origins" && record.id === disputedId ? { [field]: "different" } : {}),
        } };
      });
      const lookup = items.slice(0, 3);
      const preview = outsidePreview ? lookup.slice(0, 1) : firstId === 1 ? lookup.slice(0, 2)
        : lookup.map((item) => source === "first page" && item.origin.recordId === disputedId
        ? { ...item, origin: { ...item.origin, identityConflicts: ["activityId"] } } : item);
      const windowItems = items.map((item) => {
        if (item.origin.recordId !== disputedId) return item;
        if (unboundFlag) {
          if (item.origin.stableId !== rid(2)) return item;
          const { inputOrdinal: _ordinal, ...origin } = item.origin;
          return { ...item, origin: matching ? origin : { ...origin, identityConflicts: ["activityId"] } };
        }
        if (unboundMachine) {
          const { inputOrdinal: _ordinal, ...origin } = item.origin;
          return { ...item, origin: matching ? origin : { ...origin, machine: "DESKTOP-02" } };
        }
        if (source === "window flag" || source === "offscreen flag" || partial) {
          return { ...item, origin: { ...item.origin, identityConflicts: ["activityId"] } };
        }
        if (source === "window pid" || source === "cancelled PID") return { ...item, origin: { ...item.origin, processId: 41 } };
        if (source === "process key") return { ...item, origin: { ...item.origin, processId: 124 } };
        if (beforeLookup || source === "other pair") return { ...item, origin: { ...item.origin, activityId: "y" } };
        if (source === "window machine") return { ...item, origin: { ...item.origin, machine: "DESKTOP-02" } };
        return source === "window" ? { ...item, origin: { ...item.origin, activityId: "contradictory" } } : item;
      });
      const edges = [...fixtureEdges("exactPair"), ...(directional ? [candidate] : fixtureEdges("secondaryPair", 1))];
      if (processKey) {
        const value = `123|${processStartTime}`;
        edges[0].key = { kind: "processStart", value };
        edges[0].evidence = edges[0].evidence.map(({ originId }) => ({ originId, field: "processStart", value }));
      }
      if (suppressedPair || pidRetry) edges[1] = synthetic("ambiguous", rid(1), rid(3), "ambiguous");
      if (source === "conflicting observations" || suppressedPair) {
        const other = synthetic("other-exact", rid(1), rid(suppressedPair ? 3 : 2));
        other.key.value = "y";
        for (const citation of other.evidence) citation.value = "y";
        edges.push(other);
      }
      if (source === "conflicting citation" || source === "matching citation") {
        edges[0].evidence.push({ originId: rid(2), field: "activityId", value: source === "conflicting citation" ? "y" : "x" });
      }
      const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
      const status = { ...result.status, totalItems: items.length, eventItems: items.length, totalEdges: edges.length };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: preview.length, serializedBytes: 1_024, items: preview, unplacedPreview: [],
          edgesPreview: paged ? edges.slice(0, edgeOffset) : edges, coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      if (paged) {
        const page = { ...status, offset: edgeOffset, nextOffset: null, edges: edges.slice(edgeOffset), serializedBytes: 512 };
        table.edges.mockReset().mockResolvedValue(page);
        if (shortEdge) {
          table.edges.mockResolvedValueOnce({ ...page, nextOffset: 1, edges: edges.slice(0, 1) });
          const tail = { ...page, offset: 1, edges: edges.slice(1) };
          if (cancelledPage) {
            table.edges.mockReturnValueOnce(new Promise(resolve => { finishEdge = () => resolve(tail); }));
          } else table.edges.mockResolvedValueOnce({ ...tail, totalEdges: edges.length + 1 });
        }
        onTestFinished(() => { table.edges.mockReset(); });
      }
      table.timeline.mockReset().mockReturnValue(new Promise(() => undefined));
      table.origins.mockReset().mockResolvedValueOnce({
        sessionId: status.sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
        items: lookup, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
      });
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockResolvedValue({
        ...status, startMs: center - 5_000, endMs: center + 5_000, offset: 0,
        items: partial ? windowItems.slice(0, 12) : windowItems, nextOffset: partial ? 12 : null,
        windowItems: items.length, windowItemsBeforeCenter: firstId - 1, omittedItems: partial ? 1 : 0, serializedBytes: 4_096,
      });
      const continuation = partial ? vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryTimelinePage")
        .mockRejectedValue(new Error("Window continuation failed")) : null;
      onTestFinished(() => { continuation?.mockRestore(); });
      vi.useFakeTimers();
      onTestFinished(() => { query.mockRestore(); vi.useRealTimers(); });
      loadFiles(records);
      const columns = defaultColumnConfig();
      const hidden = { ...columns, order: columns.order.filter((id) => id !== "links") };
      useEvtxStore.setState({ selectedRecordId: firstId, columnConfig: deferWindow ? columns : hidden });
      useEvtxLayoutStore.getState().setRailTab(deferWindow ? "insights" : "details");
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      await advance(150); // Publish the analysis session.
      if (deferWindow) {
        await advance(lookupFirst ? 1_500 : 550);
        if (lookupFirst) expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, [rid(1), rid(2), rid(3)], 0, 0);
        else expect(table.edges.mock.calls.map(call => call[1])).toEqual([0, 1]);
        expect(query).not.toHaveBeenCalled();
        act(() => useEvtxLayoutStore.getState().setRailTab("details"));
      }
      await advance(150); // Commit the window so Details can request linked origins.
      if (deferWindow) act(() => useEvtxStore.setState({ columnConfig: hidden }));
      expect(query).toHaveBeenCalledExactlyOnceWith(status.sessionId, center - 5_000, center + 5_000, expect.any(Number));
      if (early) {
        await advance(550);
        if (shortEdge) expect(table.edges.mock.calls.map(call => call[1])).toEqual([0, 1]);
        else expect(table.edges).toHaveBeenCalledExactlyOnceWith(status.sessionId, edgeOffset, expect.any(Number));
      } else if (paged) expect(table.edges).not.toHaveBeenCalled();
      else await advance(1_500);
      const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
      const rows = context.getAllByRole("listitem");
      expect(rows).toHaveLength(12);
      expect(useEvtxStore.getState().selectedRecordId).toBe(firstId);
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      if (firstId === 2) expect(rows[1]).toHaveTextContent("message 2");
      if (partial) {
        expect(continuation).toHaveBeenCalledWith(status.sessionId, 12, 1);
        expect(context.getByText(/Partial context. The read failed/)).toBeVisible();
        expect(context.getByRole("listitem", { current: true })).toBe(rows[1]);
        expect(within(rows[0]).getByText("message 1")).toBeVisible();
        expect(table.origins).not.toHaveBeenCalled();
      } else if (firstId > 2) {
        if (!lookupFirst) expect(table.origins).not.toHaveBeenCalled();
        if (unboundMachine) expect(rows[1]).toHaveTextContent("message 2");
        expect(context.getByRole("listitem", { current: true })).toHaveTextContent(`message ${firstId}`);
        expect(context.queryByText("message 1") !== null).toBe(firstId === 4);
      } else if (source === "window flag" && disputedId === 2) {
        expect(table.origins).not.toHaveBeenCalled();
        expect(context.getByRole("listitem", { current: true })).toBe(rows[1]);
      } else if (source !== "first page" || disputedId !== 2) {
        expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, [rid(1), rid(2), rid(3)], 0, 0);
      }
      if (directional) expect(context.getByRole("listitem", { current: true })).toBe(rows[firstId - 1]);
      const expected = [];
      if (disputedId !== 1 && (disputedId !== 2 || field === "relatedActivityId")) {
        expected.push(within(rows[firstId === 1 ? 1 : 0]).getByRole("img", { name: "Exact link to selected event" }));
      }
      if (!partial && firstId === 2 && disputedId !== 3 && (disputedId !== 2 || field === "activityId")) {
        expected.push(within(rows[2]).getByRole("img", { name: "Candidate link to selected event" }));
      }
      expect(context.queryAllByRole("img", { name: /link to selected event/i })).toEqual(expected);
      if (!partial && firstId === 2 && source !== "window pid" && source !== "window flag" &&
        source !== "window machine" && (source !== "window" || disputedId !== 1)) return;

      // Subsequent reads are clean, including the return to this same center.
      let revision = 1;
      query.mockImplementation(async (sessionId, startMs, endMs) => ({
        ...status, sessionId, revision, startMs, endMs, items, offset: 0, nextOffset: null,
        windowItems: items.length, omittedItems: 0, serializedBytes: 4_096,
        windowItemsBeforeCenter: items.filter((item) => item.timestampMs < (startMs + endMs) / 2).length,
      }));
      const checkLinks = (restored: boolean) => {
        const current = within(screen.getByRole("region", { name: "Context ±5 min" }));
        const peers = current.getAllByRole("listitem");
        expect(peers).toHaveLength(12);
        expect(within(peers[0]).getByText("message 1")).toBeVisible();
        expect(current.getByRole("listitem", { current: true })).toBe(peers[linkedId - 1]);
        if (outsidePreview) {
          expect(within(peers[1]).getByText("message 2")).toBeVisible();
          const exact = within(peers[1]).queryByRole("img", { name: "Exact link to selected event" });
          if (restored || matching) expect(exact).toBeVisible();
          else expect.soft(exact).toBeNull();
          return;
        }
        const candidateLink = within(peers[2]).queryByRole("img", { name: "Candidate link to selected event" });
        if (!restored && (disputedId === 2 || disputedId === 3)) expect.soft(candidateLink).toBeNull();
        else expect(candidateLink).toBeVisible();
        const exact = within(peers[0]).queryByRole("img", { name: "Exact link to selected event" });
        if (restored || disputedId === 3) expect(exact).toBeVisible();
        else expect.soft(exact).toBeNull();
      };
      const selections = firstId === 2 ? [4, 2] : [linkedId];
      for (const id of selections) {
        act(() => useEvtxStore.getState().setSelectedRecordId(id));
        await advance(150);
        if (cancelledPage) await act(async () => finishEdge());
        await advance(1_500);
        const current = within(screen.getByRole("region", { name: "Context ±5 min" }));
        expect(current.getAllByRole("listitem")).toHaveLength(12);
        expect(current.getByRole("listitem", { current: true })).toHaveTextContent(`message ${id}`);
      }
      expect(query).toHaveBeenCalledTimes(1 + selections.length);
      expect(correlation().analysis).toMatchObject({ sessionId: status.sessionId, revision });
      if (firstId !== 2 || partial) {
        expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, revision, [rid(1), rid(2), rid(3)], 0, 0);
      }
      if (shortEdge) expect(table.edges.mock.calls.map(call => call[1])).toEqual([0, 1, 0]);
      else if (paged) expect(table.edges).toHaveBeenCalledExactlyOnceWith(status.sessionId, edgeOffset, expect.any(Number));
      checkLinks(false);
      if (pidRetry) {
        // Opening the dock earlier would keep the first lookup active.
        act(() => useEvtxLayoutStore.getState().setPanel("dock", true));
        await act(async () => { await import("./EvtxCorrelationDock"); });
        await advance(1_500);
        const time = items[0].timestampMs;
        expect(query).toHaveBeenCalledWith(status.sessionId, time - 75_000, time + 75_000, expect.any(Number));
        const dock = within(screen.getByRole("region", { name: "Correlation dock" }));
        const badge = dock.queryByText("Exact");
        const open = dock.queryByRole("button", { name: "Open in Correlation view" });
        if (matching) {
          expect(badge).toBeVisible();
          expect(open).toBeEnabled();
        } else {
          expect.soft(badge).toBeNull();
          expect.soft(open).toBeNull();
        }
        act(() => useEvtxLayoutStore.getState().setPanel("dock", false));
      }

      revision = 2;
      const next = { ...status, revision };
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
        ...sessionResult(status.sessionId, revision), status: next, initialPage: {
          ...next, offset: 0, nextOffset: preview.length, serializedBytes: 1_024, items: preview, unplacedPreview: [],
          edgesPreview: edges, coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      table.origins.mockReset().mockResolvedValueOnce({
        sessionId: status.sessionId, revision, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
        items: lookup, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
      });
      act(() => useEvtxStore.getState().setSelectedRecordId(null));
      act(() => useEvtxStore.setState({ records: records.map((row) => row.id === 12 ? { ...row } : row) }));
      await advance(150);
      expect(correlation().analysis).toMatchObject({ sessionId: status.sessionId, revision });
      const previousReads = 1 + selections.length + Number(pidRetry);
      expect(query).toHaveBeenCalledTimes(previousReads);
      act(() => useEvtxStore.getState().setSelectedRecordId(linkedId));
      await advance(150);
      await advance(1_500);
      expect(query).toHaveBeenCalledTimes(previousReads + 1);
      expect(table.origins).toHaveBeenLastCalledWith(status.sessionId, revision, [rid(1), rid(2), rid(3)], 0, 0);
      checkLinks(true);
    });

    it("binds Table Links to paged gap sources and retires counts on refresh", async () => {
      vi.useFakeTimers();
      table.visibleRows = 4;
      onTestFinished(() => { table.visibleRows = 0; vi.useRealTimers(); });
      const records = [1, 2, 3, 4].map(recordFor);
      const items = records.map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText } };
      });
      const columns = defaultColumnConfig();
      loadFiles(records);
      useEvtxStore.setState({
        channels: [{ name: "System", eventCount: records.length, sourceType: "live" }],
        loadedChannels: new Set(["System"]), sourceMode: "live", selectedRecordId: 3,
        columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") },
      });
      const result = sessionResult("00000000-0000-4000-8000-000000000960", 1);
      const edges = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 4, eventItems: 4, totalEdges: edges.length, totalCoverageGaps: 101 };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, items, unplacedPreview: [], edgesPreview: [],
          coverageGapsPreview: Array(100).fill({ source: rid(1), reason: "first gap" }),
          coverageGapSources: { sources: [{ source: rid(1) }], totalSources: 2 },
        },
      });
      table.edges.mockReset().mockResolvedValue({ ...status, offset: 0, nextOffset: null, edges, serializedBytes: 512 });
      table.sources.mockReset().mockResolvedValue({ ...status, offset: 1, totalSources: 2, sources: [{ source: rid(3) }] });
      table.origins.mockClear();
      table.timeline.mockClear();
      const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
      render(<EventLogWorkspace />);
      await act(async () => { await vi.advanceTimersByTimeAsync(150); });
      await settle();
      const grid = () => within(screen.getByRole("grid", { name: /^Event log timeline/ }));
      const row = (n: number) => grid().getByRole("row", { name: new RegExp(`message ${n}`) });
      const links = (n: number) => within(row(n)).getByRole("gridcell", { name: /^Links:/ });
      expect(row(3)).toHaveAttribute("aria-selected", "true");
      expect(grid().queryByRole("columnheader", { name: "Links" })).toBeNull();
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
      for (const query of [table.edges, table.sources, table.origins, table.timeline]) expect(query).not.toHaveBeenCalled();

      const hiddenColumns = useEvtxStore.getState().columnConfig;
      const expectLoadedLinks = () => {
        expect(links(3)).toHaveTextContent(/^\?$/);
        expect(links(4)).toBeEmptyDOMElement();
        expect(links(1)).toHaveTextContent(/^1\+$/);
        expect(links(1)).toHaveAccessibleName(/at least 1/i);
        expect(links(2)).toHaveTextContent(/^1$/);
        expect(table.sources).toHaveBeenCalledExactlyOnceWith(status.sessionId, status.revision, 1);
        expect(table.edges).toHaveBeenCalledTimes(1);
        expect(table.origins).not.toHaveBeenCalled();
        expect(table.timeline).not.toHaveBeenCalled();
        expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
      };
      act(() => useEvtxStore.setState({ columnConfig: columns }));
      await settle();
      expectLoadedLinks();

      act(() => useEvtxStore.setState({ columnConfig: hiddenColumns }));
      await settle();
      expect(grid().queryByRole("columnheader", { name: "Links" })).toBeNull();
      act(() => useEvtxStore.setState({ columnConfig: columns }));
      await settle();
      expectLoadedLinks();

      act(() => useEvtxStore.setState({ records: [...records, recordFor(5)] }));
      expect(links(2)).toHaveTextContent(/^\?$/);
      expect(links(4)).toHaveTextContent(/^\?$/);
    });

    it("keeps a hidden twin out of the chain using the filtered session input order", async () => {
      table.visibleRows = 3;
      onTestFinished(() => { table.visibleRows = 0; });
      const first = { ...recordFor(1), activityId: "x" };
      const partner = { ...recordFor(2), activityId: "x" };
      const hidden = { ...first, id: 8, level: "Warning" as const };
      loadFiles([hidden, partner, first]);
      useEvtxStore.setState({
        filterLevels: new Set<EvtxLevel>(["Information"]), columnConfig: defaultColumnConfig(),
      });
      const submitted = [partner, first];
      const items = [first, partner].map((record) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: {
          ...item.origin, inputOrdinal: submitted.indexOf(record),
          recordIdText: String(record.eventRecordId), activityId: record.activityId,
        } };
      });
      const result = sessionResult("00000000-0000-4000-8000-000000000957", 1);
      const edges = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 2, eventItems: 2, totalEdges: edges.length };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, items,
          unplacedPreview: [], edgesPreview: edges, coverageGapsPreview: [],
          coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      render(<EventLogWorkspace />);
      fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      const figure = await panel.findByRole("figure", { name: /^Lane plot for / }, { timeout: 3_000 });
      expect(buildEventLogAnalysisSession).toHaveBeenNthCalledWith(1, expect.objectContaining({ records: submitted }));
      const marker = figure.querySelector<HTMLButtonElement>(`[data-marker="${rid(1)}"]`);
      if (!marker) throw new Error("Expected the first event marker");
      await act(async () => { fireEvent.click(marker); });
      expect(useEvtxStore.getState().selectedRecordId).toBe(first.id);
      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
      fireEvent.click(panel.getByRole("button", { name: "Filter table to chain" }));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.kind).toBe("chain");
      expect(scope?.records.size).toBe(2);
      expect(scope?.records.has(hidden)).toBe(false);
      expect(scope?.records.has(first)).toBe(true);
      expect(scope?.records.has(partner)).toBe(true);
      expect(screen.getByRole("tab", { name: "Table" })).toHaveAttribute("aria-selected", "true");
      const grid = within(screen.getByRole("grid", { name: /^Event log timeline/ }));
      const row = (n: number) => grid.getByRole("row", { name: new RegExp(`message ${n}`) });
      expect(row(1)).toHaveAttribute("aria-selected", "true");
      for (const n of [1, 2]) {
        expect(within(row(n)).getByRole("gridcell", { name: /^Links:/ })).toHaveTextContent(/^1$/);
      }
    });

    const waitForAnalysis = () =>
      waitFor(() => {
        const { analysis } = correlation();
        if (analysis === null) throw new Error("Expected an active correlation analysis session");
        return analysis;
      });

    it.each(["Correlation", "Table"] as const)("shows the current unplaced total while Correlation retains an older list and waits to offer Review (%s)", async (destination) => {
      const { useEvtxCorrelationStore } = await import("./evtx-correlation-store");
      const previous = useEvtxCorrelationStore.getState();
      onTestFinished(() => {
        useEvtxCorrelationStore.setState(previous);
        table.origins.mockReset();
        vi.mocked(buildEventLogAnalysisSession).mockReset();
      });
      const records = [recordFor(1), recordFor(2)];
      const items = records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch));
      const entries = Array.from({ length: 70 }, (_, i) => logEntry(i + 1, "agent.log"));
      const sessionId = "00000000-0000-4000-8000-000000000840";
      const reply = (revision: number, totalUnplaced: number) => {
        const result = sessionResult(sessionId, revision);
        const edgesPreview = fixtureEdges(revision === 1 ? "exactPair" : "secondaryPair");
        const status = { ...result.status, totalItems: 2, eventItems: 2, totalEdges: edgesPreview.length, totalUnplaced };
        const unplacedPreview = entries.slice(0, Math.min(totalUnplaced, 5)).map((line, ordinal) => ({
          reason: "missingTimestamp" as const, message: line.message, logInput: { kind: "entry" as const, ordinal },
          origin: { kind: "log" as const, file: line.filePath, source: line.filePath, line: line.lineNumber,
            recordId: line.id, component: null, machine: null, bundle: null },
        }));
        return { ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: revision === 1 ? null : 1, serializedBytes: 4_096,
          items: revision === 1 ? items : items.slice(0, 1), edgesPreview, unplacedPreview,
          coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        } };
      };
      loadFiles(records);
      useLogStore.setState({ entries: entries.slice(0, 2) });
      useEvtxLayoutStore.getState().setActiveView("correlation");
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce(reply(1, 2)).mockResolvedValueOnce(reply(2, 70));
      let finishLookup!: () => void;
      table.origins.mockReset().mockReturnValueOnce(new Promise((resolve) => {
        finishLookup = () => resolve({
          sessionId, revision: 2, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
          items, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
        });
      }));
      render(<EventLogWorkspace />);
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      const diagnosis = () => screen.getByRole("region", { name: "Operational diagnosis" });
      const review = { name: "Review unplaced lines" };
      const oldList = { name: /^Not placed \(2\)/ };
      const current = "70 timeline items could not be placed: no timestamp";
      expect(await panel.findByRole("option", oldList, { timeout: 3_000 })).toBeVisible();
      await waitFor(() => expect(panel.getByRole("listbox")).not.toHaveAttribute("aria-busy", "true"));
      expect(diagnosis()).toHaveTextContent("2 log lines could not be placed");
      expect(within(diagnosis()).getByRole("button", review)).toBeVisible();

      act(() => useLogStore.setState({ entries }));
      expect(diagnosis()).toHaveAttribute("aria-busy", "true");
      expect(diagnosis()).not.toHaveTextContent("could not be placed");
      expect(within(diagnosis()).queryByRole("button", review)).toBeNull();

      await waitFor(() => expect(table.origins).toHaveBeenCalledExactlyOnceWith(
        sessionId, 2, [rid(1), rid(2)], 0, 0,
      ), { timeout: 3_000 });
      expect(panel.getByRole("listbox")).toHaveAttribute("aria-busy", "true");
      expect(panel.getByRole("option", oldList)).toBeVisible();
      expect(diagnosis()).not.toHaveAttribute("aria-busy", "true");
      expect(diagnosis()).toHaveTextContent("70 open log entries");
      expect(diagnosis()).not.toHaveTextContent("2 log lines could not be placed");
      expect.soft(diagnosis()).toHaveTextContent(current);
      expect.soft(within(diagnosis()).queryByRole("button", review)).toBeNull();
      const card = () => within(diagnosis()).getByRole("region", { name: "Correlations" });
      const open = { name: "Open correlation view" };
      expect.soft(card()).toHaveTextContent("0 exact · 1 candidate · 0 ambiguous");
      expect(card()).not.toHaveTextContent("1 exact · 0 candidate");
      expect(within(card()).queryByRole("button", open)).toBeNull();

      if (destination === "Table") {
        const columns = defaultColumnConfig();
        act(() => useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } }));
        fireEvent.click(screen.getByRole("tab", { name: "Table" }));
        expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
        await act(async () => finishLookup());
        expect(card()).toHaveTextContent(current);
        expect(card()).toHaveTextContent("0 exact · 1 candidate · 0 ambiguous");
        expect(await within(card()).findByRole("button", review)).toBeVisible();
        expect(within(card()).getByRole("button", open)).toBeVisible();
        expect(table.origins).toHaveBeenCalledTimes(1);
        return;
      }
      await act(async () => finishLookup());
      const next = await panel.findByRole("option", { name: /^Not placed \(70\)/ });
      expect(card()).toHaveTextContent(current);
      expect(within(card()).getByRole("button", open)).toBeVisible();
      fireEvent.click(within(diagnosis()).getByRole("button", review));
      expect(next).toHaveAttribute("aria-selected", "true");
      expect(panel.getByTestId("unplaced-pane")).toHaveTextContent("70 items carry no timestamp");
    });

    it.each(["linked", "empty", "cached", "blocked"] as const)("opens Chains from Table with Links hidden and reuses the current session (%s)", async (mode) => {
      const records = (mode === "empty" ? [1] : mode === "blocked" ? [1, 2] : [1, 2, 3, 4, 5]).map(recordFor);
      loadFiles(records);
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") } });
      const result = sessionResult("00000000-0000-4000-8000-000000000841", 1);
      const edges = mode === "empty" ? [] : mode === "blocked" ? fixtureEdges("gappedPair")
        : [...fixtureEdges("exactPair"), ...fixtureEdges("secondaryGroup3", 2)];
      const status = { ...result.status, totalItems: records.length, eventItems: records.length, totalEdges: edges.length };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096,
          items: records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch)),
          unplacedPreview: [], edgesPreview: mode === "blocked" ? edges : [],
          coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      table.edges.mockReset().mockResolvedValue({ ...status, offset: 0, nextOffset: null, edges, serializedBytes: 2_048 });
      render(<EventLogWorkspace />);
      const published = await waitForAnalysis();
      expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      expect(table.edges).not.toHaveBeenCalled();

      const card = () => screen.getByRole("region", { name: "Correlations" });
      const openView = { name: "Open correlation view" };
      if (mode === "blocked") {
        await waitFor(() => expect(card()).toHaveTextContent("1 coverage blocked"));
        fireEvent.click(within(card()).getByRole("button", openView));
        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        expect(await panel.findByRole("option", { name: /^Coverage blocked, .*2 entries$/ }, { timeout: 3_000 })).toBeVisible();
        await waitFor(() => expect(panel.getByRole("listbox")).not.toHaveAttribute("aria-busy", "true"));
        expect(screen.getByRole("tab", { name: "Chains" })).toBeVisible();
        expect(card()).toHaveTextContent("1 coverage blocked");
        expect(within(card()).getByRole("button", openView)).toBeVisible();
        expect(table.edges).not.toHaveBeenCalled();
        expect(correlation().analysis).toBe(published);
        return;
      }

      fireEvent.click(screen.getByRole("tab", { name: /^Chains\b/ }));
      const name = mode === "empty" ? "Chains 0" : "Chains 2";
      const chains = within(await screen.findByRole("tabpanel", { name }, { timeout: 3_000 }));
      expect(screen.getByRole("tab", { name })).toHaveAttribute("aria-selected", "true");
      expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
      if (mode === "cached") {
        expect(table.edges).toHaveBeenCalledTimes(1);
        const reads = [table.edges, table.origins, table.sources, table.timeline];
        for (const query of reads) query.mockClear();
        vi.useFakeTimers();
        onTestFinished(() => { vi.useRealTimers(); });
        fireEvent.click(screen.getByRole("tab", { name: /^Insights/ }));
        await act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
        expect(card()).toHaveTextContent("1 exact · 1 candidate · 0 ambiguous");
        expect(within(card()).getByRole("button", openView)).toBeVisible();
        for (const query of reads) expect(query).not.toHaveBeenCalled();
      } else if (mode === "empty") {
        expect(await chains.findByText("No linked events. Correlation requires a shared identifier; time proximity alone is not a link.")).toBeVisible();
        expect(chains.queryByRole("button", { name: /^Open in correlation view\b/i })).toBeNull();
      } else {
        const candidate = await chains.findByRole("article", { name: "103 · message 3, Candidate, 3 entries" });
        expect(chains.getAllByRole("article")).toEqual([
          chains.getByRole("article", { name: "101 · message 1, Exact, 2 entries" }), candidate,
        ]);
        const open = within(candidate).getByRole("button", { name: "Open in correlation view: 103 · message 3" });
        open.focus();
        fireEvent.click(open);

        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        const selected = await panel.findByRole("option", { name: "Candidate, 103 · message 3, 3 entries" }, { timeout: 3_000 });
        expect(selected).toHaveAttribute("aria-selected", "true");
        expect(panel.getByRole("region", { name: "Sequence" })).toHaveTextContent("message 5");
        expect(screen.getByRole("tab", { name: "Correlation" })).toHaveFocus();
        expect(screen.getByRole("tab", { name: "Chains 2" })).toHaveAttribute("aria-selected", "true");
        expect(table.edges).toHaveBeenCalledTimes(1);
      }
      expect(correlation().analysis).toBe(published);
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
    });

    it.each([
      ["archive", 0], ["archive", 2], ["event", 1], ["event", 2],
    ] as const)("rechecks Chains table scope after a later %s claims record position %i", async (kind, ordinal) => {
      table.visibleRows = 3;
      onTestFinished(() => {
        table.visibleRows = 0;
        table.timeline.mockReset();
        table.origins.mockReset();
        vi.mocked(buildEventLogAnalysisSession).mockReset();
      });
      const first = recordFor(1);
      const second = recordFor(2);
      const file = "agent.log";
      const third = kind === "event" ? { ...second, id: 8 } : { ...recordFor(8), originKind: "log" as const,
        eventId: 0, provider: "", computer: "", sourceLabel: file, channel: file };
      loadFiles([first, second, third]);
      useEvtxLayoutStore.getState().setRailTab("chains");
      const items = [first, second].map(({ eventRecordId, timestampEpoch }, inputOrdinal) => {
        const item = eventItem(eventRecordId, timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal } };
      });
      const original = items[1];
      if (!original) throw new Error("Expected the second event");
      const later = kind === "event" ? {
        ...original, origin: { ...original.origin, stableId: `${rid(2)}-1`, inputOrdinal: ordinal },
      } : { timestampMs: third.timestampEpoch, severity: "info" as const, message: third.message,
        logInput: { kind: "record" as const, ordinal }, origin: { kind: "log" as const, file, source: file,
          component: null, machine: null, bundle: null, line: 8, recordId: 8 } };
      const result = sessionResult("00000000-0000-4000-8000-000000000841", 3);
      const edgesPreview = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 3, eventItems: kind === "event" ? 3 : 2,
        logItems: kind === "event" ? 0 : 1, totalEdges: edgesPreview.length };
      const common = { ...status, serializedBytes: 1_024, unplacedPreview: [], coverageGapsPreview: [],
        coverageGapSources: { sources: [], totalSources: 0 } };
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
        ...result, status, initialPage: { ...common, offset: 0, nextOffset: 2, items, edgesPreview },
      });
      table.origins.mockReset().mockResolvedValue({
        sessionId: status.sessionId, revision: status.revision, offset: 0, occurrenceOffset: 0, nextOffset: null,
        nextOccurrenceOffset: 0, items, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
      });
      let deliverPage!: () => void;
      table.timeline.mockReset().mockReturnValue(new Promise((resolve) => {
        deliverPage = () => resolve({ ...common, offset: 2, nextOffset: null, items: [later], edgesPreview: [] });
      }));
      render(<EventLogWorkspace />);
      const chains = () => within(screen.getByRole("tabpanel", { name: /^Chains\b/ }));
      const show = { name: "Show in table: 101 · message 1" };
      expect(await chains().findByRole("button", show, { timeout: 3_000 })).toBeVisible();
      expect(table.timeline).toHaveBeenCalledWith(status.sessionId, 2, expect.any(Number));
      await act(async () => deliverPage());
      const timeline = within(screen.getByRole("region", { name: "Unified timeline entries" }));
      await waitFor(() => expect(timeline.getAllByText(third.message)).toHaveLength(kind === "event" ? 2 : 1));
      fireEvent.click(chains().getByRole("button", show));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.kind).toBe("chain");
      expect(scope?.records.has(first)).toBe(ordinal !== 0);
      expect(scope?.records.has(third)).toBe(false);
      expect(scope?.records.has(second)).toBe(ordinal !== 1);
      expect(scope?.records.size).toBe(ordinal === 2 ? 2 : 1);
    });

    function renderChainsPreview(records: ReturnType<typeof recordFor>[], edgesPreview: ReturnType<typeof fixtureEdges>) {
      const result = sessionResult("00000000-0000-4000-8000-000000000841", 2);
      const status = { ...result.status, totalItems: records.length, eventItems: records.length, totalEdges: edgesPreview.length };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, edgesPreview,
          items: records.map(({ eventRecordId, timestampEpoch }, inputOrdinal) => {
            const item = eventItem(eventRecordId, timestampEpoch);
            if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
            return { ...item, origin: { ...item.origin, inputOrdinal } };
          }),
          unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      useEvtxLayoutStore.getState().setRailTab("chains");
      render(<EventLogWorkspace />);
      return within(screen.getByRole("tabpanel", { name: /^Chains\b/ }));
    }

    it.each(["unchanged", "timestamp", "ActivityId", "unbound ActivityId", "unbound wrong machine", "unbound clean",
      "grouped clean", "grouped flag"])("rechecks Grouped badges after a same-revision Details window reads one peer (%s)", async (change) => {
      const paged = change === "grouped clean" || change === "grouped flag";
      const matching = change === "unchanged" || change === "grouped clean";
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const other = synthetic("other", rid(3), rid(4));
      const edgesPreview = [...fixtureEdges("exactPair"), other];
      const records = [1, 2, 3, 4].map(id => ({ ...recordFor(id), activityId: id < 3 ? "x" : other.key.value }));
      const items = records.map(({ eventRecordId, eventRecordIdText, timestampEpoch, activityId }, inputOrdinal) => {
        const item = eventItem(eventRecordId, timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: eventRecordIdText, activityId } };
      });
      const result = sessionResult("00000000-0000-4000-8000-000000000844", 1);
      const status = { ...result.status, totalItems: 4, eventItems: 4, totalEdges: edgesPreview.length };
      const page = { ...status, offset: 0, nextOffset: paged ? 1 : null, serializedBytes: 4_096,
        items: paged ? items.slice(0, 1) : items, edgesPreview, unplacedPreview: [], coverageGapsPreview: [],
        coverageGapSources: { sources: [], totalSources: 0 } };
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: page,
      });
      if (paged) {
        // Keep Table's mounted timeline from observing the Grouped-only continuation.
        table.timeline.mockReset().mockReturnValueOnce(new Promise(() => undefined)).mockResolvedValueOnce({
          ...page, offset: 1, nextOffset: null, edgesPreview: [],
          items: items.slice(1).map((item, i) => i === 0 && change === "grouped flag"
            ? { ...item, origin: { ...item.origin, identityConflicts: ["activityId"] } } : item),
        });
        table.origins.mockReset().mockResolvedValueOnce({
          sessionId: status.sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
          items, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
        });
        onTestFinished(() => { table.timeline.mockReset(); table.origins.mockReset(); });
      }
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(async (_, startMs, endMs) => ({
        ...status, startMs, endMs, offset: 0, nextOffset: null, windowItems: 4, windowItemsBeforeCenter: 0,
        omittedItems: 0, serializedBytes: 4_096,
        items: items.map((item, i) => {
          if (i !== 1 || paged || change === "unchanged") return item;
          if (change.startsWith("unbound ")) {
            const { inputOrdinal: _ordinal, ...origin } = item.origin;
            if (change === "unbound wrong machine") return { ...item, origin: { ...origin, machine: "DESKTOP-02" } };
            if (change === "unbound ActivityId") return { ...item, origin: { ...origin, activityId: "y" } };
            return { ...item, origin };
          }
          return change === "timestamp"
            ? { ...item, timestampMs: item.timestampMs + 1 }
            : { ...item, origin: { ...item.origin, activityId: "y" } };
        }),
      }));
      table.visibleRows = 8;
      vi.useFakeTimers();
      onTestFinished(() => { table.visibleRows = 0; query.mockRestore(); vi.useRealTimers(); });
      loadFiles(records);
      useEvtxStore.setState({ groupBy: ["level"] });
      if (paged) {
        const columns = defaultColumnConfig();
        useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } });
      }
      useEvtxLayoutStore.getState().setActiveView(paged ? "table" : "grouped");
      useEvtxLayoutStore.getState().setRailTab("details");
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      await advance(150);
      await advance(1_500);
      if (paged) {
        expect(table.timeline).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, expect.any(Number));
        expect(table.origins).not.toHaveBeenCalled();
        table.timeline.mockClear();
        act(() => useEvtxLayoutStore.getState().setActiveView("grouped"));
        await advance(150);
      }
      const grid = within(screen.getByRole("grid", { name: /^Grouped events/ }));
      fireEvent.click(grid.getByRole("button", { expanded: false }));
      const linked = () => grid.getAllByRole("row").filter(row => within(row).queryByText("Linked"))
        .map(row => within(row).getByTestId("evtx-grouped-item-message").textContent).sort();
      const all = records.map(record => record.message);
      expect(linked()).toEqual(change === "grouped flag" ? all.slice(2) : all);
      if (paged) {
        expect(table.timeline).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, expect.any(Number));
        expect(table.origins).not.toHaveBeenCalled();
      }
      expect(query).not.toHaveBeenCalled();
      fireEvent.click(grid.getByText("message 1"));
      await advance(150); // Commit the window before settling the dependent link lookup.
      await advance(1_500);
      const check = () => {
        const details = within(screen.getByRole("region", { name: "Context ±5 min" }));
        expect(details.getByRole("listitem", { current: true })).toHaveTextContent("message 1");
        expect(details.getByText("message 2")).toBeVisible();
        const peer = details.getAllByRole("listitem")[1];
        expect(peer).toHaveTextContent("message 2");
        const exact = within(peer).queryByRole("img", { name: "Exact link to selected event" });
        if (paged) {
          expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, [rid(1), rid(2), rid(3), rid(4)], 0, 0);
          expect(table.timeline).toHaveBeenCalledTimes(1);
        }
        if (matching) expect(exact).toBeVisible();
        else expect(exact).toBeNull();
        expect(query).toHaveBeenCalled();
        expect(build).toHaveBeenCalledTimes(1);
        expect(linked()).toEqual(matching || change === "unbound clean" ? all : all.slice(2));
      };
      check();
      await advance(1_500);
      check();
    });

    it.each(["clean replay", "same ordinal", "missing first, inconsistent lookup", "missing first, matching lookup",
      "missing second", "out of range second", "malformed alias", "canonical alias", "canonical alias without ordinal",
      "valid C", "same offset unbound", "same offset unbound shifted", "same offset positioned shifted",
      "same offset unbound wrong provider", "same offset unbound wrong PID", "same offset unbound missing PID",
      "same offset unbound wrong eventId", "same offset unbound wrong ActivityId", "same offset unbound wrong machine",
      "same offset unbound recovered time", "same offset sparse PID", "same offset sparse PID conflict",
      "same offset sparse ActivityId", "same offset sparse ActivityId conflict"])("checks Details against replayed timeline positions (%s)", async mode => {
      const sameOffset = mode.startsWith("same offset");
      const duplicate = !sameOffset && mode !== "clean replay" && mode !== "valid C";
      const recovered = mode === "same offset unbound recovered time";
      const healthy = recovered || mode === "same offset unbound" || mode === "same offset unbound missing PID" ||
        mode === "same offset sparse PID" || mode === "same offset sparse ActivityId";
      const disputed = duplicate || (sameOffset && !healthy);
      const missingFirst = mode === "missing first, inconsistent lookup" || mode === "missing first, matching lookup";
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const other = synthetic("other", rid(1), rid(4));
      other.evidence[0].field = "relatedActivityId";
      const edgesPreview = [...fixtureEdges("exactPair"), other];
      const timed = [1, 2, 3, 4].map(id => ({ ...recordFor(id), processId: 42,
        activityId: id < 3 ? "x" : id === 4 ? other.key.value : null, relatedActivityId: id === 1 ? other.key.value : null }));
      const records = timed.map(row => {
        if (row.id !== 2) return row;
        if (mode.startsWith("same offset sparse PID")) return { ...row, processId: null };
        if (mode.startsWith("same offset sparse ActivityId")) return { ...row, activityId: null };
        return recovered ? { ...row, timestamp: new Date(row.timestampEpoch).toISOString(), timestampEpoch: null } : row;
      });
      const items = timed.map(({ id, timestampEpoch, eventRecordIdText, activityId, relatedActivityId, processId }, inputOrdinal) => {
        const item = eventItem(id, timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, recordIdText: eventRecordIdText, activityId, relatedActivityId, processId } };
      });
      const sessionId = "00000000-0000-4000-8000-000000000843";
      const offset = mode === "clean replay" || sameOffset ? 1 : 2;
      const b = items[1];
      const { inputOrdinal: _ordinal, ...unboundOrigin } = b.origin;
      const unbound = { ...b, origin: unboundOrigin };
      const alias = { ...unboundOrigin, stableId: items[2].origin.stableId };
      const secondB = mode === "missing second" ? unbound
        : mode === "canonical alias without ordinal" ? { ...b, origin: alias }
        : mode === "canonical alias" ? { ...b, origin: { ...alias, inputOrdinal: 2 } }
        : mode === "malformed alias" ? { ...b, origin: { ...alias, inputOrdinal: 2, recordIdText: "2x" } }
        : mode === "out of range second" ? { ...b, origin: { ...b.origin, inputOrdinal: records.length } } : b;
      const publish = (revision: number) => {
        const result = sessionResult(sessionId, revision);
        const status = { ...result.status, totalItems: 4, eventItems: 4, totalEdges: edgesPreview.length };
        const page = { ...status, serializedBytes: 4_096, unplacedPreview: [], coverageGapsPreview: [],
          coverageGapSources: { sources: [], totalSources: 0 } };
        vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({ ...result, status, initialPage: {
          ...page, offset: 0, nextOffset: revision === 1 ? offset : null, edgesPreview,
          items: revision !== 1 ? items : missingFirst ? [items[0], unbound] : items.slice(0, offset),
        } });
        return page;
      };
      let page = publish(1);
      const continuation = { ...page, offset, nextOffset: null, edgesPreview: [],
        items: duplicate ? [secondB, items[3]] : items.slice(offset) };
      table.timeline.mockReset().mockResolvedValueOnce(continuation);
      // Table reads the original B. Only Grouped sees the changed occurrence at offset one.
      const replayB = mode === "same offset unbound shifted" ? { ...unbound, timestampMs: b.timestampMs + 1 }
        : mode === "same offset positioned shifted" ? { ...b, timestampMs: b.timestampMs + 1 }
        : mode === "same offset unbound wrong provider" ? { ...unbound, origin: { ...unboundOrigin, provider: "Other" } }
        : mode === "same offset unbound wrong PID" ? { ...unbound, origin: { ...unboundOrigin, processId: 43 } }
        : mode === "same offset unbound missing PID" ? { ...unbound, origin: { ...unboundOrigin, processId: null } }
        : mode === "same offset unbound wrong eventId" ? { ...unbound, origin: { ...unboundOrigin, eventId: 999 } }
        : mode === "same offset unbound wrong ActivityId" ? { ...unbound, origin: { ...unboundOrigin, activityId: "y" } }
        : mode === "same offset unbound wrong machine" ? { ...unbound, origin: { ...unboundOrigin, machine: "DESKTOP-02" } }
        : mode === "same offset sparse PID conflict" ? { ...unbound, origin: { ...unboundOrigin, processId: 43 } }
        : mode === "same offset sparse ActivityId conflict" ? { ...unbound, origin: { ...unboundOrigin, activityId: "y" } }
        : unbound;
      table.timeline.mockResolvedValue(sameOffset ? { ...continuation, items: [replayB, items[2], items[3]] } : continuation);
      table.origins.mockReset().mockResolvedValue({ sessionId, revision: 1, offset: 0, occurrenceOffset: 0,
        nextOffset: null, nextOccurrenceOffset: 0,
        items: [items[0], mode === "missing first, matching lookup" ? unbound : items[1], items[3]],
        notFoundIds: [], omittedBy: null, serializedBytes: 1_024 });
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(async (_, startMs, endMs) => ({
        ...page, startMs, endMs, offset: 0, nextOffset: null, items, windowItems: 4, windowItemsBeforeCenter: 0, omittedItems: 0,
      }));
      table.visibleRows = 8;
      vi.useFakeTimers();
      onTestFinished(() => { table.visibleRows = 0; table.timeline.mockReset(); table.origins.mockReset(); query.mockRestore(); vi.useRealTimers(); });
      loadFiles(records);
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ groupBy: ["level"], columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } });
      const layout = useEvtxLayoutStore.getState();
      layout.setActiveView("table");
      layout.setRailTab("details");
      render(<EventLogWorkspace />);
      const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
      await advance(150);
      await advance(1_500);
      expect(table.timeline).toHaveBeenCalledExactlyOnceWith(sessionId, offset, expect.any(Number));
      table.timeline.mockClear();
      act(() => layout.setActiveView("grouped"));
      await advance(150);
      expect(table.timeline).toHaveBeenCalledExactlyOnceWith(sessionId, offset, expect.any(Number));
      const grid = within(screen.getByRole("grid", { name: /^Grouped events/ }));
      fireEvent.click(grid.getByRole("button", { expanded: false }));
      const linked = grid.getAllByRole("row").filter(row => within(row).queryByText("Linked"))
        .map(row => within(row).getByTestId("evtx-grouped-item-message").textContent).sort();
      expect.soft(linked).toEqual(disputed ? ["message 1", "message 4"] : ["message 1", "message 2", "message 4"]);
      const check = async (linkedB: boolean) => {
        await advance(150);
        await advance(1_500);
        const details = within(screen.getByRole("region", { name: "Context ±5 min" }));
        expect(details.getByRole("listitem", { current: true })).toHaveTextContent("message 1");
        const rows = details.getAllByRole("listitem");
        expect(rows).toHaveLength(4);
        expect(rows[1]).toHaveTextContent("message 2");
        expect(rows[3]).toHaveTextContent("message 4");
        const exact = { name: "Exact link to selected event" };
        if (mode === "missing first, inconsistent lookup" && page.revision === 1) {
          expect(within(rows[3]).queryByRole("img", exact)).toBeNull();
        } else {
          expect(within(rows[3]).getByRole("img", exact)).toBeVisible();
        }
        if (linkedB) expect(within(rows[1]).getByRole("img", exact)).toBeVisible();
        else expect.soft(within(rows[1]).queryByRole("img", exact)).toBeNull();
      };
      fireEvent.click(grid.getByText("message 1"));
      await check(!disputed);
      if (!duplicate && !sameOffset) return;
      page = publish(2);
      act(() => useEvtxStore.getState().setSelectedRecordId(null));
      act(() => useEvtxStore.setState({ records: records.map(row => row.id === 4 ? { ...row } : row) }));
      await advance(150);
      expect(correlation().analysis).toMatchObject({ sessionId, revision: 2 });
      act(() => useEvtxStore.getState().setSelectedRecordId(1));
      await check(true);
    });

    it("shows only the chosen rail chain's submitted members in Table and focuses its tab", async () => {
      const first = recordFor(3);
      const middle = recordFor(4);
      const last = recordFor(5);
      const between = { ...recordFor(2), timestampEpoch: first.timestampEpoch + 500 };
      const submitted = [recordFor(1), first, between, middle, last];
      // A hidden predecessor shifts every submitted ordinal. The Exact pair overlaps the Candidate span.
      loadFiles([recordFor(6), ...submitted]);
      useEvtxStore.setState({ filterEventIds: "101-105" });
      useEvtxLayoutStore.getState().setActiveView("correlation");
      const chains = renderChainsPreview(submitted, [...fixtureEdges("exactPair"), ...fixtureEdges("secondaryGroup3", 2)]);
      const card = await chains.findByRole("article", { name: "103 · message 3, Candidate, 3 entries" }, { timeout: 3_000 });
      const show = within(card).getByRole("button", { name: "Show in table: 103 · message 3" });
      show.focus();
      fireEvent.click(show);

      const { recordScope, timeRange, filterEventIds } = useEvtxStore.getState();
      expect(recordScope).toMatchObject({
        kind: "chain", title: "103 · message 3",
        counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
      });
      expect(recordScope?.references).toEqual([[first], [middle], [last]]);
      expect(recordScope?.records.size).toBe(3);
      for (const member of [first, middle, last]) expect(recordScope?.records.has(member)).toBe(true);
      expect(recordScope?.records.has(between)).toBe(false);
      expect(timeRange).toBeNull();
      expect(filterEventIds).toBe("101-105");
      expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "table", railTab: "chains" });
      expect(screen.getByRole("tab", { name: "Table", selected: true })).toHaveFocus();
    });

    it("keeps the current view and explains when neither rail chain member can be verified", async () => {
      // The timeline fixture names provider P. Matching IDs and times cannot repair a different provider.
      const submitted = [recordFor(1), recordFor(2)].map(row => ({ ...row, provider: "Other provider" }));
      loadFiles(submitted);
      useEvtxLayoutStore.getState().setActiveView("correlation");
      const chains = renderChainsPreview(submitted, fixtureEdges("exactPair"));
      const card = await chains.findByRole("article", { name: "101 · message 1, Exact, 2 entries" }, { timeout: 3_000 });
      const show = within(card).getByRole("button", { name: "Show in table: 101 · message 1" });
      show.focus();
      fireEvent.click(show);

      expect(useEvtxStore.getState()).toMatchObject({ recordScope: null, timeRange: null, selectedRecordId: null });
      expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "correlation", railTab: "chains" });
      expect(show).toHaveFocus();
      const alert = chains.getByRole("alert");
      expect(alert).toHaveTextContent("2 entries of this chain could not be matched to a record.");
      expect(alert).not.toHaveTextContent(/not loaded/i);
    });

    it.each([
      ["unbacked", "The loaded evidence does not establish an exact link between these 2 entries."],
      ["partial", "Loaded evidence supports 1 of 2 pairs."],
    ] as const)("qualifies %s pair evidence on the chain card itself", async (mode, qualification) => {
      const records = (mode === "partial" ? [1, 2, 3] : [1, 2]).map(recordFor);
      loadFiles(records);
      const edges = fixtureEdges("exactPair");
      for (const edge of edges) edge.evidence = [];
      if (mode === "partial") edges.push(...fixtureEdges("secondaryPair", 1));
      const chains = renderChainsPreview(records, edges);
      const name = mode === "partial" ? "101 · message 1, Candidate, 3 entries" : "101 · message 1, Exact, 2 entries";
      const card = await chains.findByRole("article", { name }, { timeout: 3_000 });
      expect(within(card).getByText(qualification)).toBeVisible();
      expect(card).not.toHaveTextContent(/ActivityId|matches across|identifier values link/i);
    });

    it.each(["event filter", "log time range"] as const)("keeps the source coverage warning beside the %s disclosure in Chains", async (mode) => {
      const first = recordFor(1);
      loadFiles(mode === "event filter" ? [first, recordFor(2)] : [first]);
      const gap = { source: "Security", kind: "accessDenied" as const, reason: "Access denied" };
      useEvtxStore.setState({ coverageDetails: [gap] });
      if (mode === "event filter") {
        useEvtxStore.setState({ filterEventIds: String(first.eventId) });
      } else {
        // The brush keeps every Windows event but excludes the untimed open log entry.
        useLogStore.setState({ entries: [logEntry(7, "C:\\Logs\\Intune\\a.log")] });
        useEvtxStore.setState({ timeRange: { startMs: first.timestampEpoch, endMs: first.timestampEpoch + 1_000 } });
      }
      const chains = renderChainsPreview([first], []);
      await chains.findByRole("list", {}, { timeout: 3_000 });
      expect(buildEventLogAnalysisSession).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
        records: [first], entries: [], coverageGaps: [gap],
      }));
      expect(screen.getByRole("tab", { name: "Chains", selected: true })).toBeVisible();
      expect(chains.queryByText(/^No linked events\./)).toBeNull();
      expect(chains.getByText("Some event data may be missing. Check coverage in Insights.")).toBeVisible();
      expect(chains.getByText(mode === "event filter"
        ? "Links and strengths are computed over the 1 event visible. Events outside the view can make an Exact link ambiguous."
        : "Text log entries were limited to the active time range.")).toBeVisible();
      expect(chains.queryByText("Correlation is limited to the current filters.")).toBeNull();
    });

    it("summarizes two linked pairs as one candidate chain in Insights and opens the current analysis", async () => {
      const records = [1, 2, 3].map(recordFor);
      loadFiles(records);
      useEvtxStore.setState({ columnConfig: defaultColumnConfig() });
      const chains = renderChainsPreview(records, [...fixtureEdges("exactPair"), ...fixtureEdges("secondaryPair", 1)]);
      expect(await chains.findByRole("article", {}, { timeout: 3_000 })).toBeVisible();
      const published = await waitForAnalysis();
      fireEvent.click(screen.getByRole("tab", { name: /^Insights/ }));
      const diagnosis = within(screen.getByRole("region", { name: "Operational diagnosis" }));
      const card = await diagnosis.findByRole("region", { name: "Correlations" });
      expect(card).toHaveTextContent("0 exact · 1 candidate · 0 ambiguous");
      fireEvent.click(within(card).getByRole("button", { name: "Open correlation view" }));
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      expect(await panel.findByRole("option", { name: /^Candidate, .*3 entries$/ })).toBeVisible();
      expect(correlation().analysis).toBe(published);
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
    });

    it("reviews current unplaced lines from Insights and withdraws the action during a rebuild", async () => {
      const reads = [table.edges, table.origins, table.sources, table.timeline];
      for (const query of reads) query.mockClear();
      const records = [recordFor(1), recordFor(2)];
      const line = logEntry(7, "C:\\Logs\\Intune\\a.log");
      loadFiles(records);
      useLogStore.setState({ entries: [line] });
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") } });
      const result = sessionResult("00000000-0000-4000-8000-000000000840", 1);
      const edgesPreview = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 2, eventItems: 2, totalEdges: edgesPreview.length, totalUnplaced: 1 };
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, edgesPreview,
          items: records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch)),
          unplacedPreview: [{
            reason: "missingTimestamp", message: line.message, logInput: { kind: "entry", ordinal: 0 },
            origin: { kind: "log", file: line.filePath, source: line.filePath, line: line.lineNumber,
              recordId: line.id, component: null, machine: null, bundle: null },
          }],
          coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      render(<EventLogWorkspace />);
      const published = await waitForAnalysis();
      const diagnosis = () => screen.getByRole("region", { name: "Operational diagnosis" });
      const card = within(diagnosis()).getByRole("region", { name: "Correlations" });
      const summary = "1 log line could not be placed: no timestamp";
      expect(card).toHaveTextContent(summary);
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      await waitFor(() => expect(card).toHaveTextContent("1 exact · 0 candidate · 0 ambiguous"));
      expect(within(card).getByRole("button", { name: "Open correlation view" })).toBeVisible();
      for (const query of reads) expect(query).not.toHaveBeenCalled();
      fireEvent.click(within(card).getByRole("button", { name: "Review unplaced lines" }));

      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      const pane = await panel.findByTestId("unplaced-pane", {}, { timeout: 3_000 });
      expect(panel.getByRole("option", { name: /^Not placed \(1\)/ })).toHaveAttribute("aria-selected", "true");
      expect(pane).toHaveTextContent("a.log");
      expect(pane).toHaveTextContent("line 7");
      expect(correlation().analysis).toBe(published);
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);

      fireEvent.click(await panel.findByRole("option", { name: /^Exact, .*2 entries$/ }, { timeout: 3_000 }));
      fireEvent.click(screen.getByRole("tab", { name: "Table" }));
      act(() => useLogStore.setState({ entries: [] }));
      expect(diagnosis()).toHaveAttribute("aria-busy", "true");
      expect(diagnosis()).not.toHaveTextContent(summary);
      expect(within(diagnosis()).queryByText("Review unplaced lines")).toBeNull();
      expect(diagnosis()).not.toHaveTextContent("1 exact · 0 candidate · 0 ambiguous");
      expect(within(diagnosis()).queryByRole("button", { name: "Open correlation view" })).toBeNull();
    });

    it.each(["missing timestamp", "no analysis session"] as const)("opens Correlation from Details with Enter despite %s", async (reason) => {
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const first = recordFor(1);
      const second = recordFor(2);
      const untimed = reason === "missing timestamp";
      const selected = untimed ? { ...second, timestamp: "", timestampEpoch: null } : second;
      loadFiles([first, selected]);
      useEvtxStore.setState({ selectedRecordId: selected.id });
      const layout = useEvtxLayoutStore.getState();
      layout.setPanel("dock", false);
      layout.setRailTab("details");
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear();
      if (untimed) {
        const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
        const status = { ...result.status, totalItems: 1, eventItems: 1, totalUnplaced: 1 };
        const origin = eventItem(second.eventRecordId, second.timestampEpoch).origin;
        if (origin.kind !== "event") throw new Error("Expected an event fixture");
        build.mockResolvedValueOnce({
          ...result, status, initialPage: {
            ...status, offset: 0, nextOffset: null, serializedBytes: 1_024,
            items: [eventItem(first.eventRecordId, first.timestampEpoch)],
            unplacedPreview: [{
              reason: "missingTimestamp", message: selected.message,
              origin: { ...origin, inputOrdinal: 1 },
            }],
            edgesPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          },
        });
      } else {
        build.mockRejectedValueOnce(new Error("session unavailable"));
      }
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow");
      vi.useFakeTimers();
      onTestFinished(() => { query.mockRestore(); vi.useRealTimers(); });
      render(<EventLogWorkspace />);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      expect(build).toHaveBeenCalledTimes(1);
      if (untimed) expect(correlation().analysis).not.toBeNull();
      else expect(correlation().analysis).toBeNull();
      expect(query).not.toHaveBeenCalled();
      const region = screen.getByRole("region", { name: "Context ±5 min" });
      const context = within(region);
      expect(region).toHaveTextContent(untimed ? /no (?:usable )?timestamp|timestamp is missing/i : /analysis/i);
      expect(region).toHaveTextContent(untimed ? /cannot be placed|could not be placed|can't be placed/i : /unavailable|not (?:yet )?available|no .*analysis|not ready/i);
      expect(region).not.toHaveTextContent(/1970-01-01|\d{2}:\d{2}:\d{2}|\bUTC\b|Reading context|No timeline entries/i);
      expect(context.queryAllByRole("listitem")).toHaveLength(0);
      expect(context.queryByRole("link")).toBeNull();
      expect(context.queryByRole("img", { name: /link to selected event/i })).toBeNull();
      const open = context.getByRole("button", { name: "Open full correlation timeline" });
      expect(open).toBeInstanceOf(HTMLButtonElement);
      expect(open).toBeEnabled();
      expect(open.tabIndex).toBeGreaterThanOrEqual(0);
      act(() => open.focus());
      expect(open).toHaveFocus();
      const enter = { key: "Enter", code: "Enter" };
      // jsdom omits the native button's default keyboard click.
      if (fireEvent.keyDown(open, enter)) fireEvent.click(open, { detail: 0 });
      fireEvent.keyUp(document.activeElement ?? open, enter);
      expect(screen.getByRole("tab", { name: "Correlation", selected: true })).toHaveFocus();
      expect(useEvtxStore.getState().selectedRecordId).toBe(selected.id);
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      vi.useRealTimers();
      if (!untimed) {
        expect(await panel.findByRole("button", { name: "Retry" }, { timeout: 3_000 })).toBeEnabled();
        expect(panel.getByRole("alert")).toHaveTextContent("session unavailable");
      }
      expect(build).toHaveBeenCalledTimes(1);
    });

    it("reuses one session and confirms chain copies with Table Links hidden", async () => {
      const records = [recordFor(1), recordFor(2)];
      loadFiles(records);
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") } });
      const result = sessionResult("00000000-0000-4000-8000-000000000839", 1);
      const edges = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 2, eventItems: 2, totalEdges: edges.length };
      const items = records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch));
      vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, items,
          unplacedPreview: [], edgesPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      table.edges.mockReset().mockResolvedValue({ ...status, offset: 0, nextOffset: null, edges, serializedBytes: 512 });
      table.origins.mockClear();
      table.timeline.mockClear();
      vi.mocked(writeText).mockReset().mockResolvedValue(undefined);
      render(<EventLogWorkspace />);
      const published = await waitForAnalysis();
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();

      for (const action of ["Cancel", "Full"]) {
        fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        expect(await panel.findByRole("option", { name: /^Exact, .*2 entries$/ }, { timeout: 3_000 })).toBeVisible();
        expect(panel.getByRole("region", { name: "Sequence" })).toHaveTextContent("message 2");
        fireEvent.click(panel.getByRole("button", { name: "Copy as text" }));
        const dialog = screen.getByRole("dialog", { name: /copy/i });
        expect(dialog).toHaveAccessibleDescription(/Full includes unmasked identifiers.*secrets/i);
        expect(writeText).not.toHaveBeenCalled();
        await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: action })); });
        await waitFor(() => expect(dialog).not.toBeInTheDocument());
        if (action === "Cancel") {
          expect(writeText).not.toHaveBeenCalled();
          fireEvent.click(screen.getByRole("tab", { name: "Table" }));
          expect(screen.queryByTestId("correlation-view")).toBeNull();
        }
      }
      expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 1[\s\S]*message 2/));
      expect(correlation().analysis).toBe(published);
      expect(buildEventLogAnalysisSession).toHaveBeenCalledTimes(1);
      expect(table.edges).toHaveBeenCalledTimes(1);
      expect(table.origins).not.toHaveBeenCalled();
      expect(table.timeline).not.toHaveBeenCalled();
    });

    it.each([
      ["open", 0], ["open", 1], ["archive", 0], ["within range", 1],
      ["source", 0], ["source", 1], ["source match", 1],
    ] as const)("discloses text-only clipping in Correlation and its copy (%s, %i retained open lines)", async (mode, count) => {
      const sourceQuery = mode === "source" || mode === "source match";
      const first = recordFor(1);
      const second = recordFor(2);
      const records = [first, second];
      const endMs = second.timestampEpoch + 1_000;
      const retained = count ? [{ ...logEntry(7, sourceQuery ? "System.log" : "Agent.log"), timestamp: endMs - 1 }] : [];
      const outside = { ...logEntry(8, "Agent.log"), timestamp: endMs };
      loadFiles(mode === "archive" ? [...records, {
        ...archivedTextLog("archive.zip::Agent.log"), timestampEpoch: endMs, timestamp: new Date(endMs).toISOString(),
      }] : records);
      useLogStore.setState({ entries: mode === "open" || mode === "source" ? [...retained, outside] : retained });
      // recordFor uses the source label Live. System is its channel.
      if (sourceQuery) useEvtxStore.setState({ filterSearch: "source:System OR source:Live" });
      else useEvtxStore.getState().setTimeRange({ startMs: first.timestampEpoch, endMs });
      useEvtxLayoutStore.getState().setActiveView("correlation");
      const result = sessionResult("00000000-0000-4000-8000-000000000840", 1);
      const edgesPreview = fixtureEdges("exactPair");
      const items = records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch));
      for (const line of retained) items.push({
        timestampMs: line.timestamp, severity: "info", message: line.message, logInput: { kind: "entry", ordinal: 0 },
        origin: { kind: "log", file: line.filePath, source: line.filePath, line: line.lineNumber,
          recordId: line.id, component: null, machine: null, bundle: null },
      });
      const status = { ...result.status, totalItems: items.length, eventItems: 2, logItems: count, totalEdges: edgesPreview.length };
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, items, edgesPreview,
          unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      const clipboard = vi.mocked(writeText).mockReset().mockResolvedValue(undefined);
      render(<EventLogWorkspace />);
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      fireEvent.click(await panel.findByRole("option", { name: /^Exact, .*2 entries$/ }, { timeout: 3_000 }));
      expect(build).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ records, entries: retained }));
      const notice = panel.queryByTestId("correlation-notices");
      if (notice) expect(notice).toBeVisible();
      fireEvent.click(panel.getByRole("button", { name: "Copy as text" }));
      const dialog = screen.getByRole("dialog", { name: /copy/i });
      expect(clipboard).not.toHaveBeenCalled();
      await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
      expect(clipboard).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 1[\s\S]*message 2/));
      const disclosure = "Text log entries were limited to the active time range.";
      const sourceNotice = "The source filter excluded open text log entries.";
      for (const text of [notice?.textContent ?? "", clipboard.mock.calls[0]?.[0]]) {
        if (sourceQuery || mode === "within range") expect.soft(text).not.toContain(disclosure);
        else expect.soft(text).toContain(disclosure);
        if (mode === "source") expect.soft(text).toContain(sourceNotice);
        else expect.soft(text).not.toContain(sourceNotice);
        expect.soft(text).not.toContain("Text logs are not scoped.");
        expect.soft(text).not.toContain("Events outside the view");
      }
      if (mode === "source match") {
        await waitFor(() => expect(dialog).not.toBeInTheDocument());
        const published = correlation().analysis;
        fireEvent.click(panel.getByRole("button", { name: "Copy as text" }));
        const held = screen.getByRole("dialog", { name: /copy/i });
        act(() => useLogStore.setState({ entries: [...retained, outside] }));
        expect.soft(held).not.toBeInTheDocument();
        expect.soft(panel.queryByTestId("correlation-notices")?.textContent ?? "").toContain(sourceNotice);
        expect(clipboard).toHaveBeenCalledTimes(1);
        expect(correlation().analysis).toBe(published);
        expect(build).toHaveBeenCalledTimes(1);
      }
    });

    it.each(["none", "archive", "source", "time"] as const)("discloses text exclusions in Details without links (%s)", async (mode) => {
      const hidden = mode === "archive";
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const selected = recordFor(1);
      const archived = { ...archivedTextLog("bundle.zip::Agent.log"), timestampEpoch: selected.timestampEpoch,
        timestamp: new Date(selected.timestampEpoch).toISOString() };
      loadFiles(hidden ? [selected, archived] : [selected]);
      if (hidden) expect(useEvtxStore.getState().setRecordScope({
        kind: "finding", title: "Matching event", records: new Set([selected]),
        counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
      })).toBe(true);
      if (mode === "source" || mode === "time") {
        const endMs = selected.timestampEpoch + 301_000;
        useLogStore.setState({ entries: [{ ...logEntry(8, "Agent.log"),
          timestamp: mode === "time" ? endMs : selected.timestampEpoch }] });
        if (mode === "source") useEvtxStore.setState({ filterSearch: "source:System OR source:Live" });
        else useEvtxStore.getState().setTimeRange({ startMs: selected.timestampEpoch - 301_000, endMs });
      }
      if (mode !== "time") expect(useEvtxStore.getState().timeRange).toBeNull();
      useEvtxStore.setState({ selectedRecordId: selected.id });
      useEvtxLayoutStore.getState().setPanel("dock", false);
      useEvtxLayoutStore.getState().setRailTab("details");
      const item = eventItem(selected.eventRecordId, selected.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      item.origin.inputOrdinal = 0;
      const items = [item];
      const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
      const status = { ...result.status, totalItems: 1, eventItems: 1, totalEdges: 0 };
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: { ...status, items, edgesPreview: [], offset: 0, nextOffset: null,
          serializedBytes: 1_024, unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 } },
      });
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
        async (sessionId, startMs, endMs) => ({ ...status, sessionId, startMs, endMs, items, offset: 0,
          nextOffset: null, windowItems: 1, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 1_024 }),
      );
      onTestFinished(() => { query.mockRestore(); });
      const reads = [table.edges, table.sources, table.origins, table.timeline];
      for (const read of reads) read.mockClear();
      render(<EventLogWorkspace />);
      const region = await screen.findByRole("region", { name: "Context ±5 min" });
      expect(await within(region).findByRole("listitem", { current: true }, { timeout: 3_000 })).toHaveTextContent(selected.message);
      const checkDetails = () => {
        const details = within(screen.getByRole("region", { name: "Context ±5 min" }));
        expect(details.getByRole("listitem", { current: true })).toHaveTextContent(selected.message);
        expect(details.getAllByRole("listitem")).toHaveLength(1);
        expect(details.queryByRole("img", { name: /link to selected event/i })).toBeNull();
        expect(build).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ records: [selected], entries: [] }));
        expect(query.mock.calls.map(([, , endMs]) => endMs - selected.timestampEpoch)).toEqual([
          5_000, 30_000, 120_000, 300_000,
        ]);
        for (const read of reads) expect(read).not.toHaveBeenCalled();
        for (const [reason, disclosure] of [
          ["archive", "The current filters excluded archived text log entries."],
          ["source", "The source filter excluded open text log entries."],
          ["time", "Text log entries were limited to the active time range."],
        ] as const) {
          if (mode === reason) expect(details.queryByText(disclosure)).toBeVisible();
          else expect(region).not.toHaveTextContent(disclosure);
        }
        expect(region).not.toHaveTextContent(/Links and strengths|Events outside the view|not known here|Exact link ambiguous|text logs are not scoped/i);
      };
      const columns = useEvtxStore.getState().columnConfig;
      expect(columns.order).toContain("links");
      checkDetails();
      act(() => useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } }));
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      checkDetails();
    });

    it.each([false, true])("discloses archived text excluded by a finding in Details, Correlation and Full copy (hidden: %s)", async (hidden) => {
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const records = [1, 2].map(n => ({ ...recordFor(n), activityId: "x" }));
      const archived = archivedTextLog("bundle.zip::Agent.log");
      loadFiles(hidden ? [...records, archived] : records);
      if (hidden) expect(useEvtxStore.getState().setRecordScope({
        kind: "finding", title: "Matching events", records: new Set(records),
        counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
      })).toBe(true);
      expect(useEvtxStore.getState().timeRange).toBeNull();
      const line = { ...logEntry(7, "Open.log"), timestamp: recordFor(3).timestampEpoch };
      useLogStore.setState({ entries: [line] });
      useEvtxStore.setState({ selectedRecordId: 1 });
      useEvtxLayoutStore.setState({ activeView: "correlation", railTab: "details" });
      const items = records.map((row, inputOrdinal): ReturnType<typeof eventItem> => {
        const item = eventItem(row.eventRecordId, row.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, activityId: row.activityId } };
      });
      items.push({ timestampMs: line.timestamp, severity: "info", message: line.message,
        logInput: { kind: "entry", ordinal: 0 },
        origin: { kind: "log", file: line.filePath, source: line.filePath, line: line.lineNumber,
          recordId: line.id, component: null, machine: null, bundle: null } });
      const result = sessionResult("00000000-0000-4000-8000-000000000843", 1);
      const edgesPreview = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 3, eventItems: 2, logItems: 1, totalEdges: edgesPreview.length };
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: { ...status, items, edgesPreview, offset: 0, nextOffset: null,
          serializedBytes: 4_096, unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 } },
      });
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
        async (sessionId, startMs, endMs) => ({ ...status, sessionId, startMs, endMs, items, offset: 0,
          nextOffset: null, windowItems: 3, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 4_096 }),
      );
      onTestFinished(() => { query.mockRestore(); });
      const clipboard = vi.mocked(writeText).mockReset().mockResolvedValue(undefined);
      render(<EventLogWorkspace />);
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      fireEvent.click(await panel.findByRole("option", { name: /^Exact, .*2 entries$/ }, { timeout: 3_000 }));
      const details = await screen.findByRole("region", { name: "Context ±5 min" });
      expect(await within(details).findByRole("img", { name: "Exact link to selected event" }, { timeout: 3_000 })).toBeVisible();
      expect(build).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ records, entries: [line] }));
      const disclosure = "The current filters excluded archived text log entries.";
      const notice = panel.queryByTestId("correlation-notices");
      if (hidden) {
        expect.soft(within(details).queryByText(disclosure)).toBeVisible();
        expect.soft(panel.queryByText(disclosure)).toBeVisible();
      }
      fireEvent.click(panel.getByRole("button", { name: "Copy as text" }));
      const dialog = screen.getByRole("dialog", { name: /copy/i });
      expect(clipboard).not.toHaveBeenCalled();
      await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
      expect(clipboard).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 1[\s\S]*message 2/));
      for (const text of [details.textContent, notice?.textContent ?? "", clipboard.mock.calls[0]?.[0]]) {
        if (hidden) expect.soft(text).toContain(disclosure);
        else expect.soft(text).not.toContain(disclosure);
        expect.soft(text).not.toMatch(/limited to the active time range|Events outside the view|open log entries were (?:filtered|excluded|limited)/i);
      }
    });

    it("keeps the workspace time range while the Correlation zoom slider handles Escape and navigation", async () => {
      const records = [1, 2, 3, 4, 5].map(recordFor);
      loadFiles(records);
      const startMs = recordFor(1).timestampEpoch;
      const range = { startMs, endMs: startMs + 60_000 };
      useEvtxStore.getState().setTimeRange(range);
      useEvtxLayoutStore.getState().setActiveView("correlation");
      const result = sessionResult("00000000-0000-4000-8000-000000000840", 1);
      const edgesPreview = fixtureEdges("pairAndGroupDisjoint");
      const status = { ...result.status, totalItems: 5, eventItems: 5, totalEdges: edgesPreview.length };
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, edgesPreview,
          items: records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch)),
          unplacedPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      render(<EventLogWorkspace />);
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      fireEvent.click(await panel.findByRole("option", { name: /^Exact, .*2 entries$/ }, { timeout: 3_000 }));
      const band = await panel.findByRole("slider", { name: "Zoom window of the lane plot" });
      band.focus();
      expect(band).toHaveFocus();
      expect(fireEvent.keyDown(band, { key: "Escape" })).toBe(false);
      expect(useEvtxStore.getState().timeRange).toEqual(range);
      const initial = band.getAttribute("aria-valuenow");
      fireEvent.keyDown(band, { key: "ArrowRight" });
      expect(band.getAttribute("aria-valuenow")).not.toBe(initial);
      expect(useEvtxStore.getState().timeRange).toEqual(range);
      fireEvent.keyDown(band, { key: "Home" });
      expect(band.getAttribute("aria-valuenow")).toBe(initial);
      expect(useEvtxStore.getState().timeRange).toEqual(range);
      band.blur();
      fireEvent.keyDown(document.body, { key: "Escape" });
      expect(useEvtxStore.getState().timeRange).toBeNull();
    });

    it.each(["rejected build", "dropped input", "out-of-range position", "unplaced event", "archived record"])(
      "requires explicit Correlation Retry before copying after %s", async (fault) => {
        const records = [recordFor(1), recordFor(2)];
        const extra = fault === "unplaced event" ? { ...recordFor(3), timestampEpoch: null }
          : fault === "archived record" ? { ...archivedTextLog("archive.zip::agent.log"), timestamp: "", timestampEpoch: null, eventId: 0 }
          : null;
        loadFiles(extra ? [...records, extra] : records);
        const reply = (revision: number) => {
          const result = sessionResult("00000000-0000-4000-8000-000000000839", revision);
          const rows = revision === 1 && fault === "dropped input" ? records.slice(0, 1) : records;
          const items = rows.map(({ eventRecordId, timestampEpoch }, index) => {
            const item = eventItem(eventRecordId, timestampEpoch);
            if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
            // Filtering removed a predecessor, leaving the old last position outside this submission.
            const stale = revision === 1 && fault === "out-of-range position" && index === 1;
            return { ...item, origin: { ...item.origin, inputOrdinal: stale ? records.length : index } };
          });
          const edgesPreview = items.length === 2 ? fixtureEdges("exactPair") : [];
          const ordinal = revision === 1 ? 3 : 2;
          const unplacedPreview = !extra ? [] : [{
            reason: "missingTimestamp" as const, message: extra.message,
            ...(fault === "archived record" ? {
              logInput: { kind: "record" as const, ordinal },
              origin: { kind: "log" as const, file: extra.sourceLabel, source: extra.sourceLabel,
                line: extra.eventRecordId, recordId: extra.eventRecordId, component: extra.provider,
                machine: extra.computer, bundle: null },
            } : { origin: { ...eventItem(3, 0).origin, inputOrdinal: ordinal } }),
          }];
          const status = { ...result.status, totalItems: items.length, eventItems: items.length,
            totalEdges: edgesPreview.length, totalUnplaced: unplacedPreview.length };
          return { ...result, status, initialPage: {
            ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, items, edgesPreview,
            unplacedPreview, coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          } };
        };
        const build = vi.mocked(buildEventLogAnalysisSession).mockClear();
        if (fault === "rejected build") build.mockRejectedValueOnce(new Error("session unavailable"));
        else build.mockResolvedValueOnce(reply(1));
        vi.mocked(writeText).mockReset().mockResolvedValue(undefined);
        render(<EventLogWorkspace />);
        fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        const copy = { name: "Copy as text" };
        const pair = { name: /^Exact, .*2 entries$/ };
        await waitFor(() => expect(panel.queryByRole("alert") ?? panel.queryByRole("option", pair)).not.toBeNull(), { timeout: 3_000 });
        expect(panel.queryByRole("button", copy)).toBeNull();
        expect(panel.getByRole("alert")).toHaveTextContent(fault === "rejected build"
          ? "session unavailable" : "does not match this session or its inputs");
        expect(build).toHaveBeenCalledTimes(1);
        expect(writeText).not.toHaveBeenCalled();

        build.mockResolvedValueOnce(reply(2));
        fireEvent.click(panel.getByRole("button", { name: "Retry" }));
        expect(panel.queryByRole("button", copy)).toBeNull();
        expect(await panel.findByRole("option", pair)).toBeVisible();
        expect(build).toHaveBeenCalledTimes(2);
        expect(build.mock.calls[1]?.[0].records).toBe(build.mock.calls[0]?.[0].records);
        fireEvent.click(panel.getByRole("button", copy));
        const dialog = screen.getByRole("dialog", { name: /copy/i });
        expect(writeText).not.toHaveBeenCalled();
        await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
        expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 1[\s\S]*message 2/));
      },
    );

    it.each([
      ["first", "record", 0], ["later", "record", 0],
      ["first", "entry", 0], ["later", "entry", 0],
      ["first", "record", 2], ["later", "record", 2],
    ] as const)("checks Not placed against a timed log on the %s Table page (%s %i)", async (page, kind, ordinal) => {
      const { useEvtxCorrelationStore } = await import("./evtx-correlation-store");
      const previous = useEvtxCorrelationStore.getState();
      table.visibleRows = 3;
      onTestFinished(() => {
        table.visibleRows = 0;
        table.timeline.mockReset();
        useEvtxCorrelationStore.setState(previous);
      });
      const archive = { ...archivedTextLog("archive.zip::agent.log"), id: 41, eventId: 0, eventRecordId: 7,
        timestamp: "", timestampEpoch: null, message: "Original archive message" };
      const event = recordFor(2);
      const leading = eventItem(2, event.timestampEpoch);
      if (leading.origin.kind !== "event") throw new Error("Expected an event fixture");
      leading.origin.inputOrdinal = 1;
      const line = logEntry(8, "other.log");
      const timed = { ...archivedTextLog(line.filePath), id: 42, eventId: 0, eventRecordId: line.id,
        timestampEpoch: event.timestampEpoch + 1, message: line.message };
      loadFiles(kind === "record" ? [archive, event, timed] : [archive, event]);
      if (kind === "entry") useLogStore.setState({ entries: [line] });
      const placed = { timestampMs: timed.timestampEpoch, severity: "info" as const, message: line.message,
        logInput: { kind, ordinal }, origin: { kind: "log" as const, file: line.filePath, source: line.filePath,
          line: line.lineNumber, recordId: line.id, component: kind === "record" ? timed.provider : null,
          machine: kind === "record" ? timed.computer : null, bundle: null } };
      const result = sessionResult("00000000-0000-4000-8000-000000001126", 1);
      const status = { ...result.status, totalItems: 2, eventItems: 1, logItems: 1, totalUnplaced: 1 };
      const common = { ...status, serializedBytes: 1_024, edgesPreview: [], coverageGapsPreview: [],
        coverageGapSources: { sources: [], totalSources: 0 } };
      const preview = "Message omitted by the analysis transport limit";
      const paged = page === "later";
      table.timeline.mockReset().mockResolvedValue({
        ...common, offset: 1, nextOffset: null, items: [placed], unplacedPreview: [],
      });
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...common, offset: 0, nextOffset: paged ? 1 : null, items: paged ? [leading] : [leading, placed],
          unplacedPreview: [{
            reason: "missingTimestamp", message: preview, messageProjected: true, logInput: { kind: "record", ordinal: 0 },
            origin: { kind: "log", file: archive.sourceLabel, source: archive.sourceLabel, line: 7, recordId: 7,
              component: archive.provider, machine: archive.computer, bundle: null },
          }],
        },
      });
      render(<EventLogWorkspace />);
      await waitForAnalysis();
      const timeline = within(screen.getByRole("region", { name: "Unified timeline entries" }));
      expect(await timeline.findByText(line.message)).toBeVisible();
      if (paged) expect(table.timeline).toHaveBeenCalledWith(status.sessionId, 1, expect.any(Number));
      else expect(table.timeline).not.toHaveBeenCalled();
      const disputed = kind === "record" && ordinal === 0;
      const expand = { name: "Show full message" };
      expect(timeline.getByText(preview)).toBeVisible();
      if (disputed) expect.soft(timeline.queryByRole("button", expand)).toBeNull();
      else expect(timeline.getByRole("button", expand)).toBeVisible();

      fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      fireEvent.click(await panel.findByRole("option", { name: /^Not placed \(1\)/ }, { timeout: 3_000 }));
      await waitFor(() => expect(panel.getByRole("listbox")).not.toHaveAttribute("aria-busy", "true"));
      const list = within(panel.getByRole("list", { name: "Unplaced entries" }));
      const row = within(list.getByRole("listitem"));
      expect(row.getByText(preview)).toBeVisible();
      const show = { name: /^Show in table\b/ };
      if (disputed) {
        expect.soft(row.queryByRole("button", show)).toBeNull();
        expect.soft(row.queryByRole("button", expand)).toBeNull();
        expect(row.queryByText(archive.message)).toBeNull();
      } else {
        expect(row.getByRole("button", show)).not.toHaveAttribute("aria-disabled", "true");
        fireEvent.click(row.getByRole("button", expand));
        expect(row.getByRole("region", { name: "Full message" }).textContent).toBe(archive.message);
      }
    });

    it.each([
      ["event", 1, 8], ["log", 0, 8], ["log", 1, 8], ["log", 2, 8], ["log", 2, 7],
      ["entry", 0, 7], ["entry", 0, 8], ["unpositioned log", 2, 7], ["unpositioned log", 2, 8],
    ] as const)(
      "rechecks a timed archive marker after a later Table page claims a %s at position %i with ID %i", async (kind, ordinal, lineId) => {
        const { useEvtxCorrelationStore } = await import("./evtx-correlation-store");
        const previous = useEvtxCorrelationStore.getState();
        onTestFinished(() => {
          table.visibleRows = 0;
          table.timeline.mockReset();
          table.origins.mockReset();
          vi.mocked(buildEventLogAnalysisSession).mockReset();
          useEvtxCorrelationStore.setState(previous);
        });
        useEvtxCorrelationStore.setState({ selectedChainId: null, unplacedOpen: false });
        useEvtxLayoutStore.getState().setActiveView("correlation");
        table.visibleRows = 3;
        const file = "agent.log";
        const first = recordFor(1);
        const target = { ...recordFor(7), originKind: "log" as const, eventId: 0, provider: "", computer: "",
          sourceLabel: file, channel: file };
        const other = { ...recordFor(8), timestampEpoch: target.timestampEpoch };
        const isEvent = kind === "event";
        const line = { ...logEntry(lineId, file), timestamp: target.timestampEpoch };
        const entries = kind === "entry" ? [line] : [];
        const records = kind === "entry" ? [first, target] : [first, target, isEvent ? other : {
          ...target, id: 8, eventRecordId: lineId, eventRecordIdText: String(lineId), message: other.message,
        }];
        loadFiles(records);
        useLogStore.setState({ entries });
        const log = { timestampMs: target.timestampEpoch, severity: "info" as const, message: target.message,
          logInput: { kind: "record" as const, ordinal: 1 },
          origin: { kind: "log" as const, file, source: file, component: null, machine: null, bundle: null,
            line: 7, recordId: 7 } };
        const leading = eventItem(1, first.timestampEpoch);
        const event = eventItem(8, other.timestampEpoch);
        if (leading.origin.kind !== "event" || event.origin.kind !== "event") throw new Error("Expected event fixtures");
        leading.origin.inputOrdinal = 0;
        const items = [leading, log];
        event.origin.inputOrdinal = ordinal;
        const { logInput, ...fields } = log;
        const later = isEvent ? event : { ...fields, message: kind === "entry" ? line.message : other.message,
          ...(kind === "unpositioned log" ? {} : { logInput: { kind: kind === "entry" ? kind : logInput.kind, ordinal } }),
          origin: { ...log.origin, line: lineId, recordId: lineId } };
        const result = sessionResult("00000000-0000-4000-8000-000000001126", 1);
        const status = { ...result.status, totalItems: 3, eventItems: isEvent ? 2 : 1, logItems: isEvent ? 1 : 2, totalEdges: 1 };
        const common = { ...status, serializedBytes: 1_024, unplacedPreview: [], coverageGapsPreview: [],
          coverageGapSources: { sources: [], totalSources: 0 } };
        const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
          ...result, status, initialPage: { ...common, offset: 0, nextOffset: 2, items,
            edgesPreview: [synthetic("added-log", rid(1), timelineOriginId(log.origin))] },
        });
        table.origins.mockReset().mockResolvedValue({
          sessionId: status.sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: null,
          nextOccurrenceOffset: 0, items, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
        });
        let deliverPage!: () => void;
        table.timeline.mockReset().mockReturnValue(new Promise((resolve) => {
          deliverPage = () => resolve({ ...common, offset: 2, nextOffset: null, items: [later], edgesPreview: [] });
        }));
        render(<EventLogWorkspace />);
        const clickMarker = async (markerKind: "event" | "log") => {
          const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
          const figure = await panel.findByRole("figure", { name: /^Lane plot for / }, { timeout: 3_000 });
          const marker = figure.querySelector<HTMLButtonElement>(`button[data-marker][data-kind="${markerKind}"]`);
          if (!marker) throw new Error(`Expected the ${markerKind} marker`);
          await act(async () => { fireEvent.click(marker); });
        };
        const contestsEvent = kind === "log" && ordinal === 0;
        if (contestsEvent) {
          await clickMarker("event");
          expect(useEvtxStore.getState().selectedRecordId).toBe(first.id);
        }
        await clickMarker("log");
        expect(build).toHaveBeenCalledWith(expect.objectContaining({ records, entries }));
        expect(useEvtxStore.getState().selectedRecordId).toBe(target.id);
        fireEvent.click(screen.getByRole("tab", { name: "Table" }));
        act(() => useEvtxStore.setState({ selectedRecordId: null }));
        expect(table.timeline).toHaveBeenCalledWith(status.sessionId, 2, expect.any(Number));
        await act(async () => deliverPage());
        const timeline = within(screen.getByRole("region", { name: "Unified timeline entries" }));
        expect(await timeline.findByText(later.message)).toBeVisible();
        fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
        if (contestsEvent) {
          await clickMarker("event");
          expect.soft(useEvtxStore.getState().selectedRecordId).toBeNull();
          expect.soft(screen.getByTestId("correlation-action-status")).not.toBeEmptyDOMElement();
        }
        await clickMarker("log");
        const disputed = ordinal === 1 || lineId === target.eventRecordId;
        expect(useEvtxStore.getState().selectedRecordId).toBe(disputed ? null : target.id);
        if (disputed) expect(screen.getByTestId("correlation-action-status")).toHaveTextContent(/could not be verified/i);
        expect(build).toHaveBeenCalledTimes(1);
      },
    );

    it.each([1, 2])("rechecks an event marker after a later Table twin claims position %i", async (ordinal) => {
      const { useEvtxCorrelationStore } = await import("./evtx-correlation-store");
      const previous = useEvtxCorrelationStore.getState();
      onTestFinished(() => {
        table.visibleRows = 0;
        table.timeline.mockReset();
        table.origins.mockReset();
        vi.mocked(buildEventLogAnalysisSession).mockReset();
        useEvtxCorrelationStore.setState(previous);
      });
      useEvtxCorrelationStore.setState({ selectedChainId: null, unplacedOpen: false });
      useEvtxLayoutStore.getState().setActiveView("correlation");
      table.visibleRows = 3;
      const first = { ...recordFor(1), activityId: "x" };
      const second = { ...recordFor(2), id: 42, activityId: "x" };
      const twin = { ...second, id: 43 };
      const records = [first, second, twin];
      loadFiles(records);
      const items = [first, second].map((record, inputOrdinal) => {
        const item = eventItem(record.eventRecordId, record.timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal,
          recordIdText: record.eventRecordIdText, activityId: record.activityId } };
      });
      const original = items[1];
      if (!original) throw new Error("Expected the second event");
      const later = { ...original, origin: { ...original.origin, stableId: `${rid(2)}-1`, inputOrdinal: ordinal } };
      const result = sessionResult("00000000-0000-4000-8000-000000001126", 1);
      const edgesPreview = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 3, eventItems: 3, totalEdges: edgesPreview.length };
      const common = { ...status, serializedBytes: 1_024, unplacedPreview: [], coverageGapsPreview: [],
        coverageGapSources: { sources: [], totalSources: 0 } };
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: { ...common, offset: 0, nextOffset: 2, items, edgesPreview },
      });
      table.origins.mockReset().mockResolvedValue({
        sessionId: status.sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: null,
        nextOccurrenceOffset: 0, items, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
      });
      let deliverPage!: () => void;
      table.timeline.mockReset().mockReturnValue(new Promise((resolve) => {
        deliverPage = () => resolve({ ...common, offset: 2, nextOffset: null, items: [later], edgesPreview: [] });
      }));
      render(<EventLogWorkspace />);
      const clickSecond = async () => {
        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        const figure = await panel.findByRole("figure", { name: /^Lane plot for / }, { timeout: 3_000 });
        const marker = figure.querySelector<HTMLButtonElement>(`button[data-marker="${rid(2)}"]`);
        if (!marker) throw new Error("Expected the second event marker");
        await act(async () => { fireEvent.click(marker); });
      };
      await clickSecond();
      expect(build).toHaveBeenCalledWith(expect.objectContaining({ records }));
      expect(useEvtxStore.getState().selectedRecordId).toBe(second.id);
      fireEvent.click(screen.getByRole("tab", { name: "Table" }));
      act(() => useEvtxStore.setState({ selectedRecordId: null }));
      expect(table.timeline).toHaveBeenCalledWith(status.sessionId, 2, expect.any(Number));
      await act(async () => deliverPage());
      const timeline = within(screen.getByRole("region", { name: "Unified timeline entries" }));
      await waitFor(() => expect(timeline.getAllByText(second.message)).toHaveLength(2));
      fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
      await clickSecond();
      expect(useEvtxStore.getState().selectedRecordId).toBe(ordinal === 1 ? null : second.id);
      if (ordinal === 1) expect(screen.getByTestId("correlation-action-status")).not.toBeEmptyDOMElement();
      expect(build).toHaveBeenCalledTimes(1);
    });

    it("opens both same-line archive records from a reversed Not placed preview", async () => {
      const { useEvtxCorrelationStore } = await import("./evtx-correlation-store");
      const previous = useEvtxCorrelationStore.getState();
      table.visibleRows = 2;
      onTestFinished(() => { table.visibleRows = 0; useEvtxCorrelationStore.setState(previous); });
      const file = "archive.zip::agent.log";
      const first = { ...archivedTextLog(file), id: 41, eventId: 0, eventRecordId: 7,
        timestamp: "", timestampEpoch: null, message: "First archive message" };
      const second = { ...first, id: 42, message: "Second archive message" };
      loadFiles([first, second]);
      const result = sessionResult("00000000-0000-4000-8000-000000000970", 1);
      const status = { ...result.status, totalUnplaced: 2 };
      const unplacedPreview = [first, second].map((record, ordinal) => ({
        reason: "missingTimestamp" as const, message: record.message, logInput: { kind: "record" as const, ordinal },
        origin: { kind: "log" as const, file, source: file, line: 7, recordId: 7,
          component: record.provider, machine: record.computer, bundle: null },
      })).reverse();
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: null, serializedBytes: 1_024, items: [], edgesPreview: [],
          unplacedPreview, coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      render(<EventLogWorkspace />);
      await waitForAnalysis();
      expect(build.mock.calls[0]?.[0].records).toEqual([first, second]);

      for (const [index, target] of [second, first].entries()) {
        fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
        const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
        fireEvent.click(await panel.findByRole("option", { name: /^Not placed \(2\)/ }, { timeout: 3_000 }));
        const list = within(panel.getByRole("list", { name: "Unplaced entries" }));
        const row = list.getAllByRole("listitem")[index];
        if (!row) throw new Error("Missing unplaced archive row");
        expect(row).toHaveTextContent(target.message);
        await act(async () => {
          fireEvent.click(within(row).getByRole("button", { name: /^Show in table:/ }));
        });
        expect(useEvtxStore.getState().selectedRecordId).toBe(target.id);
        expect(screen.getByRole("tab", { name: "Table", selected: true })).toHaveFocus();
        const grid = within(screen.getByRole("grid", { name: /^Event log timeline/ }));
        expect(grid.getByRole("row", { selected: true })).toHaveTextContent(target.message);
        expect(screen.getByRole("region", { name: "Event log details" })).toHaveTextContent(target.message);
      }
      expect(build).toHaveBeenCalledTimes(1);
    });

    it("requires explicit Correlation Retry before copying after an out-of-range origin lookup", async () => {
      const records = [recordFor(1), recordFor(2)];
      loadFiles(records);
      const result = sessionResult("00000000-0000-4000-8000-000000000839", 1);
      const status = { ...result.status, totalItems: 2, eventItems: 2, totalEdges: 1 };
      const items = (secondOrdinal: number) => records.map(({ eventRecordId, timestampEpoch }, index) => {
        const item = eventItem(eventRecordId, timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal: index === 0 ? 0 : secondOrdinal } };
      });
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: 1, serializedBytes: 4_096, items: items(1).slice(0, 1),
          edgesPreview: fixtureEdges("exactPair"), unplacedPreview: [], coverageGapsPreview: [],
          coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      const lookup = (ordinal: number) => ({
        sessionId: status.sessionId, revision: status.revision, offset: 0, occurrenceOffset: 0,
        nextOffset: null, nextOccurrenceOffset: 0, items: items(ordinal), notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
      });
      table.origins.mockReset().mockResolvedValue(lookup(2));
      vi.mocked(writeText).mockReset().mockResolvedValue(undefined);
      render(<EventLogWorkspace />);
      fireEvent.click(screen.getByRole("tab", { name: "Correlation" }));
      const panel = within(screen.getByRole("tabpanel", { name: "Correlation" }));
      const retry = { name: "Retry" };
      const copy = { name: "Copy as text" };
      const canCopy = () => {
        const button = panel.queryByRole("button", copy);
        return button !== null && button.getAttribute("aria-disabled") !== "true" && !button.hasAttribute("disabled");
      };
      await waitFor(() => expect(canCopy() || panel.queryByRole("button", retry) !== null).toBe(true), { timeout: 3_000 });
      expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, [rid(1), rid(2)], 0, 0);
      expect(canCopy()).toBe(false);
      expect(writeText).not.toHaveBeenCalled();

      table.origins.mockResolvedValue(lookup(1));
      fireEvent.click(panel.getByRole("button", retry));
      await waitFor(() => expect(canCopy()).toBe(true), { timeout: 3_000 });
      expect(table.origins).toHaveBeenCalledTimes(2);
      expect(table.origins).toHaveBeenLastCalledWith(status.sessionId, 1, [rid(1), rid(2)], 0, 0);
      expect(build).toHaveBeenCalledTimes(1);
      fireEvent.click(panel.getByRole("button", copy));
      const dialog = screen.getByRole("dialog", { name: /copy/i });
      expect(writeText).not.toHaveBeenCalled();
      await act(async () => { fireEvent.click(within(dialog).getByRole("button", { name: "Full" })); });
      expect(writeText).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/message 1[\s\S]*message 2/));
    });

    it.each([false, true])("pages linked items only for the expanded dock with Table Links hidden (grouped with recovered time: %s)", async recovered => {
      const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
      const centerRecord = { ...recordFor(1), activityId: "x" };
      const records = [centerRecord, { ...recordFor(2), activityId: "x" }];
      const items = records.map(({ id, timestampEpoch, activityId }, inputOrdinal) => {
        const item = eventItem(id, timestampEpoch);
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal, activityId } };
      });
      loadFiles(recovered ? [
        { ...centerRecord, timestampEpoch: null, timestamp: new Date(centerRecord.timestampEpoch).toISOString() },
        records[1], recordFor(3),
      ] : records);
      if (recovered) {
        useEvtxStore.setState({ filterEventIds: "101-102" });
        useEvtxLayoutStore.getState().setPanel("insights", false);
      }
      const columns = defaultColumnConfig();
      useEvtxStore.setState({ selectedRecordId: 1,
        columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } });
      const result = sessionResult("00000000-0000-4000-8000-000000000842", 1);
      const edges = fixtureEdges("exactPair");
      const status = { ...result.status, totalItems: 2, eventItems: 2, totalEdges: edges.length };
      const build = vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
        ...result, status, initialPage: {
          ...status, offset: 0, nextOffset: 1, serializedBytes: 4_096, items: items.slice(0, 1),
          edgesPreview: [], unplacedPreview: [], coverageGapsPreview: [],
          coverageGapSources: { sources: [], totalSources: 0 },
        },
      });
      table.edges.mockReset().mockResolvedValue({ ...status, offset: 0, nextOffset: null, edges, serializedBytes: 512 });
      table.origins.mockReset().mockResolvedValue({
        sessionId: status.sessionId, revision: 1, offset: 0, occurrenceOffset: 0, nextOffset: null,
        nextOccurrenceOffset: 0, items, notFoundIds: [], omittedBy: null, serializedBytes: 1_024,
      });
      const center = centerRecord.timestampEpoch;
      const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockResolvedValue({
        ...status, startMs: center - 75_000, endMs: center + 75_000, items, offset: 0, nextOffset: null,
        windowItems: 2, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 4_096,
      });
      vi.useFakeTimers();
      onTestFinished(() => {
        query.mockRestore();
        table.edges.mockReset();
        table.origins.mockReset();
        useEvtxLayoutStore.setState({ dockCollapsed: false });
        vi.useRealTimers();
      });
      const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
      const expectIdle = () => {
        for (const read of [table.edges, table.origins, query]) expect(read).not.toHaveBeenCalled();
      };
      render(<EventLogWorkspace />);
      await settle();
      await settle();
      expect(correlation().analysis).toMatchObject({ sessionId: status.sessionId, revision: 1 });
      expectIdle();
      act(() => {
        useEvtxLayoutStore.getState().setPanel("dock", true);
        useEvtxLayoutStore.getState().setDockCollapsed(true);
      });
      await act(async () => { await import("./EvtxCorrelationDock"); });
      await settle();
      expectIdle();
      if (recovered) {
        act(() => useEvtxLayoutStore.getState().setActiveView("grouped"));
        await settle();
        // Grouped builds its own membership index before the dock requests linked items.
        expect(query).not.toHaveBeenCalled();
        table.edges.mockClear();
        table.origins.mockClear();
      }
      fireEvent.click(screen.getByRole("button", { name: "Expand correlation" }));
      await settle();
      await settle();
      if (recovered) {
        expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "grouped", panels: { insights: false } });
        expect(query).toHaveBeenCalledWith(status.sessionId, center - 75_000, center + 75_000, expect.any(Number));
        const dock = screen.getByRole("region", { name: "Correlation dock" });
        expect(within(dock).getByRole("button", { name: /message 1, Selected$/ })).toBeVisible();
        expect.soft(dock).toHaveTextContent("Links and strengths are computed over the 2 events visible.");
      } else {
        expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
        expect(screen.getByRole("tab", { name: /^Insights/, selected: true })).toBeVisible();
      }
      expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
      expect(query).toHaveBeenCalledTimes(1);
      expect(table.edges).toHaveBeenCalledTimes(1);
      expect(table.origins).toHaveBeenCalledExactlyOnceWith(status.sessionId, 1, [rid(1), rid(2)], 0, 0);
      expect(screen.getByRole("button", { name: "Open in Correlation view" })).toBeEnabled();
      expect(build).toHaveBeenCalledTimes(1);
    });

    it.each(["global", "truncated", "local"] as const)(
      "checks %s coverage before showing Insights counts with Table Links hidden", async (mode) => {
        vi.useFakeTimers();
        onTestFinished(() => { vi.useRealTimers(); });
        const records = [1, 2, 3].map(recordFor);
        loadFiles(records);
        const columns = defaultColumnConfig();
        useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter(id => id !== "links") } });
        const result = sessionResult("00000000-0000-4000-8000-000000000839", 1);
        const edgesPreview = fixtureEdges("exactPair");
        const gap = mode === "global" ? { source: "correlation", reason: "edge budget" }
          : { source: rid(3), reason: "exact UserId identity group exceeds the 256-member correlation limit" };
        const totalCoverageGaps = mode === "truncated" ? 2 : 1;
        const status = { ...result.status, totalItems: 3, eventItems: 3, totalEdges: edgesPreview.length, totalCoverageGaps };
        vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
          ...result, status, initialPage: {
            ...status, offset: 0, nextOffset: null, serializedBytes: 4_096, edgesPreview, unplacedPreview: [],
            items: records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch)),
            coverageGapsPreview: [gap], coverageGapSources: { sources: [{ source: gap.source }], totalSources: totalCoverageGaps },
          },
        });
        const reads = [table.edges, table.origins, table.sources, table.timeline];
        for (const query of reads) query.mockClear();
        render(<EventLogWorkspace />);
        await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
        const diagnosis = screen.getByRole("region", { name: "Operational diagnosis" });
        // Let the deferred edge model publish before checking absence. No item consumer is active.
        await act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
        expect(correlation().analysis).toMatchObject({ sessionId: status.sessionId, revision: 1 });
        expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
        expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
        for (const query of reads) expect(query).not.toHaveBeenCalled();
        const open = { name: "Open correlation view" };
        if (mode === "local") {
          expect(diagnosis).toHaveTextContent("1 exact · 0 candidate · 0 ambiguous");
          expect(within(diagnosis).getByRole("button", open)).toBeVisible();
        } else {
          expect.soft(diagnosis).not.toHaveTextContent("1 exact · 0 candidate · 0 ambiguous");
          expect(within(diagnosis).queryByRole("button", open)).toBeNull();
        }
      },
    );

    it.each(["current", "wrong revision"] as const)(
      "shows the verified unplaced total in Insights with an empty preview and Table Links hidden (%s)", async (mode) => {
        vi.useFakeTimers();
        onTestFinished(() => { vi.useRealTimers(); });
        const records = [recordFor(1), recordFor(2)];
        const entries = Array.from({ length: 101 }, (_, i) => logEntry(i + 1, "C:\\Logs\\Intune\\a.log"));
        loadFiles(records);
        useLogStore.setState({ entries });
        const columns = defaultColumnConfig();
        useEvtxStore.setState({ columnConfig: { ...columns, order: columns.order.filter((id) => id !== "links") } });
        const result = sessionResult("00000000-0000-4000-8000-000000000840", 1);
        const status = { ...result.status, totalItems: 2, eventItems: 2,
          totalEdges: fixtureEdges("exactPair").length, totalUnplaced: entries.length };
        vi.mocked(buildEventLogAnalysisSession).mockClear().mockResolvedValueOnce({
          ...result, status, initialPage: {
            ...status, revision: mode === "current" ? status.revision : 2,
            offset: 0, nextOffset: null, serializedBytes: 4_096,
            items: records.map(({ eventRecordId, timestampEpoch }) => eventItem(eventRecordId, timestampEpoch)),
            unplacedPreview: [], edgesPreview: [], coverageGapsPreview: [], coverageGapSources: { sources: [], totalSources: 0 },
          },
        });
        table.edges.mockClear();
        render(<EventLogWorkspace />);
        await act(async () => { await vi.advanceTimersByTimeAsync(150); });
        await act(async () => { await vi.advanceTimersByTimeAsync(1_500); });
        expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
        expect(screen.queryByRole("columnheader", { name: "Links" })).toBeNull();
        expect(buildEventLogAnalysisSession).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ entries }));
        expect(table.edges).not.toHaveBeenCalled();
        const diagnosis = screen.getByRole("region", { name: "Operational diagnosis" });
        const review = "Review unplaced lines";
        if (mode === "wrong revision") {
          expect(diagnosis).not.toHaveTextContent("101 timeline items");
          expect(within(diagnosis).queryByText(review)).toBeNull();
          return;
        }
        const card = within(diagnosis).getByRole("region", { name: "Correlations" });
        expect(card).toHaveTextContent("101 timeline items could not be placed");
        expect(card).not.toHaveTextContent("101 log lines");
        expect(within(card).getByRole("button", { name: review })).toBeVisible();
      },
    );

    it("shows only the open log entries submitted for diagnosis in the Insights scope", async () => {
      const scoped = [
        logEntry(1, "C:\\Logs\\Intune\\a.log"),
        logEntry(2, "C:\\Logs\\Intune\\a.log"),
        logEntry(3, "C:\\Logs\\Intune\\b.log"),
      ];
      useLogStore.setState({
        entries: [...scoped, logEntry(4, "C:\\Logs\\Other\\c.log")],
        sourceOpenMode: "single-file",
        activeSource: { kind: "folder", path: "C:\\Logs\\Intune" },
      });
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce(
        sessionResult("session-7", 3) as never,
      );
      render(<EventLogWorkspace />);
      const diagnosis = await screen.findByLabelText("Operational diagnosis");

      expect(buildEventLogAnalysisSession).toHaveBeenLastCalledWith(
        expect.objectContaining({ entries: scoped }),
      );
      expect(visibleSummary()?.textLogs).toBe(2);
      expect(diagnosis).toBeVisible();
      expect(diagnosis).toHaveTextContent("Scoped to 4 visible events, 3 open log entries");
    });

    it("names the analysis session on screen once it is ready, under the current generation", async () => {
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce(
        sessionResult("session-7", 3) as never,
      );
      render(<EventLogWorkspace />);

      await waitFor(() => expect(correlation().analysis).not.toBeNull());
      expect(correlation().analysis).toEqual({
        generation: useEvtxStore.getState().loadGeneration,
        sessionId: "session-7",
        revision: 3,
      });
    });

    it("names the session under the generation its input was snapshotted at, not the one current when the build resolves", async () => {
      let resolveBuild: (value: never) => void = () => undefined;
      vi.mocked(buildEventLogAnalysisSession).mockImplementationOnce(
        () => new Promise((resolve) => (resolveBuild = resolve as typeof resolveBuild)),
      );
      render(<EventLogWorkspace />);
      const snapshotGeneration = useEvtxStore.getState().loadGeneration;
      await waitFor(() => expect(buildEventLogAnalysisSession).toHaveBeenCalled());

      // An open that fails early bumps the generation while the build is still running.
      act(() => {
        useEvtxStore.getState().beginSourceOpen().finish();
      });
      expect(useEvtxStore.getState().loadGeneration).toBe(snapshotGeneration + 1);
      await act(async () => resolveBuild(sessionResult("session-7", 3) as never));

      expect(correlation().analysis).toEqual({
        generation: snapshotGeneration,
        sessionId: "session-7",
        revision: 3,
      });
    });

    it("keeps the chain counts on the bar when a load is superseded without rebuilding anything", async () => {
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce(
        sessionResult("session-7", 3) as never,
      );
      act(() => useEvtxLayoutStore.getState().setActiveView("correlation"));
      render(
        <>
          <EventLogWorkspace />
          <StatusBar />
        </>,
      );
      const analysis = await waitForAnalysis();
      act(() => correlation().publish(summarizeEvtxCorrelationStatus(complete, 4, analysis)));
      const left = () => screen.getByTestId("status-bar-left");
      expect(left()).toHaveTextContent(
        "Correlation · 3 chains · 2 exact, 1 candidate, 0 ambiguous · 4 not placed",
      );

      // openEventLogSources bumps the generation before it expands the source. A folder with no
      // .evtx files then throws, and the records, the session and its counts stay as they were.
      act(() => {
        useEvtxStore.getState().beginSourceOpen().finish();
      });

      expect(correlation().analysis).not.toBeNull();
      expect(correlation().status).not.toBeNull();
      expect(left()).toHaveTextContent(
        "Correlation · 3 chains · 2 exact, 1 candidate, 0 ambiguous · 4 not placed",
      );
    });

    it("unnames the session at the start of a rebuild, so counts for it are dropped", async () => {
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce(
        sessionResult("session-7", 3) as never,
      );
      render(<EventLogWorkspace />);
      const analysis = await waitForAnalysis();
      const status = summarizeEvtxCorrelationStatus(complete, 0, analysis);
      act(() => correlation().publish(status));
      expect(correlation().status).not.toBeNull();

      // A tail append changes the analysis input, which rebuilds the session.
      act(() =>
        useEvtxStore.setState((state) => ({ records: [...state.records, record("Warning")] })),
      );

      expect(correlation().analysis).toBeNull();
      expect(correlation().status).toBeNull();
      // Work for the old session that finishes late is refused.
      act(() => correlation().publish(status));
      expect(correlation().status).toBeNull();
    });

    it("clears the summaries and the session on unmount", async () => {
      vi.mocked(buildEventLogAnalysisSession).mockResolvedValueOnce(
        sessionResult("session-7", 3) as never,
      );
      const { unmount } = render(<EventLogWorkspace />);
      const analysis = await waitForAnalysis();
      act(() => correlation().publish(summarizeEvtxCorrelationStatus(complete, 0, analysis)));
      expect(visibleSummary()).not.toBeNull();

      unmount();

      expect(visibleSummary()).toBeNull();
      expect(correlation().analysis).toBeNull();
      expect(correlation().status).toBeNull();
    });
  });

  describe("beside the real grid and status bar", () => {
    /**
     * The grid's own row count: its aria-label. A grouped grid is a "treegrid", and a grid with no
     * rows renders the empty-state message in place of the grid.
     */
    const gridCount = () => {
      const grid = screen.queryByLabelText(/^Event log timeline - \d+ records$/);
      if (grid === null) {
        expect(screen.getByText("No records match the current filters.")).toBeInTheDocument();
        return 0;
      }
      return Number(/(\d+) records$/.exec(grid.getAttribute("aria-label") ?? "")?.[1]);
    };
    const barCount = () => {
      const match = /· (\d+) events?\b/.exec(screen.getByTestId("status-bar-left").textContent ?? "");
      return Number(match?.[1]);
    };
    const bar = () => screen.getByTestId("status-bar-left");

    beforeEach(() => {
      useEvtxStore.setState({
        // Four events inside 24 hours, two outside it.
        records: [
          record("Error", { ageMs: 2 * HOUR_MS }),
          record("Warning", { ageMs: 3 * HOUR_MS }),
          record("Information", { ageMs: 5 * HOUR_MS }),
          record("Critical", { ageMs: 10 * HOUR_MS }),
          record("Error", { ageMs: 30 * HOUR_MS }),
          record("Warning", { ageMs: 48 * HOUR_MS }),
        ],
        timeWindow: "24h",
        groupBy: ["level"],
      });
    });

    it("shows the same count as the grid through grouping, a collapsed group, a 24 h window and a tail append", () => {
      render(
        <>
          <EventLogWorkspace />
          <StatusBar />
        </>,
      );

      // Grouped by level, 24 h window: the two older events are outside it.
      expect(gridCount()).toBe(4);
      expect(barCount()).toBe(4);
      expect(bar()).toHaveTextContent("4 events · 2 errors · 1 warning");

      // Collapsing a group hides its rows, not its records: neither number moves.
      act(() => useEvtxStore.getState().toggleGroup("/level=Error"));
      expect(useEvtxStore.getState().collapsedGroups.has("/level=Error")).toBe(true);
      expect(gridCount()).toBe(4);
      expect(barCount()).toBe(4);

      // A tail append inside the window moves both ...
      act(() =>
        useEvtxStore.setState((state) => ({
          records: [...state.records, record("Warning", { ageMs: 1000 })],
        })),
      );
      expect(gridCount()).toBe(5);
      expect(barCount()).toBe(5);
      expect(bar()).toHaveTextContent("5 events · 2 errors · 2 warnings");

      // ... and one outside it moves neither.
      act(() =>
        useEvtxStore.setState((state) => ({
          records: [...state.records, record("Error", { ageMs: 60 * HOUR_MS })],
        })),
      );
      expect(gridCount()).toBe(5);
      expect(barCount()).toBe(5);
      // The bar still says how many are loaded behind the window.
      expect(bar().getAttribute("title")).toMatch(/\(8 loaded\)$/);

      // Widening the window brings the old events into both.
      act(() => useEvtxStore.setState({ timeWindow: "all" }));
      expect(gridCount()).toBe(8);
      expect(barCount()).toBe(8);
    });

    it("keeps matching the grid under a level filter and a search", () => {
      render(
        <>
          <EventLogWorkspace />
          <StatusBar />
        </>,
      );

      act(() => useEvtxStore.setState({ filterLevels: new Set<EvtxLevel>(["Error", "Critical"]) }));
      expect(gridCount()).toBe(2);
      expect(barCount()).toBe(2);
      expect(bar()).toHaveTextContent("2 events · 2 errors · 0 warnings");

      act(() => useEvtxStore.setState({ filterSearch: "no such message" }));
      expect(gridCount()).toBe(0);
      expect(barCount()).toBe(0);
    });
  });
});
