import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());

vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import {
  EvtxInsightsRail,
  quickFilterAfterEventIdClick,
  soleQuickFilterEventId,
} from "./EvtxInsightsRail";
import { allGroupKeys, DEFAULT_QUICK_FILTER, selectVisibleRecords, type EvtxQuickFilter } from "./evtx-filter";
import { EvtxTimeline } from "./EvtxTimeline";
import railSource from "./EvtxInsightsRail.tsx?raw";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import { classifyCoverageGaps } from "./evtx-correlation-gaps";
import { T0, eventItem, fixtureEdges, idsOf, makeData, numberOf, type DataOptions } from "./evtx-correlation-test-fixtures";
import { evtxRailPanelId, evtxRailTabId, sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { EvtxCorrelationProvider, UNAVAILABLE_CORRELATION, type EvtxCorrelationData } from "./useEvtxCorrelation";
import { evtxMarkerFileKey } from "./evtx-marker-adapter";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { useMarkerStore } from "../../stores/marker-store";
import type { DiagnosisSummary, EvtxRecord } from "./types";

const RECORD: EvtxRecord = {
  id: 1,
  eventRecordId: 101,
  timestamp: "2026-08-18T12:00:00Z",
  timestampEpoch: Date.parse("2026-08-18T12:00:00Z"),
  provider: "Example Provider",
  channel: "Application",
  eventId: 1000,
  level: "Error",
  computer: "TEST-PC",
  message: "Example event message",
  eventData: [],
  rawXml: "<Event />",
  sourceLabel: "sample.evtx",
};

const SUMMARY: DiagnosisSummary = {
  findings: [
    {
      findingId: "f-1",
      class: "confirmedFailure",
      severity: "error",
      confidence: "high",
      title: "Enrollment failed",
      summary: "The provider reported a failure.",
      evidence: [],
      evidenceOmitted: 0,
      coverageGaps: [],
      recommendedChecks: [],
    },
  ],
  evidence: [],
  coverageGaps: [],
  correlations: [],
  events: [],
  overview: {
    outcome: "confirmedFailure",
    headline: "Evidence contains confirmed operational failure(s).",
    findingCount: 1,
    actionableFindingCount: 1,
    coverageGapCount: 0,
    evidenceCount: 0,
    correlationCount: 0,
    errorTokenEventCount: 0,
  },
};

const tab = (name: string) => screen.getByRole("tab", { name });

describe("EvtxInsightsRail", () => {
  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
    useEvtxStore.setState({ records: [RECORD] });
    useMarkerStore.setState({
      markersByFile: new Map(),
      loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]),
    });
  });

  afterEach(cleanup);

  it("renders the Insights, Chains and Details tabs, in that order, Insights first and selected", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    const list = screen.getByRole("tablist", { name: "Rail tabs" });
    const tabs = within(list).getAllByRole("tab");
    // Unselected tabs carry a second, hidden copy of their label (Fluent reserves the space of the
    // selected weight), so the tabs are told apart by their accessible names, in document order.
    expect(tabs).toEqual([tab("Insights 1"), tab("Chains"), tab("Details")]);
    expect(tab("Insights 1")).toHaveAttribute("aria-selected", "true");
    expect(tab("Chains")).toHaveAttribute("aria-selected", "false");
    expect(tab("Details")).toHaveAttribute("aria-selected", "false");
  });

  it("selects the archive row cited by a finding even when its display path was redacted", () => {
    const archive: EvtxRecord = {
      ...RECORD, id: 42, originKind: "log", sourceLabel: "C:\\Logs\\report.zip::logs/Client.log",
      eventRecordId: 7,
    };
    const evidence = {
      kind: "textLog" as const,
      value: { source: "[projected]", filePath: "[projected]", entryId: 7, lineNumber: 7, archiveRecordId: 42 },
    };
    const summary = { ...SUMMARY, findings: [{ ...SUMMARY.findings[0]!, evidence: [evidence] }] };
    useEvtxLayoutStore.setState({ activeView: "correlation" });
    useEvtxStore.setState({ records: [{ ...archive, message: "Replacement archive contents" }] });
    render(<EvtxInsightsRail summary={summary} records={[archive]} archiveEvidenceRecords={new Map([[42, archive]])} />);

    const action = screen.getByRole("button", { name: /Show in table/ });
    expect(action).toHaveAccessibleDescription("no loaded record matches, so activating it selects nothing");
    fireEvent.click(action);
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();

    act(() => useEvtxStore.setState({ records: [archive, { ...archive, id: 43 }] }));
    expect(action).toHaveAccessibleDescription("more than one loaded record matches, so activating it selects nothing");
    fireEvent.click(action);
    expect(useEvtxStore.getState().selectedRecordId).toBeNull();

    act(() => {
      archive.id = 44;
      const peer = { ...archive, id: 45, sourceLabel: "C:\\Logs\\other.zip::logs/Client.log" };
      useEvtxStore.setState({
        records: [peer, archive], selectedChannels: new Set([archive.channel]), timeWindow: "all",
        groupBy: ["provider"], collapsedGroups: allGroupKeys([peer, archive], ["provider"]),
      });
    });
    render(<EvtxTimeline nowEpoch={T0} />);
    expect(screen.queryByText(/archiveRecordId/)).toBeNull();
    fireEvent.click(action);
    expect(useEvtxStore.getState().selectedRecordId).toBe(44);
    expect(useEvtxLayoutStore.getState().activeView).toBe("table");
    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
  });

  it("counts actionable findings from the authoritative total on the Insights tab", () => {
    render(
      <EvtxInsightsRail
        summary={{ ...SUMMARY, overview: { ...SUMMARY.overview, actionableFindingCount: 712 } }}
        records={[RECORD]}
      />,
    );
    expect(tab("Insights 712")).toBeInTheDocument();
  });

  it("shows no count while the diagnosis is pending", () => {
    render(<EvtxInsightsRail summary={null} records={[]} />);
    expect(tab("Insights")).toBeInTheDocument();
  });

  it("renders the diagnosis under Insights and the record under Details", () => {
    useEvtxStore.setState({ selectedRecordId: RECORD.id });
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
    expect(screen.queryByRole("region", { name: "Event log details" })).toBeNull();

    fireEvent.click(tab("Event 1000"));

    expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    expect(screen.getByRole("region", { name: "Event log details" })).toBeInTheDocument();
    // Insights stays mounted but hidden, so its state survives.
    expect(screen.getByLabelText("Operational diagnosis", { selector: "section" })).not.toBeVisible();
    const panel = document.getElementById(evtxRailPanelId("details")) as HTMLElement;
    expect(panel).toHaveAttribute("aria-labelledby", tab("Event 1000").id);
    expect(tab("Event 1000")).toHaveAttribute("aria-controls", panel.id);
  });

  it('labels the Details tab "Event {id}" while a Windows event is selected', () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    expect(tab("Details")).toBeInTheDocument();

    act(() => useEvtxStore.setState({ selectedRecordId: RECORD.id }));

    expect(tab("Event 1000")).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Details" })).toBeNull();

    act(() => useEvtxStore.setState({ selectedRecordId: null }));
    expect(tab("Details")).toBeInTheDocument();
  });

  it("follows a record selection made elsewhere: the Details tab opens", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    act(() => selectRecordAndShowDetails(RECORD.id));

    expect(tab("Event 1000")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("Example event message")).toBeInTheDocument();
  });

  it("closing the details returns to Insights and clears the selection", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    act(() => selectRecordAndShowDetails(RECORD.id));

    fireEvent.click(screen.getByRole("button", { name: "Close details" }));

    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(tab("Insights 1")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
  });

  it("moves focus to the Insights tab when Close removes the focused button", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    act(() => selectRecordAndShowDetails(RECORD.id));
    const close = screen.getByRole("button", { name: "Close details" });
    close.focus();

    fireEvent.click(close);

    expect(tab("Insights 1")).toHaveFocus();
  });

  it("opens on the Chains tab when that is the persisted tab, and not on Insights", async () => {
    useEvtxLayoutStore.setState({ railTab: "chains" });
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    expect(tab("Chains")).toHaveAttribute("aria-selected", "true");
    expect(tab("Insights 1")).toHaveAttribute("aria-selected", "false");
    expect(await screen.findByTestId("rail-chains")).toBeInTheDocument();
    // The Insights panel stays mounted, hidden, as it does behind Details.
    expect(document.getElementById(evtxRailPanelId("insights"))!.style.display).toBe("none");
  });

  it("shows the empty details prompt when Details is opened with no selection", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
    fireEvent.click(tab("Details"));
    expect(screen.getByText("Select a record to view details.")).toBeInTheDocument();
  });

  describe("archived text rows", () => {
    const text: EvtxRecord = {
      ...RECORD,
      id: 2,
      originKind: "log",
      sourceLabel: "ime.log",
      channel: "ime.log",
      level: "Information",
    };
    const mixed = [RECORD, text];

    it("shows only the Windows event when Top event IDs selects zero", () => {
      const event = { ...RECORD, eventId: 0 };
      const log = { ...text, eventId: 0 };
      const records = [event, log];
      useEvtxStore.setState({
        sourceMode: "files",
        records,
        selectedChannels: new Set(records.map((row) => row.channel)),
        timeWindow: "all",
      });
      render(<EvtxInsightsRail summary={SUMMARY} records={records} />);
      const button = screen.getByRole("button", { name: "Event ID 0, 1 event" });
      const visible = () => {
        const state = useEvtxStore.getState();
        return selectVisibleRecords({ ...state, scopeRecords: state.recordScope?.records ?? null });
      };
      expect(visible()).toEqual(records);
      fireEvent.click(button);
      expect(useEvtxStore.getState().quickFilter).toMatchObject({ mode: "eventIds", query: "0", action: "show" });
      expect(visible()).toEqual([event]);
      fireEvent.click(button);
      expect(visible()).toEqual(records);
    });

    it.each([
      ["log", "Jul 29 09:15:32", "Log entry", "Jul 29 09:15:32"],
      ["log", "", "Log entry", "Time unavailable"],
      ["event", "raw-timestamp-only", "Event 0", "Time unavailable"],
    ] as const)("labels a selected %s row with source stamp '%s'", (originKind, timestamp, label, time) => {
      const row: EvtxRecord = {
        ...(originKind === "log" ? text : RECORD),
        originKind,
        eventId: 0,
        timestamp,
        timestampEpoch: null,
      };
      useEvtxStore.setState({ sourceMode: "files", records: [row], selectedRecordId: row.id, timeZoneMode: "utc" });
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={[row]} />);
      const details = within(screen.getByRole("region", { name: "Event log details" }));
      expect.soft(screen.queryByRole("tab", { name: label })).toHaveAttribute("aria-selected", "true");
      expect.soft(details.queryByText(label)).toBeVisible();
      expect.soft(details.queryByText(time)).toBeVisible();
      if (originKind === "log") expect(details.queryByText("Event 0")).toBeNull();
    });

    it("counts text separately and keeps only events in the level mix and top IDs", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed });
      render(<EvtxInsightsRail summary={SUMMARY} records={mixed} scope={{ visibleCount: 1, loadedCount: 1, textLogCount: 0, visibleTextCount: 1 }} />);

      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).toHaveTextContent("Scoped to 1 visible event");
      expect.soft(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
      const mix = screen.getByRole("region", { name: "Level mix" });
      expect.soft(within(mix).getByRole("img")).toHaveAccessibleName("Error 1");
      const ids = screen.getByRole("region", { name: "Top event IDs" });
      const row = within(ids).getByRole("listitem");
      expect(row).toHaveAttribute("data-event-id", "1000");
      expect(within(row).getByRole("button", { name: "Event ID 1000, 1 event" })).toBeVisible();
    });

    it("keeps the diagnosis scope for events, archived text and open logs until a rebuild completes", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed });
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={mixed} scope={{ visibleCount: 1, loadedCount: 1, textLogCount: 2, visibleTextCount: 1 }} />,
      );
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      const scope = "Scoped to 1 visible event, 1 visible text row, 2 open log entries";
      expect.soft(diagnosis).toHaveTextContent(scope);

      act(() => useEvtxStore.setState({ sourceMode: null, records: [] }));
      rerender(<EvtxInsightsRail summary={null} records={[]} pending />);
      expect.soft(diagnosis).toHaveTextContent(scope);
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={[]} scope={{ visibleCount: null, loadedCount: 0, textLogCount: 1 }} />);
      expect.soft(diagnosis).toHaveTextContent("Scoped to 1 open log entry");
      expect(diagnosis).not.toHaveTextContent(/visible events?|visible text rows?/);
    });

    it("distinguishes unavailable event counts from a filter hiding every loaded event", () => {
      useEvtxStore.setState({ sourceMode: "files", records: [text] });
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[text]} scope={{ visibleCount: null, loadedCount: 0, textLogCount: 0, visibleTextCount: 1 }} />);
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
      expect.soft(diagnosis).not.toHaveTextContent(/\d+ visible events?/);
      expect.soft(screen.queryByRole("region", { name: "Level mix" })).toBeNull();
      expect.soft(screen.queryByRole("region", { name: "Top event IDs" })).toBeNull();

      act(() => useEvtxStore.setState({ records: mixed }));
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={[text]} scope={{ visibleCount: 0, loadedCount: 1, textLogCount: 0, visibleTextCount: 1 }} />);
      expect(diagnosis).toHaveTextContent("Scoped to 0 visible events");
      expect(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
    });

    it("excludes a matching text row from Same ID and omits the card for text selections", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed, selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={mixed} />);

      expect.soft(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent(/1 occurrence\b/);
      act(() => useEvtxStore.setState({ selectedRecordId: text.id }));
      expect(screen.getByRole("region", { name: "Event log details" })).toBeVisible();
      expect(screen.queryByRole("group", { name: "Same ID" })).toBeNull();
    });
  });

  describe("restart, rebuilds and cost", () => {
    const withGap: DiagnosisSummary = {
      ...SUMMARY,
      coverageGaps: [
        { id: "g", source: "x.log", state: "absent", detail: "Not captured.", evidence: [] },
      ],
      overview: { ...SUMMARY.overview, coverageGapCount: 1 },
    };

    it("keeps the diagnosis scope unknown after a failed read and shows zero after filtering", () => {
      const coverageOnly: DiagnosisSummary = {
        ...withGap,
        findings: [],
        overview: {
          ...withGap.overview,
          outcome: "insufficientEvidence",
          headline: "The log was not captured.",
          findingCount: 0,
          actionableFindingCount: 0,
        },
      };
      useEvtxStore.setState({ sourceMode: "files", records: [] });
      const { rerender } = render(<EvtxInsightsRail summary={coverageOnly} records={[]} scope={{ visibleCount: null, loadedCount: 0, textLogCount: 0 }} />);
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).not.toHaveTextContent("Scoped to 0 visible events");
      expect.soft(diagnosis).toHaveTextContent(/event count unknown/i);

      act(() => useEvtxStore.setState({ records: [RECORD] }));
      rerender(<EvtxInsightsRail summary={{ ...coverageOnly }} records={[]} scope={{ visibleCount: 0, loadedCount: 1, textLogCount: 0 }} />);
      expect(diagnosis).toHaveTextContent("Scoped to 0 visible events");
    });

    it("opens on Insights after a restart that left the tab on Details with nothing selected", () => {
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
      expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
    });

    it("keeps Details when it was left on a record that is still selected", () => {
      useEvtxStore.setState({ selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    });

    const firstBatch = [{ ...RECORD, id: 2, eventRecordId: 102, eventId: 1001 }];

    function mountLoadingRail() {
      useEvtxStore.setState({ sourceMode: "live", isLoading: true, records: firstBatch, selectedRecordId: null });
      return render(<EvtxInsightsRail summary={null} records={firstBatch} pending />);
    }

    it("keeps Details when Application arrives before the selected System event on refresh", () => {
      const selected = { ...RECORD, channel: "System" };
      useEvtxStore.setState({ sourceMode: "live", records: [selected], selectedRecordId: selected.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      const initial = render(<EvtxInsightsRail summary={SUMMARY} records={[selected]} />);
      expect(tab("Event 1000")).toHaveAttribute("aria-selected", "true");
      initial.unmount();
      const { rerender } = mountLoadingRail();
      expect.soft(tab("Details")).toHaveAttribute("aria-selected", "true");
      const records = [...firstBatch, { ...selected, id: 3 }];
      act(() => useEvtxStore.setState({ records, selectedRecordId: 3, isLoading: false }));
      rerender(<EvtxInsightsRail summary={SUMMARY} records={records} />);
      expect(tab("Event 1000")).toHaveAttribute("aria-selected", "true");
      expect(screen.getByRole("region", { name: "Event log details" })).toBeVisible();
    });

    it("normalizes saved Details only when loading finishes without a selection", () => {
      useEvtxLayoutStore.setState({ railTab: "details" });
      mountLoadingRail();
      expect(tab("Details")).toHaveAttribute("aria-selected", "true");
      act(() => useEvtxStore.setState({ isLoading: false }));
      expect(tab("Insights")).toHaveAttribute("aria-selected", "true");
      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    });

    it("respects an explicit return to empty Details during loading", () => {
      useEvtxLayoutStore.setState({ railTab: "details" });
      mountLoadingRail();
      fireEvent.click(tab("Insights"));
      fireEvent.click(tab("Details"));
      act(() => useEvtxStore.setState({ isLoading: false }));
      expect(tab("Details")).toHaveAttribute("aria-selected", "true");
      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    });

    it("restores the Insights scroll offset after the rail is hidden and shown again", () => {
      render(<EvtxInsightsRail summary={withGap} records={[RECORD]} />);
      const panel = document.getElementById(evtxRailPanelId("insights")) as HTMLElement;
      panel.scrollTop = 180;
      fireEvent.scroll(panel);

      act(() => useEvtxLayoutStore.getState().setPanel("insights", false));
      // A browser drops the offset of a hidden element; jsdom does not, so do it here.
      panel.scrollTop = 0;
      act(() => useEvtxLayoutStore.getState().setPanel("insights", true));

      expect(panel.scrollTop).toBe(180);
    });

    it("states the scope the shown build was made from while a rebuild is pending", () => {
      const one = { visibleCount: 1, loadedCount: 1, textLogCount: 0 };
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} scope={one} />);
      const three = [RECORD, { ...RECORD, id: 2 }, { ...RECORD, id: 3 }];
      // The newer session's scope arrives while its summary is still being built: the shown build
      // keeps the scope it was made with.
      rerender(
        <EvtxInsightsRail
          summary={null}
          records={three}
          scope={{ visibleCount: 3, loadedCount: 3, textLogCount: 0 }}
          pending
        />,
      );

      const section = screen.getByLabelText("Operational diagnosis");
      expect(section).toHaveTextContent("Scoped to 1 visible event");
      expect(section).not.toHaveTextContent("Scoped to 3");

      rerender(
        <EvtxInsightsRail
          summary={{ ...SUMMARY }}
          records={three}
          scope={{ visibleCount: 3, loadedCount: 3, textLogCount: 0 }}
        />,
      );
      expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent(
        "Scoped to 3 visible events",
      );
    });

    it("keeps partial refresh counts out of the previous diagnosis", () => {
      vi.useFakeTimers();
      try {
        useEvtxStore.setState({ sourceMode: "live" });
        const { rerender } = render(
          <EvtxInsightsRail summary={SUMMARY} records={[RECORD]}
            scope={{ visibleCount: 1, loadedCount: 1, textLogCount: 0 }} />,
        );
        const partial = [...firstBatch, { ...RECORD, id: 3, eventRecordId: 103, eventId: 1001 }];
        act(() => useEvtxStore.setState({ isLoading: true, records: partial }));
        for (const records of [partial, []]) {
          rerender(<EvtxInsightsRail summary={null} records={records} pending />);
          act(() => void vi.advanceTimersByTime(75));
          expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent("Scoped to 1 visible event");
          expect.soft(screen.getByRole("region", { name: "Level mix" })).toHaveTextContent("Error 1");
          expect.soft(screen.getByRole("region", { name: "Top event IDs" })).not.toHaveTextContent("1001");
        }
        const complete = [...partial, RECORD];
        act(() => useEvtxStore.setState({ isLoading: false, records: complete }));
        rerender(
          <EvtxInsightsRail summary={{ ...SUMMARY }} records={complete}
            scope={{ visibleCount: 3, loadedCount: 3, textLogCount: 0 }} />,
        );
        act(() => void vi.advanceTimersByTime(75));
        expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent("Scoped to 3 visible events");
        expect(screen.getByRole("region", { name: "Level mix" })).toHaveTextContent("Error 3");
        expect(screen.getByRole("region", { name: "Top event IDs" })).toHaveTextContent("1001");
      } finally {
        vi.useRealTimers();
      }
    });

    it("suppresses the Details callout while a rebuild is pending", () => {
      const evidenceSummary: DiagnosisSummary = {
        ...SUMMARY,
        findings: [
          {
            ...SUMMARY.findings[0],
            evidence: [
              {
                kind: "event",
                value: {
                  source: RECORD.sourceLabel,
                  provider: RECORD.provider,
                  eventId: RECORD.eventId,
                  recordId: RECORD.eventRecordId,
                  inputRecordIndex: 0,
                  channel: RECORD.channel,
                  machine: "[host:0123456789abcdef]",
                },
              },
            ],
          },
        ],
      };
      useEvtxStore.setState({ selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      const { rerender } = render(<EvtxInsightsRail summary={evidenceSummary} records={[RECORD]} />);
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();

      rerender(<EvtxInsightsRail summary={null} records={[RECORD]} pending />);
      expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
    });

    it("keeps the open disclosures and the scroll position across a row click and back", () => {
      render(<EvtxInsightsRail summary={withGap} records={[RECORD]} />);
      fireEvent.click(screen.getByText(/Coverage gaps/, { selector: "summary" }));
      const panel = document.getElementById(evtxRailPanelId("insights")) as HTMLElement;
      panel.scrollTop = 240;
      fireEvent.scroll(panel);

      act(() => selectRecordAndShowDetails(RECORD.id));
      expect(panel).not.toBeVisible();
      act(() => useEvtxLayoutStore.getState().setRailTab("insights"));

      expect(
        (screen.getByText(/Coverage gaps/, { selector: "summary" }).closest("details") as HTMLDetailsElement).open,
      ).toBe(true);
      expect(panel.scrollTop).toBe(240);
    });

    it("keeps showing the previous diagnosis, marked as updating, while it rebuilds", () => {
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />,
      );
      rerender(<EvtxInsightsRail summary={null} records={[RECORD]} pending />);

      expect(screen.getByText("Enrollment failed")).toBeInTheDocument();
      expect(screen.getByRole("status")).toHaveTextContent("Updating diagnosis...");
      // The previous build's count is not shown as the new build's.
      expect(tab("Insights")).toBeInTheDocument();
      expect(screen.queryByRole("tab", { name: "Insights 1" })).toBeNull();
      expect(screen.getByRole("region", { name: "Level mix" })).toBeInTheDocument();
    });

    it("drops the previous diagnosis once the build fails, and says so", () => {
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
      rerender(
        <EvtxInsightsRail
          summary={null}
          records={[RECORD]}
          error="Operational diagnosis could not be built: boom"
        />,
      );

      expect(screen.queryByText("Enrollment failed")).toBeNull();
      expect(screen.getByRole("status")).toHaveTextContent(/^Diagnosis could not be built\.$/);
    });

    it("says there is nothing to diagnose when there is no input and no build running", () => {
      render(<EvtxInsightsRail summary={null} records={[]} />);
      expect(screen.getByRole("status")).toHaveTextContent(
        "There are no events or text logs to diagnose.",
      );
    });

    it("clears record cards immediately without flashing the old set on refill", () => {
      vi.useFakeTimers();
      try {
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
        const level = () => screen.queryByRole("region", { name: "Level mix" });
        const ids = () => screen.queryByRole("region", { name: "Top event IDs" });
        expect(level()).toHaveTextContent("Error 1");
        expect(ids()).toHaveTextContent("1000");

        rerender(<EvtxInsightsRail summary={null} records={[RECORD, { ...RECORD, id: 2 }]} pending />);
        act(() => void vi.advanceTimersByTime(20));
        rerender(<EvtxInsightsRail summary={null} records={[]} />);
        expect.soft(level()).toBeNull();
        expect.soft(ids()).toBeNull();

        const replacement: EvtxRecord = { ...RECORD, id: 3, level: "Warning", eventId: 42 };
        rerender(<EvtxInsightsRail summary={null} records={[replacement]} pending />);
        expect(level()?.textContent ?? "").not.toContain("Error");
        expect(ids()?.textContent ?? "").not.toContain("1000");
        act(() => void vi.advanceTimersByTime(75));
        expect(level()).toHaveTextContent("Warning 1");
        expect(ids()).toHaveTextContent("42");
        expect(ids()).not.toHaveTextContent("1000");
      } finally {
        vi.useRealTimers();
      }
    });

    it.each([
      ["Previous event", 0],
      ["Next event", 4],
    ] as const)("uses the current visible rows for %s before the cards update", (name, expectedId) => {
      vi.useFakeTimers();
      try {
        const start = RECORD.timestampEpoch;
        if (start === null) throw new Error("Expected a timestamp for the navigation fixture");
        const records = Array.from({ length: 5 }, (_, id) => ({
          ...RECORD,
          id,
          eventRecordId: RECORD.eventRecordId + id,
          timestampEpoch: start + id * 1000,
        }));
        useEvtxStore.setState({ records, selectedRecordId: 2, timeWindow: "all" });
        useEvtxLayoutStore.setState({ railTab: "details" });
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={records} />);

        const visible = [records[0], records[2], records[4]];
        rerender(<EvtxInsightsRail summary={null} records={visible} pending />);
        fireEvent.click(screen.getByRole("button", { name }));
        expect(useEvtxStore.getState().selectedRecordId).toBe(expectedId);
      } finally {
        vi.useRealTimers();
      }
    });

    it("debounces the record-derived cards by 75 ms", () => {
      vi.useFakeTimers();
      try {
        const { rerender } = render(<EvtxInsightsRail summary={null} records={[RECORD]} pending />);
        const level = () => screen.getByRole("region", { name: "Level mix" });
        expect(level()).toHaveTextContent("Error 1");

        rerender(
          <EvtxInsightsRail
            summary={null}
            pending
            records={[RECORD, { ...RECORD, id: 2, level: "Warning" }]}
          />,
        );
        expect(level()).not.toHaveTextContent("Warning");
        act(() => void vi.advanceTimersByTime(74));
        expect(level()).not.toHaveTextContent("Warning");
        act(() => void vi.advanceTimersByTime(2));
        expect(level()).toHaveTextContent("Warning 1");
      } finally {
        vi.useRealTimers();
      }
    });

    it("keeps publishing while records change continuously, so a tail cannot starve the cards", () => {
      vi.useFakeTimers();
      try {
        const make = (count: number) =>
          Array.from({ length: count }, (_, index) => ({ ...RECORD, id: index + 1 }));
        const { rerender } = render(<EvtxInsightsRail summary={null} records={make(1)} pending />);
        const level = () => screen.getByRole("region", { name: "Level mix" });
        expect(level()).toHaveTextContent("Error 1");

        // A new batch every 20 ms for 300 ms: a trailing debounce would never publish.
        for (let step = 1; step <= 15; step += 1) {
          act(() => {
            rerender(<EvtxInsightsRail summary={null} records={make(1 + step)} pending />);
            vi.advanceTimersByTime(20);
          });
        }
        // Several publishes happened during the burst: the cards show a count past the first
        // batch although the records are still changing.
        const during = Number(/Error (\d+)/.exec(level().textContent ?? "")?.[1]);
        expect(during).toBeGreaterThan(1);
        expect(during).toBeLessThan(16);
        act(() => void vi.advanceTimersByTime(80));
        expect(level()).toHaveTextContent("Error 16");
      } finally {
        vi.useRealTimers();
      }
    });

    it("skips the record-derived cards while the rail is hidden", () => {
      useEvtxLayoutStore.getState().setPanel("insights", false);
      render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
      expect(screen.queryByRole("region", { name: "Level mix" })).toBeNull();

      act(() => useEvtxLayoutStore.getState().setPanel("insights", true));
      expect(screen.getByRole("region", { name: "Level mix" })).toBeInTheDocument();
    });
  });
});

/**
 * Phase 6a (#834): the rail wires the panel's two actions to the stores. These use the real stores
 * and the real layout, with only the Tauri bridge mocked.
 */
describe("EvtxInsightsRail filter actions", () => {
  const loaded: EvtxRecord[] = [1, 2, 3, 4].map((n) => ({
    ...RECORD,
    id: n,
    eventRecordId: n,
    eventId: n <= 3 ? 1000 : 2000,
    timestampEpoch: n * 1000,
  }));
  const eventRef = (recordId: number) => ({
    kind: "event" as const,
    value: { source: "sample.evtx", provider: "Example Provider", eventId: 1000, recordId, inputRecordIndex: recordId - 1 },
  });
  const citing = (title: string, ...recordIds: number[]): DiagnosisSummary => ({
    ...SUMMARY,
    findings: [{ ...SUMMARY.findings[0], title, evidence: recordIds.map(eventRef) }],
  });
  const queries = () => invoke.mock.calls.filter(([name]) => name === "evtx_query_channels");

  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
    useEvtxStore.setState({
      records: loaded,
      sourceMode: "live",
      channels: [{ name: "Application", eventCount: 4, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      selectedChannels: new Set(["Application"]),
    });
    useMarkerStore.setState({ markersByFile: new Map(), loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]) });
  });
  afterEach(cleanup);

  describe("Filter to {n} events", () => {
    const citation = (inputRecordIndex: number | null): DiagnosisSummary => ({
      ...SUMMARY,
      findings: [{
        ...SUMMARY.findings[0],
        evidence: [{ kind: "event", value: { ...eventRef(1).value, inputRecordIndex } }],
      }],
    });

    it("focuses the card citing the selected twin when two findings share an ID", async () => {
      const first = { ...loaded[0], activityId: "activity-1" };
      const second = { ...first, id: 2, activityId: "activity-2", message: SUMMARY.findings[0].summary };
      const records = [first, second];
      const summary = {
        ...SUMMARY,
        findings: [citation(0).findings[0], citation(1).findings[0]],
        overview: { ...SUMMARY.overview, findingCount: 2, actionableFindingCount: 2 },
      };
      useEvtxStore.setState({ records });
      render(<EvtxInsightsRail summary={summary} records={records} />);
      act(() => selectRecordAndShowDetails(second.id));
      fireEvent.click(screen.getByRole("button", { name: /Part of finding/ }));
      const cards = screen.getAllByRole("article", { name: SUMMARY.findings[0].title });
      expect(cards).toHaveLength(2);
      await waitFor(() => expect(cards[1]).toHaveFocus());
      fireEvent.click(within(cards[1]).getByRole("button", { name: /Filter to 1 event/ }));
      expect([...useEvtxStore.getState().recordScope!.records]).toEqual([second]);
    });

    it("does not move focus into a replacement diagnosis that reuses the finding ID", async () => {
      const { rerender } = render(<EvtxInsightsRail summary={citation(0)} records={loaded} />);
      act(() => selectRecordAndShowDetails(loaded[0].id));
      fireEvent.click(screen.getByRole("button", { name: /Part of finding/ }));
      rerender(<EvtxInsightsRail summary={citation(0)} records={loaded} />);
      const insights = tab("Insights 1");
      insights.focus();
      await act(async () => {
        await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
      });
      expect(insights).toHaveFocus();
    });

    it("links only the submitted event past a hidden and a skipped display twin", () => {
      const cited = loaded[0];
      const hidden = { ...cited, id: 5 };
      const skipped = { ...cited, id: 6 };
      useEvtxStore.setState({ records: [hidden, skipped, cited] });
      render(<EvtxInsightsRail summary={citation(1)} records={[skipped, cited]} navigationRecords={[cited]} />);
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.records.size).toBe(1);
      expect(scope?.records.has(cited)).toBe(true);
      act(() => selectRecordAndShowDetails(cited.id));
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();
      for (const twin of [hidden, skipped]) {
        act(() => useEvtxStore.setState({ selectedRecordId: twin.id }));
        expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
      }
    });

    it("withholds both links when a unique display match has no submitted index", () => {
      render(<EvtxInsightsRail summary={citation(null)} records={loaded} />);
      expect(screen.queryByRole("button", { name: /Filter to/ })).toBeNull();
      act(() => selectRecordAndShowDetails(loaded[0].id));
      expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
    });

    it("keeps both finding actions after canceling a source picker with unchanged inputs", () => {
      render(<EvtxInsightsRail summary={citation(0)} records={loaded} />);
      act(() => { useEvtxStore.getState().beginSourceOpen().finish(); });
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      expect(useEvtxStore.getState().recordScope?.records.has(loaded[0])).toBe(true);
      act(() => selectRecordAndShowDetails(loaded[0].id));
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();
    });

    it("keeps the old citation disabled after a reorder even before pending is published", () => {
      vi.useFakeTimers();
      try {
        const summary = citation(0);
        const { rerender } = render(<EvtxInsightsRail summary={summary} records={loaded} />);
        const link = () => screen.getByRole("button", { name: /Filter to 1 event/ });
        expect(link()).not.toHaveAttribute("aria-disabled");
        const reordered = [...loaded].reverse();
        rerender(<EvtxInsightsRail summary={summary} records={reordered} />);
        expect(link()).toHaveAttribute("aria-disabled", "true");
        act(() => void vi.advanceTimersByTime(75));
        fireEvent.click(link());
        expect(useEvtxStore.getState().recordScope).toBeNull();
        act(() => selectRecordAndShowDetails(loaded[0].id));
        expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
      } finally {
        vi.useRealTimers();
      }
    });

    it("scopes the view to the events the finding names, keeps its title, and shows the Table", () => {
      useEvtxLayoutStore.getState().setActiveView("grouped");
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 1, 3)} records={loaded} />);

      fireEvent.click(screen.getByRole("button", { name: /Filter to 2 events/ }));

      const scope = useEvtxStore.getState().recordScope;
      expect(scope).toMatchObject({ kind: "finding", title: "Enrollment failed" });
      expect([...(scope?.records ?? [])]).toEqual([loaded[0], loaded[2]]);
      expect(useEvtxLayoutStore.getState().activeView).toBe("table");
      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    });

    it("sends no query: a record scope is local to the loaded events", async () => {
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 1)} records={loaded} />);
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      await act(async () => {
        await Promise.resolve();
      });
      expect(queries()).toHaveLength(0);
      expect(useEvtxStore.getState().isLoading).toBe(false);
    });

    it("keeps the finding's title in the scope when a rebuilt diagnosis drops the finding", () => {
      const { rerender } = render(
        <EvtxInsightsRail summary={citing("Enrollment failed", 1, 2)} records={loaded} />,
      );
      fireEvent.click(screen.getByRole("button", { name: /Filter to 2 events/ }));
      // The scoped rebuild finds nothing actionable.
      rerender(
        <EvtxInsightsRail
          summary={{ ...SUMMARY, findings: [], overview: { ...SUMMARY.overview, actionableFindingCount: 0 } }}
          records={[loaded[0], loaded[1]]}
        />,
      );
      expect(screen.queryByRole("button", { name: /Filter to/ })).toBeNull();
      expect(useEvtxStore.getState().recordScope?.title).toBe("Enrollment failed");
    });

    it("does not switch views when the store refuses the scope", () => {
      useEvtxLayoutStore.getState().setActiveView("grouped");
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 1)} records={loaded} />);
      act(() => useEvtxStore.setState({ isLoading: true }));
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      expect(useEvtxStore.getState().recordScope).toBeNull();
      expect(useEvtxLayoutStore.getState().activeView).toBe("grouped");
    });

    it("keeps what each cited event named, so a later change to the records is counted by event", async () => {
      // The two Application rows share coordinates. Only the second is cited.
      const a = { ...RECORD, id: 1, eventRecordId: 11, channel: "System", sourceLabel: "System.evtx" };
      const b1 = { ...RECORD, id: 2, eventRecordId: 12, sourceLabel: "x1.evtx" };
      const b2 = { ...RECORD, id: 3, eventRecordId: 12, sourceLabel: "x2.evtx" };
      const both = [a, b1, b2];
      const ref = (row: EvtxRecord, inputRecordIndex: number | null) => ({
        kind: "event" as const,
        value: { provider: row.provider, eventId: row.eventId, recordId: row.eventRecordId, source: row.sourceLabel, inputRecordIndex },
      });
      useEvtxStore.setState({
        records: both,
        channels: [
          { name: "Application", eventCount: 2, sourceType: "live" },
          { name: "System", eventCount: 1, sourceType: "live" },
        ],
        loadedChannels: new Set(["Application", "System"]),
        selectedChannels: new Set(["Application", "System"]),
      });
      invoke.mockImplementation(async (name: string, args?: Record<string, unknown>) =>
        name === "evtx_clear_channel" ? { channel: args?.channel, result: { status: "cleared" } } : null,
      );
      const summary: DiagnosisSummary = {
        ...SUMMARY,
        findings: [{ ...SUMMARY.findings[0], evidence: [ref(a, 0), ref(b2, 2), ref(b1, null)] }],
      };
      render(<EvtxInsightsRail summary={summary} records={both} />);

      fireEvent.click(screen.getByRole("button", { name: /Filter to 2 events/ }));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.references).toEqual([[a], [b2]]);
      expect(scope?.counts).toMatchObject({ notLoaded: 0, ambiguous: 0, unattributed: 1 });

      await act(async () => {
        await useEvtxStore.getState().clearChannel("Application", true);
      });
      const after = useEvtxStore.getState().recordScope;
      expect([...(after?.records ?? [])]).toEqual([a]);
      expect(after?.references).toEqual([[a], []]);
      expect(after?.counts).toMatchObject({ notLoaded: 1, ambiguous: 0, unattributed: 1 });
    });

    it("replaces a scope that was already set", () => {
      render(<EvtxInsightsRail summary={citing("Enrollment failed", 2)} records={loaded} />);
      act(() => {
        useEvtxStore.getState().setRecordScope({
          kind: "finding",
          title: "Older",
          records: new Set([loaded[3]]),
          counts: { notLoaded: 0, noUsableIdentity: 0, ambiguous: 0, bounded: false },
        });
      });
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      expect(useEvtxStore.getState().recordScope?.title).toBe("Enrollment failed");
      expect([...(useEvtxStore.getState().recordScope?.records ?? [])]).toEqual([loaded[1]]);
    });
  });

  it("waits for a fresh summary after the submitted array changes", async () => {
    const summary = citing("Enrollment failed", 1);
    const replacement = [...loaded];
    const { rerender } = render(<EvtxInsightsRail summary={summary} records={loaded} />);
    const link = () => screen.getByRole("button", { name: /Filter to 1 event/ });
    expect(link()).not.toHaveAttribute("aria-disabled", "true");
    rerender(<EvtxInsightsRail summary={summary} records={replacement} />);
    expect(link()).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(link());
    expect(useEvtxStore.getState().recordScope).toBeNull();
    rerender(<EvtxInsightsRail summary={{ ...summary }} records={replacement} />);
    await waitFor(() => expect(link()).not.toHaveAttribute("aria-disabled", "true"));
    fireEvent.click(link());
    expect(useEvtxStore.getState().recordScope?.references).toEqual([[loaded[0]]]);
  });

  describe("Top event IDs", () => {
    const row = (name: string) => screen.getByRole("button", { name });
    const quick = () => useEvtxStore.getState().quickFilter;

    it("keeps retained record cards read-only until the replacement diagnosis arrives", async () => {
      const next = [{ ...RECORD, eventId: 42 }];
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      const original = quick();
      rerender(<EvtxInsightsRail summary={null} records={next} pending />);
      const top = screen.getByRole("region", { name: "Top event IDs" });
      fireEvent.click(within(top).getByText("1000"));
      expect(quick()).toEqual(original);
      expect(top).toHaveAttribute("aria-busy", "true");
      expect(screen.getByRole("region", { name: "Level mix" })).toHaveAttribute("aria-busy", "true");
      expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-disabled", "true");
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={next} />);
      expect(screen.queryByRole("button", { name: "Event ID 1000, 3 events" })).toBeNull();
      const fresh = await screen.findByRole("button", { name: "Event ID 42, 1 event" });
      expect(screen.getByRole("region", { name: "Top event IDs" })).not.toHaveAttribute("aria-busy");
      fireEvent.click(fresh);
      expect(quick()).toMatchObject({ mode: "eventIds", query: "42" });
    });

    it("allows the first batch of event IDs while the first diagnosis builds", () => {
      render(<EvtxInsightsRail summary={null} records={loaded} pending />);
      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(quick()).toMatchObject({ mode: "eventIds", query: "1000" });
    });

    it("preserves the focused ID when the first diagnosis arrives", () => {
      const { rerender } = render(<EvtxInsightsRail summary={null} records={loaded} pending />);
      const button = row("Event ID 1000, 3 events");
      button.focus();
      rerender(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      expect(button).toHaveFocus();
    });

    it("disables old IDs while the first diagnosis is still receiving batches", () => {
      vi.useFakeTimers();
      try {
        const { rerender } = render(<EvtxInsightsRail summary={null} records={loaded} pending />);
        const original = quick();
        rerender(<EvtxInsightsRail summary={null} records={[{ ...RECORD, eventId: 42 }]} pending />);
        const top = screen.getByRole("region", { name: "Top event IDs" });
        fireEvent.click(within(top).getByText("1000"));
        expect(quick()).toEqual(original);
        expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-disabled", "true");
        act(() => void vi.advanceTimersByTime(75));
        fireEvent.click(row("Event ID 42, 1 event"));
        expect(quick()).toMatchObject({ mode: "eventIds", query: "42" });
      } finally {
        vi.useRealTimers();
      }
    });

    it.each([
      { id: 1000, name: "Event ID 1000, 3 events" },
      { id: 2000, name: "Event ID 2000, 1 event" },
    ])("keeps keyboard focus while applying and clearing ID $id", ({ id, name }) => {
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      const button = row(name);
      button.focus();
      fireEvent.click(button);
      const filtered = loaded.filter((record) => record.eventId === id);
      rerender(<EvtxInsightsRail summary={null} records={filtered} pending />);
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute("aria-disabled", "true");
      fireEvent.click(button);
      expect(quick().query).toBe(String(id));
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={filtered} />);
      expect(button).toHaveFocus();
      expect(button).not.toHaveAttribute("aria-disabled");
      fireEvent.click(button);
      expect(quick().query).toBe("");
      rerender(<EvtxInsightsRail summary={null} records={loaded} pending />);
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute("aria-disabled", "true");
      fireEvent.click(button);
      expect(quick().query).toBe("");
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={loaded} />);
      expect(row(name)).toBe(button);
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute("aria-pressed", "false");
      expect(button).not.toHaveAttribute("aria-disabled");
    });

    it("applies the ID as an Event IDs quick filter that shows matches, without a query", async () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 1000, 3 events"));

      expect(quick()).toMatchObject({ mode: "eventIds", action: "show", query: "1000" });
      expect(useEvtxStore.getState().quickFilterDraft).toBeNull();
      await act(async () => {
        await Promise.resolve();
      });
      expect(queries()).toHaveLength(0);
      expect(useEvtxStore.getState().isLoading).toBe(false);
    });

    it("presses the row of the ID it applied, and clears the filter on a second click", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-pressed", "true");
      expect(row("Event ID 2000, 1 event")).toHaveAttribute("aria-pressed", "false");

      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(quick().query).toBe("");
      expect(quick().mode).toBe("eventIds");
      expect(row("Event ID 1000, 3 events")).toHaveAttribute("aria-pressed", "false");
    });

    it("replaces the quick filter that was there, keeping its scope, case and highlight settings", () => {
      act(() => {
        useEvtxStore.getState().setQuickFilter({
          ...DEFAULT_QUICK_FILTER,
          mode: "allWords",
          action: "hide",
          query: "noise words",
          scope: "visibleColumns",
          caseSensitive: true,
          highlight: false,
        });
      });
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 2000, 1 event"));
      expect(quick()).toEqual({
        mode: "eventIds",
        action: "show",
        query: "2000",
        scope: "visibleColumns",
        caseSensitive: true,
        highlight: false,
      });
    });

    it("discards a quick filter that was typed but not applied, and shows the ID instead", () => {
      act(() => {
        useEvtxStore.getState().setQuickFilter({ ...DEFAULT_QUICK_FILTER, mode: "fieldQuery", query: "level:erro" });
      });
      expect(useEvtxStore.getState().quickFilterDraft?.query).toBe("level:erro");
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} />);
      fireEvent.click(row("Event ID 1000, 3 events"));
      expect(useEvtxStore.getState().quickFilterDraft).toBeNull();
      expect(quick()).toMatchObject({ mode: "eventIds", query: "1000" });
    });
  });

  describe("text logs", () => {
    const panelText = () => screen.getByLabelText("Operational diagnosis");
    /** What the workspace gives for a session: the counts read when it was published. */
    const scopeOf = (visibleCount: number, loadedCount: number, textLogCount: number) => ({
      visibleCount,
      loadedCount,
      textLogCount,
    });

    it("retains the latest scope of the displayed summary during a rebuild", () => {
      const records = loaded.slice(0, 2);
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={records} scope={scopeOf(2, 2, 2)} />,
      );
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");

      rerender(<EvtxInsightsRail summary={SUMMARY} records={records} scope={scopeOf(2, 3, 2)} />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");

      rerender(<EvtxInsightsRail summary={null} records={loaded} scope={scopeOf(4, 4, 2)} pending />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      expect(panelText()).toHaveTextContent("Scoped to 2 visible events");

      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={loaded} scope={scopeOf(4, 4, 2)} />);
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });

    it("says they are not scoped when the visible events are fewer than the loaded ones", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scope={scopeOf(2, 4, 2)} />);
      expect(panelText()).toHaveTextContent("Scoped to 2 visible events");
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
    });

    it("says nothing when every loaded event is visible, text logs or not", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded} scope={scopeOf(4, 4, 2)} />);
      expect(panelText()).toHaveTextContent("Scoped to 4 visible events");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });

    it("uses the session's text log scope when a time range was applied", () => {
      render(
        <EvtxInsightsRail
          summary={SUMMARY}
          records={[loaded[1]]}
          scope={{ ...scopeOf(1, 4, 1), textLogsScoped: true }}
        />,
      );
      expect(panelText()).toHaveTextContent("Scoped to 1 visible event");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });

    it("states no scope at all when it is given none, rather than counting the records it was handed", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} />);
      expect(panelText()).not.toHaveTextContent("Scoped to");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });

    it("keeps the open-log scope warning tied to the completed diagnosis across a brush change", () => {
      const narrowed = [loaded[1]];
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={narrowed} scope={scopeOf(1, 4, 2)} />,
      );
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      act(() => useEvtxStore.setState({ timeRange: { startMs: 2000, endMs: 3000 } }));
      rerender(<EvtxInsightsRail summary={null} records={narrowed} pending />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      const brushed = { ...SUMMARY };
      rerender(<EvtxInsightsRail summary={brushed} records={narrowed} scope={{ ...scopeOf(1, 4, 1), textLogsScoped: true }} />);
      expect(panelText()).toHaveTextContent("Scoped to 1 visible event, 1 open log entry");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
      act(() => useEvtxStore.setState({ timeRange: null }));
      rerender(<EvtxInsightsRail summary={null} records={narrowed} pending />);
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={narrowed} scope={scopeOf(1, 4, 2)} />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
    });

    it("states, with the build it came from, what the session held and how many events were loaded", () => {
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scope={scopeOf(2, 4, 2)} />,
      );
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      // The counts belong to the build, as the scope count does: another scope with the same summary
      // does not rewrite what that build was given.
      act(() => useEvtxStore.setState({ records: loaded.slice(0, 2) }));
      rerender(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scope={scopeOf(2, 2, 0)} />);
      expect(panelText()).toHaveTextContent("Scoped to 2 visible events");
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      // A new build is made with what is true now: two events loaded, two visible, so nothing narrowed.
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={loaded.slice(0, 2)} scope={scopeOf(2, 2, 2)} />);
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });

    it("reads the loaded count from the session's scope, not from the records loaded now (V1)", () => {
      // Four events are loaded in the store, but the session was published with two loaded: it is
      // not narrowed, whatever the store holds by the time the summary is drawn.
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scope={scopeOf(2, 2, 3)} />);
      expect(useEvtxStore.getState().records.length).toBe(4);
      expect(panelText()).toHaveTextContent("Scoped to 2 visible events");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });

    it("reads the text-log count from the session's scope, not from a prop of its own", () => {
      render(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scope={scopeOf(2, 4, 0)} />);
      expect(panelText()).toHaveTextContent("Scoped to 2 visible events");
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");
    });
  });
});

describe("soleQuickFilterEventId and quickFilterAfterEventIdClick", () => {
  const filter = (overrides: Partial<EvtxQuickFilter>): EvtxQuickFilter => ({
    ...DEFAULT_QUICK_FILTER,
    ...overrides,
  });

  it("names the one ID an Event IDs show filter has, and no other", () => {
    expect(soleQuickFilterEventId(filter({ mode: "eventIds", query: "4624" }))).toBe(4624);
    expect(soleQuickFilterEventId(filter({ mode: "eventIds", query: " 4624 " }))).toBe(4624);
    for (const query of ["4624,4625", "4620-4630", "4624 x", "", "abc"]) {
      expect(soleQuickFilterEventId(filter({ mode: "eventIds", query })), query).toBeNull();
    }
    expect(soleQuickFilterEventId(filter({ mode: "eventIds", query: "4624", action: "hide" }))).toBeNull();
    expect(soleQuickFilterEventId(filter({ mode: "oneString", query: "4624" }))).toBeNull();
  });

  it("replaces the filter with the ID, keeping the settings, and clears only the query on a repeat", () => {
    const shown = filter({ mode: "multipleWords", action: "hide", query: "noise", caseSensitive: true });
    expect(quickFilterAfterEventIdClick(shown, shown, 7036)).toEqual({
      ...shown,
      mode: "eventIds",
      action: "show",
      query: "7036",
    });
    const applied = filter({ mode: "eventIds", query: "7036", caseSensitive: true });
    expect(quickFilterAfterEventIdClick(applied, applied, 7036)).toEqual({ ...applied, query: "" });
    expect(quickFilterAfterEventIdClick(applied, applied, 7040)).toMatchObject({ query: "7040" });
  });

  it("clears the applied ID without discarding the edited scope, case or highlighting", () => {
    const applied = filter({ mode: "eventIds", query: "1000", scope: "allColumns", caseSensitive: false, highlight: true });
    const shown = filter({
      mode: "fieldQuery", query: "level:erro", action: "hide",
      scope: "visibleColumns", caseSensitive: true, highlight: false,
    });
    expect(quickFilterAfterEventIdClick(applied, shown, 1000)).toEqual({
      ...shown, mode: "eventIds", action: "show", query: "",
    });
  });

  it("takes the settings from the filter being edited when it differs from the applied one", () => {
    const applied = filter({ mode: "eventIds", query: "1", highlight: true });
    const shown = filter({ mode: "fieldQuery", query: "level:erro", highlight: false });
    expect(quickFilterAfterEventIdClick(applied, shown, 2)).toMatchObject({ query: "2", highlight: false });
  });
});

describe("the Chains tab of the rail (#841)", () => {
  const edges = () => [
    ...fixtureEdges("pairAndGroupDisjoint"),
    ...fixtureEdges("secondaryPair", 10),
    ...fixtureEdges("gappedPair", 20),
  ];
  const data = (extra: Partial<DataOptions> = {}) => {
    const all = edges();
    return makeData({
      items: idsOf(all).map((id) => eventItem(numberOf(id), T0 + numberOf(id) * 1_000)),
      edges: all,
      ...extra,
    });
  };
  const inRail = (value: EvtxCorrelationData) =>
    render(
      <EvtxCorrelationProvider value={value}>
        <EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />
      </EvtxCorrelationProvider>,
    );

  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    localStorage.clear();
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
    useEvtxStore.getState().reset();
    useEvtxStore.setState({ records: [RECORD] });
    useEvtxCorrelationStore.setState({ selectedChainId: null, unplacedOpen: false, openedCount: 0 });
  });
  afterEach(cleanup);

  describe("its number", () => {
    it("is the card's chain count, in the tab's name: only exact and candidate chains", () => {
      inRail(data());
      expect(tab("Chains 2")).toBeInTheDocument();
      expect(screen.getByTestId("correlation-card-headline")).toHaveTextContent("2 chains");
    });

    it("is no number, and never 0, when there is no model", () => {
      inRail(UNAVAILABLE_CORRELATION);
      // An exact name: "Chains", with no number after it.
      expect(tab("Chains")).toBeInTheDocument();
      expect(screen.queryByRole("tab", { name: /Chains \d/ })).toBeNull();
    });

    it("is no number while the counts are an earlier session's, or edges were not all loaded", () => {
      const { unmount } = inRail(data({ updating: true }));
      expect(tab("Chains")).toBeInTheDocument();
      expect(screen.queryByRole("tab", { name: /Chains \d/ })).toBeNull();
      unmount();
      inRail(data({ totalEdges: 40 }));
      expect(tab("Chains")).toBeInTheDocument();
      expect(screen.queryByRole("tab", { name: /Chains \d/ })).toBeNull();
    });

    it("is no number when the engine limited correlation or its gap preview is cut: chains may be missing (review L1)", () => {
      for (const gaps of [
        classifyCoverageGaps([{ source: "correlation", reason: "limit" }], 1),
        classifyCoverageGaps([], 4),
      ]) {
        const { unmount } = inRail(data({ gaps }));
        expect(tab("Chains")).toBeInTheDocument();
        expect(screen.queryByRole("tab", { name: /Chains \d/ })).toBeNull();
        unmount();
      }
    });

    it("reads the newest counts, not the model on show", () => {
      const older = data({ builtFor: "session:1", updating: true });
      const newest = data();
      inRail({ ...older, counts: newest.counts });
      // The counts are the newest session's and are current; the model on show is an earlier one.
      expect(tab("Chains 2")).toBeInTheDocument();
    });

    it("is read by a label of its own, so a scan's progress re-renders that label and not the rail", () => {
      expect(railSource).toMatch(/function ChainsTabLabel[\s\S]*?useEvtxCorrelationData\(\)/);
      const outside = railSource.replace(/function ChainsTabLabel[\s\S]*?\r?\n}\r?\n/, "");
      expect(outside).not.toMatch(/useEvtxCorrelationData\(\)/);
    });
  });

  describe("its panel", () => {
    it("is mounted on demand, behind the lazy import, in the tabpanel the tab controls", async () => {
      inRail(data());
      expect(screen.queryByTestId("rail-chains")).toBeNull();
      fireEvent.click(tab("Chains 2"));
      const body = await screen.findByTestId("rail-chains");
      const panel = body.closest('[role="tabpanel"]') as HTMLElement;
      expect(panel.id).toBe(evtxRailPanelId("chains"));
      expect(panel.getAttribute("aria-labelledby")).toBe(evtxRailTabId("chains"));
      expect(tab("Chains 2")).toHaveAttribute("aria-controls", evtxRailPanelId("chains"));
      expect(useEvtxLayoutStore.getState().railTab).toBe("chains");
      expect(panel.style.overflowY).toBe("auto");
      expect(panel.style.padding).toBe("12px");
      expect(panel.style.minHeight).toBe("0px");
    });

    it("is dropped when the rail goes to another tab", async () => {
      useEvtxLayoutStore.setState({ railTab: "chains" });
      inRail(data());
      await screen.findByTestId("rail-chains");
      fireEvent.click(tab("Details"));
      expect(screen.queryByTestId("rail-chains")).toBeNull();
    });

    it("is not mounted while the rail is hidden, whatever tab it was left on", () => {
      useEvtxLayoutStore.setState({ railTab: "chains", panels: { channels: true, insights: false, dock: false } });
      inRail(data());
      expect(screen.queryByTestId("rail-chains")).toBeNull();
    });

    it("is loaded lazily, with nothing announced meanwhile, and imported by no static import", () => {
      expect(railSource).toMatch(/lazy\(\(\) => import\("\.\/EvtxRailChains"\)\)/);
      expect(railSource).not.toMatch(/^import[^;]*from "\.\/EvtxRailChains"/m);
      expect(railSource).toMatch(/<Suspense fallback=\{null\}>/);
    });

    it("decides that it is shown with the layout store's one rule", () => {
      expect(railSource).toMatch(/\bchainsTabShown\b/);
    });
  });

  describe("the tab list", () => {
    it("is the layout store's list of ids, with no list and no fallback of its own", () => {
      expect(railSource).toMatch(/\bEVTX_RAIL_TAB_IDS\.map\(/);
      expect(railSource).not.toMatch(/\["insights",\s*"chains"/);
      expect(railSource).not.toMatch(/RAIL_TABS\b(?!\w)/);
      expect(railSource).not.toMatch(/\.includes\(railTab\)/);
    });
  });
});
