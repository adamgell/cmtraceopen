import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());

vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import { EvtxInsightsRail } from "./EvtxInsightsRail";
import { evtxRailPanelId, sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { useMarkerStore } from "../../stores/marker-store";
import type { DiagnosisSummary, EvtxRecord } from "./types";

const RECORD: EvtxRecord & { timestampEpoch: number } = {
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
      loadingFiles: new Set(["event-log:sample.evtx"]),
    });
  });

  afterEach(cleanup);

  it("renders the Insights and Details tabs only, Insights first and selected", () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    const list = screen.getByRole("tablist", { name: "Rail tabs" });
    const tabs = within(list).getAllByRole("tab");
    expect(tabs).toHaveLength(2);
    expect(tab("Insights 1")).toHaveAttribute("aria-selected", "true");
    expect(tab("Details")).toHaveAttribute("aria-selected", "false");
    // The Chains tab is built in Phase 10c.
    expect(screen.queryByRole("tab", { name: /Chains/ })).toBeNull();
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

  it("shows Insights when the persisted tab is Chains, which does not exist yet", () => {
    useEvtxLayoutStore.setState({ railTab: "chains" });
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    expect(tab("Insights 1")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByLabelText("Operational diagnosis")).toBeInTheDocument();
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
      render(<EvtxInsightsRail summary={SUMMARY} records={mixed} />);

      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).toHaveTextContent("Scoped to 1 visible event");
      expect.soft(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
      const mix = screen.getByRole("region", { name: "Level mix" });
      expect.soft(within(mix).getByRole("img")).toHaveAccessibleName("Error 1");
      const ids = screen.getByRole("region", { name: "Top event IDs" });
      const row = within(ids).getByRole("listitem");
      expect(row).toHaveAttribute("data-event-id", "1000");
      expect(row.lastElementChild).toHaveTextContent(/^1$/);
    });

    it("keeps the diagnosis scope for events, archived text and open logs until a rebuild completes", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed });
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={mixed} scopeLogCount={2} />,
      );
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      const scope = "Scoped to 1 visible event, 1 visible text row, 2 open log entries";
      expect.soft(diagnosis).toHaveTextContent(scope);

      act(() => useEvtxStore.setState({ sourceMode: null, records: [] }));
      rerender(<EvtxInsightsRail summary={null} records={[]} scopeLogCount={1} pending />);
      expect.soft(diagnosis).toHaveTextContent(scope);
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={[]} scopeLogCount={1} />);
      expect.soft(diagnosis).toHaveTextContent("Scoped to 1 open log entry");
      expect(diagnosis).not.toHaveTextContent(/visible events?|visible text rows?/);
    });

    it("distinguishes unavailable event counts from a filter hiding every loaded event", () => {
      useEvtxStore.setState({ sourceMode: "files", records: [text] });
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[text]} />);
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
      expect.soft(diagnosis).not.toHaveTextContent(/\d+ visible events?/);
      expect.soft(screen.queryByRole("region", { name: "Level mix" })).toBeNull();
      expect.soft(screen.queryByRole("region", { name: "Top event IDs" })).toBeNull();

      act(() => useEvtxStore.setState({ records: mixed }));
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={[text]} />);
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
      const { rerender } = render(<EvtxInsightsRail summary={coverageOnly} records={[]} />);
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).not.toHaveTextContent("Scoped to 0 visible events");
      expect.soft(diagnosis).toHaveTextContent(/event count unknown/i);

      act(() => useEvtxStore.setState({ records: [RECORD] }));
      rerender(<EvtxInsightsRail summary={{ ...coverageOnly }} records={[]} />);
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
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
      const three = [RECORD, { ...RECORD, id: 2 }, { ...RECORD, id: 3 }];
      rerender(<EvtxInsightsRail summary={null} records={three} pending />);

      const section = screen.getByLabelText("Operational diagnosis");
      expect(section).toHaveTextContent("Scoped to 1 visible event");
      expect(section).not.toHaveTextContent("Scoped to 3");

      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={three} />);
      expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent(
        "Scoped to 3 visible events",
      );
    });

    it("keeps partial refresh counts out of the previous diagnosis", () => {
      vi.useFakeTimers();
      try {
        useEvtxStore.setState({ sourceMode: "live" });
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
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
        rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={complete} />);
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
        const records = Array.from({ length: 5 }, (_, id) => ({
          ...RECORD,
          id,
          eventRecordId: RECORD.eventRecordId + id,
          timestampEpoch: RECORD.timestampEpoch + id * 1000,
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
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);
        const level = () => screen.getByRole("region", { name: "Level mix" });
        expect(level()).toHaveTextContent("Error 1");

        rerender(
          <EvtxInsightsRail
            summary={SUMMARY}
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
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={make(1)} />);
        const level = () => screen.getByRole("region", { name: "Level mix" });
        expect(level()).toHaveTextContent("Error 1");

        // A new batch every 20 ms for 300 ms: a trailing debounce would never publish.
        for (let step = 1; step <= 15; step += 1) {
          act(() => {
            rerender(<EvtxInsightsRail summary={SUMMARY} records={make(1 + step)} />);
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
