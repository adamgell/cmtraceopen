import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { startTransition, Suspense } from "react";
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
import { DEFAULT_QUICK_FILTER, selectVisibleRecords, type EvtxQuickFilter } from "./evtx-filter";
import { evtxRailPanelId, evtxViewTabId, sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { evtxMarkerFileKey } from "./evtx-marker-adapter";
import { selectRecordAndShowDetails } from "./evtx-select-record";
import { useEvtxStore } from "./evtx-store";
import { useMarkerStore } from "../../stores/marker-store";
import type { DiagnosisSummary, DiagnosisTextLogEvidence, EvtxRecord } from "./types";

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

// An initially selected record starts asynchronous code and marker lookups on mount.
async function renderDetails(rail: React.ReactElement) {
  let view!: ReturnType<typeof render>;
  await act(async () => { view = render(rail); });
  return view;
}

const scopeOf = (visibleCount: number | null, loadedCount: number, textLogCount = 0) => ({
  visibleCount,
  loadedCount,
  textLogCount,
});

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

  it("renders the diagnosis under Insights and the record under Details", async () => {
    useEvtxStore.setState({ selectedRecordId: RECORD.id });
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
    expect(screen.queryByRole("region", { name: "Event log details" })).toBeNull();

    await act(async () => { fireEvent.click(tab("Event 1000")); });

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

  it("follows a record selection made elsewhere: the Details tab opens", async () => {
    render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

    await act(async () => selectRecordAndShowDetails(RECORD.id));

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

    describe("Show in table from a text-log finding", () => {
      const twin = { ...text, id: 42 };
      const submitted = [text, RECORD, twin];
      const location = { source: text.sourceLabel, filePath: text.sourceLabel, lineNumber: 101, entryId: 101 };
      const citation = { ...location, archiveRecordIndex: 0 };
      const unmatched = "This log entry could not be matched to a single table row.";
      const refused = "Could not verify a single visible table row when you tried to open it.";
      const show = { name: /^Show in table\b/ };

      const findingSummary = (value: DiagnosisTextLogEvidence): DiagnosisSummary => ({
        ...SUMMARY,
        findings: [{ ...SUMMARY.findings[0], evidence: [{ kind: "textLog", value }] }],
      });

      function renderFinding(value: DiagnosisTextLogEvidence, records = submitted) {
        const summary = findingSummary(value);
        useEvtxStore.setState({
          sourceMode: "files", records: [...records].reverse(), selectedRecordId: RECORD.id,
          selectedChannels: new Set([text.channel, RECORD.channel]), timeWindow: "all",
        });
        useEvtxLayoutStore.getState().setActiveView("grouped");
        render(<button role="tab" id={evtxViewTabId("table")}>Table</button>);
        return render(<EvtxInsightsRail summary={summary} records={records} />);
      }

      it("opens the submitted archive object through a projected path without displaying its position", () => {
        renderFinding({ ...citation, source: "[redacted]", filePath: "[redacted]" });
        const card = screen.getByRole("article", { name: "Enrollment failed" });
        expect(card).not.toHaveTextContent(/archiveRecordIndex|\b0\b/);
        const button = within(card).getByRole("button", show);
        expect(button).not.toHaveAccessibleName(/archiveRecordIndex|\b0\b/);
        fireEvent.click(button);
        expect(useEvtxStore.getState().selectedRecordId).toBe(text.id);
        expect(useEvtxStore.getState().recordScope).toBeNull();
        expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "table", railTab: "details" });
        expect(tab("Table")).toHaveFocus();
      });

      it.each([
        { reason: "standalone at the same location", value: location },
        { reason: "conflicting ID", value: { ...citation, entryId: 102 } },
        { reason: "conflicting line", value: { ...citation, lineNumber: 102 } },
        { reason: "Windows event at the cited position", value: { ...citation, archiveRecordIndex: 1 } },
        { reason: "fractional position", value: { ...citation, archiveRecordIndex: 0.5 } },
        { reason: "missing position in the array", value: { ...citation, archiveRecordIndex: 2 } },
      ])("withholds the action for $reason", ({ value }) => {
        renderFinding(value, [text, RECORD]);
        const card = screen.getByRole("article", { name: "Enrollment failed" });
        expect(card).toBeVisible();
        expect(screen.queryByRole("button", show)).toBeNull();
        expect(within(card).getByText(unmatched)).toBeVisible();
      });

      it("withholds the action for matching unsafe numeric IDs", () => {
        const entryId = Number.MAX_SAFE_INTEGER + 1;
        renderFinding({ ...citation, entryId, lineNumber: 0xffff_ffff }, [{ ...text, eventRecordId: entryId }, RECORD]);
        expect(screen.queryByRole("button", show)).toBeNull();
        expect(screen.getByText(unmatched)).toBeVisible();
      });

      it.each(["same target", "reordered twins", "missing position"])("keeps focus safe after refresh with %s", (change) => {
        const { rerender } = renderFinding(citation);
        const button = screen.getByRole("button", show);
        button.focus();
        expect(button).toHaveFocus();
        const records = change === "reordered twins" ? [twin, RECORD, text] : submitted;
        rerender(<EvtxInsightsRail summary={null} records={records} pending />);
        const pending = screen.getByRole("button", show);
        expect(pending).toHaveAttribute("aria-disabled", "true");
        expect(pending).toHaveFocus();
        fireEvent.click(pending);

        const summary = findingSummary(change === "missing position" ? location : citation);
        rerender(<EvtxInsightsRail summary={summary} records={records} />);
        const card = screen.getByRole("article", { name: "Enrollment failed" });
        if (change === "missing position") {
          expect(within(card).queryByRole("button", show)).toBeNull();
        } else {
          const current = within(card).getByRole("button", show);
          expect(current).not.toHaveAttribute("aria-disabled", "true");
          if (change === "same target") expect(current).toHaveFocus();
        }
        if (change !== "same target") expect.soft(card).toHaveFocus();
        expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
        expect(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "grouped", railTab: "insights" });
        expect(tab("Table")).not.toHaveFocus();
      });

      it("does not transfer a pointer press across a refresh to an identically labelled archive twin", () => {
        const { rerender } = renderFinding(citation);
        const pressed = screen.getByRole("button", show);
        fireEvent.pointerDown(pressed, { pointerId: 1, button: 0, buttons: 1 });
        pressed.focus();
        const records = [twin, RECORD, text];
        rerender(<EvtxInsightsRail summary={null} records={records} pending />);
        expect(pressed).toHaveFocus();
        expect(pressed).toHaveAttribute("aria-disabled", "true");

        rerender(<EvtxInsightsRail summary={findingSummary(citation)} records={records} />);
        const replacement = screen.getByRole("button", show);
        expect.soft(pressed).not.toBeInTheDocument();
        expect(replacement).not.toHaveAttribute("aria-disabled", "true");
        fireEvent.pointerUp(replacement, { pointerId: 1, button: 0, buttons: 0 });
        // JSDOM does not synthesize a click. Deliver the outstanding activation to the pressed node.
        fireEvent.click(pressed, { detail: 1 });
        expect.soft(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
        expect.soft(useEvtxLayoutStore.getState()).toMatchObject({ activeView: "grouped", railTab: "insights" });
        expect.soft(screen.getByRole("article", { name: "Enrollment failed" })).toHaveFocus();

        fireEvent.pointerDown(replacement, { pointerId: 2, button: 0, buttons: 1 });
        fireEvent.pointerUp(replacement, { pointerId: 2, button: 0, buttons: 0 });
        fireEvent.click(replacement, { detail: 1 });
        expect(useEvtxStore.getState().selectedRecordId).toBe(twin.id);
        expect(tab("Table")).toHaveFocus();
      });

      it("describes the refused attempt in the past after the archive row becomes visible again", () => {
        renderFinding(citation);
        const card = within(screen.getByRole("article", { name: "Enrollment failed" }));
        const channels = useEvtxStore.getState().selectedChannels;
        act(() => useEvtxStore.setState({ selectedChannels: new Set([RECORD.channel]) }));
        fireEvent.click(card.getByRole("button", show));
        expect(useEvtxStore.getState().selectedRecordId).toBe(RECORD.id);
        expect(card.getByRole("status")).toBeVisible();

        act(() => useEvtxStore.setState({ selectedChannels: channels }));
        expect.soft(card.getByRole("status")).toHaveTextContent(refused);
        fireEvent.click(card.getByRole("button", show));
        expect(useEvtxStore.getState().selectedRecordId).toBe(text.id);
        expect(tab("Table")).toHaveFocus();
      });

      it.each(["hidden", "hidden duplicate ID", "replaced", "updating"])("leaves the view and focus unchanged when the row is %s", (state) => {
        const { rerender } = renderFinding(citation);
        const button = screen.getByRole("button", show);
        button.focus();
        expect(button).toHaveFocus();
        if (state === "updating") {
          rerender(<EvtxInsightsRail summary={null} records={submitted} pending />);
          expect(screen.getByRole("button", show)).toHaveAttribute("aria-disabled", "true");
        } else if (state === "hidden") {
          act(() => useEvtxStore.setState({ selectedChannels: new Set([RECORD.channel]) }));
        } else if (state === "hidden duplicate ID") {
          act(() => useEvtxStore.setState({ records: [twin, RECORD, text, { ...text, channel: "Hidden.log" }] }));
        } else {
          act(() => useEvtxStore.setState({ records: [twin, RECORD, { ...text }] }));
        }
        const before = useEvtxStore.getState();
        const layout = useEvtxLayoutStore.getState();
        invoke.mockClear();
        const current = screen.getByRole("button", show);
        fireEvent.click(current);
        expect(current).toHaveFocus();
        expect(useEvtxStore.getState()).toBe(before);
        expect(useEvtxLayoutStore.getState()).toBe(layout);
        expect(invoke).not.toHaveBeenCalled();
        if (state !== "updating") {
          const card = within(screen.getByRole("article", { name: "Enrollment failed" }));
          expect(card.getByRole("status")).toHaveTextContent(refused);
        }
      });
    });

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
    ] as const)("labels a selected %s row with source stamp '%s'", async (originKind, timestamp, label, time) => {
      const row: EvtxRecord = {
        ...(originKind === "log" ? text : RECORD),
        originKind,
        eventId: 0,
        timestamp,
        timestampEpoch: null,
      };
      useEvtxStore.setState({ sourceMode: "files", records: [row], selectedRecordId: row.id, timeZoneMode: "utc" });
      useEvtxLayoutStore.setState({ railTab: "details" });
      await renderDetails(<EvtxInsightsRail summary={SUMMARY} records={[row]} />);
      const details = within(screen.getByRole("region", { name: "Event log details" }));
      expect.soft(screen.queryByRole("tab", { name: label })).toHaveAttribute("aria-selected", "true");
      expect.soft(details.queryByText(label)).toBeVisible();
      expect.soft(details.queryByText(time)).toBeVisible();
      if (originKind === "log") expect(details.queryByText("Event 0")).toBeNull();
    });

    it("counts text separately and keeps only events in the level mix and top IDs", () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed });
      render(<EvtxInsightsRail summary={SUMMARY} records={mixed} scope={{ ...scopeOf(1, 1), visibleTextCount: 1 }} />);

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
        <EvtxInsightsRail summary={SUMMARY} records={mixed} scope={{ ...scopeOf(1, 1, 2), visibleTextCount: 1 }} />,
      );
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      const scope = "Scoped to 1 visible event, 1 visible text row, 2 open log entries";
      expect.soft(diagnosis).toHaveTextContent(scope);

      act(() => useEvtxStore.setState({ sourceMode: null, records: [] }));
      rerender(<EvtxInsightsRail summary={null} records={[]} pending />);
      expect.soft(diagnosis).toHaveTextContent(scope);
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={[]} scope={scopeOf(null, 0, 1)} />);
      expect.soft(diagnosis).toHaveTextContent("Scoped to 1 open log entry");
      expect(diagnosis).not.toHaveTextContent(/visible events?|visible text rows?/);
    });

    it("distinguishes unavailable event counts from a filter hiding every loaded event", () => {
      useEvtxStore.setState({ sourceMode: "files", records: [text] });
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={[text]} scope={{ ...scopeOf(null, 0), visibleTextCount: 1 }} />,
      );
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
      expect.soft(diagnosis).not.toHaveTextContent(/\d+ visible events?/);
      expect.soft(screen.queryByRole("region", { name: "Level mix" })).toBeNull();
      expect.soft(screen.queryByRole("region", { name: "Top event IDs" })).toBeNull();

      act(() => useEvtxStore.setState({ records: mixed }));
      rerender(
        <EvtxInsightsRail summary={{ ...SUMMARY }} records={[text]} scope={{ ...scopeOf(0, 1), visibleTextCount: 1 }} />,
      );
      expect(diagnosis).toHaveTextContent("Scoped to 0 visible events");
      expect(diagnosis).toHaveTextContent(/1 (?:visible )?text row/);
    });

    it("excludes a matching text row from Same ID and omits the card for text selections", async () => {
      useEvtxStore.setState({ sourceMode: "files", records: mixed, selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      await renderDetails(<EvtxInsightsRail summary={SUMMARY} records={mixed} />);

      expect.soft(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent(/1 occurrence\b/);
      await act(async () => useEvtxStore.setState({ selectedRecordId: text.id }));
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
      const { rerender } = render(<EvtxInsightsRail summary={coverageOnly} records={[]} scope={scopeOf(null, 0)} />);
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect.soft(diagnosis).not.toHaveTextContent("Scoped to 0 visible events");
      expect.soft(diagnosis).toHaveTextContent(/event count unknown/i);

      act(() => useEvtxStore.setState({ records: [RECORD] }));
      rerender(<EvtxInsightsRail summary={{ ...coverageOnly }} records={[]} scope={scopeOf(0, 1)} />);
      expect(diagnosis).toHaveTextContent("Scoped to 0 visible events");
    });

    it("opens on Insights after a restart that left the tab on Details with nothing selected", () => {
      useEvtxLayoutStore.setState({ railTab: "details" });
      render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

      expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
      expect(screen.getByLabelText("Operational diagnosis")).toBeVisible();
    });

    it("keeps Details when it was left on a record that is still selected", async () => {
      useEvtxStore.setState({ selectedRecordId: RECORD.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      await renderDetails(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} />);

      expect(useEvtxLayoutStore.getState().railTab).toBe("details");
    });

    const firstBatch = [{ ...RECORD, id: 2, eventRecordId: 102, eventId: 1001 }];

    function mountLoadingRail() {
      useEvtxStore.setState({ sourceMode: "live", isLoading: true, records: firstBatch, selectedRecordId: null });
      return render(<EvtxInsightsRail summary={null} records={firstBatch} pending />);
    }

    it("keeps Details when Application arrives before the selected System event on refresh", async () => {
      const selected = { ...RECORD, channel: "System" };
      useEvtxStore.setState({ sourceMode: "live", records: [selected], selectedRecordId: selected.id });
      useEvtxLayoutStore.setState({ railTab: "details" });
      const initial = render(<EvtxInsightsRail summary={SUMMARY} records={[selected]} />);
      expect(tab("Event 1000")).toHaveAttribute("aria-selected", "true");
      initial.unmount();
      const { rerender } = mountLoadingRail();
      expect.soft(tab("Details")).toHaveAttribute("aria-selected", "true");
      const records = [...firstBatch, { ...selected, id: 3 }];
      await act(async () => useEvtxStore.setState({ records, selectedRecordId: 3, isLoading: false }));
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
      const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} scope={scopeOf(1, 1)} />);
      const three = [RECORD, { ...RECORD, id: 2 }, { ...RECORD, id: 3 }];
      rerender(<EvtxInsightsRail summary={null} records={three} scope={scopeOf(3, 3)} pending />);

      const section = screen.getByLabelText("Operational diagnosis");
      expect(section).toHaveTextContent("Scoped to 1 visible event");
      expect(section).not.toHaveTextContent("Scoped to 3");

      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={three} scope={scopeOf(3, 3)} />);
      expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent(
        "Scoped to 3 visible events",
      );
    });

    it.each(["replacement", "clear"])("retains the committed diagnosis after an abandoned %s render", async (change) => {
      const records = [RECORD, ...firstBatch];
      useEvtxStore.setState({ sourceMode: "live", records });
      const suspended = new Promise<never>(() => {});
      const attempted = vi.fn();
      function Suspend(): never {
        attempted();
        throw suspended;
      }
      const tree = (rail: React.ReactElement, interrupt = false) => (
        <Suspense fallback={null}>
          {rail}
          {interrupt && <Suspend />}
        </Suspense>
      );
      const { rerender } = render(tree(
        <EvtxInsightsRail summary={withGap} records={records} scope={scopeOf(2, 2)} />,
      ));
      const interrupted = change === "replacement"
        ? <EvtxInsightsRail summary={SUMMARY} records={firstBatch} scope={scopeOf(1, 2)} />
        : <EvtxInsightsRail summary={null} records={[]} />;
      await act(async () => {
        startTransition(() => rerender(tree(interrupted, true)));
      });
      expect(attempted).toHaveBeenCalled();
      expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent("Scoped to 2 visible events");

      rerender(tree(<EvtxInsightsRail summary={null} records={[RECORD]} pending />));
      expect(screen.getByRole("status")).toHaveTextContent("Updating diagnosis...");
      const diagnosis = screen.getByLabelText("Operational diagnosis");
      expect(diagnosis).toHaveTextContent("Scoped to 2 visible events");
      expect(diagnosis).toHaveTextContent("1 source coverage gap");
      const ids = screen.getByRole("region", { name: "Top event IDs" });
      expect(ids).toHaveTextContent("1000");
      expect(ids).toHaveTextContent("1001");
    });

    it("keeps partial refresh counts out of the previous diagnosis", () => {
      vi.useFakeTimers();
      try {
        useEvtxStore.setState({ sourceMode: "live" });
        const { rerender } = render(<EvtxInsightsRail summary={SUMMARY} records={[RECORD]} scope={scopeOf(1, 1)} />);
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
        rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={complete} scope={scopeOf(3, 3)} />);
        act(() => void vi.advanceTimersByTime(75));
        expect(screen.getByLabelText("Operational diagnosis")).toHaveTextContent("Scoped to 3 visible events");
        expect(screen.getByRole("region", { name: "Level mix" })).toHaveTextContent("Error 3");
        expect(screen.getByRole("region", { name: "Top event IDs" })).toHaveTextContent("1001");
      } finally {
        vi.useRealTimers();
      }
    });

    it("suppresses the Details callout while a rebuild is pending", async () => {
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
      const { rerender } = await renderDetails(<EvtxInsightsRail summary={evidenceSummary} records={[RECORD]} />);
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
    ] as const)("uses the current visible rows for %s before the cards update", async (name, expectedId) => {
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
        const { rerender } = await renderDetails(<EvtxInsightsRail summary={SUMMARY} records={records} />);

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
      expect([...(useEvtxStore.getState().recordScope?.records ?? [])]).toEqual([second]);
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

    it("links only the submitted event past a hidden and a skipped display twin", async () => {
      const cited = loaded[0];
      const hidden = { ...cited, id: 5 };
      const skipped = { ...cited, id: 6 };
      useEvtxStore.setState({ records: [hidden, skipped, cited] });
      render(<EvtxInsightsRail summary={citation(1)} records={[skipped, cited]} navigationRecords={[cited]} />);
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      const scope = useEvtxStore.getState().recordScope;
      expect(scope?.records.size).toBe(1);
      expect(scope?.records.has(cited)).toBe(true);
      await act(async () => selectRecordAndShowDetails(cited.id));
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();
      for (const twin of [hidden, skipped]) {
        act(() => useEvtxStore.setState({ selectedRecordId: twin.id }));
        expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
      }
    });

    it("withholds both links when a unique display match has no submitted index", async () => {
      render(<EvtxInsightsRail summary={citation(null)} records={loaded} />);
      expect(screen.queryByRole("button", { name: /Filter to/ })).toBeNull();
      await act(async () => selectRecordAndShowDetails(loaded[0].id));
      expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
    });

    it("keeps both finding actions after canceling a source picker with unchanged inputs", async () => {
      render(<EvtxInsightsRail summary={citation(0)} records={loaded} />);
      act(() => { useEvtxStore.getState().beginSourceOpen().finish(); });
      fireEvent.click(screen.getByRole("button", { name: /Filter to 1 event/ }));
      expect(useEvtxStore.getState().recordScope?.records.has(loaded[0])).toBe(true);
      await act(async () => selectRecordAndShowDetails(loaded[0].id));
      expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();
    });

    it("keeps the old citation disabled after a reorder even before pending is published", async () => {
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
        await act(async () => selectRecordAndShowDetails(loaded[0].id));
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

    it("retains the latest session scope after a hidden live arrival during a rebuild", () => {
      const records = loaded.slice(0, 2);
      const scope = { visibleCount: 2, loadedCount: 2, textLogCount: 2 };
      const { rerender } = render(
        <EvtxInsightsRail summary={SUMMARY} records={records} scope={scope} />,
      );
      expect(panelText()).not.toHaveTextContent("Text logs are not scoped.");

      rerender(
        <EvtxInsightsRail summary={SUMMARY} records={records} scope={{ ...scope, loadedCount: 3 }} />,
      );
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");

      rerender(<EvtxInsightsRail summary={null} records={loaded} scope={null} pending />);
      expect(panelText()).toHaveTextContent("Scoped to 2 visible events, 2 open log entries");
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");

      rerender(
        <EvtxInsightsRail
          summary={{ ...SUMMARY }}
          records={loaded}
          scope={{ ...scope, visibleCount: 4, loadedCount: 4 }}
        />,
      );
      expect(panelText()).toHaveTextContent("Scoped to 4 visible events, 2 open log entries");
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
      rerender(
        <EvtxInsightsRail summary={brushed} records={narrowed} scope={{ ...scopeOf(1, 4, 1), textLogsScoped: true }} />,
      );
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
      // A replacement record array cannot update the displayed summary's counts.
      act(() => useEvtxStore.setState({ records: loaded.slice(0, 2) }));
      rerender(<EvtxInsightsRail summary={SUMMARY} records={loaded.slice(0, 2)} scope={scopeOf(2, 2)} />);
      expect(panelText()).toHaveTextContent("Text logs are not scoped.");
      // The next completed session has two loaded events and both are visible.
      rerender(<EvtxInsightsRail summary={{ ...SUMMARY }} records={loaded.slice(0, 2)} scope={scopeOf(2, 2, 2)} />);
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
