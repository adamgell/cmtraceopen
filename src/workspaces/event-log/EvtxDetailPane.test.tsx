import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { contrastRatio } from "../../lib/color-contrast";
import { getAllThemes } from "../../lib/themes";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { DiagnosisFinding, EvtxRecord } from "./types";
import type { TimelineItem } from "./unified-timeline";
import { formatClock } from "./evtx-time";
import { buildEvtxVisualTokens, resolveToken } from "./evtx-visual-tokens";

const invoke = vi.hoisted(() => vi.fn());

vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

const { EvtxDetailPane } = await import("./EvtxDetailPane");
const { useEvtxStore } = await import("./evtx-store");
const { sanitizeLayout, useEvtxLayoutStore } = await import("./evtx-layout-store");
const { useMarkerStore } = await import("../../stores/marker-store");
const { evtxMarkerFileKey } = await import("./evtx-marker-adapter");
const { useUiStore } = await import("../../stores/ui-store");

const RECORD: EvtxRecord = {
  id: 1,
  eventRecordId: 42,
  timestamp: "2026-08-22T12:00:00Z",
  timestampEpoch: 1,
  provider: "Example Provider",
  channel: "Application",
  eventId: 100,
  level: "Information",
  computer: "TEST-PC",
  message: "Example event",
  eventData: [],
  rawXml: "<Event />",
  sourceLabel: "Application.evtx",
  activityId: "activity-1",
  userId: "user-42",
  userSid: "S-1-5-21-1000",
};

describe("EvtxDetailPane correlation identity", () => {
  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    useEvtxStore.getState().reset();
    useEvtxStore.setState({
      records: [RECORD],
      selectedRecordId: RECORD.id,
    });
    useMarkerStore.setState({
      markersByFile: new Map(),
      loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]),
    });
  });

  it("labels archive line 42 separately from genuine Event ID zero", async () => {
    const label = "evidence.zip::logs/AppIntent.log";
    const event = { ...RECORD, eventId: 0 };
    const log: EvtxRecord = {
      ...event, id: 2, originKind: "log", sourceLabel: label, channel: label,
      eventRecordIdText: "42", eventData: [{ name: "Line", value: "42" }], rawXml: "",
    };
    useEvtxStore.setState({ records: [event, log], selectedRecordId: log.id });
    await act(async () => { render(<EvtxDetailPane />); });
    expect.soft(screen.queryByText("Event 0")).toBeNull();
    expect.soft(screen.queryByText("Line 42")).toBeInTheDocument();
    expect(screen.getByText("Source:").parentElement).toHaveTextContent(label);
    await act(async () => useEvtxStore.getState().setSelectedRecordId(event.id));
    expect(screen.getByText("Event 0")).toBeInTheDocument();
  });

  it("renders the event user identifier separately from the security identifier", () => {
    render(<EvtxDetailPane />);

    expect(screen.getByText("Correlation identity")).toBeInTheDocument();
    expect(screen.getByText("User ID")).toBeInTheDocument();
    expect(screen.getByText("user-42")).toBeInTheDocument();
    expect(screen.getAllByText(/User SID/)).toHaveLength(1);
    expect(screen.getByText("S-1-5-21-1000")).toBeInTheDocument();
  });

  it("keeps a SID-only value in metadata instead of presenting it as correlation identity", () => {
    useEvtxStore.setState({
      records: [{ ...RECORD, activityId: undefined, userId: undefined }],
    });

    render(<EvtxDetailPane />);

    expect(screen.queryByText("Correlation identity")).not.toBeInTheDocument();
    expect(screen.getAllByText(/User SID/)).toHaveLength(1);
    expect(screen.getByText("S-1-5-21-1000")).toBeInTheDocument();
  });
});

describe("EvtxDetailPane error codes", () => {
  const mention = (overrides: Record<string, unknown>) => ({
    start: 0,
    end: 10,
    codeHex: "0x80070005",
    codeDecimal: "-2147024891",
    description: "",
    category: "",
    outcome: null,
    known: false,
    ...overrides,
  });

  beforeEach(() => {
    invoke.mockReset();
    useUiStore.setState({ logDetailsFontSize: 14 });
    useEvtxStore.getState().reset();
    useEvtxStore.setState({
      records: [{ ...RECORD, message: "Update failed with 0x80070005" }],
      selectedRecordId: RECORD.id,
    });
    useMarkerStore.setState({
      markersByFile: new Map(),
      loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]),
    });
  });

  it("shows a code the database knows with its meaning", async () => {
    invoke.mockImplementation((command: string) =>
      command === "resolve_error_codes_in_text"
        ? Promise.resolve([
            mention({
              known: true,
              description: "Access is denied.",
              category: "Win32",
              outcome: "failure",
            }),
          ])
        : Promise.resolve(null),
    );

    render(<EvtxDetailPane />);

    expect(
      await screen.findByText("Error codes in this event"),
    ).toBeInTheDocument();
    expect(screen.getByText(/Access is denied\./)).toBeInTheDocument();
    expect(screen.getByText(/Win32/)).toBeInTheDocument();
  });

  it("uses pixel line height for the error code list", async () => {
    invoke.mockImplementation((command: string) =>
      command === "resolve_error_codes_in_text"
        ? Promise.resolve([mention({})])
        : Promise.resolve(null),
    );

    render(<EvtxDetailPane />);

    await screen.findByText("Error codes in this event");
    expect(screen.getByRole("list")).toHaveStyle({ lineHeight: "22px" });
  });

  it("shows Win32 and HRESULT forms separately while deduplicating repeated literals", async () => {
    const message = "Update failed with 0x00000005 and 0x80070005";
    useEvtxStore.setState({
      records: [{ ...RECORD, message, eventData: [{ name: "Error", value: "0x00000005" }] }],
    });
    const win32 = mention({
      start: 19,
      end: 29,
      codeHex: "0x00000005",
      codeDecimal: "5",
      known: true,
      description: "Access is denied.",
      category: "Windows",
      outcome: "failure",
    });
    invoke.mockImplementation((command: string) =>
      command === "resolve_error_codes_in_text"
        ? Promise.resolve([
            win32,
            { ...win32, start: 34, end: 44, codeHex: "0x80070005", codeDecimal: "-2147024891" },
            { ...win32, start: 45, end: 55 },
          ])
        : Promise.resolve(null),
    );

    render(<EvtxDetailPane />);

    await screen.findByText("Error codes in this event");
    const codes = within(screen.getByRole("list"));
    expect(codes.getAllByText("0x00000005")).toHaveLength(1);
    expect(codes.getAllByText("0x80070005")).toHaveLength(1);
    expect(codes.getAllByRole("listitem")).toHaveLength(2);
  });

  it("labels a code the database cannot explain instead of staying silent", async () => {
    invoke.mockImplementation((command: string) =>
      command === "resolve_error_codes_in_text"
        ? Promise.resolve([mention({ codeHex: "0xDEADBEEF", known: false })])
        : Promise.resolve(null),
    );

    render(<EvtxDetailPane />);

    expect(
      await screen.findByText("Error codes in this event"),
    ).toBeInTheDocument();
    expect(screen.getByText("0xDEADBEEF")).toBeInTheDocument();
    expect(screen.getByText("Not in the error database")).toBeInTheDocument();
  });

  it("shows nothing extra when the command reports no codes", async () => {
    invoke.mockResolvedValue([]);

    render(<EvtxDetailPane />);

    expect(screen.getByText("Update failed with 0x80070005")).toBeInTheDocument();
    expect(screen.queryByText("Error codes in this event")).not.toBeInTheDocument();
  });

  it.each(["success", "failure"] as const)("hides the previous event's codes while awaiting lookup %s", async (outcome) => {
    let settleLookup: ((result: ReturnType<typeof mention>[] | Error) => void) | undefined;
    const nextLookup = new Promise<ReturnType<typeof mention>[]>((resolve, reject) => {
      settleLookup = (result) => result instanceof Error ? reject(result) : resolve(result);
    });
    invoke.mockImplementation((command: string, args: { text?: string }) => {
      if (command !== "resolve_error_codes_in_text") return Promise.resolve(null);
      return args.text?.includes("0xDEADBEEF")
        ? nextLookup
        : Promise.resolve([mention({ description: "Previous event failure", known: true })]);
    });
    const second = { ...RECORD, id: 2, message: "Next event 0xDEADBEEF" };
    useEvtxStore.setState({ records: [
      { ...RECORD, message: "Update failed with 0x80070005" }, second,
    ] });
    render(<EvtxDetailPane />);
    expect(await screen.findByText("Previous event failure")).toBeInTheDocument();

    act(() => useEvtxStore.setState({ selectedRecordId: second.id }));
    expect(screen.getByText(second.message)).toBeInTheDocument();
    expect(screen.queryByText("Previous event failure")).not.toBeInTheDocument();
    expect(screen.queryByText("Error codes in this event")).not.toBeInTheDocument();

    if (!settleLookup) throw new Error("lookup promise was not initialized");
    const settle = settleLookup;
    if (outcome === "success") {
      await act(async () => settle([mention({ codeHex: "0xDEADBEEF" })]));
      expect(screen.getByText("0xDEADBEEF")).toBeInTheDocument();
    } else {
      await act(async () => settle(new Error("lookup unavailable")));
      expect(screen.queryByText("Error codes in this event")).not.toBeInTheDocument();
    }
    expect(screen.queryByText("Previous event failure")).not.toBeInTheDocument();
  });
});

describe("EvtxDetailPane rail layout", () => {
  const fields = Array.from({ length: 8 }, (_, index) => ({
    name: `Field${index + 1}`,
    value: `value-${index + 1}`,
  }));
  const FULL: EvtxRecord = {
    ...RECORD,
    level: "Error",
    message: "Installation failed.",
    eventData: fields,
    rawXml: "<Event><System /></Event>",
    processId: 4321,
    threadId: 99,
    task: 7,
    opcode: 2,
    keywords: "0x8000000000000000",
    mapped: [{ property: "PayloadData1", text: "mapped text", complete: true }],
    eventRecordIdText: "88456",
    timestampEpoch: Date.parse("2026-08-22T12:00:00Z"),
  };

  beforeEach(() => {
    invoke.mockReset();
    invoke.mockImplementation(async (command: string) => (command === "load_markers" ? null : []));
    useEvtxStore.getState().reset();
    useEvtxStore.setState({ records: [FULL], selectedRecordId: FULL.id, timeZoneMode: "utc" });
    useEvtxLayoutStore.setState(sanitizeLayout({ railTab: "details" }));
    useMarkerStore.setState({
      markersByFile: new Map(),
      loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]),
    });
  });

  it.each([false, true, "prefix", "partial"] as const)("reads the nearest 12 only for visible timed Details and marks the exact occurrence (ambiguous: %s)", async (ambiguous) => {
    const { T0, eventItem, recordFor } = await import("./evtx-correlation-test-fixtures");
    const reader = await import("./evtx-correlation-window");
    const { DEFAULT_CORRELATION_WINDOW_DEPS, loadCorrelationWindow } = reader;
    const prefix = ambiguous === "prefix" || ambiguous === "partial";
    const limit = ambiguous === "partial" ? 12 : 14;
    const offsets = [-5000, -2000, -1600, -1200, -800, -400, 0, 0, 400, 800, 1200, 1600, 5000];
    if (prefix) offsets.push(5000);
    const status = { sessionId: "00000000-0000-4000-8000-000000000968", revision: 2, totalItems: offsets.length + 1 };
    // The two center occurrences share a stable ID. Only the second is selected.
    const timed = offsets.map((offset, id) => ({
      ...recordFor(id === 7 ? 7 : id + 1), id, timestampEpoch: T0 + offset, message: `message ${id + 1}`,
    }));
    const untimed = { ...recordFor(15), id: timed.length, timestampEpoch: null };
    const loaded = [...timed, untimed];
    const submitted = [untimed, ...timed];
    const items: TimelineItem[] = timed.map((row) => {
      const item = eventItem(row.eventRecordId, row.timestampEpoch, "info", row.message);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      const ordinal = submitted.indexOf(row);
      // Both center rows claim the selected occurrence only in the ambiguous case.
      const inputOrdinal = ambiguous && row.id === 6 ? ordinal + 1 : ordinal;
      return { ...item, origin: { ...item.origin, inputOrdinal } };
    });
    // Separate log input from the AgentExecutor exemplar in evtx-detail-context-model.test.ts.
    const file = "C:\\Logs\\AgentExecutor.log";
    items.splice(12, 0, {
      timestampMs: T0 + 2_000, severity: "info", message: "Starting Powershell Execution",
      origin: { kind: "log", file, source: file, component: "AgentExecutor", line: 19,
        recordId: 19, machine: null, bundle: null },
    });
    const { themeId, logListFontSize } = useUiStore.getState();
    useEvtxStore.setState({ records: loaded, selectedRecordId: 7 });
    useEvtxLayoutStore.getState().setPanel("insights", false);
    const bounded = prefix ? vi.spyOn(reader, "loadCorrelationWindow").mockImplementation(
      input => loadCorrelationWindow({ ...input, limit, maxCalls: 1 }),
    ) : undefined;
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockResolvedValue({
      ...status, startMs: T0 - 5_000, endMs: T0 + 5_000, items: items.slice(0, limit),
      offset: 0, nextOffset: prefix ? limit : null, windowItems: items.length, windowItemsBeforeCenter: 6,
      omittedItems: items.length - limit, serializedBytes: 4_096,
    });
    vi.useFakeTimers();
    const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    try {
      render(<EvtxDetailPane visibleRecords={loaded} submittedRecords={submitted} contextStatus={status} />);
      await settle();
      expect(query).not.toHaveBeenCalled();

      act(() => useEvtxLayoutStore.getState().setPanel("insights", true));
      fireEvent.click(screen.getByRole("tab", { name: "XML" }));
      await settle();
      expect(query).not.toHaveBeenCalled();

      act(() => useEvtxStore.setState({ selectedRecordId: untimed.id }));
      await settle();
      expect(screen.getByRole("tab", { name: "Details" })).toHaveAttribute("aria-selected", "true");
      expect(query).not.toHaveBeenCalled();

      act(() => useEvtxStore.setState({ selectedRecordId: 7 }));
      await settle();
      expect(query).toHaveBeenCalledTimes(1);
      expect(query).toHaveBeenCalledWith(status.sessionId, T0 - 5_000, T0 + 5_000, expect.any(Number));
      const context = screen.getByRole("region", { name: "Context ±5 min" });
      const rows = within(context).getAllByRole("listitem");
      expect(rows).toHaveLength(12);
      if (ambiguous === "partial") {
        expect(within(context).getByText("Partial context. Closer entries may be missing.")).toBeVisible();
        expect(context).not.toHaveTextContent(/nearest 12/i);
        return;
      }
      if (!prefix) {
        expect(within(context).getByText("Showing the nearest 12 entries.")).toBeVisible();
        expect(context).not.toHaveTextContent(/12 of \d+|14 entries in this interval/i);
      }
      const notice = "The selected record could not be identified in this window.";
      if (ambiguous) {
        expect(within(context).queryByRole("listitem", { current: true })).toBeNull();
        expect(within(context).queryByText("Selected")).toBeNull();
        expect(within(context).queryAllByRole("img", { name: /link to selected event/i })).toHaveLength(0);
        expect(context).not.toHaveTextContent(/partial context|could not read context|no timeline entries/i);
        expect(within(context).getByText(notice)).toBeVisible();
        return;
      }
      expect(within(context).queryByText(notice)).toBeNull();
      const selected = within(context).getByRole("listitem", { current: true });
      expect(selected).toBe(rows[6]);
      expect(selected).toBeVisible();
      expect(context).not.toHaveTextContent(/partial|incomplete|may be missing/i);
      const chip = within(selected).getByRole("img", { name: "Windows event" });
      expect(chip).toHaveAttribute("data-chip", "EVT");
      expect(chip).toHaveTextContent("EVT");
      const log = within(rows[11]).getByRole("img", { name: "Text log line" });
      expect(log).toHaveAttribute("data-chip", "LOG");
      expect(log).toHaveTextContent("LOG");
      rows.forEach((row, i) => {
        const item = items[i + 1];
        expect(within(row).getByText(formatClock(item.timestampMs, "utc", true))).toBeVisible();
        expect(within(row).getByText(item.message)).toHaveStyle({ whiteSpace: "nowrap", textOverflow: "ellipsis" });
      });
      for (const theme of getAllThemes()) {
        act(() => useUiStore.setState({ themeId: theme.id }));
        const visuals = buildEvtxVisualTokens(theme);
        expect(selected.style.backgroundColor).toBe(visuals.selection.background);
        expect(selected.style.color).toBe(visuals.selection.foreground);
        expect(selected.style.boxShadow).toBe(`inset 3px 0 0 ${visuals.selection.border}`);
        expect(chip.style.outlineStyle).toBe("solid");
        expect(chip.style.outlineWidth).toBe("1px");
        expect(chip.style.outlineOffset).toBe("-1px");
        expect(chip.style.outlineColor).toBe(visuals.markOutline("selected"));
        expect(contrastRatio(
          resolveToken(chip.style.outlineColor, theme),
          resolveToken(selected.style.backgroundColor, theme),
        ), theme.id).toBeGreaterThanOrEqual(3);
      }
      act(() => useUiStore.setState({ logListFontSize: 11 }));
      expect.soft(within(selected).getByText("message 8")).toHaveStyle({ fontSize: "10px" });

      // Simulate a local clock rollback between the selected event and the log.
      const offset = vi.spyOn(Date.prototype, "getTimezoneOffset").mockImplementation(function (this: Date) {
        return this.getTime() < T0 + 1_000 ? 240 : 300;
      });
      try {
        act(() => useEvtxStore.setState({ timeZoneMode: "local" }));
        expect.soft(selected).toHaveTextContent("UTC-04:00");
        expect.soft(rows[11]).toHaveTextContent("UTC-05:00");
        await settle();
        expect(query).toHaveBeenCalledTimes(1);
      } finally {
        offset.mockRestore();
      }
    } finally {
      act(() => {
        useEvtxStore.setState({ timeZoneMode: "utc" });
        useUiStore.setState({ themeId, logListFontSize });
      });
      bounded?.mockRestore();
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it.each([
    "failed edges", "short edges", "scan limit", "complete pair", "no pair", "pending", "unrequested",
    "failed lookup", "counts only", "scanning", "different revision", "replaced inputs",
    "retained detail", "selected gap", "peer gap", "unrelated gap",
  ] as const)("Details link evidence stays separate from complete nearby context (%s)", async mode => {
    const { DetailLinkDemand } = await import("./EvtxDetailContext");
    const { EvtxCorrelationProvider, UNAVAILABLE_CORRELATION } = await import("./useEvtxCorrelation");
    const { CLEAR_GAPS, T0, eventItem, fixtureEdges, makeCounts, makeData, recordFor, rid } =
      await import("./evtx-correlation-test-fixtures");
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const paired = mode !== "no pair" && mode !== "unrequested";
    const records = [1, 2].map(n => ({ ...recordFor(n), activityId: paired ? "x" : `different-${n}` }));
    const gapId = mode === "selected gap" ? rid(1) : mode === "peer gap" ? rid(2)
      : mode === "unrelated gap" ? rid(3) : null;
    if (mode === "unrelated gap") {
      records.push({ ...recordFor(3), activityId: "other", timestampEpoch: T0 + 360_000 });
    }
    const items = records.map((record, inputOrdinal) => {
      const item = eventItem(record.eventRecordId, record.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      return { ...item, origin: { ...item.origin, inputOrdinal, activityId: record.activityId } };
    });
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: records.length };
    const key = `${status.sessionId}:${status.revision}`;
    const scope = { visibleCount: records.length, loadedCount: records.length, textLogCount: 0, openLogsSourceClipped: true } as const;
    const edges = paired ? fixtureEdges("exactPair") : [];
    const short = mode === "failed edges" || mode === "short edges" ||
      mode === "different revision" || mode === "replaced inputs" || mode === "scanning";
    const limited = mode === "scan limit";
    const demand = {
      key, submitted: records, scope, preview: mode === "retained detail" ? items.slice(0, 1) : items,
      observeWindow: vi.fn(), request: vi.fn(),
      edgePreview: short || mode === "pending" ? undefined : edges,
    };
    const data = mode === "unrequested" ? UNAVAILABLE_CORRELATION
      : mode === "pending" ? { ...UNAVAILABLE_CORRELATION, stage: "pending" as const }
      : mode === "retained detail" ? {
        ...makeData({
          builtFor: `${status.sessionId}:1`, items, edges, updating: true, stage: "edgesOnly", error: "Lookup failed",
          scope: { visibleCount: 2, loadedCount: 2, textLogCount: 0, textLogsTimeClipped: true },
          counts: makeCounts({ builtFor: key, items: [], edges }),
        }),
        inputRecords: [...records], duplicateOriginIds: new Set<string>(),
      }
      : {
        ...makeData({
          builtFor: mode === "different revision" ? key + "-old" : key, scope, items, edges,
          gaps: gapId ? { ...CLEAR_GAPS, originIds: new Set([gapId]) } : CLEAR_GAPS,
          stage: mode === "failed lookup" || mode === "counts only" ? "edgesOnly" : mode === "scanning" ? "scanning" : "ready",
          hasItems: mode !== "failed lookup" && mode !== "counts only" && mode !== "scanning",
          totalEdges: edges.length + (short ? 1 : 0),
          edgeState: { error: mode === "failed edges" ? "Edge page unavailable" : null },
          scan: limited ? { state: "incomplete", stoppedBy: "budget" } : {},
          unplaced: { scanComplete: !limited },
        }),
        inputRecords: mode === "replaced inputs" ? [...records] : records, duplicateOriginIds: new Set<string>(),
        error: mode === "failed lookup" ? "Lookup failed" : null,
      };
    useEvtxStore.setState({ records, selectedRecordId: 1 });
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => ({
        ...status, sessionId, startMs, endMs, items: items.slice(0, 2), offset: 0, nextOffset: null,
        windowItems: 2, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 1_024,
      }),
    );
    vi.useFakeTimers();
    try {
      render(<EvtxCorrelationProvider value={data}>
        <DetailLinkDemand.Provider value={demand}>
          <EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status} />
        </DetailLinkDemand.Provider>
      </EvtxCorrelationProvider>);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      const region = screen.getByRole("region", { name: "Context ±5 min" });
      const context = within(region);
      expect(demand.request).toHaveBeenCalledWith(rid(1), new Set([rid(2)]));
      expect(context.getAllByRole("listitem")).toHaveLength(2);
      expect(context.getByRole("listitem", { current: true })).toHaveTextContent("message 1");
      expect(context.getByText("message 2")).toBeVisible();
      expect(context.getByText("The source filter excluded open text log entries.")).toBeVisible();
      expect(region).not.toHaveTextContent(/partial context|closer entries may be missing|no links?|not linked|links and strengths/i);
      expect(region).not.toHaveTextContent(/limited to the active time range/i);
      if (mode === "complete pair" || mode === "unrelated gap") {
        expect(context.getByRole("img", { name: "Exact link to selected event" })).toBeVisible();
      } else expect(context.queryByRole("img", { name: /link to selected event/i })).toBeNull();
      const warning = context.queryByText(/link information is incomplete/i);
      if (limited || mode === "failed edges" || mode === "short edges" || mode === "failed lookup" ||
        mode === "retained detail" || mode === "selected gap" || mode === "peer gap") {
        expect(warning).toBeVisible();
      } else expect(warning).toBeNull();
    } finally {
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it("discloses unread sources in complete Details context without rereading the window", async () => {
    const { T0, eventItem, recordFor } = await import("./evtx-correlation-test-fixtures");
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const records = [0, 180_000].map((offset, i) => ({ ...recordFor(i + 1), timestampEpoch: T0 + offset }));
    const items = records.map((record, inputOrdinal) => {
      const item = eventItem(record.eventRecordId, record.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      return { ...item, origin: { ...item.origin, inputOrdinal } };
    });
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: 2 };
    const previous = useEvtxStore.getState();
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => {
        const rows = items.filter(item => item.timestampMs <= endMs);
        return {
          ...status, sessionId, startMs, endMs, items: rows, offset: 0, nextOffset: null,
          windowItems: rows.length, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 1_024,
        };
      },
    );
    vi.useFakeTimers();
    let view: ReturnType<typeof render> | undefined;
    try {
      useEvtxStore.setState({
        sourceMode: "live", records, selectedRecordId: records[0].id,
        coverageDetails: [{ source: "Security", kind: "accessDenied", unreadChannel: "Security", reason: "Access denied" }],
      });
      view = render(<EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      const reads = query.mock.calls.length;
      const note = "Some sources were not fully read, so entries may be missing from this window.";
      for (const denied of [true, false]) {
        if (!denied) {
          act(() => useEvtxStore.setState({ coverageDetails: [] }));
          await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
        }
        const region = screen.getByRole("region", { name: "Context ±5 min" });
        const context = within(region);
        expect(context.getAllByRole("listitem")).toHaveLength(2);
        expect(context.getByRole("listitem", { current: true })).toHaveTextContent("message 1");
        expect(context.getByText("message 2")).toBeVisible();
        expect(context.queryByRole("img", { name: /link to selected event/i })).toBeNull();
        expect(region).not.toHaveTextContent(/partial context|could not read context|link information is incomplete/i);
        if (denied) expect(context.getByText(note, { exact: false })).toBeVisible();
        else expect(region).not.toHaveTextContent(note);
        expect(query).toHaveBeenCalledTimes(reads);
      }
    } finally {
      view?.unmount();
      useEvtxStore.setState(previous);
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it.each([false, true])("opens the full correlation timeline from Details with Enter without linking nearby events (Not placed open: %s)", async (unplacedOpen) => {
    const { EvtxViewBar } = await import("./EvtxViewBar");
    const { useEvtxCorrelationStore } = await import("./evtx-correlation-store");
    const { eventItem, recordFor } = await import("./evtx-correlation-test-fixtures");
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const records = [recordFor(1), recordFor(2)];
    const items = records.map((record, inputOrdinal) => {
      const item = eventItem(record.eventRecordId, record.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      return { ...item, origin: { ...item.origin, inputOrdinal } };
    });
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: 2 };
    const previous = useEvtxStore.getState();
    const layout = useEvtxLayoutStore.getState();
    const selection = useEvtxCorrelationStore.getState();
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => ({
        ...status, sessionId, startMs, endMs, items, offset: 0, nextOffset: null,
        windowItems: 2, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 1_024,
      }),
    );
    vi.useFakeTimers();
    let view: ReturnType<typeof render> | undefined;
    try {
      useEvtxStore.setState({ records, selectedRecordId: records[0].id });
      layout.setActiveView("table");
      selection.selectChain("previous-chain");
      if (unplacedOpen) selection.showUnplaced();
      expect(useEvtxCorrelationStore.getState().unplacedOpen).toBe(unplacedOpen);
      view = render(<>
        <EvtxViewBar nowEpoch={records[1].timestampEpoch} />
        <EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status} />
      </>);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
      const rows = context.getAllByRole("listitem");
      expect(rows).toHaveLength(2);
      expect(context.queryByText(/nearest 12/i)).toBeNull();
      expect(context.getByRole("listitem", { current: true })).toBe(rows[0]);
      for (const row of rows) {
        expect(within(row).getAllByRole("img")).toEqual([within(row).getByRole("img", { name: "Windows event" })]);
        expect(within(row).queryByRole("link")).toBeNull();
      }
      const tab = screen.getByRole("tab", { name: "Correlation", selected: false });
      const open = context.getByRole("button", { name: "Open full correlation timeline" });
      expect(open).toBeInstanceOf(HTMLButtonElement);
      expect(open).toBeEnabled();
      act(() => open.focus());
      expect(open).toHaveFocus();
      const enter = { key: "Enter", code: "Enter" };
      // jsdom omits the native button's default keyboard click.
      if (fireEvent.keyDown(open, enter)) fireEvent.click(open, { detail: 0 });
      fireEvent.keyUp(document.activeElement ?? open, enter);
      expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
      expect(tab).toHaveAttribute("aria-selected", "true");
      expect(tab).toHaveFocus();
      expect(useEvtxCorrelationStore.getState()).toMatchObject({ selectedChainId: "previous-chain", unplacedOpen: false });
      expect(useEvtxStore.getState().selectedRecordId).toBe(records[0].id);
    } finally {
      view?.unmount();
      act(() => {
        useEvtxStore.setState(previous);
        useEvtxLayoutStore.setState(layout);
        useEvtxCorrelationStore.setState(selection);
      });
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it.each([
    [false, false], [true, false], [false, true], [true, true],
  ] as const)("reports selection identity independently of partial context (failed continuation: %s, identified: %s)", async (failed, identified) => {
    const { T0, eventItem, recordFor } = await import("./evtx-correlation-test-fixtures");
    const reader = await import("./evtx-correlation-window");
    const { loadCorrelationWindow, DEFAULT_CORRELATION_WINDOW_DEPS } = reader;
    const records = [0, 0, 1_000, 2_000].map((offset, id) => ({
      ...recordFor(id === 0 ? 1 : id), id, timestampEpoch: T0 + offset,
    }));
    const items = records.slice(0, 3).map((row) => {
      const item = eventItem(row.eventRecordId, row.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      // The two center rows compete for the selected ordinal only when identity is ambiguous.
      const inputOrdinal = !identified && row.id === 0 ? 1 : row.id;
      return { ...item, origin: { ...item.origin, inputOrdinal } };
    });
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: records.length };
    useEvtxStore.setState({ records, selectedRecordId: 1 });
    const bounded = vi.spyOn(reader, "loadCorrelationWindow").mockImplementation(
      input => loadCorrelationWindow({ ...input, limit: 3, maxCalls: failed ? 2 : 1 }),
    );
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockResolvedValueOnce({
      ...status, startMs: T0 - 5_000, endMs: T0 + 5_000, items, offset: 0, nextOffset: 3,
      windowItems: 4, windowItemsBeforeCenter: 0, omittedItems: 1, serializedBytes: 1_024,
    });
    const continuation = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryTimelinePage")
      .mockRejectedValue(new Error("Continuation unavailable"));
    vi.useFakeTimers();
    try {
      render(<EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
      const rows = context.getAllByRole("listitem");
      expect(continuation).toHaveBeenCalledTimes(failed ? 1 : 0);
      expect(rows).toHaveLength(3);
      expect(context.queryByText(/nearest 12/i)).toBeNull();
      expect(context.getByText(failed
        ? "Partial context. The read failed and closer entries may be missing."
        : "Partial context. Closer entries may be missing.")).toBeVisible();
      expect(context.queryByRole("listitem", { current: true })).toBe(identified ? rows[1] : null);
      expect(context.getByText(failed
        ? "1 entry unread within ±5 s. Read failed."
        : "1 entry unread within ±5 s. Request limit reached.")).toBeVisible();
      const notice = "The selected record could not be identified in this window.";
      if (identified) expect(context.queryByText(notice)).toBeNull();
      else expect(context.getByText(notice)).toBeVisible();
    } finally {
      bounded.mockRestore();
      query.mockRestore();
      continuation.mockRestore();
      vi.useRealTimers();
    }
  });

  it.each([false, true])("reports the complete retained interval when widening stops (failed wider read: %s)", async failed => {
    const { T0, eventItem, recordFor } = await import("./evtx-correlation-test-fixtures");
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const records = [0, 180_000].map((offset, ordinal) => ({
      ...recordFor(ordinal + 1), timestampEpoch: T0 + offset,
    }));
    const item = eventItem(1, T0);
    if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
    const items = [{ ...item, origin: { ...item.origin, inputOrdinal: 0 } }];
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: 2 };
    useEvtxStore.setState({ records, selectedRecordId: 1 });
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => {
        if (failed && endMs > T0 + 5_000) throw new Error("Wider read unavailable");
        return {
          ...status, sessionId, startMs, endMs, items, offset: 0, nextOffset: null,
          windowItems: 1, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 8 * 1024 * 1024,
        };
      },
    );
    vi.useFakeTimers();
    try {
      render(<EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
      const widths = query.mock.calls.map(([, , endMs]) => endMs - T0);
      if (failed) expect([...new Set(widths)]).toEqual([5_000, 30_000]);
      else expect(widths).toEqual([5_000, 30_000, 120_000]);
      const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
      expect(context.getAllByRole("listitem")).toHaveLength(1);
      expect(context.getByRole("listitem", { current: true })).toBeVisible();
      expect(context.queryByText(/closer entries may be missing|the read failed|could not read context/i)).toBeNull();
      expect(context.getByText(failed
        ? "Read all entries within ±5 s. Wider read failed."
        : "Read all entries within ±2 min. Data limit reached.")).toBeVisible();
      expect(context.queryByText(/1 entry unread/i)).toBeNull();
    } finally {
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it.each(["verified", "disputed", "different time"])("centers Details on a Windows event with only a UTC timestamp (%s)", async mode => {
    const { eventItem, recordFor } = await import("./evtx-correlation-test-fixtures");
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const first = recordFor(1);
    const selected = recordFor(2);
    const center = selected.timestampEpoch;
    const records = [first, { ...selected, timestamp: new Date(center).toISOString(), timestampEpoch: null }];
    const items = [eventItem(1, first.timestampEpoch), eventItem(2, mode === "different time" ? center + 1 : center)]
      .map((item, inputOrdinal) => {
        if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
        return { ...item, origin: { ...item.origin, inputOrdinal } };
      });
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: 2 };
    useEvtxStore.setState({ records, selectedRecordId: selected.id });
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => ({
        ...status, sessionId, startMs, endMs, items, offset: 0, nextOffset: null,
        windowItems: 2, windowItemsBeforeCenter: 1, omittedItems: 0, serializedBytes: 1_024,
      }),
    );
    vi.useFakeTimers();
    try {
      render(<EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status}
        disputedOrdinals={new Set(mode === "disputed" ? [1] : [])} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      expect(query).toHaveBeenLastCalledWith(status.sessionId, center - 300_000, center + 300_000, expect.any(Number));
      const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
      expect(context.getAllByRole("listitem")).toHaveLength(2);
      if (mode === "verified") {
        const current = context.getByRole("listitem", { current: true });
        expect(current).toHaveTextContent(selected.message);
        expect(within(current).getByText("0 ms")).toBeVisible();
      } else {
        expect(context.queryByRole("listitem", { current: true })).toBeNull();
        expect(context.getByText(/selected record could not be identified/i)).toBeVisible();
      }
      expect(context.queryByRole("img", { name: /link to selected event/i })).toBeNull();
    } finally {
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it("shows the recovered Windows UTC time beside the computer in Details", () => {
    useEvtxStore.setState({ records: [{ ...RECORD, timestampEpoch: null }] });
    render(<EvtxDetailPane />);
    const metadata = within(screen.getByText("· TEST-PC"));
    expect(metadata.getByText("2026-08-22 12:00:00.000")).toBeVisible();
  });

  it.each([
    ["untimed event", ""],
    ["unknown offset", RECORD.timestamp.replace("Z", "-00:00")],
    ["invalid calendar date", "2026-02-30T12:00:00Z"],
    ["archived log line", RECORD.timestamp],
  ])("keeps general navigation without a context read for a null epoch and %s", async (kind, timestamp) => {
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const archive: Partial<EvtxRecord> = kind === "archived log line" ? {
      originKind: "log", eventId: 0, eventRecordIdText: "42", eventData: [{ name: "Line", value: "42" }], rawXml: "",
    } : {};
    const records = [{ ...RECORD, ...archive, timestamp, timestampEpoch: null }];
    const status = { sessionId: "00000000-0000-4000-8000-000000000843", revision: 2, totalItems: 1 };
    useEvtxStore.setState({ records, selectedRecordId: RECORD.id });
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockRejectedValue(new Error("Unexpected read"));
    vi.useFakeTimers();
    try {
      render(<EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      expect(query).not.toHaveBeenCalled();
      const metadata = within(screen.getByText("· TEST-PC"));
      expect(metadata.getByText(kind === "archived log line" ? timestamp : "Time unavailable")).toBeVisible();
      const context = within(screen.getByRole("region", { name: "Context ±5 min" }));
      expect(context.getByText(/no usable timestamp/i)).toBeVisible();
      expect(context.queryByRole("listitem")).toBeNull();
      expect(context.queryByRole("img", { name: /link to selected event/i })).toBeNull();
      const open = context.getByRole("button", { name: "Open full correlation timeline" });
      expect(open).toBeEnabled();
      expect(open).not.toHaveAttribute("aria-disabled", "true");
    } finally {
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it("reports a context read error when the window contradicts the published session total", async () => {
    const { recordFor } = await import("./evtx-correlation-test-fixtures");
    const { DEFAULT_CORRELATION_WINDOW_DEPS } = await import("./evtx-correlation-window");
    const status = { sessionId: "00000000-0000-4000-8000-000000000968", revision: 2, totalItems: 14 };
    const records = Array.from({ length: status.totalItems }, (_, i) => recordFor(i + 1));
    useEvtxStore.setState({ records, selectedRecordId: 7 });
    const query = vi.spyOn(DEFAULT_CORRELATION_WINDOW_DEPS, "queryWindow").mockImplementation(
      async (sessionId, startMs, endMs) => ({
        sessionId, revision: status.revision, startMs, endMs, items: [], offset: 0, nextOffset: null,
        totalItems: 0, windowItems: 0, windowItemsBeforeCenter: 0, omittedItems: 0, serializedBytes: 256,
      }),
    );
    vi.useFakeTimers();
    try {
      render(<EvtxDetailPane visibleRecords={records} submittedRecords={records} contextStatus={status} />);
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
      expect(query).toHaveBeenCalled();
      const context = screen.getByRole("region", { name: "Context ±5 min" });
      expect(context).toHaveTextContent("Could not read context.");
      expect(context).not.toHaveTextContent("The selected record could not be identified in this window.");
      expect(context).not.toHaveTextContent("No timeline entries");
      expect(within(context).queryAllByRole("listitem")).toHaveLength(0);
    } finally {
      query.mockRestore();
      vi.useRealTimers();
    }
  });

  it("shows the summary header, the message and the time with the computer", () => {
    render(<EvtxDetailPane />);

    const region = screen.getByRole("region", { name: "Event log details" });
    expect(within(region).getByText("Event 100")).toBeInTheDocument();
    expect(within(region).getByText("Error")).toBeInTheDocument();
    expect(within(region).getByText("Installation failed.")).toBeInTheDocument();
    expect(within(region).getByText("2026-08-22 12:00:00.000")).toBeInTheDocument();
    expect(region).toHaveTextContent("\u00b7 TEST-PC");
  });

  it("lays out the definition grid with each field once", () => {
    render(<EvtxDetailPane />);

    for (const term of ["Channel", "Provider", "Record ID", "Process", "User SID"]) {
      expect(screen.getAllByText(term)).toHaveLength(1);
    }
    expect(screen.getByText("88456")).toBeInTheDocument();
    expect(screen.getByText("PID 4321 \u00b7 TID 99")).toBeInTheDocument();
    expect(screen.getByText("S-1-5-21-1000")).toBeInTheDocument();
  });

  it("reports an absent XML ID as unavailable", () => {
    useEvtxStore.setState({ records: [{ ...FULL, eventRecordId: 0, eventRecordIdText: null }] });
    render(<EvtxDetailPane />);
    const term = screen.getByText("Record ID");
    expect(term.nextElementSibling).toHaveTextContent("Unavailable");
  });

  it("previews six EventData fields and reveals the rest on request", () => {
    render(<EvtxDetailPane />);

    expect(screen.getByText("Field6")).toBeInTheDocument();
    expect(screen.queryByText("Field7")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show all 8" }));
    expect(screen.getByText("Field8")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show fewer" }));
    expect(screen.queryByText("Field7")).not.toBeInTheDocument();
  });

  it("offers no Show all when everything already fits the preview", () => {
    useEvtxStore.setState({ records: [{ ...FULL, eventData: fields.slice(0, 3) }] });
    render(<EvtxDetailPane />);

    expect(screen.queryByRole("button", { name: /Show all/ })).not.toBeInTheDocument();
  });

  it("keeps every earlier section reachable: identity, mapped fields, metadata and markers", () => {
    useEvtxStore.setState({ records: [{ ...FULL, sessionId: "session-9" }] });
    render(<EvtxDetailPane />);

    expect(screen.getByText("Correlation identity")).toBeInTheDocument();
    expect(screen.getByText("session-9")).toBeInTheDocument();
    expect(screen.getByText("Mapped fields")).toBeInTheDocument();
    expect(screen.getByText("mapped text")).toBeInTheDocument();
    for (const label of ["Source:", "Task:", "Opcode:", "Keywords:"]) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
    expect(document.querySelector("[data-evtx-marker-key]")).not.toBeNull();
  });

  it("switches between the Details and XML sub-tabs and resets on another record", () => {
    render(<EvtxDetailPane />);

    const tabs = screen.getByRole("tablist", { name: "Event detail view" });
    expect(within(tabs).getAllByRole("tab")).toHaveLength(2);
    expect(within(tabs).getByRole("tab", { name: "Details" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.queryByLabelText("Raw event XML")).not.toBeInTheDocument();

    fireEvent.click(within(tabs).getByRole("tab", { name: "XML" }));
    expect(screen.getByLabelText("Raw event XML")).toHaveTextContent(FULL.rawXml);
    expect(screen.queryByText("Installation failed.")).not.toBeInTheDocument();

    act(() =>
      useEvtxStore.setState({
        records: [FULL, { ...FULL, id: 2 }],
        selectedRecordId: 2,
      }),
    );
    expect(screen.queryByLabelText("Raw event XML")).not.toBeInTheDocument();
    expect(screen.getByText("Installation failed.")).toBeInTheDocument();
  });

  it("keeps XML and expanded EventData when a live merge renumbers the selected event", () => {
    const selected = { ...FULL, id: 0 };
    useEvtxStore.setState({ records: [selected], selectedRecordId: selected.id });
    render(<EvtxDetailPane />);
    fireEvent.click(screen.getByRole("button", { name: "Show all 8" }));
    fireEvent.click(screen.getByRole("tab", { name: "XML" }));

    if (selected.timestampEpoch == null) throw new Error("Expected a dated selection");
    const older = { ...RECORD, id: 0, timestampEpoch: selected.timestampEpoch - 1000 };
    act(() => {
      selected.id = 1;
      useEvtxStore.setState({ records: [older, selected], selectedRecordId: selected.id });
    });

    expect.soft(screen.queryByLabelText("Raw event XML")).toHaveTextContent(FULL.rawXml);
    fireEvent.click(screen.getByRole("tab", { name: "Details" }));
    expect(screen.getByText("Field8")).toBeInTheDocument();
  });

  it("resets XML and expanded EventData when another observation takes the same grid ID", () => {
    render(<EvtxDetailPane />);
    fireEvent.click(screen.getByRole("button", { name: "Show all 8" }));
    fireEvent.click(screen.getByRole("tab", { name: "XML" }));

    const replacement = { ...FULL, message: RECORD.message, rawXml: RECORD.rawXml };
    act(() => useEvtxStore.setState({ records: [replacement] }));

    expect.soft(screen.queryByLabelText("Raw event XML")).toBeNull();
    expect.soft(screen.queryByText(replacement.message)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show all 8" })).toHaveAttribute("aria-expanded", "false");
  });

  it("closes: clears the selection and returns the rail to Insights", () => {
    render(<EvtxDetailPane />);

    fireEvent.click(screen.getByRole("button", { name: "Close details" }));

    expect(useEvtxStore.getState().selectedRecordId).toBeNull();
    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
  });
});

describe("EvtxDetailPane rail extras", () => {
  const rec = (id: number, overrides: Partial<EvtxRecord> = {}): EvtxRecord => ({
    ...RECORD,
    id,
    sourceLabel: "C:\\Users\\examiner\\Downloads\\Application.evtx",
    eventRecordId: 500 + id,
    timestampEpoch: Date.parse("2026-08-22T12:00:00Z") + id * 60_000,
    ...overrides,
  });
  const records = [rec(0), rec(1), rec(2)];

  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue(null);
    useEvtxStore.getState().reset();
    useEvtxStore.setState({
      records,
      selectedRecordId: 1,
      timeZoneMode: "utc",
      timeWindow: "all",
      sortField: "time",
      sortDirection: "asc",
    });
    useEvtxLayoutStore.setState(sanitizeLayout({ railTab: "details" }));
    useMarkerStore.setState({
      markersByFile: new Map(),
      loadingFiles: new Set([evtxMarkerFileKey(RECORD.sourceLabel)]),
    });
  });

  it("moves through the visible records in grid order with Previous and Next", () => {
    render(<EvtxDetailPane visibleRecords={records} />);

    fireEvent.click(screen.getByRole("button", { name: "Next event" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
    expect(screen.getByRole("button", { name: "Next event" })).toHaveAttribute("aria-disabled", "true");

    fireEvent.click(screen.getByRole("button", { name: "Previous event" }));
    fireEvent.click(screen.getByRole("button", { name: "Previous event" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(0);
    expect(screen.getByRole("button", { name: "Previous event" })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
  });

  it.each([
    ["Previous event", 2],
    ["Next event", 3],
  ] as const)("uses the renumbered neighbor for %s with unchanged visible membership", (name, expectedId) => {
    const selected = rec(0, { eventId: 200 });
    const previous = rec(1, { eventId: 100 });
    const next = rec(2, { eventId: 300 });
    const visible = [selected, previous, next];
    useEvtxStore.setState({ records: visible, selectedRecordId: selected.id, sortField: "eventId" });
    render(<EvtxDetailPane visibleRecords={visible} />);

    // A filtered-out tail event sorts after the selection in storage, before both neighbors.
    if (selected.timestampEpoch == null) throw new Error("Expected a dated selection");
    const hidden = rec(1, {
      eventRecordId: 900,
      timestampEpoch: selected.timestampEpoch + 1000,
      eventId: 150,
    });
    act(() => {
      previous.id = 2;
      next.id = 3;
      useEvtxStore.setState({ records: [selected, hidden, previous, next] });
    });

    fireEvent.click(screen.getByRole("button", { name }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(expectedId);
  });

  it("follows the grid's sort direction", () => {
    useEvtxStore.setState({ sortDirection: "desc" });
    render(<EvtxDetailPane visibleRecords={records} />);

    fireEvent.click(screen.getByRole("button", { name: "Next event" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(0);
  });

  it("disables both when the selection is not among the visible records", () => {
    render(<EvtxDetailPane visibleRecords={[records[0]]} />);
    expect(screen.getByRole("button", { name: "Next event" })).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("button", { name: "Previous event" })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
  });

  it("keeps focus on the button that disables itself at the end of the list", () => {
    render(<EvtxDetailPane visibleRecords={records} />);
    const next = screen.getByRole("button", { name: "Next event" });
    next.focus();

    fireEvent.click(next);

    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
    expect(next).toHaveAttribute("aria-disabled", "true");
    expect(next).toHaveFocus();
    // A disabled-but-focusable button does nothing when activated again.
    fireEvent.click(next);
    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
  });

  it("navigates grouped events even if the same group is collapsed in Table", () => {
    const rows = [rec(1, { provider: "Q" }), rec(3, { provider: "Q" })];
    useEvtxStore.setState({
      records: rows,
      selectedRecordId: 1,
      groupBy: ["provider"],
      collapsedGroups: new Set(["/provider=Q"]),
    });
    useEvtxLayoutStore.getState().setActiveView("grouped");
    render(<EvtxDetailPane visibleRecords={rows} />);

    fireEvent.click(screen.getByRole("button", { name: "Next event" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(3);
    fireEvent.click(screen.getByRole("button", { name: "Previous event" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(1);

    act(() => useEvtxLayoutStore.getState().setActiveView("table"));
    expect(screen.getByRole("button", { name: "Next event" })).toHaveAttribute("aria-disabled", "true");
  });

  it("walks the rendered rows: grouped, with the records of a collapsed group skipped", () => {
    // Providers by time: P0 (0), Q (1), P0 (2), Q (3). Grouped by provider: P0 [0, 2], Q [1, 3].
    const mixed = [
      rec(0, { provider: "P0" }),
      rec(1, { provider: "Q" }),
      rec(2, { provider: "P0" }),
      rec(3, { provider: "Q" }),
    ];
    useEvtxStore.setState({ records: mixed, selectedRecordId: 0, groupBy: ["provider"] });
    const { rerender } = render(<EvtxDetailPane visibleRecords={mixed} />);

    fireEvent.click(screen.getByRole("button", { name: "Next event" }));
    expect(useEvtxStore.getState().selectedRecordId).toBe(2);
    fireEvent.click(screen.getByRole("button", { name: "Next event" }));
    // Time order would say record 3; the grid renders Q's group after P0's, so this is record 1.
    expect(useEvtxStore.getState().selectedRecordId).toBe(1);

    // Collapse Q: its records have no rows, so Next stops after P0's.
    act(() =>
      useEvtxStore.setState({
        collapsedGroups: new Set(["/provider=Q"]),
        selectedRecordId: 2,
      }),
    );
    rerender(<EvtxDetailPane visibleRecords={mixed} />);
    expect(screen.getByRole("button", { name: "Next event" })).toHaveAttribute(
      "aria-disabled",
      "true",
    );
    // Expanded again, Next continues into the second group.
    act(() => useEvtxStore.setState({ collapsedGroups: new Set() }));
    rerender(<EvtxDetailPane visibleRecords={mixed} />);
    expect(screen.getByRole("button", { name: "Next event" })).not.toHaveAttribute("aria-disabled");
  });

  it("sizes the header buttons at 24 px", () => {
    render(<EvtxDetailPane visibleRecords={records} />);
    expect(screen.getByRole("button", { name: "Next event" })).toHaveStyle({
      width: "24px",
      height: "24px",
    });
  });

  it.each(["Windows event", "archived log line"])("explains an undated %s without showing epoch zero", async (kind) => {
    const label = "evidence.zip::logs/AppIntent.log";
    const archive: Partial<EvtxRecord> = kind === "archived log line" ? {
      originKind: "log", sourceLabel: label, channel: label, eventId: 0,
      eventRecordIdText: "42", eventData: [{ name: "Line", value: "42" }], rawXml: "",
    } : {};
    const undated = [rec(1, { ...archive, timestamp: "", timestampEpoch: null })];
    useEvtxStore.setState({ records: undated });
    await act(async () => { render(<EvtxDetailPane visibleRecords={undated} />); });
    const context = screen.getByRole("region", { name: "Context ±5 min" });
    expect(context).toHaveTextContent("This record has no usable timestamp");
    expect(context).not.toHaveTextContent(/this event/i);
    expect(screen.getByRole("region", { name: "Event log details" })).not.toHaveTextContent(
      "1970-01-01 00:00:00.000",
    );
  });

  it("withholds Same ID for a missing Event ID and shows one occurrence for genuine zero", () => {
    const rows = [
      rec(0, { eventId: 0, message: "" }),
      rec(1, { eventId: 0, eventIdMissing: true, message: "" }),
    ];
    useEvtxStore.setState({ records: rows, selectedRecordId: 1 });
    render(<EvtxDetailPane visibleRecords={rows} />);
    expect.soft(screen.queryByText("(no event ID)")).toBeInTheDocument();
    expect.soft(screen.queryByRole("group", { name: "Same ID" })).toBeNull();
    act(() => useEvtxStore.getState().setSelectedRecordId(0));
    expect(screen.getByText("Event 0")).toBeInTheDocument();
    expect(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent(/(?:^|\D)1 occurrence\b/);
  });

  it("counts same ID and provider occurrences, never binning a record without a timestamp", () => {
    const withBad = [...records, rec(3, { timestampEpoch: null }), rec(4, { provider: "Other" })];
    useEvtxStore.setState({ records: withBad });
    render(<EvtxDetailPane visibleRecords={withBad} />);

    const card = screen.getByRole("group", { name: "Same ID" });
    expect(card).toHaveTextContent("Same ID in visible events");
    expect(card).not.toHaveTextContent(/visible events,/);
    expect(card).toHaveTextContent("4 occurrences");
    expect(card).toHaveTextContent("first 2026-08-22 12:00:00.000");
    const svg = card.querySelector("svg") as SVGElement;
    expect(svg).toHaveAttribute("aria-hidden", "true");
    expect(svg).toHaveStyle({ height: "22px" });
    // 24 bins, and only the three timestamped matches are drawn.
    expect(svg.getAttribute("viewBox")).toBe("0 0 24 22");
    expect(svg.querySelectorAll("rect")).toHaveLength(3);
  });

  it("counts only the visible records: a filter that hides same-ID records lowers the count", () => {
    const all = [rec(0), rec(1, { level: "Error" }), rec(2, { level: "Error" })];
    useEvtxStore.setState({ records: all });
    const { rerender } = render(<EvtxDetailPane visibleRecords={all} />);
    expect(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent("3 occurrences");

    // The level filter hides the first record, so the pane receives the narrower visible set.
    rerender(<EvtxDetailPane visibleRecords={all.slice(1)} />);
    expect(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent("2 occurrences");
    expect(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent(
      "Same ID in visible events",
    );
  });

  it("names the time window the card covers", () => {
    useEvtxStore.setState({ timeWindow: "24h" });
    render(<EvtxDetailPane visibleRecords={records} />);
    expect(screen.getByRole("group", { name: "Same ID" })).toHaveTextContent(
      "Same ID in visible events, last 24 hours",
    );
  });

  it.each(getAllThemes())("draws the Same ID bars at 3:1 on the $id card", (theme) => {
    const previousTheme = useUiStore.getState().themeId;
    useUiStore.setState({ themeId: theme.id });
    const view = render(<EvtxDetailPane visibleRecords={records} />);
    try {
      const visuals = buildEvtxVisualTokens(theme);
      const card = screen.getByRole("group", { name: "Same ID" });
      const bar = card.querySelector("svg rect");
      if (!bar) throw new Error(`Missing Same ID sparkline bar in ${theme.id}`);
      const fill = bar.getAttribute("fill");
      if (!fill) throw new Error(`Missing Same ID sparkline fill in ${theme.id}`);
      expect(fill).toBe(visuals.singleSeries);
      expect(
        contrastRatio(
          resolveToken(fill, theme),
          resolveToken(card.style.backgroundColor, theme),
        ),
      ).toBeGreaterThanOrEqual(3);
    } finally {
      view.unmount();
      useUiStore.setState({ themeId: previousTheme });
    }
  });

  const finding: DiagnosisFinding = {
    findingId: "f-9",
    evidenceOmitted: 0,
    class: "confirmedFailure",
    severity: "error",
    confidence: "high",
    title: "Enrollment failed",
    summary: "s",
    // The shape the UI receives over IPC: the display projection redacts the machine and source.
    evidence: [
      {
        kind: "event",
        value: {
          source: "C:\\Users\\[user:00112233445566ff]\\Downloads\\Application.evtx",
          provider: "Example Provider",
          eventId: 100,
          recordId: 501,
          inputRecordIndex: 1,
          channel: "Application",
          machine: "[host:0123456789abcdef]",
        },
      },
    ],
    coverageGaps: [],
    recommendedChecks: [],
  };

  it("shows the finding callout only for a record that is event evidence of a finding", () => {
    const { rerender } = render(<EvtxDetailPane visibleRecords={records} submittedRecords={records} findings={[finding]} />);
    expect(screen.getByRole("button", { name: /Part of finding: Enrollment failed/ })).toBeInTheDocument();

    act(() => useEvtxStore.setState({ selectedRecordId: 2 }));
    rerender(<EvtxDetailPane visibleRecords={records} submittedRecords={records} findings={[finding]} />);
    expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
  });

  it("shows a callout only for the submitted row when two machines share coordinates", () => {
    const twin = rec(1, { id: 9, computer: "OTHER-PC", sourceLabel: "C:\\Users\\other.user\\Downloads\\Application.evtx", eventRecordId: 501 });
    const both = [...records, twin];
    useEvtxStore.setState({ records: both, selectedRecordId: 1 });
    const { rerender } = render(<EvtxDetailPane visibleRecords={both} findings={[finding]} />);
    expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
    rerender(<EvtxDetailPane visibleRecords={both} submittedRecords={records} findings={[finding]} />);
    expect(screen.getByRole("button", { name: /Part of finding/ })).toBeInTheDocument();
    act(() => useEvtxStore.setState({ selectedRecordId: twin.id }));
    expect(screen.queryByRole("button", { name: /Part of finding/ })).toBeNull();
  });

  it("requests focus for the exact finding and switches to Insights", () => {
    const requestFocus = vi.fn();
    render(
      <EvtxDetailPane visibleRecords={records} submittedRecords={records} findings={[finding]}
        onRequestFindingFocus={requestFocus} />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Part of finding/ }));

    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    expect(requestFocus).toHaveBeenCalledTimes(1);
    expect(requestFocus.mock.calls[0][0]).toBe(finding);
  });

  it("links the Details and XML sub-tabs to their panel", () => {
    render(<EvtxDetailPane visibleRecords={records} />);

    const detailsTab = screen.getByRole("tab", { name: "Details" });
    const panel = screen.getByRole("tabpanel", { name: "Details" });
    expect(panel.id).not.toBe("");
    expect(detailsTab).toHaveAttribute("aria-controls", panel.id);
    expect(panel).toHaveAttribute("aria-labelledby", detailsTab.id);

    fireEvent.click(screen.getByRole("tab", { name: "XML" }));
    const xmlTab = screen.getByRole("tab", { name: "XML" });
    const xmlPanel = screen.getByRole("tabpanel", { name: "XML" });
    expect(xmlPanel.id).not.toBe("");
    expect(xmlTab).toHaveAttribute("aria-controls", xmlPanel.id);
    expect(xmlPanel).toHaveAttribute("aria-labelledby", xmlTab.id);
    expect(xmlPanel).toContainElement(screen.getByLabelText("Raw event XML"));
  });

  it("sizes the XML view from the details font size", () => {
    useUiStore.setState({ logDetailsFontSize: 15 });
    render(<EvtxDetailPane visibleRecords={records} />);
    fireEvent.click(screen.getByRole("tab", { name: "XML" }));

    const xml = screen.getByLabelText("Raw event XML");
    // The XML text is one step under the details mono size (details size minus 1, minus 1 more).
    expect(xml.style.fontSize).toBe("13px");
    expect(screen.getByRole("region", { name: "Event log details" })).toHaveStyle({
      fontSize: "15px",
    });
  });

  it("renders Channel and Provider in the UI font and the record ID in the numeric font", () => {
    render(<EvtxDetailPane visibleRecords={records} />);
    const valueOf = (term: string) =>
      screen.getByText(term).nextElementSibling as HTMLElement;
    expect(valueOf("Channel").style.fontFamily).toBe("");
    expect(valueOf("Provider").style.fontFamily).toBe("");
    expect(valueOf("Record ID").style.fontFamily).toContain("fontFamilyNumeric");
  });
});
