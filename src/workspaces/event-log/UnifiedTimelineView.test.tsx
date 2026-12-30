import { act, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { contrastRatio } from "../../lib/color-contrast";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { getAllThemes, type ThemeId } from "../../lib/themes";
import { buildEvtxVisualTokens, resolveToken } from "./evtx-visual-tokens";
import { useUiStore } from "../../stores/ui-store";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { deferred } from "../../test-utils/deferred";
import {
  EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT,
  EVENT_LOG_TIMELINE_PAGE_SIZE,
} from "./evtx-timeline-paging";
import {
  EVENT_LOG_TIMELINE_CACHE_RADIUS,
  retainTimelinePageCache,
  timelinePageCacheByteCount,
  timelinePageCacheRowCount,
  timelinePageCacheSegment,
  timelinePageCacheItem,
  timelineRetentionWindowForRange,
  useUnifiedTimelinePaging,
} from "./useUnifiedTimelinePaging";
import { EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT, isAnalysisRecordProjected } from "./event-analysis-session";
import { FullMessage } from "./EvtxFullMessage";
import { UnifiedTimelineView } from "./UnifiedTimelineView";
import correlationFixtures from "./__fixtures__/correlation-edges.json";
import { assertUnifiedTimelineShape, type UnifiedTimeline } from "./unified-timeline";

const virtualWindow = vi.hoisted(() => ({ start: 0, size: 20 }));
const TEST_PAGE_SERIALIZED_BYTES = 64 * 1024;

vi.mock("@tanstack/react-virtual", () => ({
  useVirtualizer: ({ count, estimateSize }: { count: number; estimateSize: () => number }) => ({
    getTotalSize: () => count * estimateSize(),
    getVirtualItems: () =>
      Array.from(
        { length: Math.min(Math.max(count - virtualWindow.start, 0), virtualWindow.size) },
        (_, relativeIndex) => ({
        index: virtualWindow.start + relativeIndex,
        key: virtualWindow.start + relativeIndex,
        size: estimateSize(),
        start: (virtualWindow.start + relativeIndex) * estimateSize(),
      })),
    measureElement: vi.fn(),
  }),
}));

vi.mock("./evtx-store", () => ({
  useEvtxStore: (selector: (state: { timeZoneMode: "utc" }) => unknown) =>
    selector({ timeZoneMode: "utc" }),
}));

const timeline: UnifiedTimeline = {
  items: [
    {
      timestampMs: 1,
      severity: "error",
      message: "Enrollment failed",
      origin: {
        kind: "event",
        stableId: "source12:capture.evtx|channel72:Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin|record1234",
        source: "capture.evtx",
        machine: "HOST-A",
        bundle: "bundle-1",
        channel: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
        provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
        processId: 4321,
        activityId: "{activity}",
        eventId: 76,
        recordId: 1234,
      },
    },
  ],
  unplaced: [
    {
      origin: {
        kind: "event",
        stableId: "source12:capture.evtx|channel8:Security|record1234",
        source: "capture.evtx",
        machine: null,
        bundle: null,
        channel: "Security",
        provider: "Provider",
        processId: null,
        activityId: null,
        eventId: 4624,
        recordId: 1234,
      },
      reason: "missingTimestamp",
      message: "Paged event 0",
    },
  ],
  edges: [],
  coverageGaps: [],
};

function timelineSessionProps(
  value: UnifiedTimeline,
  totalItems = value.items.length,
) {
  const status = {
    sessionId: "timeline-session",
    revision: 1,
    totalItems,
    eventItems: totalItems,
    logItems: 0,
    totalUnplaced: value.unplaced.length,
    totalEdges: value.edges.length,
    totalCoverageGaps: value.coverageGaps.length,
    finalized: true,
  };
  return {
    status,
    initialPage: {
      ...status,
      offset: 0,
      nextOffset: value.items.length < totalItems ? value.items.length : null,
      serializedBytes: TEST_PAGE_SERIALIZED_BYTES,
      items: value.items,
      unplacedPreview: value.unplaced,
      edgesPreview: value.edges,
      coverageGapsPreview: value.coverageGaps,
      coverageGapSources: null,
    },
    loadPage: vi.fn(),
  };
}

function timelinePage(
  status: ReturnType<typeof timelineSessionProps>["status"],
  offset: number,
) {
  const count = Math.min(
    EVENT_LOG_TIMELINE_PAGE_SIZE,
    status.totalItems - offset,
  );
  return {
    ...status,
    offset,
    nextOffset: offset + count < status.totalItems ? offset + count : null,
    serializedBytes: TEST_PAGE_SERIALIZED_BYTES,
    items: Array.from({ length: count }, (_, index) => ({
      ...timeline.items[0],
      timestampMs: offset + index + 1,
      message: `Paged event ${offset + index + 1}`,
    })),
    unplacedPreview: [],
    edgesPreview: [],
    coverageGapsPreview: [],
    coverageGapSources: { sources: [], totalSources: 0 },
  };
}

it("pages a visible gap, retries it and retains both rows without a timeline view", async () => {
  const props = timelineSessionProps(timeline, 2);
  const next = timelinePage(props.status, 1);
  props.loadPage.mockRejectedValue(new Error("persistent paging failure"));
  const { result, rerender } = renderHook(
    (lastVirtualIndex: number) => useUnifiedTimelinePaging({ ...props, firstVirtualIndex: 0, lastVirtualIndex }),
    { initialProps: 0 },
  );
  expect(result.current.itemAt(0)).toBe(timeline.items[0]);
  expect(props.loadPage).not.toHaveBeenCalled();

  rerender(1);
  await waitFor(() => expect(result.current.failedPage).toEqual({ offset: 1, message: "persistent paging failure" }));
  expect(props.loadPage).toHaveBeenCalledTimes(3);
  expect(props.loadPage).toHaveBeenLastCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);
  expect(result.current.itemAt(0)).toBe(timeline.items[0]);
  expect(result.current.itemAt(1)).toBeUndefined();

  props.loadPage.mockResolvedValueOnce(next);
  act(() => result.current.retry());
  await waitFor(() => expect(result.current.itemAt(1)).toBe(next.items[0]));
  expect(result.current.failedPage).toBeNull();
  rerender(0);
  rerender(1);
  expect(result.current.itemAt(0)).toBe(timeline.items[0]);
  expect(result.current.itemAt(1)).toBe(next.items[0]);
  expect(props.loadPage).toHaveBeenCalledTimes(4);
});

it.each([
  { change: { sessionId: "new-session" }, staleFirst: true },
  { change: { revision: 2 }, staleFirst: false },
])("pages immediately after $change while an old request is pending", async ({ change, staleFirst }) => {
  const { status, loadPage } = timelineSessionProps(timeline);
  const nextStatus = { ...status, ...change };
  const stale = deferred<ReturnType<typeof timelinePage>>();
  const active = deferred<ReturnType<typeof timelinePage>>();
  loadPage.mockReturnValueOnce(stale.promise).mockReturnValue(active.promise);
  const { result, rerender } = renderHook(
    (current: typeof status) => useUnifiedTimelinePaging({
      status: current, loadPage, firstVirtualIndex: 0, lastVirtualIndex: 0,
    }),
    { initialProps: status },
  );
  expect(loadPage).toHaveBeenCalledTimes(1);
  rerender(nextStatus);
  expect(loadPage).toHaveBeenCalledTimes(2);
  expect(loadPage).toHaveBeenLastCalledWith(0, EVENT_LOG_TIMELINE_PAGE_SIZE);

  const settleStale = () => act(async () => stale.resolve(timelinePage(status, 0)));
  if (staleFirst) {
    await settleStale();
    expect(result.current.itemAt(0)).toBeUndefined();
    expect(loadPage).toHaveBeenCalledTimes(2);
  }
  const page = timelinePage(nextStatus, 0);
  await act(async () => active.resolve(page));
  expect(result.current.itemAt(0)).toBe(page.items[0]);
  if (!staleFirst) await settleStale();
  expect(result.current.itemAt(0)).toBe(page.items[0]);
  expect(loadPage).toHaveBeenCalledTimes(2);
});

it.each([{ sessionId: "new-session" }, { revision: 2 }])(
  "withholds stale rows and failures on every render after %j",
  async (change) => {
    const props = timelineSessionProps(timeline, 2);
    const nextStatus = { ...props.status, ...change };
    props.loadPage.mockRejectedValue(new Error("persistent paging failure"));
    const frames: Array<{ row: unknown; failedPage: unknown }> = [];
    const { result, rerender } = renderHook(
      (status: typeof props.status) => {
        const paging = useUnifiedTimelinePaging({
          ...props, status, firstVirtualIndex: 0, lastVirtualIndex: 1,
        });
        if (status === nextStatus) {
          frames.push({ row: paging.itemAt(0), failedPage: paging.failedPage });
        }
        return paging;
      },
      { initialProps: props.status },
    );
    await waitFor(() => expect(result.current.failedPage?.offset).toBe(1));
    expect(result.current.itemAt(0)).toBe(timeline.items[0]);

    props.loadPage.mockReturnValue(deferred<ReturnType<typeof timelinePage>>().promise);
    rerender(nextStatus);
    expect(frames.length).toBeGreaterThan(0);
    for (const frame of frames) {
      expect(frame).toEqual({ row: undefined, failedPage: null });
    }
  },
);

describe("late timeline page rejections", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    return () => { vi.useRealTimers(); };
  });

  it.each([{ sessionId: "new-session" }, { revision: 2 }])(
    "preserves the pending continuation after %j",
    async (change) => {
      const props = timelineSessionProps(timeline, 2);
      const status = { ...props.status, ...change };
      const row = { ...timeline.items[0] };
      const stale = deferred<ReturnType<typeof timelinePage>>();
      const active = deferred<ReturnType<typeof timelinePage>>();
      props.loadPage.mockReturnValueOnce(stale.promise).mockReturnValue(active.promise);
      const { result, rerender } = renderHook(
        (source: typeof props) => useUnifiedTimelinePaging({
          ...source, firstVirtualIndex: 0, lastVirtualIndex: 1,
        }),
        { initialProps: props },
      );
      expect(props.loadPage).toHaveBeenCalledTimes(1);
      rerender({ ...props, status, initialPage: { ...props.initialPage, ...change, items: [row] } });
      expect(props.loadPage).toHaveBeenCalledTimes(2);
      expect(props.loadPage).toHaveBeenLastCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);

      await act(async () => stale.reject(new Error("stale page failure")));
      expect(vi.getTimerCount()).toBe(0);
      expect(props.loadPage).toHaveBeenCalledTimes(2);
      expect(result.current.failedPage).toBeNull();
      expect(result.current.itemAt(0)).toBe(row);
      expect(result.current.itemAt(1)).toBeUndefined();

      const page = timelinePage(status, 1);
      await act(async () => active.resolve(page));
      expect(result.current.itemAt(0)).toBe(row);
      expect(result.current.itemAt(1)).toBe(page.items[0]);
      expect(result.current.failedPage).toBeNull();
      expect(props.loadPage).toHaveBeenCalledTimes(2);
    },
  );

  it("does not schedule a retry after unmount", async () => {
    const props = timelineSessionProps(timeline, 2);
    const request = deferred<ReturnType<typeof timelinePage>>();
    props.loadPage.mockReturnValue(request.promise);
    const { unmount } = renderHook(() => useUnifiedTimelinePaging({
      ...props, firstVirtualIndex: 0, lastVirtualIndex: 1,
    }));
    expect(props.loadPage).toHaveBeenCalledTimes(1);
    unmount();
    await act(async () => request.reject(new Error("late page failure")));
    expect(vi.getTimerCount()).toBe(0);
    expect(props.loadPage).toHaveBeenCalledTimes(1);
  });
});

it("keeps a settled continuation when the initial page is shallow-copied", async () => {
  const props = timelineSessionProps(timeline, 2);
  const next = timelinePage(props.status, 1);
  props.loadPage.mockResolvedValue(next);
  const { result, rerender } = renderHook(
    (initialPage: typeof props.initialPage) => useUnifiedTimelinePaging({
      ...props, initialPage, firstVirtualIndex: 0, lastVirtualIndex: 1,
    }),
    { initialProps: props.initialPage },
  );
  await waitFor(() => expect(result.current.itemAt(1)).toBe(next.items[0]));
  expect(props.loadPage).toHaveBeenCalledTimes(1);

  props.loadPage.mockReturnValue(deferred<ReturnType<typeof timelinePage>>().promise);
  rerender({ ...props.initialPage });
  expect(props.loadPage).toHaveBeenCalledTimes(1);
  expect(result.current.itemAt(1)).toBe(next.items[0]);
});

it("keeps the pending page when the initial page is shallow-copied", async () => {
  const { status, initialPage, loadPage } = timelineSessionProps(timeline, 2);
  const request = deferred<ReturnType<typeof timelinePage>>();
  loadPage.mockReturnValue(request.promise);
  const { result, rerender } = renderHook(
    (page: typeof initialPage) => useUnifiedTimelinePaging({
      status, initialPage: page, loadPage, firstVirtualIndex: 0, lastVirtualIndex: 1,
    }),
    { initialProps: initialPage },
  );
  expect(loadPage).toHaveBeenCalledTimes(1);
  expect(loadPage).toHaveBeenCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);
  rerender({ ...initialPage });
  expect(loadPage).toHaveBeenCalledTimes(1);

  const next = timelinePage(status, 1);
  await act(async () => request.resolve(next));
  expect(result.current.itemAt(1)).toBe(next.items[0]);
  expect(loadPage).toHaveBeenCalledTimes(1);
});

describe("UnifiedTimelineView", () => {
  beforeEach(() => {
    virtualWindow.start = 0;
    virtualWindow.size = 20;
  });
  it.each([true, false])("withholds timeline counts without a session when pending is %s", (pending) => {
    render(<UnifiedTimelineView status={null} pending={pending} />);
    expect(screen.queryByText("0 log lines")).not.toBeInTheDocument();
    expect(screen.queryByText("0 events")).not.toBeInTheDocument();
  });

  it.each(["unplaced", "mixed", "placed"] as const)("identifies only explicitly projected timeline messages (%s)", (mode) => {
    const message = "Message omitted by the preview limit";
    const flags = [{ messageProjected: false }, { messageProjected: true }, {}];
    const items = mode === "placed"
      ? flags.map((flag, i) => ({ ...timeline.items[0], timestampMs: i + 1, message, ...flag }))
      : mode === "mixed" ? timeline.items : [];
    const unplaced = mode === "placed" ? [] : flags.map((flag) => ({ ...timeline.unplaced[0], message, ...flag }));
    render(<UnifiedTimelineView {...timelineSessionProps({ ...timeline, items, unplaced })} />);
    const texts = screen.getAllByText(message);
    expect(texts).toHaveLength(3);
    texts.forEach((text, index) => {
      expect(text.textContent).toBe(message);
      expect.soft(text.getAttribute("aria-description") ?? "").toMatch(index === 1 ? /placeholder/i : /^$/);
      expect.soft(/placeholder/i.test(text.title)).toBe(index === 1);
      expect.soft(text.getAttribute("role")).toBe(index === 1 ? "note" : null);
      expect(text).not.toHaveAttribute("tabindex");
      if (mode === "placed") expect(text.title).toContain(message);
    });
    if (mode !== "placed") {
      expect(screen.getByText("The engine supplied a placeholder for 1 of 3 message previews.")).toBeVisible();
    }
  });

  it("reports genuine zero counts for a completed empty timeline", () => {
    render(<UnifiedTimelineView {...timelineSessionProps({ ...timeline, items: [], unplaced: [] })} />);
    expect(screen.getByText("0 log lines")).toBeInTheDocument();
    expect(screen.getByText("0 events")).toBeInTheDocument();
  });

  it.each([{ sessionId: "other-session" }, { revision: 2 }])(
    "withholds timeline previews from a different session or revision %j",
    (change) => {
      const pair = assertUnifiedTimelineShape({ ...timeline, ...correlationFixtures.scenarios.exactPair });
      const { status, initialPage } = timelineSessionProps({
        ...pair,
        unplaced: timeline.unplaced,
        coverageGaps: [{ source: "event-record-identity", reason: "duplicate gap" }],
      });
      const { rerender } = render(<UnifiedTimelineView status={status} initialPage={initialPage} />);
      expect(screen.getByText(/^Unplaced event: no timestamp/)).toBeInTheDocument();
      expect(screen.getByText("exact 1")).toBeInTheDocument();
      expect(screen.getByTestId("correlation-gap")).toBeInTheDocument();

      rerender(<UnifiedTimelineView status={{ ...status, ...change }} initialPage={initialPage} />);
      expect(screen.queryByText(/^Unplaced event: no timestamp/)).not.toBeInTheDocument();
      expect(screen.queryByText("exact 1")).not.toBeInTheDocument();
      expect(screen.queryByTestId("correlation-edge")).not.toBeInTheDocument();
      expect(screen.queryByTestId("correlation-gap")).not.toBeInTheDocument();
      expect(screen.getByText("coverage gaps 1")).toBeInTheDocument();
    },
  );

  it.each(getAllThemes())("keeps the named EVT chip distinct on the selected surface in $id", (theme) => {
    const { themeId } = useUiStore.getState();
    useUiStore.setState({ themeId: theme.id as ThemeId });
    const view = render(<UnifiedTimelineView {...timelineSessionProps(timeline)} />);
    try {
      const entries = screen.getByRole("region", { name: "Unified timeline entries" });
      const event = within(entries).getByRole("img", { name: "Windows event" });
      expect(event).toBeVisible();
      expect(event).toHaveTextContent("EVT");
      expect(event.style.outlineStyle).toBe("solid");
      expect(event.style.outlineWidth).toBe("1px");
      const selected = resolveToken(buildEvtxVisualTokens(theme).selection.background, theme);
      expect(resolveToken(event.style.backgroundColor, theme)).toBe(selected);
      expect(contrastRatio(resolveToken(event.style.outlineColor, theme), selected)).toBeGreaterThanOrEqual(3);
    } finally {
      view.unmount();
      useUiStore.setState({ themeId });
    }
  });

  it("renders source and machine provenance while exposing unplaced coverage", () => {
    render(<UnifiedTimelineView {...timelineSessionProps(timeline)} />);
    expect(screen.getByText(/HOST-A · capture\.evtx/)).toBeInTheDocument();
    expect(screen.getAllByTitle(/stable source12:capture\.evtx/)).toHaveLength(2);
    expect(
      screen.getByText("1 timeline item could not be placed: no timestamp"),
    ).toBeInTheDocument();
    expect(screen.getByText("Enrollment failed")).toBeInTheDocument();
  });
  it("renders actionable details when every entry is unplaced", () => {
    render(
      <UnifiedTimelineView
        {...timelineSessionProps({ ...timeline, items: [] })}
      />,
    );
    expect(screen.getByRole("list", { name: "Unplaced timeline entries" })).toBeInTheDocument();
    expect(screen.getByText("Security (4624)")).toBeInTheDocument();
    expect(screen.getByText("machine unknown · capture.evtx")).toBeInTheDocument();
    expect(screen.getByText("No timestamp")).toBeInTheDocument();
  });

  const row = timeline.unplaced[0];
  const origin = row.origin;
  if (origin.kind !== "event") throw new Error("Expected the Security event fixture");
  const record = {
    id: 1, eventRecordId: origin.recordId, eventRecordIdText: String(origin.recordId),
    timestamp: "", timestampEpoch: null, provider: origin.provider, channel: origin.channel,
    eventId: origin.eventId, level: "Information" as const, computer: "", sourceLabel: origin.source,
    message: row.message, eventData: [], rawXml: "",
  };
  const projected = { ...row, origin: { ...origin, inputOrdinal: 0 },
    message: "Message omitted by the analysis transport limit", messageProjected: true };
  const action = { name: /show full message/i };

  describe("unplaced messages", () => {
    const source = (entry: typeof row) => timelineSessionProps({ ...timeline, items: [], unplaced: [entry] });

    it.each([true, false])("shows bounded text with placed entries present=%s", (mixed) => {
      const props = timelineSessionProps({ ...timeline, items: mixed ? timeline.items : [],
        coverageGaps: mixed ? [{ source: "event-record-identity", reason: "duplicate gap" }] : [] });
      render(<UnifiedTimelineView {...props} />);
      if (mixed) fireEvent.click(screen.getByText("Show correlation details"));
      expect(screen.getByText(row.message)).toBeVisible();
    });

    it("expands an event over 8 MiB locally at its exact input position and drops it on revision change", () => {
      const message = "x".repeat(8 * 1024 * 1024) + row.message;
      const props = { ...source({ ...projected, origin: { ...origin, inputOrdinal: 1 } }),
        inputRecords: [record, { ...record, id: 2, message }], inputEntries: [] };
      const { container, rerender } = render(<UnifiedTimelineView {...props} />);
      expect(container.innerHTML.length).toBeLessThan(64 * 1024);
      fireEvent.click(screen.getByRole("button", action));
      expect(container.textContent?.includes(message)).toBe(true);
      expect(props.loadPage).not.toHaveBeenCalled();
      rerender(<UnifiedTimelineView {...props} status={{ ...props.status, revision: 2 }} />);
      expect(container.textContent?.includes(message)).toBe(false);
      expect(screen.queryByRole("button", action)).toBeNull();
    });

    it.each([true, false])("replaces and restores the preview when projected=%s", (omitted) => {
      const preview = omitted ? projected : { ...row, origin: projected.origin, message: "Local text…" };
      const message = "Local text with the complete ending";
      const props = { ...source(preview), inputRecords: [{ ...record, message }], inputEntries: [] };
      const { container } = render(<UnifiedTimelineView {...props} />);
      expect(screen.getByText(preview.message)).toBeVisible();
      expect(container.textContent).not.toContain(message);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(message);
      expect(container.textContent).not.toContain(preview.message);
      fireEvent.click(screen.getByRole("button", { name: /hide full message/i }));
      expect(screen.getByText(preview.message)).toBeVisible();
      expect(container.textContent).not.toContain(message);
    });

    it("withholds a multiline original when the displayed emitting process contradicts the submitted event", () => {
      const message = `${"x".repeat(8_189)}\nOriginal from process 41`;
      const inputRecords = [{ ...record, processId: 41, message }];
      const view = (processId: number) => {
        const entry = { ...projected, message: `${message.slice(0, 8_189)}…`, messageProjected: false,
          origin: { ...projected.origin, recordIdText: record.eventRecordIdText, processId } };
        return <UnifiedTimelineView {...source(entry)} inputRecords={inputRecords} />;
      };
      const { rerender } = render(view(41));
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(message);

      rerender(view(42));
      expect(screen.getByRole("listitem").title).toContain("process 42");
      const open = screen.queryByRole("button", action);
      if (open) fireEvent.click(open);
      expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
      expect(open).toBeNull();
    });

    it("expands a clipped native Message field from the verified event", () => {
      const value = "x".repeat(100) + row.message;
      const message = `Message: ${value.slice(0, 77)}...`;
      const props = { ...source({ ...row, origin: projected.origin, message }), inputEntries: [],
        inputRecords: [{ ...record, message, eventData: [{ name: "Message", value }] }] };
      const { container } = render(<UnifiedTimelineView {...props} />);
      expect(container.textContent).toContain(message);
      fireEvent.click(screen.getByRole("button", action));
      expect(container.textContent).toContain(value);
    });

    describe("native IdentityConflict", () => {
      const prefix = "ActivityId: activity-a; CorrelationID: activity-b; Message: ";
      const marker = { name: "IdentityConflict", value: "activityId" };
      const short = "x".repeat(100) + row.message;
      const positions = ["activity-a", "activity-b", short];

      function input(value: string, insertionStrings?: string[], suffix = marker) {
        return { ...record, message: `${prefix}${value.slice(0, 77)}...`,
          ...(insertionStrings && { insertionStrings }), eventData: [
            { name: "ActivityId", value: "activity-a" },
            { name: "CorrelationID", value: "activity-b" },
            { name: "Message", value }, suffix,
          ] };
      }

      it.each([true, false])("expands only the original fields when projected=%s", (omitted) => {
        const value = omitted ? "x".repeat(8 * 1024 * 1024) + row.message : short;
        const event = input(value, omitted
          ? ["activity-a", "activity-b", value]
          : ["activity-a", "", "activity-b", value]);
        const preview = omitted ? projected : { ...row, origin: projected.origin, message: event.message };
        let reads = 0;
        event.eventData[2] = { name: "Message", get value() { reads += 1; return value; } };
        const props = { ...source(preview), inputRecords: [event], inputEntries: [] };
        const { rerender } = render(<UnifiedTimelineView {...props} />);
        reads = 0;
        fireEvent.click(screen.getByRole("button", action));
        const full = screen.getByRole("region", { name: "Full message" });
        expect(full.textContent === prefix + value).toBe(true);
        expect(reads).toBeGreaterThan(0);

        reads = 0;
        rerender(<UnifiedTimelineView {...props} />);
        expect(screen.getByRole("region", { name: "Full message" })).toBe(full);
        expect(reads).toBe(0);
      });

      it.each([
        ["a provider-defined IdentityConflict", input(short, [...positions, marker.value])],
        ["missing insertions", input(short)],
        ["reordered insertions", input(short, ["activity-b", "activity-a", short])],
        ["an unrelated suffix", input(short, positions, { name: "ErrorCode", value: "0x80070005" })],
      ] as const)("withholds expansion for %s", (_, event) => {
        const preview = { ...row, origin: projected.origin, message: event.message };
        render(<UnifiedTimelineView {...source(preview)} inputRecords={[event]} inputEntries={[]} />);
        expect(screen.getByText(event.message)).toBeVisible();
        expect(screen.queryByRole("button", action)).toBeNull();
      });
    });

    it.each(["ambiguous", "missing", "stale"])("withholds local event text for a %s match", (kind) => {
      const entry = kind === "ambiguous" ? { ...projected, origin } : projected;
      const inputRecords = kind === "missing" ? [] : kind === "stale"
        ? [{ ...record, provider: "Other" }, record] : [record, { ...record, id: 2 }];
      const props = { ...source(entry), inputRecords, inputEntries: [] };
      const { container } = render(<UnifiedTimelineView {...props} />);
      expect(container.textContent).toContain(projected.message);
      expect(container.textContent).not.toContain(record.message);
      expect(screen.queryByRole("button", action)).toBeNull();
    });

    const log = { id: 19, lineNumber: 19, message: "Ordinary anchored test log message",
      component: null, timestamp: null, timestampDisplay: null, severity: "Info" as const,
      thread: null, threadDisplay: null, sourceFile: null, format: "Ccm" as const,
      filePath: "example.log", timezoneOffset: null };
    const archive = { ...record, id: 2, originKind: "log" as const, eventRecordId: 19,
      eventRecordIdText: "19", sourceLabel: log.filePath, provider: "", message: timeline.items[0].message };
    function logSnapshot(logInput?: { kind: "entry" | "record"; ordinal: number }) {
      const entry = { ...projected, ...(logInput ? { logInput } : {}),
        origin: { kind: "log" as const, file: log.filePath, source: log.filePath, line: 19,
          recordId: 19, component: null, machine: null, bundle: null } };
      return { ...source(entry), inputRecords: [record, archive], inputEntries: [log] };
    }

    it("withdraws an open untimed original when a later visible page claims its record position", async () => {
      const placed = timeline.items[0];
      if (placed.origin.kind !== "event") throw new Error("Expected the placed event fixture");
      const distantOffset = (EVENT_LOG_TIMELINE_CACHE_RADIUS + 1) * EVENT_LOG_TIMELINE_PAGE_SIZE;
      virtualWindow.size = 2;
      const props = timelineSessionProps({ ...timeline,
        items: [{ ...placed, origin: { ...placed.origin, inputOrdinal: 1 } }],
        unplaced: [projected],
      }, distantOffset + 1);
      const request = deferred<ReturnType<typeof timelinePage>>();
      const next = timelinePage(props.status, 1);
      next.items = next.items.slice(0, 1);
      next.nextOffset = 2;
      next.items[0].origin = { ...placed.origin, inputOrdinal: 0, recordId: 1235,
        stableId: placed.origin.stableId.replace("record1234", "record1235") };
      const distant = timelinePage(props.status, distantOffset);
      distant.items[0].origin = { ...placed.origin, inputOrdinal: distantOffset + 1,
        recordId: 1234 + distantOffset,
        stableId: placed.origin.stableId.replace("record1234", `record${1234 + distantOffset}`) };
      props.loadPage.mockReturnValueOnce(request.promise).mockResolvedValueOnce(distant)
        .mockReturnValue(deferred<ReturnType<typeof timelinePage>>().promise);
      const timed = { ...record, id: 2, timestampEpoch: placed.timestampMs, message: placed.message,
        provider: placed.origin.provider, channel: placed.origin.channel, eventId: placed.origin.eventId,
        computer: placed.origin.machine ?? "" };
      const inputRecords = [record, timed, ...Array.from({ length: distantOffset }, (_, index) => ({
        ...timed, id: index + 3, eventRecordId: 1235 + index, eventRecordIdText: String(1235 + index),
        timestampEpoch: index + 2, message: `Paged event ${index + 2}`,
      }))];
      const { container, rerender } = render(<UnifiedTimelineView {...props} inputRecords={inputRecords} />);
      expect(props.loadPage).toHaveBeenCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(record.message);

      await act(async () => {
        request.resolve(next);
        await request.promise;
      });
      const expectWithheld = () => {
        expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
        expect(screen.queryByRole("button", { name: /full message/i })).toBeNull();
        expect(screen.getByText(projected.message)).toBeVisible();
        expect(container.textContent).not.toContain(record.message);
      };
      expect(await screen.findByText(next.items[0].message)).toBeVisible();
      expectWithheld();

      virtualWindow.start = distantOffset;
      rerender(<UnifiedTimelineView {...props} inputRecords={inputRecords} />);
      expect(await screen.findByText(distant.items[0].message)).toBeVisible();
      expect(props.loadPage).toHaveBeenLastCalledWith(distantOffset, EVENT_LOG_TIMELINE_PAGE_SIZE);
      expectWithheld();

      virtualWindow.start = 1;
      virtualWindow.size = 1;
      rerender(<UnifiedTimelineView {...props} inputRecords={inputRecords} />);
      await waitFor(() => expect(props.loadPage).toHaveBeenCalledTimes(3));
      expect(props.loadPage).toHaveBeenLastCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);
      expectWithheld();

      virtualWindow.start = 0;
      const fresh = { ...props.initialPage, items: [...props.initialPage.items],
        unplacedPreview: [{ ...projected, origin: { ...projected.origin } }] };
      rerender(<UnifiedTimelineView {...props} initialPage={fresh} inputRecords={inputRecords} />);
      expect(screen.getByText(placed.message)).toBeVisible();
      expectWithheld();

      const status = { ...props.status, revision: props.status.revision + 1, totalItems: 1, eventItems: 1 };
      rerender(<UnifiedTimelineView {...props} status={status} initialPage={{ ...fresh, ...status, nextOffset: null }}
        inputRecords={[record, timed]} />);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(record.message);
    });

    it("withholds untimed event text when a placed event claims its record position", () => {
      const placed = timeline.items[0];
      if (placed.origin.kind !== "event") throw new Error("Expected the placed event fixture");
      const standalone = logSnapshot({ kind: "entry", ordinal: 0 }).initialPage.unplacedPreview[0];
      const props = timelineSessionProps({ ...timeline,
        items: [{ ...placed, origin: { ...placed.origin, inputOrdinal: 0 } }],
        unplaced: [projected, standalone],
      });
      const timed = { ...record, id: 2, timestampEpoch: placed.timestampMs, message: placed.message,
        provider: placed.origin.provider, channel: placed.origin.channel, eventId: placed.origin.eventId,
        computer: placed.origin.machine ?? "" };
      const { container } = render(
        <UnifiedTimelineView {...props} inputRecords={[record, timed]} inputEntries={[log]} />,
      );
      expect(screen.getByText(placed.message)).toBeVisible();
      expect(screen.getAllByText(projected.message)).toHaveLength(2);
      expect.soft(screen.queryAllByRole("note")).toHaveLength(2);
      expect(screen.queryAllByRole("button", action)).toHaveLength(1);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(log.message);
      expect(screen.getByText(projected.message)).toBeVisible();
      expect(container.textContent).not.toContain(record.message);
      expect(screen.getByRole("note")).toBe(screen.getByText(projected.message));
      expect(screen.getByText("The engine supplied placeholders for 2 of 2 message previews.")).toBeVisible();
      fireEvent.click(screen.getByRole("button", { name: /hide full message/i }));
      expect(screen.getAllByRole("note")).toHaveLength(2);
    });

    it.each(["event", "archive"] as const)("withholds event text when another %s claims its record position", (kind) => {
      const rival = kind === "event"
        ? { ...projected, origin: { ...projected.origin } }
        : logSnapshot({ kind: "record", ordinal: 0 }).initialPage.unplacedPreview[0];
      const standalone = logSnapshot({ kind: "entry", ordinal: 0 }).initialPage.unplacedPreview[0];
      const second = kind === "event" ? { ...record, id: 2, message: "Second event original" } : archive;
      const props = timelineSessionProps({ ...timeline, items: [], unplaced: [projected, rival, standalone] });
      const { container } = render(
        <UnifiedTimelineView {...props} inputRecords={[record, second]} inputEntries={[log]} />,
      );
      expect(screen.getAllByText(projected.message)).toHaveLength(3);
      expect(screen.queryAllByRole("button", action)).toHaveLength(1);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(log.message);
      expect(screen.getAllByText(projected.message)).toHaveLength(2);
      expect(container.textContent).not.toContain(record.message);
      expect(container.textContent).not.toContain(second.message);
    });

    it.each(["record", "entry"] as const)("withholds duplicate %s claims without blocking the other input kind", (kind) => {
      const preview = (inputKind: "record" | "entry") =>
        logSnapshot({ kind: inputKind, ordinal: 0 }).initialPage.unplacedPreview[0];
      const other = kind === "record" ? "entry" : "record";
      const props = timelineSessionProps({ ...timeline, items: [],
        unplaced: [preview(kind), preview(kind), preview(other)] });
      render(<UnifiedTimelineView {...props} inputRecords={[archive, record]} inputEntries={[log]} />);
      expect(screen.getAllByText(projected.message)).toHaveLength(3);
      expect(screen.queryAllByRole("button", action).length).toBe(1);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent)
        .toBe(other === "record" ? archive.message : log.message);
    });

    it("restores focus only on unmount using the latest callback", () => {
      const { initialPage, inputEntries } = logSnapshot({ kind: "entry", ordinal: 0 });
      const restores: string[] = [];
      const message = (label: string) => (
        <FullMessage row={initialPage.unplacedPreview[0]} records={undefined} entries={inputEntries}
          onFocusedUnmount={() => restores.push(label)} />
      );
      const hasFocus = vi.spyOn(document, "hasFocus").mockReturnValue(true);
      try {
        const { rerender, unmount } = render(message("first"));
        const button = screen.getByRole("button", action);
        button.focus();
        rerender(message("second"));
        expect(button).toHaveFocus();
        expect(restores).toEqual([]);

        fireEvent.click(button);
        const region = screen.getByRole("region", { name: "Full message" });
        region.focus();
        rerender(message("latest"));
        expect(region).toHaveFocus();
        expect(restores).toEqual([]);

        unmount();
        expect(restores).toEqual(["latest"]);
      } finally {
        hasFocus.mockRestore();
      }
    });

    it("expands a native cut around [redacted] and preserves the adjacent ErrorCode", () => {
      const value = "a".repeat(73) + "[redacted]" + row.message;
      const message = `Message: ${"a".repeat(67)}...[redacted]; ErrorCode: 0x80070005`;
      const props = source({ ...row, origin: projected.origin, message });
      const input = (text: string) => [{ ...record, message, eventData: [
        { name: "Message", value: text }, { name: "ErrorCode", value: "0x80070005" },
      ] }];
      const { rerender } = render(<UnifiedTimelineView {...props} inputRecords={input(log.message)} />);
      expect(screen.queryByRole("button", action)).toBeNull();
      rerender(<UnifiedTimelineView {...props} inputRecords={input(value)} />);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent)
        .toBe(`Message: ${value}; ErrorCode: 0x80070005`);
    });

    it.each(["component", "machine"] as const)("verifies the native archived log %s digest", (field) => {
      const prefix = "x".repeat(256);
      const message = "m".repeat(9 * 1024);
      const entry = logSnapshot({ kind: "record", ordinal: 1 }).initialPage.unplacedPreview[0];
      if (entry.origin.kind !== "log") throw new Error("Expected the log fixture");
      const props = source({ ...entry, message: `${message.slice(0, 8189)}…`, messageProjected: false,
        origin: { ...entry.origin, [field]: boundUtf8WithDigest(prefix + "A", 256, field === "machine") } });
      const inputs = (value: string) => [record, { ...archive, message,
        provider: field === "component" ? value : "", computer: field === "machine" ? value : "" }];
      const { rerender } = render(<UnifiedTimelineView {...props} inputRecords={inputs(prefix + "B")} />);
      expect(screen.queryByRole("button", action)).toBeNull();
      rerender(<UnifiedTimelineView {...props} inputRecords={inputs(prefix + "A")} />);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(message);
    });

    it("does not remeasure a verified archive record when toggling its full message", () => {
      const entry = logSnapshot({ kind: "record", ordinal: 1 }).initialPage.unplacedPreview[0];
      if (entry.origin.kind !== "log") throw new Error("Expected the log fixture");
      const provider = "x".repeat(256) + "A";
      const message = "m".repeat(9 * 1024);
      let reads = 0;
      const inputs = [record, { ...archive, provider, message,
        get rawXml() { reads += 1; return archive.rawXml; } }];
      const origin = { ...entry.origin, component: boundUtf8WithDigest(provider, 256) };
      const valid = { ...entry, origin, message: `${message.slice(0, 8189)}…`, messageProjected: false };
      const view = (item: typeof entry) => <UnifiedTimelineView {...source(item)} inputRecords={inputs} />;
      const { rerender } = render(view(valid));
      expect(reads).toBeGreaterThan(0);
      reads = 0;
      fireEvent.click(screen.getByRole("button", action));
      fireEvent.click(screen.getByRole("button", { name: /hide full message/i }));
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(message);
      expect.soft(reads).toBe(0);

      rerender(view({ ...valid, logInput: { kind: "record", ordinal: 0 } }));
      expect(screen.queryByRole("region", { name: "Full message" })).toBeNull();
      rerender(view({ ...valid, origin: { ...origin, component: null } }));
      expect(screen.queryByRole("button", { name: /full message/i })).toBeNull();
    });

    it.each([false, true])("requires the exact archived log identity when transport projected=%s", (transportProjected) => {
      const entry = logSnapshot({ kind: "record", ordinal: 1 }).initialPage.unplacedPreview[0];
      if (entry.origin.kind !== "log") throw new Error("Expected the log fixture");
      const wrongBundle = timeline.items[0].origin.bundle;
      if (!wrongBundle) throw new Error("Expected the placed event bundle");
      const sourceLabel = `C:/${"x/".repeat(128)}${log.filePath}`;
      const provider = "x".repeat(256) + "A";
      const message = "m".repeat(9 * 1024);
      const input = { ...archive, sourceLabel, provider, message,
        rawXml: transportProjected ? "x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT) : archive.rawXml };
      expect(isAnalysisRecordProjected(input)).toBe(transportProjected);

      // Both paths preserve log source case. Only transport projection folds the provider digest.
      const file = boundUtf8WithDigest(sourceLabel, 256);
      const wrongPath = boundUtf8WithDigest(sourceLabel, 256, true);
      const component = boundUtf8WithDigest(provider, 256, transportProjected);
      const wrongComponent = boundUtf8WithDigest(provider, 256, !transportProjected);
      expect(wrongPath).not.toBe(file);
      expect(wrongComponent).not.toBe(component);
      const expected = { ...entry.origin, file, source: file, component };
      const preview = transportProjected
        ? `${projected.message} ${boundUtf8WithDigest(message, 31)}`
        : `${message.slice(0, 8189)}…`;
      const show = (origin: typeof expected) => render(
        <UnifiedTimelineView {...source({ ...entry, origin, message: preview, messageProjected: transportProjected })}
          inputRecords={[record, input]} />
      );

      const valid = show(expected);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent).toBe(message);
      valid.unmount();

      for (const [field, wrong] of Object.entries({ bundle: wrongBundle, file: wrongPath, source: wrongPath, component: wrongComponent })) {
        const view = show({ ...expected, [field]: wrong });
        expect(view.container.textContent).toContain(preview);
        expect.soft(screen.queryByRole("button", action), field).toBeNull();
        view.unmount();
      }
    });

    it.each([false, true])("verifies the archived bundle and machine when transport projected=%s", (bounded) => {
      const bundleId = "CMTRACE-20260822-120000-HOST-0123456789abcdef0123456789abcdef";
      const sourceLabel = `C:/${"Cases/".repeat(44)}${bundleId}/evidence/ccm.log`;
      const file = boundUtf8WithDigest(sourceLabel, 256);
      const message = "x".repeat(bounded ? EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT : 9 * 1024) + archive.message;
      const input = { ...archive, sourceLabel, channel: sourceLabel, computer: `HOST.${" ".repeat(256)}`, message };
      expect(isAnalysisRecordProjected(input)).toBe(bounded);
      const entry = logSnapshot({ kind: "record", ordinal: 1 }).initialPage.unplacedPreview[0];
      if (entry.origin.kind !== "log") throw new Error("Expected the log fixture");
      const identity = { ...entry.origin, file, source: file, bundle: bounded ? null : bundleId,
        machine: bounded ? "HOST" : "HOST." };
      const view = (origin: typeof identity) => (
        <UnifiedTimelineView {...source({ ...entry, origin, message: "Message omitted by the preview limit" })}
          inputRecords={[record, input]} />
      );
      const { rerender } = render(view({ ...identity, bundle: bounded ? bundleId : null }));
      expect.soft(screen.queryByRole("button", action), "wrong bundle").toBeNull();
      rerender(view({ ...identity, machine: bounded ? "HOST." : "HOST" }));
      expect.soft(screen.queryByRole("button", action), "wrong machine").toBeNull();
      rerender(view(identity));
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" }).textContent === message).toBe(true);
    });

    it.each([false, true])("verifies standalone paths and bundle when transport projected=%s", (bounded) => {
      const entry = logSnapshot({ kind: "entry", ordinal: 0 }).initialPage.unplacedPreview[0];
      if (entry.origin.kind !== "log") throw new Error("Expected the log fixture");
      const sourceBundle = "CMTRACE-20260822-120000-HOST-0123456789abcdef0123456789abcdef";
      const fileBundle = "CMTRACE-20260822-120000-HOST-abcdef0123456789abcdef0123456789";
      const padding = "cases/".repeat(44);
      const sourceFile = `c:/${padding}${sourceBundle}/evidence/dhcp.log`;
      const filePath = `c:/${fileBundle}/evidence/${padding}Ccm.log`;
      const message = "x".repeat(bounded ? EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT : 9 * 1024) + log.message;
      const inputEntries = [{ ...log, id: 0, sourceRecordId: log.id, filePath, sourceFile, message }];
      // Projection hides the source bundle but leaves the physical file's bundle visible.
      const identity = { ...entry.origin, file: boundUtf8WithDigest(filePath, 256),
        source: boundUtf8WithDigest(sourceFile, 256), bundle: bounded ? fileBundle : sourceBundle };
      const foldedFile = boundUtf8WithDigest(filePath, 256, true);
      const foldedSource = boundUtf8WithDigest(sourceFile, 256, true);
      expect(foldedFile).not.toBe(identity.file);
      expect(foldedSource).not.toBe(identity.source);
      const view = (origin: typeof identity) => (
        <UnifiedTimelineView {...source({ ...entry, origin, message: "Message omitted by the preview limit" })}
          inputEntries={inputEntries} />
      );
      const { container, rerender } = render(view({ ...identity, bundle: bounded ? sourceBundle : fileBundle }));
      expect.soft(screen.queryByRole("button", action), "wrong bundle").toBeNull();
      rerender(view({ ...identity, file: foldedFile }));
      expect.soft(screen.queryByRole("button", action), "folded file").toBeNull();
      rerender(view({ ...identity, source: foldedSource }));
      expect.soft(screen.queryByRole("button", action), "folded source").toBeNull();
      rerender(view(identity));
      fireEvent.click(screen.getByRole("button", action));
      const full = container.querySelector('[role="region"][aria-label="Full message"]');
      expect(full?.textContent === message).toBe(true);
    });

    it("verifies a compacted component against the standalone input entry", () => {
      const component = "x".repeat(300);
      const entry = logSnapshot({ kind: "entry", ordinal: 0 }).initialPage.unplacedPreview[0];
      if (entry.origin.kind !== "log") throw new Error("Expected the log fixture");
      const props = source({ ...entry, origin: { ...entry.origin, component: boundUtf8WithDigest(component, 256) } });
      render(<UnifiedTimelineView {...props} inputEntries={[{ ...log, component }]} />);
      fireEvent.click(screen.getByRole("button", action));
      expect(screen.getByRole("region", { name: "Full message" })).toHaveTextContent(log.message);
    });

    it.each([
      ["entry", 0, log.message, archive.message],
      ["record", 1, archive.message, log.message],
    ] as const)("uses the exact %s ordinal when log origins collide", (kind, ordinal, expected, other) => {
      const props = logSnapshot({ kind, ordinal });
      const { container } = render(<UnifiedTimelineView {...props} />);
      expect(container.textContent).not.toContain(expected);
      fireEvent.click(screen.getByRole("button", action));
      expect(container.textContent).toContain(expected);
      expect(container.textContent).not.toContain(other);
      expect(props.loadPage).not.toHaveBeenCalled();
    });

    it.each([undefined, { kind: "entry", ordinal: 1 }, { kind: "record", ordinal: 2 },
      { kind: "record", ordinal: 0 }] as const)("withholds log text for missing or invalid input %j", (input) => {
      const { container } = render(<UnifiedTimelineView {...logSnapshot(input)} />);
      expect(container.textContent).toContain(projected.message);
      expect(container.textContent).not.toContain(log.message);
      expect(container.textContent).not.toContain(archive.message);
      expect(screen.queryByRole("button", action)).toBeNull();
    });
  });

  it("shows exact, candidate, ambiguous, and coverage states", () => {
    const correlatedTimeline: UnifiedTimeline = {
      ...timeline,
      edges: [
        {
          id: "exact-edge",
          fromId:
            timeline.items[0].origin.kind === "event"
              ? timeline.items[0].origin.stableId
              : "",
          toId:
            timeline.unplaced[0].origin.kind === "event"
              ? timeline.unplaced[0].origin.stableId
              : null,
          key: { kind: "activityId", value: "{activity}" },
          strength: "exact",
          confidence: "high",
          candidateIds: [],
          evidence: [
            {
              originId:
                "source12:capture.evtx|channel72:Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin|record1234",
              field: "activityId",
              value: "{activity}",
            },
          ],
          coverage: { state: "covered" },
        },
        {
          id: "candidate-edge",
          fromId: "candidate",
          toId: "candidate-target",
          key: { kind: "secondary", value: "process:1" },
          strength: "candidate",
          confidence: "low",
          candidateIds: [],
          evidence: [],
          coverage: { state: "covered" },
        },
        {
          id: "ambiguous-edge",
          fromId: "ambiguous",
          toId: "ambiguous-target",
          key: { kind: "sessionId", value: "session" },
          strength: "ambiguous",
          confidence: "unknown",
          candidateIds: ["ambiguous-target", "other-target"],
          evidence: [],
          coverage: {
            state: "gap",
            gap: { source: "ambiguous", reason: "duplicate" },
          },
        },
      ],
      coverageGaps: [
        {
          source: "correlation",
          reason: "coverage gap limit reached; 2 additional gaps omitted",
        },
      ],
    };
    render(
      <UnifiedTimelineView {...timelineSessionProps(correlatedTimeline)} />,
    );
    expect(screen.getByText("exact 1")).toBeInTheDocument();
    expect(screen.getByText("candidate 1")).toBeInTheDocument();
    expect(screen.getByText("ambiguous 1")).toBeInTheDocument();
    expect(screen.getByText("coverage gaps 1")).toBeInTheDocument();
    const details = document.querySelector("details");
    expect(details).not.toHaveAttribute("open");
    fireEvent.click(screen.getByText("Show correlation details"));
    expect(details).toHaveProperty("open", true);
    const detailViewport = screen.getByRole("region", { name: "Correlation details" });
    expect(detailViewport).toHaveStyle({ overflowY: "auto" });
    expect(detailViewport.style.maxHeight).not.toBe("");
    expect(screen.getByText(/exact · high · activityId: \{activity\}/)).toBeInTheDocument();
    expect(screen.getByText("candidate IDs: ambiguous-target, other-target")).toBeInTheDocument();
    expect(screen.getByText(/coverage reason: duplicate/)).toBeInTheDocument();
    expect(
      screen.getByText(/coverage: coverage gap limit reached; 2 additional gaps omitted/),
    ).toBeInTheDocument();
  });

  it("counts the six pairs in a four-member ActivityId group as one ambiguous row", () => {
    const correlatedTimeline = assertUnifiedTimelineShape({
      ...timeline,
      ...correlationFixtures.scenarios.group4,
    });
    expect(correlatedTimeline.edges).toHaveLength(6);

    render(<UnifiedTimelineView {...timelineSessionProps(correlatedTimeline)} />);

    expect(screen.getByText("ambiguous 1")).toBeInTheDocument();
    expect(screen.queryByText("ambiguous 6")).not.toBeInTheDocument();
  });

  it("discloses the edge preview limit without presenting the edge total as a correlation count", () => {
    const group = assertUnifiedTimelineShape({
      ...timeline,
      ...correlationFixtures.scenarios.group4,
    });
    const { status, initialPage, loadPage } = timelineSessionProps({
      ...group,
      edges: group.edges.slice(0, 2),
    });
    render(
      <UnifiedTimelineView
        status={{ ...status, totalEdges: group.edges.length }}
        initialPage={{ ...initialPage, totalEdges: group.edges.length }}
        loadPage={loadPage}
      />,
    );

    expect(screen.getByText("Correlation details are paged and bounded")).toBeInTheDocument();
    expect(screen.queryByText("correlations 6")).not.toBeInTheDocument();
    expect(screen.queryByText("ambiguous 1")).not.toBeInTheDocument();
    fireEvent.click(screen.getByText("Show correlation details"));
    expect(screen.getByText("Showing the first 2 of 6 correlation edges. 4 omitted.")).toBeInTheDocument();
    expect(
      screen.getAllByTestId("correlation-edge").map((row) =>
        within(row).getAllByText(/^(from|candidate IDs): /).map((label) => label.textContent),
      ),
    ).toEqual(
      group.edges.slice(0, 2).map(({ fromId, toId, candidateIds }) => [
        `from: ${fromId} → ${toId ?? "unresolved"}`,
        ...(candidateIds.length ? [`candidate IDs: ${candidateIds.join(", ")}`] : []),
      ]),
    );
  });

  it("withholds the chain count when the reported total is smaller than the preview", () => {
    const group = assertUnifiedTimelineShape({
      ...timeline,
      ...correlationFixtures.scenarios.group4,
    });
    const { status, initialPage, loadPage } = timelineSessionProps(group);
    render(
      <UnifiedTimelineView
        status={{ ...status, totalEdges: 1 }}
        initialPage={{ ...initialPage, totalEdges: 1 }}
        loadPage={loadPage}
      />,
    );

    expect(screen.getByText("Correlation counts unknown")).toBeInTheDocument();
    expect(screen.queryByText("Correlation details are paged and bounded")).not.toBeInTheDocument();
    expect(screen.queryByText("ambiguous 1")).not.toBeInTheDocument();
  });

  it.each(["exact", "candidate"] as const)("labels a gapped %s edge as coverage blocked", (strength) => {
    const pair = assertUnifiedTimelineShape({
      ...timeline,
      ...correlationFixtures.scenarios.exactPair,
    });
    const edge = {
      ...pair.edges[0],
      strength,
      coverage: { state: "gap" as const, gap: { source: "correlation", reason: "coverage gap" } },
    };
    render(<UnifiedTimelineView {...timelineSessionProps({ ...pair, edges: [edge] })} />);

    expect(screen.getByText("coverage blocked 1")).toBeInTheDocument();
    expect(screen.queryByText(`${strength} 1`)).not.toBeInTheDocument();
    fireEvent.click(screen.getByText("Show correlation details"));
    expect(screen.getByText(/^coverage blocked ·/)).toBeInTheDocument();
  });

  describe.each([11, 13, 20])("Table timeline strip at %i px", (fontSize) => {
    beforeEach(() => {
      const { logListFontSize } = useUiStore.getState();
      useUiStore.setState({ logListFontSize: fontSize });
      return () => { act(() => useUiStore.setState({ logListFontSize })); };
    });

    it("keeps a readable placed message in the keyboard-scrollable strip", () => {
      render(<UnifiedTimelineView {...timelineSessionProps({ ...timeline, unplaced: [] })} />);
      const viewport = screen.getByRole("region", { name: "Unified timeline entries" });
      const message = within(viewport).getByText(timeline.items[0].message);
      // jsdom has no layout. Check the declared minimum and native scrolling controls.
      expect(message.style.minWidth).toBe("12em");
      expect(message).toHaveStyle({ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" });
      expect.soft(getComputedStyle(viewport).overflowX).toMatch(/^(auto|scroll)$/);
      expect(viewport).toHaveAttribute("tabindex", "0");
      viewport.focus();
      expect(viewport).toHaveFocus();
      for (const key of ["ArrowRight", "ArrowLeft"]) expect(fireEvent.keyDown(viewport, { key })).toBe(true);
    });

    it("keeps the virtual strip width while all visible rows are placeholders", async () => {
      virtualWindow.size = 1;
      const props = timelineSessionProps({ ...timeline, unplaced: [] }, 2);
      const request = deferred<ReturnType<typeof timelinePage>>();
      const next = timelinePage(props.status, 1);
      props.loadPage.mockReturnValue(request.promise);
      const { rerender } = render(<UnifiedTimelineView {...props} />);
      const viewport = within(screen.getByRole("region", { name: "Unified timeline entries" }));
      const sizer = (row: HTMLElement) => row.closest("[data-index]")?.parentElement;
      const shared = sizer(viewport.getByText(timeline.items[0].message));
      const minimum = `${683 + fontSize * 12}px`;
      expect(shared?.style.position).toBe("relative");
      expect.soft(shared?.style.minWidth).toBe(minimum);

      virtualWindow.start = 1;
      rerender(<UnifiedTimelineView {...props} />);
      expect(props.loadPage).toHaveBeenCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);
      expect(viewport.queryByText(timeline.items[0].message)).toBeNull();
      expect(sizer(viewport.getByText("Loading timeline row…"))).toBe(shared);
      expect.soft(shared?.style.minWidth).toBe(minimum);

      await act(async () => {
        request.resolve(next);
        await request.promise;
      });
      expect(sizer(await viewport.findByText(next.items[0].message))).toBe(shared);
      expect(shared?.style.minWidth).toBe(minimum);
    });

    it("reserves three row heights for a single placed event without unplaced entries", () => {
      render(<UnifiedTimelineView {...timelineSessionProps({ ...timeline, unplaced: [] })} />);
      const viewport = screen.getByRole("region", { name: "Unified timeline entries" });
      const rowPx = getLogListMetrics(fontSize).rowHeight + 2;
      expect(Number.parseFloat(getComputedStyle(viewport).minHeight)).toBeGreaterThanOrEqual(3 * rowPx);
    });

    it.each([4, 1, 0])("keeps the list usable with %i placed rows and details open", (count) => {
      const { items } = timelinePage(timelineSessionProps(timeline, count).status, 0);
      const coverageGaps = Array.from({ length: 20 }, () => ({
        source: "event-record-identity", reason: "duplicate gap",
      }));
      const props = timelineSessionProps({ ...timeline, items, coverageGaps, unplaced: [projected] });
      const message = Array.from({ length: 180 }, () => record.message).join("\n");
      render(<UnifiedTimelineView {...props} inputRecords={[{ ...record, message }]} />);
      fireEvent.click(screen.getByText("Show correlation details"));
      const details = screen.getByRole("region", { name: "Correlation details" });
      const content = count > 0
        ? screen.getByText(items[0].message)
        : screen.getByRole("list", { name: "Unplaced timeline entries" });
      let viewport: HTMLElement | null = content;
      while (viewport && !["auto", "scroll"].includes(getComputedStyle(viewport).overflowY)) {
        viewport = viewport.parentElement;
      }
      if (!viewport) throw new Error("Expected a vertically scrollable viewport around the timeline entries");

      // jsdom has no layout. Check the scroll limits without fixing the exact details cap.
      const rowPx = getLogListMetrics(fontSize).rowHeight + 2;
      const floorPx = Number.parseFloat(getComputedStyle(viewport).minHeight) || 0;
      const detailCapPx = Number(getComputedStyle(details).maxHeight.match(/([0-9.]+)px/)?.[1]);
      expect.soft(floorPx).toBeGreaterThanOrEqual(3 * rowPx);
      expect(detailCapPx).toBeGreaterThan(0);
      // A single-line header and summary occupy 29 and 33 px in the Table strip.
      expect(29 + 33 + detailCapPx + floorPx).toBeLessThanOrEqual(320);

      fireEvent.click(within(viewport).getByRole("button", action));
      const full = within(viewport).getByRole("region", { name: "Full message" });
      // The height cap must resolve against the list's content box, even in a short strip.
      expect(full.style.maxHeight).toMatch(/^min\(.*\b100cqh\b.*\)$/);
      let sizeContainer = full.parentElement;
      while (sizeContainer && sizeContainer.style.containerType !== "size") {
        sizeContainer = sizeContainer.parentElement;
      }
      if (count === 0) {
        expect(sizeContainer).toBe(viewport);
      } else {
        // A full-height child excludes the horizontal scrollbar from the message height.
        expect(sizeContainer?.style.height).toBe("100%");
        expect(sizeContainer?.parentElement).toBe(viewport);
        expect(sizeContainer).toContainElement(content);
      }
    });
  });

  it("bounds coverage-gap details and gives duplicate gaps collision-free keys", () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      render(
        <UnifiedTimelineView
          {...timelineSessionProps({
            ...timeline,
            coverageGaps: Array.from({ length: 105 }, () => ({
              source: "event-record-identity",
              reason: "duplicate gap",
            })),
          })}
        />,
      );

      fireEvent.click(screen.getByText("Show correlation details"));
      expect(screen.getAllByTestId("correlation-gap")).toHaveLength(100);
      expect(
        screen.getByText("Showing the first 100 of 105 coverage gaps; 5 omitted."),
      ).toBeInTheDocument();
      expect(consoleError.mock.calls.flat().join(" ")).not.toMatch(/same key/i);
    } finally {
      consoleError.mockRestore();
    }
  });

  it.each([
    { logItems: 1, eventItems: 2, logs: "1 log line", events: "2 events" },
    { logItems: 2, eventItems: 1, logs: "2 log lines", events: "1 event" },
    { logItems: 0, eventItems: 0, logs: "0 log lines", events: "0 events" },
  ])("labels finalized counts as $logs and $events", ({ logItems, eventItems, logs, events }) => {
    const { status } = timelineSessionProps({ ...timeline, items: [], unplaced: [] }, logItems + eventItems);
    render(<UnifiedTimelineView status={{ ...status, logItems, eventItems }} />);
    expect(screen.getByText(logs)).toBeVisible();
    expect(screen.getByText(events)).toBeVisible();
  });

  it("virtualizes a 100,000-item backend timeline from a bounded first page", () => {
    const items = Array.from({ length: 20 }, (_, index) => ({
      ...timeline.items[0],
      timestampMs: index + 1,
      message: `Paged event ${index + 1}`,
    }));
    const status = {
      sessionId: "large-session",
      revision: 7,
      totalItems: 100_000,
      eventItems: 100_000,
      logItems: 0,
      totalUnplaced: 0,
      totalEdges: 0,
      totalCoverageGaps: 0,
      finalized: true,
    };

    render(
      <UnifiedTimelineView
        status={status}
        initialPage={{
          sessionId: status.sessionId,
          revision: status.revision,
          offset: 0,
          nextOffset: items.length,
          serializedBytes: TEST_PAGE_SERIALIZED_BYTES,
          totalItems: status.totalItems,
          eventItems: status.eventItems,
          logItems: status.logItems,
          totalUnplaced: status.totalUnplaced,
          totalEdges: status.totalEdges,
          totalCoverageGaps: status.totalCoverageGaps,
          items,
          unplacedPreview: [],
          edgesPreview: [],
          coverageGapsPreview: [],
          coverageGapSources: { sources: [], totalSources: 0 },
        }}
        loadPage={vi.fn()}
      />,
    );

    expect(screen.getByText("100,000 events")).toBeInTheDocument();
    expect(screen.getByText("Paged event 1")).toBeInTheDocument();
    expect(document.querySelectorAll("[data-index]")).toHaveLength(20);
  });

  it("evicts distant pages while scanning and reloads an evicted page", async () => {
    const totalItems = 30_000;
    const base = timelineSessionProps(timeline, totalItems);
    const initialPage = timelinePage(base.status, 0);
    const loadPage = vi.fn((offset: number) =>
      Promise.resolve(timelinePage(base.status, offset)),
    );
    const props = { status: base.status, initialPage, loadPage };
    const { rerender } = render(<UnifiedTimelineView {...props} />);

    let simulatedCache = new Map(
      initialPage.items.length > 0
        ? [
            [
              0,
              timelinePageCacheSegment(
                initialPage.items,
                initialPage.serializedBytes,
              ),
            ],
          ]
        : [],
    );
    for (let page = 1; page <= 12; page += 1) {
      const offset = page * EVENT_LOG_TIMELINE_PAGE_SIZE;
      const next = new Map(simulatedCache);
      next.set(
        offset,
        timelinePageCacheSegment(
          timelinePage(base.status, offset).items,
          TEST_PAGE_SERIALIZED_BYTES,
        ),
      );
      simulatedCache = retainTimelinePageCache(
        next,
        timelineRetentionWindowForRange(
          offset,
          offset + virtualWindow.size - 1,
          totalItems,
          EVENT_LOG_TIMELINE_CACHE_RADIUS,
        ),
        { first: offset, last: offset + virtualWindow.size - 1 },
      );
      expect(timelinePageCacheRowCount(simulatedCache)).toBeLessThanOrEqual(
        EVENT_LOG_TIMELINE_PAGE_SIZE * 3,
      );

      virtualWindow.start = offset;
      rerender(<UnifiedTimelineView {...props} />);
      await waitFor(() =>
        expect(loadPage).toHaveBeenCalledWith(
          offset,
          EVENT_LOG_TIMELINE_PAGE_SIZE,
        ),
      );
      expect(await screen.findByText(`Paged event ${offset + 1}`)).toBeInTheDocument();
      expect(document.querySelectorAll("[data-index]")).toHaveLength(20);
    }

    expect(loadPage).toHaveBeenCalledTimes(12);
    virtualWindow.start = 0;
    rerender(<UnifiedTimelineView {...props} />);
    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(13));
    expect(loadPage).toHaveBeenLastCalledWith(
      0,
      EVENT_LOG_TIMELINE_PAGE_SIZE,
    );
    expect(await screen.findByText("Paged event 1")).toBeInTheDocument();
    expect(document.querySelectorAll("[data-index]")).toHaveLength(20);
  });

  it("bounds cumulative cache bytes while retaining the visible segment", () => {
    const heavyCache = new Map<
      number,
      ReturnType<typeof timelinePageCacheSegment>
    >(
      Array.from(
        { length: 100 },
        (_, index): [
          number,
          ReturnType<typeof timelinePageCacheSegment>,
        ] => [
          index,
          {
            items: [
              {
                ...timeline.items[0],
                timestampMs: index,
                message: `Heavy event ${index}`,
              },
            ],
            serializedBytes: 8 * 1024 * 1024,
          },
        ],
      ),
    );

    const retained = retainTimelinePageCache(
      heavyCache,
      { start: 0, endExclusive: 100 },
      { first: 50, last: 50 },
    );

    expect(timelinePageCacheByteCount(retained)).toBeLessThanOrEqual(
      EVENT_LOG_TIMELINE_CACHE_BYTE_LIMIT,
    );
    expect(timelinePageCacheItem(retained, 50)?.message).toBe("Heavy event 50");
  });

  it("retains whole segments and trusts authoritative backend page bytes", () => {
    const items = timelinePage(
      timelineSessionProps(timeline, 2_000).status,
      0,
    ).items;
    const segment = timelinePageCacheSegment(items, 7_654_321);
    const retained = retainTimelinePageCache(
      new Map([[0, segment]]),
      { start: 500, endExclusive: 1_500 },
      { first: 500, last: 519 },
    );

    expect(retained.get(0)).toBe(segment);
    expect(retained.get(0)?.items).toBe(items);
    expect(timelinePageCacheByteCount(retained)).toBe(7_654_321);
  });

  it("keeps one page request active and skips superseded viewport requests", async () => {
    const totalItems = 20_000;
    const base = timelineSessionProps(timeline, totalItems);
    const initialPage = timelinePage(base.status, 0);
    const firstRequest = deferred<ReturnType<typeof timelinePage>>();
    const loadPage = vi.fn((offset: number) =>
      offset === EVENT_LOG_TIMELINE_PAGE_SIZE
        ? firstRequest.promise
        : Promise.resolve(timelinePage(base.status, offset)),
    );
    const props = { status: base.status, initialPage, loadPage };
    const { rerender } = render(<UnifiedTimelineView {...props} />);

    virtualWindow.start = EVENT_LOG_TIMELINE_PAGE_SIZE;
    rerender(<UnifiedTimelineView {...props} />);
    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(1));

    for (let page = 2; page <= 10; page += 1) {
      virtualWindow.start = page * EVENT_LOG_TIMELINE_PAGE_SIZE;
      rerender(<UnifiedTimelineView {...props} />);
    }
    expect(loadPage).toHaveBeenCalledTimes(1);

    await act(async () => {
      firstRequest.resolve(
        timelinePage(base.status, EVENT_LOG_TIMELINE_PAGE_SIZE),
      );
      await firstRequest.promise;
    });
    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(2));
    expect(loadPage).toHaveBeenLastCalledWith(
      10 * EVENT_LOG_TIMELINE_PAGE_SIZE,
      EVENT_LOG_TIMELINE_PAGE_SIZE,
    );
  });

  it("continues a byte-bounded short page from the backend next offset", async () => {
    const totalItems = 2_000;
    const base = timelineSessionProps(timeline, totalItems);
    const initialPage = timelinePage(base.status, 0);
    const firstPage = timelinePage(
      base.status,
      EVENT_LOG_TIMELINE_PAGE_SIZE,
    );
    firstPage.items = firstPage.items.slice(0, 5);
    firstPage.nextOffset = EVENT_LOG_TIMELINE_PAGE_SIZE + 5;
    const loadPage = vi.fn((offset: number) =>
      Promise.resolve(
        offset === EVENT_LOG_TIMELINE_PAGE_SIZE
          ? firstPage
          : timelinePage(base.status, offset),
      ),
    );
    virtualWindow.start = EVENT_LOG_TIMELINE_PAGE_SIZE;
    render(
      <UnifiedTimelineView
        status={base.status}
        initialPage={initialPage}
        loadPage={loadPage}
      />,
    );

    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(2));
    expect(loadPage.mock.calls.map(([offset]) => offset)).toEqual([
      EVENT_LOG_TIMELINE_PAGE_SIZE,
      EVENT_LOG_TIMELINE_PAGE_SIZE + 5,
    ]);
    expect(
      await screen.findByText(
        `Paged event ${EVENT_LOG_TIMELINE_PAGE_SIZE + virtualWindow.size}`,
      ),
    ).toBeInTheDocument();
  });

  it.each([{ sessionId: "new-session" }, { revision: 2 }])(
    "replaces a pending timeline page immediately after %j",
    async (change) => {
      const props = timelineSessionProps(timeline, 2);
      const status = { ...props.status, ...change };
      const stale = deferred<ReturnType<typeof timelinePage>>();
      const oldPage = timelinePage(props.status, 1);
      oldPage.items[0] = { ...oldPage.items[0], message: "Old session row" };
      const next = timelinePage(status, 1);
      props.loadPage.mockReturnValueOnce(stale.promise).mockResolvedValue(next);
      const { rerender } = render(<UnifiedTimelineView {...props} />);
      expect(props.loadPage).toHaveBeenCalledTimes(1);

      rerender(
        <UnifiedTimelineView
          {...props}
          status={status}
          initialPage={{ ...props.initialPage, ...change }}
        />,
      );
      expect(props.loadPage).toHaveBeenCalledTimes(2);
      expect(props.loadPage).toHaveBeenLastCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);
      expect(await screen.findByText(next.items[0].message)).toBeInTheDocument();

      await act(async () => {
        stale.resolve(oldPage);
        await stale.promise;
      });
      expect(screen.getByText(next.items[0].message)).toBeInTheDocument();
      expect(screen.queryByText("Old session row")).toBeNull();
      expect(props.loadPage).toHaveBeenCalledTimes(2);
    },
  );

  it("keeps a pending timeline page when the initial page is shallow-copied", async () => {
    const props = timelineSessionProps(timeline, 2);
    const request = deferred<ReturnType<typeof timelinePage>>();
    const next = timelinePage(props.status, 1);
    props.loadPage.mockReturnValue(request.promise);
    const { rerender } = render(<UnifiedTimelineView {...props} />);
    expect(props.loadPage).toHaveBeenCalledTimes(1);
    expect(props.loadPage).toHaveBeenCalledWith(1, EVENT_LOG_TIMELINE_PAGE_SIZE);

    rerender(<UnifiedTimelineView {...props} initialPage={{ ...props.initialPage }} />);
    expect(props.loadPage).toHaveBeenCalledTimes(1);
    await act(async () => {
      request.resolve(next);
      await request.promise;
    });
    expect(await screen.findByText(next.items[0].message)).toBeInTheDocument();
    expect(props.loadPage).toHaveBeenCalledTimes(1);
  });

  it("never inserts an old-session page after the session changes", async () => {
    const oldBase = timelineSessionProps(timeline, 2_000);
    const newBase = timelineSessionProps(timeline, 2_000);
    newBase.status = { ...newBase.status, sessionId: "new-session" };
    const oldPageRequest = deferred<ReturnType<typeof timelinePage>>();
    const newPage = timelinePage(
      newBase.status,
      EVENT_LOG_TIMELINE_PAGE_SIZE,
    );
    newPage.items[0] = { ...newPage.items[0], message: "New session row" };
    const loadPage = vi
      .fn()
      .mockReturnValueOnce(oldPageRequest.promise)
      .mockResolvedValueOnce(newPage);
    virtualWindow.start = EVENT_LOG_TIMELINE_PAGE_SIZE;
    const { rerender } = render(
      <UnifiedTimelineView
        status={oldBase.status}
        initialPage={timelinePage(oldBase.status, 0)}
        loadPage={loadPage}
      />,
    );
    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(1));

    rerender(
      <UnifiedTimelineView
        status={newBase.status}
        initialPage={timelinePage(newBase.status, 0)}
        loadPage={loadPage}
      />,
    );
    const oldPage = timelinePage(
      oldBase.status,
      EVENT_LOG_TIMELINE_PAGE_SIZE,
    );
    oldPage.items[0] = { ...oldPage.items[0], message: "Old session row" };
    await act(async () => {
      oldPageRequest.resolve(oldPage);
      await oldPageRequest.promise;
    });

    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(2));
    expect(await screen.findByText("New session row")).toBeInTheDocument();
    expect(screen.queryByText("Old session row")).toBeNull();
  });

  it("automatically retries a transient timeline page failure", async () => {
    const totalItems = 2_000;
    const base = timelineSessionProps(timeline, totalItems);
    const initialPage = timelinePage(base.status, 0);
    const loadPage = vi
      .fn()
      .mockRejectedValueOnce(new Error("temporary paging failure"))
      .mockResolvedValueOnce(
        timelinePage(base.status, EVENT_LOG_TIMELINE_PAGE_SIZE),
      );
    virtualWindow.start = EVENT_LOG_TIMELINE_PAGE_SIZE;
    render(
      <UnifiedTimelineView
        status={base.status}
        initialPage={initialPage}
        loadPage={loadPage}
      />,
    );

    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(2));
    expect(
      await screen.findByText(
        `Paged event ${EVENT_LOG_TIMELINE_PAGE_SIZE + 1}`,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry timeline page" })).toBeNull();
  });

  it("stops bounded automatic retries and offers a manual retry", async () => {
    const totalItems = 2_000;
    const base = timelineSessionProps(timeline, totalItems);
    const initialPage = timelinePage(base.status, 0);
    const loadPage = vi
      .fn()
      .mockRejectedValueOnce(new Error("persistent paging failure"))
      .mockRejectedValueOnce(new Error("persistent paging failure"))
      .mockRejectedValueOnce(new Error("persistent paging failure"))
      .mockResolvedValueOnce(
        timelinePage(base.status, EVENT_LOG_TIMELINE_PAGE_SIZE),
      );
    virtualWindow.start = EVENT_LOG_TIMELINE_PAGE_SIZE;
    render(
      <UnifiedTimelineView
        status={base.status}
        initialPage={initialPage}
        loadPage={loadPage}
      />,
    );

    expect(
      await screen.findByText(/persistent paging failure/),
    ).toBeInTheDocument();
    expect(loadPage).toHaveBeenCalledTimes(3);
    fireEvent.click(
      screen.getByRole("button", { name: "Retry timeline page" }),
    );

    await waitFor(() => expect(loadPage).toHaveBeenCalledTimes(4));
    expect(
      await screen.findByText(
        `Paged event ${EVENT_LOG_TIMELINE_PAGE_SIZE + 1}`,
      ),
    ).toBeInTheDocument();
  });
});
