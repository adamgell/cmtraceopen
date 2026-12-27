/**
 * The Details context section as the pane mounts it (#843): the component of EvtxDetailContext fed
 * from the workspace's own sources, with nothing of its own. The session is the workspace's
 * (`useEvtxAnalysisSession`, mapped with `analysisSessionState`), the unread sources are the store's
 * (`useUnreadSources`), the window is the shared reader's (`useEvtxCorrelationWindow`) at a fixed
 * ±5 min. This file protects that wiring: when it reads, what it reads, and what it shows when the
 * session is not there. The list itself is EvtxDetailContext's and the model's.
 */
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

import type { ThemeId } from "../../lib/themes";
import { EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT } from "../../lib/commands";
import { useUiStore } from "../../stores/ui-store";
import { EvtxAnalysisSessionProvider, type EvtxAnalysisSession } from "./evtx-analysis-session";
import {
  ANALYSIS_BUILDING_TEXT,
  NO_SESSION_TEXT,
  READING_WINDOW_TEXT,
  UNREAD_SOURCES_NOTE,
  UPDATING_CORRELATION_TEXT,
} from "./evtx-correlation-copy";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import { eventItem, makeData, recordFor, rid, synthetic } from "./evtx-correlation-test-fixtures";
import type { CorrelationWindowDeps } from "./evtx-correlation-window";
import { DETAIL_CONTEXT_HALF_WIDTH_MS, DETAIL_CONTEXT_TITLE } from "./evtx-detail-context-model";
import { SESSION_KEY, countsFor, logItem, windowReplyFor } from "./evtx-detail-context-test-helpers";
import { useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxStore } from "./evtx-store";
import EvtxDetailContextSection from "./EvtxDetailContextSection";
import sectionSource from "./EvtxDetailContextSection.tsx?raw";
import { EvtxCorrelationProvider, type EvtxCorrelationData } from "./useEvtxCorrelation";

const record = recordFor(20);
const t = record.timestampEpoch;
const [SESSION_ID, REVISION] = SESSION_KEY.split(":") as [string, string];
const STATUS: EvtxAnalysisSession = { sessionId: SESSION_ID, revision: Number(REVISION) };

const around = () => [
  eventItem(19, t - 1_000),
  eventItem(20, t),
  eventItem(21, t + 3_300),
  logItem(7, t + 4_000),
];

/** Injected IO: no wait, and a window call that answers with the entries around the record. */
function makeDeps() {
  const queryWindow = vi.fn<CorrelationWindowDeps["queryWindow"]>(async (sessionId, startMs, endMs) =>
    windowReplyFor(sessionId, STATUS.revision, startMs, endMs, around()),
  );
  const queryTimelinePage = vi.fn<CorrelationWindowDeps["queryTimelinePage"]>();
  const deps: Partial<CorrelationWindowDeps> = { queryWindow, queryTimelinePage, sleep: () => Promise.resolve() };
  return { deps, queryWindow, queryTimelinePage };
}

interface MountOptions {
  status?: EvtxAnalysisSession | null;
  data?: Partial<EvtxCorrelationData>;
  deps?: Partial<CorrelationWindowDeps>;
  selectedRecord?: typeof record;
}

function tree({ status = STATUS, data = {}, deps, selectedRecord = record }: MountOptions) {
  const base = makeData({ items: [], edges: [synthetic("e", rid(20), rid(21))], builtFor: SESSION_KEY, hasItems: false });
  return (
    <div style={{ backgroundColor: "var(--colorNeutralBackground2)" }}>
      <EvtxAnalysisSessionProvider value={status}>
        <EvtxCorrelationProvider value={{ ...base, ...data }}>
          <EvtxDetailContextSection
            record={selectedRecord}
            timeZoneMode="utc"
            windowDeps={deps}
            selectionSettleMs={0}
            sessionSettleMs={0}
          />
        </EvtxCorrelationProvider>
      </EvtxAnalysisSessionProvider>
    </div>
  );
}

const section = () => screen.getByRole("group", { name: DETAIL_CONTEXT_TITLE });
/** Lets the hook's (immediate) wait and the mocked reply settle. */
const settle = () => act(async () => { await Promise.resolve(); await Promise.resolve(); });

beforeEach(() => {
  useUiStore.setState({ themeId: "light" as ThemeId, logListFontSize: 14 });
  useEvtxStore.getState().reset();
  useEvtxLayoutStore.setState({
    panels: { channels: true, insights: true, dock: false },
    railTab: "details",
    activeView: "table",
  });
  useEvtxCorrelationStore.setState({ selectedChainId: null, unplacedOpen: false });
});

afterEach(() => {
  cleanup();
});

describe("when the section reads its window", () => {
  it.each([13, 37])("continues a dense narrow window before widening with %i entries", async (total) => {
    const { deps, queryWindow, queryTimelinePage } = makeDeps();
    const items = [
      ...Array.from({ length: 11 }, (_, i) => eventItem(20 + i, t + i)),
      ...Array.from({ length: total - 11 }, (_, i) => eventItem(99 + i, t + 11)),
    ];
    const serializedBytes = total === 13 ? 5 * 1024 * 1024 : EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT;
    queryWindow.mockImplementation(async (sessionId, startMs, endMs) => ({
      ...windowReplyFor(sessionId, STATUS.revision, startMs, endMs, items),
      items: items.slice(0, 12), omittedItems: total - 12, nextOffset: 12, serializedBytes,
    }));
    queryTimelinePage.mockImplementation(async (sessionId, offset, limit) => {
      const page = items.slice(offset, offset + Math.min(12, limit));
      const next = offset + page.length;
      return {
        sessionId, revision: STATUS.revision, offset, nextOffset: next < total ? next : null,
        totalItems: total, eventItems: total, logItems: 0, totalUnplaced: 0, totalEdges: 0, totalCoverageGaps: 0,
        items: page, serializedBytes, coverageGapSources: null,
        unplacedPreview: [], edgesPreview: [], coverageGapsPreview: [],
      };
    });
    render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(12));
    expect(queryWindow).toHaveBeenCalledExactlyOnceWith(STATUS.sessionId, t - 5_000, t + 5_000, 1_000);
    expect(queryTimelinePage.mock.calls.map(([, offset]) => offset)).toEqual(total === 13 ? [12] : [12, 24]);
    const rows = within(section()).getAllByRole("listitem");
    expect(rows.map((row) => within(row).getByText(/^message /).textContent)).toEqual(
      [...items.slice(0, 11).map((item) => item.message), "message 100"],
    );
    expect(section()).toHaveTextContent(total === 13
      ? "12 nearest of 13 entries within ±5 s"
      : "12 nearest of the 36 entries read");
  });

  function makeBurstDeps(items: ReturnType<typeof eventItem>[]) {
    const { deps, queryWindow, queryTimelinePage } = makeDeps();
    const totalItems = items.length;
    queryWindow.mockImplementation(async (sessionId, startMs, endMs, limit) => {
      const matching = items.filter((item) => item.timestampMs >= startMs && item.timestampMs <= endMs);
      const offset = items.filter((item) => item.timestampMs < startMs).length;
      const page = matching.slice(0, limit);
      const omittedItems = matching.length - page.length;
      return {
        ...windowReplyFor(sessionId, STATUS.revision, startMs, endMs, matching),
        items: page, offset, totalItems, omittedItems,
        nextOffset: omittedItems > 0 ? offset + page.length : null,
        serializedBytes: 1_000_000,
      };
    });
    queryTimelinePage.mockImplementation(async (sessionId, offset, limit) => {
      const page = items.slice(offset, offset + limit);
      const next = offset + page.length;
      return {
        sessionId, revision: STATUS.revision, offset, nextOffset: next < totalItems ? next : null,
        totalItems, eventItems: totalItems, logItems: 0, totalUnplaced: 0, totalEdges: 0, totalCoverageGaps: 0,
        items: page, serializedBytes: 1_000_000, coverageGapSources: null,
        unplacedPreview: [], edgesPreview: [], coverageGapsPreview: [],
      };
    });

    return { deps, queryWindow, queryTimelinePage };
  }

  it("retains the validated prefix when the last narrow read finds only the selected event", async () => {
    const earlier = Array.from({ length: 6_000 }, (_, i) => eventItem(15_999 - i, t - 1));
    const selected = eventItem(20, t);
    const later = Array.from({ length: 11 }, (_, i) => eventItem(20_000 + i, t + 2));
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...earlier, selected, ...later]);
    render(tree({ deps }));

    const context = within(section());
    await waitFor(() => expect(context.getAllByRole("listitem")).toHaveLength(12));
    const rows = context.getAllByRole("listitem");
    expect(rows.map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual([
      ...Array.from({ length: 11 }, (_, i) => `message ${11_000 + i}`),
      selected.message,
    ]);
    expect(rows[11]).toHaveAttribute("aria-current", "true");
    expect(context.getByText(`12 nearest of the ${(5_001).toLocaleString()} entries read`)).toBeInTheDocument();
    expect(section()).toHaveTextContent(`Showing ${(5_001).toLocaleString()} of ${(6_012).toLocaleString()} entries within ±5 s`);
    expect(queryWindow.mock.calls.length + queryTimelinePage.mock.calls.length).toBe(6);
  });

  it("withholds selection when the final centered probe leaves a tied entry unread", async () => {
    const earlier = Array.from({ length: 6_000 }, (_, i) => eventItem(15_999 - i, t - 1));
    const selected = eventItem(20, t);
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...earlier, selected, eventItem(21, t)]);
    const readWindow = queryWindow.getMockImplementation()!;
    queryWindow.mockImplementation((sessionId, startMs, endMs, limit) =>
      readWindow(sessionId, startMs, endMs, startMs === t ? 1 : limit),
    );
    render(tree({ deps }));

    const context = within(section());
    await waitFor(() => expect(context.getAllByRole("listitem")).toHaveLength(12));
    expect(context.getAllByRole("listitem")[11]).toHaveTextContent(selected.message);
    expect(section().querySelector('[aria-current="true"]')).toBeNull();
    expect(queryWindow).toHaveBeenLastCalledWith(STATUS.sessionId, t, t, 1_000);
    expect(queryWindow.mock.calls.length + queryTimelinePage.mock.calls.length).toBe(6);
  });

  it("discloses a failed wider first reply without overstating the retained interval", async () => {
    const items = Array.from({ length: 5 }, (_, i) => eventItem(20 + i, t + i * 1_000));
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps(items);
    const readWindow = queryWindow.getMockImplementation()!;
    const readPage = queryTimelinePage.getMockImplementation()!;
    queryWindow.mockImplementation(async (sessionId, startMs, endMs) => {
      if (startMs !== t - 5_000) throw new Error("wider read down");
      return readWindow(sessionId, startMs, endMs, 1);
    });
    queryTimelinePage.mockImplementation((sessionId, offset) => readPage(sessionId, offset, 1));
    render(tree({ deps }));
    await waitFor(() => expect(section()).toHaveTextContent("wider read down"));
    expect(queryWindow.mock.calls.map(([, startMs]) => t - startMs)).toEqual([5_000, 30_000]);
    expect(queryTimelinePage.mock.calls.map(([, offset]) => offset)).toEqual([1, 2, 3, 4]);
    const context = within(section());
    expect(context.getAllByRole("listitem").map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual(items.map((item) => item.message));
    expect(context.getByText("5 entries within ±5 s")).toBeInTheDocument();
    expect(section()).toHaveTextContent("The search stopped at ±5 s because a wider read failed (wider read down).");
    expect(section()).not.toHaveTextContent(/nearest|within ±30 s|within ±5 min/i);
  });

  it.each(["transport", "revision"] as const)("handles a final narrow probe failure (%s) after five validated pages", async (failure) => {
    const burst = Array.from({ length: 6_000 }, (_, i) => eventItem(15_999 - i, t - 4_000));
    const nearest = Array.from({ length: 12 }, (_, i) => eventItem(20 + i, t + i));
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...burst, ...nearest]);
    const readWindow = queryWindow.getMockImplementation()!;
    queryWindow.mockImplementation(async (sessionId, startMs, endMs, limit) => {
      if (startMs === t - 5_000) return readWindow(sessionId, startMs, endMs, limit);
      if (failure === "transport") throw new Error("narrow probe down");
      return { ...await readWindow(sessionId, startMs, endMs, limit), revision: STATUS.revision + 1 };
    });

    render(tree({ deps }));
    const error = failure === "transport" ? "narrow probe down" : "The event-log analysis session changed while paging.";
    await waitFor(() => expect(section()).toHaveTextContent(error));
    expect(queryTimelinePage.mock.calls.map(([, offset]) => offset)).toEqual([1_000, 2_000, 3_000, 4_000]);
    expect(queryWindow).toHaveBeenCalledTimes(2);
    expect(queryWindow.mock.calls.length + queryTimelinePage.mock.calls.length).toBe(6);
    expect(queryWindow).toHaveBeenLastCalledWith(STATUS.sessionId, t - 3_999, t + 3_999, 1_000);
    const context = within(section());
    if (failure === "revision") {
      expect(context.queryAllByRole("listitem")).toEqual([]);
      expect(section()).toHaveTextContent(`The entries around this event could not be read (${error}).`);
      return;
    }

    const rows = context.getAllByRole("listitem");
    expect(rows.map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual(
      Array.from({ length: 12 }, (_, i) => `message ${11_000 + i}`),
    );
    expect(context.getByText(`12 nearest of the ${(5_000).toLocaleString()} entries read`)).toBeInTheDocument();
    expect(section()).toHaveTextContent(
      `Showing ${(5_000).toLocaleString()} of ${(6_012).toLocaleString()} entries within ±5 s; reading stopped at an error (${error}), so entries and sources may be missing.`,
    );
  });

  it("shows the nearest 12 across a wider prefix and the adjacent selected event", async () => {
    const earlier = Array.from({ length: 5_000 }, (_, i) => eventItem(100 + i, t - 11_000 + i));
    const selected = eventItem(20, t);
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...earlier, selected]);
    render(tree({ deps }));
    const context = within(section());
    await waitFor(() => expect(context.getAllByRole("listitem")).toHaveLength(12));
    const rows = context.getAllByRole("listitem");
    expect(rows.map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual(
      [...earlier.slice(-11), selected].map((item) => item.message),
    );
    expect(rows[11]).toHaveAttribute("aria-current", "true");
    expect(section()).toHaveTextContent(`12 nearest of ${(5_001).toLocaleString()} entries within ±30 s`);
    expect(section()).not.toHaveTextContent(/entries read|call limit/i);
    expect(queryWindow.mock.calls.length + queryTimelinePage.mock.calls.length).toBe(6);
  });

  it.each([1, 10])("continues through the closest tie when only %i of its rows were read", async (visible) => {
    const burst = Array.from({ length: 5_000 - visible }, (_, i) => eventItem(100 + i, t - 4_000));
    const tied = Array.from({ length: 990 + visible }, (_, i) => eventItem(10_000 + 989 + visible - i, t - 1));
    const selected = eventItem(20, t);
    const later = Array.from({ length: 11 }, (_, i) => eventItem(20_000 + i, t + 2));
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...burst, ...tied, selected, ...later]);
    render(tree({ deps }));
    const context = within(section());
    await waitFor(() => expect(context.getAllByRole("listitem")).toHaveLength(12));
    const rows = context.getAllByRole("listitem");
    expect(rows.map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual([
      ...Array.from({ length: 11 }, (_, i) => `message ${10_000 + i}`),
      selected.message,
    ]);
    expect(rows[11]).toHaveAttribute("aria-current", "true");
    expect(section()).toHaveTextContent("12 nearest entries within ±5 s");
    expect(queryWindow).toHaveBeenCalledTimes(1);
    expect(queryTimelinePage.mock.calls.map(([, offset]) => offset)).toEqual([1_000, 2_000, 3_000, 4_000, 5_000]);
  });

  it.each([6_000, 5_999, 5_990])("finds the nearest 12 after %i tied events four seconds earlier", async (count) => {
    const burst = Array.from({ length: count }, (_, i) => eventItem(100 + i, t - 4_000));
    const nearest = Array.from({ length: 12 }, (_, i) => eventItem(20 + i, t + i));
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...burst, ...nearest]);
    render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(12));
    const rows = within(section()).getAllByRole("listitem");
    expect(rows.map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual(
      nearest.map((item) => item.message),
    );
    expect(rows[0]).toHaveAttribute("aria-current", "true");
    expect(section()).not.toHaveTextContent("entries read");
    expect(queryWindow.mock.calls.length + queryTimelinePage.mock.calls.length).toBe(6);
    expect(queryWindow).toHaveBeenLastCalledWith(STATUS.sessionId, t - 3_999, t + 3_999, 1_000);
    expect(queryWindow.mock.invocationCallOrder[1]).toBeGreaterThan(queryTimelinePage.mock.invocationCallOrder[3]!);
  });

  it.each([
    [4_999, 1, 1_001],
    [5_000, 1, 1_001],
    [5_000, 2, 1_001],
    [5_001, 2, 1_001],
    [5_000, 2, 1_011],
    [5_001, 2, 1_011],
  ])("proves the nearest 12 when the sixth page passes %i tied entries %i ms before the selection with %i later entries", async (count, distance, laterCount) => {
    const earlier = Array.from({ length: count }, (_, i) => eventItem(10_000 + count - 1 - i, t - distance));
    const selected = eventItem(20, t);
    const later = Array.from({ length: laterCount }, (_, i) => eventItem(20_000 + i, t + distance + 1));
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...earlier, selected, ...later]);

    render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(12));
    const rows = within(section()).getAllByRole("listitem");
    expect(rows.map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual([
      ...Array.from({ length: 11 }, (_, i) => `message ${10_000 + i}`),
      selected.message,
    ]);
    expect(rows[11]).toHaveAttribute("aria-current", "true");
    expect(section()).toHaveTextContent("12 nearest entries within ±5 s");
    expect(queryWindow.mock.calls.length + queryTimelinePage.mock.calls.length).toBeLessThanOrEqual(6);
  });

  it.each([false, true])("stops at 12 native entries with paired counts (arrive during the read: %s)", async (late) => {
    const { deps, queryWindow, queryTimelinePage } = makeDeps();
    const inputRecords = Array.from({ length: 12 }, (_, i) =>
      i === 5 ? record : { ...recordFor(15 + i), timestampEpoch: t + (i - 5) * 100 },
    );
    const items = inputRecords.map((row, inputOrdinal) => {
      const item = eventItem(row.id, row.timestampEpoch);
      Object.assign(item.origin, { inputOrdinal });
      return item;
    });
    const counts = { ...countsFor([]), inputRecords };
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    queryWindow.mockImplementation(async (sessionId, startMs, endMs) => {
      if (startMs !== t - 5_000) throw new Error("unexpected wider request");
      if (late) await pending;
      return windowReplyFor(sessionId, STATUS.revision, startMs, endMs, items);
    });
    const view = render(tree({ deps, data: { counts: late ? null : counts } }));
    if (late) {
      await waitFor(() => expect(queryWindow).toHaveBeenCalledTimes(1));
      view.rerender(tree({ deps, data: { counts } }));
      release();
    }
    await settle();
    expect(queryWindow).toHaveBeenCalledExactlyOnceWith(STATUS.sessionId, t - 5_000, t + 5_000, 1_000);
    const rows = within(section()).getAllByRole("listitem");
    expect(rows).toHaveLength(12);
    expect(rows[5]).toHaveAttribute("aria-current", "true");
    expect(section()).toHaveTextContent("12 entries within ±5 s");
    view.rerender(tree({ deps, data: { counts: { ...counts } } }));
    await settle();
    expect(queryWindow).toHaveBeenCalledTimes(1);
    expect(queryTimelinePage).not.toHaveBeenCalled();
  });

  it("proves the nearest 12 in a dense session without requesting the wide prefix", async () => {
    const nearest = Array.from({ length: 12 }, (_, i) => eventItem(15 + i, t + (i - 5) * 100));
    const earlier = Array.from({ length: 7_000 - nearest.length }, (_, i) => eventItem(100 + i, t - 250_000 + i));
    const { deps, queryWindow, queryTimelinePage } = makeBurstDeps([...earlier, ...nearest]);
    render(tree({ deps }));
    await waitFor(() => expect(section()).toHaveTextContent("12 entries within ±5 s"));
    expect(within(section()).getAllByRole("listitem")).toHaveLength(12);
    expect(section()).not.toHaveTextContent("entries read");
    expect(queryWindow).toHaveBeenCalledExactlyOnceWith(STATUS.sessionId, t - 5_000, t + 5_000, 1_000);
    expect(queryTimelinePage).not.toHaveBeenCalled();
  });

  it.each([30_000, 120_000, 300_000])("widens until the nearest 12 fit within ±%i ms", async (enoughAt) => {
    const { deps, queryWindow, queryTimelinePage } = makeDeps();
    const items = Array.from({ length: 12 }, (_, i) => eventItem(20 + i, t + (i === 0 ? 0 : enoughAt - 12 + i)));
    queryWindow.mockImplementation(async (sessionId, startMs, endMs) => ({
      ...windowReplyFor(sessionId, STATUS.revision, startMs, endMs, items.filter((item) => item.timestampMs <= endMs)),
      totalItems: items.length,
    }));
    render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(12));
    const widths = [5_000, 30_000, 120_000, 300_000].filter((width) => width <= enoughAt);
    expect(queryWindow.mock.calls).toEqual(widths.map((width) => [STATUS.sessionId, t - width, t + width, 1_000]));
    expect(section()).not.toHaveTextContent("entries read");
    expect(queryTimelinePage).not.toHaveBeenCalled();
  });

  it.each([false, true])("withdraws a narrow result while another record at the same instant is loading (reused ID %s)", async (reusedId) => {
    const { deps, queryWindow } = makeDeps();
    const items = Array.from({ length: 12 }, (_, i) => eventItem(20 + i, t));
    queryWindow.mockImplementationOnce(async (sessionId, startMs, endMs) =>
      windowReplyFor(sessionId, STATUS.revision, startMs, endMs, items),
    );
    queryWindow.mockImplementation(() => new Promise(() => {}));
    const view = render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(12));

    const next = recordFor(21);
    view.rerender(tree({ deps, selectedRecord: { ...next, id: reusedId ? record.id : next.id, timestampEpoch: t } }));
    await waitFor(() => expect(queryWindow).toHaveBeenCalledTimes(2));
    expect(within(section()).queryAllByRole("listitem")).toEqual([]);
    expect(section()).toHaveTextContent(READING_WINDOW_TEXT);
  });

  it("explains a budget stop after a complete narrow result", async () => {
    const { deps, queryWindow } = makeDeps();
    queryWindow.mockImplementation(async (sessionId, startMs, endMs) => ({
      ...windowReplyFor(sessionId, STATUS.revision, startMs, endMs, around()),
      serializedBytes: EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT,
    }));
    render(tree({ deps }));

    await waitFor(() => expect(section()).toHaveTextContent("4 entries within ±2 min"));
    expect(queryWindow).toHaveBeenCalledTimes(3);
    expect(section()).toHaveTextContent("The search stopped at ±2 min because the next read could exceed its memory limit.");
  });

  it("keeps validated rows when the five-minute continuation fails", async () => {
    const { deps, queryWindow, queryTimelinePage } = makeDeps();
    const nearby = around();
    const start = t - DETAIL_CONTEXT_HALF_WIDTH_MS;
    const prefix = [eventItem(5, start), eventItem(6, start + 1)];
    const totalItems = prefix.length + nearby.length;
    queryWindow.mockImplementation(async (sessionId, startMs, endMs) => {
      if (startMs === start) {
        return {
          ...windowReplyFor(sessionId, STATUS.revision, startMs, endMs, [...prefix, ...nearby]),
          items: prefix,
          omittedItems: nearby.length,
          nextOffset: prefix.length,
        };
      }
      return {
        ...windowReplyFor(sessionId, STATUS.revision, startMs, endMs, nearby),
        offset: prefix.length,
        totalItems,
      };
    });
    queryTimelinePage.mockRejectedValue(new Error("timeline down"));

    render(tree({ deps }));

    await waitFor(() => expect(section()).toHaveTextContent("timeline down"));
    expect(queryTimelinePage).toHaveBeenCalledWith(STATUS.sessionId, prefix.length, nearby.length);
    const context = within(section());
    const rows = context.getAllByRole("listitem");
    expect(rows.map((row) => row.querySelector('[data-evtx-ctx="message"]')?.textContent)).toEqual(
      nearby.map((item) => item.message),
    );
    expect(rows[1]).toHaveAttribute("aria-current", "true");
    expect(context.getByText("4 entries within ±2 min")).toBeInTheDocument();
    expect(context.queryByText(/^(?:\d+ nearest of )?\d+ entries within ±5 min$/)).not.toBeInTheDocument();
  });

  it("reads the whole ±5 min when the narrower windows hold fewer than 12 entries", async () => {
    const { deps, queryWindow } = makeDeps();
    render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(4));
    expect(queryWindow).toHaveBeenCalledTimes(4);
    expect(queryWindow).toHaveBeenCalledWith(STATUS.sessionId, t - DETAIL_CONTEXT_HALF_WIDTH_MS, t + DETAIL_CONTEXT_HALF_WIDTH_MS, 1_000);
    expect(DETAIL_CONTEXT_HALF_WIDTH_MS).toBe(300_000);
    expect(within(section()).getByRole("img", { name: /^Exact link to this event/ })).toBeInTheDocument();
  });

  it("reads nothing while the Insights panel is hidden, and reads when it is shown", async () => {
    const { deps, queryWindow } = makeDeps();
    useEvtxLayoutStore.setState({ panels: { channels: true, insights: false, dock: false } });
    render(tree({ deps }));
    await settle();
    expect(queryWindow).not.toHaveBeenCalled();
    act(() => useEvtxLayoutStore.setState({ panels: { channels: true, insights: true, dock: false } }));
    await waitFor(() => expect(queryWindow).toHaveBeenCalledTimes(4));
  });

  it("reads nothing while the rail is on another tab, and reads when it is on Details", async () => {
    const { deps, queryWindow } = makeDeps();
    useEvtxLayoutStore.setState({ railTab: "insights" });
    render(tree({ deps }));
    await settle();
    expect(queryWindow).not.toHaveBeenCalled();
    act(() => useEvtxLayoutStore.setState({ railTab: "details" }));
    await waitFor(() => expect(queryWindow).toHaveBeenCalledTimes(4));
  });

  it("does not read the same request twice when only the counts object changes", async () => {
    const { deps, queryWindow } = makeDeps();
    const view = render(tree({ deps }));
    await waitFor(() => expect(queryWindow).toHaveBeenCalledTimes(4));
    view.rerender(tree({ deps, data: { counts: countsFor([synthetic("e", rid(20), rid(21))]) } }));
    await settle();
    expect(queryWindow).toHaveBeenCalledTimes(4);
  });

  it("reads nothing for a record that has no usable instant", async () => {
    const { deps, queryWindow } = makeDeps();
    const untimed = { ...record, timestampEpoch: null };
    render(
      <EvtxAnalysisSessionProvider value={STATUS}>
        <EvtxCorrelationProvider value={makeData({ items: [], edges: [], builtFor: SESSION_KEY })}>
          <EvtxDetailContextSection record={untimed} timeZoneMode="utc" windowDeps={deps} selectionSettleMs={0} sessionSettleMs={0} />
        </EvtxCorrelationProvider>
      </EvtxAnalysisSessionProvider>,
    );
    await settle();
    expect(queryWindow).not.toHaveBeenCalled();
    expect(section()).toHaveTextContent("This event has no timestamp; it cannot be placed.");
  });
});

describe("what the section takes from the workspace", () => {
  it("shows the store's unread sources", async () => {
    const { deps } = makeDeps();
    act(() =>
      useEvtxStore.setState({
        coverageDetails: [{ source: "Security", kind: "accessDenied", reason: "needs elevation" }],
      }),
    );
    render(tree({ deps }));
    await waitFor(() => expect(section()).toHaveTextContent(UNREAD_SOURCES_NOTE));
  });

  it("pairs the window with the counts of its own session, and shows an icon only for them", async () => {
    const { deps } = makeDeps();
    const other = countsFor([synthetic("e", rid(20), rid(21))], { builtFor: "another:9" });
    render(tree({ deps, data: { counts: other } }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(4));
    expect(within(section()).queryAllByRole("img", { name: /link to this event/ })).toEqual([]);
  });

  it("says the pair is an earlier session's when the counts are", async () => {
    const { deps } = makeDeps();
    const earlier = countsFor([synthetic("e", rid(20), rid(21))], { updating: true });
    render(tree({ deps, data: { counts: earlier } }));
    await waitFor(() => expect(section()).toHaveTextContent(UPDATING_CORRELATION_TEXT));
  });

  it("is a window of the workspace's session, however it is provided: no session in the tree is no session", async () => {
    const { deps, queryWindow } = makeDeps();
    render(tree({ status: null, deps, data: { stage: "unavailable" } }));
    await settle();
    expect(queryWindow).not.toHaveBeenCalled();
    expect(section()).toHaveTextContent(NO_SESSION_TEXT);
  });
});

describe("the three states of the session", () => {
  it("says the analysis is being built while the stage is pending, and waits", async () => {
    const { deps, queryWindow } = makeDeps();
    render(tree({ status: null, deps, data: { stage: "pending" } }));
    await settle();
    expect(queryWindow).not.toHaveBeenCalled();
    expect(section()).toHaveTextContent(ANALYSIS_BUILDING_TEXT);
  });

  it("says there is no analysis when there is none and none is coming", async () => {
    const { deps } = makeDeps();
    render(tree({ status: null, deps, data: { stage: "ready" } }));
    await settle();
    expect(section()).toHaveTextContent(NO_SESSION_TEXT);
    expect(section()).not.toHaveTextContent(ANALYSIS_BUILDING_TEXT);
  });

  it("says it is reading while the session is there and the window is on its way", async () => {
    const pending = new Promise<never>(() => undefined);
    const { deps } = makeDeps();
    render(tree({ deps: { ...deps, queryWindow: () => pending } }));
    await settle();
    expect(section()).toHaveTextContent(READING_WINDOW_TEXT);
    expect(section()).toHaveAttribute("aria-busy", "true");
  });

  it.each([1, 2])("withdraws revision 1 while revision 2 loads with revision %i counts", async (revision) => {
    const { deps, queryWindow } = makeDeps();
    const view = render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(4));
    expect(within(section()).getByRole("img", { name: /^Exact link to this event/ })).toBeInTheDocument();

    queryWindow.mockImplementation(() => new Promise(() => {}));
    const counts = countsFor([synthetic("e", rid(20), rid(21))], { builtFor: `${SESSION_ID}:${revision}` });
    view.rerender(tree({ deps, status: { ...STATUS, revision: 2 }, data: { counts } }));
    await settle();
    expect(within(section()).queryAllByRole("listitem")).toEqual([]);
    expect(within(section()).queryAllByRole("img", { name: /link to this event/ })).toEqual([]);
    expect(section()).toHaveTextContent(READING_WINDOW_TEXT);
  });

  it("keeps listing the window it read while the session is rebuilt, and drops it when none is coming", async () => {
    const { deps } = makeDeps();
    const view = render(tree({ deps }));
    await waitFor(() => expect(within(section()).getAllByRole("listitem")).toHaveLength(4));

    // The workspace holds the status at null for the whole rebuild; the stage says one is on the way.
    const counts = countsFor([synthetic("e", rid(20), rid(21))], { updating: true });
    view.rerender(tree({ status: null, deps, data: { stage: "pending", counts } }));
    await settle();
    expect(within(section()).getAllByRole("listitem")).toHaveLength(4);
    expect(section()).toHaveTextContent(UPDATING_CORRELATION_TEXT);
    expect(within(section()).getByRole("img", { name: /^Exact link to this event/ })).toBeInTheDocument();

    view.rerender(tree({ status: null, deps, data: { stage: "unavailable", counts } }));
    await settle();
    expect(within(section()).queryAllByRole("listitem")).toEqual([]);
    expect(section()).toHaveTextContent(NO_SESSION_TEXT);
  });
});

describe("what the section is made of", () => {
  it("reads every source from the workspace's own, and defines none of them", () => {
    for (const used of [
      "useEvtxAnalysisSession",
      "useUnreadSources",
      "useEvtxCorrelationWindow",
      "useEvtxCorrelationData",
      "analysisSessionState",
      "dockCenterMs",
      "DETAIL_CONTEXT_HALF_WIDTH_MS",
    ]) {
      expect(sectionSource, used).toContain(used);
    }
    // No parallel reader, producer or session rule.
    expect(sectionSource).not.toMatch(/loadCorrelationWindow|unreadSourcesFrom|coverageDetails|stage\s*===|useEffect\(/);
    expect(sectionSource).not.toMatch(/from "\.\/EvtxCorrelationLanes"|from "\.\/EvtxCorrelationView"/);
  });
});
