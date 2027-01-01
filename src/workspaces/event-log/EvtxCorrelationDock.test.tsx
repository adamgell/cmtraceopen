import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { tokens } from "@fluentui/react-components";
import { contrastRatio } from "../../lib/color-contrast";
import { getAllThemes } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import type { LogEntry } from "../../types/log";
import { buildEvtxVisualTokens, resolveToken } from "./evtx-visual-tokens";
import EvtxCorrelationDock from "./EvtxCorrelationDock";
import { useEvtxCorrelationStore } from "./evtx-correlation-store";
import { eventItem, makeData, recordFor, rid, synthetic } from "./evtx-correlation-test-fixtures";
import { DEFAULT_CORRELATION_WINDOW_DEPS as deps } from "./evtx-correlation-window";
import { sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxStore } from "./evtx-store";
import { timelineOriginId } from "./unified-timeline";
import { EvtxCorrelationProvider } from "./useEvtxCorrelation";

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => undefined),
}));

const settle = () => act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
const open = { name: "Open in Correlation view" };
const dock = () => screen.getByRole("region", { name: "Correlation dock" });

function prepareDock() {
  vi.useFakeTimers();
  useEvtxStore.getState().reset();
  useEvtxLayoutStore.setState(sanitizeLayout(undefined));
  useEvtxLayoutStore.getState().setPanel("dock", true);
  useEvtxCorrelationStore.getState().selectChain(null);
}

function show(partial = false, scenario?: "wrong total" | "event overdraw" | "bad entry" | "partial edges" | "six lanes" | "UTC text") {
  prepareDock();
  const timed = [recordFor(1), { ...recordFor(2), channel: "Linked" }, recordFor(120)];
  if (scenario === "six lanes") {
    timed.splice(2, 1, ...[3, 5, 6, 7].map((n) => ({ ...recordFor(n), channel: `Alpha${n}` })));
  }
  const placed = timed.map(record => ({ ...record, activityId: record.id === 120 ? null : "key-pair" }));
  const records = placed.map(record => scenario === "UTC text" && record.id === 120
    ? { ...record, timestamp: new Date(record.timestampEpoch).toISOString(), timestampEpoch: null }
    : record);
  const submitted = [...records, { ...recordFor(4), timestampEpoch: null }];
  useEvtxStore.setState({ records: submitted, selectedRecordId: scenario === "UTC text" ? 120 : 1, isLoading: false, timeZoneMode: "utc" });
  const items = placed.map(({ id, timestampEpoch, channel, activityId }, inputOrdinal) => {
    const item = eventItem(id, timestampEpoch);
    if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
    return { ...item, origin: { ...item.origin, channel, inputOrdinal, activityId, stableId: rid(id).replace("System", channel) } };
  });
  const linkedItem = items[1];
  if (!linkedItem) throw new Error("Expected a linked event fixture");
  const edges = [synthetic("pair", rid(1), linkedItem.origin.stableId)];
  if (scenario === "six lanes") {
    for (const item of items.slice(2)) {
      const edge = synthetic("pair", rid(1), item.origin.stableId);
      edges.push({ ...edge, id: `pair-${item.origin.recordId}` });
    }
  }
  const totalEdges = edges.length + Number(scenario === "partial edges");
  const scope = { visibleCount: submitted.length, loadedCount: submitted.length, textLogCount: 0 };
  const data = { ...makeData({ items, edges, totalEdges, scope }), inputRecords: submitted };
  const status = { sessionId: "session", revision: 1, totalItems: items.length };
  const query = vi.spyOn(deps, "queryWindow").mockImplementation(async (_, startMs, endMs) => {
    const rows = items.filter((item) => item.timestampMs >= startMs && item.timestampMs <= endMs);
    const firstRow = rows[0];
    if (!firstRow) throw new Error("Expected a window fixture row");
    const offset = items.indexOf(firstRow);
    const taken = partial ? 1 : rows.length;
    const replyItems: ReturnType<typeof eventItem>[] = rows.slice(0, taken);
    if (scenario === "bad entry") {
      const neighbor = rows[1];
      if (!neighbor) throw new Error("Expected a neighboring fixture row");
      replyItems[1] = {
        ...neighbor, message: "Impossible neighbor", logInput: { kind: "entry", ordinal: 999 },
        origin: { kind: "log", file: "Ghost.log", source: "Ghost.log", line: 1, recordId: 1,
          component: null, machine: null, bundle: null },
      };
    }
    return { ...status, totalItems: scenario === "wrong total" ? 4 : status.totalItems,
      startMs, endMs, offset, windowItems: rows.length,
      windowItemsBeforeCenter: rows.filter((item) => item.timestampMs < (startMs + endMs) / 2).length,
      items: replyItems, omittedItems: rows.length - taken, serializedBytes: 1024,
      nextOffset: taken < rows.length ? offset + taken : null };
  });
  vi.spyOn(deps, "queryTimelinePage").mockRejectedValue(new Error("Continuation failed"));
  const dockStatus = scenario === "event overdraw" ? { ...status, eventItems: 1, logItems: 2 } : status;
  render(<EvtxCorrelationProvider value={data}>
    <EvtxCorrelationDock status={dockStatus} submitted={submitted} />
  </EvtxCorrelationProvider>);
  return { query, data };
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
  useEvtxStore.getState().reset();
  useEvtxCorrelationStore.getState().selectChain(null);
  useEvtxLayoutStore.setState({ ...sanitizeLayout(undefined), dockCollapsed: false });
});

it.each(getAllThemes())("keeps the dock header, chain entries and Exact badge at 4.5:1 in $id", async (theme) => {
  const { themeId } = useUiStore.getState();
  useUiStore.setState({ themeId: theme.id });
  try {
    show();
    await settle();
    const region = dock();
    const panel = within(region);
    const resolve = (value: string) => resolveToken(value, theme);
    const painted = (element: HTMLElement, property: "color" | "backgroundColor", fallback: string) => {
      let node: HTMLElement | null = element;
      while (node) {
        const value = node.style[property];
        if (value) return resolve(value);
        if (node === region) break;
        node = node.parentElement;
      }
      return resolve(fallback);
    };
    const entries = panel.getByRole("list", { name: "Chain entries in this window" });
    const labels = [panel.getByText("Correlation"), panel.getByText(/^around /), within(entries).getByText(/message 1$/)];
    for (const label of labels) {
      const foreground = painted(label, "color", tokens.colorNeutralForeground1);
      const background = painted(label, "backgroundColor", tokens.colorNeutralBackground2);
      expect.soft(contrastRatio(foreground, background), `${theme.id} ${label.textContent}`).toBeGreaterThanOrEqual(4.5);
    }
    const badge = panel.getByText("Exact");
    const exact = buildEvtxVisualTokens(theme).strengths.exact;
    expect(badge.style.color).toBe(exact.foreground);
    expect(badge.style.backgroundColor).toBe(exact.background);
    expect(contrastRatio(resolve(badge.style.color), resolve(badge.style.backgroundColor))).toBeGreaterThanOrEqual(4.5);
  } finally {
    act(() => useUiStore.setState({ themeId }));
  }
});

it("draws the selected chain in its 75-second window and opens that chain", async () => {
  const { query, data } = show();
  await settle();
  const center = recordFor(1).timestampEpoch;
  expect(query).toHaveBeenCalledWith("session", center - 75_000, center + 75_000, expect.any(Number));
  const plot = within(screen.getByTestId("lane-plot"));
  for (const n of [1, 2]) expect(plot.getByRole("button", { name: new RegExp(`message ${n},`) })).toBeVisible();
  const chain = data.model?.chains[0];
  if (!chain?.title) throw new Error("Expected a titled fixture chain");
  expect(dock()).toHaveTextContent("Exact");
  expect(dock()).toHaveTextContent(chain.title);
  expect(dock()).toHaveTextContent("key-pair");
  fireEvent.click(screen.getByRole("button", open));
  expect(useEvtxLayoutStore.getState().activeView).toBe("correlation");
  expect(useEvtxCorrelationStore.getState().selectedChainId).toBe(chain.id);
});

it("centers the initial dock read on a Windows event with UTC text and no epoch", async () => {
  const { query } = show(false, "UTC text");
  await settle();
  const center = recordFor(120).timestampEpoch;
  expect(query).toHaveBeenCalledExactlyOnceWith("session", center - 75_000, center + 75_000, expect.any(Number));
  const plot = within(screen.getByTestId("lane-plot"));
  expect(plot.getByRole("button", { name: /message 120, Selected$/ })).toBeVisible();
  expect(within(dock()).queryByRole("button", open)).toBeNull();
});

it("recenters, clears the prior chain and skips reads for an untimed selection", async () => {
  const { query } = show();
  await settle();
  expect(screen.getByRole("button", open)).toBeEnabled();
  act(() => useEvtxStore.getState().setSelectedRecordId(120));
  await settle();
  const center = recordFor(120).timestampEpoch;
  expect(query).toHaveBeenLastCalledWith("session", center - 75_000, center + 75_000, expect.any(Number));
  expect(dock()).toHaveTextContent("No other entries in this view within ±75 s.");
  expect(dock()).not.toHaveTextContent("key-pair");
  act(() => useEvtxStore.getState().setSelectedRecordId(4));
  await settle();
  expect(dock()).toHaveTextContent("This event has no timestamp; it cannot be placed.");
  expect(query).toHaveBeenCalledTimes(2);
  expect(screen.queryByTestId("lane-plot")).toBeNull();
});

it.each(["filtered out", "access denied"])("limits the single-entry notice to this view when Security is %s", async (mode) => {
  prepareDock();
  const center = recordFor(1);
  const denied = mode === "access denied";
  const records = denied ? [center] : [center, { ...recordFor(2), channel: "Security" }];
  const selectedChannels = new Set(denied ? ["System", "Security"] : ["System"]);
  const submitted = records.filter(({ channel }) => selectedChannels.has(channel));
  useEvtxStore.setState({
    sourceMode: "live", records, selectedRecordId: center.id, isLoading: false, selectedChannels,
    loadedChannels: new Set(records.map(({ channel }) => channel)),
    coverageDetails: denied ? [{ source: "Security", kind: "accessDenied", unreadChannel: "Security", reason: "Access denied" }] : [],
  });
  const selected = eventItem(center.id, center.timestampEpoch);
  if (selected.origin.kind !== "event") throw new Error("Expected an event fixture");
  selected.origin.inputOrdinal = 0;
  const status = { sessionId: "session", revision: 1, totalItems: 1, eventItems: 1, logItems: 0 };
  const scope = { visibleCount: submitted.length, loadedCount: records.length, textLogCount: 0 };
  const data = { ...makeData({ items: [selected], edges: [], scope }), inputRecords: submitted };
  const query = vi.spyOn(deps, "queryWindow").mockImplementation(async (_, startMs, endMs) => ({
    ...status, startMs, endMs, offset: 0, windowItems: 1, windowItemsBeforeCenter: 0,
    items: [selected], omittedItems: 0, serializedBytes: 1024, nextOffset: null,
  }));
  render(<EvtxCorrelationProvider value={data}>
    <EvtxCorrelationDock status={status} submitted={submitted} />
  </EvtxCorrelationProvider>);
  await settle();
  expect(query).toHaveBeenCalledWith("session", center.timestampEpoch - 75_000, center.timestampEpoch + 75_000, expect.any(Number));
  expect.soft(dock()).not.toHaveTextContent(/No other sources/);
  expect(dock()).toHaveTextContent("No other entries in this view within ±75 s.");
});

it("withholds chain actions and keys when the window disagrees with the session total", async () => {
  const { query } = show(false, "wrong total");
  await settle();
  expect(query).toHaveBeenCalled();
  expect.soft(screen.queryByRole("button", open)).toBeNull();
  expect(dock()).not.toHaveTextContent("key-pair");
});

it("withholds the chain when the first window contains more events than the session", async () => {
  const { query } = show(false, "event overdraw");
  await settle();
  expect(query).toHaveBeenCalledTimes(1);
  expect.soft(screen.queryByRole("button", open)).toBeNull();
  expect(dock()).not.toHaveTextContent("key-pair");
});

it("excludes a standalone neighbor outside the submitted log inputs", async () => {
  const { query } = show(false, "bad entry");
  await settle();
  expect(query).toHaveBeenCalled();
  expect.soft(screen.queryByRole("button", { name: /Impossible neighbor/ })).toBeNull();
  expect(dock()).not.toHaveTextContent("Ghost.log");
});

it.each(["valid", "untimed", "wrong source", "wrong timestamp", "linked", "linked wrong source"] as const)(
  "checks a standalone neighbor against its submitted entry (%s)", async (mode) => {
    prepareDock();
    const linked = mode === "linked" || mode === "linked wrong source";
    const center = { ...recordFor(1), ...(linked ? { activityId: "key-pair" } : {}) };
    const other = recordFor(2);
    const untimed = mode === "untimed";
    const records = untimed ? [center, other] : [center];
    useEvtxStore.setState({ records, selectedRecordId: center.id, isLoading: false, timeZoneMode: "utc" });
    const submittedEntries: readonly LogEntry[] = [{
      id: 1, lineNumber: 1, message: "Standalone neighbor", component: null,
      timestamp: untimed ? null : other.timestampEpoch + Number(mode === "wrong timestamp"),
      timestampDisplay: null, severity: "Info", thread: null, threadDisplay: null,
      sourceFile: mode === "linked wrong source" ? "Actual.log" : null, format: "Ccm", timezoneOffset: null,
      filePath: mode === "wrong source" ? "Actual.log" : "Ghost.log",
    }];
    const status = { sessionId: "session", revision: 1, totalItems: 2,
      eventItems: records.length, logItems: untimed ? 0 : 1, totalUnplaced: untimed ? 1 : 0 };
    const selected = eventItem(1, center.timestampEpoch);
    if (selected.origin.kind !== "event") throw new Error("Expected an event fixture");
    selected.origin.inputOrdinal = 0;
    const neighbor: ReturnType<typeof eventItem> = {
      timestampMs: other.timestampEpoch, severity: "info", message: "Standalone neighbor",
      logInput: { kind: "entry", ordinal: 0 },
      origin: { kind: "log", file: "Ghost.log", source: "Ghost.log", line: 1, recordId: 1,
        component: null, machine: null, bundle: null },
    };
    const query = vi.spyOn(deps, "queryWindow").mockImplementation(async (_, startMs, endMs) => ({
      ...status, startMs, endMs, offset: 0, windowItems: 2, windowItemsBeforeCenter: 0,
      items: [selected, neighbor], omittedItems: 0, serializedBytes: 1024, nextOffset: null,
    }));
    const view = <EvtxCorrelationDock status={status} submitted={records} submittedEntries={submittedEntries} />;
    if (linked) {
      const edge = synthetic("pair", rid(1), timelineOriginId(neighbor.origin));
      selected.origin.activityId = edge.key.value;
      const items = [selected, neighbor].map(item => ({ ...item, origin: { ...item.origin } }));
      const data = { ...makeData({ items, edges: [edge],
        scope: { visibleCount: 1, loadedCount: 1, textLogCount: 1 } }), inputRecords: records };
      expect(data.model?.linkedPairs[0]?.endpointObservations).toEqual([edge.evidence]);
      render(<EvtxCorrelationProvider value={data}>{view}</EvtxCorrelationProvider>);
    } else render(view);
    await settle();
    expect(query).toHaveBeenCalledTimes(1);
    expect(dock()).not.toHaveTextContent("Reading the correlation window");
    if (linked) {
      const panel = within(dock());
      expect(panel.getByRole("button", { name: /message 1,/ })).toBeVisible();
      const badge = panel.queryByText("Exact");
      const action = panel.queryByRole("button", open);
      const peer = panel.queryByRole("button", { name: /Standalone neighbor,/ });
      if (mode === "linked") {
        expect(peer).toBeVisible();
        expect(badge).toBeVisible();
        expect(action).toBeEnabled();
      } else {
        expect(peer).toBeNull();
        expect.soft(badge).toBeNull();
        expect.soft(action).toBeNull();
      }
      return;
    }
    const marker = within(dock()).queryByRole("button", { name: /Standalone neighbor, Nearby/ });
    if (mode === "valid") {
      expect(marker).toBeVisible();
      expect(dock()).toHaveTextContent(/Also nearby:.*Ghost\.log/);
    } else {
      expect.soft(marker).toBeNull();
      expect(dock()).not.toHaveTextContent("Ghost.log");
    }
  },
);

it("discloses incomplete edge evidence without declaring the pair exact", async () => {
  const { data } = show(false, "partial edges");
  await settle();
  expect(data.edges.complete).toBe(false);
  expect.soft(dock()).toHaveTextContent(/incomplete|edges? (?:were )?not loaded/i);
  expect(within(dock()).queryByText("Exact")).toBeNull();
});

it("counts a connector hidden with its sixth lane as omitted", async () => {
  show(false, "six lanes");
  await settle();
  expect(screen.getByTestId("lane-plot").querySelectorAll("[data-marker]")).toHaveLength(5);
  expect(dock()).toHaveTextContent(/1 markers? and 1 connectors? omitted/i);
});

it("discloses an incomplete window when the continuation fails", async () => {
  show(true);
  await settle();
  expect(deps.queryTimelinePage).toHaveBeenCalled();
  expect(dock()).toHaveTextContent(/incomplete|partial window/i);
  expect(dock()).not.toHaveTextContent(/No other (?:sources|entries)/);
});

it.each(["Retry window", "Close correlation dock"])("preserves keyboard focus when retrying with %s focused", async (name) => {
  const { query } = show(true);
  await settle();
  const button = (label: string) => within(dock()).getByRole("button", { name: label });
  const retry = button("Retry window");
  const initial = button(name);
  const expected = initial === retry ? button("Collapse correlation") : initial;
  act(() => initial.focus());
  expect(initial).toHaveFocus();
  fireEvent.click(retry);
  expect(dock()).toHaveTextContent("Reading the correlation window");
  expect(retry).not.toBeInTheDocument();
  expect.soft(expected).toHaveFocus();
  await settle();
  expect(query).toHaveBeenCalledTimes(2);
  expect(button("Retry window")).toBeVisible();
  expect(expected).toHaveFocus();
});

it.each(["collapsed", "hidden"])("does not read while %s", async (mode) => {
  const { query } = show();
  if (mode === "collapsed") fireEvent.click(screen.getByRole("button", { name: "Collapse correlation" }));
  else act(() => useEvtxLayoutStore.getState().setPanel("dock", false));
  act(() => useEvtxStore.getState().setSelectedRecordId(120));
  await settle();
  expect(query).not.toHaveBeenCalled();
  expect(deps.queryTimelinePage).not.toHaveBeenCalled();
});
