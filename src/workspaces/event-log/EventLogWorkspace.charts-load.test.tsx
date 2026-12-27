import { Profiler } from "react";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

// React bypasses its fallback retry delay in act. Observe the committed panel at
// loader entry instead of timing a retry or replacing the real lazy component.
const starts = vi.hoisted(() => [] as Array<{ component: unknown; status: string | null }>);
vi.mock("react", async (importOriginal) => {
  const react = await importOriginal<typeof import("react")>();
  const lazy: typeof react.lazy = (load) => react.lazy(async () => {
    const status = document.querySelector('[data-evtx-view="charts"] [role="status"]')?.textContent ?? null;
    const module = await load();
    starts.push({ component: module.default, status });
    return module;
  });
  return { ...react, lazy };
});
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn().mockResolvedValue(null) }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn().mockResolvedValue(() => undefined) }));
vi.mock("./event-analysis-session", () => ({
  buildEventLogAnalysisSession: vi.fn(() => new Promise(() => undefined)),
  EventLogAnalysisCancelled: class extends Error {},
}));

import { EventLogWorkspace } from "./EventLogWorkspace";
import { sanitizeLayout, useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxStore } from "./evtx-store";

afterEach(() => {
  cleanup();
  useEvtxStore.getState().reset();
  useEvtxLayoutStore.setState(sanitizeLayout(undefined));
  vi.restoreAllMocks();
});

it("commits a loading status in the selected Charts panel before the cold import can suspend", async () => {
  useEvtxLayoutStore.setState({ ...sanitizeLayout(undefined), activeView: "table" });
  useEvtxStore.setState({
    sourceMode: "live", timeWindow: "all",
    channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
    selectedChannels: new Set(["Application"]), loadedChannels: new Set(["Application"]),
    records: [{
      id: 1, eventRecordId: 101, timestamp: "2026-08-18T12:00:00Z",
      timestampEpoch: Date.parse("2026-08-18T12:00:00Z"), provider: "Example Provider",
      channel: "Application", eventId: 42, level: "Information", computer: "TEST-PC",
      message: "Example event message", eventData: [], rawXml: "<Event />", sourceLabel: "Live",
    }],
  });
  const chartCommits: Array<string | null> = [];
  render(
    <Profiler id="workspace" onRender={() => {
      const charts = document.querySelector('[data-evtx-view="charts"]');
      if (charts) chartCommits.push(charts.querySelector('[data-testid="kpi-value-events"]')?.textContent ?? null);
    }}>
      <EventLogWorkspace />
    </Profiler>,
  );
  expect(screen.getByRole("tabpanel", { name: "Table" })).toBeVisible();
  expect(screen.queryByTestId("evtx-charts-view")).toBeNull();
  const tabs = screen.getByRole("tablist", { name: "Layout" });
  fireEvent.click(within(tabs).getByRole("tab", { name: "Charts" }));
  const panel = screen.getByRole("tabpanel", { name: "Charts" });
  expect(within(panel).getByRole("status")).toHaveTextContent("Loading view");
  expect(await within(panel).findByTestId("kpi-value-events", {}, { timeout: 10_000 })).toHaveTextContent("1");
  expect(panel).not.toHaveTextContent("Loading view");
  expect(tabs).toBeVisible();
  const chart = await import("./EvtxChartsView");
  expect(starts.filter(({ component }) => component === chart.default).map(({ status }) => status))
    .toEqual(["Loading view..."]);

  fireEvent.click(within(tabs).getByRole("tab", { name: "Table" }));
  expect(screen.queryByTestId("evtx-charts-view")).toBeNull();
  chartCommits.length = 0;
  fireEvent.click(within(tabs).getByRole("tab", { name: "Charts" }));
  expect(chartCommits[0]).toBe("1");
  expect(within(panel).getByTestId("kpi-value-events")).toBeVisible();
}, 15_000);
