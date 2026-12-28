import { describe, expect, it } from "vitest";
import { eventItem } from "./evtx-correlation-test-fixtures";
import { loadCorrelationWindow } from "./evtx-correlation-window";
import {
  DETAIL_CONTEXT_HALF_WIDTH_MS,
  detailContextWidening,
  rankDetailContext,
} from "./evtx-detail-context-model";
import type { TimelineItem } from "./unified-timeline";

const center = 1_000_000;
const status = { sessionId: "00000000-0000-4000-8000-000000000842", revision: 2 };
const widths = [5_000, 30_000, 120_000, 300_000];
const visible = () => true;

async function read(all: TimelineItem[], displayable: (item: TimelineItem) => boolean = visible, maxCalls = 6) {
  const probes: number[] = [];
  const window = await loadCorrelationWindow({
    status, centerMs: center, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, maxCalls,
    isCancelled: () => false, widening: detailContextWidening(displayable),
    deps: {
      queryWindow: async (_id, startMs, endMs) => {
        probes.push(endMs - center);
        const items = all.filter(({ timestampMs }) => startMs <= timestampMs && timestampMs <= endMs);
        return { ...status, startMs, endMs, items, totalItems: all.length,
          offset: all.filter((item) => item.timestampMs < startMs).length,
          windowItemsBeforeCenter: items.filter((item) => item.timestampMs < center).length,
          windowItems: items.length, omittedItems: 0, nextOffset: null, serializedBytes: 4_096 };
      },
    },
  });
  expect(window.error).toBeNull();
  expect(window.calls).toBeLessThanOrEqual(6);
  return { window, probes };
}

describe("Details context", () => {
  it.each(widths)("stops when the twelfth displayable row enters at ±%i ms", async (width) => {
    const near = Array.from({ length: 11 }, (_, i) => eventItem(i + 1, center + i - 5));
    const hidden = eventItem(12, center + 6);
    const displayable = (item: TimelineItem) => item !== hidden;
    // AgentExecutor.log exemplar from evtx-correlation-window.test.ts.
    const file = "C:\\Logs\\AgentExecutor.log";
    const log: TimelineItem = { timestampMs: center - width, severity: "info",
      message: "Starting Powershell Execution", origin: { kind: "log", file, source: file,
        component: "AgentExecutor", line: 19, recordId: 19, machine: null, bundle: null } };
    const { window, probes } = await read([log, ...near, hidden], displayable);
    expect(probes).toEqual(widths.filter((probe) => probe <= width));
    const result = rankDetailContext(window, displayable, null);
    expect(result.rows).toEqual([log, ...near]);
    expect(result.nearestProven).toBe(true);
  });

  it("chooses by distance before restoring timeline order and leaves the read intact", async () => {
    const offsets = [-8, -7, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, 7];
    const items = offsets.map((ms, i) => eventItem(i + 1, center + ms));
    const { window } = await read(items);
    expect(rankDetailContext(window, visible, null).rows).toEqual(items.slice(2, 14));
    expect(window.items).toEqual(items);
    const partial = { ...window, complete: false, stoppedBy: "callLimit" as const,
      windowItems: items.length + 1, omittedItems: 1, centerComplete: true as const };
    expect(rankDetailContext(partial, visible, null).nearestProven).toBe(false);
  });

  it("favors only the verified occurrence in a center tie sharing one stable ID", async () => {
    const item = eventItem(1, center);
    const origin = item.origin;
    if (origin.kind !== "event") throw new Error("Expected an event fixture");
    const items = Array.from({ length: 13 }, (_, inputOrdinal) => ({ ...item, origin: { ...origin, inputOrdinal } }));
    const { window } = await read(items);
    expect(rankDetailContext(window, visible, null).rows).toEqual(items.slice(0, 12));
    expect(rankDetailContext(window, visible, items[12]).rows).toEqual([...items.slice(0, 11), items[12]]);
    const point = { ...window, halfWidthMs: 0, startMs: center, endMs: center, centerComplete: true as const };
    expect(rankDetailContext(point, visible, items[12]).nearestProven).toBe(false);
  });

  it("requires the full five minutes to prove a sparse result", async () => {
    const items = [eventItem(1, center)];
    const limited = await read(items, visible, 1);
    expect(limited.window).toMatchObject({ complete: true, stoppedBy: "callLimit", halfWidthMs: 5_000 });
    expect(rankDetailContext(limited.window, visible, null).nearestProven).toBe(false);
    const full = await read(items);
    expect(full.probes).toEqual(widths);
    expect(rankDetailContext(full.window, visible, null).nearestProven).toBe(true);
  });
});
