import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("../../fixtures/event-log-data", () => {
  const input = JSON.parse(readFileSync("e2e/fixtures/event-log-engine-input.json", "utf8"));
  const replies = JSON.parse(readFileSync("e2e/fixtures/event-log-engine-replies.json", "utf8"));
  const hash = createHash("sha256").update(JSON.stringify(input)).digest("hex");
  if (hash !== replies.provenance.inputSha256) throw new Error("Stale full event-log capture");
  return {
    buildParseResult: () => input,
    loadEngineReplays: () => ({ [hash]: { records: input.records, replies } }),
    engineInputSha256: () => hash,
    buildSourceSelections: () => [],
    buildSourceManifest: () => ({}),
  };
});

const register = vi.hoisted(() => vi.fn());
vi.mock("../helpers", () => ({
  test: Object.assign(vi.fn(), {
    use: vi.fn(),
    describe: (_name: string, define: () => void) => define(),
    beforeEach: register,
  }),
  captureScreenshot: vi.fn(),
  dismissSplash: vi.fn(),
  expect,
}));

afterEach(() => vi.unstubAllGlobals());

it("records the complete dock window and each widening step from the native timeline", async () => {
  const fixture = await vi.importActual<typeof import("../../fixtures/event-log-data")>("../../fixtures/event-log-data");
  const parsed = fixture.buildParseResult();
  const input = fixture.engineInput(parsed);
  const requests = [
    ["dock", 76, 91915, [75_000]],
    ["selectedContext", 404, 89131, [5_000, 30_000, 120_000, 300_000]],
    ["dockContext", 76, 91915, [5_000, 30_000, 120_000, 300_000]],
    ["viewportContext", 1098, 92206, [5_000, 30_000, 120_000, 300_000]],
  ] as const;
  const fields = ["records", "coverageGaps", "chunkRecordLimit", "pageSize", "sessionId"];
  expect(Object.keys(input)).toEqual(fields);
  for (const suffix of ["", "-brush", "-resize-start", "-resize-end", "-finding", "-triage"]) {
    const bytes = readFileSync(`e2e/fixtures/event-log-engine${suffix}-input.json`);
    const data = JSON.parse(bytes.toString("utf8"));
    expect(Object.keys(data)).toEqual(fields);
    const hash = createHash("sha256").update(bytes).digest("hex");
    expect(hash).toBe(fixture.engineInputSha256(data));
  }
  const { loadEngineReplays } = await import("../../fixtures/event-log-data");
  const full = loadEngineReplays(parsed)[fixture.engineInputSha256(parsed)];
  if (!full) throw new Error("Missing full event-log capture");
  const { replies } = full;
  const timeline = replies.timelinePages.flatMap(({ page }) => page.items);
  const expected = requests.flatMap(([label, eventId, eventRecordId, widths]) => {
    const inputOrdinal = input.records.findIndex(row => row.eventId === eventId && row.eventRecordId === eventRecordId);
    const centerMs = input.records[inputOrdinal]?.timestampEpoch;
    if (centerMs == null) throw new Error(`Missing timed event ${eventRecordId}`);
    return widths.map(halfWidthMs => {
      const name = halfWidthMs === widths[widths.length - 1] ? label : `${label}-${halfWidthMs}`;
      const startMs = centerMs - halfWidthMs;
      const endMs = centerMs + halfWidthMs;
      const items = timeline.filter(({ timestampMs }) => timestampMs >= startMs && timestampMs <= endMs);
      const before = items.filter(({ timestampMs }) => timestampMs < centerMs).length;
      if (name === "dock") expect(before).toBeGreaterThan(0);
      expect(items).toContainEqual(expect.objectContaining({
        timestampMs: centerMs, origin: expect.objectContaining({ inputOrdinal }),
      }));
      return {
        name, centerMs, halfWidthMs, startMs, endMs, limit: 1_000,
        window: expect.objectContaining({
          sessionId: replies.sessionId, revision: replies.finalize.revision, startMs, endMs,
          offset: timeline.filter(({ timestampMs }) => timestampMs < startMs).length,
          totalItems: timeline.length, windowItems: items.length, windowItemsBeforeCenter: before,
          items, omittedItems: 0, nextOffset: null,
        }),
      };
    });
  });
  const windows = JSON.parse(readFileSync("e2e/fixtures/event-log-engine-windows.json", "utf8"));
  expect(windows).toEqual({
    inputSha256: fixture.engineInputSha256(parsed),
    timelineWindows: expected.map(({ window: _window, ...request }) => request),
  });
  expect(replies).toHaveProperty("timelineWindows", expected);
});

it("withholds the recorded analysis when the final chunk never arrives", async () => {
  const ipc: Record<string, (args: unknown) => unknown> = {};
  vi.stubGlobal("__e2e_ipc_overrides__", ipc);
  await import("../event-logs.spec");
  const { buildParseResult, engineInputSha256, loadEngineReplays } = await import("../../fixtures/event-log-data");
  const parsed = buildParseResult();
  const full = loadEngineReplays(parsed)[engineInputSha256(parsed)];
  if (!full) throw new Error("Missing full event-log capture");
  const { records, replies } = full;
  const installed = new Error("replay installed");
  const page = {
    addInitScript(init: (input: unknown) => void, input: unknown) {
      init(input);
      throw installed;
    },
  };
  await expect(register.mock.calls[0][0]({ page }, { title: "event-logs table" })).rejects.toBe(installed);

  const { sessionId, appendChunkRecordCounts: chunks } = replies;
  const { offset, limit, page: firstPage } = replies.timelinePages[0];
  const captured = replies.timelineWindows[0];
  if (!captured) throw new Error("Missing the recorded dock window");
  const readWindow = (overrides: Record<string, unknown> = {}) => ipc.evtx_query_analysis_timeline_window({
    sessionId, startMs: captured.startMs, endMs: captured.endMs, limit: captured.limit, ...overrides,
  });
  const finalize = () => ipc.evtx_finalize_analysis_session({ sessionId });
  const query = () => ipc.evtx_query_analysis_timeline({ sessionId, offset, limit });
  const diagnose = () => ipc.evtx_diagnose_analysis_session({ sessionId, coverageGaps: replies.diagnoseCoverageGaps });
  function append(counts: number[]) {
    ipc.evtx_create_analysis_session({});
    let start = 0;
    for (const count of counts) {
      ipc.evtx_append_analysis_chunk({
        sessionId,
        records: records.slice(start, start + count).map(record => ({ record, originalSerializedBytes: null })),
        entries: [],
      });
      start += count;
    }
  }

  expect(chunks.length).toBeGreaterThan(1);
  append(chunks);
  expect(finalize()).toEqual(replies.finalize);
  expect(query()).toEqual(firstPage);
  expect(readWindow()).toEqual(captured.window);
  for (const { startMs, endMs, limit, window } of replies.timelineWindows) {
    expect(readWindow({ startMs, endMs, limit })).toEqual(window);
  }
  for (const changed of [
    { sessionId: "another-session" }, { startMs: captured.startMs + 1 },
    { endMs: captured.endMs - 1 }, { limit: captured.limit - 1 },
  ]) expect(() => readWindow(changed)).toThrow(/evtx_query_analysis_timeline_window/);
  expect(diagnose()).toEqual(replies.diagnosis);

  append(chunks.slice(0, -1));
  expect.soft(finalize).toThrow(/evtx_finalize_analysis_session/);
  expect.soft(query).toThrow(/evtx_query_analysis_timeline/);
  expect.soft(readWindow).toThrow(/evtx_query_analysis_timeline_window/);
  expect.soft(diagnose).toThrow(/evtx_diagnose_analysis_session/);
});
