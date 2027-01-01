import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("../../fixtures/event-log-data", () => {
  const input = JSON.parse(readFileSync("e2e/fixtures/event-log-engine-input.json", "utf8"));
  const replies = JSON.parse(readFileSync("e2e/fixtures/event-log-engine-replies.json", "utf8"));
  const hash = createHash("sha256").update(JSON.stringify(input)).digest("hex");
  if (hash !== replies.provenance.inputSha256) throw new Error("Stale full event-log capture");
  const replays = { [hash]: { records: input.records, entries: [], replies } };
  return {
    buildParseResult: () => input,
    loadEngineReplays: vi.fn(() => replays),
    engineInputSha256: () => hash,
    buildSourceSelections: () => [],
    buildSourceManifest: () => ({}),
  };
});

type ReplaySetup = (fixtures: { page: unknown }, info: { title: string }) => Promise<void>;
// The spec registers once when imported. Vitest clears mock call history between tests.
const setup = vi.hoisted(() => ({} as { beforeEach?: ReplaySetup }));
vi.mock("../helpers", () => ({
  test: Object.assign(vi.fn(), {
    use: vi.fn(),
    describe: (_name: string, define: () => void) => define(),
    beforeEach: (hook: ReplaySetup) => { setup.beforeEach = hook; },
  }),
  captureScreenshot: vi.fn(),
  dismissSplash: vi.fn(),
  expect,
}));

afterEach(() => vi.unstubAllGlobals());

it("records the linked capture with seven edges, complete origins and five dock windows", async () => {
  const stem = "e2e/fixtures/event-log-engine-linked";
  const bytes = readFileSync(`${stem}-input.json`);
  const fixture = await vi.importActual<typeof import("../../fixtures/event-log-data")>("../../fixtures/event-log-data");
  const parsed = fixture.buildParseResult();
  const linked = fixture.captureScopes(parsed).find(scope => scope.name === "linked");
  if (!linked?.timelineWindows) throw new Error("Missing linked time windows");
  const expected = fixture.engineInput({ ...parsed, records: linked.records, totalRecords: linked.records.length }, linked.name);
  expect(bytes.toString("utf8")).toBe(JSON.stringify(expected));
  const manifest = {
    inputSha256: createHash("sha256").update(bytes).digest("hex"),
    timelineWindows: linked.timelineWindows,
  };
  expect(readFileSync(`${stem}-windows.json`, "utf8")).toBe(JSON.stringify(manifest, null, 2) + "\n");
  const input: ReturnType<typeof import("../../fixtures/event-log-data").engineInput> = JSON.parse(bytes.toString("utf8"));
  const replies: import("../../fixtures/event-log-data").EngineReplies = JSON.parse(readFileSync(`${stem}-replies.json`, "utf8"));
  expect(replies.provenance.inputSha256).toBe(createHash("sha256").update(bytes).digest("hex"));
  expect(input.records.map(row => row.eventRecordId)).toEqual([
    89623, 89638, 89641, 91900, 91903, 91906, 91909, 91912,
    91915, 91918, 91921, 91924, 91945, 91948, 92008, 92011,
  ]);
  expect(input.coverageGaps).toEqual([expect.objectContaining({
    kind: "accessDenied", source: expect.stringMatching(/Security\.evtx$/),
  })]);
  expect(replies.diagnoseCoverageGaps).toEqual(input.coverageGaps);
  const seeded = input.records.filter(row => row.activityId || row.sessionId);
  expect(seeded.map(row => row.eventRecordId)).toEqual([
    89623, 89638, 89641, 91912, 91915, 91921, 91924, 91945, 91948, 92008, 92011,
  ]);
  const conflict = seeded.find(row => row.eventRecordId === 92008);
  const field = conflict?.eventData.find(entry => entry.name === "ActivityId");
  expect(conflict?.activityId).toBeTruthy();
  expect(field?.value).toBeTruthy();
  expect(field?.value).not.toBe(conflict?.activityId);

  const { sessionId } = replies;
  const { revision } = replies.finalize;
  expect(sessionId).toBe(input.sessionId);
  expect(replies.timelinePages).toHaveLength(1);
  const { page } = replies.timelinePages[0];
  expect(page).toMatchObject({ sessionId, revision, totalEdges: 7 });
  expect(page.items).toMatchObject(input.records.map(({ eventRecordId, timestampEpoch }, inputOrdinal) => ({
    timestampMs: timestampEpoch, origin: { kind: "event", recordId: eventRecordId, inputOrdinal },
  })));
  const ids = new Map<number, string>();
  for (const { origin } of page.items) {
    if (origin.kind === "event") ids.set(origin.recordId, origin.stableId);
  }
  expect(new Set(ids.values()).size).toBe(16);
  const pair = (left: number, right: number, strength: "exact" | "ambiguous", state: "covered" | "gap") => {
    const kind = left === 92008 ? "sessionId" : "activityId";
    const value = seeded.find(row => row.eventRecordId === left)?.[kind];
    expect(value).toBeTruthy();
    expect(seeded.find(row => row.eventRecordId === right)?.[kind]).toBe(value);
    return expect.objectContaining({
      fromId: ids.get(left), toId: ids.get(right), key: { kind, value }, strength,
      coverage: expect.objectContaining({ state }),
    });
  };
  expect(page.edgesPreview).toHaveLength(7);
  expect(page.edgesPreview).toEqual(expect.arrayContaining([
    pair(89623, 89638, "ambiguous", "gap"),
    pair(89623, 89641, "ambiguous", "gap"),
    pair(89638, 89641, "ambiguous", "gap"),
    pair(91912, 91915, "exact", "covered"),
    pair(91921, 91924, "exact", "covered"),
    pair(91945, 91948, "exact", "covered"),
    pair(92008, 92011, "exact", "gap"),
  ]));
  const { edgeEndpointIds } = await import("../../../src/workspaces/event-log/evtx-correlation-load");
  const originIds = [...edgeEndpointIds(page.edgesPreview)];
  expect(originIds).toHaveLength(11);
  expect(new Set(originIds)).toEqual(new Set(seeded.map(row => ids.get(row.eventRecordId))));
  const items = originIds.map(id => page.items.find(({ origin }) => origin.kind === "event" && origin.stableId === id));
  expect(items).not.toContain(undefined);
  expect(replies).toHaveProperty("timelineOrigins", {
    originIds, page: {
      sessionId, revision, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
      items, notFoundIds: [], omittedBy: null, serializedBytes: expect.any(Number),
    },
  });

  const centerMs = input.records.find(row => row.eventId === 76 && row.eventRecordId === 91915)?.timestampEpoch;
  if (centerMs == null) throw new Error("Missing timed dock event 91915");
  expect(input.records.find(row => row.eventRecordId === 91912)?.timestampEpoch).toBeLessThan(centerMs);
  const requests = [
    ["dock", 75_000], ["dockContext-5000", 5_000], ["dockContext-30000", 30_000],
    ["dockContext-120000", 120_000], ["dockContext", 300_000],
  ] as const;
  expect(replies.timelineWindows).toEqual(requests.map(([name, halfWidthMs]) => {
    const startMs = centerMs - halfWidthMs;
    const endMs = centerMs + halfWidthMs;
    const items = page.items.filter(({ timestampMs }) => timestampMs >= startMs && timestampMs <= endMs);
    if (name === "dockContext") expect(items).toEqual(page.items.slice(3, 12));
    return {
      name, centerMs, halfWidthMs, startMs, endMs, limit: 1_000,
      window: expect.objectContaining({
        sessionId, revision, startMs, endMs, totalItems: 16, windowItems: items.length,
        offset: page.items.filter(({ timestampMs }) => timestampMs < startMs).length,
        windowItemsBeforeCenter: items.filter(({ timestampMs }) => timestampMs < centerMs).length,
        items, omittedItems: 0, nextOffset: null,
      }),
    };
  }));
});

it("binds the native origin lookup to the finalized linked session", async () => {
  const stem = "e2e/fixtures/event-log-engine-linked";
  const { records } = JSON.parse(readFileSync(`${stem}-input.json`, "utf8")) as ReturnType<
    typeof import("../../fixtures/event-log-data").engineInput
  >;
  const replies: import("../../fixtures/event-log-data").EngineReplies = JSON.parse(readFileSync(`${stem}-replies.json`, "utf8"));
  const { buildParseResult, loadEngineReplays, engineInputSha256 } = await import("../../fixtures/event-log-data");
  const parsed = buildParseResult();
  const replays = loadEngineReplays(parsed);
  const full = replays[engineInputSha256(parsed)];
  if (!full) throw new Error("Missing full event-log capture");
  vi.mocked(loadEngineReplays).mockReturnValueOnce({
    ...replays,
    [replies.provenance.inputSha256]: { records, entries: [], replies },
  });
  const ipc = await installReplay();
  const { sessionId } = replies;
  const { revision } = replies.finalize;
  const { edgeEndpointIds } = await import("../../../src/workspaces/event-log/evtx-correlation-load");
  const originIds = [...edgeEndpointIds(replies.timelinePages[0].page.edgesPreview)];
  const lookup = (changes: Record<string, unknown> = {}) => ipc.evtx_query_analysis_timeline_origins({
    sessionId, revision, originIds, offset: 0, occurrenceOffset: 0, ...changes,
  });
  const append = (chunk: typeof records) => ipc.evtx_append_analysis_chunk({
    sessionId, records: chunk.map(record => ({ record, originalSerializedBytes: null })), entries: [],
  });
  expect(ipc.evtx_query_analysis_timeline_origins).toBeTypeOf("function");
  ipc.evtx_create_analysis_session({});
  append(records);
  expect(() => lookup()).toThrow(/evtx_query_analysis_timeline_origins/);
  expect(ipc.evtx_finalize_analysis_session({ sessionId })).toEqual(replies.finalize);
  expect(replies).toHaveProperty("timelineOrigins", { originIds, page: lookup() });
  for (const changed of [
    { sessionId: "another-session" }, { revision: revision + 1 }, { offset: 1 }, { occurrenceOffset: 1 },
    { originIds: ["changed", ...originIds.slice(1)] }, { originIds: [...originIds].reverse() },
    { originIds: originIds.slice(1) }, { originIds: undefined },
  ]) expect(() => lookup(changed)).toThrow(/evtx_query_analysis_timeline_origins/);
  expect(() => ipc.evtx_query_analysis_edges({ sessionId, offset: 0, limit: 100 })).toThrow(/evtx_query_analysis_edges/);
  ipc.evtx_close_analysis_session({ sessionId });
  expect(() => lookup()).toThrow(/evtx_query_analysis_timeline_origins/);
  ipc.evtx_create_analysis_session({});
  let start = 0;
  for (const count of full.replies.appendChunkRecordCounts) {
    append(full.records.slice(start, start + count));
    start += count;
  }
  expect(ipc.evtx_finalize_analysis_session({ sessionId })).toEqual(full.replies.finalize);
  expect(full.replies).toHaveProperty("timelineOrigins", null);
  expect(() => lookup({ revision: full.replies.finalize.revision })).toThrow(/evtx_query_analysis_timeline_origins/);
});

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

async function installReplay() {
  const ipc: Record<string, (args: unknown) => unknown> = {};
  vi.stubGlobal("__e2e_ipc_overrides__", ipc);
  await import("../event-logs.spec");
  const installed = new Error("replay installed");
  const page = {
    addInitScript(init: (input: unknown) => void, input: unknown) {
      init(input);
      throw installed;
    },
  };
  if (!setup.beforeEach) throw new Error("Missing Event Logs replay setup");
  await expect(setup.beforeEach({ page }, { title: "event-logs table" })).rejects.toBe(installed);

  return ipc;
}

it("withholds the recorded analysis when the final chunk never arrives", async () => {
  const ipc = await installReplay();
  const { buildParseResult, engineInputSha256, loadEngineReplays } = await import("../../fixtures/event-log-data");
  const parsed = buildParseResult();
  const full = loadEngineReplays(parsed)[engineInputSha256(parsed)];
  if (!full) throw new Error("Missing full event-log capture");
  const { records, replies } = full;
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

it("retains only line 2 in the mixed brush and replays independent event and entry positions", async () => {
  const fixture = await vi.importActual<typeof import("../../fixtures/event-log-data")>("../../fixtures/event-log-data");
  const parsed = fixture.buildParseResult();
  const start = Date.UTC(2026, 9, 6, 14, 40);
  const end = Date.UTC(2026, 9, 6, 15);
  const records = parsed.records.filter(({ timestampEpoch: at }) => at != null && at >= start && at < end);
  const scoped = { ...parsed, records, totalRecords: records.length };
  const input = fixture.engineInput(scoped, "brush-text");
  expect(input.records).toHaveLength(15);
  expect(input).toHaveProperty("entries", [expect.objectContaining({ id: 2, lineNumber: 2, timestamp: start })]);
  expect(fixture.engineInput(scoped)).not.toHaveProperty("entries");
  expect(fixture.buildBrushTextLogs().map(line => line.timestamp)).toEqual([start - 1, start, end, null]);
  expect(input.coverageGaps).toEqual([expect.objectContaining({
    kind: "accessDenied", source: expect.stringMatching(/Security\.evtx$/),
  })]);
  const stem = "e2e/fixtures/event-log-engine-brush-text";
  expect(readFileSync(`${stem}-input.json`, "utf8")).toBe(JSON.stringify(input));
  const replies: import("../../fixtures/event-log-data").EngineReplies = JSON.parse(
    readFileSync(`${stem}-replies.json`, "utf8"),
  );
  const hash = createHash("sha256").update(JSON.stringify(input)).digest("hex");
  expect(replies.provenance.inputSha256).toBe(hash);
  expect(replies.diagnoseCoverageGaps).toEqual(input.coverageGaps);
  expect(replies.appendChunkRecordCounts).toEqual([15, 0]);
  expect(replies.appendChunkEntryCounts).toEqual([0, 1]);
  const items = replies.timelinePages.flatMap(({ page }) => page.items);
  expect(items).toHaveLength(16);
  expect(items.filter(item => item.origin.kind === "log")).toMatchObject([{
    timestampMs: start, origin: { line: 2 }, logInput: { kind: "entry", ordinal: 0 },
  }]);
  expect(items).toEqual(expect.arrayContaining(records.map(({ eventRecordId }, inputOrdinal) =>
    expect.objectContaining({ origin: expect.objectContaining({ kind: "event", recordId: eventRecordId, inputOrdinal }) }),
  )));

  const { loadEngineReplays } = await import("../../fixtures/event-log-data");
  const entries = input.entries;
  if (!entries) throw new Error("Missing brush-text entries");
  vi.mocked(loadEngineReplays).mockReturnValueOnce({
    ...loadEngineReplays(parsed),
    [hash]: { records, entries, replies },
  });
  const ipc = await installReplay();
  const { sessionId } = replies;
  const { offset, limit, page } = replies.timelinePages[0];
  const finalize = () => ipc.evtx_finalize_analysis_session({ sessionId });
  const query = () => ipc.evtx_query_analysis_timeline({ sessionId, offset, limit });
  const beginBrush = () => {
    ipc.evtx_create_analysis_session({});
    return ipc.evtx_append_analysis_chunk({
      sessionId, records: records.map(record => ({ record, originalSerializedBytes: null })), entries: [],
    });
  };
  const appendText = (originalSerializedBytes: number | null = null) => ipc.evtx_append_analysis_chunk({
    sessionId, records: [], entries: entries.map(entry => ({ entry, originalSerializedBytes })),
  });
  ipc.evtx_create_analysis_session({});
  expect(() => appendText()).toThrow(/evtx_append_analysis_chunk/);
  beginBrush();
  expect(finalize).toThrow(/evtx_finalize_analysis_session/);
  expect(query).toThrow(/evtx_query_analysis_timeline/);
  beginBrush();
  expect(() => appendText(1024)).toThrow(/evtx_append_analysis_chunk/);
  expect(beginBrush()).toEqual(replies.append[0]);
  expect(appendText()).toEqual(replies.append[1]);
  expect(finalize()).toEqual(replies.finalize);
  expect(query()).toEqual(page);
  expect(ipc.evtx_diagnose_analysis_session({ sessionId, coverageGaps: replies.diagnoseCoverageGaps })).toEqual(replies.diagnosis);
});
