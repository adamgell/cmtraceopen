import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("../../fixtures/event-log-data", () => {
  const captures = ["", "-brush", "-resize-start", "-resize-end", "-finding", "-triage"].map(suffix => {
    const stem = `e2e/fixtures/event-log-engine${suffix}`;
    const input = JSON.parse(readFileSync(`${stem}-input.json`, "utf8"));
    const replies = JSON.parse(readFileSync(`${stem}-replies.json`, "utf8"));
    const hash = createHash("sha256").update(JSON.stringify(input)).digest("hex");
    if (hash !== replies.provenance.inputSha256) throw new Error(`Stale capture ${stem}`);
    return { hash, input, replies };
  });
  const replays = Object.fromEntries(captures.map(({ hash, input, replies }) => [hash, { records: input.records, replies }]));
  const full = captures[0];
  if (!full) throw new Error("Missing full event-log capture");
  return {
    buildParseResult: () => full.input,
    loadEngineReplays: () => replays,
    engineInputSha256: () => full.hash,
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

async function installReplay() {
  const ipc: Record<string, (args: unknown) => unknown> = {};
  vi.stubGlobal("__e2e_ipc_overrides__", ipc);
  vi.resetModules();
  register.mockClear();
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
  const setup = register.mock.calls[0]?.[0];
  if (typeof setup !== "function") throw new Error("Missing event-log screenshot setup");
  await expect(setup({ page }, { title: "event-logs table" })).rejects.toBe(installed);

  const { sessionId, appendChunkRecordCounts: chunks } = replies;
  const { offset, limit, page: firstPage } = replies.timelinePages[0];
  const finalize = () => ipc.evtx_finalize_analysis_session({ sessionId });
  const query = () => ipc.evtx_query_analysis_timeline({ sessionId, offset, limit });
  const diagnose = () => ipc.evtx_diagnose_analysis_session({ sessionId, coverageGaps: replies.diagnoseCoverageGaps });
  function append(counts: number[], rows = records) {
    ipc.evtx_create_analysis_session({});
    let start = 0;
    for (const count of counts) {
      ipc.evtx_append_analysis_chunk({
        sessionId,
        records: rows.slice(start, start + count).map(record => ({ record, originalSerializedBytes: null })),
        entries: [],
      });
      start += count;
    }
  }

  return { ipc, captures: Object.values(loadEngineReplays(parsed)), append, finalize, query, diagnose, chunks, replies, firstPage };
}

it("captures backed exact, ambiguous and coverage-blocked correlations in the full replay", async () => {
  const { replies, firstPage } = await installReplay();
  const { assertUnifiedTimelineShape, timelineOriginId } = await import("../../../src/workspaces/event-log/unified-timeline");
  const { buildReportChains, timelineEdgeStrength } = await import("../../../src/workspaces/event-log/evtx-correlation-chains");
  const { items, edges } = assertUnifiedTimelineShape({
    items: replies.timelinePages.flatMap(({ page }) => page.items),
    unplaced: firstPage.unplacedPreview,
    edges: firstPage.edgesPreview,
    coverageGaps: firstPage.coverageGapsPreview,
  });
  expect(firstPage.totalEdges).toBe(replies.finalize.totalEdges);
  expect(edges).toHaveLength(firstPage.totalEdges);
  const origins = new Set(items.map(({ origin }) => timelineOriginId(origin)));
  const backed = edges.filter(({ fromId, toId, candidateIds, key, evidence }) => {
    const members = new Set([fromId, ...candidateIds]);
    if (toId !== null) members.add(toId);
    const cited = new Set(evidence.map(({ originId }) => originId));
    return members.size >= 2 && [...members].every(id => origins.has(id)) &&
      key.value.trim() !== "" && cited.has(fromId) && (toId === null || cited.has(toId)) &&
      evidence.every(({ originId, field, value }) =>
        members.has(originId) && field === key.kind && value === key.value);
  });
  const backedPairs = new Set(backed.filter(({ toId }) => toId !== null));
  expect(buildReportChains(edges).some(({ strength, edgeOffsets }) =>
    strength === "exact" && edgeOffsets.length > 0 &&
    edgeOffsets.every(offset => backedPairs.has(edges[offset])),
  )).toBe(true);
  expect(backed.map(timelineEdgeStrength)).toEqual(expect.arrayContaining([
    "ambiguous", "coverageBlocked",
  ]));
});

it("looks up original timeline occurrences only in the finalized capture", async () => {
  const { ipc, captures, append, finalize } = await installReplay();
  const lookup = ipc.evtx_query_analysis_timeline_origins;
  if (typeof lookup !== "function") throw new Error("Missing evtx_query_analysis_timeline_origins replay");
  expect(captures).toHaveLength(6);
  expect(captures.some(({ replies }) => replies.timelinePages.length > 1)).toBe(true);
  for (const { records, replies } of captures) {
    const { sessionId, finalize: { revision } } = replies;
    const rows = replies.timelinePages.flatMap(({ page }) => page.items);
    const groups = new Map<string, typeof rows>();
    for (const row of rows) {
      if (row.origin.kind !== "event") throw new Error("Expected captured event origin");
      const id = row.origin.stableId;
      const group = groups.get(id);
      if (group) group.push(row);
      else groups.set(id, [row]);
    }
    const originIds = [...groups.keys()].reverse();
    expect(originIds.length).toBeGreaterThan(0);
    const request = { sessionId, revision, originIds, offset: 0, occurrenceOffset: 0 };
    append(replies.appendChunkRecordCounts, records);
    expect(() => lookup(request)).toThrow(/evtx_query_analysis_timeline_origins/);
    expect(finalize()).toEqual(replies.finalize);
    const response = lookup(request) as { serializedBytes: number };
    expect(response).toEqual({
      sessionId, revision, offset: 0, occurrenceOffset: 0, nextOffset: null, nextOccurrenceOffset: 0,
      omittedBy: null, items: [...groups.values()].reverse().flat(), notFoundIds: [], serializedBytes: expect.any(Number),
    });
    expect(rows.length).toBeLessThanOrEqual(10_000);
    expect(response.serializedBytes).toBe(new TextEncoder().encode(JSON.stringify(response)).length);
    expect(response.serializedBytes).toBeLessThanOrEqual(8 * 1024 * 1024);
    for (const change of [{ sessionId: "" }, { revision: revision + 1 }, { offset: 1 }, { occurrenceOffset: 1 }, { originIds: [null] }]) {
      expect(() => lookup({ ...request, ...change })).toThrow(/evtx_query_analysis_timeline_origins/);
    }
  }
});

it("withholds the recorded analysis when the final chunk never arrives", async () => {
  const { append, finalize, query, diagnose, chunks, replies, firstPage } = await installReplay();
  expect(chunks.length).toBeGreaterThan(1);
  append(chunks);
  expect(finalize()).toEqual(replies.finalize);
  expect(query()).toEqual(firstPage);
  expect(diagnose()).toEqual(replies.diagnosis);

  append(chunks.slice(0, -1));
  expect.soft(finalize).toThrow(/evtx_finalize_analysis_session/);
  expect.soft(query).toThrow(/evtx_query_analysis_timeline/);
  expect.soft(diagnose).toThrow(/evtx_diagnose_analysis_session/);
});
