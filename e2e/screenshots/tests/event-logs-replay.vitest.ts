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
    afterEach: vi.fn(),
  }),
  captureScreenshot: vi.fn(),
  dismissSplash: vi.fn(),
  expect,
}));

afterEach(() => vi.unstubAllGlobals());

it("withholds the recorded analysis when the final chunk never arrives", async () => {
  const ipc: Record<string, (args: unknown) => unknown> = {};
  vi.stubGlobal("__e2e_ipc_overrides__", ipc);
  await import("../event-logs.spec");
  const { buildParseResult, engineInputSha256, loadEngineReplays } = await import("../../fixtures/event-log-data");
  const parsed = buildParseResult();
  const full = loadEngineReplays(parsed)[engineInputSha256(parsed, "full")];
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
  expect(diagnose()).toEqual(replies.diagnosis);

  append(chunks.slice(0, -1));
  expect.soft(finalize).toThrow(/evtx_finalize_analysis_session/);
  expect.soft(query).toThrow(/evtx_query_analysis_timeline/);
  expect.soft(diagnose).toThrow(/evtx_diagnose_analysis_session/);
});
