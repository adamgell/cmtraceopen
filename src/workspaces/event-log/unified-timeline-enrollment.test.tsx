import { invoke } from "@tauri-apps/api/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { queryEventLogAnalysisTimeline } from "../../lib/commands";
import fixtures from "./__fixtures__/correlation-edges.json";
import { originDetail } from "./unified-timeline";
import { UnifiedTimelineView } from "./UnifiedTimelineView";

vi.mock("./evtx-store", () => ({ useEvtxStore: () => "utc" }));

const enrollmentId = "00000001-0000-0000-0000-000000000000";
const pair = fixtures.scenarios.exactPair.edges[0];
const item = {
  timestampMs: 2, severity: "info", message: "Variable byte page row",
  origin: {
    kind: "event", stableId: pair.fromId, source: "Live", machine: "DESKTOP-01",
    bundle: null, channel: "System", provider: "Provider", processId: null,
    eventId: 1, recordId: 1,
  },
};
const page = {
  sessionId: "analysis-session", revision: 4, offset: 0, nextOffset: null,
  serializedBytes: 4096, totalItems: 1, eventItems: 1, logItems: 0,
  totalUnplaced: 0, totalEdges: 0, totalCoverageGaps: 0,
  items: [item], unplacedPreview: [], edgesPreview: [], coverageGapsPreview: [],
};

function query(response: unknown) {
  vi.mocked(invoke).mockResolvedValueOnce(response);
  return queryEventLogAnalysisTimeline(page.sessionId, 0, 1000);
}

it("preserves explicit, null and omitted enrollment IDs without extending tooltips", async () => {
  const items = [
    { ...item, origin: { ...item.origin, enrollmentId } },
    { ...item, origin: { ...item.origin, enrollmentId: null } },
    { ...item, messageProjected: true },
  ];
  const result = await query({ ...page, items, totalItems: 3, eventItems: 3 });
  expect(result.items).toStrictEqual(items);
  expect(originDetail(result.items[0].origin)).not.toContain(enrollmentId);
});

it("reports a non-string enrollment ID at its IPC origin path", async () => {
  const items = [{ ...item, origin: { ...item.origin, enrollmentId: 42 } }];
  await expect(query({ ...page, items })).rejects.toThrow(
    "Invalid unified timeline: items[0].origin.enrollmentId",
  );
});

it("labels an exact enrollment edge in the existing correlation details", async () => {
  const edge = {
    ...pair, id: "edge-2", key: { kind: "enrollmentId", value: enrollmentId },
    evidence: pair.evidence.map(({ originId }) => ({ originId, field: "enrollmentId", value: enrollmentId })),
  };
  const result = await query({ ...page, totalEdges: 1, edgesPreview: [edge] });
  expect(result.edgesPreview).toStrictEqual([edge]);
  render(<UnifiedTimelineView status={{ ...result, finalized: true }} initialPage={result} />);
  fireEvent.click(screen.getByText("Show correlation details"));
  expect(screen.getByText(`exact · high · enrollmentId: ${enrollmentId}`)).toBeInTheDocument();
});

it("keeps unknown enrollment key spellings outside the IPC allowlist", async () => {
  const edge = { ...pair, key: { kind: "enrollmentID", value: enrollmentId } };
  await expect(query({ ...page, totalEdges: 1, edgesPreview: [edge] })).rejects.toThrow(
    "Invalid unified timeline: edges[0].key.kind",
  );
});
