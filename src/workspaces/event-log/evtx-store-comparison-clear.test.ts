import { afterEach, expect, it, vi } from "vitest";
import { beginLiveComparison, cancelComparison, getComparisonState } from "./evtx-comparison";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));

const { useEvtxStore } = await import("./evtx-store");

afterEach(async () => {
  cancelComparison();
  await useEvtxStore.getState().stopLiveTail();
  useEvtxStore.getState().reset();
});

it("cancels a running comparison when denied Clear restores only its channel under the same logical tail", async () => {
  invoke.mockImplementation(async (name: string, { requestId, channel }: { requestId: string; channel: string }) => {
    if (name === "evtx_clear_channel") {
      return { channel, result: { status: "denied", detail: "Access is denied." } };
    }
    return { requestId, channel, mode: "subscription", active: name === "evtx_start_tail", nextSequence: 0, coverageGaps: [] };
  });
  const channels = new Set(["System", "Application"]);
  useEvtxStore.setState({ sourceMode: "live", loadedChannels: channels, selectedChannels: new Set(["System"]) });
  await useEvtxStore.getState().startLiveTail();
  const tail = useEvtxStore.getState().tailRequestId;
  expect(tail).not.toBeNull();
  const cancelQuery = vi.fn();
  const session = beginLiveComparison({
    window: "24h",
    anchorEpoch: Date.parse("2026-08-10T12:00:00.000Z"),
    remote: false,
    notes: [],
    hasTailForComparedChannels: false,
    channels: ["System"],
    visibility: useEvtxStore.getState(),
    currentPeriodGaps: [],
    currentPeriodHoleChannels: [],
    cancelQuery,
  });
  expect(session?.isActive()).toBe(true);
  invoke.mockClear();

  expect(await useEvtxStore.getState().clearChannel("System", true)).toMatchObject({ status: "denied" });

  const starts = invoke.mock.calls.filter(([name]) => name === "evtx_start_tail");
  expect(starts).toHaveLength(1);
  expect(starts[0][1]).toMatchObject({ channel: "System", requestId: expect.any(String) });
  expect(starts[0][1].requestId).not.toBe(tail);
  expect(useEvtxStore.getState().tailRequestId).toBe(tail);
  expect(useEvtxStore.getState().tailChannels).toEqual(channels);
  expect(getComparisonState()).toEqual({ phase: "idle" });
  expect(cancelQuery).toHaveBeenCalledWith(session?.requestId);
});
