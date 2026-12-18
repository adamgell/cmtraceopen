import { act, fireEvent, render, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { deferred } from "../../test-utils/deferred";
import type { EvtxCoverageGap, EvtxRecord } from "./types";

const invoke = vi.hoisted(() => vi.fn());
const listeners = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());

vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return Promise.resolve(() => {});
  }),
}));

const { useEvtxStore } = await import("./evtx-store");
const { ChannelPicker } = await import("./ChannelPicker");
const { EvtxCoverageBanner } = await import("./EvtxCoverageBanner");
const { AboutDialog } = await import("../../components/dialogs/AboutDialog");
const { useUiStore } = await import("../../stores/ui-store");

function AboutAndChannelPicker() {
  const showAboutDialog = useUiStore((state) => state.showAboutDialog);
  const setShowAboutDialog = useUiStore((state) => state.setShowAboutDialog);
  return (
    <>
      <AboutDialog
        isOpen={showAboutDialog}
        onClose={() => setShowAboutDialog(false)}
      />
      <ChannelPicker />
    </>
  );
}

function requiredTailId(): string {
  const id = useEvtxStore.getState().tailRequestId;
  if (!id) throw new Error("Expected an active tail request");
  return id;
}

function requiredListener(name: string) {
  const listener = listeners.get(name);
  if (!listener) throw new Error(`Missing ${name} listener`);
  return listener;
}

function requiredInvoke() {
  const bridge = invoke.getMockImplementation();
  if (!bridge) throw new Error("Missing default invoke mock");
  return bridge;
}

function tailOmission(source: string, count: number): EvtxCoverageGap {
  return {
    source,
    kind: "tailDiagnosticsCoalesced",
    coalescedCount: String(count),
    reason: `${count} additional live tail diagnostics were coalesced`,
  };
}

function watchGeneration(requestId: string): number {
  return Number(requestId.slice("event-log-tail-".length));
}

function stopGap(reason: string): EvtxCoverageGap {
  return { source: "Application", kind: "tailStop", reason: `live tail stop failed (${reason})` };
}

function confirmChannelClear(channel = "Application") {
  const channelSelect = document.querySelector<HTMLSelectElement>(
    'select[aria-label="Channel to clear"]',
  )!;
  fireEvent.change(channelSelect, { target: { value: channel } });
  const clearButton = Array.from(document.querySelectorAll("button")).find(
    (button) => button.textContent?.trim() === "Clear",
  )!;
  fireEvent.click(clearButton);
  const confirmButton = Array.from(document.querySelectorAll("button")).find(
    (button) => button.textContent?.trim() === "Clear channel",
  )!;
  confirmButton.focus();
  fireEvent.click(confirmButton);
  return { channelSelect, clearButton };
}

describe("event-log live operations", () => {
  beforeEach(() => {
    invoke.mockReset();
    useUiStore.setState(useUiStore.getInitialState(), true);
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: null,
      channels: [
        { name: "Application", eventCount: 1, sourceType: "live" },
        { name: "System", eventCount: 1, sourceType: "live" },
      ],
      records: [],
      loadedChannels: new Set(["Application", "System"]),
      selectedChannels: new Set(["Application", "System"]),
      selectedRecordId: null,
      coverageGaps: [],
      coverageDetails: [],
      tailCoverageGaps: [],
      tailMode: null,
      tailRequestId: null,
      tailChannels: new Set<string>(),
      isLoading: false,
      loadError: null,
    });
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: args.channel === "Application" ? "subscription" : "polling",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: false,
          nextSequence: 1,
          coverageGaps: [],
        };
      }
      if (name === "evtx_clear_channel") {
        return { channel: args.channel, result: { status: "cleared" } };
      }
      return undefined;
    });
  });
  function tailRecord(eventRecordId: number): EvtxRecord {
    return {
      id: 0,
      eventRecordId,
      timestamp: "2026-01-01T00:00:00Z",
      timestampEpoch: eventRecordId,
      provider: "Test",
      channel: "Application",
      eventId: 1,
      level: "Information",
      computer: "TEST",
      message: "event",
      eventData: [],
      rawXml: `<Event><EventRecordID>${eventRecordId}</EventRecordID></Event>`,
      sourceLabel: "Live",
    };
  }

  it("returns the nested clear status and forwards the selected remote host", async () => {
    useEvtxStore.setState({ remoteMachine: "lab-host" });

    const result = await useEvtxStore.getState().clearChannel("Application", true);

    expect(result).toEqual({ status: "cleared" });
    expect(invoke).toHaveBeenCalledWith("evtx_clear_channel", {
      channel: "Application",
      confirmed: true,
      remoteMachine: "lab-host",
    });
  });

  it("tags only the remote query and Start gaps that name their owning channel", async () => {
    useEvtxStore.setState({ remoteMachine: "LAB-A", loadedChannels: new Set(["Application"]) });
    const queryGap = { source: "LAB-A/Application", kind: "provider", reason: "No provider message" };
    const archiveGap = { source: "archives/Application", kind: "record", reason: "Other source" };
    const startGap = { source: "LAB-A/Application", kind: "tailStart", reason: "Start refused" };
    const siblingGap = { source: "LAB-A/System", kind: "tailStart", reason: "Unowned gap" };
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_query_remote_channels") {
        requiredListener("evtx-record-stream-complete")({
          payload: { channel: "Application", requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
        });
        return { records: [], channels: [], coverageGaps: [queryGap, archiveGap] };
      }
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: "Application",
          mode: "unsupported",
          active: false,
          nextSequence: 0,
          coverageGaps: [startGap, siblingGap],
        };
      }
      return undefined;
    });

    await useEvtxStore.getState().queryChannels(["Application"]);
    expect(useEvtxStore.getState().coverageDetails)
      .toEqual([{ ...queryGap, remoteMachine: "LAB-A" }, archiveGap]);

    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    await useEvtxStore.getState().startLiveTail();
    expect(useEvtxStore.getState().tailCoverageGaps)
      .toEqual([{ ...startGap, remoteMachine: "LAB-A" }, siblingGap]);
  });

  it("removes cleared channel tail gaps without hiding other-channel gaps", async () => {
    await useEvtxStore.getState().startLiveTail();
    const keepGap: EvtxCoverageGap = { source: "System", kind: "tailDelivery", reason: "keep gap" };
    useEvtxStore.setState({
      tailCoverageGaps: [{ source: "Application", kind: "tailDelivery", reason: "stale gap" }, keepGap],
    });

    const result = await useEvtxStore.getState().clearChannel("Application", true);

    expect(result).toEqual({ status: "cleared" });
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([keepGap]);
  });

  it.each([null, "HOST-A"])("keeps an EVTX-named sibling's live tail coverage when clearing Application on %s", async (remoteMachine) => {
    const channels = ["Application", "Application.evtx"];
    useEvtxStore.setState({ remoteMachine, loadedChannels: new Set(channels) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const emit = requiredListener("evtx-tail-batch");
    for (const [channel, omitted] of [["Application", 9], ["Application.evtx", 18]] as const) {
      const source = remoteMachine ? `${remoteMachine}/${channel}` : channel;
      emit({
        payload: {
          requestId,
          channel,
          sequence: 0,
          mode: "polling",
          records: [],
          coverageGaps: [
            { source, kind: "tailDelivery", reason: "delivery detail" },
            tailOmission(source, omitted),
          ],
        },
      });
    }

    const historical: EvtxCoverageGap[] = remoteMachine === null ? [] : [
      { source: remoteMachine + "/Application", kind: "record", reason: "Unqualified origin" },
      { source: "LAB-B/Application", remoteMachine: "LAB-B", kind: "record", reason: "Other owner" },
    ];
    useEvtxStore.setState({ coverageDetails: historical });
    const result = await useEvtxStore.getState().clearChannel("Application", true);

    const { tailChannels, tailCoverageGaps, coverageDetails } = useEvtxStore.getState();
    expect(coverageDetails).toEqual(historical);
    const siblingSource = remoteMachine ? `${remoteMachine}/Application.evtx` : "Application.evtx";
    expect(result).toEqual({ status: "cleared" });
    expect(tailChannels).toEqual(new Set(["Application.evtx"]));
    expect(tailCoverageGaps).toEqual([
      {
        source: siblingSource, kind: "tailDelivery", reason: "delivery detail",
        tailWatchGeneration: watchGeneration(requestId),
        ...(remoteMachine === null ? {} : { remoteMachine }),
      },
      { ...tailOmission(siblingSource, 18), ...(remoteMachine === null ? {} : { remoteMachine }) },
    ]);
  });

  it("reconciles native delivery loss and late receipts only for the current source", async () => {
    useEvtxStore.setState({ remoteMachine: "LAB-A" });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const source = "LAB-A/Application";
    const nativeLoss = { source, kind: "tailDelivery", reason: "Native emit failed", tailSequence: 1 };
    const emit = (sequence: number, coverageGaps: unknown[] = [], channel = "Application") => {
      requiredListener("evtx-tail-batch")({
        payload: { requestId, channel, sequence, mode: "subscription", records: [], coverageGaps },
      });
    };

    const archiveLike = { source: "archive/Application", kind: "tailDelivery", reason: "different origin" };
    emit(4, [nativeLoss, archiveLike]);
    emit(3, [], "System");
    emit(2);
    emit(2, [{ source, kind: "tailDiagnosticsCoalesced", coalescedCount: "99", reason: "" }]);
    emit(1);
    // A malformed receipt must not reserve sequence 3 or repair the hole.
    emit(3, ["legacy malformed detail"]);
    const gaps = useEvtxStore.getState().tailCoverageGaps;
    expect(gaps).toContainEqual({ ...nativeLoss, remoteMachine: "LAB-A", tailWatchGeneration: watchGeneration(requestId) });
    expect(gaps).toContainEqual(archiveLike);
    expect(gaps.filter((gap) => gap.kind === "tailReceiptMissing").map((gap) =>
      [gap.source, gap.remoteMachine, gap.tailSequence, gap.tailLastSequence],
    )).toEqual(expect.arrayContaining([
      [source, "LAB-A", 0, undefined], [source, "LAB-A", 3, undefined], ["LAB-A/System", "LAB-A", 0, 2],
    ]));
    expect(gaps.filter((gap) => gap.kind === "tailReceiptMissing")).toHaveLength(3);
    expect(gaps.some((gap) => gap.kind === "tailDiagnosticsCoalesced")).toBe(false);

    emit(3);
    expect(useEvtxStore.getState().tailCoverageGaps).not.toContainEqual(
      expect.objectContaining({ source, kind: "tailReceiptMissing", tailSequence: 3 }),
    );
  });

  it.each([
    { failure: "denied", remoteMachine: null },
    { failure: "denied", remoteMachine: "LAB-A" },
    { failure: "rejected", remoteMachine: "LAB-A" },
    { failure: "mismatched", remoteMachine: null },
  ])("preserves sibling watch and reports interruption when Clear is $failure on $remoteMachine", async ({ failure, remoteMachine }) => {
    useEvtxStore.setState({ remoteMachine });
    const source = (channel: string) => remoteMachine ? remoteMachine + "/" + channel : channel;
    const provenance = remoteMachine === null ? {} : { remoteMachine };
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const emit = requiredListener("evtx-tail-batch");
    emit({ payload: {
      requestId, channel: "System", sequence: 0, mode: "polling", records: [],
      coverageGaps: [tailOmission(source("System"), 9)],
    } });
    const nativeLoss = {
      source: source("Application"), kind: "tailDelivery", reason: "final native emit failed", tailSequence: 0,
    };
    const callbackLoss = {
      source: source("Application"), kind: "tailDelivery", reason: "subscription callback failed",
    };
    const defaultInvoke = requiredInvoke();
    invoke.mockClear();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.channel === "Application") {
        return { requestId, channel: "Application", mode: "subscription", active: false,
          nextSequence: 1, coverageGaps: [nativeLoss, callbackLoss] };
      }
      if (name === "evtx_clear_channel") {
        if (failure === "rejected") throw new Error("Remote RPC unavailable");
        if (failure === "mismatched") return { channel: "System", result: { status: "cleared" } };
        return { channel: "Application", result: { status: "unavailable", detail: "Access denied" } };
      }
      return defaultInvoke(name, args);
    });

    const clearing = useEvtxStore.getState().clearChannel("Application", true);
    if (failure === "denied") {
      await expect(clearing).resolves.toEqual({ status: "unavailable", detail: "Access denied" });
    } else {
      await expect(clearing).rejects.toThrow(failure === "rejected"
        ? "Command 'evtx_clear_channel' failed."
        : "Command 'evtx_clear_channel' returned an invalid response.");
    }
    const view = useEvtxStore.getState();
    expect(view.tailCoverageGaps).toContainEqual({ ...tailOmission(source("System"), 9), ...provenance });
    expect(view.coverageDetails).toContainEqual({ ...callbackLoss, ...provenance, tailWatchGeneration: watchGeneration(requestId) });
    expect([...view.coverageDetails, ...view.tailCoverageGaps]).toContainEqual({ ...nativeLoss, ...provenance, tailWatchGeneration: watchGeneration(requestId) });
    expect(view.tailChannels).toEqual(new Set(["Application", "System"]));
    expect(invoke).not.toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel: "System" });
    expect(invoke).not.toHaveBeenCalledWith("evtx_start_tail", expect.objectContaining({ channel: "System" }));
    const replacementRequestId = invoke.mock.calls.find(([name]) => name === "evtx_start_tail")?.[1].requestId;
    expect(replacementRequestId).toBeTypeOf("string");
    expect(replacementRequestId).not.toBe(requestId);

    emit({ payload: {
      requestId, channel: "Application", sequence: 0, mode: "subscription", records: [tailRecord(101)],
      coverageGaps: [],
    } });
    emit({ payload: {
      requestId: replacementRequestId, channel: "Application", sequence: 0, mode: "subscription",
      records: [tailRecord(102)], coverageGaps: [],
    } });
    expect(useEvtxStore.getState().records.map((entry) => entry.eventRecordId)).toEqual([102]);
    expect([...useEvtxStore.getState().coverageDetails, ...useEvtxStore.getState().tailCoverageGaps])
      .toContainEqual({ ...nativeLoss, ...provenance, tailWatchGeneration: watchGeneration(requestId) });

    invoke.mockImplementation(defaultInvoke);
    await useEvtxStore.getState().stopLiveTail();
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", {
      requestId: replacementRequestId, channel: "Application",
    });
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel: "System" });
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
    const { mergeDiagnosisCoverageGaps } = await import("./evtx-coverage");
    const stopped = useEvtxStore.getState();
    const interruption = mergeDiagnosisCoverageGaps(
      stopped.coverageDetails, [], stopped.coverageGaps, stopped.tailCoverageGaps,
    ).filter((gap) => gap.kind === "tailDelivery" && /clear/i.test(gap.reason));
    expect(interruption).toEqual([expect.objectContaining({
      source: source("Application"), ...provenance, reason: expect.stringMatching(/miss|interrupt|unread|gap/i),
    })]);
    expect(interruption[0].tailSequence).toBeUndefined();
  });

  it("does not restore an obsolete watch when pending Clear rejects after reset", async () => {
    useEvtxStore.setState({ remoteMachine: "LAB-A", loadedChannels: new Set(["Application"]) });
    await useEvtxStore.getState().startLiveTail();
    const reply = deferred<unknown>();
    const defaultInvoke = requiredInvoke();
    invoke.mockClear();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel" ? reply.promise : defaultInvoke(name, args),
    );
    const clearing = useEvtxStore.getState().clearChannel("Application", true);
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_clear_channel", {
      channel: "Application", confirmed: true, remoteMachine: "LAB-A",
    }));
    useEvtxStore.getState().reset();
    reply.reject(new Error("Remote RPC unavailable"));
    await expect(clearing).rejects.toThrow("Command 'evtx_clear_channel' failed.");
    expect(invoke).not.toHaveBeenCalledWith("evtx_start_tail", expect.anything());
    const current = useEvtxStore.getState();
    expect(current.tailRequestId).toBeNull();
    expect(current.tailChannels.size).toBe(0);
    expect([...current.coverageDetails, ...current.tailCoverageGaps]).toEqual([]);
  });

  it("stops a native watch after a mismatched Start reply and classifies the gap", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const defaultInvoke = requiredInvoke();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return { ...args, channel: "System", active: true, mode: "subscription", nextSequence: 0, coverageGaps: [] };
      }
      return defaultInvoke(name, args);
    });

    const [status] = await useEvtxStore.getState().startLiveTail();
    expect(status.active).toBe(false);
    expect(useEvtxStore.getState().tailChannels.size).toBe(0);
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      expect.objectContaining({ source: "Application", kind: "tailStart" }),
    );
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", {
      requestId: status.requestId,
      channel: "Application",
    }));
  });

  it("keeps a large terminal hole compact and subtracts the reported native interval", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const nativeLoss = {
      source: "Application", kind: "tailDelivery", reason: "Native emit failed",
      tailSequence: 1, tailLastSequence: 2,
    };
    invoke.mockResolvedValue({
      requestId,
      channel: "Application",
      mode: "subscription",
      active: false,
      nextSequence: Number.MAX_SAFE_INTEGER,
      coverageGaps: [nativeLoss],
    });

    await useEvtxStore.getState().stopLiveTail();
    const gaps = useEvtxStore.getState().tailCoverageGaps;
    expect(gaps).toContainEqual({ ...nativeLoss, tailWatchGeneration: watchGeneration(requestId) });
    expect(gaps.filter((gap) => gap.kind === "tailReceiptMissing").map((gap) =>
      [gap.tailSequence, gap.tailLastSequence],
    )).toEqual([[0, undefined], [3, Number.MAX_SAFE_INTEGER - 1]]);
  });

  it("exposes subscription and polling transitions and stops both channels", async () => {
    const statuses = await useEvtxStore.getState().startLiveTail();
    expect(statuses.map((status) => status.mode)).toEqual(["subscription", "polling"]);
    expect(useEvtxStore.getState().tailMode).toBe("mixed");
    expect(invoke).toHaveBeenCalledWith(
      "evtx_start_tail",
      expect.objectContaining({ channel: "Application" })
    );

    await useEvtxStore.getState().stopLiveTail();
    expect(invoke).toHaveBeenCalledWith(
      "evtx_stop_tail",
      expect.objectContaining({ channel: "Application" })
    );
    expect(invoke).toHaveBeenCalledWith(
      "evtx_stop_tail",
      expect.objectContaining({ channel: "System" })
    );
    expect(useEvtxStore.getState().tailMode).toBeNull();
  });

  it("allows a channel clear after a live tail stops successfully", async () => {
    await useEvtxStore.getState().startLiveTail();
    await useEvtxStore.getState().stopLiveTail();

    const result = await useEvtxStore.getState().clearChannel("Application", true);

    expect(result).toEqual({ status: "cleared" });
    expect(invoke).toHaveBeenCalledWith("evtx_clear_channel", {
      channel: "Application",
      confirmed: true,
      remoteMachine: null,
    });
  });

  it("releases live-tail ownership after clearing its last channel", async () => {
    useEvtxStore.setState({
      loadedChannels: new Set(["Application"]),
      selectedChannels: new Set(["Application"]),
    });
    await useEvtxStore.getState().startLiveTail();

    expect(await useEvtxStore.getState().clearChannel("Application", true)).toEqual({
      status: "cleared",
    });
    expect(await useEvtxStore.getState().clearChannel("System", true)).toEqual({
      status: "cleared",
    });
    expect(invoke).toHaveBeenCalledWith("evtx_clear_channel", {
      channel: "System",
      confirmed: true,
      remoteMachine: null,
    });
  });

  it("preserves a coverage gap when stopping a live tail fails", async () => {
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail") {
        return Promise.reject("tail registry is unavailable");
      }
      return undefined;
    });

    await useEvtxStore.getState().startLiveTail();
    await useEvtxStore.getState().stopLiveTail();

    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      stopGap("tail registry is unavailable")
    );
  });

  it.each(["saved file", "different machine", "retained live source"])(
    "scopes a late Stop failure to its original source after loading a %s",
    async (target) => {
      const channel = "Application";
      const path = "Application.evtx";
      const remoteMachine = target === "saved file" ? null : "LAB-A";
      useEvtxStore.setState({ remoteMachine, loadedChannels: new Set([channel]) });
      await useEvtxStore.getState().startLiveTail();
      const requestId = requiredTailId();
      const stop = deferred<unknown>();
      const bridge = requiredInvoke();
      let attempts = 0;
      invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
        if (name === "evtx_stop_tail" && args.requestId === requestId && args.channel === channel) {
          if (++attempts === 1) return stop.promise;
          return { requestId, channel, mode: "subscription", active: false, nextSequence: 0, coverageGaps: [] };
        }
        if (name === "evtx_parse_files") {
          return { records: [], channels: [{ name: channel, eventCount: 0, sourceType: { file: { path } } }] };
        }
        if (name === "evtx_enumerate_remote_channels") {
          return [{ name: channel, eventCount: 0, sourceType: { remote: { machine: args.machine } } }];
        }
        if (name === "evtx_query_remote_channels") {
          const [queried] = args.channels as string[];
          requiredListener("evtx-record-stream-complete")({
            payload: { channel: queried, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
          });
          return { records: [], channels: [{ name: queried, eventCount: 0, sourceType: { remote: { machine: args.machine } } }] };
        }
        return bridge(name, args);
      });

      const stopping = useEvtxStore.getState().stopLiveTail();
      await waitFor(() => expect(attempts).toBe(1));
      if (target === "saved file") await useEvtxStore.getState().parseFiles([path]);
      else if (target === "different machine") await useEvtxStore.getState().enumerateRemoteChannels("LAB-B");
      else await useEvtxStore.getState().queryChannels(["System"]);

      const loaded = useEvtxStore.getState();
      expect(loaded.tailRequestId).toBeNull();
      expect(loaded.loadError).toBeNull();
      expect(loaded.sourceMode).toBe(target === "saved file" ? "files" : "live");
      expect(loaded.remoteMachine).toBe(target === "different machine" ? "LAB-B" : remoteMachine);
      if (target === "saved file") expect(loaded.sourcePaths).toEqual([path]);
      else expect(loaded.loadedChannels.has(channel)).toBe(true);

      const error = "stale tail registry failure";
      stop.reject(error);
      await stopping;
      const gaps = useEvtxStore.getState().tailCoverageGaps;
      // Hiding an unrelated warning must leave the original native cleanup queued.
      await useEvtxStore.getState().parseFiles([path]);
      await waitFor(() => expect(attempts).toBe(2));
      expect(gaps).toEqual(target === "retained live source"
        ? [{ ...stopGap(error), source: "LAB-A/Application", remoteMachine: "LAB-A" }]
        : []);
    },
  );

  it("does not apply a stale stop rejection to a newer request", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const rejectStops = new Map<string, (error: unknown) => void>();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail") {
        return new Promise<never>((_, reject) => {
          rejectStops.set(String(args.requestId), reject);
        });
      }
      if (name === "evtx_enumerate_channels") {
        return [];
      }
      return undefined;
    });

    await useEvtxStore.getState().startLiveTail();
    const staleRequestId = useEvtxStore.getState().tailRequestId!;
    const staleStop = useEvtxStore.getState().stopLiveTail();
    await Promise.resolve();
    await Promise.resolve();
    await useEvtxStore.getState().enumerateChannels();
    rejectStops.get(staleRequestId)?.("stale tail registry failure");
    await staleStop;

    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      stopGap("stale tail registry failure")
    );
  });
  it("does not let stale stop recovery clear a current same-message failure", async () => {
    useEvtxStore.setState({
      loadedChannels: new Set(["Application"]),
      selectedChannels: new Set(["Application"]),
    });
    let staleReject!: (error: unknown) => void;
    let retryResolve!: (status: unknown) => void;
    let currentReject!: (error: unknown) => void;
    let queryResolve!: (value: unknown) => void;
    let queryRequestId: string | undefined;
    let staleTailRequestId: string | undefined;
    let currentTailRequestId: string | undefined;
    let staleStopAttempts = 0;
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        const requestId = String(args.requestId);
        if (!staleTailRequestId) staleTailRequestId = requestId;
        else currentTailRequestId = requestId;
        return {
          requestId,
          channel: args.channel,
          mode: "subscription",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail") {
        const requestId = String(args.requestId);
        if (requestId === staleTailRequestId) {
          staleStopAttempts += 1;
          if (staleStopAttempts === 1) {
            return new Promise((_, reject) => {
              staleReject = reject;
            });
          }
          return new Promise((resolve) => {
            retryResolve = resolve;
          });
        }
        if (requestId === currentTailRequestId) {
          return new Promise((_, reject) => {
            currentReject = reject;
          });
        }
        return {
          requestId,
          channel: args.channel,
          mode: "subscription",
          active: false,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_query_channels") {
        queryRequestId = String(args.requestId);
        return new Promise((resolve) => {
          queryResolve = resolve;
        });
      }
      return undefined;
    });

    await useEvtxStore.getState().startLiveTail();
    const sourceQuery = useEvtxStore.getState().queryChannels(["Application"]);
    await waitFor(() => expect(staleReject).toBeDefined());

    staleReject("same failure");
    await waitFor(() =>
      expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
        stopGap("same failure")
      )
    );

    const nextTail = useEvtxStore.getState().startLiveTail();
    await nextTail;
    expect(useEvtxStore.getState().tailRequestId).toBe(currentTailRequestId);

    const stopCurrent = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => expect(currentReject).toBeDefined());
    currentReject("same failure");
    await stopCurrent;

    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      stopGap("same failure")
    );

    retryResolve({
      requestId: staleTailRequestId,
      channel: "Application",
      mode: "subscription",
      active: false,
      nextSequence: 0,
      coverageGaps: [],
    });
    await new Promise<void>((resolve) => setTimeout(resolve, 0));

    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      stopGap("same failure")
    );

    listeners.get("evtx-record-stream-complete")?.({
      payload: {
        requestId: queryRequestId,
        channel: "Application",
        sequenceCount: 0,
        totalRecords: 0,
      },
    });
    queryResolve({
      records: [],
      channels: [{ name: "Application", eventCount: 0, sourceType: "live" as const }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    await sourceQuery;
  });

  it("retains a failed channel stop for retry", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    let failStop = true;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail" && failStop) {
        return Promise.reject("tail registry is unavailable");
      }
      if (name === "evtx_stop_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: false,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      return undefined;
    });

    await useEvtxStore.getState().startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    await useEvtxStore.getState().stopLiveTail();

    expect(useEvtxStore.getState().tailRequestId).toBe(requestId);
    expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["Application"]));
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      stopGap("tail registry is unavailable")
    );

    failStop = false;
    await useEvtxStore.getState().stopLiveTail();
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
    expect(useEvtxStore.getState().tailCoverageGaps).not.toContainEqual(
      stopGap("tail registry is unavailable")
    );
  });

  it.each(["Stop", "Clear"])("resolves only the recovered watch on a %s retry", async (retry) => {
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const bridge = requiredInvoke();
    const error = "tail registry is unavailable";
    const loss: EvtxCoverageGap = {
      source: "Application", kind: "tailDelivery", reason: "Native emit failed", tailSequence: 0,
    };
    let recovered = false;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        if (!recovered || args.channel === "System") return Promise.reject(error);
        return {
          requestId, channel: "Application", mode: "subscription", active: false,
          nextSequence: 2, coverageGaps: [loss, tailOmission("Application", 9)],
        };
      }
      if (name === "evtx_clear_channel") {
        return { channel: "Application", result: { status: "denied", detail: "Access denied" } };
      }
      return bridge(name, args);
    });

    for (const channel of ["Application", "System"]) {
      expect(await useEvtxStore.getState().clearChannel(channel, true)).toMatchObject({ status: "unavailable" });
    }
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(stopGap(error));
    expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
    recovered = true;
    if (retry === "Clear") {
      expect(await useEvtxStore.getState().clearChannel("Application", true)).toMatchObject({ status: "denied" });
    } else {
      await useEvtxStore.getState().stopLiveTail();
    }

    const state = useEvtxStore.getState();
    const gaps = [...state.coverageDetails, ...state.tailCoverageGaps];
    expect(gaps.filter((gap) => gap.kind === "tailStop")).toEqual([{ ...stopGap(error), source: "System" }]);
    expect(gaps).toContainEqual({ ...loss, tailWatchGeneration: watchGeneration(requestId) });
    expect(gaps).toContainEqual(expect.objectContaining({
      source: "Application", kind: "tailReceiptMissing", tailSequence: 1,
      tailWatchGeneration: watchGeneration(requestId),
    }));
    expect(gaps).toContainEqual(tailOmission("Application", 9));
    invoke.mockImplementation(bridge);
    await state.stopLiveTail();
  });

  it("does not clear a channel when stopping its live tail fails", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail") {
        return Promise.reject("tail registry is unavailable");
      }
      if (name === "evtx_clear_channel") {
        return { channel: args.channel, result: { status: "cleared" } };
      }
      return undefined;
    });

    await useEvtxStore.getState().startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const result = await useEvtxStore.getState().clearChannel("Application", true);

    expect(result).toEqual({
      status: "unavailable",
      detail: "Application: live tail stop failed (tail registry is unavailable)",
    });
    expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
    expect(useEvtxStore.getState().tailRequestId).toBe(requestId);
    expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["Application"]));
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      stopGap("tail registry is unavailable")
    );
  });
  it("aborts a clear when its tail stop becomes stale", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    let resolveStop!: (status: unknown) => void;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail") {
        return new Promise((resolve) => {
          resolveStop = resolve;
        });
      }
      if (name === "evtx_clear_channel") {
        return { channel: args.channel, result: { status: "cleared" } };
      }
      return undefined;
    });

    await useEvtxStore.getState().startLiveTail();
    const originalRequest = useEvtxStore.getState().tailRequestId;
    expect(originalRequest).not.toBeNull();
    const clear = useEvtxStore.getState().clearChannel("Application", true);
    await Promise.resolve();
    await Promise.resolve();
    expect(resolveStop).toBeDefined();

    useEvtxStore.getState().reset();
    resolveStop({
      requestId: originalRequest,
      channel: "Application",
      mode: "subscription",
      active: false,
      nextSequence: 0,
      coverageGaps: [],
    });
    const result = await clear;

    expect(result.status).toBe("unavailable");
    expect("detail" in result ? result.detail : "").toContain("clear cancelled");
    expect(useEvtxStore.getState().sourceMode).toBeNull();
  });
  it("stops a tail whose pending startup is superseded by a newer start", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const startResolvers = new Map<string, (status: unknown) => void>();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return new Promise((resolve) => {
          startResolvers.set(String(args.requestId), resolve);
        });
      }
      if (name === "evtx_stop_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: false,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      return undefined;
    });

    const firstStart = useEvtxStore.getState().startLiveTail();
    await Promise.resolve();
    const firstRequestId = [...startResolvers.keys()][0];
    expect(firstRequestId).toBeDefined();

    const secondStart = useEvtxStore.getState().startLiveTail();
    await Promise.resolve();
    const secondRequestId = [...startResolvers.keys()].find((id) => id !== firstRequestId);
    expect(secondRequestId).toBeDefined();
    if (secondRequestId === undefined) throw new Error("second tail start did not invoke backend");

    startResolvers.get(firstRequestId)!({
      requestId: firstRequestId,
      channel: "Application",
      mode: "subscription",
      active: true,
      nextSequence: 0,
      coverageGaps: [],
    });
    await firstStart;
    await Promise.resolve();
    await Promise.resolve();

    const stopRequestIds = invoke.mock.calls
      .filter(([name]) => name === "evtx_stop_tail")
      .map(([, args]) => String((args as Record<string, unknown>).requestId));
    expect(stopRequestIds).toContain(firstRequestId);
    expect(stopRequestIds).not.toContain(secondRequestId);

    startResolvers.get(secondRequestId)!({
      requestId: secondRequestId,
      channel: "Application",
      mode: "subscription",
      active: true,
      nextSequence: 0,
      coverageGaps: [],
    });
    const statuses = await secondStart;
    expect(statuses).toHaveLength(1);
    expect(useEvtxStore.getState().tailRequestId).toBe(secondRequestId);
  });

  it.each(["before", "after"] as const)(
    "does not Stop or retry an inactive refusal decoded %s the Start is superseded",
    async (when) => {
      const applicationReply = deferred<unknown>();
      const systemReply = deferred<unknown>();
      let oldRequestId: string | undefined;
      const tailStatus = (requestId: string, channel: string, active: boolean) => ({
        requestId,
        channel,
        mode: active ? "subscription" : "unsupported",
        active,
        nextSequence: 0,
        coverageGaps: [],
      });
      invoke.mockImplementation(async (name: string, { requestId, channel }: {
        requestId: string;
        channel: string;
      }) => {
        if (name === "evtx_start_tail") {
          oldRequestId ??= requestId;
          if (requestId === oldRequestId) {
            return channel === "Application" ? applicationReply.promise : systemReply.promise;
          }
          return tailStatus(requestId, channel, true);
        }
        if (name === "evtx_stop_tail") {
          if (requestId === oldRequestId && channel === "Application") {
            throw new Error("No watcher was registered for the refusal");
          }
          return { ...tailStatus(requestId, channel, false), mode: "subscription" };
        }
        return undefined;
      });

      const original = useEvtxStore.getState().startLiveTail();
      if (!oldRequestId) throw new Error("the initial Start did not reach the backend");
      const refusal = tailStatus(oldRequestId, "Application", false);
      if (when === "before") {
        applicationReply.resolve(refusal);
        // Deliver the refusal while the sibling Start still owns a pending native reply.
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
      const replacement = await useEvtxStore.getState().startLiveTail();
      if (when === "after") applicationReply.resolve(refusal);
      systemReply.resolve(tailStatus(oldRequestId, "System", true));
      await expect(original).resolves.toEqual([]);
      expect(useEvtxStore.getState().tailRequestId).toBe(replacement[0]?.requestId);

      await useEvtxStore.getState().startLiveTail();
      const supersededStops = invoke.mock.calls
        .filter(([name, args]) => name === "evtx_stop_tail" && args.requestId === oldRequestId)
        .map(([, args]) => args.channel);
      expect(supersededStops).not.toContain("Application");
      expect(supersededStops).toContain("System");
    }
  );

  it.each(["partial Stop", "Clear", "Clear before sibling delivery"])(
    "does not restore a retired channel when collective Start finishes after %s",
    async (operation) => {
      useEvtxStore.setState({ loadedChannels: new Set(["Application", "System", "Setup"]) });
      const setupStarted = deferred<string>();
      const setupReply = deferred<unknown>();
      const bridge = invoke.getMockImplementation();
      const emit = listeners.get("evtx-tail-batch");
      if (!bridge || !emit) throw new Error("Expected a live tail bridge");
      let watch: string | undefined;
      let systemStops = 0;
      invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
        if (name === "evtx_start_tail" && args.channel === "Setup") {
          watch = String(args.requestId);
          setupStarted.resolve(watch);
          return setupReply.promise;
        }
        if (name === "evtx_stop_tail" && args.channel === "System" && args.requestId === watch) {
          systemStops += 1;
          if (operation === "partial Stop" && systemStops === 1) throw new Error("Stop unavailable");
        }
        return bridge(name, args);
      });

      const starting = useEvtxStore.getState().startLiveTail();
      const requestId = await setupStarted.promise;
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      for (const [channel, mode] of [["Application", "subscription"], ["System", "polling"]] as const) {
        if (operation === "Clear before sibling delivery" && channel === "System") continue;
        emit({ payload: { requestId, channel, sequence: 0, mode, records: [], coverageGaps: [] } });
      }
      if (operation === "partial Stop") {
        await useEvtxStore.getState().stopLiveTail();
      } else {
        expect(await useEvtxStore.getState().clearChannel("Application", true)).toEqual({ status: "cleared" });
      }
      if (operation !== "Clear before sibling delivery") {
        expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["System"]));
      }
      setupReply.resolve({
        requestId, channel: "Setup", mode: "unsupported", active: false, nextSequence: 0,
        coverageGaps: [{ source: "Setup", kind: "accessDenied", unreadChannel: "Setup", reason: "Access denied" }],
      });
      await starting;
      const state = useEvtxStore.getState();
      expect.soft(state.tailChannels).toEqual(new Set(["System"]));
      expect.soft(state.tailMode).toBe("polling");
      expect.soft(state.tailCoverageGaps).toContainEqual(expect.objectContaining({ source: "Setup", kind: "accessDenied" }));

      await state.stopLiveTail();
      expect(systemStops).toBe(operation === "partial Stop" ? 2 : 1);
      expect(useEvtxStore.getState().tailChannels.size).toBe(0);
      expect(useEvtxStore.getState().tailRequestId).toBeNull();
    },
  );

  it("keeps a replacement watch reachable after a concurrent Stop fails", async () => {
    await useEvtxStore.getState().startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const bridge = invoke.getMockImplementation();
    if (!requestId || !bridge) throw new Error("Expected an active tail bridge");
    const systemStop = deferred<unknown>();
    invoke.mockClear();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.channel === "System") return systemStop.promise;
      if (name === "evtx_clear_channel") {
        return { channel: args.channel, result: { status: "unavailable", detail: "Access denied" } };
      }
      return bridge(name, args);
    });

    const stopping = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel: "System" }));
    await expect(useEvtxStore.getState().clearChannel("Application", true)).resolves.toEqual({
      status: "unavailable", detail: "Access denied",
    });
    const replacement = invoke.mock.calls.find(([name]) => name === "evtx_start_tail")?.[1].requestId;
    if (typeof replacement !== "string" || replacement === requestId) throw new Error("Missing replacement watch");
    systemStop.reject(new Error("System Stop unavailable"));
    await stopping;
    expect.soft(useEvtxStore.getState().tailChannels).toEqual(new Set(["Application", "System"]));
    invoke.mockClear();
    await useEvtxStore.getState().stopLiveTail();
    expect.soft(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId: replacement, channel: "Application" });
    expect.soft(useEvtxStore.getState().tailChannels).toEqual(new Set(["System"]));
    invoke.mockImplementation(bridge);
    await useEvtxStore.getState().stopLiveTail();
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
  });

  it.each(["quiet", "delivered", "started"])("releases registered siblings when Stop interrupts collective Start (%s)", async (sibling) => {
    const nextTask = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
    const channels = ["Application", "Setup", "System"];
    useEvtxStore.setState((state) => ({
      channels: [...state.channels, { name: "Setup", eventCount: 0, sourceType: "live" }],
      loadedChannels: new Set(channels),
      selectedChannels: new Set(channels),
    }));
    const systemStart = deferred<void>();
    const setupStart = deferred<void>();
    const applicationStop = deferred<void>();
    const registered = new Set<string>();
    const defaultInvoke = invoke.getMockImplementation();
    if (!defaultInvoke) throw new Error("Missing default invoke mock");
    let watchId: string | undefined;

    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      const requestId = String(args.requestId);
      const channel = String(args.channel);
      if (name === "evtx_start_tail") watchId ??= requestId;
      if (requestId !== watchId) return defaultInvoke(name, args);

      const mode = "subscription" as const;
      if (name === "evtx_start_tail") {
        if (channel === "Setup") {
          await setupStart.promise;
          return {
            requestId, channel, mode: "unsupported", active: false, nextSequence: 0,
            coverageGaps: [{
              source: channel, kind: "accessDenied", unreadChannel: channel,
              reason: "live tail unavailable (Access denied)",
            }],
          };
        }
        if (channel === "System") await systemStart.promise;
        registered.add(channel);
        return { requestId, channel, mode, active: true, nextSequence: 0, coverageGaps: [] };
      }

      if (name === "evtx_stop_tail") {
        if (!registered.delete(channel)) throw new Error(`No watcher was registered for ${channel}`);
        if (channel === "Application") await applicationStop.promise;
        return {
          requestId, channel, mode, active: false,
          nextSequence: channel === "Application" || sibling === "delivered" ? 1 : 0,
          coverageGaps: channel === "System" ? [tailOmission("System", 9)] : [],
        };
      }
      return defaultInvoke(name, args);
    });

    const starting = useEvtxStore.getState().startLiveTail();
    const requestId = await waitFor(() => {
      expect(registered.has("Application")).toBe(true);
      if (!watchId) throw new Error("Start did not capture a watch ID");
      return watchId;
    });
    await nextTask();
    const emit = listeners.get("evtx-tail-batch");
    if (!emit) throw new Error("Missing evtx-tail-batch listener");
    emit({
      payload: {
        requestId, channel: "Application", sequence: 0, mode: "subscription",
        records: [tailRecord(11)], coverageGaps: [],
      },
    });

    const stopping = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", {
      requestId, channel: "Application",
    }));

    systemStart.resolve(undefined);
    await nextTask();
    if (sibling === "delivered") {
      emit({ payload: {
        requestId, channel: "System", sequence: 0, mode: "subscription",
        records: [{ ...tailRecord(12), channel: "System" }], coverageGaps: [],
      } });
      expect(useEvtxStore.getState().tailChannels.has("System")).toBe(true);
    } else if (sibling === "started") {
      setupStart.resolve(undefined);
      await starting;
      expect(useEvtxStore.getState().tailChannels.has("System")).toBe(true);
    }
    applicationStop.resolve(undefined);
    await nextTask();
    if (sibling !== "started") setupStart.resolve(undefined);
    await Promise.all([starting, stopping]);
    await nextTask();

    const starts = invoke.mock.calls.filter(([name]) => name === "evtx_start_tail");
    expect(starts.map(([, args]) => args.channel).sort()).toEqual(channels);
    expect(new Set(starts.map(([, args]) => args.requestId))).toEqual(new Set([requestId]));
    const stops = invoke.mock.calls.filter(([name, args]) =>
      name === "evtx_stop_tail" && args.requestId === requestId,
    );
    expect.soft(stops.map(([, args]) => args.channel).sort()).toEqual(["Application", "System"]);
    expect.soft([...registered]).toEqual([]);

    const state = useEvtxStore.getState();
    const expectedRows = sibling === "delivered" ? [["Application", 11], ["System", 12]] : [["Application", 11]];
    expect(state.records.map(({ channel, eventRecordId }) => [channel, eventRecordId]).sort()).toEqual(expectedRows);
    expect.soft(state.tailRequestId).toBeNull();
    expect.soft(state.tailChannels.size).toBe(0);
    expect(state.tailCoverageGaps.filter((gap) => gap.source === "System" && gap.kind === "tailDiagnosticsCoalesced"))
      .toEqual([tailOmission("System", 9)]);
  });

  it("accepts sequence zero after restarting the live tail with a fresh request", async () => {
    await useEvtxStore.getState().startLiveTail();
    const handler = listeners.get("evtx-tail-batch");
    const firstRequestId = useEvtxStore.getState().tailRequestId;
    handler?.({
      payload: {
        requestId: firstRequestId,
        channel: "Application",
        sequence: 0,
        mode: "subscription",
        records: [tailRecord(11)],
        coverageGaps: [],
      },
    });
    await useEvtxStore.getState().stopLiveTail();

    await useEvtxStore.getState().startLiveTail();
    const secondRequestId = useEvtxStore.getState().tailRequestId;
    expect(secondRequestId).not.toBe(firstRequestId);
    handler?.({
      payload: {
        requestId: secondRequestId,
        channel: "Application",
        sequence: 0,
        mode: "subscription",
        records: [tailRecord(12)],
        coverageGaps: [],
      },
    });

    expect(useEvtxStore.getState().records.map((record) => record.eventRecordId)).toContain(12);
  });

  it.each(["restart", "sibling query"] as const)(
    "retains the polling window warning with surviving rows after a %s",
    async (operation) => {
      const { mergeDiagnosisCoverageGaps } = await import("./evtx-coverage");
      const channel = "Application";
      const remoteMachine = "LAB-A";
      const limit: EvtxCoverageGap = {
        source: "LAB-A/Application",
        kind: "limitReached",
        reason: "the polling window returned its full 256-record batch; events written between polls may be missing",
      };
      useEvtxStore.setState({ remoteMachine, loadedChannels: new Set([channel]) });
      const defaultInvoke = requiredInvoke();
      const stopped = deferred<unknown>();
      let testedRequestId: unknown;
      invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
        if (name === "evtx_start_tail") testedRequestId = args.requestId;
        if (name === "evtx_stop_tail" && operation === "sibling query" &&
            args.requestId === testedRequestId && args.channel === channel) {
          return stopped.promise;
        }
        if (name === "evtx_query_remote_channels") {
          requiredListener("evtx-record-stream-complete")({
            payload: { channel: "System", requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
          });
          return { records: [], channels: [], coverageGaps: [] };
        }
        return defaultInvoke(name, args);
      });
      await useEvtxStore.getState().startLiveTail();
      const requestId = requiredTailId();
      requiredListener("evtx-tail-batch")({ payload: {
        requestId, channel, sequence: 0, mode: "polling", records: [tailRecord(11)],
        coverageGaps: operation === "restart" ? [limit] : [],
      } });
      if (operation === "restart") {
        await useEvtxStore.getState().stopLiveTail();
        expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual({ ...limit, remoteMachine });
        await useEvtxStore.getState().startLiveTail();
      } else {
        await useEvtxStore.getState().queryChannels(["System"]);
        expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel });
        await act(async () => {
          stopped.resolve({ requestId, channel, mode: "polling", active: false, nextSequence: 1, coverageGaps: [limit] });
          await stopped.promise;
        });
      }
      const state = useEvtxStore.getState();
      expect(state.records).toContainEqual(expect.objectContaining({ eventRecordId: 11 }));
      expect(mergeDiagnosisCoverageGaps(
        state.coverageDetails, [], state.coverageGaps, state.tailCoverageGaps,
      )).toEqual([{ ...limit, remoteMachine }]);
      if (operation === "restart") await state.stopLiveTail();
    },
  );

  it("retains delivery loss and exact omission counts while restarting a loaded channel", async () => {
    useEvtxStore.setState({ coverageDetails: [] });
    const defaultInvoke = requiredInvoke();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name !== "evtx_stop_tail") return defaultInvoke(name, args);
      return {
        requestId: args.requestId,
        channel: args.channel,
        mode: "subscription",
        active: false,
        nextSequence: args.channel === "Application" ? 2 : 0,
        coverageGaps: [],
      };
    });
    const delivery: EvtxCoverageGap = {
      source: "Application",
      kind: "tailDelivery",
      tailSequence: 0,
      reason: "live tail batch 0 was not delivered",
    };
    const reportLoss = (eventRecordId: number) => {
      listeners.get("evtx-tail-batch")?.({
        payload: {
          requestId: useEvtxStore.getState().tailRequestId,
          channel: "Application",
          sequence: 1,
          mode: "subscription",
          records: [tailRecord(eventRecordId)],
          coverageGaps: [delivery, tailOmission("Application", 9)],
        },
      });
    };

    await useEvtxStore.getState().startLiveTail();
    const firstRequestId = requiredTailId();
    reportLoss(11);
    await useEvtxStore.getState().stopLiveTail();
    await useEvtxStore.getState().startLiveTail();
    const secondRequestId = requiredTailId();
    const firstLoss = { ...delivery, tailWatchGeneration: watchGeneration(firstRequestId) };
    const secondLoss = { ...delivery, tailWatchGeneration: watchGeneration(secondRequestId) };

    expect(useEvtxStore.getState().coverageDetails).toContainEqual(firstLoss);
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(tailOmission("Application", 9));
    reportLoss(12);
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(tailOmission("Application", 18));
    expect(useEvtxStore.getState().records.map((record) => record.eventRecordId)).toEqual([11, 12]);
    const { mergeDiagnosisCoverageGaps } = await import("./evtx-coverage");
    const state = useEvtxStore.getState();
    const diagnosisGaps = mergeDiagnosisCoverageGaps(
      state.coverageDetails, [], state.coverageGaps, state.tailCoverageGaps,
    );
    expect(diagnosisGaps.filter((gap) => gap.kind === "tailDelivery")).toEqual([firstLoss, secondLoss]);

    expect(await useEvtxStore.getState().clearChannel("Application", true)).toEqual({ status: "cleared" });
    expect(useEvtxStore.getState().coverageDetails.some((gap) => gap.source === "Application")).toBe(false);
    expect(useEvtxStore.getState().tailCoverageGaps.some((gap) => gap.source === "Application")).toBe(false);
  });

  it("keeps live-tail coverage accurate through a buffered stop", async () => {
    const { mergeDiagnosisCoverageGaps } = await import("./evtx-coverage");
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const handler = requiredListener("evtx-tail-batch");

    function emit(channel: "Application" | "System", sequence: number) {
      handler({
        payload: {
          requestId,
          channel,
          sequence,
          mode: channel === "Application" ? "subscription" : "polling",
          records: [],
          coverageGaps: [
            ...Array.from({ length: 255 }, (_, index) => ({
              source: channel, kind: "tailDelivery", reason: `gap-${index}`,
            })),
            tailOmission(channel, 9),
          ],
        },
      });
    }

    emit("Application", 2);
    emit("Application", 2);
    emit("System", 2);

    const stopReply = deferred<unknown>();
    const defaultInvoke = requiredInvoke();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        if (args.channel === "Application") return stopReply.promise;
        return {
          requestId,
          channel: "System",
          mode: "polling",
          active: false,
          nextSequence: 3,
          coverageGaps: [],
        };
      }
      return defaultInvoke(name, args);
    });

    const stopping = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => {
      expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", {
        requestId,
        channel: "Application",
      });
    });
    const concurrentStop = useEvtxStore.getState().stopLiveTail();
    emit("Application", 5);
    const buffered = useEvtxStore.getState().tailCoverageGaps;
    const terminalLoss: EvtxCoverageGap = {
      source: "Application", kind: "tailDelivery", reason: "Final native emit failed", tailSequence: 6,
    };
    stopReply.resolve({
      requestId,
      channel: "Application",
      mode: "subscription",
      active: false,
      nextSequence: 7,
      coverageGaps: [terminalLoss, tailOmission("Application", 9)],
    });
    await Promise.all([stopping, concurrentStop]);
    expect(buffered.filter((gap) => gap.source === "Application" && gap.kind === "tailDiagnosticsCoalesced"))
      .toEqual([tailOmission("Application", 18)]);
    expect(invoke.mock.calls.filter(([name, args]) =>
      name === "evtx_stop_tail" && args.requestId === requestId && args.channel === "Application",
    )).toHaveLength(1);

    const { coverageDetails, sourceManifest, coverageGaps, tailCoverageGaps } =
      useEvtxStore.getState();
    const diagnosisGaps = mergeDiagnosisCoverageGaps(
      coverageDetails,
      sourceManifest?.coverage ?? [],
      coverageGaps,
      tailCoverageGaps,
    );
    const omissionsByChannel = new Map<string, number>();
    for (const { source, reason } of diagnosisGaps) {
      const match = /\b(\d+) additional live tail diagnostics were coalesced\b/.exec(reason);
      if (match) {
        omissionsByChannel.set(source, (omissionsByChannel.get(source) ?? 0) + Number(match[1]));
      }
    }
    expect(diagnosisGaps.filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([
      tailOmission("System", 9),
      tailOmission("Application", 27),
    ]);
    expect.soft(omissionsByChannel).toEqual(new Map([["Application", 27], ["System", 9]]));
    const banner = render(<EvtxCoverageBanner />);
    expect.soft(banner.queryByText("Application: 27 additional live tail diagnostics were coalesced")).not.toBeNull();
    expect.soft(banner.queryByText("System: 9 additional live tail diagnostics were coalesced")).not.toBeNull();

    const application = tailCoverageGaps.filter((gap) => gap.source === "Application");
    expect(application.filter((gap) => gap.kind === "tailDelivery" && gap.tailSequence === 6))
      .toEqual([{ ...terminalLoss, tailWatchGeneration: watchGeneration(requestId) }]);
    expect(application.filter((gap) => gap.kind === "tailReceiptMissing")
      .map((gap) => [gap.tailSequence, gap.tailLastSequence])).toEqual([[0, 1], [3, 4]]);
  });

  it.each([
    { name: "remote", remoteMachine: "LAB-A", retainedChannel: "Application", queriedChannel: "System" },
    { name: "local with an EVTX-named sibling", remoteMachine: null, retainedChannel: "Application.evtx", queriedChannel: "Application" },
  ])("keeps $name tail loss for a loaded sibling during an incremental query", async ({ remoteMachine, retainedChannel, queriedChannel }) => {
    const source = remoteMachine ? `${remoteMachine}/${retainedChannel}` : retainedChannel;
    const qualifier = remoteMachine ? { remoteMachine } : {};
    useEvtxStore.setState({
      remoteMachine,
      coverageDetails: [],
      loadedChannels: new Set([retainedChannel, queriedChannel]),
    });
    const defaultInvoke = requiredInvoke();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name !== "evtx_query_channels" && name !== "evtx_query_remote_channels") return defaultInvoke(name, args);
      const [channel] = args.channels as string[];
      requiredListener("evtx-record-stream-complete")({
        payload: { channel, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
      });
      return { records: [], channels: [], coverageGaps: [] };
    });
    const lost: EvtxCoverageGap = { source, kind: "tailDelivery", reason: "Subscription callback failed" };
    const total = tailOmission(source, 9);
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    requiredListener("evtx-tail-batch")({
      payload: {
        requestId,
        channel: retainedChannel,
        sequence: 0,
        mode: "subscription",
        records: [],
        coverageGaps: [lost, total, { source, kind: "tailStart", reason: "Earlier start was refused" }],
      },
    });

    await useEvtxStore.getState().queryChannels([queriedChannel]);

    expect(useEvtxStore.getState().loadedChannels.has(retainedChannel)).toBe(true);
    expect(useEvtxStore.getState().coverageDetails).toContainEqual({ ...lost, ...qualifier, tailWatchGeneration: watchGeneration(requestId) });
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual({ ...total, ...qualifier });
    expect(useEvtxStore.getState().coverageDetails.some((gap) => gap.kind === "tailStart")).toBe(false);

    await useEvtxStore.getState().queryChannels([retainedChannel]);

    expect(useEvtxStore.getState().coverageDetails.some((gap) => gap.source === source)).toBe(false);
    expect(useEvtxStore.getState().tailCoverageGaps.some((gap) => gap.source === source)).toBe(false);
  });

  it("keeps tail evidence for surviving rows when a reread is denied", async () => {
    const channel = "Application";
    const lost: EvtxCoverageGap = { source: channel, kind: "tailDelivery", reason: "Subscription callback failed" };
    const total = tailOmission(channel, 9);
    const denied: EvtxCoverageGap = { source: channel, kind: "accessDenied", unreadChannel: channel, reason: "Access denied" };
    useEvtxStore.setState({ records: [tailRecord(10)], tailCoverageGaps: [lost, total] });
    const complete = listeners.get("evtx-record-stream-complete");
    const defaultInvoke = invoke.getMockImplementation();
    if (!complete || !defaultInvoke) throw new Error("Missing query listener or mock");
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name !== "evtx_query_channels") return defaultInvoke(name, args);
      const [queried] = args.channels as string[];
      complete({ payload: { channel: queried, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 } });
      return { records: [], channels: [], coverageGaps: queried === channel ? [denied] : [] };
    });

    for (const queried of [channel, "System"]) {
      await useEvtxStore.getState().queryChannels([queried]);
      const state = useEvtxStore.getState();
      expect(state.records).toContainEqual(expect.objectContaining({ eventRecordId: 10 }));
      expect(state.loadedChannels.has(channel)).toBe(false);
      expect(state.coverageDetails).toContainEqual(denied);
      expect.soft(state.coverageDetails).toContainEqual(lost);
      expect.soft(state.tailCoverageGaps).toContainEqual(total);
    }
  });

  it.each([
    { scenario: "an unrelated query", secondChannel: "Setup" },
    { scenario: "a successful reread", secondChannel: "Application" },
    { scenario: "a failed Stop and retry", secondChannel: "Setup", retryStop: true },
    { scenario: "a delayed Start", secondChannel: "Setup", delayedStart: true },
  ])(
    "applies a retained watch's terminal coverage only while its rows survive $scenario",
    async ({ secondChannel, retryStop, delayedStart }) => {
      const remoteMachine = "LAB-A";
      const owner = { source: "LAB-A/Application", remoteMachine };
      useEvtxStore.setState({
        remoteMachine,
        coverageDetails: [],
        loadedChannels: new Set(["Application", "System"]),
      });
      const stopReply = deferred<unknown>();
      const applicationStart = deferred<unknown>();
      const systemStart = deferred<unknown>();
      let stopAttempts = 0;
      let testedRequestId: unknown;
      const stoppedSystem: EvtxCoverageGap = { source: "LAB-A/System", kind: "tailDelivery", reason: "System loss" };
      const nativeLoss: EvtxCoverageGap = {
        source: owner.source,
        kind: "tailDelivery",
        reason: "Native delivery failed",
        tailSequence: 1,
      };
      const refusal: EvtxCoverageGap = {
        source: owner.source,
        kind: "accessDenied",
        unreadChannel: "Application",
        reason: "Polling read was refused",
      };
      const foreignRefusal = { ...refusal, source: "LAB-B/Application" };
      const fallback: EvtxCoverageGap = {
        source: owner.source,
        kind: "tailPollingFallback",
        reason: "The watch fell back to polling",
      };
      const defaultInvoke = requiredInvoke();
      invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
        if (name === "evtx_start_tail") {
          testedRequestId = args.requestId;
          if (delayedStart) {
            return args.channel === "Application" ? applicationStart.promise : systemStart.promise;
          }
        }
        if (name === "evtx_stop_tail" && args.requestId === testedRequestId) {
          if (args.channel === "Application") {
            stopAttempts += 1;
            if (retryStop && stopAttempts === 1) throw new Error("temporary stop failure");
            return stopReply.promise;
          }
          return { ...args, mode: "polling", active: false, nextSequence: 0, coverageGaps: [stoppedSystem] };
        }
        if (name !== "evtx_query_remote_channels") return defaultInvoke(name, args);
        const [channel] = args.channels as string[];
        requiredListener("evtx-record-stream-complete")({
          payload: { channel, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
        });
        return { records: [], channels: [], coverageGaps: [] };
      });

      const starting = useEvtxStore.getState().startLiveTail();
      const requestId = await waitFor(() => {
        const start = invoke.mock.calls.find(([name, args]) =>
          name === "evtx_start_tail" && args.channel === "Application",
        );
        const id = start?.[1].requestId;
        if (typeof id !== "string" || !id) throw new Error("Missing Application watch ID");
        return id;
      });
      if (!delayedStart) await starting;
      const emit = requiredListener("evtx-tail-batch");
      emit({ payload: {
        requestId, channel: "Application", sequence: 0, mode: "subscription",
        records: [tailRecord(10)], coverageGaps: [tailOmission(owner.source, 9)],
      } });
      emit({ payload: {
        requestId, channel: "Application", sequence: 2, mode: "subscription",
        records: [], coverageGaps: [],
      } });

      await useEvtxStore.getState().queryChannels(["System"]);
      if (delayedStart) {
        expect(stopAttempts).toBe(0);
        applicationStart.resolve({
          requestId, channel: "Application", mode: "subscription", active: true,
          nextSequence: 3, coverageGaps: [],
        });
      }
      await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel: "Application" }));
      if (retryStop) {
        await waitFor(() => expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
          expect.objectContaining({ ...owner, kind: "tailStop" }),
        ));
      }
      expect(useEvtxStore.getState().coverageDetails).toContainEqual(expect.objectContaining({
        ...owner, kind: "tailReceiptMissing", tailSequence: 1,
      }));
      await useEvtxStore.getState().queryChannels([secondChannel]);

      await act(async () => {
        stopReply.resolve({
          requestId, channel: "Application", mode: "subscription", active: false,
          nextSequence: 4,
          coverageGaps: [nativeLoss, tailOmission(owner.source, 4), refusal, foreignRefusal, fallback],
        });
        await stopReply.promise;
      });
      if (delayedStart) {
        await act(async () => {
          systemStart.resolve({
            requestId, channel: "System", mode: "polling", active: true,
            nextSequence: 0, coverageGaps: [],
          });
          await starting;
        });
      }

      const state = useEvtxStore.getState();
      expect(stopAttempts).toBe(retryStop ? 2 : 1);
      expect(state.tailCoverageGaps.some((gap) => gap.kind === "tailStop")).toBe(false);
      expect(state.loadedChannels.has("Application")).toBe(true);
      expect(state.coverageDetails.some((gap) => gap.source === stoppedSystem.source)).toBe(false);
      if (secondChannel === "Application") {
        expect(state.coverageDetails.some((gap) => gap.source === owner.source)).toBe(false);
        expect(state.tailCoverageGaps.some((gap) => gap.source === owner.source)).toBe(false);
      } else {
        expect(state.records).toContainEqual(expect.objectContaining({ eventRecordId: 10 }));
        expect(state.coverageDetails.filter((gap) => gap.source === owner.source)).toEqual([
          { ...nativeLoss, remoteMachine, tailWatchGeneration: watchGeneration(requestId) },
          {
            ...owner,
            kind: "tailReceiptMissing",
            reason: "live tail batch 3 was not received",
            tailSequence: 3,
            tailWatchGeneration: watchGeneration(requestId),
          },
        ]);
        expect(state.tailCoverageGaps).toContainEqual({ ...tailOmission(owner.source, 13), remoteMachine });
        expect(state.tailCoverageGaps.filter((gap) => gap.kind === "accessDenied")).toEqual([
          { ...refusal, remoteMachine },
        ]);
        expect(state.tailCoverageGaps).not.toContainEqual(expect.objectContaining({ kind: "tailPollingFallback" }));

        await useEvtxStore.getState().queryChannels(["Setup"]);
        expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual({ ...refusal, remoteMachine });
      }
    },
  );

  it.each(["before", "after"])("keeps omissions replayed %s the Stop retry reply for a retained watch", async (order) => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const emit = listeners.get("evtx-tail-batch");
    const bridge = invoke.getMockImplementation();
    if (!requestId || !emit || !bridge) throw new Error("Expected an active tail bridge");
    const watch = { requestId, channel: "Application", mode: "subscription" };
    emit({ payload: {
      ...watch, sequence: 0, records: [tailRecord(10)], coverageGaps: [tailOmission("Application", 9)],
    } });
    const loss: EvtxCoverageGap = {
      source: "Application", kind: "tailDelivery", tailSequence: 1,
      reason: "live tail batch 1 was not delivered (test emit failure)",
    };
    const flush = () => emit({ payload: {
      ...watch, sequence: 2, records: [tailRecord(11)],
      coverageGaps: [loss, tailOmission("Application", 4)],
    } });
    let attempts = 0;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId && args.channel === watch.channel) {
        if (++attempts === 1) throw new Error("Stop failed before native dispatch");
        // The native flush can reach the listener on either side of the Stop reply.
        if (order === "before") flush();
        return { ...watch, active: false, nextSequence: 3, coverageGaps: [] };
      }
      if (name !== "evtx_query_channels") return bridge(name, args);
      const [channel] = args.channels as string[];
      listeners.get("evtx-record-stream-complete")?.({
        payload: { channel, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
      });
      return { records: [], channels: [], coverageGaps: [] };
    });
    await useEvtxStore.getState().queryChannels(["System"]);
    await waitFor(() => expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      expect.objectContaining({ source: "Application", kind: "tailStop" }),
    ));
    await useEvtxStore.getState().queryChannels(["Setup"]);
    await waitFor(() => expect(useEvtxStore.getState().coverageDetails).toContainEqual(
      expect.objectContaining({ source: "Application", tailWatchGeneration: watchGeneration(requestId) }),
    ));
    if (order === "after") flush();
    flush(); // A duplicate callback cannot add the omissions twice.
    const state = useEvtxStore.getState();
    expect(attempts).toBe(2);
    expect(state.records.map((row) => row.eventRecordId)).toEqual([10]);
    expect(state.tailCoverageGaps.filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([
      tailOmission("Application", 13),
    ]);
    expect(state.coverageDetails).toContainEqual({ ...loss, tailWatchGeneration: watchGeneration(requestId) });
    expect(state.coverageDetails.filter((gap) => gap.tailWatchGeneration === watchGeneration(requestId)))
      .toHaveLength(2);
    expect(state.coverageDetails).toContainEqual(expect.objectContaining({
      source: "Application", kind: "tailDelivery", tailSequence: 2,
      tailWatchGeneration: watchGeneration(requestId),
    }));
    await useEvtxStore.getState().queryChannels(["Application"]);
    expect(useEvtxStore.getState().tailCoverageGaps.some((gap) => gap.source === "Application")).toBe(false);
  });

  it("counts a superseded watch's diagnostics-only flush once", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    await useEvtxStore.getState().startLiveTail();
    const watch = { requestId: requiredTailId(), channel: "Application", mode: "subscription" };
    const emit = requiredListener("evtx-tail-batch");
    const bridge = requiredInvoke();
    emit({ payload: {
      ...watch, sequence: 0, records: [tailRecord(10)], coverageGaps: [tailOmission("Application", 9)],
    } });
    const flush = () => emit({ payload: {
      ...watch, sequence: 1, records: [], coverageGaps: [tailOmission("Application", 4)],
    } });
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name !== "evtx_stop_tail" || args.requestId !== watch.requestId) return bridge(name, args);
      flush();
      return { ...watch, active: false, nextSequence: 2, coverageGaps: [] };
    });
    await useEvtxStore.getState().startLiveTail();
    const total = tailOmission("Application", 13);
    await waitFor(() => expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(total));
    flush();
    const state = useEvtxStore.getState();
    expect(state.tailCoverageGaps.filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([total]);
    expect(state.coverageDetails.filter((gap) => gap.tailWatchGeneration === watchGeneration(watch.requestId))).toEqual([]);
    await state.stopLiveTail();
  });

  it("reuses a completed Stop when an incremental query interrupts its pending sibling", async () => {
    useEvtxStore.setState({ coverageDetails: [] });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const applicationStop = deferred<unknown>();
    const systemStop = deferred<unknown>();
    const terminalLoss: EvtxCoverageGap = {
      source: "Application", kind: "tailDelivery", reason: "Terminal delivery failed", tailSequence: 0,
    };
    const defaultInvoke = requiredInvoke();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        if (args.channel === "System") return systemStop.promise;
        const stops = invoke.mock.calls.filter(([command, parameters]) =>
          command === "evtx_stop_tail" && parameters.requestId === requestId && parameters.channel === "Application",
        );
        if (stops.length > 1) throw new Error("watch was not found");
        return applicationStop.promise;
      }
      if (name !== "evtx_query_channels") return defaultInvoke(name, args);
      const [channel] = args.channels as string[];
      requiredListener("evtx-record-stream-complete")({
        payload: { channel, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
      });
      return { records: [], channels: [], coverageGaps: [] };
    });

    const stopping = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel: "System" }));
    await act(async () => {
      applicationStop.resolve({
        requestId, channel: "Application", mode: "subscription", active: false,
        nextSequence: 1, coverageGaps: [terminalLoss, tailOmission("Application", 4)],
      });
      await applicationStop.promise;
    });
    await useEvtxStore.getState().queryChannels(["System"]);
    systemStop.resolve({
      requestId, channel: "System", mode: "polling", active: false, nextSequence: 0, coverageGaps: [],
    });
    await stopping;

    const state = useEvtxStore.getState();
    expect(invoke.mock.calls.filter(([name, args]) =>
      name === "evtx_stop_tail" && args.requestId === requestId && args.channel === "Application",
    )).toHaveLength(1);
    expect(state.coverageDetails).toContainEqual({ ...terminalLoss, tailWatchGeneration: watchGeneration(requestId) });
    expect(state.tailCoverageGaps).toContainEqual(tailOmission("Application", 4));
    expect(state.tailCoverageGaps.some((gap) => gap.kind === "tailStop")).toBe(false);
  });

  it("counts a shared terminal delivery once while a sibling stop fails", async () => {
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const summary = tailOmission("Application", 9);
    requiredListener("evtx-tail-batch")({
      payload: {
        requestId,
        channel: "Application",
        sequence: 0,
        mode: "subscription",
        records: [],
        coverageGaps: [summary],
      },
    });

    const stopReply = deferred<unknown>();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      expect(name).toBe("evtx_stop_tail");
      if (args.channel === "Application") return stopReply.promise;
      return Promise.reject(new Error("stop unavailable"));
    });

    const firstStop = useEvtxStore.getState().stopLiveTail();
    const secondStop = useEvtxStore.getState().stopLiveTail();
    stopReply.resolve({
      requestId,
      channel: "Application",
      mode: "subscription",
      active: false,
      nextSequence: 1,
      coverageGaps: [summary],
    });
    await Promise.all([firstStop, secondStop]);

    const state = useEvtxStore.getState();
    expect(state.tailChannels).toEqual(new Set(["System"]));
    expect(state.tailCoverageGaps.filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([
      tailOmission("Application", 18),
    ]);
  });

  it("pages every source total from 257 live receipts and removes only the cleared source", async () => {
    const channels = Array.from({ length: 257 }, (_, index) => `Tail-${String(index).padStart(3, "0")}`);
    const ordinaryGaps = Array.from({ length: 102 }, (_, index) => `ordinary coverage ${index}`);
    useEvtxStore.setState({ loadedChannels: new Set(channels), coverageGaps: ordinaryGaps });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const emit = requiredListener("evtx-tail-batch");
    const totals = channels.map((channel, index) => {
      const reason = `${index + 1} additional live tail diagnostics were coalesced`;
      emit({ payload: {
        requestId,
        channel,
        sequence: 0,
        mode: "polling",
        records: [],
        coverageGaps: [tailOmission(channel, index + 1)],
      } });
      return `${channel}: ${reason}`;
    });

    const banner = render(<EvtxCoverageBanner />);
    expect(banner.queryByText(totals[256])).not.toBeInTheDocument();
    const displayedTotals = () => within(banner.getByRole("list", {
      name: "Live Tail omission totals",
    })).getAllByRole("listitem").map((row) => row.textContent);
    const seen = displayedTotals();
    const next = banner.getByRole("button", { name: "Next Live Tail totals page" });
    const previous = banner.getByRole("button", { name: "Previous Live Tail totals page" });
    expect(next.tagName).toBe("BUTTON");
    expect(previous.tagName).toBe("BUTTON");
    act(() => next.focus());
    fireEvent.click(next);
    seen.push(...displayedTotals());
    fireEvent.click(next);
    seen.push(...displayedTotals());
    expect(next).toHaveFocus();
    expect(next).toHaveAttribute("aria-disabled", "true");
    expect(seen).toEqual(totals);
    expect(banner.getByText("<coverage gaps: 2 omitted by display limit>")).toBeInTheDocument();
    expect(banner.queryByText(ordinaryGaps[101])).not.toBeInTheDocument();

    await act(async () => { await useEvtxStore.getState().clearChannel(channels[256], true); });
    expect(banner.queryByText(totals[256])).not.toBeInTheDocument();
    expect(banner.getByText(totals[255])).toBeInTheDocument();
    fireEvent.click(previous);
    expect(banner.getByText(totals[150])).toBeInTheDocument();
    expect(banner.queryByText(totals[255])).not.toBeInTheDocument();
  });

  it("records final sequence gaps reported when stopping a live tail", async () => {
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      if (name === "evtx_stop_tail") {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "subscription",
          active: false,
          nextSequence: 2,
          coverageGaps: [{ source: "Application", kind: "tailDelivery", reason: "backend tail batch was not delivered" }],
        };
      }
      return undefined;
    });
    await useEvtxStore.getState().startLiveTail();
    const handler = listeners.get("evtx-tail-batch");
    const requestId = useEvtxStore.getState().tailRequestId;
    handler?.({
      payload: {
        requestId,
        channel: "Application",
        sequence: 0,
        mode: "subscription",
        records: [tailRecord(21)],
        coverageGaps: [],
      },
    });

    await useEvtxStore.getState().stopLiveTail();

    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      expect.objectContaining({ source: "Application", kind: "tailReceiptMissing", tailSequence: 1 }),
    );
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      { source: "Application", kind: "tailDelivery", reason: "backend tail batch was not delivered" },
    );
    if (!handler || !requestId) throw new Error("Missing live tail watch");
    const late = (sequence: number) => handler({ payload: {
      requestId, channel: "Application", sequence, mode: "subscription",
      records: [], coverageGaps: [tailOmission("Application", 4)],
    } });
    late(2); // Outside the terminal interval.
    expect(useEvtxStore.getState().tailCoverageGaps).not.toContainEqual(tailOmission("Application", 4));
    late(1);
    late(1);
    const final = useEvtxStore.getState().tailCoverageGaps;
    expect(final).toContainEqual(tailOmission("Application", 4));
    expect(final).not.toContainEqual(expect.objectContaining({ source: "Application", kind: "tailReceiptMissing" }));
  });

  it("keeps the selected record when an earlier tail row shifts numeric ids", async () => {
    const selected = tailRecord(100);
    useEvtxStore.setState({ records: [selected], selectedRecordId: 0 });
    await useEvtxStore.getState().startLiveTail();
    const handler = listeners.get("evtx-tail-batch");
    const requestId = useEvtxStore.getState().tailRequestId;
    handler?.({
      payload: {
        requestId,
        channel: "Application",
        sequence: 0,
        mode: "subscription",
        records: [tailRecord(1)],
        coverageGaps: [],
      },
    });

    const state = useEvtxStore.getState();
    expect(state.records[state.selectedRecordId ?? -1]?.eventRecordId).toBe(100);
  });

  it("reports a dropped sequence and rejects stale source-generation batches", async () => {
    await useEvtxStore.getState().startLiveTail();
    const handler = listeners.get("evtx-tail-batch");
    expect(handler).toBeDefined();
    const requestId = useEvtxStore.getState().tailRequestId!;
    const record = {
      id: 0,
      eventRecordId: 42,
      timestamp: "2026-01-01T00:00:00Z",
      timestampEpoch: 1,
      provider: "Test",
      channel: "Application",
      eventId: 1,
      level: "Information",
      computer: "TEST",
      message: "event",
      eventData: [],
      rawXml: "",
      sourceLabel: "Live",
    } as const;

    handler!({
      payload: {
        requestId,
        channel: "Application",
        sequence: 0,
        mode: "subscription",
        records: [record],
        coverageGaps: [],
      },
    });
    handler!({
      payload: {
        requestId,
        channel: "Application",
        sequence: 2,
        mode: "subscription",
        records: [],
        coverageGaps: [],
      },
    });
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
      expect.objectContaining({ source: "Application", kind: "tailReceiptMissing", tailSequence: 1 }),
    );

    useEvtxStore.getState().reset();
    handler!({
      payload: {
        requestId,
        channel: "Application",
        sequence: 3,
        mode: "subscription",
        records: [record],
        coverageGaps: [],
      },
    });
    expect(useEvtxStore.getState().records).toHaveLength(0);
  });

  it("does not invoke a clear when confirmation is cancelled", async () => {
    render(<ChannelPicker />);
    const channelSelect = document.querySelector<HTMLSelectElement>(
      'select[aria-label="Channel to clear"]',
    );
    expect(channelSelect).not.toBeNull();
    fireEvent.change(channelSelect!, { target: { value: "Application" } });
    const clearButton = Array.from(document.querySelectorAll("button")).find((button) =>
      button.textContent?.trim() === "Clear"
    );
    expect(clearButton).not.toBeUndefined();
    fireEvent.click(clearButton!);
    expect(document.querySelector('[role="dialog"]')).not.toBeNull();
    const cancelButton = Array.from(document.querySelectorAll("button")).find((button) =>
      button.textContent?.trim() === "Cancel"
    );
    expect(cancelButton).not.toBeUndefined();
    cancelButton!.focus();
    fireEvent.click(cancelButton!);
    await waitFor(() => {
      expect(document.querySelector('[role="dialog"]')).toBeNull();
      expect(channelSelect).toHaveFocus();
    });
    expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
  });

  it("returns focus after dismissing clear confirmation with Escape", async () => {
    render(<ChannelPicker />);
    const channelSelect = document.querySelector<HTMLSelectElement>(
      'select[aria-label="Channel to clear"]',
    )!;
    fireEvent.change(channelSelect, { target: { value: "Application" } });
    fireEvent.click(
      Array.from(document.querySelectorAll("button")).find(
        (button) => button.textContent?.trim() === "Clear",
      )!,
    );
    const dialog = document.querySelector<HTMLElement>('[role="dialog"]')!;
    dialog.focus();

    fireEvent.keyDown(dialog, { key: "Escape" });

    await waitFor(() => {
      expect(document.querySelector('[role="dialog"]')).toBeNull();
      expect(channelSelect).toHaveFocus();
    });
    expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
  });

  it("keeps one confirmed channel clear pending until its result settles", async () => {
    const clearResult = deferred<{
      channel: string;
      result: { status: "unavailable"; detail: string };
    }>();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") return clearResult.promise;
      return { requestId: args.requestId };
    });
    render(<ChannelPicker />);

    const { channelSelect, clearButton } = confirmChannelClear();

    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(channelSelect).toBeDisabled();
    expect(clearButton).toBeDisabled();
    const clearStatus = document.querySelector('[role="status"]');
    expect(clearStatus).toHaveTextContent("Clearing Application…");
    await waitFor(() => expect(clearStatus).toHaveFocus());
    fireEvent.click(clearButton);
    expect(invoke.mock.calls.filter(([name]) => name === "evtx_clear_channel")).toHaveLength(1);

    clearResult.resolve({
      channel: "Application",
      result: { status: "unavailable", detail: "Access denied" },
    });
    await waitFor(() => {
      expect(channelSelect).not.toBeDisabled();
      const alert = document.querySelector('[role="alert"]');
      expect(alert).toHaveTextContent("Access denied");
      expect(alert).toHaveFocus();
    });
    expect(channelSelect.value).toBe("Application");
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  it("releases the clear controls and selection after a successful clear", async () => {
    const clearResult = deferred<{
      channel: string;
      result: { status: "cleared" };
    }>();
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_clear_channel") return clearResult.promise;
      return undefined;
    });
    render(<ChannelPicker />);

    const { channelSelect } = confirmChannelClear();

    expect(channelSelect).toBeDisabled();
    clearResult.resolve({ channel: "Application", result: { status: "cleared" } });

    await waitFor(() => {
      expect(channelSelect).not.toBeDisabled();
      expect(channelSelect.value).toBe("");
      expect(channelSelect).toHaveFocus();
    });
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(document.querySelector('[role="status"]')).toBeNull();
    expect(document.querySelector('[role="alert"]')).toBeNull();
  });

  it("does not steal focus when a background clear settles", async () => {
    const clearResult = deferred<{
      channel: string;
      result: { status: "unavailable"; detail: string };
    }>();
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_clear_channel") return clearResult.promise;
      return undefined;
    });
    render(<ChannelPicker />);

    confirmChannelClear();
    const filter = document.querySelector<HTMLInputElement>(
      'input[placeholder="Filter channels..."]',
    )!;
    await waitFor(() => expect(document.querySelector('[role="status"]')).toHaveFocus());
    filter.focus();
    expect(filter).toHaveFocus();

    clearResult.resolve({
      channel: "Application",
      result: { status: "unavailable", detail: "Access denied" },
    });

    await waitFor(() => {
      expect(document.querySelector('[role="alert"]')).toHaveTextContent("Access denied");
    });
    expect(filter).toHaveFocus();
  });

  it("recovers focus when a successful clear removes the focused live control", async () => {
    const clearResult = deferred<{
      channel: string;
      result: { status: "cleared" };
    }>();
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_clear_channel") return clearResult.promise;
      return undefined;
    });
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      selectedChannels: new Set(["Application"]),
    });
    render(<ChannelPicker />);

    confirmChannelClear();
    const filter = document.querySelector<HTMLInputElement>(
      'input[placeholder="Filter channels..."]',
    )!;
    const liveTailButton = Array.from(document.querySelectorAll("button")).find(
      (button) => button.textContent?.trim() === "Start live tail",
    )!;
    await waitFor(() => expect(document.querySelector('[role="status"]')).toHaveFocus());
    liveTailButton.focus();
    expect(liveTailButton).toHaveFocus();

    clearResult.resolve({ channel: "Application", result: { status: "cleared" } });

    await waitFor(() => {
      expect(liveTailButton.isConnected).toBe(false);
      expect(filter).toHaveFocus();
    });
  });

  it.each([
    ["cancelled", "Clear was cancelled."],
    ["empty", "Application is already empty."],
  ] as const)(
    "announces a %s clear result without reopening confirmation",
    async (status, message) => {
      invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
        if (name === "evtx_clear_channel") {
          return { channel: args.channel, result: { status } };
        }
        return undefined;
      });
      render(<ChannelPicker />);

      const { channelSelect } = confirmChannelClear();

      await waitFor(() => {
        const alert = document.querySelector('[role="alert"]');
        expect(alert).toHaveTextContent(message);
        expect(alert).toHaveFocus();
      });
      expect(channelSelect).not.toBeDisabled();
      expect(channelSelect.value).toBe("Application");
      expect(document.querySelector('[role="dialog"]')).toBeNull();
    },
  );

  it("announces a rejected clear without reopening confirmation", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_clear_channel") throw new Error("Remote RPC unavailable");
      return undefined;
    });
    render(<ChannelPicker />);

    const { channelSelect } = confirmChannelClear();

    await waitFor(() => {
      const alert = document.querySelector('[role="alert"]');
      expect(alert).toHaveTextContent("Command 'evtx_clear_channel' failed.");
      expect(alert).toHaveFocus();
    });
    expect(channelSelect).not.toBeDisabled();
    expect(channelSelect.value).toBe("Application");
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  it("queues the channel-clear confirmation behind the active app modal", async () => {
    useUiStore.getState().setShowAboutDialog(true);
    render(<AboutAndChannelPicker />);

    fireEvent.change(document.querySelector('select[aria-label="Channel to clear"]')!, {
      target: { value: "Application" },
    });
    const clearButton = Array.from(document.querySelectorAll("button")).find(
      (button) => button.textContent?.trim() === "Clear",
    );
    fireEvent.click(clearButton!);

    expect(document.querySelectorAll('[aria-modal="true"]')).toHaveLength(1);
    expect(useUiStore.getState().modalOwner).toBe("about");
    expect(useUiStore.getState().modalQueue).toEqual(["eventLogChannelClear"]);
    expect(document.body.textContent).not.toContain("Clear event channel?");

    act(() => {
      useUiStore.getState().setShowAboutDialog(false);
    });

    await waitFor(() => {
      expect(document.body.textContent).toContain("Clear event channel?");
      expect(document.querySelectorAll('[aria-modal="true"]')).toHaveLength(1);
    });
  });
});
