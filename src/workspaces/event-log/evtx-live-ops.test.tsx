import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { deferred } from "../../test-utils/deferred";
import type { EvtxCoverageGap, EvtxRecord, EvtxTailStatus } from "./types";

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
const { sanitizeLayout, useEvtxLayoutStore } = await import("./evtx-layout-store");
const { selectRecordAndShowDetails } = await import("./evtx-select-record");
const { ChannelPicker } = await import("./ChannelPicker");
const { EvtxToolbarAction } = await import("./EvtxToolbarAction");
const { EvtxCoverageBanner } = await import("./EvtxCoverageBanner");
const { AboutDialog } = await import("../../components/dialogs/AboutDialog");
const { useUiStore } = await import("../../stores/ui-store");

function requireBridge() {
  const bridge = invoke.getMockImplementation();
  if (!bridge) throw new Error("Missing test bridge");
  return bridge;
}

function requireListener(name: string) {
  const listener = listeners.get(name);
  if (!listener) throw new Error(`Missing ${name} listener`);
  return listener;
}

function requireRequestId(id: unknown): string {
  if (typeof id !== "string" || !id.trim()) throw new Error("Missing request ID");
  return id;
}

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
  return Number(requestId.slice(requestId.lastIndexOf("-") + 1));
}

function missingReceipt(requestId: string, first: number, last = first): EvtxCoverageGap {
  return {
    source: "Application",
    kind: "tailReceiptMissing",
    tailWatchGeneration: watchGeneration(requestId),
    tailSequence: first,
    ...(last === first
      ? { reason: `live tail batch ${first} was not received` }
      : { reason: `live tail batches ${first}–${last} were not received`, tailLastSequence: last }),
  };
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
  beforeEach(async () => {
    // Retire the prior fixture's native watches before installing a new mock.
    // Resetting only Zustand fields leaves the old Stop promises registered.
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_stop_tail"
        ? { ...args, mode: "subscription", active: false, nextSequence: 0, coverageGaps: [] }
        : undefined
    );
    await act(async () => { useEvtxStore.getState().reset(); });
    invoke.mockReset();
    useUiStore.setState(useUiStore.getInitialState(), true);
    useEvtxLayoutStore.setState(sanitizeLayout(undefined));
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

  it("keeps an untimed tail record, its dated sibling and coverage through Stop", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const notice = tailOmission("Application", 3);
    requiredListener("evtx-tail-batch")({ payload: {
      requestId, channel: "Application", sequence: 0, mode: "subscription",
      records: [
        tailRecord(21),
        { ...tailRecord(22), timestamp: "", timestampEpoch: null },
        { ...tailRecord(23), timestamp: "1970-01-01T00:00:00Z", timestampEpoch: 0 },
      ],
      coverageGaps: [notice],
    } });
    await useEvtxStore.getState().stopLiveTail();
    const { records, tailCoverageGaps } = useEvtxStore.getState();
    expect(records.map(({ eventRecordId, timestampEpoch }) => [eventRecordId, timestampEpoch]))
      .toEqual([[22, null], [23, 0], [21, 21]]);
    expect(tailCoverageGaps).toEqual([expect.objectContaining(notice)]);
  });

  it.each(["tail", "query"])("ignores a stale remote %s after a webview reload", async (kind) => {
    const saved = new Map(listeners);
    const channel = "Application";
    const fresh = async (remoteMachine: string | null) => {
      vi.resetModules();
      const { useEvtxStore: store } = await import("./evtx-store");
      store.setState({ sourceMode: "live", remoteMachine, loadedChannels: new Set([channel]) });
      return store;
    };
    const batch = (requestId: string, computer: string) => {
      requireListener(kind === "tail" ? "evtx-tail-batch" : "evtx-record-batch")({ payload: {
        channel, requestId, sequence: 0, mode: "subscription", coverageGaps: [],
        records: [{ ...tailRecord(1), computer }],
      } });
    };
    try {
      const remote = await fresh("LAB-A");
      if (kind === "tail") {
        await remote.getState().startLiveTail();
        const local = await fresh(null);
        await local.getState().startLiveTail();
        batch(requireRequestId(remote.getState().tailRequestId), "LAB-A");
        batch(requireRequestId(local.getState().tailRequestId), "LOCAL");
        expect(local.getState().records.map((r) => r.computer)).toEqual(["LOCAL"]);
        await local.getState().stopLiveTail();
        await remote.getState().stopLiveTail();
      } else {
        const reply = { records: [], channels: [], parseErrors: 0, errorMessages: [] };
        const oldComplete = requireListener("evtx-record-stream-complete");
        const started = deferred<string>();
        invoke.mockImplementationOnce(async (_, args) => {
          started.resolve(requireRequestId(args.requestId));
          return reply;
        });
        const pending = remote.getState().queryChannels([channel]);
        const oldId = await started.promise;
        const local = await fresh(null);
        invoke.mockImplementationOnce(async (_, args) => {
          const complete = requireListener("evtx-record-stream-complete");
          for (const [requestId, computer] of [[oldId, "LAB-A"], [requireRequestId(args.requestId), "LOCAL"]] as const) {
            batch(requestId, computer);
            complete({ payload: { channel, requestId, sequenceCount: 1, totalRecords: 1 } });
          }
          return { ...reply, totalRecords: 1 };
        });
        await local.getState().queryChannels([channel]);
        oldComplete({ payload: { channel, requestId: oldId, sequenceCount: 0, totalRecords: 0 } });
        await pending;
        expect(local.getState().records.map((r) => r.computer)).toEqual(["LOCAL"]);
      }
    } finally {
      listeners.clear();
      for (const [name, handler] of saved) listeners.set(name, handler);
    }
  });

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

  it.each([
    { entry: "reopen", sameEndpoint: true, status: "cleared", expected: [] },
    { entry: "query", sameEndpoint: true, status: "cleared", expected: [] },
    { entry: "query", sameEndpoint: true, status: "denied", expected: [11] },
    { entry: "reopen", sameEndpoint: false, status: "cleared", expected: [22] },
  ] as const)(
    "$entry waits for Clear ($status, same endpoint: $sameEndpoint)",
    async ({ entry, sameEndpoint, status, expected }) => {
      const channel = "Application";
      const clearName = "clear-target";
      const readName = "reopen-target";
      // Both fixtures report the same Event Computer. The mock binds routes to endpoints.
      const first = { records: [tailRecord(11)] };
      const second = { records: [tailRecord(22)] };
      const endpoints = new Map([
        [clearName, first],
        [readName, sameEndpoint ? first : second],
      ]);
      const result = status === "cleared"
        ? { status: "cleared" as const }
        : { status: "denied" as const, detail: "Access denied" };
      const held = deferred<{ channel: string; result: typeof result }>();
      const reads: Array<[string, string]> = [];
      const readsBeforeClear: string[] = [];
      const enumerate = "evtx_enumerate_remote_channels";
      const query = "evtx_query_remote_channels";
      const terminal = listeners.get("evtx-record-stream-complete");
      if (!terminal) throw new Error("Event Logs stream listener is missing");

      const channelInfo = (machine: string, eventCount: number) => ({
        name: channel,
        eventCount,
        sourceType: { remote: { machine } },
        enabledState: "enabled" as const,
      });

      useEvtxStore.getState().reset();
      useEvtxStore.setState({
        sourceMode: "live",
        remoteMachine: clearName,
        channels: [channelInfo(clearName, 1)],
        records: first.records,
        selectedChannels: new Set([channel]),
        loadedChannels: new Set([channel]),
      });
      invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
        if (name === "evtx_clear_channel") return held.promise;
        if (name !== enumerate && name !== query) return undefined;

        const machine = String(args.machine);
        const endpoint = endpoints.get(machine);
        if (!endpoint) throw new Error(`Unexpected mock route ${machine}`);
        if (useEvtxStore.getState().clearingMachines.has(clearName)) readsBeforeClear.push(name);
        reads.push([name, machine]);
        const { records } = endpoint;
        const channels = [channelInfo(machine, records.length)];
        if (name === enumerate) return channels;

        queueMicrotask(() => terminal({
          payload: {
            channel,
            requestId: args.requestId,
            sequenceCount: 0,
            totalRecords: records.length,
          },
        }));
        return { records, channels, totalRecords: records.length, parseErrors: 0, errorMessages: [] };
      });

      const clearing = useEvtxStore.getState().clearChannel(channel, true);
      if (entry === "query") {
        // Select the route directly so the automatic reopen cannot mask a missing query guard.
        useEvtxStore.setState({
          remoteMachine: readName,
          channels: [channelInfo(readName, 1)],
          records: [],
          loadedChannels: new Set<string>(),
        });
      }
      const reading = entry === "reopen"
        ? useEvtxStore.getState().enumerateRemoteChannels(readName)
        : useEvtxStore.getState().queryChannels([channel]);

      if (status === "cleared") first.records = [];
      held.resolve({ channel, result });
      const [settled] = await Promise.all([clearing, reading]);

      expect(readsBeforeClear).toEqual([]);
      const commands = entry === "reopen" ? [enumerate, query] : [query];
      expect(reads).toEqual(commands.map((name) => [name, readName]));
      expect(settled).toEqual(result);
      expect(useEvtxStore.getState().records.map((record) => record.eventRecordId))
        .toEqual(expected);
    },
  );

  it.each(["button", "stale callback"])("keeps a confirmed Clear in control during Load 1 via %s", async (trigger) => {
    const stopped = deferred<void>();
    const defaultInvoke = requireBridge();
    const terminal = listeners.get("evtx-record-stream-complete");
    if (!terminal) throw new Error("Event Logs stream listener is missing");
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.channel === "Application") await stopped.promise;
      if (name !== "evtx_query_channels") return defaultInvoke(name, args);
      queueMicrotask(() => terminal({ payload: {
        channel: "System", requestId: args.requestId, sequenceCount: 0, totalRecords: 1,
      } }));
      return {
        records: [{ ...tailRecord(12), channel: "System" }],
        channels: [{ name: "System", eventCount: 1, sourceType: "live" }],
        totalRecords: 1, parseErrors: 0, errorMessages: [],
      };
    });
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]), records: [tailRecord(11)] });
    await useEvtxStore.getState().startLiveTail();
    const before = useEvtxStore.getState();
    const picker = render(<ChannelPicker />);
    confirmChannelClear();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_stop_tail", expect.objectContaining({ channel: "Application" }),
    ));
    const pending = useEvtxStore.getState().clearingMachines.get(null);
    const load = picker.getByRole("button", { name: "Load 1" }) as HTMLButtonElement;
    const disabled = load.disabled;
    let request: Promise<void> | undefined;
    if (trigger === "button") fireEvent.click(load);
    else act(() => { request = before.loadSelectedChannels(); });
    const during = useEvtxStore.getState();
    await act(async () => {
      stopped.resolve();
      await pending;
      await request;
    });
    await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));

    expect(before.tailRequestId).not.toBeNull();
    expect(during.tailRequestId).toBe(before.tailRequestId);
    expect(during.loadGeneration).toBe(before.loadGeneration);
    expect(disabled).toBe(true);
    expect(invoke).toHaveBeenCalledWith("evtx_clear_channel", {
      channel: "Application", confirmed: true, remoteMachine: null,
    });
    expect(invoke.mock.calls.some(([name]) => name === "evtx_query_channels")).toBe(false);
    expect(useEvtxStore.getState().records.some(row => row.eventRecordId === 11)).toBe(false);
    act(() => useEvtxStore.getState().setSelectedChannels(new Set(["System"])));
    fireEvent.click(picker.getByRole("button", { name: "Load 1" }));
    await waitFor(() => expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["System"])));
    expect(invoke.mock.calls.filter(([name]) => name === "evtx_clear_channel" || name === "evtx_query_channels")
      .map(([name, args]) => [name, args.channels ?? args.channel])).toEqual([
      ["evtx_clear_channel", "Application"], ["evtx_query_channels", ["System"]],
    ]);
    expect(useEvtxStore.getState().records.map(row => [row.channel, row.eventRecordId])).toEqual([["System", 12]]);
  });

  it.each([false, true])("publishes only confirmed watches during Clear and restart, sibling %s", async (sibling) => {
    const channel = "Application";
    const loaded = new Set(sibling ? [channel, "System"] : [channel]);
    useEvtxStore.setState({ loadedChannels: loaded });
    const { startLiveTail, clearChannel, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const initial = requiredTailId();
    const bridge = requireBridge();
    const clearReply = deferred<void>();
    const startReply = deferred<void>();
    let replacement: string | undefined;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") {
        await clearReply.promise;
        return { channel, result: { status: "denied", detail: "Clear denied" } };
      }
      if (name === "evtx_start_tail") {
        replacement = requireRequestId(args.requestId);
        await startReply.promise;
      }
      return bridge(name, args);
    });
    const expectStopped = () => {
      const state = useEvtxStore.getState();
      expect.soft(state.tailChannels).toEqual(new Set(sibling ? ["System"] : []));
      expect.soft(state.tailMode).toBe(sibling ? "polling" : null);
      expect.soft(state.tailRequestId).toBe(initial);
    };
    const clearing = clearChannel(channel, true);
    try {
      await waitFor(() => expect(invoke).toHaveBeenCalledWith(
        "evtx_clear_channel", expect.objectContaining({ channel }),
      ));
      expectStopped();
      clearReply.resolve(undefined);
      await waitFor(() => expect(replacement).toBeDefined());
      expect(replacement).not.toBe(initial);
      expectStopped();
      requireListener("evtx-tail-batch")({ payload: {
        channel, requestId: replacement, sequence: 0, mode: "subscription",
        records: [tailRecord(11)], coverageGaps: [],
      } });
      expectStopped();
    } finally {
      clearReply.resolve(undefined);
      startReply.resolve(undefined);
      await clearing;
    }
    expect(useEvtxStore.getState().tailChannels).toEqual(loaded);
    expect(useEvtxStore.getState().tailMode).toBe(sibling ? "mixed" : "subscription");
    expect(useEvtxStore.getState().records.map((row) => row.eventRecordId)).toEqual([11]);
    await stopLiveTail();
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { channel, requestId: replacement });
    if (sibling) expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { channel: "System", requestId: initial });
  });

  it("blocks Stop during Clear and retains the unaffected watch after success", async () => {
    const pendingClear = deferred<{ channel: string; result: { status: "cleared" } }>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel" ? pendingClear.promise : defaultInvoke(name, args)
    );
    useEvtxStore.setState({
      records: [tailRecord(11), { ...tailRecord(12), channel: "System" }],
    });
    await useEvtxStore.getState().startLiveTail();

    const clear = useEvtxStore.getState().clearChannel("Application", true);
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_clear_channel", expect.objectContaining({ channel: "Application" }),
    ));
    await useEvtxStore.getState().stopLiveTail();
    const stopsWhileClearing = invoke.mock.calls
      .filter(([name]) => name === "evtx_stop_tail")
      .map(([, args]) => args.channel);
    pendingClear.resolve({ channel: "Application", result: { status: "cleared" } });
    expect(await clear).toEqual({ status: "cleared" });
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(stopsWhileClearing).toEqual(["Application"]);
    expect(after.records.map((record) => record.channel)).toEqual(["System"]);
    expect(after.loadedChannels).toEqual(new Set(["System"]));
    expect(after.channels.find((info) => info.name === "Application")?.eventCount).toBe(0);
    expect(after.tailChannels).toEqual(new Set(["System"]));
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
  });

  it("does not Clear a channel that already stopped during a pending all-channel Stop", async () => {
    const systemStop = deferred<unknown>();
    const defaultInvoke = requireBridge();
    let applicationStops = 0;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.channel === "System") return systemStop.promise;
      if (name === "evtx_stop_tail" && args.channel === "Application" && ++applicationStops > 1) {
        throw new Error("live tail for Application was not found");
      }
      return defaultInvoke(name, args);
    });
    await useEvtxStore.getState().startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    let stop!: Promise<void>;
    await act(async () => { stop = useEvtxStore.getState().stopLiveTail(); });

    const clear = await useEvtxStore.getState().clearChannel("Application", true);
    systemStop.resolve(await defaultInvoke("evtx_stop_tail", { channel: "System", requestId }));
    await stop;
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(clear).toEqual({ status: "unavailable", detail: "Wait for Live Tail to finish stopping before clearing a channel." });
    expect(applicationStops).toBe(1);
    expect(after.tailRequestId).toBeNull();
  });

  it("blocks a synchronous Clear subscriber when enumeration detaches a live watch", async () => {
    const channel = "Application";
    useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    const { startLiveTail, enumerateChannels, clearChannel } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requireRequestId(useEvtxStore.getState().tailRequestId);
    const stop = deferred<void>();
    const bridge = requireBridge();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) await stop.promise;
      if (name === "evtx_enumerate_channels") return [];
      return bridge(name, args);
    });
    let attempt: ReturnType<typeof clearChannel> | undefined;
    const unsubscribe = useEvtxStore.subscribe((state, previous) => {
      if (previous.tailRequestId !== requestId || state.tailRequestId !== null) return;
      unsubscribe();
      attempt = clearChannel(channel, true);
    });
    const opening = enumerateChannels();
    try {
      await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel }));
      expect(attempt).toBeDefined();
      expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
    } finally {
      unsubscribe();
      await act(async () => {
        stop.resolve(undefined);
        await Promise.all([opening, attempt]);
      });
    }
    expect(await attempt).toMatchObject({ status: "unavailable" });
  });

  it("keeps a synchronous Clear subscriber ahead of Refresh and never restores cleared rows", async () => {
    const channel = "Application";
    let rows = [tailRecord(11)];
    useEvtxStore.setState({ loadedChannels: new Set([channel]), records: rows });
    const { clearChannel, refreshLoadedChannels } = useEvtxStore.getState();
    const releaseClear = deferred<void>();
    const releaseRead = deferred<void>();
    const complete = requireListener("evtx-record-stream-complete");
    const bridge = requireBridge();
    let earlyReads = 0;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") {
        await releaseClear.promise;
        rows = [];
      }
      if (name !== "evtx_query_channels") return bridge(name, args);
      const snapshot = rows;
      if (snapshot.length) earlyReads++;
      await releaseRead.promise;
      complete({ payload: {
        channel, requestId: requireRequestId(args.requestId), sequenceCount: 0, totalRecords: snapshot.length,
      } });
      return {
        records: snapshot, channels: [{ name: channel, eventCount: snapshot.length, sourceType: "live" }],
        totalRecords: snapshot.length, parseErrors: 0, errorMessages: [],
      };
    });
    let clearing: ReturnType<typeof clearChannel> | undefined;
    const unsubscribe = useEvtxStore.subscribe(() => {
      unsubscribe();
      clearing = clearChannel(channel, true);
    });
    const refreshing = refreshLoadedChannels();
    try {
      await waitFor(() => expect(invoke).toHaveBeenCalledWith(
        "evtx_clear_channel", expect.objectContaining({ channel }),
      ));
    } finally {
      unsubscribe();
      releaseClear.resolve(undefined);
      try {
        await clearing;
      } finally {
        releaseRead.resolve(undefined);
        await refreshing;
      }
    }
    expect(await clearing).toEqual({ status: "cleared" });
    expect(earlyReads).toBe(0);
    expect(useEvtxStore.getState().records).toEqual([]);
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it("refreshes System once after a synchronous Clear subscriber interrupts a queued filter edit", async () => {
    const pending = deferred<{ channel: string; result: { status: "cleared" } }>();
    const complete = requireListener("evtx-record-stream-complete");
    useEvtxStore.setState({ records: [tailRecord(11)] });
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") return pending.promise;
      if (name !== "evtx_query_channels") throw new Error("Unexpected command");
      const channel = Array.isArray(args.channels) ? args.channels[0] : undefined;
      if (typeof channel !== "string") throw new Error("Missing query channel");
      complete({ payload: {
        channel, requestId: requireRequestId(args.requestId), sequenceCount: 0, totalRecords: 1,
      } });
      return {
        records: [{ ...tailRecord(channel === "System" ? 12 : 11), channel, eventId: 1000 }],
        channels: [{ name: channel, eventCount: 1, sourceType: "live" }],
        totalRecords: 1, parseErrors: 0, errorMessages: [],
      };
    });
    const { beginSourceOpen, clearChannel, setFilterEventIds, setLoadError } = useEvtxStore.getState();
    let clearing: ReturnType<typeof clearChannel> | undefined;
    const open = beginSourceOpen();
    setFilterEventIds("1000");
    setLoadError("expansion unavailable");
    const unsubscribe = useEvtxStore.subscribe(() => {
      unsubscribe();
      clearing = clearChannel("Application", true);
    });
    open.finish();
    try {
      await waitFor(() => expect(invoke).toHaveBeenCalledWith(
        "evtx_clear_channel", expect.objectContaining({ channel: "Application" }),
      ));
      expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
    } finally {
      unsubscribe();
      await act(async () => {
        pending.resolve({ channel: "Application", result: { status: "cleared" } });
        await clearing;
      });
    }
    expect(await clearing).toEqual({ status: "cleared" });
    await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
    expect(invoke.mock.calls.filter(([name]) => name === "evtx_query_channels")).toEqual([
      ["evtx_query_channels", expect.objectContaining({
        channels: ["System"],
        filter: expect.objectContaining({ eventIds: [{ kind: "single", id: 1000 }] }),
      })],
    ]);
    expect(useEvtxStore.getState().records.map(row => [row.channel, row.eventRecordId])).toEqual([["System", 12]]);
    expect(useEvtxStore.getState().loadError).toBe("expansion unavailable");
  });

  it("does not register a watch when a Start subscriber clears the only channel", async () => {
    const channel = "Application";
    const pending = deferred<{ channel: string; result: { status: "cleared" } }>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel" ? pending.promise : defaultInvoke(name, args)
    );
    useEvtxStore.setState({ loadedChannels: new Set([channel]), records: [tailRecord(11)] });
    const state = useEvtxStore.getState();
    let clear!: ReturnType<typeof state.clearChannel>;
    const unsubscribe = useEvtxStore.subscribe(() => {
      unsubscribe();
      clear = state.clearChannel(channel, true);
    });
    const starting = state.startLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_clear_channel", expect.objectContaining({ channel }),
    ));
    pending.resolve({ channel, result: { status: "cleared" } });
    const [result] = await Promise.all([clear, starting]);
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(result).toEqual({ status: "cleared" });
    expect(after.records).toEqual([]);
    expect(after.loadedChannels.size).toBe(0);
    expect(after.tailRequestId).toBeNull();
    expect(after.tailChannels.size).toBe(0);
    expect(invoke).not.toHaveBeenCalledWith("evtx_start_tail", expect.objectContaining({ channel }));
  });

  it("does not start an invisible watch while the only loaded channel is being cleared", async () => {
    const pendingClear = deferred<{ channel: string; result: { status: "cleared" } }>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel" ? pendingClear.promise : defaultInvoke(name, args)
    );
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]), records: [tailRecord(11)] });

    const clear = useEvtxStore.getState().clearChannel("Application", true);
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_clear_channel", expect.objectContaining({ channel: "Application" }),
    ));
    const tails = await useEvtxStore.getState().startLiveTail();
    pendingClear.resolve({ channel: "Application", result: { status: "cleared" } });
    expect(await clear).toEqual({ status: "cleared" });
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(tails).toEqual([]);
    expect(after.records).toEqual([]);
    expect(after.loadedChannels.size).toBe(0);
    expect(after.tailRequestId).toBeNull();
  });

  it("allows a full tail start after a denied clear finishes", async () => {
    const pendingClear = deferred<{ channel: string; result: { status: "denied"; detail: string } }>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel" ? pendingClear.promise : defaultInvoke(name, args)
    );

    const clear = useEvtxStore.getState().clearChannel("Application", true);
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_clear_channel", expect.objectContaining({ channel: "Application" }),
    ));
    const tails = await useEvtxStore.getState().startLiveTail();
    const denial = { status: "denied" as const, detail: "Application clear denied" };
    pendingClear.resolve({ channel: "Application", result: denial });
    expect(await clear).toEqual(denial);
    const restarted = await useEvtxStore.getState().startLiveTail();
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(tails).toEqual([]);
    expect(restarted.map((tail) => tail.channel)).toEqual(["Application", "System"]);
    expect(after.loadedChannels).toEqual(new Set(["Application", "System"]));
    expect(after.tailChannels).toEqual(new Set(["Application", "System"]));
  });

  it("restores a stopped watch when the clear command rejects", async () => {
    const defaultInvoke = requireBridge();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") throw new Error("Remote RPC unavailable");
      return defaultInvoke(name, args);
    });
    await useEvtxStore.getState().startLiveTail();
    const previousRequest = useEvtxStore.getState().tailRequestId;
    const earlier: EvtxCoverageGap = { source: "System", kind: "tailDelivery", reason: "earlier diagnostic" };
    useEvtxStore.setState({ tailCoverageGaps: [earlier] });

    const commandStart = invoke.mock.calls.length;
    await expect(useEvtxStore.getState().clearChannel("Application", true)).rejects.toThrow(
      "Command 'evtx_clear_channel' failed.",
    );
    const recovery = invoke.mock.calls.slice(commandStart);
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(after.tailRequestId).toBe(previousRequest);
    expect(
      recovery.filter(([command]) => command === "evtx_start_tail" || command === "evtx_stop_tail"),
    ).toEqual([
      ["evtx_stop_tail", expect.objectContaining({ channel: "Application", requestId: previousRequest })],
      ["evtx_start_tail", expect.objectContaining({ channel: "Application", requestId: expect.any(String) })],
    ]);
    expect(after.tailChannels).toEqual(new Set(["Application", "System"]));
    expect(recovery.find(([name]) => name === "evtx_start_tail")?.[1].requestId).not.toBe(previousRequest);
    expect(after.tailCoverageGaps).toContainEqual(earlier);
  });

  it.each([
    ["negative sequence", { mode: "subscription", nextSequence: -1, coverageGaps: [] }],
    ["active unsupported mode", { mode: "unsupported", nextSequence: 0, coverageGaps: [] }],
    ["missing coverage gaps", { mode: "polling", nextSequence: 0 }],
  ])("rejects a tail restart with %s after denied Clear", async (_case, status) => {
    const defaultInvoke = requireBridge();
    let recovering = false;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") {
        recovering = true;
        return { channel: args.channel, result: { status: "denied", detail: "Clear denied" } };
      }
      if (name === "evtx_start_tail" && args.channel === "System") {
        return { ...(await defaultInvoke(name, args)), mode: "subscription" };
      }
      if (name === "evtx_start_tail" && args.channel === "Application" && recovering) {
        return {
          requestId: args.requestId,
          channel: args.channel,
          active: true,
          ...status,
        };
      }
      return defaultInvoke(name, args);
    });

    await useEvtxStore.getState().startLiveTail();
    const commandStart = invoke.mock.calls.length;
    const result = await useEvtxStore.getState().clearChannel("Application", true);
    const after = useEvtxStore.getState();
    const stopped = invoke.mock.calls.slice(commandStart)
      .filter(([command]) => command === "evtx_stop_tail")
      .map(([, args]) => args.channel);
    await after.stopLiveTail();

    expect(result).toEqual({ status: "denied", detail: "Clear denied" });
    expect(after.tailChannels).toEqual(new Set(["System"]));
    expect(after.tailMode).toBe("subscription");
    expect(stopped).toEqual(["Application", "Application"]);
    expect(after.tailCoverageGaps).toContainEqual({
      source: "Application",
      kind: "tailStart",
      reason: "live tail unavailable (Command 'evtx_start_tail' returned an invalid response.)",
    });
  });

  it("keeps the channel controls disabled when the picker remounts during a clear", async () => {
    const pending = deferred<{ channel: string; result: { status: "denied"; detail: string } }>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel" ? pending.promise : defaultInvoke(name, args)
    );

    const clear = useEvtxStore.getState().clearChannel("Application", true);
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_clear_channel", expect.objectContaining({ channel: "Application" }),
    ));
    const picker = render(<ChannelPicker />);
    picker.unmount();
    const remounted = render(<ChannelPicker />);
    const tailDisabled = (remounted.getByRole("button", { name: "Resume live tail" }) as HTMLButtonElement).disabled;
    const refreshDisabled = (remounted.getByRole("button", { name: "Refresh" }) as HTMLButtonElement).disabled;
    const clearSelect = remounted.getByRole("combobox", { name: "Channel to clear" }) as HTMLSelectElement;
    const clearSelectDisabled = clearSelect.disabled;
    await useEvtxStore.getState().refreshLoadedChannels();
    expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
    await act(async () => {
      pending.resolve({ channel: "Application", result: { status: "denied", detail: "Clear denied" } });
      await clear;
    });

    expect(tailDisabled).toBe(true);
    expect(refreshDisabled).toBe(true);
    expect(clearSelectDisabled).toBe(true);
    expect(remounted.getByRole("button", { name: "Resume live tail" })).not.toBeDisabled();
    expect(clearSelect).not.toBeDisabled();
  });

  it("rejects batches from an invalid tail while another channel is starting", async () => {
    const systemStart = deferred<EvtxTailStatus>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        if (args.channel === "System") return systemStart.promise;
        return { ...await defaultInvoke(name, args), nextSequence: -1 };
      }
      return defaultInvoke(name, args);
    });

    const startup = useEvtxStore.getState().startLiveTail();
    const requestId: unknown = invoke.mock.calls.find(([name]) => name === "evtx_start_tail")?.[1]?.requestId;
    if (typeof requestId !== "string" || !requestId) throw new Error("Missing tail request ID");
    const batch = listeners.get("evtx-tail-batch");
    if (!batch) throw new Error("Missing tail batch listener");
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_stop_tail", expect.objectContaining({ channel: "Application", requestId }),
    ));
    batch({
      payload: {
        requestId,
        channel: "Application",
        sequence: 0,
        mode: "subscription",
        records: [tailRecord(11)],
        coverageGaps: [],
      },
    });
    const recordsDuringStartup = useEvtxStore.getState().records;
    systemStart.resolve({
      requestId,
      channel: "System",
      mode: "polling",
      active: true,
      nextSequence: 0,
      coverageGaps: [],
    });
    await startup;
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(recordsDuringStartup).toEqual([]);
    expect(after.records).toEqual([]);
    expect(after.tailChannels).toEqual(new Set(["System"]));
  });

  it("stops each watch once when reset interrupts Stop during startup", async () => {
    const systemStart = deferred<void>();
    const defaultInvoke = requireBridge();
    const stopped: string[] = [];
    let requestId: unknown;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail" && args.channel === "System") {
        requestId = args.requestId;
        await systemStart.promise;
      }
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        const channel = String(args.channel);
        stopped.push(channel);
        if (stopped.indexOf(channel) !== stopped.length - 1) {
          throw new Error(`live tail for ${channel} was not found`);
        }
      }
      return defaultInvoke(name, args);
    });

    let startup!: Promise<EvtxTailStatus[]>;
    await act(async () => { startup = useEvtxStore.getState().startLiveTail(); });
    expect(requestId).toBeDefined();
    requireListener("evtx-tail-batch")({
      payload: {
        requestId, channel: "Application", sequence: 0, mode: "subscription",
        records: [tailRecord(11)], coverageGaps: [],
      },
    });
    expect(useEvtxStore.getState().tailRequestId).toBe(requestId);
    const stopping = useEvtxStore.getState().stopLiveTail();
    await act(async () => { useEvtxStore.getState().reset(); });
    expect(stopped).toEqual(["Application"]);

    await act(async () => {
      systemStart.resolve(undefined);
      await Promise.all([startup, stopping]);
    });
    expect(stopped).toEqual(["Application", "System"]);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
  });

  it("stops both watches when Stop is requested mid-startup after an Application batch", async () => {
    const systemStart = deferred<void>();
    const applicationStop = deferred<void>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail" && args.channel === "System") await systemStart.promise;
      if (name === "evtx_stop_tail" && args.channel === "Application") await applicationStop.promise;
      return defaultInvoke(name, args);
    });

    const startup = useEvtxStore.getState().startLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_start_tail", expect.objectContaining({ channel: "System" }),
    ));
    const requestId = requireRequestId(invoke.mock.calls.find(([name]) => name === "evtx_start_tail")?.[1]?.requestId);
    requireListener("evtx-tail-batch")({
      payload: {
        requestId, channel: "Application", sequence: 0, mode: "subscription",
        records: [tailRecord(11)], coverageGaps: [],
      },
    });

    let stopping!: Promise<void>;
    await act(async () => { stopping = useEvtxStore.getState().stopLiveTail(); });
    await act(async () => { systemStart.resolve(undefined); });
    applicationStop.resolve(undefined);
    await Promise.all([startup, stopping]);

    for (const channel of ["Application", "System"]) {
      expect(invoke).toHaveBeenCalledWith(
        "evtx_stop_tail", expect.objectContaining({ channel, requestId }),
      );
    }
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
    expect(useEvtxStore.getState().tailChannels.size).toBe(0);
  });

  it("waits for all live-tail starts before clearing a channel with an early batch", async () => {
    const pending = deferred<EvtxTailStatus>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_start_tail" && args.channel === "System" ? pending.promise : defaultInvoke(name, args)
    );

    const startup = useEvtxStore.getState().startLiveTail();
    const requestId = String(invoke.mock.calls.find(([name]) => name === "evtx_start_tail")?.[1].requestId);
    const handler = listeners.get("evtx-tail-batch");
    for (const [channel, id] of [["Application", 11], ["System", 12]] as const) {
      handler?.({
        payload: {
          requestId,
          channel,
          sequence: 0,
          mode: "subscription",
          records: [{ ...tailRecord(id), channel }],
          coverageGaps: [],
        },
      });
    }

    const duringStartup = await useEvtxStore.getState().clearChannel("Application", true);
    const attemptedDuringStartup = invoke.mock.calls.some(([name]) => name === "evtx_clear_channel");
    pending.resolve({
      requestId,
      channel: "System",
      mode: "polling",
      active: true,
      nextSequence: 0,
      coverageGaps: [],
    });
    await startup;
    const afterStartup = await useEvtxStore.getState().clearChannel("Application", true);
    await useEvtxStore.getState().stopLiveTail();

    expect(duringStartup.status).toBe("unavailable");
    expect(attemptedDuringStartup).toBe(false);
    expect(afterStartup.status).toBe("cleared");
    expect(useEvtxStore.getState().records.map((record) => record.channel)).toEqual(["System"]);
  });

  it("keeps a second clear from stopping a different watch on the same source", async () => {
    const pending = deferred<{ channel: string; result: { status: "denied"; detail: string } }>();
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel" && args.channel === "Application" ? pending.promise : defaultInvoke(name, args)
    );
    await useEvtxStore.getState().startLiveTail();

    const clear = useEvtxStore.getState().clearChannel("Application", true);
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_clear_channel", expect.objectContaining({ channel: "Application" }),
    ));
    const overlapping = await useEvtxStore.getState().clearChannel("System", true);
    const stoppedSystem = invoke.mock.calls.some(([name, args]) =>
      name === "evtx_stop_tail" && args.channel === "System"
    );
    pending.resolve({ channel: "Application", result: { status: "denied", detail: "Clear denied" } });
    await clear;
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(overlapping.status).toBe("unavailable");
    expect(stoppedSystem).toBe(false);
    expect(after.tailChannels).toEqual(new Set(["Application", "System"]));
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
    expect(useEvtxStore.getState().tailMode).toBe("polling");
  });

  it("keeps the final tail batch during Stop before a denied Clear", async () => {
    const defaultInvoke = requireBridge();
    await useEvtxStore.getState().startLiveTail();
    invoke.mockImplementationOnce(async (name, args) => {
      expect(name).toBe("evtx_stop_tail");
      expect(args.channel).toBe("Application");
      const handler = requireListener("evtx-tail-batch");
      for (const channel of ["System", "Application"]) {
        handler({ payload: {
          requestId: args.requestId, channel, sequence: 0,
          mode: channel === "System" ? "polling" : "subscription",
          records: [{ ...tailRecord(11), channel }], coverageGaps: [],
        } });
      }
      return defaultInvoke(name, args);
    }).mockResolvedValueOnce({
      channel: "Application", result: { status: "denied", detail: "Clear denied" },
    });
    const result = await useEvtxStore.getState().clearChannel("Application", true);
    const after = useEvtxStore.getState();
    await after.stopLiveTail();

    expect(result.status).toBe("denied");
    expect(after.tailChannels).toEqual(new Set(["Application", "System"]));
    expect(after.records.map((r) => `${r.channel}:${r.eventRecordId}`).sort()).toEqual([
      "Application:11", "System:11",
    ]);
    expect([...after.coverageDetails, ...after.tailCoverageGaps].filter((gap) =>
      gap.source === "Application" && gap.kind === "tailReceiptMissing"
    )).toEqual([]);
  });

  it("keeps a delayed pre-Clear batch from claiming a restored watch's sequence zero", async () => {
    const { startLiveTail, clearChannel, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const initial = requireRequestId(useEvtxStore.getState().tailRequestId);
    const defaultInvoke = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) =>
      name === "evtx_clear_channel"
        ? { channel: args.channel, result: { status: "denied", detail: "Clear denied" } }
        : defaultInvoke(name, args)
    );
    expect((await clearChannel("Application", true)).status).toBe("denied");
    const starts = invoke.mock.calls.filter(([name, args]) =>
      name === "evtx_start_tail" && args.channel === "Application"
    );
    expect(starts).toHaveLength(2);
    const restored = starts[1][1].requestId;
    const deliver = (requestId: string, channel: string, id: number) => {
      requireListener("evtx-tail-batch")({ payload: {
        requestId, channel, sequence: 0, mode: "subscription",
        records: [{ ...tailRecord(id), channel }], coverageGaps: [],
      } });
    };
    const applicationReceipts = () => {
      const state = useEvtxStore.getState();
      return [...state.coverageDetails, ...state.tailCoverageGaps].filter((gap) =>
        gap.source === "Application" && gap.kind === "tailReceiptMissing"
      );
    };
    expect(applicationReceipts()).toEqual([missingReceipt(initial, 0)]);
    deliver(initial, "Application", 11);
    expect(applicationReceipts()).toEqual([]);
    expect(useEvtxStore.getState().records).toEqual([]);
    deliver(restored, "Application", 12);
    expect(useEvtxStore.getState().records.map((r) => r.eventRecordId)).toEqual([12]);
    deliver(restored, "Application", 13);
    deliver(initial, "System", 14);
    await stopLiveTail();
    const state = useEvtxStore.getState();
    expect(state.records.map((r) => r.eventRecordId).sort()).toEqual([12, 14]);
    expect(restored).not.toBe(initial);
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId: restored, channel: "Application" });
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId: initial, channel: "System" });
    expect(applicationReceipts()).toEqual([]);
    expect([...state.coverageDetails, ...state.tailCoverageGaps]).toContainEqual({
      source: "Application", kind: "tailDelivery", tailWatchGeneration: watchGeneration(initial),
      tailSequence: 0, tailExcludedRecords: 1, reason: "live tail batch 0 arrived after retirement (1 records excluded)",
    });
    expect(state.tailChannels.size).toBe(0);
  });

  it("retains finalized gaps when a restored watch fills its own batch gap", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const { startLiveTail, clearChannel, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requireRequestId(useEvtxStore.getState().tailRequestId);
    const watch = { requestId, channel: "Application", mode: "subscription", coverageGaps: [] };
    invoke.mockResolvedValueOnce({ ...watch, active: false, nextSequence: 1 })
      .mockResolvedValueOnce({
        channel: "Application", result: { status: "denied", detail: "Clear denied" },
      });
    expect((await clearChannel("Application", true)).status).toBe("denied");
    const restored = invoke.mock.calls.filter(([name]) => name === "evtx_start_tail").pop()?.[1];
    watch.requestId = requireRequestId(restored?.requestId);
    const original = [missingReceipt(requestId, 0)];
    const receiptGaps = () => {
      const state = useEvtxStore.getState();
      return [...state.coverageDetails, ...state.tailCoverageGaps].filter((gap) =>
        gap.source === "Application" && gap.kind === "tailReceiptMissing"
      );
    };
    expect(receiptGaps()).toEqual(original);
    for (const sequence of [1, 0]) {
      requireListener("evtx-tail-batch")({
        payload: { ...watch, sequence, records: [tailRecord(22 + sequence)] },
      });
    }
    invoke.mockResolvedValueOnce({ ...watch, active: false, nextSequence: 2 });
    await stopLiveTail();
    expect(receiptGaps()).toEqual(original);
  });

  it("uses the restored watch's mode after a denied clear", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const defaultInvoke = requireBridge();
    let restore = false;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") {
        restore = true;
        return { channel: args.channel, result: { status: "denied", detail: "Clear denied" } };
      }
      if (name === "evtx_start_tail" && restore) {
        return {
          requestId: args.requestId,
          channel: args.channel,
          mode: "polling",
          active: true,
          nextSequence: 0,
          coverageGaps: [],
        };
      }
      return defaultInvoke(name, args);
    });
    await useEvtxStore.getState().startLiveTail();
    await useEvtxStore.getState().clearChannel("Application", true);
    const mode = useEvtxStore.getState().tailMode;
    await useEvtxStore.getState().stopLiveTail();
    expect(mode).toBe("polling");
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

  it("qualifies a remote sibling refusal for diagnosis without assigning receipt ownership", async () => {
    const { mergeDiagnosisCoverageGaps } = await import("./evtx-coverage");
    const remoteMachine = "HOST-A";
    const channel = "Application";
    useEvtxStore.setState({ remoteMachine, loadedChannels: new Set([channel]) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const watch = { requestId, channel, mode: "polling", records: [] };
    const refusal: EvtxCoverageGap = {
      source: "HOST-A/ForwardedEvents", kind: "accessDenied", unreadChannel: "ForwardedEvents",
      reason: "Polling read was refused",
    };
    const archive = { source: "archives/ForwardedEvents", kind: "record", reason: "Other source" };
    const failedPath: EvtxCoverageGap = {
      source: "HOST-A/Setup", kind: "record", reason: "The channel query failed",
    };
    const emit = requiredListener("evtx-tail-batch");
    emit({ payload: { ...watch, sequence: 0, coverageGaps: [refusal, failedPath, archive] } });
    const state = useEvtxStore.getState();
    expect(state.records).toEqual([]);
    expect.soft(mergeDiagnosisCoverageGaps(state.coverageDetails, [], state.coverageGaps, state.tailCoverageGaps))
      .toEqual([{ ...refusal, remoteMachine }, { ...failedPath, remoteMachine }, archive]);

    const sibling = { source: refusal.source, kind: "tailDelivery", tailSequence: 1, reason: "Native emit failed" };
    emit({ payload: { ...watch, sequence: 2, coverageGaps: [sibling] } });
    const gaps = useEvtxStore.getState().tailCoverageGaps;
    expect(gaps.find((gap) => gap.kind === "tailDelivery")?.tailWatchGeneration).toBeUndefined();
    expect(gaps).toContainEqual({ ...missingReceipt(requestId, 1), source: "HOST-A/Application", remoteMachine });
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

  it.each([false, true])("retains early receipts and cleanup evidence after an invalid Start (replacement=%s)", async (replacement) => {
    const channel = "Application";
    if (replacement) await useEvtxStore.getState().startLiveTail();
    else useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    const original = useEvtxStore.getState().tailRequestId;
    const bridge = requiredInvoke();
    const emit = requiredListener("evtx-tail-batch");
    let requestId = "";
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (args.channel !== channel) return bridge(name, args);
      if (name === "evtx_clear_channel") return { channel, result: { status: "denied", detail: "Clear denied" } };
      if (name === "evtx_start_tail") {
        requestId = String(args.requestId);
        const watch = { requestId, channel, mode: "subscription" };
        emit({ payload: { ...watch, sequence: 0, records: [tailRecord(11)], coverageGaps: [tailOmission(channel, 4)] } });
        return { ...watch, active: true, nextSequence: 0, coverageGaps: [
          { source: channel, kind: "tailDelivery", tailSequence: 0, reason: "Invalid Start report" },
        ] };
      }
      if (name === "evtx_stop_tail") {
        const cleanup = args.requestId === requestId;
        return { ...args, mode: "subscription", active: false, nextSequence: cleanup ? 2 : 0,
          coverageGaps: cleanup ? [tailOmission(channel, 3)] : [] };
      }
      return bridge(name, args);
    });

    if (replacement) await expect(useEvtxStore.getState().clearChannel(channel, true)).resolves.toMatchObject({ status: "denied" });
    else await useEvtxStore.getState().startLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel }));
    await waitFor(() => {
      const state = useEvtxStore.getState();
      const evidence = [...state.coverageDetails, ...state.tailCoverageGaps];
      expect(evidence.filter((gap) => gap.kind === "tailReceiptMissing")).toEqual([missingReceipt(requestId, 1)]);
      expect(evidence.filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([tailOmission(channel, 7)]);
    });
    const state = useEvtxStore.getState();
    expect(state.records.map((row) => row.eventRecordId)).toEqual([11]);
    expect(state.tailCoverageGaps).toContainEqual(expect.objectContaining({ source: channel, kind: "tailStart" }));
    expect(state.tailChannels).toEqual(new Set(replacement ? ["System"] : []));
    expect(state.tailRequestId).toBe(original);
    expect(invoke).not.toHaveBeenCalledWith("evtx_stop_tail", expect.objectContaining({ channel: "System" }));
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

  it("rejects future delivery ranges on a remote channel without consuming the batch or Stop", async () => {
    const remoteMachine = "HOST-A";
    const channel = "Microsoft-Windows-GroupPolicy/Operational";
    const source = `${remoteMachine}/${channel}`;
    useEvtxStore.setState({ remoteMachine, loadedChannels: new Set([channel]) });
    const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requiredTailId();
    const watch = { requestId, channel, mode: "polling" };
    const owner = { remoteMachine, tailWatchGeneration: watchGeneration(requestId) };
    const loss = (tailSequence: number, tailLastSequence: number): EvtxCoverageGap => ({
      source, kind: "tailDelivery", reason: "Native emit failed", tailSequence, tailLastSequence,
    });
    const deliver = (last: number) => requiredListener("evtx-tail-batch")({
      payload: { ...watch, sequence: 2, records: [], coverageGaps: [loss(0, last)] },
    });
    deliver(3);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
    deliver(1);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([{ ...loss(0, 1), ...owner }]);

    const stopped = { ...watch, active: false, nextSequence: 5 };
    invoke.mockResolvedValueOnce({ ...stopped, coverageGaps: [loss(3, 5)] })
      .mockResolvedValueOnce({ ...stopped, coverageGaps: [loss(3, 4)] });
    await stopLiveTail();
    const failed = useEvtxStore.getState();
    await stopLiveTail();
    expect(failed.tailRequestId).toBe(requestId);
    expect(failed.tailCoverageGaps).toContainEqual(expect.objectContaining({ source, remoteMachine, kind: "tailStop" }));
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([
      { ...loss(0, 1), ...owner }, { ...loss(3, 4), ...owner },
    ]);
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

  it("shows the polling channel and reason during mixed live tail", async () => {
    const fallback: EvtxCoverageGap = {
      kind: "tailPollingFallback",
      source: "System",
      reason: "using polling after subscription was unsupported",
    };
    const bridge = requireBridge();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      const reply = await bridge(name, args);
      return name === "evtx_start_tail" && args.channel === "System"
        ? { ...reply, coverageGaps: [fallback] }
        : reply;
    });
    await useEvtxStore.getState().startLiveTail();
    expect(useEvtxStore.getState().tailMode).toBe("mixed");
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(fallback);
    const banner = render(<EvtxCoverageBanner />);
    expect(banner.queryByText(`System: ${fallback.reason}`)).not.toBeNull();
    expect(banner.queryByText("1 gap in this view")).toBeNull();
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

  it("distinguishes a failed tail start from idle while keeping retry available", async () => {
    useEvtxStore.setState({ remoteMachine: "lab-host" });
    const view = render(<><EvtxToolbarAction /><ChannelPicker /></>);
    const label = () => view.getByTestId("evtx-source-pill-label").textContent;
    expect(label()).toBe("Live · lab-host");
    invoke
      .mockRejectedValueOnce(new Error("Application tail unavailable"))
      .mockRejectedValueOnce(new Error("System tail unavailable"));
    await act(async () => {
      const statuses = await useEvtxStore.getState().startLiveTail();
      expect(statuses.map((status) => status.mode)).toEqual(["unsupported", "unsupported"]);
    });
    expect(useEvtxStore.getState().tailMode).toBeNull();
    expect(view.getByRole("button", { name: "Resume live tail" })).not.toBeDisabled();
    expect(label()).toBe("Live · lab-host · not tailing");
    await act(async () => { await useEvtxStore.getState().startLiveTail(); });
    expect(label()).toBe("Live · lab-host · tailing");
    await act(async () => { await useEvtxStore.getState().stopLiveTail(); });
    expect(label()).toBe("Live · lab-host");
    view.unmount();
  });

  it("allows consecutive clears after all live tail starts reject", async () => {
    invoke
      .mockRejectedValueOnce(new Error("Application tail unavailable"))
      .mockRejectedValueOnce(new Error("System tail unavailable"));
    const statuses = await useEvtxStore.getState().startLiveTail();
    expect(statuses.map((status) => status.active)).toEqual([false, false]);
    const picker = render(<ChannelPicker />);
    expect(picker.getByRole("button", { name: "Resume live tail" })).not.toBeDisabled();
    picker.unmount();

    for (const channel of ["Application", "System"]) {
      expect(await useEvtxStore.getState().clearChannel(channel, true)).toEqual({
        status: "cleared",
      });
      expect(invoke).toHaveBeenCalledWith("evtx_clear_channel", {
        channel,
        confirmed: true,
        remoteMachine: null,
      });
    }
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
          rejectStops.set(requireRequestId(args.requestId), reject);
        });
      }
      if (name === "evtx_enumerate_channels") {
        return [];
      }
      return undefined;
    });

    await useEvtxStore.getState().startLiveTail();
    const staleRequestId = requireRequestId(useEvtxStore.getState().tailRequestId);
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
  it("keeps a late Stop warning through a same-machine replacement until its own retry succeeds", async () => {
    const channel = "Application";
    useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requiredTailId();
    const stop = deferred<never>();
    const retry = deferred<unknown>();
    const bridge = requireBridge();
    let attempts = 0;
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId && args.channel === channel) {
        return ++attempts === 1 ? stop.promise : retry.promise;
      }
      return bridge(name, args);
    });
    const stopping = stopLiveTail();
    await waitFor(() => expect(attempts).toBe(1));
    await startLiveTail();
    const replacement = requiredTailId();
    expect(replacement).not.toBe(requestId);
    requiredListener("evtx-tail-batch")({ payload: {
      requestId: replacement, channel, sequence: 0, mode: "subscription",
      records: [tailRecord(11)], coverageGaps: [],
    } });
    const warning = stopGap("Command 'evtx_stop_tail' failed.");
    stop.reject(new Error("tail registry is unavailable"));
    await stopping;
    expect(useEvtxStore.getState()).toMatchObject({
      tailRequestId: replacement, tailMode: "subscription", tailChannels: new Set([channel]),
      records: [{ eventRecordId: 11 }],
    });
    expect.soft(useEvtxStore.getState().tailCoverageGaps).toEqual([warning]);
    await stopLiveTail();
    expect.soft(useEvtxStore.getState().tailCoverageGaps).toEqual([warning]);
    await startLiveTail();
    const current = requiredTailId();
    expect(attempts).toBe(2);
    expect.soft(useEvtxStore.getState().tailCoverageGaps).toEqual([warning]);
    retry.resolve({ requestId, channel, mode: "subscription", active: false, nextSequence: 0, coverageGaps: [] });
    await waitFor(() => expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]));
    expect(requiredTailId()).toBe(current);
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
        const requestId = requireRequestId(args.requestId);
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
        const requestId = requireRequestId(args.requestId);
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
        queryRequestId = requireRequestId(args.requestId);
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

  it("fills a late first receipt without restoring the active polling notice", async () => {
    const channel = "Application";
    useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    const fallback: EvtxCoverageGap = {
      source: channel,
      kind: "tailPollingFallback",
      reason: "EvtSubscribe unavailable; polling fallback is active (EvtSubscribe: Windows error 0x80070032)",
    };
    const bridge = requiredInvoke();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      const reply = await bridge(name, args);
      return { ...reply, mode: "polling", coverageGaps: name === "evtx_start_tail" ? [fallback] : [] };
    });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    await useEvtxStore.getState().stopLiveTail();
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([missingReceipt(requestId, 0)]);

    requiredListener("evtx-tail-batch")({ payload: {
      requestId, channel, mode: "polling", sequence: 0, records: [], coverageGaps: [fallback],
    } });
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
  });

  it("removes the active polling notice after a successful Stop retry", async () => {
    const channel = "Application";
    useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    const fallback: EvtxCoverageGap = {
      source: channel,
      kind: "tailPollingFallback",
      reason: "EvtSubscribe unavailable; polling fallback is active (EvtSubscribe: Windows error 0x80070032)",
    };
    const denial: EvtxCoverageGap = {
      source: "Security",
      kind: "accessDenied",
      reason: "the Event Log service refused the channel query (Windows error 5: Access is denied)",
    };
    const loss: EvtxCoverageGap = {
      source: channel,
      kind: "tailDelivery",
      tailSequence: 0,
      reason: "live tail batch 0 was not delivered (test emit failure)",
    };
    let attempts = 0;
    const bridge = requiredInvoke();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      const watch = { requestId: args.requestId, channel, mode: "polling" };
      if (name === "evtx_start_tail") {
        return { ...watch, active: true, nextSequence: 0, coverageGaps: [fallback] };
      }
      if (name !== "evtx_stop_tail") return bridge(name, args);
      if (++attempts === 1) throw new Error("Stop failed before native dispatch");
      // The first poll failed to emit, so Stop returns its pending diagnostics.
      return { ...watch, active: false, nextSequence: 1, coverageGaps: [denial, fallback, loss] };
    });

    const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requiredTailId();
    await stopLiveTail();
    expect(useEvtxStore.getState().tailRequestId).toBe(requestId);
    const banner = render(<EvtxCoverageBanner />);
    expect(banner.getByText(`${channel}: ${fallback.reason}`)).toBeInTheDocument();

    await act(async () => { await stopLiveTail(); });
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
    expect(banner.getByText(`Security: ${denial.reason}`)).toBeInTheDocument();
    expect(banner.getByText(`${channel}: ${loss.reason}`)).toBeInTheDocument();
    expect(banner.queryByText(`${channel}: ${fallback.reason}`)).not.toBeInTheDocument();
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
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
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

  it.each(["Stop", "Clear"])("retains the watch after an empty %s rejection until retry", async (action) => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const { startLiveTail, stopLiveTail, clearChannel } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const bridge = requireBridge();
    let fail = true;
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        if (fail) throw new Error();
        return { ...args, active: false, mode: "subscription", nextSequence: 0, coverageGaps: [] };
      }
      return bridge(name, args);
    });
    if (action === "Stop") await stopLiveTail();
    else await clearChannel("Application", true);
    const failed = useEvtxStore.getState();
    fail = false;
    await stopLiveTail();
    expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
    expect(failed.tailRequestId).toBe(requestId);
    expect(failed.tailCoverageGaps).toEqual([stopGap("Command 'evtx_stop_tail' failed.")]);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
  });
  it.each([
    ["LAB-A", "lab-a"],
    ["LAB-A.example.", "lab-a.example"],
    ["LAB-A.example", "lab-a.example."],
  ])("blocks Clear while a stale restored watch on %s is stopping under %s", async (original, alias) => {
    const channel = "Application";
    const { reset, startLiveTail, clearChannel } = useEvtxStore.getState();
    const select = (remoteMachine: string) => {
      reset();
      useEvtxStore.setState({ sourceMode: "live", remoteMachine, loadedChannels: new Set([channel]) });
    };
    select(original);
    await startLiveTail();
    const restored = deferred<void>();
    const cleanup = deferred<void>();
    const bridge = invoke.getMockImplementation();
    if (!bridge) throw new Error("Missing test bridge");
    let restoredId: string | undefined;
    let clears = 0;
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel" && ++clears === 1) {
        return { channel, result: { status: "denied", detail: "Clear denied" } };
      }
      if (name === "evtx_start_tail" && restoredId === undefined) {
        restoredId = requireRequestId(args.requestId);
        await restored.promise;
      }
      if (name === "evtx_stop_tail" && args.requestId === restoredId) await cleanup.promise;
      return bridge(name, args);
    });

    const first = clearChannel(channel, true);
    await waitFor(() => expect(restoredId).toBeDefined());
    select("LAB-B");
    expect((await startLiveTail())[0]?.active).toBe(true);
    select(alias);
    restored.resolve(undefined);
    expect((await first).status).toBe("denied");
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { channel, requestId: restoredId });

    const blocked = await clearChannel(channel, true);
    const clearsBeforeStop = clears;
    await act(async () => { cleanup.resolve(undefined); });
    expect(blocked.status).toBe("unavailable");
    expect(clearsBeforeStop).toBe(1);
    expect((await clearChannel(channel, true)).status).toBe("cleared");
  });

  it("keeps Clear blocked until a retired watch on the same machine stops", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const { startLiveTail, enumerateChannels, clearChannel } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const stop = deferred<unknown>();
    const bridge = requireBridge();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) return stop.promise;
      if (name === "evtx_enumerate_channels") return [{ name: "Application", eventCount: 0, sourceType: "live" }];
      if (name === "evtx_query_channels") {
        listeners.get("evtx-record-stream-complete")?.({
          payload: { channel: "Application", requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
        });
        return { records: [], channels: [] };
      }
      return bridge(name, args);
    });
    await enumerateChannels();
    expect(useEvtxStore.getState().sourceMode).toBe("live");
    const clear = await clearChannel("Application", true);
    expect(clear.status).toBe("unavailable");
    expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
    await act(async () => {
      stop.resolve({ requestId, channel: "Application", active: false, mode: "subscription", nextSequence: 0, coverageGaps: [] });
    });
    expect((await clearChannel("Application", true)).status).toBe("cleared");
    expect(invoke.mock.calls.filter(([name]) => name === "evtx_clear_channel")).toHaveLength(1);
  });
  it("rejects a remote prefix exposed after trimming another prefix", async () => {
    await useEvtxStore.getState().enumerateRemoteChannels("// \\\\LAB-A");
    expect(useEvtxStore.getState().loadError).toBe("Enter a valid remote computer name.");
    expect(invoke.mock.calls.some(([name]) => name === "evtx_enumerate_remote_channels")).toBe(false);
  });

  it.each(["Refresh", "Load"])("keeps the failed Stop warning through %s until its own retry succeeds", async (action) => {
    const channel = "Application";
    useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    const { startLiveTail, stopLiveTail, refreshLoadedChannels, queryChannels } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requiredTailId();
    const retry = deferred<unknown>();
    const bridge = requireBridge();
    let attempts = 0;
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        if (++attempts === 1) return Promise.reject("unavailable");
        return retry.promise;
      }
      if (name === "evtx_query_channels") {
        requiredListener("evtx-record-stream-complete")({
          payload: { channel, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
        });
        return { records: [], channels: [{ name: channel, eventCount: 0, sourceType: "live" }] };
      }
      return bridge(name, args);
    });
    await stopLiveTail();
    const warning = stopGap("unavailable");
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(warning);
    if (action === "Refresh") await refreshLoadedChannels();
    else await queryChannels([channel]);
    expect(attempts).toBe(2);
    expect.soft(useEvtxStore.getState().tailCoverageGaps).toContainEqual(warning);
    retry.resolve({ requestId, channel, mode: "subscription", active: false, nextSequence: 0, coverageGaps: [] });
    await waitFor(() => expect(useEvtxStore.getState().tailCoverageGaps).not.toContainEqual(warning));
  });

  it.each([
    ["Start", "HOST-A", undefined], ["Load", "HOST-A", undefined],
    ["Start", "HOST-A", "ForwardedEvents"], ["Load", "HOST-A", "ForwardedEvents"],
    ["Start", null, undefined], ["Load", null, undefined],
  ] as const)("keeps only the same-machine unloaded sibling refusal on %s at %s with unreadChannel %s", async (action, remoteMachine, unreadChannel) => {
    const channel = "Application";
    useEvtxStore.setState({ remoteMachine, loadedChannels: new Set([channel]) });
    const { startLiveTail, stopLiveTail, queryChannels } = useEvtxStore.getState();
    await startLiveTail();
    const refusal: EvtxCoverageGap = {
      source: remoteMachine ? "HOST-A/ForwardedEvents" : "Security", kind: "accessDenied",
      ...(unreadChannel ? { unreadChannel } : {}),
      reason: "Polling read was refused",
    };
    const foreign = { ...refusal, source: "HOST-B/ForwardedEvents", remoteMachine: "HOST-B" };
    requiredListener("evtx-tail-batch")({ payload: {
      requestId: requiredTailId(), channel, sequence: 0, mode: "polling", records: [], coverageGaps: [refusal],
    } });
    await stopLiveTail();
    const qualified = remoteMachine ? { ...refusal, remoteMachine } : refusal;
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(qualified);
    // An unrelated source already in the buffer must not be carried forward.
    useEvtxStore.setState({ tailCoverageGaps: [qualified, foreign] });
    if (action === "Start") await startLiveTail();
    else {
      const bridge = requireBridge();
      invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
        if (name !== (remoteMachine ? "evtx_query_remote_channels" : "evtx_query_channels")) return bridge(name, args);
        requiredListener("evtx-record-stream-complete")({
          payload: { channel: "System", requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
        });
        return { records: [], channels: [{ name: "System", eventCount: 0, sourceType: remoteMachine ? { remote: { machine: remoteMachine } } : "live" }] };
      });
      await queryChannels(["System"]);
    }
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([qualified]);
  });

  it("keeps a selected sibling refusal through explicit Load replay until retry", async () => {
    const refusal: EvtxCoverageGap = { source: "Security", kind: "accessDenied", reason: "Polling read was refused" };
    const selected = ["Application", "Setup"];
    useEvtxStore.setState({
      loadedChannels: new Set(["Application"]), selectedChannels: new Set(selected),
      tailCoverageGaps: [refusal], timeWindow: "24h",
    });
    const release = deferred<void>();
    const queried: string[] = [];
    const bridge = requireBridge();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name !== "evtx_query_channels") return bridge(name, args);
      const [channel] = args.channels as string[];
      queried.push(channel);
      if (queried.length === 1) await release.promise;
      requiredListener("evtx-record-stream-complete")({
        payload: { channel, requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
      });
      return { records: [], channels: [{ name: channel, eventCount: 0, sourceType: "live" }] };
    });
    const state = useEvtxStore.getState();
    const load = state.loadSelectedChannels();
    await waitFor(() => expect(queried).toEqual(["Setup"]));
    state.setBeforeLoadCriteria({
      levels: [...state.filterLevels], eventIds: "", timeWindow: "7d",
      selectedChannels: [...selected, "Security"],
    });
    release.resolve(undefined);
    await load;
    await waitFor(() => {
      expect(queried.slice(1).sort()).toEqual(selected);
      expect(useEvtxStore.getState().isLoading).toBe(false);
    });
    const replayed = useEvtxStore.getState();
    expect.soft(replayed.coverageDetails).toEqual([refusal]);
    expect.soft(replayed.coverageGaps).toEqual([`Security: ${refusal.reason}`]);
    await replayed.loadSelectedChannels();
    expect(queried.slice(3)).toEqual(["Security"]);
    expect(useEvtxStore.getState()).toMatchObject({ coverageDetails: [], coverageGaps: [], tailCoverageGaps: [] });
  });

  it("restores a same-machine Stop warning after re-enumeration", async () => {
    useEvtxStore.setState({ remoteMachine: "LAB-A", loadedChannels: new Set(["Application"]) });
    const { startLiveTail, enumerateRemoteChannels } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const stop = deferred<unknown>();
    const enumeration = deferred<unknown>();
    const bridge = requireBridge();
    let attempts = 0;
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        if (++attempts === 1) return stop.promise;
        return { ...args, active: false, mode: "subscription", nextSequence: 0, coverageGaps: [] };
      }
      if (name === "evtx_enumerate_remote_channels") return enumeration.promise;
      return bridge(name, args);
    });
    const loading = enumerateRemoteChannels("// lab-a ");
    await waitFor(() => expect(attempts).toBe(1));
    stop.reject("same machine");
    await new Promise((resolve) => setTimeout(resolve, 0));
    enumeration.resolve([{ name: "Custom", eventCount: 0, sourceType: { remote: { machine: "lab-a" } } }]);
    await loading;
    expect(useEvtxStore.getState().sourceMode).toBe("live");
    expect(useEvtxStore.getState().remoteMachine).toBe("lab-a");
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([
      { ...stopGap("same machine"), source: "LAB-A/Application", remoteMachine: "LAB-A" },
    ]);
  });
  it.each([5, 2 ** 32])("identifies a missing range of %s batches without allocating a row per batch", async (count) => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    invoke.mockResolvedValueOnce({
      requestId, channel: "Application", active: false, mode: "subscription", nextSequence: count, coverageGaps: [],
    });
    await stopLiveTail();
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([
      missingReceipt(requireRequestId(requestId), 0, count - 1),
    ]);
  });
  it.each(["empty", "active", "wrong request", "wrong channel"])(
    "requires a matching inactive Stop before Clear (%s)",
    async (reply) => {
      useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
      const { startLiveTail, clearChannel, stopLiveTail } = useEvtxStore.getState();
      await startLiveTail();
      const requestId = requireRequestId(useEvtxStore.getState().tailRequestId);
      const stop = deferred<unknown>();
      const bridge = requireBridge();
      let attempts = 0;
      invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
        if (name === "evtx_stop_tail" && ++attempts === 1) return stop.promise;
        return bridge(name, args);
      });
      const clearing = clearChannel("Application", true);
      await waitFor(() => expect(attempts).toBe(1));
      stop.resolve(reply === "empty" ? undefined : {
        requestId: reply === "wrong request" ? `${requestId}-old` : requestId,
        channel: reply === "wrong channel" ? "System" : "Application",
        active: reply === "active", mode: "subscription", nextSequence: 0, coverageGaps: [],
      });
      const result = await clearing;
      const failed = useEvtxStore.getState();
      await stopLiveTail();
      expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
      expect(result.status).toBe("unavailable");
      expect(failed.tailRequestId).toBe(requestId);
      expect(failed.tailChannels).toEqual(new Set(["Application"]));
      expect(attempts).toBe(2);
      expect(useEvtxStore.getState().tailRequestId).toBeNull();
    },
  );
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
  it("keeps a late Stop failure out of another machine's live view", async () => {
    useEvtxStore.setState({ remoteMachine: "LAB-A", loadedChannels: new Set(["Application"]) });
    const { startLiveTail, stopLiveTail, enumerateRemoteChannels } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const stop = deferred<never>();
    const bridge = requireBridge();
    let attempts = 0;
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        if (++attempts === 1) return stop.promise;
        return { requestId, channel: "Application", mode: "subscription", active: false, nextSequence: 0, coverageGaps: [] };
      }
      if (name === "evtx_enumerate_remote_channels") {
        return [{ name: "System", eventCount: 0, sourceType: { remote: { machine: args.machine } } }];
      }
      if (name === "evtx_query_remote_channels") {
        listeners.get("evtx-record-stream-complete")?.({
          payload: { channel: "System", requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
        });
        return { records: [], channels: [{ name: "System", eventCount: 0, sourceType: { remote: { machine: args.machine } } }] };
      }
      return bridge(name, args);
    });
    const stopping = stopLiveTail();
    await waitFor(() => expect(attempts).toBe(1));
    await enumerateRemoteChannels("LAB-B");
    expect(useEvtxStore.getState()).toMatchObject({ sourceMode: "live", remoteMachine: "LAB-B" });
    stop.reject(new Error("late LAB-A Stop failure"));
    await stopping;
    const gaps = useEvtxStore.getState().tailCoverageGaps;
    await useEvtxStore.getState().enumerateChannels();
    await waitFor(() => expect(attempts).toBe(2));
    expect(gaps).toEqual([]);
  });
  it("keeps a late Clear Stop failure out of the replacement EVTX", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const { startLiveTail, clearChannel, parseFiles } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const stop = deferred<never>();
    const bridge = requireBridge();
    const path = "/fixtures/System.evtx";
    const system = { ...tailRecord(22), channel: "System", sourceLabel: path };

    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.requestId === requestId) {
        return stop.promise;
      }
      if (name === "evtx_parse_files") {
        return {
          records: [system],
          channels: [{ name: "System", eventCount: 1, sourceType: { file: { path } } }],
          totalRecords: 1,
          parseErrors: 0,
          errorMessages: [],
        };
      }
      return bridge(name, args);
    });

    const clearing = clearChannel("Application", true);
    await waitFor(() => expect(invoke).toHaveBeenCalledWith(
      "evtx_stop_tail", { requestId, channel: "Application" },
    ));
    await parseFiles([path]);
    stop.reject(new Error("late Application Stop failure"));
    await expect(clearing).resolves.toMatchObject({ status: "unavailable" });

    const state = useEvtxStore.getState();
    expect(state.sourceMode).toBe("files");
    expect(state.records).toEqual([system]);
    expect(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
    expect(state.tailCoverageGaps).toEqual([]);
  });
  it("stops a tail whose pending startup is superseded by a newer start", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const startResolvers = new Map<string, (status: unknown) => void>();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_start_tail") {
        return new Promise((resolve) => {
          startResolvers.set(requireRequestId(args.requestId), resolve);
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
      let systemRegistered = false;
      let successfulSystemStops = 0;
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
            if (channel === "Application") return applicationReply.promise;
            const status = await systemReply.promise;
            systemRegistered = true;
            return status;
          }
          return tailStatus(requestId, channel, true);
        }
        if (name === "evtx_stop_tail") {
          if (requestId === oldRequestId && channel === "Application") {
            throw new Error("No watcher was registered for the refusal");
          }
          if (requestId === oldRequestId && channel === "System") {
            if (!systemRegistered) throw new Error("System watch is not registered");
            systemRegistered = false;
            successfulSystemStops++;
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
      expect(successfulSystemStops).toBe(1);
    }
  );

  it.each(["partial Stop", "Clear", "Clear before sibling delivery"])(
    "preserves the correct watch after %s during collective Start",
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
        expect(useEvtxStore.getState().tailChannels).toEqual(new Set(["System"]));
      } else {
        expect(await useEvtxStore.getState().clearChannel("Application", true)).toEqual({
          status: "unavailable", detail: "Wait for Live Tail to finish starting before clearing a channel.",
        });
        expect(invoke.mock.calls.some(([name]) => name === "evtx_stop_tail" || name === "evtx_clear_channel")).toBe(false);
      }
      setupReply.resolve({
        requestId, channel: "Setup", mode: "unsupported", active: false, nextSequence: 0,
        coverageGaps: [{ source: "Setup", kind: "accessDenied", unreadChannel: "Setup", reason: "Access denied" }],
      });
      await starting;
      if (operation !== "partial Stop") {
        expect(await useEvtxStore.getState().clearChannel("Application", true)).toEqual({ status: "cleared" });
      }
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

  it("keeps a replacement watch reachable after a failed collective Stop", async () => {
    await useEvtxStore.getState().startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const bridge = invoke.getMockImplementation();
    if (!requestId || !bridge) throw new Error("Expected an active tail bridge");
    const systemStop = deferred<unknown>();
    invoke.mockClear();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") {
        return { channel: args.channel, result: { status: "unavailable", detail: "Access denied" } };
      }
      return bridge(name, args);
    });

    await expect(useEvtxStore.getState().clearChannel("Application", true)).resolves.toEqual({
      status: "unavailable", detail: "Access denied",
    });
    const replacement = invoke.mock.calls.find(([name]) => name === "evtx_start_tail")?.[1].requestId;
    if (typeof replacement !== "string" || replacement === requestId) throw new Error("Missing replacement watch");
    let failReplacement = true;
    invoke.mockClear();
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name === "evtx_stop_tail" && args.channel === "System") return systemStop.promise;
      if (name === "evtx_stop_tail" && args.requestId === replacement && failReplacement) {
        failReplacement = false;
        throw new Error("Application Stop unavailable");
      }
      return bridge(name, args);
    });
    const stopping = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel: "System" }));
    await expect(useEvtxStore.getState().clearChannel("Application", true)).resolves.toEqual({
      status: "unavailable", detail: "Wait for Live Tail to finish stopping before clearing a channel.",
    });
    expect(invoke.mock.calls.some(([name]) => name === "evtx_clear_channel" || name === "evtx_start_tail")).toBe(false);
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

  it.each(["quiet", "delivered", "started", "late"])("releases registered siblings when Stop interrupts collective Start (%s)", async (sibling) => {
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

      const mode = channel === "System" && sibling === "delivered" ? "polling" : "subscription";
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
          nextSequence: channel === "Application" ? 1 : sibling === "late" ? 2 : sibling === "delivered" ? 1 : 0,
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
    if (sibling === "delivered" || sibling === "late") {
      emit({ payload: {
        requestId, channel: "System", sequence: sibling === "late" ? 1 : 0,
        mode: sibling === "delivered" ? "polling" : "subscription",
        records: [{ ...tailRecord(12), channel: "System" }],
        coverageGaps: sibling === "delivered" ? [{
          source: "System", kind: "tailPollingFallback", reason: "using polling after subscription was unsupported",
        }] : [],
      } });
      expect(useEvtxStore.getState().tailChannels.has("System")).toBe(true);
      if (sibling === "delivered") {
        expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(
          expect.objectContaining({ source: "System", kind: "tailPollingFallback" }),
        );
      }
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
    const expectedRows = sibling === "delivered" || sibling === "late"
      ? [["Application", 11], ["System", 12]] : [["Application", 11]];
    expect(state.records.map(({ channel, eventRecordId }) => [channel, eventRecordId]).sort()).toEqual(expectedRows);
    expect.soft(state.tailRequestId).toBeNull();
    expect.soft(state.tailChannels.size).toBe(0);
    expect(state.tailCoverageGaps.filter((gap) => gap.source === "System" && gap.kind === "tailDiagnosticsCoalesced"))
      .toEqual([tailOmission("System", 9)]);
    expect(state.tailCoverageGaps).not.toContainEqual(
      expect.objectContaining({ source: "System", kind: "tailPollingFallback" }),
    );
    if (sibling === "late") {
      const gaps = () => {
        const current = useEvtxStore.getState();
        return [...current.coverageDetails, ...current.tailCoverageGaps].filter((gap) => gap.source === "System");
      };
      expect.soft(gaps().filter((gap) => gap.kind === "tailReceiptMissing")).toEqual([
        expect.objectContaining({ tailSequence: 0, tailWatchGeneration: watchGeneration(requestId) }),
      ]);
      const late = { payload: {
        requestId, channel: "System", sequence: 0, mode: "subscription",
        records: [], coverageGaps: [tailOmission("System", 4)],
      } };
      for (const batch of [late, late]) {
        emit(batch);
        expect.soft(gaps().filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([tailOmission("System", 13)]);
        expect.soft(gaps().filter((gap) => gap.kind === "tailReceiptMissing")).toEqual([]);
      }
    }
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

  it("avoids rescanning ordered tail batches and still splits and fills late gaps", async () => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = useEvtxStore.getState().tailRequestId;
    const batch = listeners.get("evtx-tail-batch");
    if (!requestId || !batch) throw new Error("Missing active tail or batch listener");
    const watch = { requestId, channel: "Application", mode: "subscription", coverageGaps: [] };
    const deliver = (sequence: number) => batch({
      payload: { ...watch, sequence, records: [] },
    });
    deliver(0);
    deliver(1);
    // Only the received sequence set contains both numeric sentinels.
    const iteration = vi.spyOn(Set.prototype, Symbol.iterator);
    let scans: number;
    try {
      for (let sequence = 2; sequence < 32; sequence++) deliver(sequence);
      scans = iteration.mock.contexts.filter((set) => set instanceof Set && set.has(0) && set.has(1)).length;
    } finally {
      iteration.mockRestore();
    }
    deliver(35);
    deliver(33);
    const split = useEvtxStore.getState().tailCoverageGaps;
    deliver(34);
    deliver(32);
    invoke.mockResolvedValueOnce({ ...watch, active: false, nextSequence: 36 });
    await stopLiveTail();
    expect(split).toEqual([
      missingReceipt(requestId, 32),
      missingReceipt(requestId, 34),
    ]);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
    expect(scans).toBe(0);
  });

  it.each(["Clear", "Stop", "pending sibling"])("rejects a terminal sequence behind received batches during %s", async (path) => {
    const channel = "Application";
    if (path !== "pending sibling") useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    const { startLiveTail, stopLiveTail, clearChannel } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requiredTailId();
    const watch = { requestId, channel, mode: "subscription" };
    const emit = requiredListener("evtx-tail-batch");
    const deliver = (sequence: number, count: number) => emit({ payload: {
      ...watch, sequence, records: [tailRecord(21 + sequence)], coverageGaps: [tailOmission(channel, count)],
    } });
    const sibling = deferred<unknown>();
    const bridge = requiredInvoke();
    let attempts = 0;
    invoke.mockImplementation((name: string, args: Record<string, unknown>) => {
      if (name !== "evtx_stop_tail" || args.requestId !== requestId) return bridge(name, args);
      if (args.channel === "System") return sibling.promise;
      return { ...watch, active: false, nextSequence: ++attempts === 1 ? 0 : 3, coverageGaps: [] };
    });
    if (path === "pending sibling") {
      let stopping = Promise.resolve();
      await act(async () => { stopping = stopLiveTail(); });
      expect(attempts).toBe(1);
      deliver(2, 9);
      sibling.resolve({ requestId, channel: "System", mode: "polling", active: false, nextSequence: 0, coverageGaps: [] });
      await stopping;
    } else {
      deliver(2, 9);
      if (path === "Clear") {
        expect.soft((await clearChannel(channel, true)).status).toBe("unavailable");
        expect.soft(invoke).not.toHaveBeenCalledWith("evtx_clear_channel", expect.anything());
      } else await stopLiveTail();
    }
    const failed = useEvtxStore.getState();
    await stopLiveTail();
    expect(failed.tailChannels).toEqual(new Set([channel]));
    expect(failed.tailRequestId).toBe(requestId);
    expect(failed.tailCoverageGaps).toContainEqual(missingReceipt(requestId, 0, 1));
    expect(failed.tailCoverageGaps).toContainEqual(expect.objectContaining({ source: channel, kind: "tailStop" }));
    expect(attempts).toBe(2);
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
    deliver(1, 4);
    deliver(1, 4);
    const { records, tailCoverageGaps } = useEvtxStore.getState();
    expect(records.map((row) => row.eventRecordId)).toEqual([23]);
    expect(tailCoverageGaps.filter((gap) => gap.kind === "tailReceiptMissing")).toEqual([missingReceipt(requestId, 0)]);
    expect(tailCoverageGaps.filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([tailOmission(channel, 13)]);
    expect(tailCoverageGaps.some((gap) => gap.kind === "tailStop")).toBe(false);
  });

  it.each([false, true])("reconciles an initial batch gap once during Stop (late delivery %s)", async (late) => {
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]) });
    const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requireRequestId(useEvtxStore.getState().tailRequestId);
    const watch = { requestId, channel: "Application", mode: "subscription", coverageGaps: [] };
    const deliver = (sequence: number) => requireListener("evtx-tail-batch")({
      payload: { ...watch, sequence, records: [tailRecord(21 + sequence)] },
    });
    deliver(2);
    const live = useEvtxStore.getState().tailCoverageGaps;
    if (late) {
      deliver(1);
      deliver(0);
    }
    invoke.mockResolvedValueOnce({ ...watch, active: false, nextSequence: 3 });
    await stopLiveTail();
    const initial = [missingReceipt(requestId, 0, 1)];
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual(late ? [] : initial);
    expect(live).toEqual(initial);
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

  it.each(["late earlier denial", "late earlier read", "same-batch denial", "wrong-channel row"])(
    "orders Live Tail unread evidence by channel and sequence for a %s",
    async (scenario) => {
      const channel = "Application";
      const history: EvtxCoverageGap = { source: channel, kind: "accessDenied", reason: "Access denied" };
      const denied = { ...history, unreadChannel: channel };
      useEvtxStore.setState({ loadedChannels: new Set([channel]) });
      await useEvtxStore.getState().startLiveTail();
      const watch = { requestId: requiredTailId(), channel, mode: "subscription" };
      const emit = requiredListener("evtx-tail-batch");
      const deliver = (sequence: number, records: EvtxRecord[], coverageGaps: EvtxCoverageGap[] = []) =>
        emit({ payload: { ...watch, sequence, records, coverageGaps } });

      if (scenario === "late earlier denial") {
        deliver(1, [tailRecord(11)]);
        deliver(0, [], [denied]);
      } else if (scenario === "late earlier read") {
        deliver(1, [], [denied]);
        deliver(0, [tailRecord(11)]);
      } else if (scenario === "same-batch denial") {
        deliver(0, [tailRecord(11)], [denied]);
      } else {
        deliver(0, [], [denied]);
        deliver(1, [{ ...tailRecord(11), channel: "System" }]);
      }
      expect(useEvtxStore.getState().tailCoverageGaps).toEqual([
        scenario === "late earlier denial" ? history : denied,
      ]);
      deliver(scenario === "same-batch denial" ? 1 : 2, [tailRecord(12)]);
      expect(useEvtxStore.getState().tailCoverageGaps).toEqual([history]);
    },
  );

  it("clears only the recovered unread marker after a denied Live Tail retry delivers records", async () => {
    const channel = "Application";
    const history: EvtxCoverageGap = { source: channel, kind: "accessDenied", reason: "Access denied" };
    const denied = { ...history, unreadChannel: channel };
    const sibling = { ...denied, source: "System", unreadChannel: "System" };
    const remote = { ...denied, source: "LAB-B/Application", remoteMachine: "LAB-B" };
    useEvtxStore.setState({ loadedChannels: new Set([channel, "System"]), coverageDetails: [remote] });
    for (const gap of [denied, sibling]) {
      invoke.mockImplementationOnce(async (_name: string, args: Record<string, unknown>) => ({
        requestId: args.requestId, channel: args.channel, mode: "unsupported", active: false, nextSequence: 0,
        coverageGaps: [gap],
      }));
    }

    const { startLiveTail } = useEvtxStore.getState();
    expect((await startLiveTail())[0].active).toBe(false);
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(denied);
    const retry = startLiveTail();
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(denied);
    expect((await retry)[0].active).toBe(true);
    requiredListener("evtx-tail-batch")({ payload: {
      requestId: requiredTailId(), channel, sequence: 0, mode: "subscription",
      records: [tailRecord(11)], coverageGaps: [],
    } });

    const state = useEvtxStore.getState();
    expect(state.records.map((record) => record.eventRecordId)).toEqual([11]);
    expect(state.coverageDetails).toContainEqual(remote);
    expect(state.tailCoverageGaps).toContainEqual(sibling);
    expect(state.tailCoverageGaps).toContainEqual(history);
    expect(state.tailCoverageGaps).not.toContainEqual(denied);
  });

  it("removes only the recovered remote Live Tail note for the same channel on two hosts", async () => {
    const channel = "Application";
    const history: EvtxCoverageGap = { source: "LAB-A/Application", kind: "accessDenied", reason: "Access denied" };
    const other = { ...history, source: "LAB-B/Application", remoteMachine: "LAB-B", unreadChannel: channel };
    useEvtxStore.setState({ remoteMachine: "LAB-A", loadedChannels: new Set([channel]) });
    await useEvtxStore.getState().startLiveTail();
    const watch = { requestId: requiredTailId(), channel, mode: "subscription" };
    const emit = requiredListener("evtx-tail-batch");
    emit({ payload: { ...watch, sequence: 0, records: [], coverageGaps: [{ ...history, unreadChannel: channel }] } });
    // A different host's retained refusal cannot come from LAB-A's native batch.
    useEvtxStore.setState((state) => ({ tailCoverageGaps: [...state.tailCoverageGaps, other] }));
    const rail = render(<EvtxCoverageBanner variant="rail" visible />);
    const note = (host: string) => `Application channel on ${host} not read. Findings may be incomplete.`;
    expect(rail.getByText(note("LAB-A"))).toBeVisible();
    expect(rail.getByText(note("LAB-B"))).toBeVisible();

    act(() => emit({ payload: { ...watch, sequence: 1, records: [tailRecord(11)], coverageGaps: [] } }));
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([{ ...history, remoteMachine: "LAB-A" }, other]);
    expect(rail.queryByText(note("LAB-A"))).toBeNull();
    expect(rail.getByText(note("LAB-B"))).toBeVisible();
    expect(rail.queryByRole("button", { name: /Elevate/ })).toBeNull();
  });

  it("keeps a recovered polling refusal visible under both coverage limits", async () => {
    const { mergeDiagnosisCoverageGaps, formatCoverageGap } = await import("./evtx-coverage");
    const channel = "Application";
    useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const refusal: EvtxCoverageGap = {
      source: channel, kind: "accessDenied", unreadChannel: channel, reason: "Polling read was refused",
    };
    const total = tailOmission(channel, 2);
    const providers = Array.from({ length: 254 }, (_, i) => ({
      source: channel, kind: "provider", eventRecordId: i + 1, reason: "No provider message",
    }));
    requiredListener("evtx-tail-batch")({ payload: {
      requestId, channel, sequence: 1, mode: "polling", records: [], coverageGaps: [...providers, refusal, total],
    } });
    const state = useEvtxStore.getState();
    expect(state.tailCoverageGaps).toHaveLength(257);
    const diagnosis = mergeDiagnosisCoverageGaps(state.coverageDetails, [], state.coverageGaps, state.tailCoverageGaps);
    expect(diagnosis).toHaveLength(256);
    expect(diagnosis).toContainEqual(total);
    expect(diagnosis).toContainEqual(missingReceipt(requestId, 0));
    expect.soft(diagnosis).toContainEqual(refusal);
    const banner = render(<EvtxCoverageBanner />);
    expect.soft(banner.queryByText(formatCoverageGap(refusal))).toBeInTheDocument();
    expect(banner.getByText(formatCoverageGap(total))).toBeInTheDocument();
    expect(banner.getByText("<coverage gaps: 156 omitted by display limit>")).toBeInTheDocument();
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

  it("keeps archived tail loss when an incremental query merges rows after denied Clear", async () => {
    const channel = "Application";
    const stale: EvtxCoverageGap = { source: channel, kind: "provider", reason: "No provider message" };
    const total = tailOmission(channel, 9);
    useEvtxStore.setState({
      loadedChannels: new Set([channel]), records: [tailRecord(10)], coverageDetails: [stale],
    });
    const { startLiveTail, clearChannel, stopLiveTail, queryChannels } = useEvtxStore.getState();
    await startLiveTail();
    const requestId = requiredTailId();
    invoke.mockResolvedValueOnce({
      requestId, channel, mode: "subscription", active: false, nextSequence: 1, coverageGaps: [total],
    }).mockResolvedValueOnce({ channel, result: { status: "denied", detail: "Clear denied" } });
    expect((await clearChannel(channel, true)).status).toBe("denied");
    await stopLiveTail();
    const archived = useEvtxStore.getState().coverageDetails.filter(
      (gap) => gap.tailWatchGeneration === watchGeneration(requestId),
    );
    expect(archived).toContainEqual(missingReceipt(requestId, 0));
    expect(archived).toContainEqual(expect.objectContaining({ kind: "tailDelivery" }));

    invoke.mockImplementationOnce(async (_name, args) => {
      requiredListener("evtx-record-stream-complete")({
        payload: { channel, requestId: args.requestId, sequenceCount: 0, totalRecords: 1 },
      });
      return { records: [tailRecord(11)], channels: [], coverageGaps: [] };
    });
    await queryChannels([channel]);
    const state = useEvtxStore.getState();
    expect(state.records.map((record) => record.eventRecordId)).toEqual([10, 11]);
    expect(state.coverageDetails).not.toContainEqual(stale);
    expect.soft(state.coverageDetails).toEqual(expect.arrayContaining(archived));
    expect.soft(state.tailCoverageGaps).toContainEqual(total);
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
      return {
        records: [],
        channels: [{ name: queried, eventCount: 0, sourceType: "live" }],
        totalRecords: 0,
        coverageGaps: queried === channel ? [denied] : [],
      };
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

  it("keeps a local receipt missing when a foreign refusal arrives during Stop", async () => {
    const channel = "Application";
    useEvtxStore.setState({ remoteMachine: null, loadedChannels: new Set([channel]) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const reply = deferred<EvtxTailStatus>();
    invoke.mockImplementationOnce(() => reply.promise);
    const stopping = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId, channel }));
    requiredListener("evtx-tail-batch")({ payload: {
      requestId, channel, mode: "subscription", sequence: 0, records: [],
      coverageGaps: [{
        source: "LAB-B/Application", kind: "accessDenied", unreadChannel: channel, reason: "Read refused",
      }],
    } });
    reply.resolve({ requestId, channel, mode: "subscription", active: false, nextSequence: 1, coverageGaps: [] });
    await stopping;
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([missingReceipt(requestId, 0)]);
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
          nextSequence: 0, coverageGaps: [],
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
          coverageGaps: [
            nativeLoss, tailOmission(owner.source, 4), refusal, foreignRefusal,
            { ...refusal, source: "LAB-A/Setup" }, fallback,
          ],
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
    expect(useEvtxStore.getState().records.map((row) => row.eventRecordId)).toEqual([10]);
    expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(tailOmission("Application", 13));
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

  it.each(["same watch", "replacement watch"])(
    "keeps a retired denial historical after a newer read on the %s",
    async (scenario) => {
      const channel = "Application";
      const history: EvtxCoverageGap = { source: channel, kind: "accessDenied", reason: "Access denied" };
      useEvtxStore.setState({ loadedChannels: new Set([channel]) });
      const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
      await startLiveTail();
      const first = { requestId: requiredTailId(), channel, mode: "subscription" };
      const emit = requiredListener("evtx-tail-batch");
      const read = (sequence: number) => emit({ payload: {
        ...first, requestId: requiredTailId(), sequence, records: [tailRecord(11)], coverageGaps: [],
      } });
      const restart = scenario === "replacement watch";
      if (!restart) read(1);
      invoke.mockResolvedValueOnce({ ...first, active: false, nextSequence: restart ? 1 : 2, coverageGaps: [] });
      await stopLiveTail();
      expect(useEvtxStore.getState().tailCoverageGaps).toEqual([missingReceipt(first.requestId, 0)]);
      if (restart) {
        await startLiveTail();
        expect(requiredTailId()).not.toBe(first.requestId);
        read(0);
      }
      emit({ payload: {
        ...first, sequence: 0, records: [], coverageGaps: [{ ...history, unreadChannel: channel }],
      } });
      const state = useEvtxStore.getState();
      expect(state.records.map((record) => record.eventRecordId)).toEqual([11]);
      expect(state.coverageDetails).toEqual([]);
      expect(state.tailCoverageGaps).toEqual([history]);
    },
  );

  // Logical events are the first denial (0), matching read (1), and repeated denial (2).
  const denialOrders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
  it.each([
    ...denialOrders.map((order) => ({ order, scenario: "same watch" })),
    ...denialOrders.map((order) => ({ order, scenario: "retired batch" })),
    { order: [2, 1], scenario: "carried denial" },
    { order: [2, 0, 1], scenario: "deferred Stop" },
  ])("keeps identical denials on both sides of a read for $order with $scenario", async ({ order, scenario }) => {
    const { mergeDiagnosisCoverageGaps } = await import("./evtx-coverage");
    const channel = "Application";
    const remoteMachine = "LAB-A";
    const refusal: EvtxCoverageGap = { source: "LAB-A/Application", kind: "accessDenied", reason: "Access denied" };
    const history = { ...refusal, remoteMachine };
    useEvtxStore.setState({ remoteMachine, loadedChannels: new Set([channel]) });
    const { startLiveTail, stopLiveTail } = useEvtxStore.getState();
    const emit = requiredListener("evtx-tail-batch");
    const denied = { ...refusal, unreadChannel: channel };
    const deliver = (requestId: string, sequence: number, read = false) => emit({ payload: {
      requestId, channel, mode: "subscription", sequence,
      records: read ? [tailRecord(11)] : [], coverageGaps: read ? [] : [denied],
    } });
    await startLiveTail();
    const first = requiredTailId();
    const reply = deferred<EvtxTailStatus>();
    let stopping: Promise<void> | undefined;
    if (scenario !== "same watch") {
      if (scenario === "carried denial") deliver(first, 0);
      if (scenario === "deferred Stop") {
        invoke.mockImplementationOnce(() => reply.promise);
        stopping = stopLiveTail();
        await waitFor(() => expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId: first, channel }));
      } else {
        await stopLiveTail();
      }
      await startLiveTail();
      expect(requiredTailId()).not.toBe(first);
    }
    for (const event of order) {
      if (event === 0 && scenario === "deferred Stop") {
        reply.resolve({ requestId: first, channel, mode: "subscription", active: false, nextSequence: 0, coverageGaps: [denied] });
        await stopping;
      } else if (event === 0) {
        deliver(first, 0);
      } else {
        deliver(requiredTailId(), scenario === "same watch" ? event : event - 1, event === 1);
      }
    }
    expect(useEvtxStore.getState().coverageDetails).toEqual([]);

    const { coverageDetails, coverageGaps, tailCoverageGaps } = useEvtxStore.getState();
    const diagnosis = mergeDiagnosisCoverageGaps(coverageDetails, [], coverageGaps, tailCoverageGaps);
    for (const gaps of [tailCoverageGaps, diagnosis]) {
      expect(gaps).toHaveLength(2);
      expect(gaps).toContainEqual(history);
      expect(gaps).toContainEqual({ ...history, unreadChannel: channel });
    }
  });

  it("keeps a newer read error without reviving an earlier access denial", async () => {
    const channel = "Application";
    const history: EvtxCoverageGap = { source: channel, kind: "accessDenied", reason: "Access denied" };
    const failure: EvtxCoverageGap = { source: channel, kind: "file", reason: "Read failed", unreadChannel: channel };
    useEvtxStore.setState({ loadedChannels: new Set([channel]) });
    await useEvtxStore.getState().startLiveTail();
    const watch = { requestId: requiredTailId(), channel, mode: "subscription" };
    const emit = requiredListener("evtx-tail-batch");
    emit({ payload: { ...watch, sequence: 0, records: [], coverageGaps: [{ ...history, unreadChannel: channel }] } });
    emit({ payload: { ...watch, sequence: 2, records: [], coverageGaps: [failure] } });
    emit({ payload: { ...watch, sequence: 1, records: [tailRecord(11)], coverageGaps: [] } });
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([history, failure]);
  });

  it("keeps a retired local receipt open after a foreign refusal claims the local channel", async () => {
    const channel = "Application";
    useEvtxStore.setState({ remoteMachine: null, loadedChannels: new Set([channel]) });
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    await useEvtxStore.getState().stopLiveTail();
    const missing = missingReceipt(requestId, 0);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([missing]);

    const emit = requiredListener("evtx-tail-batch");
    const batch = { requestId, channel, mode: "subscription", sequence: 0, records: [] };
    emit({ payload: { ...batch, coverageGaps: [{
      source: "LAB-B/Application", kind: "accessDenied", unreadChannel: channel, reason: "Read refused",
    }] } });
    expect.soft(useEvtxStore.getState().tailCoverageGaps).toEqual([missing]);
    emit({ payload: { ...batch, coverageGaps: [{
      source: "LAB-B/Application", kind: "accessDenied", reason: "Read refused",
    }] } });
    expect.soft(useEvtxStore.getState().tailCoverageGaps).toEqual([missing]);
    const local = tailOmission(channel, 4);
    emit({ payload: { ...batch, coverageGaps: [local] } });
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([local]);
  });

  it.each(["late", "mixed", "superseded", "explicit path", "enumerated path"])("preserves a local polling sibling refusal on %s delivery", async (order) => {
    const channel = "Application";
    const path = "Microsoft-Windows-GroupPolicy/Operational";
    useEvtxStore.setState({ remoteMachine: null, loadedChannels: new Set([channel]) });
    if (order === "enumerated path") {
      useEvtxStore.setState((state) => ({
        channels: [...state.channels, { name: path, eventCount: 0, sourceType: "live" as const }],
      }));
    }
    await useEvtxStore.getState().startLiveTail();
    const requestId = requiredTailId();
    const watch = { requestId, channel, mode: "polling" };
    const refusal: EvtxCoverageGap = {
      source: order === "explicit path" || order === "enumerated path" ? path : "Security",
      ...(order === "explicit path" ? { unreadChannel: path } : {}),
      kind: "accessDenied", reason: "Read refused",
    };
    const emit = requiredListener("evtx-tail-batch");
    const failedPath: EvtxCoverageGap = {
      source: "Setup", kind: "record",
      reason: "the Event Log service reported a channel query failure (Windows error 15007)",
    };
    const expected = order === "mixed" ? [tailOmission(channel, 4), refusal, failedPath] : [refusal];
    const flush = (coverageGaps = expected) => emit({ payload: { ...watch, sequence: 0, records: [], coverageGaps } });
    const bridge = requiredInvoke();
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name !== "evtx_stop_tail" || args.requestId !== requestId) return bridge(name, args);
      if (order === "superseded") flush();
      return { ...watch, active: false, nextSequence: 1, coverageGaps: [] };
    });
    if (order === "superseded") {
      await useEvtxStore.getState().startLiveTail();
    } else {
      await useEvtxStore.getState().stopLiveTail();
      expect(useEvtxStore.getState().tailCoverageGaps).toContainEqual(missingReceipt(requestId, 0));
      if (order === "mixed") {
        flush([{ ...failedPath, source: "archives/Setup" }]);
        expect(useEvtxStore.getState().tailCoverageGaps).toEqual([missingReceipt(requestId, 0)]);
      }
      flush();
    }
    await waitFor(() => expect(useEvtxStore.getState().tailCoverageGaps).toHaveLength(expected.length));
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual(expect.arrayContaining(expected));
    expect(useEvtxStore.getState().coverageDetails).toEqual([]);
  });

  it.each(["late", "mixed", "superseded"])(
    "retains a retired sibling refusal without granting receipt ownership (%s)",
    async (order) => {
      const remoteMachine = "HOST-A";
      const channel = "Application";
      useEvtxStore.setState({ remoteMachine, loadedChannels: new Set([channel]) });
      await useEvtxStore.getState().startLiveTail();
      const requestId = requiredTailId();
      const watch = { requestId, channel, mode: "polling" };
      const emit = requiredListener("evtx-tail-batch");
      emit({ payload: { ...watch, sequence: 0, records: [], coverageGaps: [] } });
      const refusal: EvtxCoverageGap = {
        source: "HOST-A/ForwardedEvents", kind: "accessDenied", unreadChannel: "ForwardedEvents",
        reason: "Polling read was refused",
      };
      const failedPath: EvtxCoverageGap = {
        source: "HOST-A/Setup", kind: "record", reason: "The channel query failed",
      };
      const owner = tailOmission("HOST-A/Application", 4);
      const flush = (coverageGaps: EvtxCoverageGap[]) => emit({ payload: {
        ...watch, sequence: 1, records: [], coverageGaps,
      } });
      const bridge = requiredInvoke();
      invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
        if (name !== "evtx_stop_tail" || args.requestId !== requestId) return bridge(name, args);
        if (order === "superseded") flush([owner, refusal, failedPath]);
        return { ...watch, active: false, nextSequence: 2, coverageGaps: [] };
      });
      if (order === "superseded") {
        await useEvtxStore.getState().startLiveTail();
        await waitFor(() => expect(useEvtxStore.getState().tailCoverageGaps)
          .toContainEqual({ ...owner, remoteMachine }));
      } else {
        await useEvtxStore.getState().stopLiveTail();
        flush([
          { ...failedPath, source: "archives/Setup" },
          { source: refusal.source, kind: "tailDelivery", tailSequence: 1, reason: "Native emit failed" },
        ]);
        expect(useEvtxStore.getState().tailCoverageGaps).toEqual([
          { ...missingReceipt(requestId, 1), source: owner.source, remoteMachine },
        ]);
        flush(order === "late" ? [refusal] : [owner, refusal, failedPath]);
      }
      const { tailCoverageGaps, coverageDetails, records } = useEvtxStore.getState();
      expect(tailCoverageGaps).toContainEqual({ ...refusal, remoteMachine });
      if (order !== "late") {
        expect(tailCoverageGaps).toContainEqual({ ...failedPath, remoteMachine });
        expect(tailCoverageGaps).toContainEqual({ ...owner, remoteMachine });
      }
      expect(tailCoverageGaps).toHaveLength(order === "late" ? 1 : 3);
      expect(coverageDetails).toEqual([]);
      expect(records).toEqual([]);
      if (order === "mixed") {
        invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
          if (name !== "evtx_query_remote_channels") return bridge(name, args);
          requiredListener("evtx-record-stream-complete")({
            payload: { channel: "System", requestId: args.requestId, sequenceCount: 0, totalRecords: 0 },
          });
          return { records: [], channels: [], coverageGaps: [] };
        });
        await useEvtxStore.getState().queryChannels(["System"]);
        const loaded = useEvtxStore.getState();
        expect(loaded.loadedChannels.has(channel)).toBe(true);
        expect(loaded.loadedChannels.has("System")).toBe(true);
        expect(loaded.tailCoverageGaps).toContainEqual({ ...failedPath, remoteMachine });
        expect(loaded.tailCoverageGaps).toContainEqual({ ...owner, remoteMachine });
        expect(loaded.tailCoverageGaps).toContainEqual({ ...refusal, remoteMachine });
      }
    },
  );

  it("does not reopen a closed rail when a live tail batch renumbers the selection", async () => {
    await useEvtxStore.getState().startLiveTail();
    const handler = requiredListener("evtx-tail-batch");
    const requestId = requiredTailId();
    const batch = (sequence: number, records: EvtxRecord[]) =>
      handler({
        payload: { requestId, channel: "Application", sequence, mode: "subscription", records, coverageGaps: [] },
      });
    batch(0, [tailRecord(20), tailRecord(30)]);
    const selected = useEvtxStore.getState().records.find((record) => record.eventRecordId === 30);
    if (!selected) throw new Error("Expected event record 30 in the first live-tail batch");
    selectRecordAndShowDetails(selected.id);

    // The user goes back to Insights and hides the rail; a batch then sorts a record before it.
    useEvtxLayoutStore.getState().setRailTab("insights");
    useEvtxLayoutStore.getState().setPanel("insights", false);
    const before = selected.id;
    batch(1, [tailRecord(10)]);

    const after = useEvtxStore.getState();
    expect(after.records.find((record) => record.id === after.selectedRecordId)?.eventRecordId).toBe(30);
    expect(after.selectedRecordId).not.toBe(before);
    expect(useEvtxLayoutStore.getState().railTab).toBe("insights");
    expect(useEvtxLayoutStore.getState().panels.insights).toBe(false);
  });

  it("records final sequence gaps reported when stopping a live tail", async () => {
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
      { source: "Application", kind: "tailDelivery", reason: "backend tail batch was not delivered",
        tailWatchGeneration: watchGeneration(requireRequestId(requestId)) },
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
    const requestId = requireRequestId(useEvtxStore.getState().tailRequestId);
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
    expect(screen.getByRole("button", { name: "Resume live tail" })).toBeDisabled();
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
    // The Also correlating section keeps its own empty live regions mounted for the Add log source
    // report, so the clear's regions are the ones outside it.
    const outsideAlsoCorrelating = (role: string) =>
      [...document.querySelectorAll(`[role="${role}"]`)].filter(
        (element) => !element.closest('[aria-label="Also correlating"]'),
      );
    expect(outsideAlsoCorrelating("status")).toEqual([]);
    expect(outsideAlsoCorrelating("alert")).toEqual([]);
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

  it("returns focus to the channel filter when Clear removes the last live control", async () => {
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
    const liveTailButton = screen.getByRole("button", { name: "Resume live tail" });
    await waitFor(() => expect(document.querySelector('[role="status"]')).toHaveFocus());
    expect(liveTailButton).toBeDisabled();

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

  it.each(["denied", "rejected"])("retains a %s Clear alert across a deferred criteria refresh", async (kind) => {
    const reply = deferred<void>();
    const refresh = deferred<void>();
    useEvtxStore.setState({ loadedChannels: new Set(["Application"]), records: [tailRecord(11)] });
    invoke.mockImplementation(async (name: string, args: Record<string, unknown>) => {
      if (name === "evtx_clear_channel") {
        await reply.promise;
        if (kind === "rejected") throw new Error("RPC unavailable");
        return { channel: "Application", result: { status: "denied", detail: "Application clear denied" } };
      }
      if (name !== "evtx_query_channels") throw new Error("Unexpected command");
      await refresh.promise;
      requireListener("evtx-record-stream-complete")({ payload: {
        requestId: args.requestId, channel: "Application", sequenceCount: 0, totalRecords: 1,
      } });
      return {
        records: [tailRecord(12)], channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1, parseErrors: 0, errorMessages: [],
      };
    });
    const picker = render(<ChannelPicker />);
    confirmChannelClear();
    await act(async () => { useEvtxStore.getState().setFilterEventIds("1000"); });
    expect(invoke).not.toHaveBeenCalledWith("evtx_query_channels", expect.anything());
    await act(async () => { reply.resolve(undefined); });
    await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(true));
    const duringRefresh = useEvtxStore.getState().deferredClearError?.message;
    picker.unmount();
    refresh.resolve(undefined);
    await waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
    const expected = kind === "denied" ? "Application clear denied" : "Command 'evtx_clear_channel' failed.";
    expect(duringRefresh).toContain(expected);
    expect(useEvtxStore.getState().deferredClearError?.message).toContain(expected);
    expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["Application"]));
    invoke.mockResolvedValueOnce({ channel: "Application", result: { status: "cleared" } });
    useEvtxStore.setState({ loadError: "Unrelated load error" });
    expect((await useEvtxStore.getState().clearChannel("Application", true)).status).toBe("cleared");
    expect(useEvtxStore.getState().deferredClearError).toBeNull();
    expect(useEvtxStore.getState().loadError).toBe("Unrelated load error");
  });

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
