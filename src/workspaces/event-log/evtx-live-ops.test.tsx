import { act, fireEvent, render, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { deferred } from "../../test-utils/deferred";
import type { EvtxRecord, EvtxTailStatus } from "./types";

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
    useEvtxStore.setState({ tailCoverageGaps: ["System: earlier diagnostic"] });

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
    expect(after.tailCoverageGaps).toContain("System: earlier diagnostic");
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
    expect(after.tailCoverageGaps).toContain(
      "Application: live tail unavailable (Command 'evtx_start_tail' returned an invalid response.)",
    );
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
    const tailDisabled = (remounted.getByRole("button", { name: "Start live tail" }) as HTMLButtonElement).disabled;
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
    expect(remounted.getByRole("button", { name: "Start live tail" })).not.toBeDisabled();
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
      nextSequence: 1,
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

  it("removes cleared channel tail gaps without hiding other-channel gaps", async () => {
    await useEvtxStore.getState().startLiveTail();
    useEvtxStore.setState({
      tailCoverageGaps: ["Application: stale gap", "System: keep gap"],
    });

    const result = await useEvtxStore.getState().clearChannel("Application", true);

    expect(result).toEqual({ status: "cleared" });
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual(["System: keep gap"]);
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
    expect(after.tailCoverageGaps).not.toContain("Application: live tail batch 0 was not received");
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
    deliver(initial, "Application", 11);
    deliver(restored, "Application", 12);
    deliver(restored, "Application", 13);
    deliver(initial, "System", 14);
    await stopLiveTail();
    const state = useEvtxStore.getState();
    expect(state.records.map((r) => r.eventRecordId).sort()).toEqual([12, 14]);
    expect(restored).not.toBe(initial);
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId: restored, channel: "Application" });
    expect(invoke).toHaveBeenCalledWith("evtx_stop_tail", { requestId: initial, channel: "System" });
    expect(state.tailCoverageGaps).toContain("Application: live tail batch 0 was not received");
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
    const restored = invoke.mock.calls.filter(([name]) => name === "evtx_start_tail").at(-1)?.[1];
    watch.requestId = requireRequestId(restored?.requestId);
    const original = ["Application: live tail batch 0 was not received"];
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual(original);
    for (const sequence of [1, 0]) {
      requireListener("evtx-tail-batch")({
        payload: { ...watch, sequence, records: [tailRecord(22 + sequence)] },
      });
    }
    invoke.mockResolvedValueOnce({ ...watch, active: false, nextSequence: 2 });
    await stopLiveTail();
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual(original);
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
    const { EvtxToolbarAction } = await import("./EvtxToolbarAction");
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
    expect(view.getByRole("button", { name: "Start live tail" })).not.toBeDisabled();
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
    expect(picker.getByRole("button", { name: "Start live tail" })).not.toBeDisabled();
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

    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail stop failed (tail registry is unavailable)"
    );
  });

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

    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail stop failed (stale tail registry failure)"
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
      expect(useEvtxStore.getState().tailCoverageGaps).toContain(
        "Application: live tail stop failed (same failure)"
      )
    );

    const nextTail = useEvtxStore.getState().startLiveTail();
    await nextTail;
    expect(useEvtxStore.getState().tailRequestId).toBe(currentTailRequestId);

    const stopCurrent = useEvtxStore.getState().stopLiveTail();
    await waitFor(() => expect(currentReject).toBeDefined());
    currentReject("same failure");
    await stopCurrent;

    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail stop failed (same failure)"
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

    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail stop failed (same failure)"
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
    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail stop failed (tail registry is unavailable)"
    );

    failStop = false;
    await useEvtxStore.getState().stopLiveTail();
    expect(useEvtxStore.getState().tailRequestId).toBeNull();
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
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
    expect(failed.tailCoverageGaps).toEqual(["Application: live tail stop failed (Command 'evtx_stop_tail' failed.)"]);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
  });
  it("blocks Clear while a stale restored watch on the same machine is stopping", async () => {
    const channel = "Application";
    const { reset, startLiveTail, clearChannel } = useEvtxStore.getState();
    const select = (remoteMachine: string) => {
      reset();
      useEvtxStore.setState({ sourceMode: "live", remoteMachine, loadedChannels: new Set([channel]) });
    };
    select("LAB-A");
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
    select("lab-a");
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
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual(["Application: live tail stop failed (same machine)"]);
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
      `Application: live tail batches 0 through ${count - 1} were not received`,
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
    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail stop failed (tail registry is unavailable)"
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
    const clear = useEvtxStore.getState().clearChannel("Application", true);
    await Promise.resolve();
    await Promise.resolve();
    expect(resolveStop).toBeDefined();

    useEvtxStore.getState().reset();
    resolveStop({
      requestId: "stale",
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
      "Application: live tail batch 32 was not received",
      "Application: live tail batch 34 was not received",
    ]);
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual([]);
    expect(scans).toBe(0);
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
    const initial = ["Application: live tail batches 0 through 1 were not received"];
    expect(useEvtxStore.getState().tailCoverageGaps).toEqual(late ? [] : initial);
    expect(live).toEqual(initial);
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
          coverageGaps: ["Application: backend tail batch was not delivered"],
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

    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail batch 1 was not received"
    );
    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: backend tail batch was not delivered"
    );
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
    expect(useEvtxStore.getState().tailCoverageGaps).toContain(
      "Application: live tail batch 1 was not received"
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
    expect(Array.from(document.querySelectorAll("button")).find((button) =>
      button.textContent?.trim() === "Start live tail"
    )).toBeDisabled();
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
    const liveTailButton = Array.from(document.querySelectorAll("button")).find(
      (button) => button.textContent?.trim() === "Start live tail",
    )!;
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
