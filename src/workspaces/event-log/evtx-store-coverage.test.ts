/**
 * Coverage-gap handling through the store's real load paths.
 *
 * `evtx-coverage.test.ts` covers the merge rule in isolation. That is not enough: the rule can be
 * right while a call site drops the gaps entirely, which is exactly what `queryChannels` did. These
 * drive the store itself so a regression in a load path fails here.
 *
 * The Tauri bridge is mocked because the store imports it at module scope.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import { deferred } from "../../test-utils/deferred";
import type { EventLogSourceManifest } from "./types";
import type { EvtxChannelInfo, EvtxChannelEnabledState, EvtxRecord } from "./types";

const invoke = vi.hoisted(() => vi.fn());

// The store subscribes to backend events at module scope. Capturing the handlers lets a test
// deliver a batch exactly as the backend would, including delivering none.
const listeners = vi.hoisted(() => new Map<string, (event: { payload: unknown }) => void>());
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn((name: string, handler: (event: { payload: unknown }) => void) => {
    listeners.set(name, handler);
    return Promise.resolve(() => {});
  }),
}));

import { mergeDiagnosisCoverageGaps } from "./evtx-coverage";
const { useEvtxStore, drainStreamedRecords, resetStreamedRecords } = await import("./evtx-store");

/** Delivers a batch the way the backend emits one. */
function emitBatch(channel: string, sequence: number, records: unknown[], requestId?: string) {
  const latestCall = invoke.mock.calls[invoke.mock.calls.length - 1];
  const currentRequestId =
    requestId ?? (latestCall?.[1] as { requestId?: string } | undefined)?.requestId;
  listeners.get("evtx-record-batch")?.({
    payload: { requestId: currentRequestId, channel, sequence, records },
  });
}
function emitTerminal(
  channel: string,
  sequenceCount: number,
  totalRecords: number,
  requestId?: string
) {
  const latestCall = invoke.mock.calls[invoke.mock.calls.length - 1];
  const currentRequestId =
    requestId ?? (latestCall?.[1] as { requestId?: string } | undefined)?.requestId;
  listeners.get("evtx-record-stream-complete")?.({
    payload: { channel, sequenceCount, totalRecords, requestId: currentRequestId },
  });
}

/** A collecting reply is paired with its terminal event just as the backend does. */

function streamedRecord(channel: string, id = 0): EvtxRecord {
  return {
    id,
    eventRecordId: id,
    timestamp: "2026-08-11T12:00:00.000Z",
    timestampEpoch: 1_000 + id,
    provider: "P",
    channel,
    eventId: 1,
    level: "Information",
    computer: "C",
    message: "m",
    eventData: [],
    rawXml: "<Event/>",
    sourceLabel: "Live",
    mapped: [],
  };
}

function result(channel: string, gaps: string[], eventCount = 0) {
  const response = {
    records: [] as EvtxRecord[],
    channels: [{ name: channel, eventCount, sourceType: "live" as const }],
    totalRecords: 0,
    parseErrors: gaps.length,
    errorMessages: gaps,
  };
  Object.defineProperty(response, "then", {
    enumerable: true,
    value: function (
      this: typeof response,
      resolve: (value: typeof response) => void,
      _reject?: (reason?: unknown) => void
    ) {
      const latestCall = [...invoke.mock.calls]
        .reverse()
        .find((call) =>
          ((call[1] as { channels?: string[] } | undefined)?.channels ?? []).includes(channel)
        );
      const requestId = (latestCall?.[1] as { requestId?: string } | undefined)?.requestId;
      queueMicrotask(() => {
        emitTerminal(channel, 0, response.totalRecords, requestId);
        const resolved = { ...this };
        Object.defineProperty(resolved, "then", { enumerable: true, value: undefined });
        resolve(resolved);
      });
    },
  });
  return response;
}

describe("coverage gaps through the store", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.setState({
      remoteMachine: null,
      records: [],
      channels: [],
      coverageGaps: [],
      coverageDetails: [],
      sourceManifest: null,
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
    });
  });

  it("keeps the gaps a channel query reported", async () => {
    // queryChannels previously discarded these, so a partly unreadable channel looked complete.
    invoke.mockResolvedValueOnce(result("Application", ["Application: 3 records unreadable"]));

    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(useEvtxStore.getState().coverageGaps).toEqual([
      "Application: 3 records unreadable",
    ]);
  });

  it("retains structured parser locations alongside the banner text", async () => {
    invoke.mockResolvedValueOnce({
      ...result("Application", ["Application: malformed XML"]),
      coverageGaps: [
        {
          source: "Application.evtx",
          kind: "xml",
          reason: "event XML could not be parsed",
          eventRecordId: 42,
        },
      ],
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(useEvtxStore.getState().coverageDetails).toEqual([
      {
        source: "Application.evtx",
        kind: "xml",
        reason: "event XML could not be parsed",
        eventRecordId: 42,
      },
    ]);
    expect(useEvtxStore.getState().coverageGaps).toContain("Application: malformed XML");
  });

  it("removes structured coverage when a channel is queried cleanly again", async () => {
    const detail = {
      source: "Application.evtx",
      kind: "xml" as const,
      reason: "event XML could not be parsed",
      eventRecordId: 42,
    };
    useEvtxStore.setState({
      coverageGaps: ["Application.evtx record 42: event XML could not be parsed"],
      coverageDetails: [detail],
    });
    invoke.mockResolvedValueOnce(result("Application", []));

    await useEvtxStore.getState().queryChannels(["Application"]);

    const state = useEvtxStore.getState();
    expect(state.coverageGaps).toEqual([]);
    expect(state.coverageDetails).toEqual([]);
  });

  it("removes structured coverage when its channel is cleared", async () => {
    const detail = {
      source: "Application.evtx",
      kind: "xml" as const,
      reason: "event XML could not be parsed",
      eventRecordId: 42,
    };
    useEvtxStore.setState({
      records: [streamedRecord("Application")],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" as const }],
      loadedChannels: new Set(["Application"]),
      coverageGaps: ["Application.evtx record 42: event XML could not be parsed"],
      coverageDetails: [detail],
      tailRequestId: null,
      tailChannels: new Set<string>(),
    });
    invoke.mockResolvedValueOnce({
      channel: "Application",
      result: { status: "cleared", channel: "Application" },
    });

    await expect(useEvtxStore.getState().clearChannel("Application", true)).resolves.toEqual({
      status: "cleared",
      channel: "Application",
    });

    const state = useEvtxStore.getState();
    expect(state.coverageGaps).toEqual([]);
    expect(state.coverageDetails).toEqual([]);
  });

  it.each([
    { machine: null, reopened: null, enumeration: "evtx_enumerate_channels", query: "evtx_query_channels" },
    { machine: "server01", reopened: "SERVER01", enumeration: "evtx_enumerate_remote_channels", query: "evtx_query_remote_channels" },
  ])("waits for a pending clear before automatically reopening $reopened", async ({ machine, reopened, enumeration, query }) => {
    const held = deferred<{ channel: string; result: { status: "cleared" } }>();
    const channel = { name: "Application", eventCount: 1, sourceType: "live" as const };
    let cleared = false;
    useEvtxStore.setState({ sourceMode: "live", remoteMachine: machine, isLoading: false });
    invoke.mockImplementation((name: string) => {
      if (name === "evtx_clear_channel") return held.promise;
      if (name === enumeration) {
        return Promise.resolve([{ ...channel, eventCount: cleared ? 0 : 1 }]);
      }
      if (name === query) {
        const reply = result(channel.name, [], cleared ? 0 : 1);
        if (!cleared) reply.records.push(streamedRecord(channel.name, 42));
        return reply;
      }
      return undefined;
    });

    const clearing = useEvtxStore.getState().clearChannel(channel.name, true);
    const reopening = reopened
      ? useEvtxStore.getState().enumerateRemoteChannels(reopened)
      : useEvtxStore.getState().enumerateChannels();
    const enumeratedBeforeClear = invoke.mock.calls.some(([name]) => name === enumeration);
    cleared = true;
    held.resolve({ channel: channel.name, result: { status: "cleared" } });
    await Promise.all([clearing, reopening]);

    expect(enumeratedBeforeClear).toBe(false);
    expect(invoke.mock.calls.some(([name]) => name === enumeration)).toBe(true);
    expect(useEvtxStore.getState().records).toEqual([]);
    expect(useEvtxStore.getState().channels[0]?.eventCount).toBe(0);
  });

  it("accumulates gaps as channels load one at a time", async () => {
    invoke
      .mockResolvedValueOnce(result("Application", ["Application: 3 records unreadable"]))
      .mockResolvedValueOnce(result("System", ["System: stopped at 100000 events"]));

    await useEvtxStore.getState().queryChannels(["Application"]);
    await useEvtxStore.getState().queryChannels(["System"]);

    expect(useEvtxStore.getState().coverageGaps).toHaveLength(2);
  });

  it("does not repeat a gap when the same channel is queried again", async () => {
    invoke
      .mockResolvedValueOnce(result("Application", ["Application: 3 records unreadable"]))
      .mockResolvedValueOnce(result("Application", ["Application: 3 records unreadable"]));

    await useEvtxStore.getState().queryChannels(["Application"]);
    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(useEvtxStore.getState().coverageGaps).toHaveLength(1);
  });

  it("reports nothing when a channel loads cleanly", async () => {
    invoke.mockResolvedValueOnce(result("Application", []));

    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it.each(["accessDenied", "file"] as const)(
    "identifies an unread channel only from its own zero-record %s gap",
    async (kind) => {
      const refusal = { source: "lab-host/Security", kind, reason: "Access is denied." };
      const unrelated = { ...refusal, source: "another-host/Security" };
      const deliveryError = { ...refusal, kind: "file", reason: "Batch delivery failed." };
      useEvtxStore.setState({ remoteMachine: "lab-host" });
      invoke.mockResolvedValueOnce({
        ...result("Security", []),
        coverageGaps: [
          { ...refusal, unreadChannel: "Security" },
          { ...unrelated, unreadChannel: "Security" },
          deliveryError,
        ],
      });

      await useEvtxStore.getState().queryChannels(["Security"]);

      expect(useEvtxStore.getState().coverageDetails).toEqual([
        { ...refusal, remoteMachine: "lab-host", unreadChannel: "Security" },
        unrelated,
        { ...deliveryError, remoteMachine: "lab-host" },
      ]);

      invoke.mockRejectedValueOnce(new Error("bridge disconnected"));
      await useEvtxStore.getState().queryChannels(["Security"]);
      expect(useEvtxStore.getState().coverageDetails).toContainEqual({ ...refusal, remoteMachine: "lab-host" });
      expect(useEvtxStore.getState().coverageDetails.every((gap) => !gap.unreadChannel)).toBe(true);

      invoke.mockImplementationOnce(async () => {
        emitBatch("Security", 0, [streamedRecord("Security")]);
        emitTerminal("Security", 1, 1);
        return {
          records: [],
          channels: [{ name: "Security", eventCount: 1, sourceType: "remote" }],
          totalRecords: 1,
          parseErrors: 1,
          errorMessages: [],
          coverageGaps: [{ ...refusal, unreadChannel: "Security" }],
        };
      });

      await useEvtxStore.getState().queryChannels(["Security"]);

      expect(useEvtxStore.getState().records).toHaveLength(1);
      expect(useEvtxStore.getState().coverageDetails).toContainEqual({ ...refusal, remoteMachine: "lab-host" });
      expect(useEvtxStore.getState().coverageDetails.every((gap) => !gap.unreadChannel)).toBe(true);
    },
  );

  it.each([
    ["resolved", false], ["resolved", true],
    ["rejected", false], ["rejected", true],
  ] as const)(
    "shows the latest %s failure once after repeated denials with retained rows (repeated reason: %s)",
    async (outcome, repeated) => {
      const { buildChannelPaneModel } = await import("./evtx-channel-stats");
      const channel = "Security";
      useEvtxStore.setState({
        sourceMode: "live",
        selectedChannels: new Set([channel]),
        channels: [{ name: channel, eventCount: 1, sourceType: "live" }],
        records: [streamedRecord(channel, 1)],
      });
      const deny = (reason: string) => invoke.mockResolvedValueOnce({
        ...result(channel, []),
        parseErrors: 1,
        coverageGaps: [{ source: channel, kind: "accessDenied", reason, unreadChannel: channel }],
      });
      const latest = outcome === "resolved" ? "Current denial" : "query failed (bridge disconnected)";
      for (const reason of ["Earlier denial A", "Earlier denial B", "Earlier denial C"]) {
        deny(reason);
        await useEvtxStore.getState().queryChannels([channel]);
      }
      if (repeated) {
        if (outcome === "resolved") deny(latest);
        else invoke.mockRejectedValueOnce(new Error("bridge disconnected"));
        await useEvtxStore.getState().queryChannels([channel]);
        deny("Intervening reason");
        await useEvtxStore.getState().queryChannels([channel]);
      }
      if (outcome === "resolved") deny(latest);
      else invoke.mockRejectedValueOnce(new Error("bridge disconnected"));
      await useEvtxStore.getState().queryChannels([channel]);

      const state = useEvtxStore.getState();
      expect(state.coverageDetails.map((gap) => gap.reason)).toEqual(
        expect.arrayContaining(["Earlier denial A", "Earlier denial B", "Earlier denial C"]),
      );
      expect(state.coverageDetails.filter((gap) => gap.unreadChannel === channel).map((gap) => gap.reason))
        .toEqual(outcome === "resolved" ? [latest] : []);
      const row = buildChannelPaneModel({
        ...state, nowMs: 2_000, timeWindow: "all", manifestCoverage: [],
        legacyCoverage: state.coverageGaps, tailCoverage: [], isSwitchedOff: () => false,
      }).rows.get(channel);
      expect(row).toMatchObject({ state: "partial", stats: { total: 1 } });
      expect(row?.reasons.filter((reason) => reason === latest)).toEqual([latest]);
    },
  );

  it.each([null, "lab-host"])(
    "shows the current string-only failure for the exact retained channel on %s",
    async (remoteMachine) => {
      const { buildChannelPaneModel } = await import("./evtx-channel-stats");
      const channel = "Security";
      const sibling = "SecurityExtended";
      const source = remoteMachine ? `${remoteMachine}/${channel}` : channel;
      const other = remoteMachine ? `${remoteMachine}/${sibling}` : sibling;
      const earlier = ["Earlier denial A", "Earlier denial B", "Earlier denial C"];
      useEvtxStore.setState({
        sourceMode: "live", remoteMachine, selectedChannels: new Set([channel, sibling]),
        channels: [channel, sibling].map((name) => ({ name, eventCount: 1, sourceType: "live" as const })),
        records: [streamedRecord(channel, 1)],
        coverageDetails: earlier.map((reason) => ({
          source, kind: "accessDenied" as const, reason,
          ...(remoteMachine ? { remoteMachine } : {}),
        })),
        coverageGaps: earlier.map((reason) => `${source}: ${reason}`),
      });
      const elsewhere = "another-host/Security: Different host";
      invoke.mockResolvedValueOnce(result(channel, [
        `${other}: Sibling failure`, elsewhere, `${source}: Current failure`,
      ]));
      await useEvtxStore.getState().queryChannels([channel]);

      const state = useEvtxStore.getState();
      expect(state.coverageDetails.filter((gap) => gap.kind === "accessDenied").map((gap) => gap.reason))
        .toEqual(earlier);
      expect(state.coverageDetails.some((gap) => gap.unreadChannel !== undefined)).toBe(false);
      expect(state.coverageDetails.filter((gap) => gap.kind === "record")).toEqual([
        { source, kind: "record", reason: "Current failure", ...(remoteMachine ? { remoteMachine } : {}) },
      ]);
      const pane = buildChannelPaneModel({
        ...state, nowMs: 2_000, timeWindow: "all", manifestCoverage: [],
        legacyCoverage: state.coverageGaps, tailCoverage: [], isSwitchedOff: () => false,
      });
      expect(pane.unattributed.reasons).toContain(elsewhere);
      expect(pane.rows.get(sibling)).toMatchObject({ state: "notRead", reasons: ["Sibling failure"] });
      const row = pane.rows.get(channel);
      expect(row).toMatchObject({ state: "partial", stats: { total: 1 } });
      expect(row?.reasons).not.toContain("Sibling failure");
      expect(row?.reasons).not.toContain("Different host");
      expect(row?.reasons.filter((reason) => reason === "Current failure")).toEqual(["Current failure"]);
    },
  );
  it("clears a failed channel gap after a clean retry", async () => {
    invoke.mockRejectedValueOnce(new Error("access denied"));
    await useEvtxStore.getState().queryChannels(["Application"]);
    expect(useEvtxStore.getState().coverageGaps).toContain(
      "Application: query failed (access denied)"
    );
    expect(useEvtxStore.getState().coverageDetails).toEqual([
      { source: "Application", kind: "record", reason: "query failed (access denied)" },
    ]);

    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
    expect(useEvtxStore.getState().coverageDetails).toEqual([]);
  });

  it("matches structured coverage by exact case-insensitive basename boundaries", async () => {
    useEvtxStore.setState({
      coverageGaps: [
        "/logs/application.EVTX: stale structured gap",
        "/logs/App.evtx: belongs to another channel",
        "Application: stale live gap",
      ],
    });
    invoke.mockResolvedValueOnce(result("Application", []));

    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(useEvtxStore.getState().coverageGaps).toEqual([
      "/logs/App.evtx: belongs to another channel",
    ]);
  });

  it("keeps remote channel and basename coverage identities distinct", async () => {
    useEvtxStore.setState({
      remoteMachine: "lab-host",
      coverageGaps: [
        "lab-host/Security: stale remote gap",
        "/logs/SECURITY.evtx: stale structured gap",
        "lab-host/SecurityExtended: belongs to another channel",
      ],
    });
    invoke.mockResolvedValueOnce(result("Security", []));

    await useEvtxStore.getState().queryChannels(["Security"]);

    expect(useEvtxStore.getState().coverageGaps).toEqual([
      "lab-host/SecurityExtended: belongs to another channel",
    ]);
  });

  it("a refresh drops gaps from the records it replaced", async () => {
    // The refresh clears the records, so gaps describing them must go too, or the banner reports a
    // gap in a set that is no longer on screen.
    invoke.mockResolvedValueOnce(result("Application", ["Application: stale gap"], 1));
    await useEvtxStore.getState().queryChannels(["Application"]);
    expect(useEvtxStore.getState().coverageGaps).toHaveLength(1);

    useEvtxStore.setState({ tailCoverageGaps: [{
      source: "Application", kind: "tailDiagnosticsCoalesced", coalescedCount: "9",
      reason: "9 additional live tail diagnostics were coalesced",
    }] });
    invoke.mockResolvedValueOnce(result("Application", ["Application: fresh gap"], 1));
    await useEvtxStore.getState().refreshLoadedChannels();

    expect(useEvtxStore.getState().coverageGaps).toEqual(["Application: fresh gap"]);
    const { tailCoverageGaps, coverageDetails } = useEvtxStore.getState();
    expect(tailCoverageGaps).toEqual([]);
    expect(coverageDetails.filter((gap) => gap.kind === "tailDiagnosticsCoalesced")).toEqual([]);
  });

  it.each(["denied", "rejected", "cancelled"])("retains a %s channel across a settled filter refresh until a clean retry", async (kind) => {
    const gap = kind === "cancelled"
      ? { source: "Security", kind: "cancelled", reason: "operator stopped the load before this channel was read" }
      : { source: "Security", kind: "accessDenied", reason: "Access is denied (5)" };
    useEvtxStore.setState({
      sourceMode: "live",
      selectedChannels: new Set(["System", "Security"]),
      filterEventIds: "",
    });
    invoke.mockResolvedValueOnce(result("System", []));
    if (kind !== "rejected") {
      invoke.mockResolvedValueOnce({ ...result("Security", []), coverageGaps: [gap] });
    } else {
      invoke.mockRejectedValueOnce(new Error("access denied"));
    }
    await useEvtxStore.getState().queryChannels(["System", "Security"]);
    const initial = useEvtxStore.getState();
    expect([...initial.loadedChannels]).toEqual(["System"]);
    expect(initial.coverageDetails).toContainEqual(expect.objectContaining(
      kind === "rejected" ? { source: "Security", kind: "record", reason: "query failed (access denied)" } : gap
    ));
    expect(initial.coverageGaps).toHaveLength(1);

    invoke.mockClear();
    invoke.mockResolvedValueOnce(result("System", []));
    useEvtxStore.getState().setFilterEventIds("4624");
    await vi.waitFor(() => {
      expect(invoke).toHaveBeenCalled();
      expect(useEvtxStore.getState().isLoading).toBe(false);
    });
    const queriedChannels = () => invoke.mock.calls
      .filter(([name]) => name === "evtx_query_channels")
      .flatMap(([, args]) => args.channels);
    expect(queriedChannels()).toEqual(["System"]);
    const refreshed = useEvtxStore.getState();
    expect(refreshed.coverageDetails).toEqual(initial.coverageDetails);
    expect(refreshed.coverageGaps).toEqual(initial.coverageGaps);
    expect([...refreshed.loadedChannels]).toEqual(["System"]);

    invoke.mockResolvedValueOnce(result("Security", []));
    await useEvtxStore.getState().loadSelectedChannels();
    expect(queriedChannels()).toEqual(["System", "Security"]);
    expect(useEvtxStore.getState().coverageDetails).toEqual([]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
    useEvtxStore.setState({ filterEventIds: "" });
  });

  it.each([
    { kind: "accessDenied", reason: "Polling read was refused" },
    { kind: "record", reason: "the Event Log service reported a channel query failure (Windows error 15007)" },
  ] as const)("keeps a selected sibling tail $kind gap across filter refresh until retry", async ({ kind, reason }) => {
    const refusal = { source: "Security", kind, reason };
    useEvtxStore.setState({
      sourceMode: "live",
      loadedChannels: new Set(["Application"]),
      selectedChannels: new Set(["Application", "Security"]),
      filterEventIds: "",
      tailCoverageGaps: [
        refusal,
        { ...refusal, source: "HOST-B/Security", remoteMachine: "HOST-B", unreadChannel: "Security" },
        { ...refusal, source: "System" },
      ],
    });
    const queried = () => invoke.mock.calls.filter(([name]) => name === "evtx_query_channels")
      .flatMap(([, args]) => args.channels);
    try {
      invoke.mockResolvedValueOnce(result("Application", []));
      useEvtxStore.getState().setFilterEventIds("4624");
      await vi.waitFor(() => {
        expect(queried()).toEqual(["Application"]);
        expect(useEvtxStore.getState().isLoading).toBe(false);
      });
      const refreshed = useEvtxStore.getState();
      expect.soft(refreshed.coverageDetails).toEqual([refusal]);
      expect.soft(refreshed.coverageGaps).toEqual([`Security: ${reason}`]);
      expect([...refreshed.loadedChannels]).toEqual(["Application"]);
      invoke.mockResolvedValueOnce(result("Security", []));
      await refreshed.loadSelectedChannels();
      expect(queried()).toEqual(["Application", "Security"]);
      const retried = useEvtxStore.getState();
      expect(retried.loadedChannels.has("Security")).toBe(true);
      expect(retried.coverageDetails).toEqual([]);
      expect(retried.coverageGaps).toEqual([]);
      expect(retried.tailCoverageGaps).toEqual([]);
    } finally {
      useEvtxStore.setState({ filterEventIds: "", tailCoverageGaps: [] });
    }
  });

  it("keeps only the selected remote refusal, not a same-named local or refreshed source", async () => {
    const remote = {
      source: "lab-host/Security", remoteMachine: "lab-host", unreadChannel: "Security",
      kind: "accessDenied" as const, reason: "Access is denied (5)",
    };
    const gaps = [
      remote,
      { source: "Security", kind: "accessDenied" as const, reason: "local" },
      { ...remote, source: "lab-host/System", unreadChannel: "System" },
      { ...remote, source: "lab-host/Other", unreadChannel: "Other" },
      { source: "Security", kind: "cancelled" as const, reason: "operator stopped the load before this channel was read" },
      { source: "lab-host/Other", remoteMachine: "lab-host", kind: "cancelled" as const, reason: "operator stopped the load before this channel was read" },
    ];
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: "lab-host",
      loadedChannels: new Set(["System"]),
      selectedChannels: new Set(["System", "Security"]),
      coverageDetails: gaps,
      coverageGaps: gaps.map((gap) => `${gap.source}: ${gap.reason}`),
    });
    invoke.mockResolvedValueOnce(result("System", []));
    await useEvtxStore.getState().refreshLoadedChannels();
    expect(useEvtxStore.getState().coverageDetails).toEqual([remote]);
    expect(useEvtxStore.getState().coverageGaps).toEqual(["lab-host/Security: Access is denied (5)"]);
  });

  it("clears a previous refusal when the criteria replay retries that exact channel", async () => {
    const denied = { source: "Security", kind: "accessDenied" as const, reason: "Access is denied (5)" };
    useEvtxStore.setState({
      sourceMode: "live",
      selectedChannels: new Set(["Security"]),
      coverageDetails: [denied],
      coverageGaps: ["Security: Access is denied (5)"],
      records: [streamedRecord("Security")],
      filterEventIds: "",
    });
    invoke.mockResolvedValueOnce(result("Security", []));
    useEvtxStore.getState().setFilterEventIds("4624");
    await vi.waitFor(() => {
      expect(invoke).toHaveBeenCalled();
      expect(useEvtxStore.getState().loadedChannels.has("Security")).toBe(true);
    });
    expect(useEvtxStore.getState().coverageDetails).toEqual([]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
    useEvtxStore.setState({ filterEventIds: "" });
  });

  it("records a channel whose refresh failed instead of showing the cleared view as complete", async () => {

    // The refresh clears coverageGaps with the records it replaced. A channel whose refresh then
    // fails contributes zero records to the replaced view, so the failure must be recorded or the
    // view reports full coverage while missing a whole channel.
    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().queryChannels(["Application"]);

    invoke.mockRejectedValueOnce(new Error("access denied"));
    await useEvtxStore.getState().refreshLoadedChannels();

    const state = useEvtxStore.getState();
    expect(
      state.coverageGaps.some((g) => g.includes("Application") && g.includes("access denied"))
    ).toBe(true);
    expect(state.loadError).toContain("Application");
    expect(state.loadError).toContain("access denied");
    expect(state.isLoading).toBe(false);
  });
  it.each([true, false])("requires an explicit queried channel count for a remote unread lane (count supplied=%s)", async (supplied) => {
    const machine = "lab-host";
    const channel = "Security";
    const metadata = { name: channel, eventCount: 0, sourceType: { remote: { machine } } };
    const gap = { source: `${machine}/${channel}`, kind: "accessDenied", reason: "Windows error 5" };
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_remote_channels") return [metadata];
      if (name !== "evtx_query_remote_channels") return undefined;
      emitTerminal(channel, 0, 0);
      return {
        records: [], channels: supplied ? [metadata] : [], totalRecords: 0, parseErrors: 1,
        errorMessages: [], coverageGaps: [{ ...gap, unreadChannel: channel }],
      };
    });
    await useEvtxStore.getState().enumerateRemoteChannels(machine);
    const state = useEvtxStore.getState();
    expect(state.loadedChannels.size).toBe(0);
    expect(state.coverageDetails).toEqual([
      { ...gap, remoteMachine: machine, ...(supplied ? { unreadChannel: channel } : {}) },
    ]);
    expect(state.sourceMode).toBe(supplied ? "live" : null);
  });

  it("keeps a remote source visible when Windows reports its only channel unread", async () => {
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: "lab-host",
      channels: [{ name: "Security", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Security"]),
      selectedChannels: new Set(["Security"]),
    });
    const refused = {
      source: "lab-host/Security",
      kind: "accessDenied",
      reason: "Access is denied.",
      unreadChannel: "Security",
    };
    invoke.mockResolvedValueOnce({ ...result("Security", []), coverageGaps: [refused] });

    await useEvtxStore.getState().refreshLoadedChannels();

    const state = useEvtxStore.getState();
    expect(state.sourceMode).toBe("live");
    expect(state.loadedChannels.size).toBe(0);
    expect(state.coverageDetails).toEqual([{ ...refused, remoteMachine: "lab-host" }]);
  });

  it("exposes remote recovery after every refreshed channel is denied", async () => {
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: "lab-host",
      channels: [
        {
          name: "Security",
          eventCount: 0,
          sourceType: { remote: { machine: "lab-host" } },
        },
      ],
      loadedChannels: new Set(["Security"]),
      selectedChannels: new Set(["Security"]),
      records: [],
    });
    invoke.mockRejectedValueOnce(new Error("access denied"));

    await useEvtxStore.getState().refreshLoadedChannels();

    const state = useEvtxStore.getState();
    expect(state.sourceMode).toBeNull();
    expect(state.coverageGaps).toEqual([
      "lab-host/Security: query failed (access denied)",
    ]);
    expect(state.loadError).toBe("lab-host/Security: access denied");
  });

  it("ignores a late batch from a superseded source query", async () => {
    let oldRequestId: string | undefined;
    let resolveOld: ((value: unknown) => void) | undefined;
    invoke.mockImplementationOnce((_name: string, args: { requestId: string }) => {
      oldRequestId = args.requestId;
      return new Promise((resolve) => {
        resolveOld = resolve;
      });
    });

    const oldQuery = useEvtxStore.getState().queryChannels(["Application"]);
    await Promise.resolve();

    invoke.mockResolvedValueOnce([]);
    const sourceSwitch = useEvtxStore.getState().enumerateRemoteChannels("new-host");
    await Promise.resolve();

    emitBatch("Application", 0, [streamedRecord("Application")], oldRequestId);
    resolveOld?.(result("Application", []));
    await oldQuery;
    await sourceSwitch;

    expect(useEvtxStore.getState().records).toEqual([]);
  });
  it("resolves a superseded query waiting for stream reconciliation", async () => {
    let resolveOld!: (value: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveOld = resolve;
        })
    );
    const oldQuery = useEvtxStore.getState().queryChannels(["Application"]);
    await Promise.resolve();
    resolveOld({
      records: [],
      channels: [{ name: "Application", eventCount: 0, sourceType: "live" as const }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    await Promise.resolve();

    invoke.mockImplementationOnce(async () => {
      emitTerminal("System", 0, 0);
      return {
        records: [],
        channels: [{ name: "System", eventCount: 0, sourceType: "live" as const }],
        totalRecords: 0,
        parseErrors: 0,
        errorMessages: [],
      };
    });
    const freshQuery = useEvtxStore.getState().queryChannels(["System"]);
    await freshQuery;
    await oldQuery;

    expect(useEvtxStore.getState().records).toEqual([]);
  });

  it("clears stale data and rejects late batches on an invalid source switch", async () => {
    let oldRequestId: string | undefined;
    let resolveOld: ((value: unknown) => void) | undefined;
    invoke.mockImplementationOnce((_name: string, args: { requestId: string }) => {
      oldRequestId = args.requestId;
      return new Promise((resolve) => {
        resolveOld = resolve;
      });
    });

    const oldQuery = useEvtxStore.getState().queryChannels(["Application"]);
    await Promise.resolve();
    const invalidSwitch = useEvtxStore.getState().enumerateRemoteChannels("bad\0host");
    emitBatch("Application", 0, [streamedRecord("Application")], oldRequestId);
    resolveOld?.(result("Application", []));
    await oldQuery;
    await invalidSwitch;

    const state = useEvtxStore.getState();
    expect(state.records).toEqual([]);
    expect(state.channels).toEqual([]);
    expect(state.sourceMode).toBeNull();
    expect(state.loadError).toBe("Enter a valid remote computer name.");
  });
});
describe("manifest loading", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.getState().reset();
  });

it("preserves source manifest provenance and coverage through manifest loading", async () => {
  const manifest: EventLogSourceManifest = {
    entries: [
      {
        sourceId: "/logs/first/application.evtx",
        path: "/logs/first/Application.evtx",
        kind: "folder",
      },
    ],
    coverage: [
      {
        kind: "missing",
        path: "/logs/second/System.evtx",
        reason: "source path does not exist",
      },
    ],
  };
  invoke.mockResolvedValueOnce({
    records: [
      {
        ...streamedRecord("Application"),
        sourceLabel: "/logs/first/Application.evtx",
      },
    ],
    channels: [{ name: "Application", eventCount: 1, sourceType: { file: "/logs/first/Application.evtx" } }],
    totalRecords: 1,
    parseErrors: 1,
    errorMessages: ["/logs/second/System.evtx: source path does not exist"],
  });

  await useEvtxStore.getState().parseManifest(manifest);

  const state = useEvtxStore.getState();
  expect(state.sourceManifest).toEqual(manifest);
  expect(state.coverageGaps).toContain("/logs/second/System.evtx: source path does not exist");
  expect(state.records[0].sourceLabel).toBe("/logs/first/Application.evtx");
});

it.each([
  ["unmatchedWildcard", "/logs/System-*.evtx", "wildcard did not match any filesystem path"],
  ["wildcardAccessDenied", "/logs/Archive-*.evtx", "archived event-log sources require an elevated process"],
  ["wildcardUnsupported", "/logs/Archive-*.evtx", "archived event-log sources are only available on Windows"],
])("preserves %s through expansion and parsing and displays it once", async (kind, path, reason) => {
  const { expandEventLogSources } = await import("../../lib/commands");
  const { mergeDiagnosisCoverageGaps } = await import("./evtx-coverage");
  const coverage = [{ kind, path, reason }];
  const coverageGaps = [{ kind, source: path, reason }];
  invoke.mockResolvedValueOnce({
    entries: [{ sourceId: "application", path: "/logs/Application.evtx", kind: "file" }],
    coverage,
  });
  const manifest = await expandEventLogSources([
    { path: "/logs/Application.evtx", kind: "file" },
    { path, kind: "wildcard" },
  ]);
  expect(manifest.coverage).toEqual(coverage);

  invoke.mockResolvedValueOnce({
    records: [], channels: [], totalRecords: 0, parseErrors: 1, errorMessages: [`${path}: ${reason}`],
    coverage, coverageGaps,
  });
  await useEvtxStore.getState().parseManifest(manifest);
  const state = useEvtxStore.getState();
  expect(state.coverageDetails).toEqual(coverageGaps);
  expect(state.coverageGaps).toEqual([`${path}: ${reason}`]);
  expect(
    mergeDiagnosisCoverageGaps(
      state.coverageDetails,
      state.sourceManifest?.coverage ?? [],
      state.coverageGaps,
      state.tailCoverageGaps,
    ),
  ).toEqual(coverageGaps);
});

it("preserves typed manifest limits without inferring limits from unmatched prose", async () => {
  const budget = "source manifest record budget of 1000000 records was exhausted; remaining records in this source were omitted";
  const aggregate = "source manifest aggregate byte budget of 536870912 bytes was exhausted; later records/files were omitted";
  const limits = [
    { source: "first.evtx", kind: "limit", reason: budget },
    { source: "second.evtx", kind: "limit", reason: aggregate },
  ];
  const errorMessages = [
    `first.evtx: ${budget}`,
    `second.evtx: ${aggregate}`,
    `second.evtx: ${budget}`,
    `first.evtx: ${aggregate}`,
    "first.evtx: one record was unreadable",
  ];
  invoke.mockResolvedValueOnce({
    records: [], channels: [], totalRecords: 0, parseErrors: errorMessages.length,
    errorMessages, coverageGaps: limits,
  });
  await useEvtxStore.getState().parseManifest({
    entries: [
      { sourceId: "first", path: "first.evtx", kind: "file" },
      { sourceId: "second", path: "second.evtx", kind: "file" },
    ],
    coverage: [],
  });
  const state = useEvtxStore.getState();
  expect(state.coverageDetails).toEqual(limits);
  expect(state.coverageGaps).toEqual(errorMessages);
  expect(mergeDiagnosisCoverageGaps(
    state.coverageDetails, state.sourceManifest?.coverage ?? [], state.coverageGaps, state.tailCoverageGaps,
  )).toEqual([
    ...limits,
    { source: "second.evtx", kind: "record", reason: budget },
    { source: "first.evtx", kind: "record", reason: aggregate },
    { source: "first.evtx", kind: "record", reason: "one record was unreadable" },
  ]);
});

it("keeps manifest coverage visible when manifest parsing rejects", async () => {
  const manifest: EventLogSourceManifest = {
    entries: [{ sourceId: "missing", path: "/logs/missing.evtx", kind: "file" }],
    coverage: [
      {
        kind: "missing",
        path: "/logs/missing.evtx",
        reason: "source path does not exist",
      },
    ],
  };
  invoke.mockRejectedValueOnce(new Error("manifest parse failed"));

  await expect(useEvtxStore.getState().parseManifest(manifest)).rejects.toThrow(
    "manifest parse failed",
  );

  const state = useEvtxStore.getState();
  expect(state.sourceManifest).toEqual(manifest);
  expect(state.coverageGaps).toContain("/logs/missing.evtx: source path does not exist");
  expect(state.loadError).toBe("manifest parse failed");
});
it("isolates stale manifest replies from a newer manifest request", async () => {
  invoke.mockReset();
  let resolveOld!: (value: unknown) => void;
  invoke.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        resolveOld = resolve;
      })
  );
  const oldManifest = {
    entries: [{ sourceId: "old", path: "/logs/old.evtx", kind: "file" as const }],
    coverage: [],
  };
  const freshManifest = {
    entries: [{ sourceId: "fresh", path: "/logs/fresh.evtx", kind: "file" as const }],
    coverage: [],
  };
  const oldLoad = useEvtxStore.getState().parseManifest(oldManifest);
  await Promise.resolve();

  const freshRecord = streamedRecord("Fresh");
  invoke.mockResolvedValueOnce({
    records: [freshRecord],
    channels: [{ name: "Fresh", eventCount: 1, sourceType: { file: "/logs/fresh.evtx" } }],
    totalRecords: 1,
    parseErrors: 0,
    errorMessages: [],
  });
  const freshLoad = useEvtxStore.getState().parseManifest(freshManifest);
  await freshLoad;
  resolveOld({
    records: [{ ...streamedRecord("Old"), sourceLabel: "/logs/old.evtx" }],
    channels: [{ name: "Old", eventCount: 1, sourceType: { file: "/logs/old.evtx" } }],
    totalRecords: 1,
    parseErrors: 0,
    errorMessages: [],
  });
  await oldLoad;

  const state = useEvtxStore.getState();
  expect(state.sourceManifest).toEqual(freshManifest);
  expect(state.records.map((record) => record.channel)).toEqual(["Fresh"]);
  expect(state.loadError).toBeNull();
});
});


describe("live batch delivery through initial and refresh loads", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.setState({
      records: [],
      channels: [],
      coverageGaps: [],
      sourceManifest: null,
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
      remoteMachine: null,
      sourceMode: null,
    });
  });

  it("assembles streamed batches during initial channel enumeration", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_channels") {
        return [{ name: "Application", eventCount: 1, sourceType: "live" }];
      }
      emitBatch("Application", 0, [streamedRecord("Application")]);
      emitTerminal("Application", 1, 1);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().enumerateChannels();

    expect(useEvtxStore.getState().records).toHaveLength(1);
    expect(useEvtxStore.getState().records[0].channel).toBe("Application");
  });

  it("reports an initial-query trailing batch shortfall", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_channels") {
        return [{ name: "Application", eventCount: 2, sourceType: "live" }];
      }
      emitBatch("Application", 0, [streamedRecord("Application")]);
      emitTerminal("Application", 1, 2);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().enumerateChannels();

    expect(useEvtxStore.getState().coverageGaps).toContain(
      "Application: 1 of 2 events did not reach the view"
    );
    expect(useEvtxStore.getState().coverageDetails).toContainEqual({
      source: "Application",
      kind: "limitReached",
      reason: "1 of 2 events did not reach the view",
    });
  });
  it("keeps streamed records while reporting enumeration parse gaps", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_channels") {
        return [{ name: "Application", eventCount: 1, sourceType: "live" }];
      }
      emitBatch("Application", 0, [streamedRecord("Application")]);
      emitTerminal("Application", 1, 1);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 1,
        errorMessages: ["Application: one record was unreadable"],
      };
    });

    await useEvtxStore.getState().enumerateChannels();

    const state = useEvtxStore.getState();
    expect(state.records).toHaveLength(1);
    expect(state.coverageGaps).toContain("Application: one record was unreadable");
    expect(state.loadedChannels.has("Application")).toBe(true);
  });

  it("clears batches left by a failed initial query before retrying", async () => {
    let queryAttempts = 0;
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_channels") {
        return [{ name: "Application", eventCount: 1, sourceType: "live" }];
      }
      queryAttempts += 1;
      if (queryAttempts === 1) {
        emitBatch("Application", 0, [streamedRecord("Application", 99)]);
        throw new Error("transient query failure");
      }
      emitBatch("Application", 0, [streamedRecord("Application")]);
      emitTerminal("Application", 1, 1);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().enumerateChannels();
    await useEvtxStore.getState().enumerateChannels();

    expect(queryAttempts).toBe(2);
    expect(useEvtxStore.getState().records).toHaveLength(1);
    expect(useEvtxStore.getState().records[0].eventRecordId).toBe(0);
  });

  it("assembles streamed batches during refresh", async () => {
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
    });
    invoke.mockImplementation(async () => {
      emitTerminal("Application", 1, 1);
      emitBatch("Application", 0, [streamedRecord("Application")]);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().refreshLoadedChannels();

    expect(useEvtxStore.getState().records).toHaveLength(1);
    expect(useEvtxStore.getState().records[0].channel).toBe("Application");
  });
  it("does not let a superseded enumeration finish a newer load", async () => {
    let oldRequestId: string | undefined;
    let resolveOld!: (value: unknown) => void;
    let resolveFresh!: (value: unknown) => void;
    invoke.mockImplementation((name: string, args: { requestId?: string }) => {
      if (name === "evtx_enumerate_channels") {
        return Promise.resolve([{ name: "Application", eventCount: 1, sourceType: "live" }]);
      }
      if (!oldRequestId) {
        oldRequestId = args.requestId;
        return new Promise((resolve) => {
          resolveOld = resolve;
        });
      }
      return new Promise((resolve) => {
        resolveFresh = resolve;
      });
    });

    const oldLoad = useEvtxStore.getState().enumerateChannels();
    await Promise.resolve();
    await Promise.resolve();

    // The second load has to be a different request to supersede the first: a second call for the
    // same criteria joins the load already running instead of starting another one.
    useEvtxStore.setState({ filterEventIds: "4624" });
    const freshLoad = useEvtxStore.getState().enumerateChannels();
    await Promise.resolve();
    await Promise.resolve();

    emitTerminal("Application", 0, 0, oldRequestId);
    resolveOld({
      records: [],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" as const }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    await oldLoad;

    expect(useEvtxStore.getState().isLoading).toBe(true);

    emitTerminal("Application", 0, 0);
    resolveFresh({
      records: [],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" as const }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    await freshLoad;
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it("preserves a newer query started synchronously by a request subscriber", async () => {
    const reply = deferred<unknown>();
    let systemId: string | undefined;
    invoke.mockImplementation((_name: string, args: { channels: string[]; requestId: string }) => {
      if (args.channels[0] === "System") {
        systemId = args.requestId;
        return reply.promise;
      }
      return result("Application", []);
    });
    let newer: Promise<void> | undefined;
    const unsubscribe = useEvtxStore.subscribe(() => {
      unsubscribe();
      newer = useEvtxStore.getState().queryChannels(["System"]);
    });

    await useEvtxStore.getState().queryChannels(["Application"]);
    if (!newer || !systemId) throw new Error("Subscriber did not start the System query");
    const stillLoading = useEvtxStore.getState().isLoading;
    emitBatch("System", 0, [streamedRecord("System", 99)], systemId);
    emitTerminal("System", 1, 1, systemId);
    reply.resolve({ ...result("System", [], 1), then: undefined, totalRecords: 1 });
    await newer;

    expect(stillLoading).toBe(true);
    expect(useEvtxStore.getState().records.map((record) => record.eventRecordId)).toEqual([99]);
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it("does not let a superseded refresh finish a newer query", async () => {
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
    });
    let resolveOld!: (value: unknown) => void;
    let resolveFresh!: (value: unknown) => void;
    let oldRequestId: string | undefined;
    let freshRequestId: string | undefined;
    let queryCount = 0;
    invoke.mockImplementation((_name: string, args: { requestId: string }) => {
      if (queryCount === 0) oldRequestId = args.requestId;
      else freshRequestId = args.requestId;
      queryCount += 1;
      return new Promise((resolve) => {
        if (queryCount === 1) resolveOld = resolve;
        else resolveFresh = resolve;
      });
    });

    const oldRefresh = useEvtxStore.getState().refreshLoadedChannels();
    await Promise.resolve();
    const freshQuery = useEvtxStore.getState().queryChannels(["System"]);
    await Promise.resolve();

    emitTerminal("Application", 0, 0, oldRequestId);
    resolveOld({
      records: [],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" as const }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    await oldRefresh;

    expect(useEvtxStore.getState().isLoading).toBe(true);

    emitTerminal("System", 0, 0, freshRequestId);
    resolveFresh({
      records: [],
      channels: [{ name: "System", eventCount: 1, sourceType: "live" as const }],
      totalRecords: 0,
      parseErrors: 0,
      errorMessages: [],
    });
    await freshQuery;
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it("reports a refresh trailing batch shortfall and sets loading state", async () => {
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 2, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      loadError: "stale error",
    });
    let loadingAtInvoke = false;
    invoke.mockImplementation(async () => {
      loadingAtInvoke = useEvtxStore.getState().isLoading;
      emitTerminal("Application", 1, 2);
      emitBatch("Application", 0, [streamedRecord("Application")]);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().refreshLoadedChannels();

    expect(loadingAtInvoke).toBe(true);
    expect(useEvtxStore.getState().loadError).toBeNull();
    expect(useEvtxStore.getState().coverageGaps).toContain(
      "Application: 1 of 2 events did not reach the view"
    );
  });
});

describe("a multi-channel query is delivered one channel at a time", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.setState({
      records: [],
      channels: [],
      coverageGaps: [],
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
    });
  });

  function withRecords(channel: string, count: number) {
    const response = {
      records: Array.from({ length: count }, (_, i) => ({
        id: i,
        eventRecordId: i,
        timestamp: "2026-08-11T12:00:00.000Z",
        timestampEpoch: 1_000 + i,
        provider: "P",
        channel,
        eventId: 1,
        level: "information",
        computer: "C",
        message: "m",
        eventData: [],
        rawXml: "<Event/>",
        sourceLabel: "Live",
        mapped: null,
      })),
      channels: [{ name: channel, eventCount: count, sourceType: "live" as const }],
      totalRecords: count,
      parseErrors: 0,
      errorMessages: [],
    };
    queueMicrotask(() => emitTerminal(channel, 0, count));
    return response;
  }

  it("asks for each channel separately rather than all of them at once", async () => {
    // The backend collects a whole request into one vector before replying, so a single request
    // naming every channel holds every event of every channel in memory before anything is shown.
    invoke
      .mockResolvedValueOnce(withRecords("Application", 1))
      .mockResolvedValueOnce(withRecords("System", 1));

    await useEvtxStore.getState().queryChannels(["Application", "System"]);

    expect(invoke).toHaveBeenCalledTimes(2);
    const requested = invoke.mock.calls.map(
      (call) => (call[1] as { channels: string[] }).channels
    );
    expect(requested).toEqual([["Application"], ["System"]]);
  });

  it("keeps the channels that succeeded when one of them fails", async () => {
    // A single request fails as a whole. One unreadable channel used to discard the results of
    // every channel queried alongside it and leave the view empty.
    invoke
      .mockRejectedValueOnce(new Error("access denied"))
      .mockResolvedValueOnce(withRecords("System", 3));

    await useEvtxStore.getState().queryChannels(["Security", "System"]);

    const state = useEvtxStore.getState();
    expect(state.records).toHaveLength(3);
    expect(state.loadedChannels.has("System")).toBe(true);
    expect(state.loadedChannels.has("Security")).toBe(false);
  });

  it("records the unreadable channel as a gap, not only as an error string", async () => {
    // loadError is replaced by the next load. A gap describes the view currently on screen, and
    // events that never arrived look exactly like evidence that nothing happened.
    invoke
      .mockRejectedValueOnce(new Error("access denied"))
      .mockResolvedValueOnce(withRecords("System", 1));

    await useEvtxStore.getState().queryChannels(["Security", "System"]);

    const gaps = useEvtxStore.getState().coverageGaps;
    expect(gaps.some((g) => g.includes("Security") && g.includes("access denied"))).toBe(true);
  });

  it("still reports the failure through loadError", async () => {
    invoke.mockRejectedValueOnce(new Error("access denied"));

    await useEvtxStore.getState().queryChannels(["Security"]);

    expect(useEvtxStore.getState().loadError).toContain("Security");
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it("qualifies manual remote query failures with the host", async () => {
    useEvtxStore.setState({ remoteMachine: "lab-host" });
    invoke.mockRejectedValueOnce(new Error("access denied"));

    await useEvtxStore.getState().queryChannels(["Security"]);

    const state = useEvtxStore.getState();
    expect(state.loadError).toBe("lab-host/Security: access denied");
    expect(state.coverageGaps).toContain("lab-host/Security: query failed (access denied)");
  });
});

describe("the time window reaches the service", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.setState({
      records: [],
      channels: [],
      coverageGaps: [],
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
      timeWindow: "1h",
    });
  });

  const filterOf = (call: number) =>
    (
      invoke.mock.calls[call]?.[1] as {
        filter?: {
          time?: { milliseconds: number };
          eventIds?: unknown[];
          levels?: number[];
        };
      }
    )?.filter;

  it("sends the selected window when a channel is queried", () => {
    invoke.mockResolvedValueOnce(result("Application", []));
    return useEvtxStore
      .getState()
      .queryChannels(["Application"])
      .then(() => {
        expect(filterOf(0)?.time?.milliseconds).toBe(60 * 60 * 1000);
      });
  });

  it("sends it on refresh too", async () => {
    // The window is a server-side predicate and a refresh is the only thing that applies it.
    // Omitting it made the control a no-op: selecting 1h triggered a refresh that then fetched the
    // channel unbounded, so the view filled with events outside the window still shown as selected.
    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().queryChannels(["Application"]);

    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().refreshLoadedChannels();

    expect(filterOf(1)?.time?.milliseconds).toBe(60 * 60 * 1000);
  });

  it("sends no time predicate when the window is all time", async () => {
    useEvtxStore.setState({ timeWindow: "all" });
    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(filterOf(0)?.time).toBeUndefined();
  });
  it("pushes only valid Event ID ranges into the before-load query", async () => {
    useEvtxStore.setState({ filterEventIds: "4624-4626" });
    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(filterOf(0)?.eventIds).toEqual([
      { kind: "range", low: 4624, high: 4626 },
    ]);
  });

  it("pushes selected levels into the before-load query", async () => {
    useEvtxStore.setState({ filterLevels: new Set(["Error", "Warning"]) });
    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(filterOf(0)?.levels).toEqual([2, 3]);
  });
  it("uses one filter snapshot for every channel in a query generation", async () => {
    useEvtxStore.setState({
      sourceMode: "live",
      timeWindow: "1h",
      filterEventIds: "4624",
      filterLevels: new Set(["Error"]),
    });
    const initialResolvers: Array<{
      channel: string;
      resolve: (value: unknown) => void;
    }> = [];
    invoke.mockImplementation((_name: string, args: { channels?: string[] }) => {
      const channel = args.channels?.[0] ?? "";
      if (initialResolvers.length < 2) {
        return new Promise((resolve) => initialResolvers.push({ channel, resolve }));
      }
      return result(channel, []);
    });

    const query = useEvtxStore.getState().queryChannels(["Application", "System"]);
    await Promise.resolve();
    expect(initialResolvers).toHaveLength(2);
    const firstGenerationFilters = invoke.mock.calls.slice(0, 2).map((call) => {
      const filter = (call[1] as { filter?: unknown }).filter;
      return JSON.stringify(filter);
    });

    useEvtxStore.getState().setTimeWindow("all");
    useEvtxStore.getState().setFilterEventIds("4625");
    useEvtxStore.getState().setFilterLevels(new Set(["Warning"]));
    for (const { channel, resolve } of initialResolvers) resolve(result(channel, []));
    await query;

    expect(firstGenerationFilters).toEqual([
      firstGenerationFilters[0],
      firstGenerationFilters[0],
    ]);
    await vi.waitFor(() => expect(invoke.mock.calls.length).toBeGreaterThan(2));
    const laterFilter = filterOf(2);
    expect(laterFilter?.eventIds).toEqual([{ kind: "single", id: 4625 }]);
  });

  it("keeps on-load quick-filter state when a time-window refresh refetches", async () => {
    const quickFilter = {
      mode: "allWords" as const,
      query: "boot failed",
      scope: "visibleColumns" as const,
      action: "hide" as const,
      caseSensitive: true,
      highlight: true,
    };
    useEvtxStore.setState({ quickFilter, timeWindow: "1h" });
    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().queryChannels(["Application"]);

    invoke.mockResolvedValueOnce(result("Application", []));
    await useEvtxStore.getState().refreshLoadedChannels();

    expect(useEvtxStore.getState().quickFilter).toEqual(quickFilter);
  });


  it("reports a malformed gap payload instead of rendering it", async () => {
    // The IPC boundary rejects malformed diagnostics. The store must expose that contract failure
    // as a load gap rather than silently presenting the one valid string as complete coverage.
    invoke.mockImplementationOnce(async () => {
      emitTerminal("Application", 0, 0);
      return {
        records: [],
        channels: [],
        totalRecords: 0,
        parseErrors: 1,
        errorMessages: ["real gap", 42, null],
      };
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    const gaps = useEvtxStore.getState().coverageGaps;
    expect(gaps).toHaveLength(1);
    expect(gaps[0]).toContain("invalid errorMessages at index 1");
    expect(gaps[0]).not.toContain("real gap");
  });
  it("refetches loaded live channels when before-load levels broaden", async () => {
    useEvtxStore.setState({
      sourceMode: "live",
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      filterLevels: new Set(["Error"]),
    });
    invoke.mockResolvedValueOnce(result("Application", []));

    useEvtxStore.getState().setFilterLevels(new Set(["Error", "Information"]));
    await vi.waitFor(() => expect(invoke).toHaveBeenCalled());

    expect(
      invoke.mock.calls.some(
        (call) =>
          (call[1] as { filter?: { levels?: number[] } })?.filter?.levels === undefined
      )
    ).toBe(true);
    await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
  });
  it("restores all levels when toggling off the final active level", () => {
    useEvtxStore.setState({
      sourceMode: null,
      loadedChannels: new Set<string>(),
      filterLevels: new Set(["Error"]),
    });

    useEvtxStore.getState().toggleFilterLevel("Error");

    expect([...useEvtxStore.getState().filterLevels].sort()).toEqual([
      "Critical",
      "Error",
      "Information",
      "Verbose",
      "Warning",
    ]);
  });



  it("keeps latest before-load criteria across rapid commits", async () => {
    useEvtxStore.setState({
      sourceMode: "live",
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
    });
    invoke.mockResolvedValue(result("Application", []));

    useEvtxStore.getState().setFilterLevels(new Set(["Error"]));
    useEvtxStore.getState().setFilterEventIds("4624-4626");
    await vi.waitFor(() => expect(invoke).toHaveBeenCalled());
    await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));

    expect(invoke.mock.calls.length).toBeGreaterThan(0);
    expect(
      invoke.mock.calls.some((call) =>
        JSON.stringify(
          (call[1] as { filter?: { eventIds?: unknown[] } })?.filter?.eventIds
        ).includes('"low":4624')
      )
    ).toBe(true);
  });
  it("ignores stale query results after a newer filter query starts", async () => {
    let resolveOld!: (value: unknown) => void;
    const oldResult = new Promise((resolve) => {
      resolveOld = resolve;
    });
    const fresh = {
      ...result("Application", []),
      records: [streamedRecord("Application", 99)],
    };
    invoke.mockImplementationOnce(() => oldResult).mockResolvedValueOnce(fresh);

    const oldQuery = useEvtxStore.getState().queryChannels(["Application"]);
    const freshQuery = useEvtxStore.getState().queryChannels(["Application"]);
    await freshQuery;
    resolveOld({ ...result("Application", []), records: [streamedRecord("Application", 1)] });
    await oldQuery;

    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([99]);
  });
  it("rejects an old stream batch after a newer request resets the channel", async () => {
    invoke.mockReset();
    useEvtxStore.setState({
      records: [],
      channels: [],
      coverageGaps: [],
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
      selectedRecordId: null,
    });
    let resolveQuery!: (value: unknown) => void;
    const pending = new Promise<unknown>((resolve) => {
      resolveQuery = resolve;
    });
    invoke.mockImplementationOnce(() => pending);

    const query = useEvtxStore.getState().queryChannels(["Application"]);
    await Promise.resolve();
    const latestCall = invoke.mock.calls[invoke.mock.calls.length - 1];
    const requestArgs = latestCall?.[1];
    if (
      requestArgs === null ||
      typeof requestArgs !== "object" ||
      !("requestId" in requestArgs) ||
      typeof requestArgs.requestId !== "string"
    ) {
      throw new Error("query request did not include a request ID");
    }
    const requestId = requestArgs.requestId;
    resetStreamedRecords(["Application"], requestId);
    emitBatch("Application", 0, [streamedRecord("Application", 1)], "old-request");
    emitBatch("Application", 0, [streamedRecord("Application", 2)], requestId);
    emitTerminal("Application", 1, 1, requestId);
    expect(
      drainStreamedRecords("Application", requestId).records.map((item) => item.eventRecordId)
    ).toEqual([2]);
    resolveQuery({
      records: [],
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" as const }],
      totalRecords: 1,
      parseErrors: 0,
      errorMessages: [],
    });
    await query;

    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([2]);
  });
});

describe("records that arrive in batches while the query runs", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.setState({
      records: [],
      channels: [],
      coverageGaps: [],
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
      selectedRecordId: null,
      sourceMode: null,
      remoteMachine: null,
      isLoading: false,
      loadError: null,
    });
  });

  function record(channel: string, epoch: number) {
    return {
      id: 0,
      eventRecordId: epoch,
      timestamp: "2026-08-12T12:00:00.000Z",
      timestampEpoch: epoch,

      provider: "P",
      channel,
      eventId: 1,
      level: "information",
      computer: "C",
      message: "m",
      eventData: [],
      rawXml: "<Event/>",
      sourceLabel: "Live",
      mapped: null,
    };
  }

  /** A reply that streamed everything: it carries the count but none of the records. */
  function streamedReply(channel: string, totalRecords: number) {
    return {
      records: [],
      channels: [{ name: channel, eventCount: totalRecords, sourceType: "live" as const }],
      totalRecords,
      parseErrors: 0,
      errorMessages: [],
    };
  }

  it("assembles the view from batches the reply did not carry", async () => {
    invoke.mockImplementationOnce(async () => {
      emitBatch("System", 0, [record("System", 1), record("System", 2)]);
      emitBatch("System", 1, [record("System", 3)]);
      emitTerminal("System", 2, 3);
      return streamedReply("System", 3);
    });

    await useEvtxStore.getState().queryChannels(["System"]);

    const state = useEvtxStore.getState();
    expect(state.records).toHaveLength(3);
    expect(state.coverageGaps).toEqual([]);
  });
  it("coalesces same-turn batches into one visible records update", async () => {
    let resolveQuery!: (value: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveQuery = resolve;
        })
    );
    const query = useEvtxStore.getState().queryChannels(["System"]);
    await Promise.resolve();
    const latestCall = invoke.mock.calls[invoke.mock.calls.length - 1];
    const requestId = (latestCall?.[1] as { requestId?: string } | undefined)?.requestId;
    if (!requestId) throw new Error("query request did not include a request ID");

    let recordsUpdates = 0;
    const unsubscribe = useEvtxStore.subscribe((state, previous) => {
      if (state.records !== previous.records) recordsUpdates += 1;
    });
    emitBatch("System", 0, [record("System", 3)], requestId);
    emitBatch("System", 1, [record("System", 1)], requestId);
    emitBatch("System", 2, [record("System", 2)], requestId);
    await Promise.resolve();
    unsubscribe();

    expect(recordsUpdates).toBe(1);
    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([1, 2, 3]);

    emitTerminal("System", 3, 3, requestId);
    resolveQuery(streamedReply("System", 3));
    await query;
  });
  it("publishes a long stream geometrically instead of re-sorting every batch", async () => {
    let resolveQuery!: (value: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveQuery = resolve;
        })
    );
    const query = useEvtxStore.getState().queryChannels(["Security"]);
    await Promise.resolve();
    const latestCall = invoke.mock.calls[invoke.mock.calls.length - 1];
    const requestId = (latestCall?.[1] as { requestId?: string } | undefined)?.requestId;
    if (!requestId) throw new Error("query request did not include a request ID");

    const visibleLengths: number[] = [];
    const unsubscribe = useEvtxStore.subscribe((state, previous) => {
      if (state.records !== previous.records) visibleLengths.push(state.records.length);
    });
    for (let sequence = 0; sequence < 8; sequence += 1) {
      emitBatch("Security", sequence, [record("Security", sequence + 1)], requestId);
      await Promise.resolve();
    }
    unsubscribe();

    expect(visibleLengths).toEqual([1, 2, 4, 8]);

    emitTerminal("Security", 8, 8, requestId);
    resolveQuery(streamedReply("Security", 8));
    await query;
    expect(useEvtxStore.getState().records).toHaveLength(8);
  });
  it("retains the unpublished suffix when a streamed query rejects", async () => {
    let rejectQuery!: (reason?: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((_resolve, reject) => {
          rejectQuery = reject;
        })
    );
    const query = useEvtxStore.getState().queryChannels(["Security"]);
    await Promise.resolve();
    const latestCall = invoke.mock.calls[invoke.mock.calls.length - 1];
    const requestId = (latestCall?.[1] as { requestId?: string } | undefined)?.requestId;
    if (!requestId) throw new Error("query request did not include a request ID");

    for (let sequence = 0; sequence < 3; sequence += 1) {
      emitBatch("Security", sequence, [record("Security", sequence + 1)], requestId);
      await Promise.resolve();
    }
    expect(useEvtxStore.getState().records).toHaveLength(2);

    rejectQuery(new Error("access denied"));
    await query;

    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([
      1, 2, 3,
    ]);
    expect(useEvtxStore.getState().coverageGaps).toContain(
      "Security: query failed (access denied)"
    );
    const failure = useEvtxStore.getState().coverageDetails.find(
      (gap) => gap.source === "Security" && gap.kind === "record",
    );
    expect(failure?.reason).toContain("access denied");
    expect(failure?.unreadChannel).toBeUndefined();
  });
  it.each([
    ["equivalent copy", {}, 1],
    ["different original channel", { eventChannel: "Security" }, 2],
    ["missing computer", { computerMissing: true }, 2],
    ["missing descriptor", { eventDescriptorMissing: true }, 2],
    ["missing Event ID versus zero", { eventIdMissing: true }, 2],
  ] as const)("reconciles a numbered forwarded record with a terminal %s", async (_, change, count) => {
    const channel = "ForwardedEvents";
    const first = { ...streamedRecord(channel, 1), eventId: 0, eventChannel: "System" };
    invoke.mockImplementationOnce(async () => {
      emitBatch(channel, 0, [first]);
      emitTerminal(channel, 1, 2);
      return { ...streamedReply(channel, 2), records: [{ ...first, ...change }] };
    });
    await useEvtxStore.getState().queryChannels([channel]);
    expect(useEvtxStore.getState().records).toHaveLength(count);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it("deduplicates an equivalent producerless terminal record after a streamed batch", async () => {
    const streamed = {
      ...record("Application", 0),
      eventRecordId: 0,
      eventRecordIdText: null,
      provider: "",
      rawXml: "<Event><System><EventRecordID /></System></Event>",
    };
    const terminal = { ...streamed };
    invoke.mockImplementationOnce(async () => {
      emitBatch("Application", 0, [streamed]);
      emitTerminal("Application", 1, 2);
      return {
        records: [terminal],
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" as const }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    const state = useEvtxStore.getState();
    expect(state.records).toHaveLength(1);
    expect(state.records[0]?.eventRecordId).toBe(0);
    expect(state.coverageGaps).toEqual([]);
  });

  it("keeps distinct producerless records from the same streamed batch", async () => {
    const first = {
      ...record("Application", 1),
      eventRecordId: 0,
      eventRecordIdText: null,
      rawXml: "<Event><System><EventRecordID /></System><EventData>A</EventData></Event>",
    };
    const second = {
      ...record("Application", 2),
      eventRecordId: 0,
      eventRecordIdText: null,
      rawXml: "<Event><System><EventRecordID /></System><EventData>B</EventData></Event>",
    };
    invoke.mockImplementationOnce(async () => {
      emitBatch("Application", 0, [first, second]);
      emitTerminal("Application", 1, 2);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" as const }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    expect(useEvtxStore.getState().records).toHaveLength(2);
  });

  it("remaps the selected record when an earlier streamed event reorders rows", async () => {
    let resolveQuery!: (value: unknown) => void;
    const pending = new Promise<unknown>((resolve) => {
      resolveQuery = resolve;
    });
    invoke.mockImplementationOnce(() => pending);
    const selected = { ...record("Selection", 100), id: 0 } as unknown as EvtxRecord;
    useEvtxStore.setState({ records: [selected], selectedRecordId: 0 });

    const query = useEvtxStore.getState().queryChannels(["Selection"]);
    await Promise.resolve();
    const latestCall = invoke.mock.calls[invoke.mock.calls.length - 1];
    const requestArgs = latestCall?.[1];
    if (
      requestArgs === null ||
      typeof requestArgs !== "object" ||
      !("requestId" in requestArgs) ||
      typeof requestArgs.requestId !== "string"
    ) {
      throw new Error("query request did not include a request ID");
    }
    const requestId = requestArgs.requestId;
    emitBatch("Selection", 0, [{ ...record("Selection", 1), id: 1 }], requestId);
    emitTerminal("Selection", 1, 1, requestId);
    resolveQuery({
      records: [],
      channels: [{ name: "Selection", eventCount: 1, sourceType: "live" as const }],
      totalRecords: 1,
      parseErrors: 0,
      errorMessages: [],
    });
    await query;

    const state = useEvtxStore.getState();
    expect(state.records.map((item) => item.eventRecordId)).toEqual([1, 100]);
    expect(state.selectedRecordId).toBe(1);
    expect(state.records[state.selectedRecordId ?? -1]?.eventRecordId).toBe(100);
  });
  it("restores sequence order for equal-time batches delivered out of order", async () => {
    invoke.mockImplementationOnce(async () => {
      const first = record("System", 1);
      const second = record("System", 2);
      first.timestampEpoch = second.timestampEpoch = 5_000;
      emitBatch("System", 1, [second]);
      emitBatch("System", 0, [first]);
      emitTerminal("System", 2, 2);
      return streamedReply("System", 2);
    });

    await useEvtxStore.getState().queryChannels(["System"]);

    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([1, 2]);
  });

  it("reports a batch that never arrived instead of showing a short list as complete", async () => {
    invoke.mockImplementationOnce(async () => {
      emitBatch("System", 0, [record("System", 1)]);
      emitBatch("System", 2, [record("System", 3)]);
      emitTerminal("System", 3, 3);
      return streamedReply("System", 3);
    });

    await useEvtxStore.getState().queryChannels(["System"]);

    const gaps = useEvtxStore.getState().coverageGaps;
    expect(gaps.some((g) => g.includes("System") && g.includes("batches"))).toBe(true);
    expect(useEvtxStore.getState().loadedChannels.has("System")).toBe(false);
  });

  it("reports a shortfall against the count the reader sent", async () => {
    invoke.mockImplementationOnce(async () => {
      emitBatch("System", 0, [record("System", 1)]);
      emitTerminal("System", 1, 9);
      return streamedReply("System", 9);
    });

    await useEvtxStore.getState().queryChannels(["System"]);

    const gaps = useEvtxStore.getState().coverageGaps;
    expect(gaps.some((g) => g.includes("8 of 9"))).toBe(true);
    expect(useEvtxStore.getState().loadedChannels.has("System")).toBe(false);
  });

  it.each(["shortfall", "record"])("retains a zero-row Security %s until Security is retried", async (kind) => {
    useEvtxStore.setState({
      sourceMode: "live",
      selectedChannels: new Set(["System", "Security"]),
      coverageDetails: [],
      filterEventIds: "",
    });
    const queried: string[] = [];
    invoke.mockImplementation(async (name: string, args: { channels: string[]; requestId: string }) => {
      if (name !== "evtx_query_channels") return undefined;
      const channel = args.channels[0];
      const firstSecurity = channel === "Security" && !queried.includes(channel);
      queried.push(channel);
      if (firstSecurity && kind === "record") {
        emitTerminal(channel, 0, 0, args.requestId);
        return {
          ...streamedReply(channel, 0),
          coverageGaps: [{ source: channel, kind: "record", reason: "one record was unreadable" }],
        };
      }
      if (!firstSecurity) emitBatch(channel, 0, [streamedRecord(channel, 1)], args.requestId);
      emitTerminal(channel, 1, 1, args.requestId);
      return streamedReply(channel, 1);
    });

    try {
      await useEvtxStore.getState().queryChannels(["System", "Security"]);
      const initial = useEvtxStore.getState();
      expect(initial.loadedChannels).toEqual(new Set(["System"]));
      expect(initial.records.map((row) => row.channel)).toEqual(["System"]);
      const reason = kind === "shortfall" ? "1 of 1 events did not reach the view" : "one record was unreadable";
      expect(initial.coverageDetails).toContainEqual(expect.objectContaining({
        source: "Security", kind: kind === "shortfall" ? "limitReached" : "record", reason,
      }));
      expect(initial.coverageGaps).toContain(`Security: ${reason}`);

      initial.setFilterEventIds("1");
      await vi.waitFor(() => {
        expect(queried.slice(2)).toEqual(["System"]);
        expect(useEvtxStore.getState().isLoading).toBe(false);
      });
      const refreshed = useEvtxStore.getState();
      expect(refreshed.coverageDetails).toEqual(initial.coverageDetails);
      expect(refreshed.coverageGaps).toEqual(initial.coverageGaps);
      expect(refreshed.loadedChannels).toEqual(new Set(["System"]));

      await refreshed.loadSelectedChannels();
      expect(queried.slice(2)).toEqual(["System", "Security"]);
      const retried = useEvtxStore.getState();
      expect(retried.loadedChannels.has("Security")).toBe(true);
      expect(retried.coverageDetails).toEqual([]);
      expect(retried.coverageGaps).toEqual([]);
    } finally {
      useEvtxStore.setState({ filterEventIds: "" });
    }
  });

  it("leaves a channel unloaded when no streamed records arrive", async () => {
    invoke.mockImplementationOnce(async () => {
      emitTerminal("System", 1, 1);
      return streamedReply("System", 1);
    });

    await useEvtxStore.getState().queryChannels(["System"]);

    expect(useEvtxStore.getState().records).toHaveLength(0);
    expect(useEvtxStore.getState().loadedChannels.has("System")).toBe(false);
  });

  it("does not invent a shortfall when the reader omitted its count", async () => {
    invoke.mockImplementationOnce(async () => {
      emitBatch("System", 0, [record("System", 1)]);
      emitTerminal("System", 1, 0);
      const { totalRecords: _ignored, ...reply } = streamedReply("System", 0);
      return reply;
    });

    await useEvtxStore.getState().queryChannels(["System"]);

    expect(useEvtxStore.getState().records).toHaveLength(1);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it("still works when the reader returned the records in the reply instead", async () => {
    invoke.mockImplementationOnce(async () => {
      const response = {
        records: [record("System", 1), record("System", 2)],
        channels: [{ name: "System", eventCount: 2, sourceType: "live" as const }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
      emitTerminal("System", 0, 2);
      return response;
    });

    await useEvtxStore.getState().queryChannels(["System"]);

    expect(useEvtxStore.getState().records).toHaveLength(2);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it("does not count a previous attempt's batches towards a retry", async () => {
    invoke.mockImplementationOnce(async () => {
      emitBatch("System", 0, [record("System", 1)]);
      throw new Error("interrupted");
    });
    await useEvtxStore.getState().queryChannels(["System"]);

    useEvtxStore.setState({ records: [], coverageGaps: [], loadedChannels: new Set<string>() });
    invoke.mockImplementationOnce(async () => {
      emitBatch("System", 0, [record("System", 5)]);
      emitTerminal("System", 1, 1);
      return streamedReply("System", 1);
    });
    await useEvtxStore.getState().queryChannels(["System"]);

    const state = useEvtxStore.getState();
    expect(state.records).toHaveLength(1);
    expect(state.records[0].eventRecordId).toBe(5);
  });

  it("finds the highest batch number without spreading every one", async () => {
    const batches = 200_000;
    invoke.mockImplementationOnce(async () => {
      for (let sequence = 0; sequence < batches; sequence++) {
        emitBatch("Huge", sequence, []);
      }
      emitTerminal("Huge", batches, 0);
      return streamedReply("Huge", 0);
    });

    await useEvtxStore.getState().queryChannels(["Huge"]);

    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it("does not leave the workspace stuck loading when a reply is unreadable", async () => {
    invoke.mockImplementationOnce(async () => {
      emitTerminal("Application", 0, 0);
      return { records: null, channels: [] };
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    const state = useEvtxStore.getState();
    expect(state.isLoading).toBe(false);
    expect(state.loadError).toContain("Application");
    expect(state.coverageGaps.some((g) => g.includes("Application"))).toBe(true);
  });
  it("waits for a terminal-before-batch stream to drain before acknowledging it", async () => {
    let resolveReply!: (value: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveReply = () => resolve(streamedReply("Race", 1));
        })
    );

    const query = useEvtxStore.getState().queryChannels(["Race"]);
    await Promise.resolve();
    emitTerminal("Race", 1, 1);
    emitBatch("Race", 0, [record("Race", 1)]);
    resolveReply(undefined);
    await query;

    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([1]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it.each(["failed", "delivered", "unrelated"])("handles a %s terminal notification", async (delivery) => {
    vi.useFakeTimers();
    try {
      const channel = "System";
      const gap = { source: channel, kind: "limitReached", reason: "Query diagnostic" };
      invoke.mockImplementationOnce((_name, { requestId }: { requestId: string }) => ({
        ...streamedReply(channel, 3),
        coverageGaps: [gap],
        undeliveredTerminals: delivery === "delivered" ? [] : [{
          requestId: delivery === "failed" ? requestId : "other",
          channel, sequenceCount: 2, totalRecords: 3,
        }],
      }));
      const query = useEvtxStore.getState().queryChannels([channel]);
      await vi.advanceTimersByTimeAsync(5);
      expect(useEvtxStore.getState().isLoading).toBe(true);
      emitBatch(channel, 0, [record(channel, 1)]);
      await vi.advanceTimersByTimeAsync(25);
      expect(useEvtxStore.getState().isLoading).toBe(delivery !== "failed");
      if (delivery !== "failed") {
        emitTerminal(channel, 2, 3);
        await vi.advanceTimersByTimeAsync(30);
      }
      await query;
      const state = useEvtxStore.getState();
      expect(state.records.map((row) => row.eventRecordId)).toEqual([1]);
      expect(state.coverageDetails).toEqual(expect.arrayContaining([
        gap,
        { source: channel, kind: "limitReached", reason: "1 batches of events were not received" },
        { source: channel, kind: "limitReached", reason: "2 of 3 events did not reach the view" },
      ]));
      expect(state.loadedChannels.has(channel)).toBe(false);
    } finally {
      useEvtxStore.getState().reset();
      vi.useRealTimers();
    }
  });

  it("reconciles a reply-before-terminal stream without using the reply as proof of coverage", async () => {
    let resolveReply!: (value: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveReply = resolve;
        })
    );

    const query = useEvtxStore.getState().queryChannels(["Race"]);
    await Promise.resolve();
    resolveReply(streamedReply("Race", 1));
    await Promise.resolve();
    emitTerminal("Race", 1, 1);
    emitBatch("Race", 0, [record("Race", 1)]);
    await query;

    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });
  it("retains a batch delivered during the terminal grace window", async () => {
    let resolveReply!: (value: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveReply = resolve;
        })
    );

    const query = useEvtxStore.getState().queryChannels(["Delayed"]);
    await Promise.resolve();
    emitTerminal("Delayed", 1, 1);
    resolveReply(streamedReply("Delayed", 1));
    await new Promise((resolve) => setTimeout(resolve, 5));
    emitBatch("Delayed", 0, [record("Delayed", 1)]);
    await query;

    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([1]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it("accepts event-delivery lag after reply and terminal while the consumer is draining", async () => {
    let resolveReply!: (value: unknown) => void;
    invoke.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveReply = resolve;
        })
    );

    const query = useEvtxStore.getState().queryChannels(["Race"]);
    await Promise.resolve();
    emitTerminal("Race", 2, 2);
    resolveReply(streamedReply("Race", 2));
    await Promise.resolve();
    emitBatch("Race", 0, [record("Race", 1)]);
    emitBatch("Race", 1, [record("Race", 2)]);
    await query;

    expect(useEvtxStore.getState().records.map((item) => item.eventRecordId)).toEqual([1, 2]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it.each([1, 100])("remaps selection when a query merge inserts producer ID %i", async (recordId) => {
    const selected: EvtxRecord = {
      ...record("Selection", 100), id: 1, message: "Selected event",
      level: "Information", mapped: undefined,
    };
    useEvtxStore.setState({ records: [selected], selectedRecordId: 1 });
    invoke.mockImplementationOnce(async () => {
      emitTerminal("Selection", 0, 2);
      return {
        records: [{ ...record("Selection", recordId), id: 0, timestampEpoch: 1 }],
        channels: [{ name: "Selection", eventCount: 2, sourceType: "live" as const }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().queryChannels(["Selection"]);

    const state = useEvtxStore.getState();
    expect(state.records.map((item) => item.eventRecordId)).toEqual([recordId, 100]);
    expect(state.records[state.selectedRecordId ?? -1]?.message).toBe("Selected event");
  });

  it("remaps selection when enumerate merges a refreshed channel", async () => {
    const selected = { ...record("Application", 100), id: 1 } as unknown as EvtxRecord;
    useEvtxStore.setState({ records: [selected], selectedRecordId: 1 });
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_channels") {
        return [{ name: "Application", eventCount: 2, sourceType: "live" as const }];
      }
      emitTerminal("Application", 0, 2);
      return {
        records: [
          { ...record("Application", 1), id: 0 },
          selected,
        ],
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" as const }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().enumerateChannels();

    const state = useEvtxStore.getState();
    expect(state.records[state.selectedRecordId ?? -1]?.eventRecordId).toBe(100);
  });

  it.each([
    ["select", "batch"],
    ["clear", "batch"],
    ["select", "reply"],
    ["clear", "reply"],
  ])("honors an explicit %s during refresh when the old row returns in a %s", async (action, via) => {
    const original = { ...streamedRecord("Application", 42), id: 0, timestampEpoch: 1_042 };
    const newer = { ...original, timestampEpoch: original.timestampEpoch + 1, message: "Selected event" };
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      records: [original],
      selectedRecordId: 0,
    });
    const reply = deferred<unknown>();
    invoke.mockReturnValueOnce(reply.promise);
    const refresh = useEvtxStore.getState().refreshLoadedChannels();
    await Promise.resolve();
    emitBatch("Application", 0, [newer]);
    await Promise.resolve();

    const visible = useEvtxStore.getState();
    expect(visible.records).toEqual([newer]);
    expect(visible.selectedRecordId).toBeNull();
    visible.setSelectedRecordId(action === "select" ? newer.id : null);

    if (via === "batch") {
      emitBatch("Application", 1, [{ ...original }]);
      await Promise.resolve();
    }
    const beforeReply = useEvtxStore.getState().selectedRecordId;
    emitTerminal("Application", via === "batch" ? 2 : 1, 2);
    reply.resolve({ ...streamedReply("Application", 2), records: via === "reply" ? [{ ...original }] : [] });
    await refresh;

    const state = useEvtxStore.getState();
    expect(state.records.map((row) => row.message)).toEqual([original.message, newer.message]);
    const expected = action === "select" ? 1 : null;
    if (via === "batch") expect(beforeReply).toBe(expected);
    expect(state.selectedRecordId).toBe(expected);
  });

  it("keeps the pending selection until its channel finishes enumeration", async () => {
    const selected = streamedRecord("System", 100);
    const channels = ["Application", "System"].map((name) => ({
      name, eventCount: 1, sourceType: "live" as const,
    }));
    useEvtxStore.setState({ records: [selected], selectedRecordId: selected.id });
    const system = deferred<void>();
    invoke.mockImplementation(async (command: string, args: { channels: string[]; requestId: string }) => {
      if (command === "evtx_enumerate_channels") return channels;
      const [channel] = args.channels;
      if (channel === "System") await system.promise;
      emitTerminal(channel, 0, 1, args.requestId);
      const row = channel === "System" ? selected : streamedRecord(channel, 1);
      return { ...streamedReply(channel, 1), records: [row] };
    });
    const loading = useEvtxStore.getState().enumerateChannels();
    await vi.waitFor(() => expect(useEvtxStore.getState().loadedChannels.has("Application")).toBe(true));
    system.resolve();
    await loading;
    const state = useEvtxStore.getState();
    expect(state.records[state.selectedRecordId ?? -1]?.channel).toBe("System");
  });

  it.each([
    { other: ["", "m"], selected: ["m", ""] },
    { other: null, selected: [] },
    { other: undefined, selected: [] },
  ])("restores insertion strings $selected separately from $other on refresh", async ({ other, selected }) => {
    const base = streamedRecord("Application", 42);
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      records: [{ ...base, id: 0, insertionStrings: selected }],
      selectedRecordId: 0,
    });
    invoke.mockImplementationOnce(async () => {
      emitBatch("Application", 0, [
        { ...base, id: 0, insertionStrings: other },
        { ...base, id: 1, insertionStrings: [...selected] },
      ]);
      emitTerminal("Application", 1, 3);
      const copy = {
        ...base, id: 99, insertionStrings: [...selected],
        mapped: [{ property: "Data", text: "m", complete: true }],
      };
      return { ...streamedReply("Application", 3), records: [copy] };
    });

    await useEvtxStore.getState().refreshLoadedChannels();

    const state = useEvtxStore.getState();
    expect(state.records.map((row) => row.insertionStrings)).toEqual([other, selected]);
    expect(state.selectedRecordId).toBe(1);
    expect(state.coverageGaps).toEqual([]);
  });

  it("remaps selection when refresh merges a replacement channel", async () => {
    const selected = { ...record("Application", 100), id: 1 } as unknown as EvtxRecord;
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 2, sourceType: "live" as const }],
      loadedChannels: new Set(["Application"]),
      records: [selected],
      selectedRecordId: 1,
    });
    invoke.mockImplementationOnce(async () => {
      emitTerminal("Application", 0, 2);
      return {
        records: [
          { ...record("Application", 1), id: 0 },
          selected,
        ],
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" as const }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().refreshLoadedChannels();

    const state = useEvtxStore.getState();
    expect(state.records[state.selectedRecordId ?? -1]?.eventRecordId).toBe(100);
  });

  it.each([1, 2])("counts only producerless occurrences when refreshing selection %i", async (selectedRecordId) => {
    const numbered: EvtxRecord = {
      ...record("Application", 10), level: "Information", mapped: undefined,
    };
    const first = { ...numbered, id: 1, eventRecordId: 0, eventRecordIdText: null };
    const records = [numbered, first, { ...first, id: 2 }];
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 3, sourceType: "live" }],
      loadedChannels: new Set(["Application"]),
      records,
      selectedRecordId,
    });
    invoke.mockImplementationOnce(async () => {
      emitBatch("Application", 0, [record("Application", 1), ...records.map((row) => ({ ...row }))]);
      emitTerminal("Application", 1, 4);
      return streamedReply("Application", 4);
    });

    await useEvtxStore.getState().refreshLoadedChannels();

    const state = useEvtxStore.getState();
    expect(state.records.map((row) => row.eventRecordId)).toEqual([1, 10, 0, 0]);
    expect(state.selectedRecordId).toBe(selectedRecordId + 1);
  });

  it("preserves a selected producer-less row when refresh returns a clone", async () => {
    const selected = {
      ...record("Application", 0),
      id: 1,
      eventRecordIdText: null,
      provider: "",
      rawXml: "<Event><System><EventRecordID /></System></Event>",
    } as unknown as EvtxRecord;
    useEvtxStore.setState({
      channels: [{ name: "Application", eventCount: 1, sourceType: "live" as const }],
      loadedChannels: new Set(["Application"]),
      records: [selected],
      selectedRecordId: 1,
    });
    invoke.mockImplementationOnce(async () => {
      emitTerminal("Application", 1, 1);
      return {
        records: [{ ...selected, id: 0 }],
        channels: [{ name: "Application", eventCount: 1, sourceType: "live" as const }],
        totalRecords: 1,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().refreshLoadedChannels();

    const state = useEvtxStore.getState();
    expect(state.selectedRecordId).toBe(0);
    expect(state.records[state.selectedRecordId ?? -1]?.rawXml).toBe(
      "<Event><System><EventRecordID /></System></Event>"
    );
  });
  it("preserves exact large IDs, source boundaries, and distinct missing-ID XML records", async () => {
    const largeId = {
      ...record("Application", 10),
      eventRecordId: Number("9007199254740993"),
      eventRecordIdText: "9007199254740993",
      sourceLabel: "Live",
    };
    const secondLargeId = {
      ...largeId,
      eventRecordIdText: "9007199254740994",
    };
    const firstSource = { ...record("Application", 20), eventRecordId: 55, sourceLabel: "one.evtx" };
    const secondSource = { ...firstSource, sourceLabel: "two.evtx" };
    const firstMissing = {
      ...record("Application", 30),
      eventRecordId: 0,
      eventRecordIdText: null,
      rawXml: "<Event><Provider Name=\"one\" /></Event>",
    };
    const secondMissing = {
      ...firstMissing,
      rawXml: "<Event><Provider Name=\"two\" /></Event>",
    };
    invoke.mockImplementationOnce(async () => {
      emitTerminal("Application", 0, 7);
      return {
        records: [
          largeId,
          secondLargeId,
          firstSource,
          secondSource,
          firstMissing,
          secondMissing,
          { ...largeId },
        ],
        channels: [{ name: "Application", eventCount: 7, sourceType: "live" as const }],
        totalRecords: 7,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    const records = useEvtxStore.getState().records;
    expect(records).toHaveLength(6);
    expect(records.map((item) => item.eventRecordIdText)).toEqual(
      expect.arrayContaining(["9007199254740993", "9007199254740994"])
    );
    expect(records.filter((item) => item.eventRecordId === 55)).toHaveLength(2);
    expect(records.filter((item) => item.eventRecordId === 0)).toHaveLength(2);
  });

  it("reconciles overlapping numbered copies without serializing event payloads", async () => {
    const payload = "overlap-payload-".repeat(256);
    const rows = Array.from({ length: 32 }, (_, index) => ({
      ...streamedRecord("Application", index + 1),
      message: payload,
      eventData: [{ name: "Data", value: payload }],
      rawXml: `<Event><EventData>${payload}</EventData></Event>`,
    }));
    const copies = rows.map((row) => ({
      ...row,
      eventData: row.eventData.map((field) => ({ ...field })),
    }));
    invoke.mockImplementationOnce(async () => {
      emitBatch("Application", 0, rows);
      emitTerminal("Application", 1, rows.length + copies.length);
      return { ...streamedReply("Application", rows.length + copies.length), records: copies };
    });

    const stringify = vi.spyOn(JSON, "stringify");
    let serializedPayload = false;
    try {
      await useEvtxStore.getState().queryChannels(["Application"]);
      serializedPayload = stringify.mock.results.some(
        ({ value }) => typeof value === "string" && value.includes(payload)
      );
    } finally {
      stringify.mockRestore();
    }
    const state = useEvtxStore.getState();
    expect(state.records.map((row) => row.eventRecordId)).toEqual(rows.map((row) => row.eventRecordId));
    expect(state.coverageGaps).toEqual([]);
    expect(serializedPayload).toBe(false);
  });

  it("deduplicates equivalent numeric and textual producer IDs without a false shortfall", async () => {
    const numeric = { ...record("Application", 42), eventRecordIdText: undefined };
    const textual = { ...numeric, eventRecordIdText: "00042" };
    invoke.mockImplementationOnce(async () => {
      emitBatch("Application", 0, [numeric]);
      emitTerminal("Application", 1, 2);
      return {
        records: [textual],
        channels: [{ name: "Application", eventCount: 2, sourceType: "live" as const }],
        totalRecords: 2,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    const state = useEvtxStore.getState();
    expect(state.records).toHaveLength(1);
    expect(state.records[0].eventRecordId).toBe(42);
    expect(state.coverageGaps).toEqual([]);
  });

  it("keeps distinct events with the same producer ID while reconciling a transport copy", async () => {
    const later = { ...record("Application", 42), timestampEpoch: 2000, message: "Later event" };
    const earlier = { ...later, timestampEpoch: 1000, message: "Earlier event" };
    const sameInstant = { ...later, message: "Second event at the same instant" };
    invoke.mockImplementationOnce(async () => {
      emitBatch("Application", 0, [later, sameInstant]);
      emitTerminal("Application", 1, 4);
      return {
        records: [earlier, { ...later, id: 99, eventRecordIdText: "00042" }],
        channels: [{ name: "Application", eventCount: 4, sourceType: "live" as const }],
        totalRecords: 4,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().queryChannels(["Application"]);

    const state = useEvtxStore.getState();
    expect(state.records.map((item) => item.message)).toEqual([
      "Earlier event",
      "Later event",
      "Second event at the same instant",
    ]);
    expect(state.coverageGaps).toEqual([]);
  });
});
describe("remote event sources", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.setState({
      records: [],
      channels: [],
      coverageGaps: [],
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
      remoteMachine: null,
    });
  });

  it.each(["generation", "reset", "normalized", "local switch"])("preserves a newer remote enumeration started during %s publication", async (phase) => {
    useEvtxStore.setState({ remoteMachine: "prior-host", isLoading: false });
    invoke.mockResolvedValue([]);
    let newer: Promise<void> | undefined;
    const unsubscribe = useEvtxStore.subscribe((state, previous) => {
      const changed = phase === "generation"
        ? state.loadGeneration !== previous.loadGeneration
        : phase === "normalized"
          ? state.remoteMachine === "old-host"
          : previous.remoteMachine === "prior-host" && state.remoteMachine === null;
      if (!changed) return;
      unsubscribe();
      newer = state.enumerateRemoteChannels("new-host");
    });
    try {
      if (phase === "local switch") {
        await useEvtxStore.getState().enumerateLocalChannels();
      } else {
        await useEvtxStore.getState().enumerateRemoteChannels("old-host");
      }
      if (!newer) throw new Error("Subscriber did not start the newer enumeration");
      await newer;
    } finally {
      unsubscribe();
    }
    expect(invoke.mock.calls.filter(([name]) => name === "evtx_enumerate_remote_channels"))
      .toEqual([["evtx_enumerate_remote_channels", { machine: "new-host" }]]);
    expect(useEvtxStore.getState()).toMatchObject({
      remoteMachine: "new-host",
      isLoading: false,
      coverageGaps: ["new-host: remote source is empty (no channels available)"],
    });
  });

  it("uses the remote command with only a machine name and preserves remote provenance", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_remote_channels") {
        return [{ name: "Application", eventCount: 0, sourceType: { remote: { machine: "lab-host" } } }];
      }
      emitTerminal("Application", 0, 0);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 0, sourceType: { remote: { machine: "lab-host" } } }],
        totalRecords: 0,
        parseErrors: 0,
        errorMessages: [],
      };
    });

    await useEvtxStore.getState().enumerateRemoteChannels("lab-host");

    expect(invoke).toHaveBeenCalledWith("evtx_enumerate_remote_channels", { machine: "lab-host" });
    expect(invoke).toHaveBeenCalledWith(
      "evtx_query_remote_channels",
      expect.objectContaining({
        machine: "lab-host",
        channels: ["Application"],
      })
    );
    expect(useEvtxStore.getState().channels[0]?.sourceType).toEqual({
      remote: { machine: "lab-host" },
    });
    expect(useEvtxStore.getState().remoteMachine).toBe("lab-host");
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it("canonicalizes UNC remote names in empty-source coverage", async () => {
    invoke.mockResolvedValueOnce([]);

    await useEvtxStore.getState().enumerateRemoteChannels("\\\\lab-host");

    expect(invoke).toHaveBeenCalledWith("evtx_enumerate_remote_channels", {
      machine: "lab-host",
    });
    expect(useEvtxStore.getState().remoteMachine).toBe("lab-host");
    expect(useEvtxStore.getState().coverageGaps).toEqual([
      "lab-host: remote source is empty (no channels available)",
    ]);
  });

  it.each(["lab\0host", "\\\\\tlab-host", "\\\\\u0085lab-host", "\\\\  ", "LAB-A/extra", "\\\\LAB-A\\extra"])(
    "rejects an invalid remote machine before IPC (%j)",
    async (machine) => {
      await useEvtxStore.getState().enumerateRemoteChannels(machine);

      expect(invoke).not.toHaveBeenCalled();
      expect(useEvtxStore.getState().remoteMachine).toBeNull();
      expect(useEvtxStore.getState().loadError).toBe("Enter a valid remote computer name.");
    },
  );

  it.each([
    { kind: "accessDenied", reason: "EvtOpenChannelEnum: Accès refusé (5)" },
    { kind: "accessDenied", reason: "Zugriff verweigert (1314)" },
    { kind: "record", reason: "access denied" },
  ] as const)("uses typed remote enumeration coverage for $reason", async ({ kind, reason }) => {
    const machine = "2001:db8::1";
    invoke.mockRejectedValueOnce({ kind, reason });
    await useEvtxStore.getState().enumerateRemoteChannels(machine);

    const state = useEvtxStore.getState();
    const expected = { source: machine, remoteMachine: machine, kind, reason };
    expect(state.loadError).toContain(reason);
    expect(state.coverageGaps).toEqual([`${machine}: ${reason}`]);
    expect(state.coverageDetails).toEqual([expected]);
    expect(mergeDiagnosisCoverageGaps(
      state.coverageDetails, [], state.coverageGaps, state.tailCoverageGaps,
    )).toEqual([expected]);
  });

  it("never infers remote enumeration refusal from an untyped exception", async () => {
    invoke.mockRejectedValueOnce(new Error("access denied"));
    await useEvtxStore.getState().enumerateRemoteChannels("lab-host");
    expect(useEvtxStore.getState().coverageDetails).toEqual([{
      source: "lab-host", remoteMachine: "lab-host", kind: "record", reason: "access denied",
    }]);
  });

  it("clears local data before a failed remote source switch", async () => {
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: null,
      channels: [{ name: "Application", eventCount: 3, sourceType: "live" }],
      records: [{ ...streamedRecord("Application"), id: 0 }],
    });
    invoke.mockRejectedValueOnce({ kind: "accessDenied", reason: "remote source access denied (access denied)" });

    await useEvtxStore.getState().enumerateRemoteChannels("lab-host");

    const state = useEvtxStore.getState();
    expect(state.remoteMachine).toBe("lab-host");
    expect(state.channels).toEqual([]);
    expect(state.records).toEqual([]);
    expect(state.coverageGaps).toEqual([
      "lab-host: remote source access denied (access denied)",
    ]);
  });

  it("qualifies remote enumeration denial once without inventing a channel", async () => {
    const machine = "LAB-REDACTION-Q7";
    const reason = `remote source access denied (${machine}, error 5)`;
    invoke.mockRejectedValueOnce({ kind: "accessDenied", reason });

    await useEvtxStore.getState().enumerateRemoteChannels(machine);

    const state = useEvtxStore.getState();
    expect(state.records).toEqual([]);
    expect(state.coverageGaps).toEqual([`${machine}: ${reason}`]);
    expect(mergeDiagnosisCoverageGaps(
      state.coverageDetails, [], state.coverageGaps, state.tailCoverageGaps,
    )).toEqual([{ source: machine, remoteMachine: machine, kind: "accessDenied", reason }]);
  });

  it("records remote enumeration denial or unavailability as coverage", async () => {
    invoke.mockRejectedValueOnce({ kind: "record", reason: "remote source unavailable (error 53)" });

    await useEvtxStore.getState().enumerateRemoteChannels("lab-host");

    expect(useEvtxStore.getState().coverageGaps).toEqual([
      "lab-host: remote source unavailable (error 53)",
    ]);
    expect(useEvtxStore.getState().loadError).toContain("remote source unavailable");
  });

  it("keeps denied remote sources distinct from an empty source", async () => {
    invoke.mockImplementationOnce(async () => {
      emitTerminal("Security", 0, 0);
      return {
        records: [],
        channels: [
          {
            name: "Security",
            eventCount: 0,
            sourceType: { remote: { machine: "lab-host" } },
          },
        ],
        totalRecords: 0,
        parseErrors: 1,
        errorMessages: ["lab-host/Security: access denied"],
      };
    });

    useEvtxStore.setState({
      remoteMachine: "lab-host",
      channels: [
        {
          name: "Security",
          eventCount: 0,
          sourceType: { remote: { machine: "lab-host" } },
        },
      ],
    });
    await useEvtxStore.getState().queryChannels(["Security"]);


    const state = useEvtxStore.getState();
    expect(state.channels).toHaveLength(1);
    expect(state.channels[0]?.eventCount).toBe(0);
    expect(state.coverageGaps).toEqual(["lab-host/Security: access denied"]);
  });
  it.each([
    ["enumerate", "rejected"],
    ["manual", "rejected"],
    ["manual", "malformed"],
    ["refresh", "rejected"],
    ["refresh", "malformed"],
  ] as const)("retains the remote diagnosis owner after a %s query is %s", async (path, failure) => {
    const machine = "lab-host";
    const channel = "Security";
    const channels = [{ name: channel, eventCount: 0, sourceType: { remote: { machine } } }];
    useEvtxStore.setState({
      sourceMode: "live",
      remoteMachine: machine,
      channels,
      loadedChannels: new Set(path === "refresh" ? [channel] : []),
      coverageDetails: [],
      tailCoverageGaps: [],
    });
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_remote_channels") return channels;
      if (name !== "evtx_query_remote_channels") return undefined;
      if (failure === "rejected") throw new Error("access denied");
      emitTerminal(channel, 0, 0);
      return { records: [], channels, totalRecords: 0, parseErrors: 1, errorMessages: ["real gap", 42] };
    });

    if (path === "enumerate") await useEvtxStore.getState().enumerateRemoteChannels(machine);
    else if (path === "refresh") await useEvtxStore.getState().refreshLoadedChannels();
    else await useEvtxStore.getState().queryChannels([channel]);

    const state = useEvtxStore.getState();
    expect(state.records).toEqual([]);
    const reason = failure === "rejected" ? "access denied" : "invalid errorMessages at index 1";
    expect(state.loadError).toContain(reason);
    expect(mergeDiagnosisCoverageGaps(
      state.coverageDetails, [], state.coverageGaps, state.tailCoverageGaps,
    )).toEqual([expect.objectContaining({
      source: "lab-host/Security", remoteMachine: machine, reason: expect.stringContaining(reason),
    })]);
  });

  it("records a denied core channel during remote enumeration", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_remote_channels") {
        return [
          {
            name: "Security",
            eventCount: 0,
            sourceType: { remote: { machine: "lab-host" } },
          },
        ];
      }
      throw new Error("access denied");
    });

    await useEvtxStore.getState().enumerateRemoteChannels("lab-host");

    const state = useEvtxStore.getState();
    expect(state.coverageGaps).toHaveLength(1);
    expect(state.coverageGaps).toContain("lab-host/Security: query failed (access denied)");
    expect(state.loadError).toBe("lab-host/Security: access denied");
    expect(state.sourceMode).toBeNull();
    expect(state.records).toEqual([]);
  });

  it("does not mark an error result as a loaded remote channel", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_remote_channels") {
        return [
          {
            name: "Security",
            eventCount: 0,
            sourceType: { remote: { machine: "lab-host" } },
          },
        ];
      }
      emitTerminal("Security", 0, 0);
      return {
        records: [],
        channels: [
          {
            name: "Security",
            eventCount: 0,
            sourceType: { remote: { machine: "lab-host" } },
          },
        ],
        totalRecords: 0,
        parseErrors: 1,
        errorMessages: ["lab-host/Security: access denied"],
      };
    });

    await useEvtxStore.getState().enumerateRemoteChannels("lab-host");

    const state = useEvtxStore.getState();
    expect(state.loadedChannels.size).toBe(0);
    expect(state.sourceMode).toBeNull();
    expect(state.coverageGaps).toContain("lab-host/Security: access denied");
  });
  it.each(["manual", "filter"])("keeps an unqueried remote refusal through a %s refresh", async (mode) => {
    const machine = "lab-host";
    const metadata = (name: string) => ({ name, eventCount: 0, sourceType: { remote: { machine } } });
    const gap = { source: "lab-host/Security", kind: "accessDenied", unreadChannel: "Security", reason: "Windows error 5" };
    const owned = { ...gap, remoteMachine: machine };
    const reads: string[] = [];
    let denied = true;
    useEvtxStore.setState({ timeWindow: "1h" });
    invoke.mockImplementation(async (name: string, args: { channels: string[]; requestId: string }) => {
      if (name === "evtx_enumerate_remote_channels") return [metadata("Application"), metadata("Security")];
      if (name !== "evtx_query_remote_channels") return undefined;
      reads.push(...args.channels);
      const [channel] = args.channels;
      emitTerminal(channel, 0, 0, args.requestId);
      const coverageGaps = denied && channel === "Security" ? [gap] : [];
      return { records: [], channels: [metadata(channel)], totalRecords: 0, parseErrors: coverageGaps.length, errorMessages: [], coverageGaps };
    });
    await useEvtxStore.getState().enumerateRemoteChannels(machine);
    expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(["Application"]));
    expect(useEvtxStore.getState().coverageDetails).toEqual([owned]);
    reads.length = 0;
    if (mode === "manual") await useEvtxStore.getState().refreshLoadedChannels();
    else {
      useEvtxStore.getState().setTimeWindow("all");
      await vi.waitFor(() => expect(reads.length).toBeGreaterThan(0));
      await vi.waitFor(() => expect(useEvtxStore.getState().isLoading).toBe(false));
    }
    const state = useEvtxStore.getState();
    expect(reads).toEqual(["Application"]);
    expect(state.selectedChannels.has("Security")).toBe(true);
    expect(state.loadedChannels).toEqual(new Set(["Application"]));
    expect(state.coverageDetails).toEqual([owned]);
    expect(state.coverageGaps).toEqual(["lab-host/Security: Windows error 5"]);
    denied = false;
    await state.loadSelectedChannels();
    expect(reads).toEqual(["Application", "Security"]);
    expect(useEvtxStore.getState().loadedChannels.has("Security")).toBe(true);
    expect(useEvtxStore.getState().coverageDetails).toEqual([]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
  });

  it("preserves successful remote channels when another core channel is denied", async () => {
    invoke.mockImplementation(async (name: string, args?: { channels?: string[] }) => {
      if (name === "evtx_enumerate_remote_channels") {
        return [
          { name: "Application", eventCount: 0, sourceType: { remote: { machine: "lab-host" } } },
          { name: "Security", eventCount: 0, sourceType: { remote: { machine: "lab-host" } } },
        ];
      }
      if (args?.channels?.[0] === "Application") {
        emitTerminal("Application", 0, 0);
        return {
          records: [],
          channels: [
            {
              name: "Application",
              eventCount: 0,
              sourceType: { remote: { machine: "lab-host" } },
            },
          ],
          totalRecords: 0,
          parseErrors: 0,
          errorMessages: [],
        };
      }
      throw new Error("access denied");
    });

    await useEvtxStore.getState().enumerateRemoteChannels("lab-host");

    const state = useEvtxStore.getState();
    expect(state.sourceMode).toBe("live");
    expect(state.channels.map((channel) => channel.name)).toEqual(["Application", "Security"]);
    expect(state.coverageGaps).toContain("lab-host/Security: query failed (access denied)");
  });

  it("keeps local source selection local after a remote attempt", async () => {
    invoke.mockImplementation(async (name: string) => {
      if (name === "evtx_enumerate_channels") {
        return [{ name: "Application", eventCount: 0, sourceType: "live" }];
      }
      emitTerminal("Application", 0, 0);
      return {
        records: [],
        channels: [{ name: "Application", eventCount: 0, sourceType: "live" }],
        totalRecords: 0,
        parseErrors: 0,
        errorMessages: [],
      };
    });
    useEvtxStore.setState({ remoteMachine: "stale-remote" });

    await useEvtxStore.getState().enumerateLocalChannels();

    expect(invoke).toHaveBeenCalledWith("evtx_enumerate_channels");
    expect(useEvtxStore.getState().remoteMachine).toBeNull();
  });

  it("represents an empty remote source as coverage instead of local live data", async () => {
    invoke.mockResolvedValueOnce([]);

    await useEvtxStore.getState().enumerateRemoteChannels("empty-host");

    expect(useEvtxStore.getState().channels).toEqual([]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([
      "empty-host: remote source is empty (no channels available)",
    ]);
    expect(useEvtxStore.getState().remoteMachine).toBe("empty-host");
    expect(useEvtxStore.getState().sourceMode).toBeNull();
  });

  it("loads a thousand selected channels with bounded concurrency and no record cap", async () => {
    const channels = Array.from({ length: 1_000 }, (_, index) => `Channel-${index}`);
    let active = 0;
    let peak = 0;
    let publications = 0;
    const unsubscribe = useEvtxStore.subscribe(() => {
      publications += 1;
    });
    invoke.mockImplementation(
      async (
        _name: string,
        args: { channels: string[]; maxEvents: number | null; requestId: string },
      ) => {
        active += 1;
        peak = Math.max(peak, active);
        await Promise.resolve();
        const channel = args.channels[0];
        emitTerminal(channel, 0, 0, args.requestId);
        active -= 1;
        return {
          records: [],
          channels: [{ name: channel, eventCount: 0, sourceType: "live" as const }],
          totalRecords: 0,
          parseErrors: 0,
          errorMessages: [],
          coverageGaps: [],
        };
      }
    );

    try {
      await useEvtxStore.getState().queryChannels(channels);
    } finally {
      unsubscribe();
    }

    expect(invoke).toHaveBeenCalledTimes(1_000);
    expect(peak).toBe(4);
    expect(
      invoke.mock.calls.every((call) =>
        Object.is((call[1] as { maxEvents?: number | null }).maxEvents, null)
      )
    ).toBe(true);
    expect(useEvtxStore.getState().coverageGaps).not.toContainEqual(
      expect.stringContaining("bounded to")
    );
    expect(publications).toBeLessThan(10);
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });

  it(
    "retains 150,000 records from one uncapped channel without argument overflow",
    async () => {
      const recordCount = 150_000;
      const records = Array.from({ length: recordCount }, (_, index) =>
        streamedRecord("Security", index + 1)
      );
      invoke.mockImplementationOnce(
        async (_name: string, args: { requestId: string }) => {
          emitTerminal("Security", 0, recordCount, args.requestId);
          return {
            records,
            channels: [
              { name: "Security", eventCount: recordCount, sourceType: "live" as const },
            ],
            totalRecords: recordCount,
            parseErrors: 0,
            errorMessages: [],
            coverageGaps: [],
          };
        }
      );

      await useEvtxStore.getState().queryChannels(["Security"]);

      expect(useEvtxStore.getState().records).toHaveLength(recordCount);
      expect(useEvtxStore.getState().coverageGaps).toEqual([]);
    },
    30_000
  );

  it("publishes one-record channels on a request-wide geometric cadence", async () => {
    const channelNames = Array.from({ length: 1_000 }, (_, index) => `Channel-${index}`);
    let recordPublications = 0;
    const unsubscribe = useEvtxStore.subscribe((state, previous) => {
      if (state.records !== previous.records) recordPublications += 1;
    });
    invoke.mockImplementation(
      async (_name: string, args: { channels: string[]; requestId: string }) => {
        const channel = args.channels[0];
        const id = Number(channel.slice("Channel-".length)) + 1;
        emitBatch(channel, 0, [streamedRecord(channel, id)], args.requestId);
        await Promise.resolve();
        emitTerminal(channel, 1, 1, args.requestId);
        return {
          records: [],
          channels: [{ name: channel, eventCount: 1, sourceType: "live" as const }],
          totalRecords: 1,
          parseErrors: 0,
          errorMessages: [],
          coverageGaps: [],
        };
      }
    );

    try {
      await useEvtxStore.getState().queryChannels(channelNames);
    } finally {
      unsubscribe();
    }

    expect(useEvtxStore.getState().records).toHaveLength(1_000);
    expect(recordPublications).toBeLessThan(20);
  });

  it("refreshes a thousand loaded channels in one bounded completion publication", async () => {
    const channelNames = Array.from({ length: 1_000 }, (_, index) => `Channel-${index}`);
    useEvtxStore.setState({
      channels: channelNames.map((name) => ({
        name,
        eventCount: 0,
        sourceType: "live" as const,
      })),
      loadedChannels: new Set(channelNames),
      selectedChannels: new Set(channelNames),
      sourceMode: "live",
    });
    let active = 0;
    let peak = 0;
    let publications = 0;
    const unsubscribe = useEvtxStore.subscribe(() => {
      publications += 1;
    });
    invoke.mockImplementation(
      async (
        _name: string,
        args: { channels: string[]; maxEvents: number | null; requestId: string },
      ) => {
        active += 1;
        peak = Math.max(peak, active);
        await Promise.resolve();
        const channel = args.channels[0];
        emitTerminal(channel, 0, 0, args.requestId);
        active -= 1;
        return {
          records: [],
          channels: [{ name: channel, eventCount: 0, sourceType: "live" as const }],
          totalRecords: 0,
          parseErrors: 0,
          errorMessages: [],
          coverageGaps: [],
        };
      },
    );

    try {
      await useEvtxStore.getState().refreshLoadedChannels();
    } finally {
      unsubscribe();
    }

    expect(invoke).toHaveBeenCalledTimes(1_000);
    expect(peak).toBe(4);
    expect(publications).toBeLessThan(10);
    expect(useEvtxStore.getState().loadedChannels).toEqual(new Set(channelNames));
    expect(useEvtxStore.getState().isLoading).toBe(false);
  });
});

describe("load error state", () => {
  it("clears a load error without ending an active load", () => {
    useEvtxStore.setState({ isLoading: true, loadError: "stale error" });

    useEvtxStore.getState().setLoadError(null);

    expect(useEvtxStore.getState()).toMatchObject({
      isLoading: true,
      loadError: null,
    });
  });
});

/**
 * Channel eligibility: which enumerated channels the store is willing to ask the service for.
 *
 * `Select all` meant "every channel this machine enumerates", the switched-off ones included. The
 * service refuses a channel that is not recording, and every refusal became a coverage-gap line, so
 * the banner described the machine's configuration instead of what the view was missing. On the
 * machine those lines came from, 85 of 517 enumerated channels are switched off and hold no log.
 *
 * Three states have to stay apart: recording, reported switched off, and not determined. Only the
 * second is excluded, and only because the service said so; a probe that could not answer must not
 * hide a channel that is quiet because nothing has been written to it or because reading it needs
 * elevation.
 *
 * The state travels as `enabledState` on the channel DTO, as one of three named states rather than
 * a flag: a flag cannot carry the difference between a channel the service confirmed as switched off
 * and one it never gave an answer for, and collapsing those two is the defect.
 */
function channel(
  name: string,
  enabledState: EvtxChannelEnabledState,
  eventCount = 0
): EvtxChannelInfo {
  return { name, eventCount, sourceType: "live", enabledState };
}

describe("channel eligibility", () => {
  beforeEach(() => {
    invoke.mockReset();
    useEvtxStore.setState({
      records: [],
      channels: [],
      coverageGaps: [],
      coverageDetails: [],
      sourceManifest: null,
      loadedChannels: new Set<string>(),
      selectedChannels: new Set<string>(),
      remoteMachine: null,
      sourceMode: null,
      isLoading: false,
      loadError: null,
    });
  });

  it("leaves out of Select all the channels the service reports as switched off", () => {
    useEvtxStore.setState({
      channels: [
        channel("Application", "enabled", 152),
        channel("AirSpaceChannel", "disabled"),
      ],
      selectedChannels: new Set<string>(),
    });

    useEvtxStore.getState().selectAllChannels();

    expect([...useEvtxStore.getState().selectedChannels]).toEqual(["Application"]);
  });

  it("fails open when the service could not report whether a channel is recording", () => {
    // An unreadable configuration says nothing about the channel, so the channel stays eligible: it
    // may hold events, and leaving it out would hide them from the operator, which is worse than
    // asking for a channel that turns out to be empty. Only the service saying "switched off"
    // excludes it, and `unknown` must never be read as that answer.
    useEvtxStore.setState({
      channels: [
        channel("Application", "enabled", 152),
        channel("Unprobed/Operational", "unknown"),
        channel("AirSpaceChannel", "disabled"),
      ],
      selectedChannels: new Set<string>(),
    });

    useEvtxStore.getState().selectAllChannels();

    expect([...useEvtxStore.getState().selectedChannels].sort()).toEqual([
      "Application",
      "Unprobed/Operational",
    ]);
  });

  it("treats an entry with no state field at all as one that can hold events", () => {
    // The field arrived with this change, so an entry written before it carries no state. Absence is
    // `unknown`, not `disabled`: read through a truthiness test this entry would be dropped from the
    // selection, which is the collapse the three states exist to prevent. Asserted on an entry that
    // simply has no field, rather than on the `??` that normalizes it.
    useEvtxStore.setState({
      channels: [
        channel("Application", "enabled"),
        { name: "LegacyChannel", eventCount: 3, sourceType: "live" },
      ],
      selectedChannels: new Set<string>(),
    });

    useEvtxStore.getState().selectAllChannels();

    expect([...useEvtxStore.getState().selectedChannels].sort()).toEqual([
      "Application",
      "LegacyChannel",
    ]);

    useEvtxStore.setState({ selectedChannels: new Set<string>() });
    useEvtxStore.getState().toggleChannel("LegacyChannel");

    expect([...useEvtxStore.getState().selectedChannels]).toEqual(["LegacyChannel"]);
  });

  it("does not add a switched-off channel through its own control", () => {
    // The picker is not the only way into the selection, so the rule belongs where the selection
    // changes. An unknown channel is still selectable. A channel already in the selection outlives
    // the rule, though: it stays removable.
    useEvtxStore.setState({
      channels: [
        channel("Unprobed/Operational", "unknown"),
        channel("AirSpaceChannel", "disabled"),
      ],
      selectedChannels: new Set<string>(),
    });

    useEvtxStore.getState().toggleChannel("Unprobed/Operational");
    useEvtxStore.getState().toggleChannel("AirSpaceChannel");

    expect([...useEvtxStore.getState().selectedChannels]).toEqual(["Unprobed/Operational"]);

    useEvtxStore.setState({ selectedChannels: new Set<string>(["AirSpaceChannel"]) });
    useEvtxStore.getState().toggleChannel("AirSpaceChannel");

    expect([...useEvtxStore.getState().selectedChannels]).toEqual([]);
  });

  it("does not ask the service for a switched-off channel during automatic acquisition", async () => {
    // `Setup` is one of the four channels the initial load acquires without being asked, and it is
    // switched off on the machine the noise came from, so it is the one that filled the banner.
    // `System` carries no answer either way, and it is still acquired: a probe that did not report
    // must not cost a channel its events, so an implementation that reads this as "not known to be
    // recording" fails here.
    invoke.mockImplementation(async (name: string, args?: { channels?: string[] }) => {
      if (name === "evtx_enumerate_channels") {
        return [
          channel("Application", "enabled"),
          channel("Setup", "disabled"),
          channel("System", "unknown"),
        ];
      }
      const target = args?.channels?.[0] ?? "";
      if (target === "Setup") {
        throw new Error("EvtQuery(Setup): The request is not supported.");
      }
      return result(target, []);
    });

    await useEvtxStore.getState().enumerateChannels();

    const asked = invoke.mock.calls.flatMap(
      (call) => (call[1] as { channels?: string[] } | undefined)?.channels ?? []
    );
    expect(asked).toEqual(["Application", "System"]);
    expect([...useEvtxStore.getState().selectedChannels].sort()).toEqual([
      "Application",
      "System",
    ]);
    expect(useEvtxStore.getState().coverageGaps).toEqual([]);
    // The channel whose configuration was never answered was read, so it loaded: a successful
    // acquisition is successful evidence, and the uncertainty contributed no gap of its own.
    expect(useEvtxStore.getState().loadedChannels.has("System")).toBe(true);
    // Still listed: the channel is part of the machine's configuration, and the picker is where an
    // operator sees that. Excluded from acquisition is not the same as hidden.
    expect(useEvtxStore.getState().channels.map((info) => info.name)).toEqual([
      "Application",
      "Setup",
      "System",
    ]);
  });

  it("keeps a recording channel the service refused as a real coverage gap", async () => {
    // The epic's rule is preserved, not relaxed: a channel that holds events and cannot be read is
    // still reported. A channel whose configuration was never answered is reported for the refusal
    // it hit, not for the configuration it lacked, and the switched-off channel reports nothing at
    // all: neither `disabled` nor `unknown` is itself an acquisition failure, and what goes away is
    // the noise beside the real gaps.
    invoke.mockImplementation(async (name: string, args?: { channels?: string[] }) => {
      if (name === "evtx_enumerate_channels") {
        return [
          channel("Application", "enabled"),
          channel("Setup", "disabled"),
          channel("System", "unknown"),
        ];
      }
      const target = args?.channels?.[0] ?? "";
      if (target === "Setup") {
        throw new Error("EvtQuery(Setup): The request is not supported.");
      }
      throw new Error("Access is denied.");
    });

    await useEvtxStore.getState().enumerateChannels();

    // Sorted because the channels are acquired with bounded concurrency, so the order in which
    // their gaps are merged is not the order they were asked in.
    expect([...useEvtxStore.getState().coverageGaps].sort()).toEqual([
      "Application: query failed (Access is denied.)",
      "System: query failed (Access is denied.)",
    ]);
  });
});
