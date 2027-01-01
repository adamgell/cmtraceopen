import { describe, expect, it } from "vitest";
import { chainKeyEvidence, CORRELATION_CHAIN_RENDER_LIMIT } from "./evtx-correlation-chains";
import { activeDockChain, buildDockPlot } from "./evtx-correlation-dock-model";
import { eventItem, makeData, recordFor, rid, synthetic } from "./evtx-correlation-test-fixtures";
import type { LoadedCorrelationWindow } from "./evtx-correlation-window";
import { bindWindowSelection } from "./evtx-detail-context-model";
import type { EvtxRecord } from "./types";
import { timelineOriginId, type TimelineItem } from "./unified-timeline";

const selected = recordFor(2);
const firstRecord = recordFor(1);
const records = [firstRecord, selected];
const centerMs = selected.timestampEpoch;

function positioned(n: number) {
  const item = eventItem(n, recordFor(n).timestampEpoch);
  if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
  return { ...item, origin: { ...item.origin, inputOrdinal: n - 1, activityId: "key-pair" } };
}

function bind(item: TimelineItem = positioned(2), inputs: readonly EvtxRecord[] = records, complete = true,
  peers: TimelineItem[] = [positioned(1)]) {
  const window: LoadedCorrelationWindow = {
    sessionKey: "session:1", centerMs, halfWidthMs: 75_000, startMs: centerMs - 75_000, endMs: centerMs + 75_000,
    items: [...peers, item], windowItems: peers.length + (complete ? 1 : 2), omittedItems: complete ? 0 : 1,
    complete, stoppedBy: complete ? null : "callLimit", error: null, calls: 1, retainedBytes: 1_024,
  };
  return bindWindowSelection(window, window.sessionKey, inputs, inputs, inputs[1] ?? null, () => true);
}

function links(item: TimelineItem = positioned(2), edges = [synthetic("pair", rid(1), rid(2))],
  inputRecords: readonly EvtxRecord[] = records) {
  return { ...makeData({ items: [positioned(1), item], edges }), inputRecords };
}

describe("dock lane projection", () => {
  // Six-character channel names keep the fixture's length-prefixed stable IDs valid.
  const channels = ["Linked", "System", "Alpha1", "Alpha2", "Alpha3", "Alpha4", "Alpha5"];
  const id = (n: number) => {
    const channel = channels[n - 1];
    if (channel === undefined) throw new Error(`Missing fixture channel for record ${n}`);
    return rid(n).replace("System", channel);
  };
  // Edges from the same event cite its one activity, with distinct edge IDs.
  const edge = (a: number, b: number, strength: "exact" | "candidate" = "exact") => ({
    ...synthetic(`group-${a}`, id(a), id(b), strength), id: `${a}-${b}`,
  });

  function scene(count: number, edges: ReturnType<typeof synthetic>[]) {
    const activities = new Map<string, string>();
    for (const { fromId, toId, key } of edges) {
      activities.set(fromId, key.value);
      if (toId !== null) activities.set(toId, key.value);
    }
    const inputs = channels.slice(0, count).map((channel, i) => ({
      ...recordFor(i + 1), channel, activityId: activities.get(id(i + 1)) ?? null,
    }));
    const rows = () => inputs.map(({ channel, activityId }, i) => {
      const item = positioned(i + 1);
      return { ...item, origin: { ...item.origin, channel, activityId, stableId: id(i + 1) } };
    });
    const window: LoadedCorrelationWindow = {
      sessionKey: "session:1", centerMs, halfWidthMs: 75_000, startMs: centerMs - 75_000, endMs: centerMs + 75_000,
      items: rows(), windowItems: count, omittedItems: 0, complete: true,
      stoppedBy: null, error: null, calls: 1, retainedBytes: 1_024,
    };
    const data = { ...makeData({ items: rows(), edges }), inputRecords: inputs };
    const binding = (hidden?: TimelineItem) => bindWindowSelection(
      window, window.sessionKey, inputs, inputs, inputs[1] ?? null, (item) => item !== hidden,
    );
    return { window, data, binding };
  }

  it("keeps the selected and linked lanes ahead of five other sources in the actual read window", () => {
    const { data, binding } = scene(7, [edge(1, 2)]);
    const plot = buildDockPlot(binding(), data);
    expect(plot?.window).toMatchObject({ startMs: centerMs - 75_000, endMs: centerMs + 75_000 });
    expect(plot?.lanes).toHaveLength(5);
    expect(plot?.lanes.slice(0, 2).map((lane) => lane.label)).toEqual(["System", "Linked"]);
    expect(plot?.nearby).toHaveLength(3);
    expect(plot?.omittedNearby).toBe(2);
    expect(plot?.connectors).toHaveLength(1);
  });

  it("draws only supported edges of the selected chain, including its indirect candidate edge", () => {
    const { data, binding } = scene(5, [edge(1, 2), edge(1, 3, "candidate"), edge(4, 5)]);
    const plot = buildDockPlot(binding(), data);
    expect(plot?.connectors).toHaveLength(2);
    for (const [peer, strength] of [[2, "exact"], [3, "candidate"]] as const) {
      const link = plot?.connectors.find((connector) => connector.strength === strength);
      expect(new Set([link?.left, link?.right])).toEqual(new Set([id(1), id(peer)]));
      expect(link?.evidence.length).toBeGreaterThan(0);
    }
    expect(new Set(plot?.nearby.map((marker) => marker.id))).toEqual(new Set([id(4), id(5)]));
    expect(plot?.nearby.map((marker) => marker.linkLabel)).toEqual(["Nearby", "Nearby"]);
    expect(plot?.notLinkedLabel).toBe("Nearby");
  });

  it.each([[1, "dispute"], [0, "dispute"], [1, "PID"], [0, "PID"]] as const)(
    "retains the veto at ordinal %i from a current %s while older links are displayed", (ordinal, reason) => {
      const { window, data, binding } = scene(3, [edge(1, 2)]);
      const item = window.items[ordinal];
      if (!item || item.origin.kind !== "event") throw new Error("Expected an event fixture");
      if (reason === "PID") item.origin.processId = 41;
      const selection = binding();
      expect(selection?.selected).toBe(window.items[1]);
      const refreshing = { ...data, builtFor: "session:0", updating: true };
      const plot = buildDockPlot(selection, {
        ...refreshing,
        ...(reason === "dispute"
          ? { currentDisputedOrdinals: new Set([ordinal]) }
          : { currentObservedProcessIds: new Map([[ordinal, 0]]) }),
      });
      if (ordinal === 1) expect(plot).toBeNull();
      else {
        expect(plot?.nearby.map((marker) => marker.id)).toEqual([id(3)]);
        expect(plot?.connectors).toEqual([]);
      }
    },
  );

  it.each(["hidden", "disputed", "time", "position", "unsupported"])("withholds a connector for a %s endpoint", (mode) => {
    const pair = edge(1, 2);
    if (mode === "unsupported") pair.evidence = [];
    const { window, data, binding } = scene(3, [pair]);
    const member = data.itemsById.get(id(1));
    if (member?.origin.kind !== "event") throw new Error("Expected a placed member");
    if (mode === "time") member.timestampMs += 1;
    if (mode === "position") member.origin.inputOrdinal = 2;
    if (mode === "disputed") data.currentDisputedOrdinals = new Set([0]);
    const plot = buildDockPlot(binding(mode === "hidden" ? window.items[0] : undefined), data);
    expect(plot?.connectors).toEqual([]);
  });

  it("leaves no connector pointing to a member beyond the five displayed lanes", () => {
    const { data, binding } = scene(6, [1, 3, 4, 5, 6].map((n) => edge(2, n)));
    const plot = buildDockPlot(binding(), data);
    expect(plot?.lanes).toHaveLength(5);
    const drawn = new Set(plot?.lanes.flatMap((lane) => lane.markers.map((marker) => marker.id)));
    expect(drawn.has(id(2))).toBe(true);
    expect(plot?.connectors).toHaveLength(4);
    expect(plot?.connectors.every(({ left, right }) => drawn.has(left) && drawn.has(right))).toBe(true);
  });

  it("shows time context without borrowing another chain or creating a proximity link", () => {
    const { data, binding } = scene(3, [edge(1, 3)]);
    const selection = binding();
    expect(activeDockChain(selection, data)).toBeNull();
    const plot = buildDockPlot(selection, data);
    expect(plot?.lanes).toHaveLength(3);
    expect(plot?.connectors).toEqual([]);
  });
});

describe("active dock chain", () => {
  function activityPair(computer: string, mode: "visible" | "duplicate" | "shifted" | "missing" | "offscreen" | "recovered" = "visible") {
    const peer = positioned(1);
    const focus = positioned(2);
    peer.origin.machine = computer;
    peer.origin.stableId = rid(1).replace("10:DESKTOP-01", `${computer.length}:${computer}`);
    peer.origin.activityId = focus.origin.activityId = "x";
    if (mode === "offscreen") peer.timestampMs = centerMs - 75_001;
    const inputRecords = [
      { ...recordFor(1), computer, activityId: "x", timestampEpoch: mode === "recovered" ? null : peer.timestampMs,
        timestamp: mode === "recovered" ? new Date(peer.timestampMs).toISOString() : "" },
      { ...selected, activityId: "x" },
    ];
    const edge = synthetic("direct", peer.origin.stableId, focus.origin.stableId);
    edge.key.value = "x";
    for (const row of edge.evidence) row.value = "x";
    const data = { ...makeData({ items: [peer, focus], edges: [edge] }), inputRecords };
    const observed = { ...peer, origin: { ...peer.origin } };
    if (mode === "shifted") observed.timestampMs++;
    const peers = mode === "offscreen" || mode === "missing" ? [] : [observed];
    if (mode === "duplicate") peers.push({ ...peer, origin: { ...peer.origin } });
    const binding = bind(focus, inputRecords, true, peers);
    expect(binding?.selected).toBe(focus);
    expect(data.model?.chains[0]?.strength).toBe("exact");
    return { data, binding };
  }

  it.each([
    ["lookup", "activityId", null], ["lookup", "processId", null],
    ["lookup", "activityId", 1], ["lookup", "activityId", 2],
    ["lookup", "processId", 1], ["lookup", "processId", 2],
    ["lookup", "processStartTime", 1], ["lookup", "processStartTime", 2],
    ["window", "activityId", 1], ["window", "activityId", 2],
    ["window", "processId", 1], ["window", "processId", 2],
    ["window", "processStartTime", 1], ["window", "processStartTime", 2],
  ] as const)("requires %s %s at both dock endpoints (missing event %s)", (source, field, missing) => {
    const start = "2026-10-06T10:19:00Z";
    const identity = { activityId: "x", processId: 42, processStartTime: start };
    const inputRecords = records.map(record => ({ ...record, ...identity }));
    const row = (read: "lookup" | "window", id: number) => {
      const item = positioned(id);
      const omitted = read === source && id === missing ? { [field]: null } : {};
      return { ...item, origin: { ...item.origin, ...identity, ...omitted } };
    };
    const focus = row("window", 2);
    const binding = bind(focus, inputRecords, true, [row("window", 1)]);
    const items = [row("lookup", 1), row("lookup", 2)];
    const edge = synthetic("direct", rid(1), rid(2));
    edge.key = field === "activityId" ? { kind: "activityId", value: "x" }
      : { kind: "processStart", value: `42|${start}` };
    edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: edge.key.kind, value: edge.key.value }));
    const data = { ...makeData({ items, edges: [edge] }), inputRecords };
    expect(binding?.selected).toBe(focus);
    expect(data.model?.chains[0]?.strength).toBe("exact");
    expect.soft(activeDockChain(binding, data)).toBe(missing === null ? data.model?.chains[0] : null);
    const plot = buildDockPlot(binding, data);
    expect.soft(plot?.connectors).toHaveLength(missing === null ? 1 : 0);
    expect(plot?.nearby.map(marker => marker.id)).toEqual(missing === null ? [] : [rid(1)]);
  });

  it.each(["duplicate", "shifted", "missing", "offscreen"] as const)("checks a %s dock window peer before opening", mode => {
    const { data, binding } = activityPair("DESKTOP-01", mode);
    expect.soft(activeDockChain(binding, data)).toBe(mode === "offscreen" ? data.model?.chains[0] : null);
    expect(buildDockPlot(binding, data)?.connectors).toEqual([]);
  });

  it.each([["desktop-01.", true], ["DESKTOP-02", false]] as const)(
    "checks the dock activity machine scope for %s", (computer, linked) => {
      const { data, binding } = activityPair(computer);
      expect(binding?.nearbyCandidates()).toHaveLength(1);
      expect.soft(activeDockChain(binding, data)).toBe(linked ? data.model?.chains[0] : null);
      expect(buildDockPlot(binding, data)?.connectors).toHaveLength(linked ? 1 : 0);
    },
  );

  it.each(["exact", "candidate"] as const)("returns the first rendered %s member across independent reads", (strength) => {
    const binding = bind(positioned(2), records, true, [positioned(1)]);
    const data = links(positioned(2), [
      synthetic("other", rid(2), rid(3), "ambiguous"), synthetic("pair", rid(1), rid(2), strength),
    ]);
    expect(binding?.selected).toBeDefined();
    expect(binding?.selected?.origin).not.toBe(data.itemsById.get(rid(2))?.origin);
    expect(data.model?.chains[0]?.strength).toBe(strength);
    expect(activeDockChain(binding, data)).toBe(data.model?.chains[0]);
  });

  it.each([
    ["secondary", "desktop-01|s", "valid"],
    ["secondary", "desktop-01|s", "disputed peer"],
    ["secondary", "desktop-01|s", "duplicate peer"],
    ["secondary", "desktop-02|s", "wrong machine"],
    ["providerChannelEventRecord", "4:Live|1:p|6:system|101|1:1", "valid"],
    ["providerChannelEventRecord", "4:Live|1:p|6:system|101|1:2", "wrong record"],
  ] as const)("checks dock peer %s citation %s (%s)", (kind, value, mode) => {
    const twin = { ...recordFor(1), id: 2, computer: "desktop-01.", timestampEpoch: centerMs };
    const inputs = [recordFor(1), twin];
    const item = positioned(1);
    item.timestampMs = centerMs;
    item.origin.inputOrdinal = 1;
    item.origin.machine = twin.computer;
    item.origin.stableId = rid(1).replace("10:DESKTOP-01", "11:desktop-01.");
    const edge = synthetic("direct", rid(1), item.origin.stableId);
    edge.key = { kind, value };
    edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: kind, value }));
    if (kind === "secondary") {
      edge.strength = "candidate";
      edge.confidence = "low";
    }
    const data = links(item, [edge], inputs);
    if (mode === "disputed peer") data.currentDisputedOrdinals = new Set([0]);
    if (mode === "duplicate peer") data.duplicateOriginIds = new Set([rid(1)]);
    const binding = bind(item, inputs);
    expect(binding?.selected).toBe(item);
    expect(data.model?.linkedPairs[0]?.endpointObservations).toEqual([edge.evidence]);
    expect(activeDockChain(binding, data)).toBe(mode === "valid" ? data.model?.chains[0] : null);
  });

  it.each([
    "complete", "peer only", "selected only", "empty", "split", "contradictory",
    "missing lookup", "missing lookup and activity",
  ] as const)("requires one complete dock observation (%s)", mode => {
    const edge = synthetic("pair", rid(1), rid(2));
    const edges = [edge];
    if (mode === "split") edges.push({ ...edge, id: "other", evidence: edge.evidence.slice(1) });
    if (mode === "peer only" || mode === "split") edge.evidence = edge.evidence.slice(0, 1);
    if (mode === "selected only") edge.evidence = edge.evidence.slice(1);
    if (mode === "empty") edge.evidence = [];
    if (mode === "contradictory") edge.evidence.push({ originId: rid(2), field: "activityId", value: "other" });
    const row = (n: number) => {
      const item = positioned(n);
      const absent = n === 1 ? mode === "selected only" || mode === "missing lookup and activity" : mode === "peer only";
      return { ...item, origin: { ...item.origin, activityId: absent ? null : edge.key.value } };
    };
    const focus = row(2);
    const binding = bind(focus, records, true, [row(1)]);
    const missing = mode === "missing lookup" || mode === "missing lookup and activity";
    const items = missing ? [row(2)] : [row(1), row(2)];
    const data = { ...makeData({ items, edges }), inputRecords: records };
    expect(binding?.selected).toBe(focus);
    expect(data.scan.state).toBe("complete");
    if (missing) expect(data.model?.chains[0]?.unresolvedMemberIds).toEqual([rid(1)]);
    const active = activeDockChain(binding, data);
    if (mode === "complete") expect(active?.strength).toBe("exact");
    else expect.soft(active).toBeNull();
    const plot = buildDockPlot(binding, data);
    expect.soft(plot?.connectors).toHaveLength(mode === "complete" ? 1 : 0);
    expect(plot?.nearby.map(marker => marker.id)).toEqual(mode === "complete" ? [] : [rid(1)]);
  });

  it.each([
    "both valid", "one-sided", "one-sided missing value", "disputed activity", "both incomplete", "both disputed",
  ] as const)("keeps independent dock observations separate (%s)", mode => {
    const observation = (kind: "sessionId" | "activityId", value: string) => {
      const edge = synthetic(kind, rid(1), rid(2));
      edge.key = { kind, value };
      edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: kind, value }));
      return edge;
    };
    const session = observation("sessionId", "s");
    const activity = observation("activityId", "x");
    if (mode.startsWith("one-sided") || mode === "both incomplete") activity.evidence = activity.evidence.slice(1);
    if (mode === "both incomplete") session.evidence = session.evidence.slice(0, 1);
    const row = (n: number) => {
      const item = positioned(n);
      const activityId = n === 2 && mode === "one-sided missing value" ? null : "x";
      return { ...item, origin: { ...item.origin, sessionId: "s", activityId } };
    };
    const binding = bind(row(2), records, true, [row(1)]);
    const data = { ...makeData({ items: [row(1), row(2)], edges: [session, activity] }), inputRecords: records };
    if (mode === "disputed activity" || mode === "both disputed") {
      const fields = mode === "both disputed" ? ["activityId", "sessionId"] : ["activityId"];
      data.linkIdentity = { preview: [], conflictingIds: new Set(), conflictingFields: new Map([[1, fields]]) };
    }
    const active = activeDockChain(binding, data);
    const plot = buildDockPlot(binding, data);
    if (mode === "both incomplete" || mode === "both disputed") {
      expect(active).toBeNull();
      expect(plot?.connectors).toEqual([]);
      expect(plot?.nearby.map(marker => marker.id)).toEqual([rid(1)]);
      return;
    }
    expect(active?.strength).toBe("exact");
    const supported = mode === "both valid" ? [session, activity] : [session];
    const proof = new Set(supported.flatMap(edge => edge.evidence));
    expect.soft(new Set(active ? chainKeyEvidence(active).keys : [])).toEqual(new Set(supported.map(edge => edge.key)));
    expect.soft(new Set(active?.evidence)).toEqual(proof);
    expect(plot?.connectors).toHaveLength(1);
    expect(new Set(plot?.connectors[0]?.evidence)).toEqual(proof);
  });

  it("withholds the dock action when an unresolved peer has an identity veto", () => {
    const edge = synthetic("pair", rid(1), rid(2));
    const item = positioned(2);
    item.origin.activityId = edge.key.value;
    const binding = bind(item);
    const data = { ...makeData({ items: [item], edges: [edge] }), inputRecords: records };
    expect(binding?.selected).toBe(item);
    expect(data.model?.chains[0]).toMatchObject({ memberIds: [rid(2)], unresolvedMemberIds: [rid(1)] });
    const conflictingIds = new Set([rid(1)]);
    expect.soft(activeDockChain(binding, data, conflictingIds)).toBeNull();
    expect.soft(activeDockChain(binding, {
      ...data, linkIdentity: { preview: [item], conflictingIds },
    })).toBeNull();
  });

  it("withholds an unfinished peer with only a cited field dispute", () => {
    const edge = synthetic("pair", rid(1), rid(2));
    const item = positioned(2);
    item.origin.activityId = edge.key.value;
    const data = makeData({ items: [item], edges: [edge], scan: { state: "incomplete", stoppedBy: "error" } });
    expect(data.itemsById.has(rid(1))).toBe(false);
    expect(data.model?.chains[0]?.unresolvedMemberIds).toEqual([rid(1)]);
    expect(activeDockChain(bind(item), {
      ...data, inputRecords: records,
      linkIdentity: { preview: [item], conflictingIds: new Set(), conflictingFields: new Map([[0, ["activityId"]]]) },
    })).toBeNull();
  });

  it("refuses stale, contested and unavailable origins even when the display row survives", () => {
    const binding = bind();
    const data = links();
    const origins = new Map(data.origins ?? []);
    origins.set(rid(2), { kind: "disputed", claims: [positioned(2).origin] });
    for (const change of [
      { builtFor: "session:2" }, { updating: true }, { origins: null }, { origins },
      { currentDisputedOrdinals: new Set([1]) }, { duplicateOriginIds: new Set([rid(2)]) },
      { inputRecords: [firstRecord, { ...selected }] },
    ]) expect(activeDockChain(binding, { ...data, ...change })).toBeNull();
  });

  it("requires a completed center tie and the same verified event position, identity and time", () => {
    const item = positioned(2);
    const unpositioned = eventItem(2, centerMs);
    if (unpositioned.origin.kind === "event") unpositioned.origin.activityId = item.origin.activityId;
    expect(activeDockChain(bind(item, records, false), links())).toBeNull();
    expect(activeDockChain(bind(unpositioned), links())).toBeNull();
    for (const other of [
      unpositioned, { ...item, timestampMs: centerMs + 1 },
      { ...item, origin: { ...item.origin, inputOrdinal: 0 } },
      { ...item, origin: { ...item.origin, provider: "Other" } },
    ]) expect(activeDockChain(bind(), links(other))).toBeNull();
  });

  it.each([41, 0, null])("rechecks window PID %s against newly observed PID zero", (pid) => {
    const item = positioned(2);
    item.origin.processId = pid;
    const binding = bind(item);
    const data = { ...links(), currentObservedProcessIds: new Map([[1, 0]]) };
    expect(binding?.selected).toBe(item);
    expect(activeDockChain(binding, data)).toBe(pid === 41 ? null : data.model?.chains[0]);
  });

  it.each([[41, false], [42, false], [41, true], [42, true]] as const)(
    "checks preview PID %i against a process key (endpoint PID present: %s)", (pid, backed) => {
    const start = "2026-10-06T10:19:00Z";
    const peer = positioned(1);
    const focus = positioned(2);
    peer.origin.processStartTime = focus.origin.processStartTime = start;
    peer.origin.processId = backed ? 42 : null;
    focus.origin.processId = 42;
    const preview = { ...peer, origin: { ...peer.origin, processId: pid } };
    const edge = synthetic("process", rid(1), rid(2));
    edge.key = { kind: "processStart", value: `42|${start}` };
    edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: edge.key.kind, value: edge.key.value }));
    const lookup = [peer, focus].map(item => ({ ...item, origin: { ...item.origin } }));
    const data = { ...makeData({ items: lookup, edges: [edge] }), inputRecords: records,
      linkIdentity: { preview: [preview], conflictingIds: new Set<string>() },
      currentObservedProcessIds: new Map([[preview.origin.inputOrdinal, pid]]),
    };
    const binding = bind(focus, records, true, [peer]);
    expect(binding?.selected).toBe(focus);
    expect(data.model?.chains[0]?.strength).toBe("exact");
    expect(activeDockChain(binding, data)).toBe(backed && pid === 42 ? data.model?.chains[0] : null);
    expect(buildDockPlot(binding, data)?.connectors).toHaveLength(backed && pid === 42 ? 1 : 0);
  });

  function archiveFixture() {
    const file = "Agent.log";
    const inputs = [recordFor(1), { ...selected, originKind: "log" as const, sourceLabel: file, channel: file }];
    const log = (kind: "record" | "entry", line = 2): TimelineItem => ({
      ...eventItem(2, centerMs), logInput: { kind, ordinal: 1 },
      origin: { kind: "log", file, source: file, line, recordId: line, component: "P", machine: "DESKTOP-01", bundle: null },
    });
    const edges = [synthetic("pair", rid(1), timelineOriginId(log("record").origin))];
    return { inputs, log, edges };
  }

  it("keeps a peer whose native timestamp was recovered from text", () => {
    const { data, binding } = activityPair("DESKTOP-01", "recovered");
    expect.soft(activeDockChain(binding, data)).toBe(data.model?.chains[0]);
    expect(buildDockPlot(binding, data)?.connectors).toHaveLength(1);
  });

  function archivePeerFixture() {
    const { inputs, log, edges } = archiveFixture();
    const event = positioned(1);
    const read = (copies: number, kind: "record" | "entry" = "record") => {
      const items = [event, ...Array.from({ length: copies }, () => log(kind))];
      const window: LoadedCorrelationWindow = {
        sessionKey: "session:1", centerMs: event.timestampMs, halfWidthMs: 75_000,
        startMs: event.timestampMs - 75_000, endMs: event.timestampMs + 75_000,
        items, windowItems: items.length, omittedItems: 0, complete: true,
        stoppedBy: null, error: null, calls: 1, retainedBytes: 1_024,
      };
      return bindWindowSelection(window, window.sessionKey, inputs, inputs, inputs[0] ?? null, () => true);
    };
    return { inputs, log, edges, event, read };
  }

  it.each(["removed", "clone", "reordered"])("checks loaded ownership of a unique archive peer (%s)", mode => {
    const { inputs, log, edges, event, read } = archivePeerFixture();
    const [focus, archive] = inputs;
    const neighbor = recordFor(3);
    inputs.push(neighbor);
    const base = read(1)?.window;
    if (!focus || !archive || !base) throw new Error("Expected an archive peer window");
    const nearby = positioned(3);
    const items = [...base.items, nearby];
    const window = { ...base, items, windowItems: items.length };
    const loaded = mode === "removed" ? [neighbor, focus]
      : [neighbor, focus, mode === "clone" ? { ...archive } : archive];
    const binding = bindWindowSelection(window, window.sessionKey, loaded, inputs, focus, () => true);
    if (!binding) throw new Error("Expected a bound event window");
    const peer = log("record");
    const data = links(peer, edges, inputs);
    expect(binding.selected).toBe(event);
    expect(data.model?.chains[0]?.strength).toBe("exact");
    expect.soft(binding.verifiedMember(peer)).toBe(mode === "reordered");
    expect.soft(activeDockChain(binding, data)).toBe(mode === "reordered" ? data.model?.chains[0] : null);
    expect(buildDockPlot(binding, data)?.nearby.map(marker => marker.item)).toContain(nearby);
  });

  it.each([false, true])("checks an offscreen archive member with one lookup claim (unclaimed twin: %s)", twin => {
    const { inputs, log, edges, event, read } = archivePeerFixture();
    const original = inputs[1];
    if (!original) throw new Error("Expected an archive fixture");
    const peer = { ...log("record"), timestampMs: event.timestampMs + 75_001 };
    const archive = { ...original, timestampEpoch: peer.timestampMs };
    inputs[1] = archive;
    if (twin) inputs.push({ ...archive, id: 3 });
    const binding = read(0);
    if (!binding) throw new Error("Expected a bound event window");
    const data = links(peer, edges, inputs);
    expect(binding.selected).toBe(event);
    expect(binding.window.items).toEqual([event]);
    expect(peer.timestampMs).toBe(binding.window.endMs + 1);
    expect(data.model?.chains[0]?.strength).toBe("exact");
    expect.soft(binding.verifiedMember(peer)).toBe(!twin);
    expect(activeDockChain(binding, data)).toBe(twin ? null : data.model?.chains[0]);
  });

  it.each(["identical", "different provider"])("checks an archived peer when another submission has no claim (%s)", mode => {
    const { inputs, log, edges, event, read } = archivePeerFixture();
    const original = inputs[1];
    if (!original) throw new Error("Expected an archive fixture");
    inputs.push(mode === "identical" ? { ...original, id: 3 } : { ...original, id: 3, provider: "Q" });
    const binding = read(1);
    const peer = binding?.window.items[1];
    if (!binding || !peer) throw new Error("Expected a bound archive peer");
    const data = links(log("record"), edges, inputs);
    expect(binding.selected).toBe(event);
    expect(data.model?.chains[0]?.strength).toBe("exact");
    const plot = buildDockPlot(binding, data);
    if (mode === "different provider") {
      expect(binding.verifyArchive(peer)).toBe(peer);
      expect(activeDockChain(binding, data)).toBe(data.model?.chains[0]);
      expect(plot?.connectors).toHaveLength(1);
      return;
    }
    expect(binding.verifyArchive(peer)).toBeNull();
    expect.soft(activeDockChain(binding, data)).toBeNull();
    expect.soft(plot?.members.map(marker => marker.item)).toEqual([event]);
    expect.soft(plot?.connectors).toEqual([]);
  });

  it("retains a duplicate archived peer veto after a clean window retry", async () => {
    const { bindDetailContext, detailLinkTargets } = await import("./evtx-detail-context-model");
    const { inputs, log, edges, event, read } = archivePeerFixture();
    const data = links(log("record"), edges, inputs);
    expect(activeDockChain(read(1), data)).toBe(data.model?.chains[0]);
    expect(buildDockPlot(read(1), data)?.connectors).toHaveLength(1);
    const standalone = read(1, "entry");
    expect(standalone?.selected).toBe(event);
    expect(buildDockPlot(standalone, data)?.connectors).toEqual([]);
    expect.soft(activeDockChain(standalone, data)).toBeNull();
    const preview = [event, log("record")];
    for (const kind of ["record", "entry"] as const) {
      const window = read(1, kind)?.window;
      if (!window) throw new Error("Expected a bound event window");
      const details = bindDetailContext(window, window.sessionKey, inputs, inputs, inputs[0] ?? null, () => true);
      const early = new Set<string>();
      detailLinkTargets(details, window, inputs, inputs, undefined, undefined, early, preview);
      expect.soft(early.has(timelineOriginId(log("record").origin))).toBe(kind === "entry");
      const retry = { ...data, linkIdentity: { preview, conflictingIds: early } };
      expect.soft(activeDockChain(read(1), retry)).toBe(kind === "entry" ? null : data.model?.chains[0]);
    }
    const duplicate = read(2);
    expect(duplicate?.selected).toBe(event);
    const conflictingIds = new Set<string>();
    detailLinkTargets(duplicate, duplicate?.window ?? null, inputs, inputs, undefined, undefined, conflictingIds);
    expect.soft(activeDockChain(duplicate, data, conflictingIds)).toBeNull();
    expect.soft(conflictingIds.has(timelineOriginId(log("record").origin))).toBe(true);
    expect(activeDockChain(read(1), { ...data, linkIdentity: { preview: [event], conflictingIds } })).toBeNull();
  });

  it.each(["visible", "hidden", "different ID"])("checks a standalone window peer (%s) before opening the archive chain", (mode) => {
    const { inputs, log, edges } = archiveFixture();
    const archive = log("record");
    const peer = log("entry", mode === "different ID" ? 3 : 2);
    const window: LoadedCorrelationWindow = {
      sessionKey: "session:1", centerMs, halfWidthMs: 75_000, startMs: centerMs - 75_000, endMs: centerMs + 75_000,
      items: [positioned(1), archive, peer], windowItems: 3, omittedItems: 0, complete: true,
      stoppedBy: null, error: null, calls: 1, retainedBytes: 1_024,
    };
    const binding = bindWindowSelection(window, window.sessionKey, inputs, inputs, inputs[1] ?? null,
      (item) => mode !== "hidden" || item !== peer);
    const data = links(log("record"), edges, inputs);
    expect(binding?.selected).toBe(archive);
    expect(activeDockChain(binding, data)).toBe(mode === "different ID" ? data.model?.chains[0] : null);
  });

  it.each([false, true])("plots distinct archive occurrences without linking their shared ID (remembered: %s)", (remembered) => {
    const { inputs, log, edges } = archiveFixture();
    const archive = log("record");
    const original = inputs[1];
    if (!original || archive.origin.kind !== "log") throw new Error("Expected an archive fixture");
    inputs.push({ ...original, id: 3, provider: "Q", message: "neighbor" });
    const peer: TimelineItem = {
      ...archive, message: "neighbor", logInput: { kind: "record", ordinal: 2 },
      origin: { ...archive.origin, component: "Q" },
    };
    const id = timelineOriginId(archive.origin);
    expect(timelineOriginId(peer.origin)).toBe(id);
    const binding = bind(archive, inputs, true, [positioned(1), peer]);
    const data = links(archive, edges, inputs);
    if (remembered) data.duplicateOriginIds = new Set([id]);
    expect(binding?.selected).toBe(archive);
    expect(binding?.nearbyCandidates()).toContain(peer);
    expect(binding?.uniqueSelectedId()).toBeNull();
    expect(activeDockChain(binding, data)).toBeNull();
    const plot = buildDockPlot(binding, data);
    expect(plot?.members.map(marker => marker.message)).toEqual([archive.message]);
    expect(plot?.nearby).toContainEqual(expect.objectContaining({ message: peer.message, linkLabel: "Nearby" }));
    expect(new Set(plot?.lanes.flatMap(lane => lane.markers.map(marker => marker.id))).size).toBe(3);
    expect(plot?.connectors).toEqual([]);
  });

  it.each([false, true])("keeps only verified nearby archive components when twins are unresolved (independent peers: %s)", peers => {
    const { inputs: fixture, log } = archiveFixture();
    const original = fixture[1];
    const first = log("record");
    if (!original || first.origin.kind !== "log") throw new Error("Expected an archive fixture");
    // Both copies claim position 1. Neither accounts for the equivalent submission at position 0.
    const second = log("record");
    const inputs = [{ ...original, id: 3 }, original];
    const other: TimelineItem = {
      ...first, message: "wrong component", logInput: { kind: "record", ordinal: 2 },
      origin: { ...first.origin, component: "Other" },
    };
    const later: TimelineItem = {
      ...first, timestampMs: centerMs + 1_000, logInput: { kind: "record", ordinal: 3 },
      origin: { ...first.origin, component: "AppEnforce" },
    };
    if (peers) inputs.push(
      { ...original, id: 4, provider: "Other", message: other.message },
      { ...original, id: 5, provider: "AppEnforce", timestampEpoch: later.timestampMs },
    );
    const binding = peers ? bind(later, inputs, true, [first, second, other]) : bind(second, inputs, true, [first]);
    const scope = { visibleCount: 0, loadedCount: 0, visibleTextCount: inputs.length, textLogCount: 0 };
    const data = { ...makeData({ items: [], edges: [], scope }), inputRecords: inputs };
    expect(binding?.selected).toBeNull();
    expect(binding?.verifyArchive(first)).toBeNull();
    expect(binding?.verifyArchive(second)).toBeNull();
    expect(activeDockChain(binding, data)).toBeNull();
    const plot = buildDockPlot(binding, data);
    if (!peers) {
      expect(plot).toBeNull();
      return;
    }
    expect(binding?.verifyArchive(other)).toBe(other);
    expect(binding?.verifyArchive(later)).toBe(later);
    expect(plot?.nearby).toMatchObject([
      { item: other, timestampMs: centerMs, linkLabel: "Nearby" },
      { item: later, timestampMs: later.timestampMs, linkLabel: "Nearby" },
    ]);
    expect(new Set(plot?.nearby.map(marker => marker.id)).size).toBe(2);
    expect(plot?.members).toEqual([]);
    expect(plot?.connectors).toEqual([]);
  });

  it.each(["lines", "files", "providers"])("bounds archive input reads while plotting peers of an unresolved selection (distinct %s)", mode => {
    const { inputs, log } = archiveFixture();
    const original = inputs[1];
    if (!original) throw new Error("Expected an archive fixture");
    const rows = [{ ...original, id: 1 }, original];
    const peers = Array.from({ length: 32 }, (_, i): TimelineItem => {
      const line = mode === "lines" ? i + 3 : 3;
      const ordinal = rows.length;
      const item = log("record", line);
      if (item.origin.kind !== "log") throw new Error("Expected an archive origin");
      const file = mode === "files" ? `Agent-${i}.log` : item.origin.file;
      const provider = mode === "providers" ? `Component-${i}` : original.provider;
      rows.push({ ...original, id: i + 3, eventRecordId: line, eventRecordIdText: String(line),
        sourceLabel: file, channel: file, provider });
      return { ...item, logInput: { kind: "record", ordinal },
        origin: { ...item.origin, file, source: file, component: provider } };
    });
    let reads = 0;
    const inputRecords = new Proxy(rows, {
      get(target, key, receiver) {
        if (typeof key === "string" && /^\d+$/.test(key)) reads++;
        return Reflect.get(target, key, receiver);
      },
    });
    // Both centered claims name position 1, leaving its equivalent at position 0 unaccounted for.
    const binding = bind(log("record"), inputRecords, true, [log("record"), ...peers]);
    expect(binding?.selected).toBeNull();
    const scope = { visibleCount: 0, loadedCount: 0, visibleTextCount: rows.length, textLogCount: 0 };
    const data = { ...makeData({ items: [], edges: [], scope }), inputRecords };
    reads = 0;
    const plot = buildDockPlot(binding, data);
    expect(plot?.members).toEqual([]);
    expect(plot?.connectors).toEqual([]);
    if (mode === "files") {
      if (!plot) throw new Error("Expected archive peers");
      const shown = plot.nearby.map(marker => marker.item);
      expect(shown.length).toBeGreaterThan(0);
      expect(new Set(shown).size).toBe(shown.length);
      expect(peers).toEqual(expect.arrayContaining(shown));
      expect(shown.length + plot.omittedNearby).toBe(peers.length);
    } else {
      expect(plot?.nearby).toHaveLength(peers.length);
      expect(new Set(plot?.nearby.map(marker => marker.item))).toEqual(new Set(peers));
    }
    expect(reads).toBeLessThanOrEqual(8 * rows.length);
  });

  it("bounds archive input reads while verifying every identical submitted copy", () => {
    const { inputs, log } = archiveFixture();
    const original = inputs[1];
    if (!original) throw new Error("Expected an archive fixture");
    const rows = Array.from({ length: 32 }, (_, i) => ({ ...original, id: i + 1 }));
    const claims = rows.map((_, ordinal): TimelineItem => ({
      ...log("record"), logInput: { kind: "record", ordinal },
    }));
    const [first, ...peers] = claims;
    if (!first) throw new Error("Expected archive claims");
    // Unrelated submissions outside five minutes must not be rescanned for each centered claim.
    rows.push(...Array.from({ length: 32 }, (_, i) => ({
      ...original, id: 100 + i, eventRecordId: 100 + i, eventRecordIdText: String(100 + i),
      timestampEpoch: centerMs + 360_000,
    })));
    let reads = 0;
    const inputRecords = new Proxy(rows, {
      get(target, key, receiver) {
        if (typeof key === "string" && /^\d+$/.test(key)) reads++;
        return Reflect.get(target, key, receiver);
      },
    });
    const binding = bind(first, inputRecords, true, peers);
    if (!binding) throw new Error("Expected a bound archive window");
    expect(binding.selected).toBe(claims[1]);
    const bindingReads = reads;
    expect(bindingReads).toBeGreaterThan(0);
    for (const claim of claims) expect(binding.verifyArchive(claim)).toBe(claim);
    expect.soft(reads - bindingReads).toBeLessThanOrEqual(8 * claims.length);
    const scope = { visibleCount: 0, loadedCount: 0, visibleTextCount: rows.length, textLogCount: 0 };
    const plot = buildDockPlot(binding, { ...makeData({ items: [], edges: [], scope }), inputRecords });
    if (!plot) throw new Error("Expected a centered archive plot");
    expect(plot.members[0]?.item).toBe(claims[1]);
    expect(plot.nearby.length + plot.omittedNearby).toBe(claims.length - 1);
    expect(plot.connectors).toEqual([]);
    expect(reads).toBeLessThanOrEqual(8 * rows.length);

    // Keep the same number of claims, but duplicate position 0 and omit the last position.
    const incomplete = bind(first, rows, true, [...peers.slice(0, -1), { ...first }]);
    expect(incomplete?.selected).toBeNull();
    expect(incomplete?.verifyArchive(first)).toBeNull();
  });

  it.each([1, 2])("centers identical archive lines by verified submitted position %i without linking", ordinal => {
    const { inputs, log, edges } = archiveFixture();
    const original = inputs[1];
    if (!original) throw new Error("Expected an archive fixture");
    inputs.push({ ...original, id: 3 });
    const first = log("record");
    const second: TimelineItem = { ...first, logInput: { kind: "record", ordinal: 2 } };
    expect(bind(first, inputs)?.selected).toBeNull();
    const window = bind(first, inputs, true, [positioned(1), second])?.window;
    if (!window) throw new Error("Expected a bound archive window");
    const binding = bindWindowSelection(window, window.sessionKey, inputs, inputs, inputs[ordinal] ?? null, () => true);
    const data = links(first, edges, inputs);
    const focus = ordinal === 1 ? first : second;
    const other = ordinal === 1 ? second : first;
    expect(binding?.selected).toBe(focus);
    expect(binding?.uniqueSelectedId()).toBeNull();
    expect(activeDockChain(binding, data)).toBeNull();
    const plot = buildDockPlot(binding, data);
    expect(plot?.members[0]?.item).toBe(focus);
    const peer = plot?.nearby.find(marker => marker.item === other);
    expect(peer?.linkLabel).toBe("Nearby");
    expect(peer?.id).not.toBe(plot?.members[0]?.id);
    expect(plot?.connectors).toEqual([]);
  });

  it("distinguishes a timed archive from the same standalone line at the same ordinal", () => {
    const { inputs, log, edges } = archiveFixture();
    const binding = bind(log("record"), inputs);
    const data = links(log("record"), edges, inputs);
    expect(binding?.selected?.logInput?.kind).toBe("record");
    expect(activeDockChain(binding, data)).toBe(data.model?.chains[0]);
    expect(activeDockChain(binding, links(log("entry"), edges, inputs))).toBeNull();
    expect(activeDockChain(bind(log("entry"), inputs), data)).toBeNull();
  });

  it("opens a verified candidate beyond the ranked prefix by its omitted row ID", () => {
    const edges = Array.from({ length: CORRELATION_CHAIN_RENDER_LIMIT + 1 }, (_, i) =>
      synthetic(i === 0 ? "pair" : `other-${i}`, rid(2 * i + 1), rid(2 * i + 2), i === 0 ? "candidate" : "exact"));
    const items = edges.flatMap(({ key }, i) => [2 * i + 1, 2 * i + 2].map(n => {
      const item = positioned(n);
      item.origin.activityId = key.value;
      if (i > 0) item.timestampMs += 75_000; // Keep stronger pairs outside the selected window.
      return item;
    }));
    const inputRecords = items.map(({ origin, timestampMs }, i) => ({
      ...recordFor(i + 1), timestampEpoch: timestampMs, activityId: origin.activityId,
    }));
    const binding = bind(positioned(2), inputRecords);
    const data = { ...makeData({ items, edges }), inputRecords };
    expect(binding?.uniqueSelectedId()).toBe(rid(2));
    expect(binding?.verifiedMember(positioned(1))).toBe(true);
    expect(binding?.verifiedMember(positioned(2))).toBe(true);
    expect(data.model?.omittedCount).toBe(1);
    const omitted = data.model?.beyondCap?.[0];
    expect(omitted).toMatchObject({ strength: "candidate", members: [rid(1), rid(2)] });
    expect(activeDockChain(binding, data)).toMatchObject({
      id: omitted?.id, strength: "candidate", memberIds: [rid(1), rid(2)],
    });
  });

  it("cannot open absent, ambiguous, coverage-blocked or unverified capped rows", () => {
    const binding = bind();
    const blocked = synthetic("pair", rid(1), rid(2));
    blocked.coverage = { state: "gap", gap: { source: "Live", reason: "missing channel" } };
    for (const edges of [[], [blocked], [synthetic("pair", rid(1), rid(2), "ambiguous")]]) {
      expect(activeDockChain(binding, links(positioned(2), edges))).toBeNull();
    }
    const stronger = Array.from({ length: CORRELATION_CHAIN_RENDER_LIMIT }, (_, n) =>
      synthetic(`other-${n}`, `left-${n}`, `right-${n}`));
    const data = links(positioned(2), [...stronger, synthetic("pair", rid(1), rid(2), "candidate")]);
    expect(data.model?.omittedCount).toBe(1);
    expect(data.model?.linkedPairs.some(({ left, right }) => left === rid(2) || right === rid(2))).toBe(true);
    expect(activeDockChain(binding, {
      ...data, scan: { ...data.scan, state: "incomplete", stoppedBy: "error" },
    })).toBeNull();
    expect(activeDockChain(binding, { ...data, currentDisputedOrdinals: new Set([0]) })).toBeNull();
    expect(activeDockChain(binding, data, new Set([rid(2)]))).toBeNull();
  });
});
