import { describe, expect, it } from "vitest";
import { eventItem, makeData, recordFor, synthetic } from "./evtx-correlation-test-fixtures";
import { loadCorrelationWindow } from "./evtx-correlation-window";
import {
  DETAIL_CONTEXT_HALF_WIDTH_MS,
  bindDetailContext,
  bindWindowSelection,
  detailContextWidening,
  detailLinkTargets,
  detailLinks,
  rankDetailContext,
} from "./evtx-detail-context-model";
import type { TimelineCorrelationKey, TimelineItem } from "./unified-timeline";

const center = 1_000_000;
const status = { sessionId: "00000000-0000-4000-8000-000000000842", revision: 2 };
const widths = [5_000, 30_000, 120_000, 300_000];
const visible = () => true;

async function read(all: TimelineItem[], displayable: (item: TimelineItem) => boolean = visible,
  maxCalls = 6, limit?: number, halfWidthMs = DETAIL_CONTEXT_HALF_WIDTH_MS) {
  const probes: number[] = [];
  const window = await loadCorrelationWindow({
    status, centerMs: center, halfWidthMs, maxCalls, limit,
    isCancelled: () => false,
    widening: halfWidthMs === DETAIL_CONTEXT_HALF_WIDTH_MS ? detailContextWidening(displayable) : undefined,
    deps: {
      queryWindow: async (_id, startMs, endMs, pageLimit) => {
        probes.push(endMs - center);
        const rows = all.filter(({ timestampMs }) => startMs <= timestampMs && timestampMs <= endMs);
        const offset = all.filter((item) => item.timestampMs < startMs).length;
        const items = rows.slice(0, pageLimit);
        const omittedItems = rows.length - items.length;
        return { ...status, startMs, endMs, items, totalItems: all.length, offset,
          windowItemsBeforeCenter: rows.filter((item) => item.timestampMs < center).length,
          windowItems: rows.length, omittedItems, nextOffset: omittedItems ? offset + items.length : null,
          serializedBytes: 4_096 };
      },
    },
  });
  expect(window.error).toBeNull();
  expect(window.calls).toBeLessThanOrEqual(6);
  return { window, probes };
}

describe("Details direct link evidence", () => {
  async function link(key: TimelineCorrelationKey, inputs: ReturnType<typeof recordFor>[], missingActivityAt?: number) {
    const records = inputs.map((record, i) => ({ ...record, timestampEpoch: center + i }));
    const items = records.map((record, inputOrdinal) => {
      const item = eventItem(record.eventRecordId, record.timestampEpoch);
      if (item.origin.kind !== "event") throw new Error("Expected an event fixture");
      return { ...item, origin: {
        ...item.origin, inputOrdinal, recordIdText: record.eventRecordIdText,
        stableId: `${record.computer}/System#${record.eventRecordId}`, machine: record.computer,
        activityId: record.activityId, processId: record.processId ?? null, processStartTime: record.processStartTime,
      } };
    });
    const [selected, peer] = items;
    const { window } = await read(items);
    const context = bindDetailContext(window, window.sessionKey, records, records, records[0], visible);
    const targets = detailLinkTargets(context, window, records, records);
    expect(targets?.selected).toBe(selected);
    expect(targets?.peers.get(peer.origin.stableId)).toBe(peer);
    const edge = synthetic("direct", selected.origin.stableId, peer.origin.stableId);
    edge.key = key;
    edge.evidence = edge.evidence.map(({ originId }) => ({ originId, field: key.kind, value: key.value }));
    if (key.kind === "secondary") {
      edge.strength = "candidate";
      edge.confidence = "low";
    }
    const lookup = items.map((item, i) => i === missingActivityAt
      ? { ...item, origin: { ...item.origin, activityId: null } } : item);
    const data = makeData({ items: lookup, edges: [edge], builtFor: window.sessionKey });
    data.linkIdentity = { preview: items, conflictingIds: new Set<string>() };
    expect(data.model?.linkedPairs[0]?.endpointObservations).toEqual([edge.evidence]);
    return detailLinks(targets, { ...data, inputRecords: records, duplicateOriginIds: new Set<string>() }).get(peer);
  }

  it.each([
    [123, "123|1970-01-01T00:10:00Z", "exact"],
    [123, "124|1970-01-01T00:10:00Z", undefined],
    [123, "123|1970-01-01T00:10:01Z", undefined],
    [0, "0|1970-01-01T00:10:00Z", undefined],
  ] as const)("checks nonzero PID %i and offset-equivalent starts against %s", async (processId, value, expected) => {
    expect(await link({ kind: "processStart", value }, [
      { ...recordFor(1), processId, processStartTime: "1970-01-01T00:10:00Z" },
      { ...recordFor(2), processId, processStartTime: "1970-01-01T02:10:00+02:00" },
    ])).toBe(expected);
  });

  it.each([
    ["desktop-01|s", "candidate"], ["desktop-02|s", undefined], ["desktop-01|", undefined],
  ] as const)("checks the secondary key cited at both endpoints: %s", async (value, expected) => {
    expect(await link({ kind: "secondary", value }, [recordFor(1), recordFor(2)])).toBe(expected);
  });

  it.each([0, 1])("withholds an activity absent only from lookup endpoint %i", async (index) => {
    expect(await link({ kind: "activityId", value: "x" }, [
      { ...recordFor(1), activityId: "x" }, { ...recordFor(2), activityId: "x" },
    ], index)).toBeUndefined();
  });

  it.each([
    ["2016-12-31T23:59:60.001Z", "exact"],
    ["2016-12-31T23:59:59.001Z", undefined],
    ["2017-01-01T00:00:00.001Z", undefined],
    ["2016-12-31T23:59:60.001001Z", undefined],
  ] as const)("checks a WMI leap-second process start against %s", async (start, expected) => {
    const process = { processId: 123, processStartTime: "20161231235960.001000+000" };
    expect(await link({ kind: "processStart", value: `123|${start}` }, [
      { ...recordFor(1), ...process }, { ...recordFor(2), ...process },
    ])).toBe(expected);
  });

  it.each([["", "exact"], ["00", "exact"], ["01", undefined]] as const)(
    "checks digits after nanosecond precision: '%s'", async (extra, expected) => {
      const start = "1970-01-01T00:10:00.123456789";
      expect(await link({ kind: "processStart", value: `123|${start}Z` }, [
        { ...recordFor(1), processId: 123, processStartTime: `${start}Z` },
        { ...recordFor(2), processId: 123, processStartTime: `${start}${extra}Z` },
      ])).toBe(expected);
    },
  );

  it.each([["1", "exact"], ["2", undefined]] as const)(
    "checks the provider/channel key's cited record number %s", async (number, expected) => {
      const key = { kind: "providerChannelEventRecord", value: `4:Live|1:p|6:system|101|1:${number}` } as const;
      expect(await link(key, [recordFor(1), { ...recordFor(1), id: 2, computer: "desktop-01." }])).toBe(expected);
    },
  );

  it.each([["desktop-01.", "exact"], ["DESKTOP-02", undefined]] as const)(
    "checks the shared activity's machine scope against %s", async (computer, expected) => {
      expect(await link({ kind: "activityId", value: "x" }, [
        { ...recordFor(1), activityId: "x" }, { ...recordFor(2), activityId: "x", computer },
      ])).toBe(expected);
    },
  );
});

describe("Details binding to session inputs", () => {
  const selected = { ...recordFor(42), timestampEpoch: center };
  const twins = Array.from({ length: 12 }, (_, i) => ({ ...selected, id: i + 1 }));
  const archived = { ...selected, id: 41, originKind: "log" as const };
  const submitted = [...twins, archived, selected];
  const loaded = [selected, archived, ...twins.slice().reverse()];
  const item = eventItem(42, center);
  const origin = item.origin;
  if (origin.kind !== "event") throw new Error("Expected an event fixture");
  const occurrence = (inputOrdinal: number): TimelineItem => ({ ...item, origin: { ...origin, inputOrdinal } });
  const others = twins.map((_, ordinal) => occurrence(ordinal));
  const target = occurrence(submitted.length - 1);

  describe("archived text at the selected instant", () => {
    const bundle = "CMTRACE-20260822-120000-HOST-fedcba9876543210fedcba9876543210";
    const file = `${bundle}/evidence/Logs/AgentExecutor.log`;
    const row = { ...archived, eventRecordId: 19, eventRecordIdText: "00019", sourceLabel: file,
      provider: " AgentExecutor ", computer: " DESKTOP-01 ", message: "Starting Powershell Execution" };
    const logOrigin = { kind: "log" as const, file, source: file, component: "AgentExecutor",
      line: 19, recordId: 19, machine: "DESKTOP-01", bundle };
    const line: TimelineItem = { timestampMs: center, severity: "info", message: row.message, origin: logOrigin };
    const archiveAt = (ordinal: number): TimelineItem => ({ ...line, logInput: { kind: "record", ordinal } });
    const log = archiveAt(twins.length);
    const unbiased = { rows: others, nearestProven: true, selected: null };

    function bind(window: Awaited<ReturnType<typeof read>>["window"], input = row,
      displayable: (item: TimelineItem) => boolean = visible, extra: (typeof row)[] = []) {
      return bindDetailContext(window, window.sessionKey, [input, ...twins, ...extra],
        [...twins, input, ...extra], input, displayable);
    }

    it.each([false, true])("keeps a standalone lookalike separate in a dock archive tie (cut: %s)", async (cut) => {
      const standalone: TimelineItem = { ...line, logInput: { kind: "entry", ordinal: 0 } };
      const archive = archiveAt(0);
      const records = [row, ...twins];
      const all = [standalone, archive, occurrence(1)];
      const { window } = await read(all, visible, 1, cut ? 2 : 3, 75_000);
      const result = bindWindowSelection(window, window.sessionKey, records, records, row, visible);
      expect(result?.selected).toBe(cut ? null : archive);
      expect(result?.nearbyCandidates()).toEqual(cut ? [standalone] : [standalone, all[2]]);
    });

    it("excludes an archive claiming a Windows event slot from dock context but keeps its standalone lookalike", async () => {
      const records = [row, ...twins];
      const standalone: TimelineItem = { ...line, logInput: { kind: "entry", ordinal: 0 } };
      const peer = occurrence(2);
      const { window } = await read([standalone, archiveAt(1), peer], visible, 1, 3, 75_000);
      const result = bindWindowSelection(window, window.sessionKey, records, records, row, visible);
      expect(result?.selected).toBeNull();
      expect(result?.nearbyCandidates()).toEqual([standalone, peer]);
    });

    it.each([false, true])("excludes competing standalone dock claims before filtering (hidden rival: %s)", async (hidden) => {
      const records = [row, selected];
      const event = occurrence(1);
      const archive = archiveAt(0);
      const entry = (n: number, ordinal: number): TimelineItem => ({
        ...line, timestampMs: center + n, message: `Log line ${n}`,
        origin: { ...logOrigin, line: n, recordId: n }, logInput: { kind: "entry", ordinal },
      });
      const rival = entry(21, 0);
      const peer = entry(22, 1);
      const all = [event, archive, entry(20, 0), rival, peer];
      const displayable = (item: TimelineItem) => !hidden || item !== rival;
      const { window } = await read(all, displayable, 1, all.length, 75_000);
      const result = bindWindowSelection(window, window.sessionKey, records, records, selected, displayable);
      expect(result?.selected).toBe(event);
      expect(result?.nearbyCandidates()).toEqual([archive, peer]);
    });

    it("keeps the verified source line in a thirteen-way tie despite its different grid ID", async () => {
      const { window } = await read([...others, log]);
      const result = bind(window);
      expect(result?.selected).toBe(log);
      expect(result?.rows).toEqual([...others.slice(0, 11), log]);
      expect(result?.nearestProven).toBe(true);
      expect(bind(window, row, (item) => item !== log)).toEqual(unbiased);
    });

    it.each([
      ["missing", line],
      ["standalone", { ...line, logInput: { kind: "entry", ordinal: twins.length } }],
      ["wrong record", archiveAt(0)],
    ] as const)("leaves a matching line unbiased with a %s position", async (_reason, candidate) => {
      const { window } = await read([...others, candidate]);
      expect(bind(window)).toEqual(unbiased);
    });

    it.each([
      ["archive", "record"], ["archive", "entry"], ["event", "record"], ["event", "entry"],
    ] as const)("checks the selected %s against a later hidden %s position", async (kind, inputKind) => {
      const input = kind === "archive" ? row : selected;
      const records = [...twins, input];
      const candidate = kind === "archive" ? log : occurrence(twins.length);
      const later: TimelineItem = { ...line, timestampMs: center + 1,
        origin: { ...logOrigin, line: 20, recordId: 20 }, logInput: { kind: inputKind, ordinal: twins.length } };
      const displayable = (item: TimelineItem) => item !== later;
      const { window } = await read([...others, candidate, later], displayable);
      const result = bindDetailContext(window, window.sessionKey, records, records, input, displayable);
      if (inputKind === "record") expect(result).toEqual(unbiased);
      else expect(result?.selected).toBe(candidate);
    });

    it.each(["tied", "hidden", "off-center"] as const)(
      "withholds archive selection when a %s event claims its submitted position", async (mode) => {
        const peers = others.slice(0, 11);
        const conflict = { ...occurrence(twins.length), timestampMs: mode === "off-center" ? center + 1 : center };
        const items = mode === "off-center" ? [...peers, log, conflict] : [...peers, conflict, log];
        const displayable = (item: TimelineItem) => mode !== "hidden" || item !== conflict;
        const { window } = await read(items, displayable);
        expect(bind(window, row, displayable)).toEqual({
          rows: [...peers, mode === "tied" ? conflict : log], nearestProven: true, selected: null,
        });
      },
    );

    it.each([
      ["archive", "event", true], ["archive", "event", false], ["event", "event", true], ["event", "event", false],
      ["archive", "record", true], ["archive", "entry", false], ["event", "record", true], ["event", "entry", false],
    ] as const)("checks a discarded wider claim for the selected %s from %s (same record: %s)", async (kind, source, same) => {
      const input = kind === "archive" ? row : selected;
      const kept = kind === "archive" ? archiveAt(2) : occurrence(2);
      const records = [
        { ...selected, id: 1, timestampEpoch: center - 12_000 },
        { ...selected, id: 2, timestampEpoch: center - 11_000 },
        input,
      ];
      const discarded: TimelineItem = source === "event" ? occurrence(same ? 2 : 0) : {
        ...line, origin: { ...logOrigin, line: 20, recordId: 20 }, logInput: { kind: source, ordinal: 2 },
      };
      const all = [
        { ...discarded, timestampMs: center - 12_000 },
        { ...occurrence(1), timestampMs: center - 11_000 },
        kept,
      ];
      const { window, probes } = await read(all, visible, 2, 1);
      expect(probes).toEqual([5_000, 30_000]);
      expect(window).toMatchObject({ calls: 2, stoppedBy: "callLimit", halfWidthMs: 5_000,
        complete: true, windowItems: 1, omittedItems: 0, items: [kept] });
      expect(bindDetailContext(window, window.sessionKey, records, records, input, visible)).toEqual({
        rows: [kept], nearestProven: false, selected: same ? null : kept,
      });
    });

    it.each([false, true])("counts duplicate log origins before filtering (hidden duplicate: %s)", async (hidden) => {
      const duplicate = { ...log, origin: { ...logOrigin } };
      const displayable = (item: TimelineItem) => !hidden || item !== duplicate;
      const { window } = await read([...others, log, duplicate], displayable);
      expect(bind(window, row, displayable)).toEqual(unbiased);
    });

    it("rejects a standalone source, different instant or mismatched archive provenance", async () => {
      const mismatches = [
        { source: "writer.cpp" }, { file: "Other.log" }, { component: "Other" }, { machine: null },
        { bundle: null }, { line: row.id }, { recordId: row.id },
      ];
      const candidates: TimelineItem[] = mismatches.map((fields) => ({ ...log, origin: { ...logOrigin, ...fields } }));
      candidates.push({ ...log, timestampMs: center + 1 });
      for (const candidate of candidates) {
        const { window } = await read([...others, candidate]);
        expect(bind(window)).toEqual(unbiased);
      }
    });

    it("rejects malformed or conflicting decimal identities and duplicate archive inputs", async () => {
      const { window } = await read([...others, log]);
      for (const eventRecordIdText of ["19.0", "41"]) {
        expect(bind(window, { ...row, eventRecordIdText })).toEqual(unbiased);
      }
      for (const duplicate of [row, { ...row, id: 43 }]) {
        expect(bind(window, row, visible, [duplicate])).toEqual(unbiased);
      }
    });

    it("gives no preference to an archive occurrence in an incomplete center tie", async () => {
      const { window } = await read([...others, log]);
      const partial = { ...window, complete: false, stoppedBy: "callLimit" as const,
        windowItems: window.items.length + 1, omittedItems: 1 };
      expect(bind(partial)).toEqual({ ...unbiased, nearestProven: false });
    });
  });

  it.each(["complete", "cut tie", "rival", "external dispute"] as const)(
    "keeps selected-position claims out of dock context during a %s read", async (mode) => {
      const ordinal = submitted.indexOf(selected);
      const peerRecord = { ...recordFor(43), timestampEpoch: center };
      const peer = eventItem(43, center);
      if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
      peer.origin.inputOrdinal = submitted.length;
      const grid = [peerRecord, ...loaded];
      const inputs = [...submitted, peerRecord];
      const all = [peer, target];
      if (mode === "cut tie") all.push(occurrence(0));
      if (mode === "rival") {
        all.push({ ...item, origin: { ...origin, stableId: "rival", provider: "Other", inputOrdinal: ordinal } });
      }
      const { window } = await read(all, visible, 1, mode === "cut tie" ? 2 : all.length, 75_000);
      expect(window.complete).toBe(mode !== "cut tie");
      const disputes = mode === "external dispute" ? new Set([ordinal]) : undefined;
      const bind = (key: string) => bindWindowSelection(window, key, grid, inputs, selected, visible, disputes);
      const result = bind(window.sessionKey);
      const details = bindDetailContext(window, window.sessionKey, grid, inputs, selected, visible, disputes);
      expect(result?.selected).toBe(mode === "complete" ? target : null);
      expect(result?.selected).toBe(details?.selected);
      expect(result?.nearbyCandidates()).toEqual([peer]);
      expect(bind(`${window.sessionKey}:stale`)).toBeNull();
    },
  );

  it.each(["hidden rival", "disputed field-only match"] as const)(
    "excludes a dock peer with a %s without disturbing the verified center", async (mode) => {
      const peerRecord = { ...recordFor(43), timestampEpoch: center };
      const inputs = [...submitted, peerRecord];
      const grid = [peerRecord, ...loaded];
      const peer = eventItem(43, center);
      if (peer.origin.kind !== "event") throw new Error("Expected an event fixture");
      if (mode === "hidden rival") peer.origin.inputOrdinal = submitted.length;
      const rival = { ...peer, origin: { ...peer.origin, stableId: "rival" } };
      const all = mode === "hidden rival" ? [target, peer, rival] : [target, peer];
      const displayable = (item: TimelineItem) => item !== rival;
      const disputes = mode === "disputed field-only match" ? new Set([submitted.length]) : undefined;
      const { window } = await read(all, displayable, 1, all.length, 75_000);
      const result = bindWindowSelection(window, window.sessionKey, grid, inputs, selected, displayable, disputes);
      expect(result?.selected).toBe(target);
      expect(result?.nearbyCandidates()).toEqual([]);
    },
  );

  it("verifies a center tie crossed by a contiguous prefix but not across an unread gap", async () => {
    const all = [...others, target, eventItem(43, center + 1), eventItem(44, center + 2)];
    const window = await loadCorrelationWindow({
      status, centerMs: center, halfWidthMs: DETAIL_CONTEXT_HALF_WIDTH_MS, limit: 14, maxCalls: 1,
      isCancelled: () => false, widening: detailContextWidening(visible),
      deps: {
        queryWindow: async (_id, startMs, endMs, limit) => ({
          ...status, startMs, endMs, items: all.slice(0, limit), totalItems: all.length, offset: 0,
          windowItemsBeforeCenter: 0, windowItems: all.length, omittedItems: all.length - limit,
          nextOffset: limit, serializedBytes: 4_096,
        }),
      },
    });
    expect(window).toMatchObject({ calls: 1, complete: false, stoppedBy: "callLimit", error: null,
      windowItems: 15, omittedItems: 1, items: all.slice(0, 14) });
    expect(window.hasUnreadGap).toBeUndefined();
    const gap = { ...window, hasUnreadGap: true as const };
    delete gap.centerComplete;
    const uncertain = bindDetailContext(gap, window.sessionKey, loaded, submitted, selected, visible);
    expect(uncertain).toEqual({ rows: others, nearestProven: false, selected: null });
    expect(detailContextWidening(visible).hasEnough(gap)).toBe(false);

    const result = bindDetailContext(window, window.sessionKey, loaded, submitted, selected, visible);
    expect(result?.selected).toBe(target);
    expect(result?.rows).toEqual([...others.slice(0, 11), target]);
    expect(result?.nearestProven).toBe(true);
    expect(detailContextWidening(visible).hasEnough(window)).toBe(true);
  });

  it("uses the submitted ordinal including archived rows and favors only the selected occurrence", async () => {
    const { window, probes } = await read([...others, target]);
    expect(probes).toEqual([5_000]);
    const result = bindDetailContext(window, window.sessionKey, loaded, submitted, selected, visible);
    expect(result?.selected).toBe(target);
    expect(result).toEqual({ ...rankDetailContext(window, visible, target), selected: target });
    expect(result?.rows).toEqual([...others.slice(0, 11), target]);
    const displayable = (row: TimelineItem) => row !== others[0];
    expect(bindDetailContext(window, window.sessionKey, loaded, submitted, selected, displayable)?.rows)
      .toEqual([...others.slice(1), target]);
  });

  it("withdraws center preference when Links disputes the submitted position outside this window", async () => {
    const { window } = await read([...others, target]);
    const bind = (ordinal: number) =>
      bindDetailContext(window, window.sessionKey, loaded, submitted, selected, visible, new Set([ordinal]));

    expect(bind(loaded.indexOf(selected))?.selected).toBe(target);
    expect(bind(submitted.indexOf(selected))).toEqual({ rows: others, nearestProven: true, selected: null });
  });

  it("drops stale sessions, different center instants and selections absent by reference from either input", async () => {
    const { window } = await read([target]);
    const key = window.sessionKey;
    const moved = { ...selected, timestampEpoch: center + 1 };
    expect(bindDetailContext(window, `${key}:stale`, loaded, submitted, selected, visible)).toBeNull();
    expect(bindDetailContext(window, key, [moved, ...twins, archived], [...twins, archived, moved], moved, visible))
      .toBeNull();
    expect(bindDetailContext(window, key, loaded, submitted, { ...selected }, visible)).toBeNull();
    expect(bindDetailContext(window, key, [{ ...selected }, archived, ...twins], submitted, selected, visible))
      .toBeNull();
    expect(bindDetailContext(window, key, loaded, [...twins, archived, { ...selected }], selected, visible))
      .toBeNull();
  });

  it.each([false, true])("leaves conflicting claims on the selected ordinal unbiased (hidden conflict: %s)", async (hidden) => {
    const conflict = { ...item, origin: { ...origin, inputOrdinal: submitted.length - 1, provider: "Other" } };
    const displayable = (row: TimelineItem) => !hidden || row !== conflict;
    const { window } = await read([...others, target, conflict], displayable);
    const result = bindDetailContext(window, window.sessionKey, loaded, submitted, selected, displayable);
    expect(result).toEqual({ rows: others, nearestProven: true, selected: null });
  });

  it("keeps unbiased context for absent, unverified or duplicate center occurrences", async () => {
    const mismatch = { ...item, origin: { ...origin, inputOrdinal: submitted.length - 1, provider: "Other" } };
    for (const extra of [[], [item], [occurrence(twins.length)], [mismatch], [target, occurrence(submitted.length - 1)]]) {
      const { window } = await read([...others, ...extra]);
      const result = bindDetailContext(window, window.sessionKey, loaded, submitted, selected, visible);
      expect(result).toEqual({ ...rankDetailContext(window, visible, null), selected: null });
      expect(result?.rows).toEqual(others);
      expect(result?.nearestProven).toBe(true);
    }
  });

  it("distinguishes an incomplete center tie from a retained complete center on a partial read", async () => {
    const { window } = await read([...others, target]);
    const partial = { ...window, complete: false, stoppedBy: "callLimit" as const,
      windowItems: window.items.length + 1, omittedItems: 1 };
    const result = bindDetailContext(partial, window.sessionKey, loaded, submitted, selected, visible);
    expect(result).toEqual({ ...rankDetailContext(partial, visible, null), selected: null });
    expect(result?.rows).toEqual(others);
    const retained = { ...partial, centerComplete: true as const };
    const verified = bindDetailContext(retained, window.sessionKey, loaded, submitted, selected, visible);
    expect(verified?.selected).toBe(target);
    expect(verified).toEqual({ ...rankDetailContext(retained, visible, target), selected: target });
    expect(verified?.nearestProven).toBe(false);
  });
});

describe("Details context", () => {
  it.each(widths)("stops when the twelfth displayable row enters at ±%i ms", async (width) => {
    const near = Array.from({ length: 11 }, (_, i) => eventItem(i + 1, center + i - 5));
    const hidden = eventItem(12, center + 6);
    const displayable = (item: TimelineItem) => item !== hidden;
    // AgentExecutor.log exemplar from evtx-correlation-window.test.ts.
    const file = "C:\\Logs\\AgentExecutor.log";
    const log: TimelineItem = { timestampMs: center - width, severity: "info",
      message: "Starting Powershell Execution", origin: { kind: "log", file, source: file,
        component: "AgentExecutor", line: 19, recordId: 19, machine: null, bundle: null } };
    const { window, probes } = await read([log, ...near, hidden], displayable);
    expect(probes).toEqual(widths.filter((probe) => probe <= width));
    const result = rankDetailContext(window, displayable, null);
    expect(result.rows).toEqual([log, ...near]);
    expect(result.nearestProven).toBe(true);
  });

  it("chooses by distance before restoring timeline order and leaves the read intact", async () => {
    const offsets = [-8, -7, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, 7];
    const items = offsets.map((ms, i) => eventItem(i + 1, center + ms));
    const { window } = await read(items);
    expect(rankDetailContext(window, visible, null).rows).toEqual(items.slice(2, 14));
    expect(window.items).toEqual(items);
    const partial = { ...window, complete: false, stoppedBy: "callLimit" as const,
      windowItems: items.length + 1, omittedItems: 1, centerComplete: true as const };
    // The twelfth row is 6 ms away and the ordered prefix already reaches +7 ms.
    expect(rankDetailContext(partial, visible, null).nearestProven).toBe(true);
    expect(detailContextWidening(visible).hasEnough(partial)).toBe(true);
    const gap = { ...partial, hasUnreadGap: true as const };
    expect(rankDetailContext(gap, visible, null).nearestProven).toBe(false);
    expect(detailContextWidening(visible).hasEnough(gap)).toBe(false);
  });

  it("favors only the verified occurrence in a center tie sharing one stable ID", async () => {
    const item = eventItem(1, center);
    const origin = item.origin;
    if (origin.kind !== "event") throw new Error("Expected an event fixture");
    const items = Array.from({ length: 13 }, (_, inputOrdinal) => ({ ...item, origin: { ...origin, inputOrdinal } }));
    const { window } = await read(items);
    expect(rankDetailContext(window, visible, null).rows).toEqual(items.slice(0, 12));
    expect(rankDetailContext(window, visible, items[12]).rows).toEqual([...items.slice(0, 11), items[12]]);
    const unverified = { ...window, halfWidthMs: 0, startMs: center, endMs: center };
    const point = { ...unverified, centerComplete: true as const };
    const widening = detailContextWidening(visible);
    expect(widening.hasEnough(point)).toBe(true);
    expect(rankDetailContext(point, visible, items[12])).toEqual({
      rows: [...items.slice(0, 11), items[12]], nearestProven: true,
    });
    for (const uncertain of [
      unverified,
      { ...point, complete: false, items: items.slice(0, 12), omittedItems: 1, stoppedBy: "callLimit" as const },
      { ...point, stoppedBy: "error" as const, error: "continuation failed" },
    ]) {
      expect(widening.hasEnough(uncertain)).toBe(false);
      expect(rankDetailContext(uncertain, visible, null).nearestProven).toBe(false);
    }
  });

  it("counts only rows within the closed five-minute radius on a wider read", async () => {
    const near = Array.from({ length: 11 }, (_, i) => eventItem(i + 1, center + i - 5));
    const { window } = await read(near);
    const wide = { ...window, halfWidthMs: 600_000, startMs: center - 600_000, endMs: center + 600_000,
      items: [...near, eventItem(12, center + 300_001)], windowItems: 12 };
    const edges = [eventItem(12, center - 300_000), ...near.slice(0, 10), eventItem(13, center + 300_000)];
    expect(rankDetailContext({ ...wide, items: edges }, visible, null))
      .toEqual({ rows: edges, nearestProven: true });
    expect(rankDetailContext(wide, visible, null)).toEqual({ rows: near, nearestProven: false });
    expect(detailContextWidening(visible).hasEnough(wide)).toBe(false);
  });

  it("requires the full five minutes to prove a sparse result", async () => {
    const items = [eventItem(1, center)];
    const limited = await read(items, visible, 1);
    expect(limited.window).toMatchObject({ complete: true, stoppedBy: "callLimit", halfWidthMs: 5_000 });
    expect(rankDetailContext(limited.window, visible, null).nearestProven).toBe(false);
    const full = await read(items);
    expect(full.probes).toEqual(widths);
    expect(rankDetailContext(full.window, visible, null).nearestProven).toBe(true);
  });
});
