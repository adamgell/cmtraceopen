import { describe, expect, it } from "vitest";
import { requireValue } from "../../test-utils/require-value";
import {
  buildGroupSummaries,
  classifyChannelReads,
  GROUP_RECENT_ITEMS,
  GROUP_TREND_BINS,
  groupedViewField,
  trendWindowLabel,
  type ChannelReadKind,
  type ChannelReads,
  type GroupSummariesInput,
} from "./evtx-group-summaries";
import type { ChannelReadRecord } from "./evtx-store";
import { formatCoverageGap } from "./evtx-coverage";
import { buildGroupedRows, sortRecords } from "./evtx-filter";
import type { EvtxLevel, EvtxRecord } from "./types";

const HOUR = 60 * 60 * 1000;
/** 2026-10-06 00:00:00 UTC. */
const DAY_START = Date.UTC(2026, 9, 6);
const NOW = DAY_START + 24 * HOUR;

let nextId = 1;
function rec(partial: Partial<EvtxRecord> & { at?: number }): EvtxRecord {
  const { at, ...rest } = partial;
  const id = nextId++;
  return {
    id,
    eventRecordId: id,
    timestamp: "",
    timestampEpoch: at ?? DAY_START + HOUR,
    provider: "Service Control Manager",
    channel: "System",
    eventId: 7036,
    level: "Information",
    computer: "PC01",
    message: "The service entered the running state.",
    eventData: [],
    rawXml: "<Event />",
    sourceLabel: "System.evtx",
    ...rest,
  };
}

/** Channel reads from a table; a channel not listed is complete. */
function reads(
  kinds: Record<string, ChannelReadKind> = {},
  unattributedLoss = false,
): ChannelReads {
  return { kind: (channel) => kinds[channel] ?? "complete", unattributedLoss };
}

/**
 * The record a load leaves for `channel` when it returned that channel's records in `returned`,
 * sent at `readThrough`.
 */
function loadRead(
  channel: string,
  returned: readonly EvtxRecord[],
  readThrough = NOW,
  serverFiltered = false,
): ChannelReadRecord {
  const own = returned.filter((record) => record.channel === channel);
  const placed = own.map((record) => record.timestampEpoch).filter((at): at is number => at !== null && Number.isFinite(at));
  return {
    readThrough,
    oldestPlacedMs: placed.length > 0 ? Math.min(...placed) : null,
    returnedCount: own.length,
    ...(own.length === 0 && !serverFiltered ? { emptyReadStart: readThrough - 24 * HOUR } : {}),
    serverFiltered,
  };
}

type InputOverrides = Partial<GroupSummariesInput> & {
  /**
   * Shorthand: each listed channel's load returned its loaded records and was sent at the given
   * time. Ignored when `loadReads` is given.
   */
  readThrough?: ReadonlyMap<string, number>;
};

/**
 * Defaults: live, a 24 h window ending NOW, every channel of the loaded records in scope, each
 * loaded by a time-only read that returned its loaded records and was sent at NOW.
 */
function input(overrides: InputOverrides): GroupSummariesInput {
  const { readThrough, ...rest } = overrides;
  const records = rest.records ?? [];
  const loadedRecords = rest.loadedRecords ?? records;
  const channels = [...new Set(loadedRecords.map((record) => record.channel))];
  const sentAt = readThrough ?? new Map(channels.map((channel) => [channel, NOW] as const));
  return {
    records,
    loadedRecords,
    field: "eventId",
    timeZoneMode: "utc",
    timeWindow: "24h",
    nowMs: NOW,
    sourceMode: "live",
    channelReads: reads(),
    scopeChannels: channels,
    loadReads: new Map(
      [...sentAt].map(([channel, at]) => [channel, loadRead(channel, loadedRecords, at)] as const),
    ),
    ...rest,
  };
}

/** Bins of `trend` from `from` to `to` inclusive. */
const bins = (trend: readonly (number | null)[], from: number, to: number) =>
  trend.slice(from, to + 1);

/** The bin a timestamp falls in on a 24 h axis ending at NOW: one bin per hour. */
const hourBin = (at: number) => Math.floor((at - DAY_START) / HOUR);

describe("groupedViewField", () => {
  it("uses the first Group by field and defaults to Event ID when Group by is None", () => {
    expect(groupedViewField([])).toBe("eventId");
    expect(groupedViewField(["provider", "level"])).toBe("provider");
  });
});

describe("trendWindowLabel", () => {
  it("names each window for the trend header", () => {
    expect(trendWindowLabel("1h")).toBe("1 h");
    expect(trendWindowLabel("24h")).toBe("24 h");
    expect(trendWindowLabel("7d")).toBe("7 d");
    expect(trendWindowLabel("30d")).toBe("30 d");
    expect(trendWindowLabel("all")).toBe("All loaded");
  });
});

describe("buildGroupSummaries: grouping, counts and sort (spec 8.8)", () => {
  it("groups by the key with the same labels the table's group headers use", () => {
    const records = [
      rec({ provider: "A" }),
      rec({ provider: "B" }),
      rec({ provider: "" }),
      rec({ provider: "A" }),
    ];
    const result = buildGroupSummaries(input({ records, field: "provider" }));
    const tableLabels = buildGroupedRows(records, ["provider"], new Set(), "utc")
      .filter((row) => row.kind === "group")
      .map((row) => (row.kind === "group" ? row.label : ""));
    expect(result.summaries.map((summary) => summary.value).sort()).toEqual(
      [...tableLabels].sort(),
    );
    expect(result.summaries.find((summary) => summary.value === "A")?.count).toBe(2);
    expect(result.summaries.find((summary) => summary.value === "(no provider)")?.count).toBe(1);
  });

  it("sorts by severity rank, then count descending, then the latest last seen", () => {
    const records = [
      // 100: three Information events.
      rec({ eventId: 100, at: DAY_START + 1 * HOUR }),
      rec({ eventId: 100, at: DAY_START + 2 * HOUR }),
      rec({ eventId: 100, at: DAY_START + 3 * HOUR }),
      // 200: one Error event, so it outranks every Information group whatever its count.
      rec({ eventId: 200, level: "Error", at: DAY_START + 1 * HOUR }),
      // 300 and 301: one Warning each; 301 was seen later, so it comes first.
      rec({ eventId: 300, level: "Warning", at: DAY_START + 1 * HOUR }),
      rec({ eventId: 301, level: "Warning", at: DAY_START + 5 * HOUR }),
      // 400: two Warning events, so it leads the Warning groups on count.
      rec({ eventId: 400, level: "Warning", at: DAY_START + 1 * HOUR }),
      rec({ eventId: 400, level: "Warning", at: DAY_START + 2 * HOUR }),
      // 500: one Critical event.
      rec({ eventId: 500, level: "Critical", at: DAY_START + 1 * HOUR }),
      // 600: one Verbose event.
      rec({ eventId: 600, level: "Verbose", at: DAY_START + 1 * HOUR }),
    ];
    const order = buildGroupSummaries(input({ records })).summaries.map((s) => s.value);
    expect(order).toEqual(["500", "200", "400", "301", "300", "100", "600"]);
  });

  it("breaks a full tie on the key, numerically for Event IDs, so the order is stable", () => {
    const at = DAY_START + HOUR;
    const records = [rec({ eventId: 20, at }), rec({ eventId: 3, at }), rec({ eventId: 100, at })];
    expect(buildGroupSummaries(input({ records })).summaries.map((s) => s.value)).toEqual([
      "3",
      "20",
      "100",
    ]);
  });

  it("ranks a group at its most severe level", () => {
    const records = [
      rec({ eventId: 1000, level: "Information" }),
      rec({ eventId: 1000, level: "Error" }),
      rec({ eventId: 1000, level: "Warning" }),
    ];
    const [summary] = buildGroupSummaries(input({ records })).summaries;
    expect(summary.level).toBe<EvtxLevel>("Error");
  });

  it("lists the distinct event IDs and providers of a group", () => {
    const records = [
      rec({ eventId: 1000, provider: "Application Error" }),
      rec({ eventId: 1000, provider: "Other Provider" }),
      rec({ eventId: 1000, provider: "Application Error" }),
    ];
    const [summary] = buildGroupSummaries(input({ records })).summaries;
    expect(summary.eventIds).toEqual([1000]);
    expect(summary.providers).toEqual(["Application Error", "Other Provider"]);
    const byProvider = buildGroupSummaries(
      input({
        records: [rec({ eventId: 2, provider: "P" }), rec({ eventId: 1, provider: "P" })],
        field: "provider",
      }),
    ).summaries[0];
    expect(byProvider.eventIds).toEqual([1, 2]);
  });

  it("keeps archived text visible in its own table bucket for Event ID grouping", () => {
    const event = rec({ originKind: "event", eventId: 0 });
    const text = rec({ originKind: "log", eventId: 0 });
    const rows = buildGroupedRows([event, text], ["eventId"], new Set());
    expect(rows.map((row) => row.kind === "group" ? row.label : row.record)).toEqual([
      "0", event, "(no Event ID)", text,
    ]);
  });

  it("keeps a real Windows ID zero separate from the archived text placeholder", () => {
    const event = rec({ originKind: "event", eventId: 0 });
    const text = rec({ originKind: "log", eventId: 0, sourceLabel: "archive.zip::agent.log" });
    const { summaries } = buildGroupSummaries(input({ records: [event, text], sourceMode: "files" }));
    const zero = summaries.find((group) => group.value === "0");
    expect(zero?.count).toBe(1);
    expect(zero?.recent).toEqual([event]);
    expect(summaries.filter((group) => group.eventIds.includes(0))).toEqual([zero]);
  });

  it("returns no summaries for no records", () => {
    const result = buildGroupSummaries(input({ records: [] }));
    expect(result.summaries).toEqual([]);
  });
});

describe("buildGroupSummaries: typical message and last seen", () => {
  it("takes the most frequent message", () => {
    const records = [
      rec({ message: "rare", at: DAY_START + 9 * HOUR }),
      rec({ message: "common", at: DAY_START + 1 * HOUR }),
      rec({ message: "common", at: DAY_START + 2 * HOUR }),
    ];
    expect(buildGroupSummaries(input({ records })).summaries[0].typicalMessage).toBe("common");
  });

  it("gives a tie to the message seen latest", () => {
    const records = [
      rec({ message: "older", at: DAY_START + 1 * HOUR }),
      rec({ message: "newer", at: DAY_START + 4 * HOUR }),
      rec({ message: "older", at: DAY_START + 2 * HOUR }),
      rec({ message: "newer", at: DAY_START + 3 * HOUR }),
    ];
    expect(buildGroupSummaries(input({ records })).summaries[0].typicalMessage).toBe("newer");
  });

  it.each([DAY_START + HOUR, null])(
    "breaks a typical-message tie by ordinal text in either input order at %s",
    (timestampEpoch) => {
      const service = rec({ timestampEpoch });
      const common = rec({ timestampEpoch, message: "common" });
      for (const records of [[common, service], [service, common]]) {
        const [group] = buildGroupSummaries(input({ records, timeWindow: "all" })).summaries;
        expect(group.typicalMessage).toBe("The service entered the running state.");
      }
    },
  );

  it("never picks an empty message over a real one, and is empty only when every message is", () => {
    const records = [rec({ message: "" }), rec({ message: "" }), rec({ message: "real" })];
    expect(buildGroupSummaries(input({ records })).summaries[0].typicalMessage).toBe("real");
    const blank = buildGroupSummaries(input({ records: [rec({ message: "  " })] }));
    expect(blank.summaries[0].typicalMessage).toBe("");
  });

  it("reports the latest timestamp as last seen, and null when no record has one", () => {
    const records = [
      rec({ at: DAY_START + 2 * HOUR }),
      rec({ at: DAY_START + 7 * HOUR }),
      rec({ timestampEpoch: null }),
    ];
    expect(buildGroupSummaries(input({ records })).summaries[0].lastSeenMs).toBe(
      DAY_START + 7 * HOUR,
    );
    const none = buildGroupSummaries(
      input({ records: [rec({ timestampEpoch: null })], timeWindow: "all" }),
    );
    expect(none.summaries[0].lastSeenMs).toBeNull();
  });
});

describe("buildGroupSummaries: recent items", () => {
  it("keeps Table input order across the eight-item cutoff for equal instants", () => {
    const ids = [42, 3, 68, 17, 35, 72, 11, 8, 99];
    const stamps = [
      "2026-10-06T01:00:00.1230001Z",
      "2026-10-06T02:00:00.12300010+01:00",
      "2026-10-05T21:00:00.123000100-04:00",
    ];
    const records = ids.map((id, i) => rec({
      id, eventRecordId: id, timestampEpoch: i % 2 === 0 ? DAY_START + HOUR + 123 : null,
      timestamp: requireValue(stamps[i % stamps.length]), message: i === 0 ? "Zulu" : i === 8 ? "Alpha" : "",
    }));
    expect(sortRecords(records, "time", "desc").map(row => row.id)).toEqual(ids);
    const [group] = buildGroupSummaries(input({ records })).summaries;
    expect(group.count).toBe(9);
    expect(group.typicalMessage).toBe("Alpha");
    expect(group.recent.map(row => row.id)).toEqual([42, 3, 68, 17, 35, 72, 11, 8]);
  });

  it(`keeps the ${GROUP_RECENT_ITEMS} most recent records, newest first`, () => {
    const records = Array.from({ length: 12 }, (_, i) => rec({ at: DAY_START + i * HOUR }));
    const [summary] = buildGroupSummaries(input({ records })).summaries;
    expect(summary.count).toBe(12);
    expect(summary.recent).toHaveLength(GROUP_RECENT_ITEMS);
    expect(summary.recent.map((record) => record.timestampEpoch)).toEqual(
      Array.from({ length: GROUP_RECENT_ITEMS }, (_, i) => DAY_START + (11 - i) * HOUR),
    );
  });

  it.each(["eventId", "day"] as const)("bounds UTC recovery work per summary build and keeps the newest original records (%s)", field => {
    let reads = 0;
    const ordered = Array.from({ length: 64 }, (_, i) => {
      const iso = field === "day"
        ? `2026-10-06T00:00:00.000${String(i).padStart(4, "0")}Z`
        : new Date(DAY_START + i * 1000).toISOString();
      return { ...rec({ timestampEpoch: null }), get timestamp() { reads += 1; return iso; } };
    });
    const records = ordered.map((_, i) => requireValue(ordered[(i * 37) % ordered.length]));
    const source = input({ records, field, sourceMode: "files", timeWindow: "all" });
    reads = 0;
    const [group] = buildGroupSummaries(source).summaries;
    expect(group.recent).toHaveLength(GROUP_RECENT_ITEMS);
    group.recent.forEach((record, i) => expect(record).toBe(ordered[ordered.length - 1 - i]));
    expect(reads).toBeLessThanOrEqual(5 * records.length);
  });

  it("includes a Windows UTC timestamp without an epoch in the newest eight and the trend", () => {
    const older = Array.from({ length: GROUP_RECENT_ITEMS }, (_, i) => rec({ at: DAY_START + i * HOUR }));
    const newest = rec({ timestampEpoch: null, timestamp: new Date(NOW).toISOString() });
    const records = [...older, newest, rec({ timestampEpoch: null }),
      rec({ timestampEpoch: null, timestamp: "2026-10-07T01:00:00-00:00" }),
      rec({ originKind: "log", timestampEpoch: null, timestamp: "2026-10-07T02:00:00Z" })];
    const { span, summaries } = buildGroupSummaries(input({ records, sourceMode: "files", timeWindow: "all" }));
    const [group] = summaries;
    expect.soft(span).toEqual({ startMs: DAY_START, endMs: NOW });
    expect.soft(group.recent).toEqual([newest, ...older.slice(1).reverse()]);
    expect.soft(group.lastSeenMs).toBe(NOW);
    expect.soft(group.count).toBe(older.length + 3);
    expect.soft(group.unplaced).toBe(2);
    expect.soft(group.trend[GROUP_TREND_BINS - 1]).toBe(1);
    expect(group.trend.reduce<number>((sum, bin) => sum + (bin ?? 0), 0)).toBe(older.length + 1);
  });

  it("puts records without a timestamp after every timed one", () => {
    const untimed = rec({ timestampEpoch: null });
    const timed = rec({ at: DAY_START + HOUR });
    const [summary] = buildGroupSummaries(
      input({ records: [untimed, timed], timeWindow: "all" }),
    ).summaries;
    expect(summary.recent).toEqual([timed, untimed]);
  });
});

describe("buildGroupSummaries: the 24-bin trend", () => {
  it("places pre-epoch and epoch events while leaving missing time unplaced", () => {
    const older = rec({ at: -24, message: "older" });
    const epoch = rec({ at: 0, message: "epoch" });
    const missing = rec({ timestampEpoch: null, message: "missing" });
    const result = buildGroupSummaries(input({
      records: [missing, older, epoch], timeWindow: "all", sourceMode: "files",
    }));
    expect(result.span).toEqual({ startMs: -24, endMs: 0 });
    const [group] = result.summaries;
    expect(group.lastSeenMs).toBe(0);
    expect(group.typicalMessage).toBe("epoch");
    expect(group.recent).toEqual([epoch, older, missing]);
    expect(group.unplaced).toBe(1);
    expect(group.trend).toEqual([1, ...Array(22).fill(0), 1]);
  });

  it("spans the time window ending now, one bin per hour for 24 h", () => {
    const records = [
      rec({ at: DAY_START + 30 * 60 * 1000 }),
      rec({ at: DAY_START + 30 * 60 * 1000 + 1 }),
      rec({ at: DAY_START + 5 * HOUR + 1 }),
    ];
    const result = buildGroupSummaries(input({ records }));
    expect(result.span).toEqual({ startMs: DAY_START, endMs: NOW });
    const { trend } = result.summaries[0];
    expect(trend).toHaveLength(GROUP_TREND_BINS);
    expect(trend[0]).toBe(2);
    expect(trend[5]).toBe(1);
    // A complete live read: every other hour was read and held none of these events.
    expect(trend.filter((bin) => bin === 0)).toHaveLength(GROUP_TREND_BINS - 2);
  });

  it("puts an event at the very end of the span in the last bin", () => {
    const [summary] = buildGroupSummaries(input({ records: [rec({ at: NOW })] })).summaries;
    expect(summary.trend[GROUP_TREND_BINS - 1]).toBe(1);
  });

  it("spans the loaded records, not only the visible ones, for All time", () => {
    const loaded = [
      rec({ eventId: 1, at: DAY_START }),
      rec({ eventId: 2, at: DAY_START + 12 * HOUR }),
    ];
    const result = buildGroupSummaries(
      input({
        records: [loaded[1]],
        loadedRecords: loaded,
        timeWindow: "all",
        sourceMode: "files",
      }),
    );
    expect(result.span).toEqual({ startMs: DAY_START, endMs: DAY_START + 12 * HOUR });
    expect(result.summaries[0].trend[GROUP_TREND_BINS - 1]).toBe(1);
  });

  it("leaves events without a timestamp out of the bins and counts them as unplaced", () => {
    const records = [rec({ timestampEpoch: null }), rec({ at: DAY_START + HOUR })];
    const [summary] = buildGroupSummaries(input({ records })).summaries;
    expect(summary.count).toBe(2);
    expect(summary.unplaced).toBe(1);
    expect(summary.trend.reduce<number>((total, bin) => total + (bin ?? 0), 0)).toBe(1);
  });

  it("has no span and an all-unknown trend when nothing loaded carries a timestamp", () => {
    const result = buildGroupSummaries(
      input({ records: [rec({ timestampEpoch: null })], timeWindow: "all", sourceMode: "files" }),
    );
    expect(result.span).toBeNull();
    expect(result.summaries[0].trend.every((bin) => bin === null)).toBe(true);
  });
});

describe("buildGroupSummaries: a trend never draws an unread span as zero (soul.md)", () => {
  it("leaves bins before a channel's oldest kept event unknown, and later empty bins zero", () => {
    const records = [
      rec({ eventId: 7036, at: DAY_START + 12 * HOUR + 1 }),
      rec({ eventId: 7036, at: DAY_START + 20 * HOUR }),
    ];
    const { trend } = buildGroupSummaries(input({ records })).summaries[0];
    // Bin 12 is read only from 12:00:00.001, so it is unknown but for the event it holds.
    expect(bins(trend, 0, 11).every((bin) => bin === null)).toBe(true);
    expect(trend[hourBin(DAY_START + 12 * HOUR + 1)]).toBe(1);
    expect(trend[13]).toBe(0);
    expect(trend[20]).toBe(1);
    expect(trend[23]).toBe(0);
  });

  it("leaves every empty bin unknown for a channel with a gap that has no time", () => {
    const records = [rec({ at: DAY_START + 3 * HOUR })];
    const [summary] = buildGroupSummaries(
      input({ records, channelReads: reads({ System: "incomplete" }) }),
    ).summaries;
    expect(summary.trend[3]).toBe(1);
    expect(summary.trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
  });

  it("a wrapped busy channel loaded unbounded, with no gap, is unknown before its oldest event", () => {
    // The log kept only its last six hours: the query read the whole window and reported nothing.
    const records = Array.from({ length: 60 }, (_, i) =>
      rec({ eventId: 4624, channel: "Security", at: DAY_START + 18 * HOUR + i * 6 * 60 * 1000 }),
    );
    const { trend } = buildGroupSummaries(input({ records })).summaries[0];
    expect(bins(trend, 0, 17).every((bin) => bin === null)).toBe(true);
    expect(bins(trend, 18, 23).every((bin) => (bin ?? 0) > 0)).toBe(true);
  });

  it("a quiet channel with one event 3 days into a 30-day window is unknown before it", () => {
    const windowStart = NOW - 30 * 24 * HOUR;
    // 30 days in 24 bins of 30 hours: the event at 72 hours falls in bin 2.
    const records = [rec({ channel: "Setup", at: windowStart + 72 * HOUR })];
    const { trend } = buildGroupSummaries(input({ records, timeWindow: "30d" })).summaries[0];
    expect(trend[0]).toBeNull();
    expect(trend[1]).toBeNull();
    expect(trend[2]).toBe(1);
    expect(bins(trend, 3, 23).every((bin) => bin === 0)).toBe(true);
  });

  it("leaves every empty bin unknown when a loss names no channel", () => {
    const records = [rec({ at: DAY_START + 3 * HOUR })];
    const [summary] = buildGroupSummaries(
      input({ records, channelReads: reads({}, true) }),
    ).summaries;
    expect(summary.trend[3]).toBe(1);
    expect(summary.trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
  });
});

describe("buildGroupSummaries: every channel in the visible scope must be read", () => {
  /** System starts late. Its events run from 12:00 to 23:50 and are all Information. */
  const lateStart = () =>
    Array.from({ length: 24 }, (_, i) =>
      rec({ eventId: 7036, channel: "System", at: DAY_START + 12 * HOUR + i * 29 * 60 * 1000 }),
    );

  it("Group by Level: a late start in System leaves the Error group's early bins unknown", () => {
    const records = [
      ...lateStart(),
      rec({ eventId: 1000, level: "Error", channel: "Application", at: DAY_START + 3 * HOUR }),
      rec({ eventId: 1000, level: "Error", channel: "Application", at: DAY_START + 9 * HOUR }),
      rec({ eventId: 1001, channel: "Application", at: DAY_START + 23 * HOUR }),
    ];
    const result = buildGroupSummaries(input({ records, field: "level" }));
    const errors = requireValue(result.summaries.find((summary) => summary.value === "Error"));
    // Any System Error before 12:00 belongs to this group, and System was not read there.
    for (const bin of [0, 1, 2, 4, 5, 6, 7, 8, 10, 11]) expect(errors.trend[bin], `bin ${bin}`).toBeNull();
    expect(errors.trend[3]).toBe(1);
    expect(errors.trend[9]).toBe(1);
    expect(bins(errors.trend, 12, 23).every((bin) => bin === 0)).toBe(true);
  });

  it("Event ID 1000 seen only in Application: a late start in selected System still leaves its early bins unknown", () => {
    const application = [
      rec({ eventId: 1000, channel: "Application", at: DAY_START + 5 * HOUR }),
    ];
    const records = [...lateStart(), ...application];
    const inScope = requireValue(buildGroupSummaries(input({ records })).summaries.find(
      (summary) => summary.value === "1000",
    ));
    expect(inScope.trend[4]).toBeNull();
    expect(inScope.trend[13]).toBe(0);
    // The same events with System not in the visible scope: Application alone decides.
    const outOfScope = requireValue(buildGroupSummaries(
      input({ records, scopeChannels: ["Application"] }),
    ).summaries.find((summary) => summary.value === "1000"));
    expect(outOfScope.trend[4]).toBeNull();
    expect(outOfScope.trend[6]).toBe(0);
  });

  it("leaves every empty bin unknown when a selected channel holds records but has no read time", () => {
    // A cancelled or failed load: System's records are on screen, but no load finished reading it.
    const records = [
      rec({ eventId: 1000, channel: "Application", at: DAY_START + 3 * HOUR }),
      rec({ eventId: 7036, channel: "System", at: DAY_START + 20 * HOUR }),
    ];
    const application = requireValue(buildGroupSummaries(
      input({ records, readThrough: new Map([["Application", NOW]]) }),
    ).summaries.find((summary) => summary.value === "1000"));
    expect(application.trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
  });

  describe("a selected channel that returned no events", () => {
    /** Application holds events from 01:00; Setup holds none. */
    const records = [
      rec({ eventId: 1000, channel: "Application", at: DAY_START + 3 * HOUR }),
      rec({ eventId: 1001, channel: "Application", at: DAY_START + 1 * HOUR }),
    ];
    const applicationTrend = (overrides: InputOverrides) =>
      requireValue(buildGroupSummaries(
        input({ records, scopeChannels: ["Application", "Setup"], ...overrides }),
      ).summaries.find((summary) => summary.value === "1000")).trend;
    const bothRead = new Map([
      ["Application", NOW],
      ["Setup", NOW],
    ]);

    it("an empty, complete, stamped Setup proves its span and blanks no other group", () => {
      const trend = applicationTrend({ readThrough: bothRead });
      expect(trend[0]).toBeNull();
      expect(trend[3]).toBe(1);
      expect(bins(trend, 1, 23).filter((bin) => bin !== 1).every((bin) => bin === 0)).toBe(true);
    });

    it("its proof ends at its read time", () => {
      const trend = applicationTrend({
        readThrough: new Map([
          ["Application", NOW],
          ["Setup", DAY_START + 20 * HOUR],
        ]),
      });
      expect(trend[19]).toBe(0);
      expect(bins(trend, 20, 23).every((bin) => bin === null)).toBe(true);
    });

    it("with no window it proves the whole binned range", () => {
      const trend = applicationTrend({ timeWindow: "all", loadReads: new Map<string, ChannelReadRecord>([
        ["Application", loadRead("Application", records)],
        ["Setup", { ...loadRead("Setup", []), emptyReadStart: "all" }],
      ]) });
      expect(trend.filter((bin) => bin === null)).toHaveLength(0);
    });

    it("an empty Setup that carries a loss gap still blanks every empty bin", () => {
      const trend = applicationTrend({
        readThrough: bothRead,
        channelReads: reads({ Setup: "incomplete" }),
      });
      expect(trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
    });

    it("an empty Setup with no read time (a denied or failed load) still blanks every empty bin", () => {
      const trend = applicationTrend({ readThrough: new Map([["Application", NOW]]) });
      expect(trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
    });

    it("an empty file proves nothing: files mode is unchanged", () => {
      const trend = applicationTrend({ sourceMode: "files", timeWindow: "all" });
      expect(trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
    });

    it("tail events after an empty read do not undo its proof", () => {
      const trend = applicationTrend({
        records: [...records, rec({ eventId: 1, channel: "Setup", at: DAY_START + 22 * HOUR })],
        // The load sent at 21:00 returned nothing; the 22:00 event came from a later tail.
        loadReads: new Map([
          ["Application", loadRead("Application", records)],
          ["Setup", loadRead("Setup", [], DAY_START + 21 * HOUR)],
        ]),
      });
      expect(trend[5]).toBe(0);
      expect(trend[22]).toBeNull();
    });
  });

  describe("a live channel's span comes only from what its load read", () => {
    /** Application holds Errors from 01:00 on and is read through NOW. */
    const application = [
      rec({ eventId: 1001, channel: "Application", at: DAY_START + 1 * HOUR }),
      rec({ eventId: 1000, channel: "Application", at: DAY_START + 3 * HOUR }),
    ];
    const trendWith = (taskScheduler: ChannelReadRecord, loaded: EvtxRecord[] = []) =>
      requireValue(buildGroupSummaries(
        input({
          records: application,
          loadedRecords: [...application, ...loaded],
          scopeChannels: ["Application", "TaskScheduler"],
          loadReads: new Map([
            ["Application", loadRead("Application", application)],
            ["TaskScheduler", taskScheduler],
          ]),
        }),
      ).summaries.find((summary) => summary.value === "1000")).trend;
    const unknownButCounts = (trend: readonly (number | null)[]) =>
      trend.filter((bin) => bin === null).length === GROUP_TREND_BINS - 1;

    it("an empty read under a level or Event ID filter proves nothing (overwritten matches)", () => {
      // TaskScheduler's matching Errors were overwritten by newer Information events the filtered
      // query did not ask for, so it came back empty with no gap.
      const filtered = { readThrough: NOW, oldestPlacedMs: null, returnedCount: 0, serverFiltered: true };
      expect(unknownButCounts(trendWith(filtered))).toBe(true);
      // The same empty read with time as the only criterion proves its span.
      expect(unknownButCounts(trendWith({ ...filtered, serverFiltered: false }))).toBe(true);
      expect(trendWith({ ...filtered, serverFiltered: false, emptyReadStart: DAY_START })[5]).toBe(0);
    });

    it("a load whose records all have unreadable times proves nothing", () => {
      const unplaced = Array.from({ length: 3 }, () => rec({ channel: "TaskScheduler", timestampEpoch: null }));
      const read = { readThrough: NOW, oldestPlacedMs: null, returnedCount: 3, serverFiltered: false };
      expect(unknownButCounts(trendWith(read, unplaced))).toBe(true);
    });

    it("a remote clock ahead (oldest placed after the read time) proves nothing", () => {
      const ahead = [rec({ channel: "TaskScheduler", at: DAY_START + 20 * HOUR + 10 * 60 * 1000 })];
      const read = {
        readThrough: DAY_START + 20 * HOUR,
        oldestPlacedMs: DAY_START + 20 * HOUR + 10 * 60 * 1000,
        returnedCount: 1,
        serverFiltered: false,
      };
      expect(unknownButCounts(trendWith(read, ahead))).toBe(true);
    });

    it("a tail record older than the load's oldest event does not move the start", () => {
      // The load's oldest kept event is at 12:00; a tail later delivered one stamped 05:00.
      const read = { readThrough: NOW, oldestPlacedMs: DAY_START + 12 * HOUR, returnedCount: 9, serverFiltered: false };
      const tail = [rec({ channel: "TaskScheduler", at: DAY_START + 5 * HOUR })];
      const trend = trendWith(read, tail);
      expect(bins(trend, 4, 11).every((bin) => bin === null)).toBe(true);
      expect(trend[12]).toBe(0);
    });

    it("loaded records the view does not show do not change the span", () => {
      // A local search hides every TaskScheduler event; its load still read from 12:00.
      const read = { readThrough: NOW, oldestPlacedMs: DAY_START + 12 * HOUR, returnedCount: 9, serverFiltered: false };
      const trend = trendWith(read);
      expect(trend[11]).toBeNull();
      expect(trend[12]).toBe(0);
    });
  });

  it("leaves every empty bin unknown when a channel in scope has no read time", () => {
    const records = [rec({ at: DAY_START + 3 * HOUR })];
    const [summary] = buildGroupSummaries(
      input({ records, scopeChannels: ["System", "Setup"] }),
    ).summaries;
    expect(summary.trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
  });

  it("still consults a channel the group's events came from when it is not in the scope", () => {
    const records = [rec({ channel: "Setup", at: DAY_START + 3 * HOUR })];
    const [summary] = buildGroupSummaries(
      input({ records, scopeChannels: [], readThrough: new Map() }),
    ).summaries;
    expect(summary.trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
  });
});

describe("buildGroupSummaries: a live read ends where the load read, not at a record", () => {
  /** System loaded whole at 09:00; 7036 at 02:00 and 08:30. */
  const loaded = () => [
    rec({ eventId: 7036, at: DAY_START + 2 * HOUR }),
    rec({ eventId: 7036, at: DAY_START + 8.5 * HOUR }),
  ];
  const readAt9 = new Map([["System", DAY_START + 9 * HOUR]]);

  it("a tail started after the load: bins between the load and the first tail event stay unknown", () => {
    const records = [...loaded(), rec({ eventId: 7040, at: DAY_START + 11 * HOUR + 5 * 60 * 1000 })];
    const result = buildGroupSummaries(input({ records, readThrough: readAt9 }));
    const service = requireValue(result.summaries.find((summary) => summary.value === "7036"));
    expect(service.trend[2]).toBe(1);
    expect(service.trend[5]).toBe(0);
    // Bin 8 ends at 09:00, where the load read through.
    expect(service.trend[8]).toBe(1);
    expect(bins(service.trend, 9, 23).every((bin) => bin === null)).toBe(true);
    const tail = requireValue(result.summaries.find((summary) => summary.value === "7040"));
    expect(tail.trend[11]).toBe(1);
    expect(tail.trend[10]).toBeNull();
    expect(tail.trend[12]).toBeNull();
  });

  it("Pause and Resume: the paused span stays unknown, the tail's events still count", () => {
    const records = [
      ...loaded(),
      rec({ eventId: 7040, at: DAY_START + 11 * HOUR + 5 * 60 * 1000 }),
      // Paused at 12:00, resumed at 14:00.
      rec({ eventId: 7040, at: DAY_START + 14.5 * HOUR }),
    ];
    const tail = requireValue(buildGroupSummaries(input({ records, readThrough: readAt9 })).summaries.find(
      (summary) => summary.value === "7040",
    ));
    expect(tail.trend[11]).toBe(1);
    expect(tail.trend[12]).toBeNull();
    expect(tail.trend[13]).toBeNull();
    expect(tail.trend[14]).toBe(1);
  });

  it("a quiet channel draws 0 from its oldest event up to its read time, after its newest event", () => {
    const records = [rec({ channel: "Application", at: DAY_START + 5 * HOUR })];
    const [summary] = buildGroupSummaries(
      input({ records, readThrough: new Map([["Application", DAY_START + 22.5 * HOUR]]) }),
    ).summaries;
    expect(bins(summary.trend, 0, 4).every((bin) => bin === null)).toBe(true);
    expect(summary.trend[5]).toBe(1);
    expect(bins(summary.trend, 6, 21).every((bin) => bin === 0)).toBe(true);
    expect(summary.trend[22]).toBeNull();
    expect(summary.trend[23]).toBeNull();
  });

  it("leaves an empty bin the read ends inside unknown", () => {
    // System read through 20:10; the group's last event is at 14:00.
    const records = [rec({ eventId: 1000, at: DAY_START + 14 * HOUR })];
    const [summary] = buildGroupSummaries(
      input({ records, readThrough: new Map([["System", DAY_START + 20 * HOUR + 10 * 60 * 1000]]) }),
    ).summaries;
    expect(summary.trend[19]).toBe(0);
    expect(summary.trend[20]).toBeNull();
  });

  it("ends each channel at its own read time, not at another channel's", () => {
    const records = [
      rec({ eventId: 1, channel: "System", at: DAY_START + 23 * HOUR }),
      rec({ eventId: 1000, channel: "Application", at: DAY_START + 2 * HOUR }),
    ];
    const result = buildGroupSummaries(
      input({
        records,
        scopeChannels: ["Application"],
        readThrough: new Map([
          ["System", NOW],
          ["Application", DAY_START + 9 * HOUR],
        ]),
      }),
    );
    const application = requireValue(result.summaries.find((summary) => summary.value === "1000"));
    expect(application.trend[8]).toBe(0);
    expect(bins(application.trend, 9, 23).every((bin) => bin === null)).toBe(true);
  });

  it("starts a live channel at its oldest event with no window too", () => {
    const records = [
      rec({ eventId: 1, channel: "System", at: DAY_START }),
      rec({ eventId: 1, channel: "System", at: DAY_START + 24 * HOUR }),
      rec({ eventId: 2, channel: "Application", at: DAY_START + 6 * HOUR }),
      rec({ eventId: 2, channel: "Application", at: DAY_START + 24 * HOUR }),
    ];
    const result = buildGroupSummaries(
      input({ records, timeWindow: "all", scopeChannels: ["Application"] }),
    );
    const application = result.summaries.find((summary) => summary.value === "2");
    expect(application?.trend.slice(0, 6).every((bin) => bin === null)).toBe(true);
    expect(application?.trend[7]).toBe(0);
  });
});

describe("buildGroupSummaries: a file set is read file by file", () => {
  it.each([
    { name: "Windows only", selected: false, text: false, event: false, expected: 0 },
    { name: "separate text-only channel", selected: true, text: true, event: false, expected: 0 },
    { name: "mixed channel with one Windows instant", selected: true, text: true, event: true, expected: null },
    { name: "selected channel with no records", selected: true, text: false, event: false, expected: null },
  ])("preserves Windows trend coverage for $name", ({ selected, text, event, expected }) => {
    const records = [rec({ at: DAY_START }), rec({ at: NOW })];
    const loadedRecords = [...records];
    if (text) loadedRecords.push(rec({ originKind: "log", channel: "Agent", sourceLabel: "agent.log" }));
    if (event) loadedRecords.push(rec({ originKind: "event", channel: "Agent", sourceLabel: "Agent.evtx" }));
    const { summaries: [group] } = buildGroupSummaries(input({
      records, loadedRecords, sourceMode: "files", timeWindow: "all",
      scopeChannels: selected ? ["System", "Agent"] : ["System"],
    }));
    expect(group.trend[0]).toBe(1);
    expect(group.trend[12]).toBe(expected);
    expect(group.trend[23]).toBe(1);
  });

  it("knows a file only from its oldest to its newest event", () => {
    const records = [
      rec({ eventId: 2, channel: "Application", sourceLabel: "/x/Application.evtx", at: DAY_START + 6 * HOUR }),
      rec({ eventId: 2, channel: "Application", sourceLabel: "/x/Application.evtx", at: DAY_START + 12 * HOUR }),
      // System spans the whole day, so the span is 24 hourly bins.
      rec({ eventId: 1, channel: "System", at: DAY_START }),
      rec({ eventId: 1, channel: "System", at: DAY_START + 24 * HOUR }),
    ];
    const application = requireValue(buildGroupSummaries(
      input({ records, timeWindow: "all", sourceMode: "files", scopeChannels: ["Application"] }),
    ).summaries.find((summary) => summary.value === "2"));
    expect(bins(application.trend, 0, 5).every((bin) => bin === null)).toBe(true);
    expect(application.trend[6]).toBe(1);
    expect(application.trend[7]).toBe(0);
    expect(application.trend[12]).toBe(1);
    expect(bins(application.trend, 13, 23).every((bin) => bin === null)).toBe(true);
  });

  it("two System.evtx files from different weeks: the days between them stay unknown", () => {
    const day = 24 * HOUR;
    const a = "/a/System.evtx";
    const b = "/b/System.evtx";
    const records = [
      rec({ sourceLabel: a, at: DAY_START }),
      rec({ eventId: 7040, sourceLabel: a, at: DAY_START + 12 * HOUR }),
      rec({ sourceLabel: a, at: DAY_START + day }),
      rec({ sourceLabel: b, at: DAY_START + 9 * day }),
      rec({ sourceLabel: b, at: DAY_START + 10 * day }),
    ];
    const result = buildGroupSummaries(
      input({ records, timeWindow: "all", sourceMode: "files" }),
    );
    // Ten days in 24 bins of ten hours. File a covers bins 0 and 1 whole; file b bins 22 and 23.
    expect(result.span).toEqual({ startMs: DAY_START, endMs: DAY_START + 10 * day });
    const { trend } = requireValue(result.summaries.find((summary) => summary.value === "7036"));
    expect(trend[0]).toBe(1);
    expect(trend[1]).toBe(0);
    expect(trend[2]).toBe(1);
    expect(bins(trend, 3, 20).every((bin) => bin === null)).toBe(true);
    expect(trend[21]).toBe(1);
    expect(trend[22]).toBe(0);
    expect(trend[23]).toBe(1);
  });

  it("an archived and a current log with a hole between them: the hole stays unknown", () => {
    const archived = "/logs/Archive-System-2026-10-06-12-00-00.evtx";
    const current = "/logs/System.evtx";
    const records = [
      rec({ sourceLabel: archived, at: DAY_START }),
      rec({ eventId: 7040, sourceLabel: archived, at: DAY_START + 12 * HOUR }),
      rec({ eventId: 7040, sourceLabel: current, at: DAY_START + 18 * HOUR }),
      rec({ sourceLabel: current, at: DAY_START + 24 * HOUR }),
    ];
    const { trend } = requireValue(buildGroupSummaries(
      input({ records, timeWindow: "all", sourceMode: "files" }),
    ).summaries.find((summary) => summary.value === "7036"));
    expect(trend[0]).toBe(1);
    expect(bins(trend, 1, 11).every((bin) => bin === 0)).toBe(true);
    expect(bins(trend, 12, 17).every((bin) => bin === null)).toBe(true);
    expect(bins(trend, 18, 22).every((bin) => bin === 0)).toBe(true);
    expect(trend[23]).toBe(1);
  });

  it("merges files that overlap, so their shared time is read", () => {
    const records = [
      rec({ sourceLabel: "/a/System.evtx", at: DAY_START }),
      rec({ eventId: 7040, sourceLabel: "/a/System.evtx", at: DAY_START + 14 * HOUR }),
      rec({ eventId: 7040, sourceLabel: "/b/System.evtx", at: DAY_START + 10 * HOUR }),
      rec({ sourceLabel: "/b/System.evtx", at: DAY_START + 24 * HOUR }),
    ];
    const { trend } = requireValue(buildGroupSummaries(
      input({ records, timeWindow: "all", sourceMode: "files" }),
    ).summaries.find((summary) => summary.value === "7036"));
    expect(trend.filter((bin) => bin === null)).toHaveLength(0);
  });
});

describe("classifyChannelReads", () => {
  const CAP = "kept the newest events only";
  const live = (name: string) => ({ name, eventCount: 1, sourceType: "live" as const });
  const base = {
    remoteMachine: null,
    channels: ["System", "Security", "Setup", "Application"].map(live),
    coverageDetails: [],
    manifestCoverage: [],
    legacyCoverage: [],
    tailCoverage: [],
    providerGapsMatter: false,
  };

  it("calls a channel with no gap complete", () => {
    const read = classifyChannelReads(base);
    expect(read.kind("System")).toBe("complete");
    expect(read.unattributedLoss).toBe(false);
  });

  it("does not infer a complete read from an unmatched cap-shaped message", () => {
    const read = classifyChannelReads({ ...base, legacyCoverage: [`Security: ${CAP}`] });
    expect(read.kind("Security")).toBe("incomplete");
    expect(read.unattributedLoss).toBe(false);
  });

  it("matches a remote channel's gap by machine and channel", () => {
    const read = classifyChannelReads({
      ...base,
      remoteMachine: "PC02",
      legacyCoverage: ["PC02/System: 3 batches of events were not received"],
    });
    expect(read.kind("System")).toBe("incomplete");
    expect(read.unattributedLoss).toBe(false);
  });

  describe("a loss wins over the bound in any order", () => {
    it("a structured loss, then the bound's note (production order)", () => {
      const read = classifyChannelReads({
        ...base,
        coverageDetails: [{ source: "System", kind: "record", reason: "a record could not be read" }],
        legacyCoverage: [`System: ${CAP}`],
      });
      expect(read.kind("System")).toBe("incomplete");
    });

    it("a loss line, then the bound's note (the order the store writes them)", () => {
      const read = classifyChannelReads({
        ...base,
        legacyCoverage: ["System: 4 of 2000 events did not reach the view", `System: ${CAP}`],
      });
      expect(read.kind("System")).toBe("incomplete");
    });

    it("the bound's note, then a loss line", () => {
      const read = classifyChannelReads({
        ...base,
        legacyCoverage: [`System: ${CAP}`, "System: 3 batches of events were not received"],
      });
      expect(read.kind("System")).toBe("incomplete");
    });
  });

  it("matches a file's structured gap by the file path the channel was read from", () => {
    const read = classifyChannelReads({
      ...base,
      channels: [
        { name: "System", eventCount: 10, sourceType: { file: { path: "C:/logs/System.evtx" } } },
      ],
      coverageDetails: [
        { source: "C:/logs/System.evtx", kind: "chunk", reason: "chunk 3 could not be parsed" },
      ],
    });
    expect(read.kind("System")).toBe("incomplete");
  });

  it("does not count a gap string twice when it repeats a structured gap", () => {
    const provider = { source: "System", kind: "provider" as const, reason: "message unavailable" };
    const chunk = { source: "C:/logs/App.evtx", kind: "chunk" as const, reason: "bad chunk", chunkId: 3 };
    const read = classifyChannelReads({
      ...base,
      channels: [
        live("System"),
        { name: "Application", eventCount: 1, sourceType: { file: { path: "C:/logs/App.evtx" } } },
      ],
      coverageDetails: [provider, chunk],
      legacyCoverage: [formatCoverageGap(provider), formatCoverageGap(chunk)],
    });
    // The provider gap leaves every event in place; its string twin must not undo that.
    expect(read.kind("System")).toBe("complete");
    expect(read.kind("Application")).toBe("incomplete");
  });

  it("ignores structured gaps that leave every event in place", () => {
    const read = classifyChannelReads({
      ...base,
      coverageDetails: [
        { source: "System", kind: "provider", reason: "message unavailable" },
        { source: "Setup", kind: "empty", reason: "no events" },
        { source: "<coverage>", kind: "provider", reason: "messages unavailable" },
      ],
    });
    expect(read.kind("System")).toBe("complete");
    expect(read.kind("Setup")).toBe("complete");
    expect(read.unattributedLoss).toBe(false);
  });

  it.each([
    ["a tail that could not start", "System: live tail unavailable (unsupported)"],
    ["a subscription that fell back to polling", "System: EvtSubscribe unavailable; polling fallback is active (5)"],
    ["a message shown as raw data", "System: provider message unavailable; raw event data is shown instead"],
    ["a provider lookup that failed", "System: provider database lookup failed (Microsoft-Windows-X)"],
  ])("keeps %s unknown without typed evidence", (_what, gap) => {
    const read = classifyChannelReads({ ...base, legacyCoverage: [gap] });
    expect(read.kind("System")).toBe("incomplete");
  });

  it("uses typed tail evidence even when the reason resembles a harmless warning", () => {
    const read = classifyChannelReads({
      ...base,
      tailCoverage: [
        { source: "System", kind: "tailStart", reason: "unsupported" },
        { source: "Setup", kind: "tailPollingFallback", reason: "subscription unavailable" },
        { source: "Security", kind: "tailDelivery", reason: "live tail unavailable" },
        { source: "Application", kind: "tailReceiptMissing", tailSequence: 3, reason: "batch missing" },
      ],
    });
    expect(read.kind("System")).toBe("complete");
    expect(read.kind("Setup")).toBe("complete");
    expect(read.kind("Security")).toBe("incomplete");
    expect(read.kind("Application")).toBe("incomplete");
    expect(read.unattributedLoss).toBe(false);
  });

  it("attributes delivery evidence to the owning machine and keeps slashes in channel names", () => {
    const read = classifyChannelReads({
      ...base,
      remoteMachine: "PC01",
      channels: [...base.channels, live("Vendor/Operational")],
      tailCoverage: [
        { source: "PC01/Vendor/Operational", remoteMachine: "PC01", kind: "tailDiagnosticsCoalesced", coalescedCount: "3", reason: "omitted" },
        { source: "PC02/System", remoteMachine: "PC02", kind: "tailDelivery", reason: "dropped batch" },
        { source: "PC01/Setup", remoteMachine: "PC01", kind: "tailStop", reason: "stop failed" },
      ],
    });
    expect(read.kind("Vendor/Operational")).toBe("incomplete");
    expect(read.kind("System")).toBe("complete");
    expect(read.kind("Setup")).toBe("complete");
    expect(read.unattributedLoss).toBe(false);
  });

  it("keeps gaps unknown when a remote delivery has no verified machine", () => {
    const read = classifyChannelReads({
      ...base,
      remoteMachine: "PC01",
      tailCoverage: [{ source: "PC01/System", kind: "tailDelivery", reason: "events missing" }],
    });
    expect(read.unattributedLoss).toBe(true);
  });

  it("does not exempt an unrelated structured limit with cap wording", () => {
    const gap = { source: "Security", kind: "limitReached" as const, reason: CAP };
    const read = classifyChannelReads({ ...base, coverageDetails: [gap], legacyCoverage: [formatCoverageGap(gap)] });
    expect(read.kind("Security")).toBe("incomplete");
  });

  it("an automatic cap leaves every empty bin unknown even after the oldest kept event", () => {
    const gap = { source: "System", kind: "limitReached", reason: CAP } as const;
    const channelReads = classifyChannelReads({ ...base, coverageDetails: [gap], legacyCoverage: [formatCoverageGap(gap)] });
    const records = [rec({ at: DAY_START + 3 * HOUR }), rec({ at: DAY_START + 12 * HOUR })];
    const { trend } = requireValue(buildGroupSummaries(input({ records, channelReads })).summaries[0]);
    expect(trend[3]).toBe(1);
    expect(trend[12]).toBe(1);
    expect(trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 2);
    expect(channelReads.kind("Security")).toBe("complete");
    expect(channelReads.unattributedLoss).toBe(false);
  });

  it("keeps a missing batch incomplete independently of the automatic cap", () => {
    const read = classifyChannelReads({
      ...base,
      coverageDetails: [{ source: "System", kind: "limitReached", reason: "3 batches of events were not received" }],
    });
    expect(read.kind("System")).toBe("incomplete");
    expect(read.kind("Security")).toBe("complete");
  });

  it("calls a manifest gap on the channel's file incomplete", () => {
    const read = classifyChannelReads({
      ...base,
      channels: [
        { name: "Application", eventCount: 1, sourceType: { file: { path: "/x/Application.evtx" } } },
      ],
      manifestCoverage: [{ kind: "limitReached", path: "/x/Application.evtx", reason: "stopped" }],
    });
    expect(read.kind("Application")).toBe("incomplete");
  });

  describe("a loss no channel claims", () => {
    it.each([
      [
        "the parser's coalesced <coverage> gap",
        { coverageDetails: [{ source: "<coverage>", kind: "limit" as const, reason: "4,096 more gaps not listed" }] },
      ],
      ["an unattributed tail loss", { tailCoverage: [{ source: "<live tail coverage>", kind: "tailDelivery" as const, reason: "events were lost" }] }],
      ["a folder", { manifestCoverage: [{ kind: "invalidPattern" as const, path: "C:/logs/", reason: "bad" }] }],
      ["a gap string with no source", { legacyCoverage: ["events were lost"] }],
    ])("%s makes every channel's empty bins unknown", (_what, gaps) => {
      const read = classifyChannelReads({ ...base, ...gaps });
      expect(read.unattributedLoss).toBe(true);
    });

    it.each(["D:/pc02/system.EVTX", "C:/logs/Microsoft-Windows-AAD%4Operational.evtx"])("does not infer ownership from %s", (path) => {
      const read = classifyChannelReads({
        ...base,
        channels: [...base.channels, live("Microsoft-Windows-AAD/Operational")],
        manifestCoverage: [{ kind: "accessDenied", path, reason: "denied" }],
      });
      expect(read.unattributedLoss).toBe(true);
    });

    it("keeps the unmatched TaskScheduler export unattributed during aggregate exhaustion", () => {
      const reason = "source manifest aggregate byte budget of 536870912 bytes was exhausted; later records/files were omitted";
      const read = classifyChannelReads({
        ...base,
        channels: [...base.channels, { name: "System", eventCount: 1, sourceType: { file: { path: "/cases/PC02/System.evtx" } } }],
        coverageDetails: [
          { source: "/cases/PC02/Microsoft-Windows-TaskScheduler%4Operational.evtx", kind: "limit", reason },
          { source: "/cases/PC02/System.evtx", kind: "limit", reason },
        ],
      });
      expect(read.unattributedLoss).toBe(true);
      expect(read.kind("System")).toBe("incomplete");
      expect(read.kind("Security")).toBe("complete");
    });

    it("keeps an unclaimed export unattributed", () => {
      const read = classifyChannelReads({
        ...base,
        manifestCoverage: [{ kind: "accessDenied", path: "C:/logs/export1.evtx", reason: "denied" }],
        legacyCoverage: ["C:/logs/export1.evtx: denied"],
      });
      expect(read.unattributedLoss).toBe(true);
      for (const channel of base.channels) expect(read.kind(channel.name)).toBe("complete");
    });
  });
});

describe("buildGroupSummaries: a file set where one file failed to open", () => {
  const opened = (name: string, path: string) => ({
    name,
    eventCount: 2,
    sourceType: { file: { path } },
  });
  /** System.evtx from PC01 opened and covers the whole day; 7036 at 03:00 only. */
  const systemRecords = () => [
    rec({ eventId: 1, sourceLabel: "C:/pc01/System.evtx", at: DAY_START }),
    rec({ sourceLabel: "C:/pc01/System.evtx", at: DAY_START + 3 * HOUR }),
    rec({ eventId: 1, sourceLabel: "C:/pc01/System.evtx", at: DAY_START + 24 * HOUR }),
  ];
  const trendFor = (failedPath: string, extraChannels: ReturnType<typeof opened>[] = []) => {
    const channelReads = classifyChannelReads({
      remoteMachine: null,
      channels: [opened("System", "C:/pc01/System.evtx"), ...extraChannels],
      coverageDetails: [{ source: failedPath, kind: "accessDenied", reason: "access is denied" }],
      manifestCoverage: [],
      legacyCoverage: [`${failedPath}: access is denied`],
      tailCoverage: [],
      providerGapsMatter: false,
    });
    return requireValue(buildGroupSummaries(
      input({
        records: systemRecords(),
        timeWindow: "all",
        sourceMode: "files",
        channelReads,
        scopeChannels: ["System"],
      }),
    ).summaries.find((summary) => summary.value === "7036")).trend;
  };

  it("two System.evtx files where one failed: System's empty bins are unknown", () => {
    const trend = trendFor("C:/pc02/System.evtx");
    expect(trend[3]).toBe(1);
    expect(trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
  });

  it("only an explicit Security file owner confines the loss to Security", () => {
    const path = "C:/pc01/Security.evtx";
    const unknown = trendFor(path, [opened("Security", "C:/pc02/Security.evtx")]);
    expect(unknown[3]).toBe(1);
    expect(unknown.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
    const known = trendFor(path, [opened("Security", path)]);
    expect(known[3]).toBe(1);
    expect(known.filter((bin) => bin === 0)).toHaveLength(GROUP_TREND_BINS - 1);
  });

  it("a failed export1.evtx could contain System events", () => {
    const trend = trendFor("C:/pc02/export1.evtx");
    expect(trend[3]).toBe(1);
    expect(trend.filter((bin) => bin === null)).toHaveLength(GROUP_TREND_BINS - 1);
  });
});

it("uses 100 ns ticks for last seen, tied messages and the eight newest events", () => {
  const service = "The service entered the running state.";
  const timestampEpoch = Date.UTC(2026, 9, 6, 1);
  const records = [7036, 7035].flatMap((eventId, group) =>
    Array.from({ length: 9 }, (_, i): EvtxRecord => {
      const id = 9 * group + i + 1;
      const tick = group ? 8 : 9 - i;
      const offset = group ? i === 0 : i > 0;
      return {
        id, eventRecordId: id, eventId, timestampEpoch,
        timestamp: `2026-10-06T0${offset ? 2 : 1}:00:00.000000${tick}${offset ? "+01:00" : "Z"}`,
        message: i === 0 ? "common" : i === 1 ? service : "",
        provider: "Service Control Manager", channel: "System", level: "Information",
        computer: "PC01", eventData: [], rawXml: "<Event />", sourceLabel: "System.evtx",
      };
    }),
  );
  const { summaries } = buildGroupSummaries({
    records, loadedRecords: records, field: "eventId", timeZoneMode: "utc",
    timeWindow: "all", nowMs: timestampEpoch, sourceMode: "files",
    channelReads: { kind: () => "complete", unattributedLoss: false },
    scopeChannels: ["System"], loadReads: new Map(),
  });
  expect(summaries.map(s => [s.value, s.typicalMessage])).toEqual([
    ["7036", "common"], ["7035", service],
  ]);
  expect(requireValue(summaries[0]).recent.map(r => r.id)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
});
