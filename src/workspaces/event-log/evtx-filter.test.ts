import { describe, expect, expectTypeOf, it, vi } from "vitest";
import {
  countByLevel,
  EVTX_LEVELS,
  type EvtxEventIdSelector,
  isEventRecord,
  isWithinTimeWindow,
  levelsAfterToggle,
  levelsFilteredAtSource,
  parseEventIdSelectors,
  selectVisibleRecords,
  sortRecords,
  type EvtxQuickFilter,
} from "./evtx-filter";
import * as evtxColumns from "./evtx-columns";
import type { EvtxLevel, EvtxRecord } from "./types";

const record = (overrides: Partial<EvtxRecord> = {}): EvtxRecord => ({
  id: 1,
  eventRecordId: 1,
  timestamp: "2026-08-18T12:00:00.000Z",
  timestampEpoch: Date.parse("2026-08-18T12:00:00.000Z"),
  provider: "Microsoft-Boot",
  channel: "Application",
  eventId: 4624,
  level: "Information",
  computer: "DESKTOP",
  message: "Boot completed",
  eventData: [{ name: "User", value: "Ada" }],
  insertionStrings: ["Ada"],
  rawXml: "<Event />",
  sourceLabel: "Application",
  ...overrides,
});

const quick = (overrides: Partial<EvtxQuickFilter> = {}): EvtxQuickFilter => ({
  mode: "oneString",
  query: "",
  scope: "allColumns",
  action: "show",
  caseSensitive: false,
  highlight: true,
  ...overrides,
});

const visible = (
  quickFilter: EvtxQuickFilter,
  records: EvtxRecord[] = [record()]
) =>
  selectVisibleRecords({
    records,
    selectedChannels: new Set(["Application"]),
    filterLevels: new Set(EVTX_LEVELS),
    filterEventIds: "",
    filterSearch: "",
    quickFilter,
    visibleColumns: ["message"],
  });

describe("Event ID selectors", () => {
  it("keeps archived text out of the Show all target for a genuine Windows Event 0", () => {
    const event = record({ originKind: "event", eventId: 0 });
    const text = record({ originKind: "log", id: 2, eventId: 0 });
    const rows = [event, text];
    expect(selectVisibleRecords({
      records: rows,
      selectedChannels: new Set(["Application"]),
      filterLevels: new Set(["Information"]),
      filterEventIds: "0",
      filterSearch: "",
    })).toEqual([event]);
    expect(visible(quick({ mode: "eventIds", query: "0" }), rows)).toEqual([event]);
    expect(visible(quick({ mode: "eventIds", query: "0", action: "hide" }), rows)).toEqual([text]);
    expect(visible(quick(), rows)).toEqual(rows);
  });

  it("requires an ID for singles and both endpoints for ranges", () => {
    expectTypeOf<{ kind: "single" }>().not.toExtend<EvtxEventIdSelector>();
    expectTypeOf<{ kind: "range"; high: number }>().not.toExtend<EvtxEventIdSelector>();
    expectTypeOf<{ kind: "range"; low: number }>().not.toExtend<EvtxEventIdSelector>();
  });

  it("returns no selectors for an empty filter", () => {
    expect(parseEventIdSelectors("   ")).toEqual({ selectors: [], invalid: false });
  });

  it("parses singles and normalized ranges without expanding them", () => {
    expect(parseEventIdSelectors("1, 8-5 4294967295")).toEqual({
      selectors: [
        { kind: "single", id: 1 },
        { kind: "range", low: 5, high: 8 },
        { kind: "single", id: 4294967295 },
      ],
      invalid: false,
    });
  });

  it("marks the whole selector invalid when any token is malformed or out of range", () => {
    expect(parseEventIdSelectors("4624,not-an-id").invalid).toBe(true);
    expect(parseEventIdSelectors("4294967296").invalid).toBe(true);
  });
});

describe("quick filter modes", () => {
  it("matches one string as a single substring", () => {
    expect(visible(quick({ query: "Boot completed" }))).toHaveLength(1);
    expect(visible(quick({ query: "Boot Ada" }))).toHaveLength(0);
  });

  it("matches any whitespace-delimited word in multiple-words mode", () => {
    expect(visible(quick({ mode: "multipleWords", query: "missing Boot" }))).toHaveLength(1);
  });

  it("matches any comma-delimited string in multiple-strings mode", () => {
    expect(visible(quick({ mode: "multipleStrings", query: "missing, Boot" }))).toHaveLength(1);
  });
  it("accepts newline-separated strings", () => {
    expect(visible(quick({ mode: "allStrings", query: "Boot\ncompleted" }))).toHaveLength(1);
  });
  it("accepts carriage-return-separated strings", () => {
    expect(visible(quick({ mode: "allStrings", query: "Boot\rcompleted" }))).toHaveLength(1);
  });
  it("requires every word in all-words mode", () => {
    expect(
      visible(quick({ mode: "allWords", query: "Boot Ada", scope: "visibleColumns" }))
    ).toHaveLength(0);
    expect(visible(quick({ mode: "allWords", query: "Boot completed" }))).toHaveLength(1);
  });

  it("requires every string in all-strings mode", () => {
    expect(visible(quick({ mode: "allStrings", query: "Boot, missing" }))).toHaveLength(0);
    expect(visible(quick({ mode: "allStrings", query: "Boot, completed" }))).toHaveLength(1);
  });

  it("uses the Event ID parser for quick Event ID mode", () => {
    const rows = [
      record({ eventId: 4624 }),
      record({ id: 2, eventRecordId: 2, eventId: 4625 }),
      record({ id: 3, eventRecordId: 3, eventId: 4630 }),
    ];
    expect(visible(quick({ mode: "eventIds", query: "4624-4625" }), rows)).toHaveLength(2);
  });
});

describe("quick filter semantics", () => {
  it("excludes an unparsed Windows timestamp from quick filters and keeps the log stamp searchable", () => {
    const event = record({ originKind: "event", timestamp: "raw-timestamp-only", timestampEpoch: null });
    const log = record({
      id: 2, eventRecordId: 3, originKind: "log",
      timestamp: "Jul 29 09:15:32", timestampEpoch: null,
    });
    expect(visible(quick({ query: log.timestamp }), [event, log])).toEqual([log]);
    expect(visible(quick({ query: event.timestamp }), [event, log])).toEqual([]);
  });

  it("honours case sensitivity", () => {
    expect(visible(quick({ query: "boot" }))).toHaveLength(1);
    expect(visible(quick({ query: "boot", caseSensitive: true }))).toHaveLength(0);
  });

  it("limits matching to visible columns when requested", () => {
    expect(
      visible(quick({ query: "Ada", scope: "visibleColumns" }))
    ).toHaveLength(0);
    expect(
      visible(quick({ query: "Ada", scope: "allColumns" }))
    ).toHaveLength(1);
  });
  it("does not search the presentation-only unavailable marker", () => {
    expect(selectVisibleRecords({
      records: [record({ insertionStrings: undefined })],
      selectedChannels: new Set(["Application"]),
      filterLevels: new Set(["Information"]),
      filterEventIds: "",
      filterSearch: "",
      quickFilter: quick({ query: "Unavailable", scope: "visibleColumns" }),
      visibleColumns: ["string:3"],
    })).toEqual([]);
  });
  it("discovers insertion-string candidates when visible columns are unset", () => {
    const insertionOnly = record({ eventData: [] });
    expect(selectVisibleRecords({
      records: [insertionOnly],
      selectedChannels: new Set(["Application"]),
      filterLevels: new Set(["Information"]),
      filterEventIds: "",
      filterSearch: "",
      quickFilter: quick({ query: "Ada", scope: "visibleColumns" }),
    })).toEqual([insertionOnly]);
  });

  it("discovers all-column fields once for a visible-record pass", () => {
    const records = [
      record({ id: 1, eventRecordId: 1 }),
      record({ id: 2, eventRecordId: 2 }),
      record({ id: 3, eventRecordId: 3 }),
    ];
    const discovery = vi.spyOn(evtxColumns, "discoverMappedProperties");

    try {
      expect(visible(quick({ query: "Boot", scope: "allColumns" }), records)).toHaveLength(3);
      expect(discovery).toHaveBeenCalledTimes(1);
      expect(discovery).toHaveBeenCalledWith(records);
    } finally {
      discovery.mockRestore();
    }
  });
  it("keeps visible-column quick filters out of hidden provider values", () => {
    const providerOnly = record({
      provider: "HiddenProvider",
      message: "Visible message",
    });
    expect(
      visible(
        quick({ query: "HiddenProvider", scope: "visibleColumns" }),
        [providerOnly]
      )
    ).toHaveLength(0);
    expect(
      visible(
        quick({ query: "Visible message", scope: "visibleColumns" }),
        [providerOnly]
      )
    ).toHaveLength(1);
  });

  it("applies the ordinary provider search used by the timeline and export", () => {
    const providerOnly = record({ provider: "ProviderOnly", message: "Other message" });
    expect(
      selectVisibleRecords({
        records: [providerOnly],
        selectedChannels: new Set(["Application"]),
        filterLevels: new Set(["Information"]),
        filterEventIds: "",
        filterSearch: "ProviderOnly",
        quickFilter: quick(),
        visibleColumns: ["message"],
      })
    ).toHaveLength(1);
  });

  it("can hide matching records instead of showing them", () => {
    expect(visible(quick({ query: "Boot", action: "hide" }))).toHaveLength(0);
    expect(visible(quick({ query: "Other", action: "hide" }))).toHaveLength(1);
  });

  it("treats an invalid Event ID query as matching nothing for either action", () => {
    expect(visible(quick({ mode: "eventIds", query: "not-an-id" }))).toHaveLength(0);
    expect(
      visible(quick({ mode: "eventIds", query: "99999999999", action: "hide" }))
    ).toHaveLength(1);
  });

  it("does not constrain an empty quick filter", () => {
    expect(visible(quick())).toHaveLength(1);
  });
  it.each(["multipleStrings", "allStrings"] as const)("hides only nonempty %s terms", (mode) => {
    expect(visible(quick({ mode, query: ", ;\r\n ;\t,", action: "hide" }))).toHaveLength(1);
    expect(visible(quick({ mode, query: ", Boot ;", action: "hide" }))).toHaveLength(0);
  });

  it("rejects separator-only all-strings queries", () => {
    expect(visible(quick({ mode: "allStrings", query: ",,,; ;" }))).toHaveLength(0);
  });
});
describe("ordinary Event ID invalid input", () => {
  it.each(["4294967296", "-1", "not-an-id"])("matches no records for %s", (filterEventIds) => {
    expect(
      selectVisibleRecords({
        records: [record()],
        selectedChannels: new Set(["Application"]),
        filterLevels: new Set(["Information"]),
        filterEventIds,
        filterSearch: "",
      })
    ).toHaveLength(0);
  });
});
it("excludes records outside the selected level set", () => {
  expect(
    selectVisibleRecords({
      records: [record({ level: "Error" })],
      selectedChannels: new Set(["Application"]),
      filterLevels: new Set(["Information"]),
      filterEventIds: "",
      filterSearch: "",
    })
  ).toHaveLength(0);
});



describe("event id range matching", () => {
  it("handles a large Event ID range across many records in one visible pass", () => {
    const records = Array.from({ length: 5000 }, (_, index) =>
      record({ eventId: index % 65536 })
    );
    expect(
      selectVisibleRecords({
        records,
        selectedChannels: new Set(["Application"]),
        filterLevels: new Set(["Information"]),
        filterEventIds: "1-65535",
        filterSearch: "",
      })
    ).toHaveLength(4999);
  });
});

describe("isEventRecord", () => {
  it("is false only for an archived text-log line", () => {
    expect(isEventRecord(record({ originKind: "log" }))).toBe(false);
    expect(isEventRecord(record({ originKind: "event" }))).toBe(true);
    // A live or file record carries no origin; it is a Windows event.
    expect(isEventRecord(record())).toBe(true);
  });

  it("does not read the event ID, which is 0 on a text-log line and may be 0 on an event", () => {
    expect(isEventRecord(record({ originKind: "log", eventId: 4624 }))).toBe(false);
    expect(isEventRecord(record({ originKind: "event", eventId: 0 }))).toBe(true);
  });
});

describe("time-window boundaries", () => {
  it("includes the exact lower boundary and excludes older records", () => {
    const now = 10_000;
    expect(isWithinTimeWindow(now - 60 * 60 * 1000, "1h", now)).toBe(true);
    expect(isWithinTimeWindow(now - 60 * 60 * 1000 - 1, "1h", now)).toBe(false);
    expect(isWithinTimeWindow(now - 1, "all", now)).toBe(true);
    expect(isWithinTimeWindow(null, "all", now)).toBe(true);
    expect(isWithinTimeWindow(null, "1h", now)).toBe(false);
    expect(isWithinTimeWindow(0, "1h", now)).toBe(true);
  });
  it("applies the before-load window in the production visible predicate", () => {
    const now = Date.parse("2026-08-18T12:00:00.000Z");
    const inWindow = record({ timestampEpoch: now - 60 * 60 * 1000 });
    const old = record({ timestampEpoch: now - 60 * 60 * 1000 - 1 });
    const visibleRecords = selectVisibleRecords({
      records: [inWindow, old],
      selectedChannels: new Set(["Application"]),
      filterLevels: new Set(["Information"]),
      filterEventIds: "",
      filterSearch: "",
      visibleColumns: ["timestamp"],
      timeZoneMode: "utc",
      timeWindow: "1h",
      nowEpoch: now,
    });
    expect(visibleRecords).toEqual([inWindow]);
  });
});


describe("sortRecords", () => {
  it("preserves the active timeline order for exports", () => {
    const records = [
      record({ eventId: 2, timestampEpoch: 20, level: "Information", provider: "P", channel: "C" }),
      record({ eventId: 1, timestampEpoch: 10, level: "Error", provider: "P", channel: "C" }),
    ];
    expect(sortRecords(records, "time", "asc").map((record) => record.eventId)).toEqual([1, 2]);
    expect(sortRecords(records, "time", "desc").map((record) => record.eventId)).toEqual([2, 1]);
  });
});

describe("countByLevel", () => {
  it("counts every level in one pass and reports a level with no records as zero", () => {
    const records = [
      record({ level: "Error" }),
      record({ level: "Error" }),
      record({ level: "Warning" }),
      record({ level: "Information" }),
      record({ level: "Information" }),
      record({ level: "Information" }),
    ];

    expect(countByLevel(records)).toEqual({
      Critical: 0,
      Error: 2,
      Warning: 1,
      Information: 3,
      Verbose: 0,
    });
  });

  it("counts the records it is given and nothing else: channel and level filters do not apply", () => {
    // The level toggles show what is loaded, so a record in a deselected channel still counts.
    const records = [
      record({ level: "Critical", channel: "Security" }),
      record({ level: "Critical", channel: "Application" }),
    ];

    expect(countByLevel(records).Critical).toBe(2);
  });

  it("returns all zeros for no records", () => {
    expect(countByLevel([])).toEqual({
      Critical: 0,
      Error: 0,
      Warning: 0,
      Information: 0,
      Verbose: 0,
    });
  });

  it("has a key for every level the filter bar lists, in severity order", () => {
    expect(EVTX_LEVELS).toEqual(["Critical", "Error", "Warning", "Information", "Verbose"]);
    expect(Object.keys(countByLevel([]))).toEqual([...EVTX_LEVELS]);
  });
});

describe("levelsFilteredAtSource", () => {
  const set = (...levels: EvtxLevel[]) => new Set<EvtxLevel>(levels);

  it("is false when every level is selected, because no level predicate is sent", () => {
    expect(levelsFilteredAtSource(set(...EVTX_LEVELS))).toBe(false);
  });

  it("is false while Information is selected, because Information is an unbounded raw-level domain kept local", () => {
    expect(levelsFilteredAtSource(set("Critical", "Information"))).toBe(false);
    expect(levelsFilteredAtSource(set("Information"))).toBe(false);
  });

  it("is true for a strict subset without Information", () => {
    expect(levelsFilteredAtSource(set("Critical", "Error"))).toBe(true);
    expect(levelsFilteredAtSource(set("Verbose"))).toBe(true);
  });

  it("is false for an empty selection, which the store never sends", () => {
    expect(levelsFilteredAtSource(set())).toBe(false);
  });
});

describe("levelsAfterToggle", () => {
  const set = (...levels: EvtxLevel[]) => new Set<EvtxLevel>(levels);

  it("flips one level without touching the others or the input", () => {
    const before = set(...EVTX_LEVELS);
    const after = levelsAfterToggle(before, "Verbose");
    expect([...after]).toEqual(["Critical", "Error", "Warning", "Information"]);
    expect(before.has("Verbose")).toBe(true);
    expect(levelsAfterToggle(after, "Verbose").has("Verbose")).toBe(true);
  });

  it("selects every level again when the last one is toggled off", () => {
    expect([...levelsAfterToggle(set("Error"), "Error")].sort()).toEqual([...EVTX_LEVELS].sort());
  });
});
