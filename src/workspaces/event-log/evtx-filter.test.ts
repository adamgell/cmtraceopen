import { describe, expect, expectTypeOf, it, vi } from "vitest";
import {
  compileFieldQuery,
  countByLevel,
  EVTX_LEVELS,
  fieldQueryError,
  type EvtxEventIdSelector,
  isEventRecord,
  isWithinTimeWindow,
  levelsAfterToggle,
  levelsFilteredAtSource,
  matchesQuickFilter,
  parseEventIdSelectors,
  quickFilterApplies,
  selectVisibleRecords,
  sortRecords,
  type EvtxQuickFilter,
} from "./evtx-filter";
import * as evtxColumns from "./evtx-columns";
import * as evtxQueryGrammar from "./evtx-query-grammar";
import { migratePersistedSavedFilters } from "./evtx-filter-store";
import {
  buildFilterExport,
  parseFilterExport,
  SAVED_FILTER_SCHEMA,
  sanitizeCriteria,
  sanitizeQuickFilter,
  type EvtxSavedFilter,
} from "./evtx-saved-filters";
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

/** Four records with distinct values in every field the grammar can name. */
const fieldRecords = {
  aad: record({
    id: 1,
    eventRecordId: 1,
    provider: "Microsoft-Windows-AAD",
    channel: "Microsoft-Windows-AAD/Operational",
    eventId: 1098,
    level: "Error",
    computer: "PC-01",
    message: "Token broker error",
    eventData: [{ name: "Error", value: "0xCAA2000C" }],
    sourceLabel: "Live/AAD",
  }),
  mdm: record({
    id: 2,
    eventRecordId: 2,
    provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
    channel: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
    eventId: 76,
    level: "Error",
    computer: "PC-01",
    message: "Auto MDM Enroll: Failed",
    eventData: [{ name: "ErrorCode", value: "0x80180001" }],
    sourceLabel: "C:\\logs\\dm.evtx",
  }),
  power: record({
    id: 3,
    eventRecordId: 3,
    provider: "Microsoft-Windows-Kernel-Power",
    channel: "System",
    eventId: 41,
    level: "Critical",
    computer: "PC-01",
    message: "The system has rebooted without cleanly shutting down first.",
    eventData: [{ name: "BugcheckCode", value: "0" }],
    sourceLabel: "Live/System",
  }),
  service: record({
    id: 4,
    eventRecordId: 4,
    provider: "Service Control Manager",
    channel: "System",
    eventId: 7036,
    level: "Information",
    computer: "PC-02",
    message: "Logon failed. Status: 0xC000006D at C:\\Windows\\System32\\svchost.exe",
    eventData: [{ name: "param1", value: "Windows Update" }],
    sourceLabel: "Live/System",
  }),
};
const allFieldRecords = Object.values(fieldRecords);
const fieldChannels = new Set(allFieldRecords.map((entry) => entry.channel));
const names = (records: EvtxRecord[]) =>
  records.map((entry) => Object.keys(fieldRecords).find((key) =>
    fieldRecords[key as keyof typeof fieldRecords] === entry));

/** The records the search box leaves on screen for `filterSearch`. */
const searched = (filterSearch: string, quickFilter?: EvtxQuickFilter) =>
  names(
    selectVisibleRecords({
      records: allFieldRecords,
      selectedChannels: fieldChannels,
      filterLevels: new Set(EVTX_LEVELS),
      filterEventIds: "",
      filterSearch,
      quickFilter,
      visibleColumns: ["message"],
    }),
  );

/** The records a `fieldQuery` quick filter leaves on screen. */
const fieldQuick = (query: string, overrides: Partial<EvtxQuickFilter> = {}) =>
  searched("", quick({ mode: "fieldQuery", query, ...overrides }));

describe("field query terms", () => {
  it("distinguishes Event ID zero from an archived text row without an Event ID", () => {
    const event = record({ id: 1, originKind: "event", eventId: 0 });
    const log = record({ id: 2, originKind: "log", eventId: 0, sourceLabel: "bundle.zip::App.log" });
    const records = [event, log];
    const search = (filterSearch: string, filterEventIds = "") => selectVisibleRecords({
      records, selectedChannels: new Set(["Application"]), filterLevels: new Set(EVTX_LEVELS),
      filterEventIds, filterSearch,
    });
    expect.soft(search("id:0")).toEqual([event]);
    expect.soft(search("-id:0")).toEqual([log]);
    expect.soft(search("", "0")).toEqual([event]);
    expect.soft(visible(quick({ mode: "eventIds", query: "0" }), records)).toEqual([event]);
    expect.soft(visible(quick({ mode: "fieldQuery", query: "id:0-1" }), records)).toEqual([event]);
    expect.soft(visible(quick({ mode: "fieldQuery", query: "id:0", action: "hide" }), records)).toEqual([log]);
    expect(search("source:App.log OR id:0")).toEqual(records);
    const visibleZero = (action: "show" | "hide") => selectVisibleRecords({
      records, selectedChannels: new Set(["Application"]), filterLevels: new Set(EVTX_LEVELS),
      filterSearch: "", filterEventIds: "", visibleColumns: ["eventId"],
      quickFilter: quick({ mode: "fieldQuery", query: "0", scope: "visibleColumns", action }),
    });
    expect.soft(visibleZero("show")).toEqual([event]);
    expect.soft(visibleZero("hide")).toEqual([log]);
  });

  it("id: matches single IDs and inclusive ranges exactly, as the Event IDs mode does", () => {
    expect(searched("id:76")).toEqual(["mdm"]);
    expect(searched("id:1098,76")).toEqual(["aad", "mdm"]);
    expect(searched("id:40-80")).toEqual(["mdm", "power"]);
    // Exact, never a substring of 76 or 7036.
    expect(searched("id:7")).toEqual([]);
  });

  it("id: rejects a value the Event ID grammar rejects, at the value", () => {
    expect(fieldQueryError("level:error id:12x")).toEqual({
      position: 15,
      message:
        'id: takes Event IDs and ranges from 0 to 4294967295, as in id:4624,4625 or id:4624-4634, not "12x".',
    });
    expect(fieldQueryError("id:4294967296")).toMatchObject({ position: 3 });
    expect(fieldQueryError("id:,")).toMatchObject({ position: 3 });
  });

  it("level: maps names through EVTX_LEVELS case-insensitively, with info and comma lists", () => {
    expect(searched("level:ERROR")).toEqual(["aad", "mdm"]);
    // "Info" is the filter row's label for Information.
    expect(searched("level:info")).toEqual(["service"]);
    expect(searched("level:Information")).toEqual(["service"]);
    expect(searched("level:critical,information")).toEqual(["power", "service"]);
  });

  it("level: rejects an unknown name at that name, and an empty list at the term", () => {
    expect(fieldQueryError("level:error,erro")).toEqual({
      position: 12,
      message: 'level: takes critical, error, warning, info, information or verbose, not "erro".',
    });
    expect(fieldQueryError('level:"error, erro"')).toMatchObject({ position: 14 });
    expect(fieldQueryError("level:,")).toEqual({ position: 0, message: "level: needs a value." });
  });

  it("provider, channel, computer and source match a case-insensitive substring", () => {
    expect(searched("provider:aad")).toEqual(["aad"]);
    expect(searched("channel:SYSTEM")).toEqual(["power", "service"]);
    expect(searched("computer:pc-02")).toEqual(["service"]);
    // The record's source label: a live channel or a file path.
    expect(searched("source:live/")).toEqual(["aad", "power", "service"]);
    expect(searched('source:"dm.evtx"')).toEqual(["mdm"]);
  });

  it("data.<Name>: matches the EventData field of that name, the name case-insensitively", () => {
    expect(searched("data.errorcode:0x8018")).toEqual(["mdm"]);
    expect(searched("data.Error:caa2")).toEqual(["aad"]);
    // The value is searched only in the named field: the AAD record's code is in Error.
    expect(searched("data.ErrorCode:CAA2")).toEqual([]);
  });

  it("a negated data term keeps the records that lack the field", () => {
    expect(searched("-data.ErrorCode:0x8018")).toEqual(["aad", "power", "service"]);
  });

  it("ANDs clauses, ORs within a clause, and excludes negated terms", () => {
    expect(searched("provider:DeviceManagement OR id:1098,1014")).toEqual(["aad", "mdm"]);
    expect(searched("level:error -provider:aad")).toEqual(["mdm"]);
    expect(searched("channel:system -id:7036")).toEqual(["power"]);
    expect(searched("level:error computer:PC-01 OR id:41")).toEqual(["aad", "mdm"]);
  });
});

describe("the search box speaks the field grammar", () => {
  it("keeps the old free-text rule for a word: a case-insensitive substring of message or provider", () => {
    expect(searched("TOKEN")).toEqual(["aad"]);
    expect(searched("kernel-power")).toEqual(["power"]);
    // Free text never searched the computer or EventData, and still does not.
    expect(searched("PC-02")).toEqual([]);
    expect(searched("0xCAA2000C")).toEqual([]);
  });

  it("matches each bare word anywhere, where it used to match the whole text as one phrase", () => {
    expect(searched("broker token")).toEqual(["aad"]);
    expect(searched('"broker token"')).toEqual([]);
    expect(searched('"token broker"')).toEqual(["aad"]);
  });

  it("reads text with a colon before something that is not a field as text", () => {
    expect(searched("Status: 0xC000006D")).toEqual(["service"]);
    expect(searched("C:\\Windows\\System32")).toEqual(["service"]);
    expect(fieldQueryError("Status: 0xC000006D C:\\Windows\\System32 http://host 12:00:01")).toBeNull();
  });

  it("does not apply a query that does not parse, not even in part, and says why (spec 8.3)", () => {
    const every = ["aad", "mdm", "power", "service"];
    expect(searched("level:erro")).toEqual(every);
    // "token" alone would narrow to one record: the valid part is not applied either.
    expect(searched('token "broker')).toEqual(every);
    expect(searched("token OR")).toEqual(every);
    expect(fieldQueryError("level:erro")?.message).toBe(
      'level: takes critical, error, warning, info, information or verbose, not "erro".',
    );
    expect(fieldQueryError('token "broker')?.message).toBe("The quote at character 7 is not closed.");
  });

  it("has no error for blank text or a query that parses", () => {
    expect(fieldQueryError("   ")).toBeNull();
    expect(fieldQueryError("id:76  level:error  provider:AAD")).toBeNull();
  });

  it("compiles the search and a field quick filter once per pass, not once per record", () => {
    const parse = vi.spyOn(evtxQueryGrammar, "parseFieldQuery");
    try {
      expect(searched("level:error", quick({ mode: "fieldQuery", query: "-id:76" }))).toEqual([
        "aad",
      ]);
      expect(parse).toHaveBeenCalledTimes(2);
    } finally {
      parse.mockRestore();
    }
  });
});

describe("the fieldQuery quick-filter mode", () => {
  it("searches free text in the quick filter's scope, EventData included for all columns", () => {
    expect(fieldQuick("0xcaa2", { scope: "allColumns" })).toEqual(["aad"]);
    expect(fieldQuick("0xcaa2", { scope: "visibleColumns" })).toEqual([]);
    // Unlike the search box, the computer column is searched when it is in scope.
    expect(fieldQuick("PC-02", { scope: "allColumns" })).toEqual(["service"]);
  });

  it("applies field terms whatever the scope: the term names its field", () => {
    expect(fieldQuick("provider:aad", { scope: "visibleColumns" })).toEqual(["aad"]);
    // The visible columns are only the message here, so no field these terms name is in scope.
    expect(
      fieldQuick("channel:system source:live/ data.param1:update", { scope: "visibleColumns" }),
    ).toEqual(["service"]);
  });

  it("applies Case to free text only: every field value matches whatever its case (spec 8.3)", () => {
    const caseOn = { caseSensitive: true };
    expect(fieldQuick("token", caseOn)).toEqual([]);
    expect(fieldQuick("Token", caseOn)).toEqual(["aad"]);
    expect(fieldQuick("provider:aad", caseOn)).toEqual(["aad"]);
    expect(fieldQuick("PROVIDER:AAD", caseOn)).toEqual(["aad"]);
    expect(fieldQuick("channel:SYSTEM", caseOn)).toEqual(["power", "service"]);
    expect(fieldQuick("computer:pc-02", caseOn)).toEqual(["service"]);
    // source: and data.<Name>: follow the same rule, a recorded addition to spec 8.3.
    expect(fieldQuick("source:LIVE/aad", caseOn)).toEqual(["aad"]);
    expect(fieldQuick("data.Error:caa2", caseOn)).toEqual(["aad"]);
    expect(fieldQuick("data.ERRORCODE:0X8018", caseOn)).toEqual(["mdm"]);
    expect(fieldQuick("LEVEL:ERROR", caseOn)).toEqual(["aad", "mdm"]);
  });

  it("matches installer independently of the host locale in search and quick filters", () => {
    const installer = record({ provider: "MsiInstaller" });
    const lower = String.prototype.toLocaleLowerCase;
    const locale = vi.spyOn(String.prototype, "toLocaleLowerCase").mockImplementation(
      function (this: string, locales?: Intl.LocalesArgument) {
        return lower.call(this, locales ?? "tr");
      },
    );
    try {
      for (const query of ["provider:installer", "installer"]) {
        expect.soft(selectVisibleRecords({
          records: [installer],
          selectedChannels: new Set([installer.channel]),
          filterLevels: new Set(EVTX_LEVELS),
          filterEventIds: "",
          filterSearch: query,
        }), query).toEqual([installer]);
        expect.soft(matchesQuickFilter(installer, quick({ mode: "fieldQuery", query })), query).toBe(true);
      }
      const caseOn = (query: string) => quick({ mode: "fieldQuery", query, caseSensitive: true });
      expect.soft(matchesQuickFilter(installer, caseOn("provider:installer"))).toBe(true);
      expect.soft(matchesQuickFilter(installer, caseOn("installer"))).toBe(false);
    } finally {
      locale.mockRestore();
    }
  });

  it.each([
    ["ς", "σ"],
    ["İ", "i"],
    ["é", "e"],
  ])("matches provider %s like the row's case-insensitive mark for %s", (provider, needle) => {
    const filter = quick({ mode: "fieldQuery", query: `provider:${needle}` });
    expect(matchesQuickFilter(record({ provider }), filter)).toBe(new RegExp(needle, "i").test(provider));
  });

  it("still applies Case to the free text of a query that also has field terms", () => {
    const caseOn = { caseSensitive: true };
    expect(fieldQuick("provider:aad token", caseOn)).toEqual([]);
    expect(fieldQuick("provider:aad Token", caseOn)).toEqual(["aad"]);
  });

  it("ignores Case for field values under negation and inside an OR group", () => {
    const caseOn = { caseSensitive: true };
    expect(fieldQuick("-provider:aad", caseOn)).toEqual(["mdm", "power", "service"]);
    expect(fieldQuick("provider:aad OR channel:system", caseOn)).toEqual([
      "aad",
      "power",
      "service",
    ]);
    expect(fieldQuick("-data.errorcode:0x8018 level:error", caseOn)).toEqual(["aad"]);
  });

  it("ignores Case for field values in a quick filter loaded from a saved filter", () => {
    const loaded = sanitizeQuickFilter(
      quick({ mode: "fieldQuery", query: "provider:aad", caseSensitive: true }),
    );
    expect(loaded.caseSensitive).toBe(true);
    expect(searched("", loaded)).toEqual(["aad"]);
  });

  it("removes the matches with a hide rule", () => {
    expect(fieldQuick("level:error", { action: "hide" })).toEqual(["power", "service"]);
  });

  it("does not apply a query that does not parse, as a show rule or a hide rule (spec 8.3)", () => {
    const every = ["aad", "mdm", "power", "service"];
    expect(fieldQuick("level:erro")).toEqual(every);
    expect(fieldQuick("level:error -id:", { action: "hide" })).toEqual(every);
  });

  it("can be applied as edited unless it is a field query that does not parse", () => {
    expect(quickFilterApplies(quick({ mode: "fieldQuery", query: "level:error" }))).toBe(true);
    expect(quickFilterApplies(quick({ mode: "fieldQuery", query: "  " }))).toBe(true);
    expect(quickFilterApplies(quick({ mode: "fieldQuery", query: "level:" }))).toBe(false);
    // Other modes have no grammar to fail, and Event IDs keeps its own rule for a bad list.
    expect(quickFilterApplies(quick({ mode: "oneString", query: "level:" }))).toBe(true);
    expect(quickFilterApplies(quick({ mode: "eventIds", query: "abc" }))).toBe(true);
  });

  it("gives the row's match state the same answer, and false for a query that does not parse", () => {
    const filter = quick({ mode: "fieldQuery", query: "level:error -id:76" });
    expect(matchesQuickFilter(fieldRecords.aad, filter, ["message"])).toBe(true);
    expect(matchesQuickFilter(fieldRecords.mdm, filter, ["message"])).toBe(false);
    expect(
      matchesQuickFilter(fieldRecords.aad, quick({ mode: "fieldQuery", query: "level:" }), ["message"]),
    ).toBe(false);
  });

  it("compiles literal patterns with Case applied only to free text", () => {
    const compiled = compileFieldQuery("Token provider:AAD data.Error:CAA2", true);
    expect(compiled.ok && compiled.query.clauses).toMatchObject([
      [{ kind: "text", pattern: /Token/ }],
      [{ kind: "textField", field: "provider", pattern: /AAD/i }],
      [{ kind: "data", name: "error", pattern: /CAA2/i }],
    ]);
    expect(fieldQuick("provider:A.D")).toEqual([]);
  });
});

describe("saved filters carry the fieldQuery mode", () => {
  const fieldFilter: EvtxQuickFilter = {
    mode: "fieldQuery",
    query: "provider:DeviceManagement OR id:1098,1014",
    scope: "visibleColumns",
    action: "hide",
    caseSensitive: true,
    highlight: false,
  };
  const saved: EvtxSavedFilter = {
    id: "enrollment",
    name: "Enrollment",
    favorite: false,
    tags: [],
    lastUsed: null,
    criteria: sanitizeCriteria({
      onLoad: { search: "level:error -source:dm.evtx", quickFilter: fieldFilter },
    }),
  };

  it("keeps the mode and every quick-filter setting when sanitized", () => {
    expect(sanitizeQuickFilter(fieldFilter)).toEqual(fieldFilter);
    expect(saved.criteria.onLoad).toEqual({
      search: "level:error -source:dm.evtx",
      quickFilter: fieldFilter,
    });
  });

  it("round-trips through an export file without a schema change", () => {
    expect(SAVED_FILTER_SCHEMA).toBe(2);
    const imported = parseFilterExport(buildFilterExport([saved]));
    expect(imported).toEqual({ filters: [saved], skipped: 0 });
    expect(imported.filters[0].criteria.onLoad.quickFilter).toEqual(fieldFilter);
  });

  it("round-trips through local storage", () => {
    const restored = migratePersistedSavedFilters({ savedFilters: [saved] }, 2);
    expect(restored).toEqual({ savedFilters: [saved] });
    expect(restored.savedFilters[0].criteria.onLoad.quickFilter).toEqual(fieldFilter);
  });

  it("falls back in an older build to One string: a show rule matches nothing, a hide rule hides nothing", () => {
    // An older build's sanitizer has no fieldQuery, so it treats the value as this one treats any
    // unknown mode: One string, with the query kept as typed.
    const older = sanitizeQuickFilter({ ...fieldFilter, mode: "aModeThisBuildDoesNotKnow" });
    expect(older).toEqual({ ...fieldFilter, mode: "oneString" });
    const unscoped = { ...older, scope: "allColumns" as const, caseSensitive: false };
    expect(searched("", { ...unscoped, action: "show" })).toEqual([]);
    // Reported to Main: no record contains the query text, so an older build's hide rule widens
    // to every record. That build cannot be changed from here.
    expect(searched("", { ...unscoped, action: "hide" })).toEqual([
      "aad",
      "mdm",
      "power",
      "service",
    ]);
  });
});

describe("source: matches the grid record's source label", () => {
  // The labels the backend gives grid records: an EVTX file's path, an archive member's
  // "<archive>::<member>" label (text members too), and "Live" or "Remote: <machine>".
  const evtxFile = record({
    id: 21,
    eventRecordId: 21,
    sourceLabel: "C:\\logs\\System.evtx",
    channel: "System",
  });
  const archiveText = record({
    id: 22,
    eventRecordId: 22,
    originKind: "log",
    sourceLabel: "evidence.zip::logs/AppIntent.log",
    channel: "evidence.zip::logs/AppIntent.log",
    provider: "AppIntentHandler",
  });
  const live = record({ id: 23, eventRecordId: 23, sourceLabel: "Live", channel: "Application" });
  const remote = record({ id: 24, eventRecordId: 24, sourceLabel: "Remote: PC-07", channel: "Application" });
  const sources = [evtxFile, archiveText, live, remote];
  const matching = (query: string) =>
    selectVisibleRecords({
      records: sources,
      selectedChannels: new Set(sources.map((entry) => entry.channel)),
      filterLevels: new Set(EVTX_LEVELS),
      filterEventIds: "",
      filterSearch: query,
    }).map((entry) => entry.id);

  it.each(["search", "quick"])("keeps archive line metadata out of Windows fields in %s", (mode) => {
    const eventData = [{ name: "Line", value: "42" }];
    const log = { ...archiveText, eventId: 0, eventRecordId: 42, eventRecordIdText: "42", eventData };
    const event = { ...evtxFile, eventId: 0, eventData };
    const find = (query: string) => selectVisibleRecords({
      records: [log, event], selectedChannels: new Set([log.channel, event.channel]),
      filterLevels: new Set(EVTX_LEVELS), filterEventIds: "",
      filterSearch: mode === "search" ? query : "",
      quickFilter: mode === "quick" ? quick({ mode: "fieldQuery", query }) : undefined,
    });
    expect(find('source:"evidence.zip::logs/AppIntent.log"')).toEqual([log]);
    expect(find("channel:System data.Line:42 id:0")).toEqual([event]);
    expect.soft(find("channel:AppIntent.log")).toEqual([]);
    expect.soft(find("-channel:AppIntent.log")).toEqual([log, event]);
    expect.soft(find("data.Line:42")).toEqual([event]);
    expect.soft(find("-data.Line:42")).toEqual([log]);
  });

  it("matches each kind of label by substring", () => {
    expect(matching("source:System.evtx")).toEqual([21]);
    // A text-log line from an evidence archive: its label is the file it came from, which is the
    // origin.file the analysis session records for it, never the code file a CCM line names.
    expect(matching("source:AppIntent.log")).toEqual([22]);
    expect(matching("source:evidence.zip::")).toEqual([22]);
    expect(matching("source:live")).toEqual([23]);
    expect(matching('source:"Remote: PC-07"')).toEqual([24]);
  });
});
