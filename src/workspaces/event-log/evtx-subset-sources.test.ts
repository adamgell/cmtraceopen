import { describe, expect, it } from "vitest";
import {
  describeSkippedRecords,
  eventRecordIdText,
  fileDiffersFromRequest,
  planEvtxSubsetSources,
  summarizeEvtxSubsetResult,
} from "./evtx-subset-sources";
import type { EvtxSubsetFileResult } from "../../lib/commands";
import type { EvtxRecord } from "./types";

const record = (partial: Partial<EvtxRecord> = {}): EvtxRecord => ({
  id: 1,
  eventRecordId: 1,
  timestamp: "2026-08-09T12:00:00Z",
  timestampEpoch: 0,
  provider: "Provider",
  channel: "System",
  eventId: 1,
  level: "Error",
  computer: "HOST",
  message: "event",
  eventData: [],
  rawXml: "<Event />",
  sourceLabel: "Live",
  // A live read of an ordinary channel holds events of that channel, so unless a test says
  // otherwise the event's own channel is the one that was queried.
  eventChannel: partial.channel ?? "System",
  ...partial,
});

const subsetRecord = (recordId: string) => ({
  recordId, provider: "Provider", eventId: 1, timestamp: "2026-08-09T12:00:00Z",
});

describe("eventRecordIdText", () => {
  it("prefers the lossless text over the number", () => {
    expect(
      eventRecordIdText(record({ eventRecordId: 9007199254740992, eventRecordIdText: "9007199254740993" })),
    ).toBe("9007199254740993");
  });

  it("falls back to a safe positive number and treats zero as no identity", () => {
    expect(eventRecordIdText(record({ eventRecordId: 42 }))).toBe("42");
    expect(eventRecordIdText(record({ eventRecordId: 0 }))).toBeNull();
    expect(eventRecordIdText(record({ eventRecordId: Number.NaN }))).toBeNull();
    expect(eventRecordIdText(record({ eventRecordId: 2 ** 60 }))).toBeNull();
    expect(eventRecordIdText(record({ eventRecordId: 2 ** 60, eventRecordIdText: "7" }))).toBeNull();
  });

  it("follows the store's rule: all-zero text is no identity, leading zeros are stripped", () => {
    expect(eventRecordIdText(record({ eventRecordId: 7, eventRecordIdText: "0" }))).toBeNull();
    expect(eventRecordIdText(record({ eventRecordId: 7, eventRecordIdText: "000" }))).toBeNull();
    expect(eventRecordIdText(record({ eventRecordId: 7, eventRecordIdText: "0042" }))).toBe("42");
    expect(eventRecordIdText(record({ eventRecordId: 0, eventRecordIdText: " 17 " }))).toBe("17");
  });

  it("does not guess at text that is not a plain decimal", () => {
    // The store treats it as no identity rather than falling back to the number.
    expect(eventRecordIdText(record({ eventRecordId: 7, eventRecordIdText: "0x10" }))).toBeNull();
    expect(eventRecordIdText(record({ eventRecordId: 7, eventRecordIdText: "-3" }))).toBeNull();
  });
});

describe("planEvtxSubsetSources", () => {
  it("groups live records by the channel they were read from, not by the Live label", () => {
    const plan = planEvtxSubsetSources([
      record({ channel: "System", eventRecordId: 5 }),
      record({ channel: "Application", eventRecordId: 2 }),
      record({ channel: "System", eventRecordId: 6 }),
    ]);
    expect(plan.sources).toEqual([
      {
        kind: "channel",
        path: "Application",
        recordGroups: [{ computer: "HOST", channel: "Application", records: ["2"].map(subsetRecord) }],
        recordCount: 1,
      },
      {
        kind: "channel",
        path: "System",
        recordGroups: [{ computer: "HOST", channel: "System", records: ["5", "6"].map(subsetRecord) }],
        recordCount: 2,
      },
    ]);
    expect(plan.exportableRecords).toBe(3);
    expect(plan.skipped).toEqual([]);
  });

  it("selects only XML IDs in a forwarded file, independent of header IDs", () => {
    const sourceLabel = "C:\\logs\\Forwarded.evtx";
    const plan = planEvtxSubsetSources([
      record({ sourceLabel, eventRecordId: 7 }),
      record({ sourceLabel, eventRecordId: 8, eventRecordIdText: null }),
      record({ sourceLabel, eventRecordId: 9, eventRecordIdText: " " }),
      record({ sourceLabel, eventRecordId: 2 ** 60, eventRecordIdText: "00042" }),
    ]);
    expect(plan.sources[0].recordGroups).toEqual([{ computer: "HOST", channel: "System", records: ["42"].map(subsetRecord) }]);
    expect(plan.skipped).toEqual([{ reason: "noRecordId", records: 3 }]);
  });

  it("groups file records by their .evtx path and sends the XML record id", () => {
    const path = "C:\\logs\\Setup.evtx";
    const plan = planEvtxSubsetSources([
      record({ sourceLabel: path, eventRecordId: 10, eventRecordIdText: "10" }),
      record({ sourceLabel: path, eventRecordId: 11, eventRecordIdText: "9007199254740991" }),
    ]);
    expect(plan.sources).toEqual([
      {
        kind: "file",
        path,
        recordGroups: [
          { computer: "HOST", channel: "System", records: ["10", "9007199254740991"].map(subsetRecord) },
        ],
        recordCount: 2,
      },
    ]);
  });

  it("sets aside an id above 2^53-1 and still exports the rest of its source", () => {
    const plan = planEvtxSubsetSources([
      record({ channel: "System", eventRecordId: 5 }),
      record({ channel: "System", eventRecordId: 6, eventRecordIdText: "9007199254740992" }),
      record({ channel: "System", eventRecordId: 7, eventRecordIdText: "9007199254740991" }),
      record({ channel: "System", eventRecordId: 8, eventRecordIdText: "18446744073709551615" }),
    ]);
    // The largest id the query can match exactly is still sent; the two above it are listed.
    expect(plan.sources).toHaveLength(1);
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "HOST", channel: "System", records: ["5", "9007199254740991"].map(subsetRecord) },
    ]);
    expect(plan.skipped).toEqual([{ reason: "idTooLarge", records: 2 }]);
    expect(plan.skipped.map(describeSkippedRecords)).toEqual([
      "2 events with an EventRecordID above 9007199254740991 (too large for the query to match exactly)",
    ]);
    expect(plan.exportableRecords).toBe(2);
    expect(plan.skippedRecords).toBe(2);
  });

  it("sends each id once and treats sources that differ only by case as one", () => {
    // The queried channel is spelled three ways; the events all name the one channel they are in.
    const plan = planEvtxSubsetSources([
      record({ channel: "System", eventChannel: "System", eventRecordId: 5 }),
      record({ channel: "system", eventChannel: "System", eventRecordId: 5 }),
      record({ channel: "SYSTEM", eventChannel: "System", eventRecordId: 6 }),
    ]);
    expect(plan.sources).toHaveLength(1);
    expect(plan.sources[0].path).toBe("System");
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "HOST", channel: "System", records: ["5", "6"].map(subsetRecord) },
    ]);
  });

  it("keeps events of different machines apart, so one machine's id never stands for another's", () => {
    // A log that collects events can hold the same EventRecordID from two machines.
    const plan = planEvtxSubsetSources([
      record({ channel: "ForwardedEvents", eventChannel: "System", computer: "HOST-A", eventRecordId: 100 }),
      record({ channel: "ForwardedEvents", eventChannel: "System", computer: "HOST-B", eventRecordId: 100 }),
      record({ channel: "ForwardedEvents", eventChannel: "System", computer: "HOST-A", eventRecordId: 100 }),
    ]);
    expect(plan.sources).toHaveLength(1);
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "HOST-A", channel: "System", records: ["100"].map(subsetRecord) },
      { computer: "HOST-B", channel: "System", records: ["100"].map(subsetRecord) },
    ]);
    // Two distinct events, not one: the dialog must not offer "1 event" for them.
    expect(plan.sources[0].recordCount).toBe(2);
    expect(plan.exportableRecords).toBe(2);
  });

  it.each(["Live", "C:\\logs\\Forwarded.evtx"])("keeps the literal host Unknown in %s", (sourceLabel) => {
    const row = { sourceLabel, computer: "Unknown", eventChannel: "System", eventRecordId: 100, eventRecordIdText: "100" };
    const plan = planEvtxSubsetSources([record(row), record({ ...row, computerMissing: true })]);
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "Unknown", channel: "System", records: ["100"].map(subsetRecord) },
    ]);
    expect(plan.skipped).toEqual([{ reason: "noComputer", records: 1 }]);
  });

  it.each(["Live", "C:\\logs\\Forwarded.evtx"])("excludes incomplete origins sharing an ID in %s", (sourceLabel) => {
    const row = {
      sourceLabel, channel: "ForwardedEvents", eventChannel: "System", computer: "HOST-A",
      eventRecordId: 100, eventRecordIdText: "100",
    };
    const plan = planEvtxSubsetSources([
      record(row),
      record({ ...row, computer: "Unknown", computerMissing: true }),
      record({ ...row, computer: "  " }),
      record({ ...row, eventChannel: null }),
      record({ ...row, eventChannel: "  " }),
      record({ ...row, eventChannel: undefined }),
    ]);
    expect(plan.sources).toHaveLength(1);
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "HOST-A", channel: "System", records: ["100"].map(subsetRecord) },
    ]);
    expect(plan.exportableRecords).toBe(1);
    expect(plan.skippedRecords).toBe(5);
    expect(plan.skipped).toEqual([
      { reason: "noComputer", records: 2 },
      { reason: "noSourceChannel", records: 3 },
    ]);
  });

  it("keeps two source logs of one machine apart, so one log's id never stands for another's", () => {
    // A collector holds the same machine's EventRecordID 100 from two of its logs.
    const plan = planEvtxSubsetSources([
      record({ channel: "ForwardedEvents", eventChannel: "System", computer: "HOST-A", eventRecordId: 100 }),
      record({ channel: "ForwardedEvents", eventChannel: "Security", computer: "HOST-A", eventRecordId: 100 }),
      record({ channel: "ForwardedEvents", eventChannel: "System", computer: "HOST-A", eventRecordId: 100 }),
    ]);
    expect(plan.sources).toHaveLength(1);
    expect(plan.sources[0].path).toBe("ForwardedEvents");
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "HOST-A", channel: "System", records: ["100"].map(subsetRecord) },
      { computer: "HOST-A", channel: "Security", records: ["100"].map(subsetRecord) },
    ]);
    // Two distinct events, not one: the dialog must not offer "1 event" for them.
    expect(plan.sources[0].recordCount).toBe(2);
    expect(plan.exportableRecords).toBe(2);
  });

  it("asks only for the visible twin when a filter hid the other", () => {
    const plan = planEvtxSubsetSources([
      record({ channel: "ForwardedEvents", eventChannel: "System", computer: "HOST-A", eventRecordId: 100 }),
    ]);
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "HOST-A", channel: "System", records: ["100"].map(subsetRecord) },
    ]);
    expect(plan.exportableRecords).toBe(1);
  });

  it.each(["Live", "C:\\logs\\Forwarded.evtx"])("excludes missing descriptors but keeps a genuine zero EventID in %s", (sourceLabel) => {
    const row = (id: number) => ({ sourceLabel, eventRecordId: id, eventRecordIdText: String(id) });
    const missing = { eventDescriptorMissing: true };
    const plan = planEvtxSubsetSources([
      record({ ...row(1), provider: "Unknown", eventId: 0 }),
      record({ ...row(2), ...missing, eventId: 0 }),
      record({ ...row(3), ...missing, provider: "Unknown" }),
      record({ ...row(4), timestamp: "  " }),
      record({ ...row(5), provider: "" }),
    ]);
    expect(plan.skipped).toEqual([{ reason: "noEventDescriptor", records: 4 }]);
    expect(plan.skipped.map(describeSkippedRecords)).toEqual([
      "4 events missing a provider, event ID or timestamp",
    ]);
    expect(plan.exportableRecords).toBe(1);
    expect(plan.sources[0].recordGroups[0].records).toEqual([
      { ...subsetRecord("1"), provider: "Unknown", eventId: 0 },
    ]);
  });

  it("counts each incomplete row once and creates no source for it", () => {
    const plan = planEvtxSubsetSources([
      record({ computer: "", eventChannel: null }),
      record({ sourceLabel: "C:\\logs\\Forwarded.evtx", eventRecordIdText: "3", eventChannel: undefined }),
    ]);
    expect(plan.sources).toEqual([]);
    expect(plan.exportableRecords).toBe(0);
    expect(plan.skippedRecords).toBe(2);
  });

  it("counts, by reason, what cannot be exported instead of dropping it", () => {
    const plan = planEvtxSubsetSources([
      record({ channel: "System", eventRecordId: 1 }),
      record({ originKind: "log", sourceLabel: "C:\\logs\\setup.log" }),
      record({ originKind: "log", sourceLabel: "C:\\logs\\other.log" }),
      record({ sourceLabel: "Remote: SRV01", eventRecordId: 3 }),
      record({ sourceLabel: "C:\\logs\\bundle.zip::logs\\System.evtx", eventRecordId: 4 }),
      record({ sourceLabel: "C:\\logs\\Notes.txt", eventRecordId: 5 }),
      record({ channel: "System", eventRecordId: 0 }),
    ]);
    expect(plan.exportableRecords).toBe(1);
    expect(plan.skippedRecords).toBe(6);
    expect(plan.skipped).toEqual([
      { reason: "remote", records: 1 },
      { reason: "archive", records: 1 },
      { reason: "textLog", records: 2 },
      { reason: "notEvtx", records: 1 },
      { reason: "noRecordId", records: 1 },
    ]);
    expect(plan.skipped.map(describeSkippedRecords)).toEqual([
      "1 event from a remote machine (remote export is not supported)",
      "1 event read from inside an archive (an archive member has no .evtx file of its own)",
      "2 text log lines (not Windows events)",
      "1 event not read from an .evtx file",
      "1 event without an EventRecordID (they cannot be selected by ID)",
    ]);
  });

  it("excludes every visible row sharing an ambiguous query key and keeps other origins and IDs", () => {
    const first = record({ eventRecordId: 5 });
    const plan = planEvtxSubsetSources([
      first,
      { ...first, id: 2 },
      { ...first, id: 3, eventId: 2 },
      record({ eventRecordId: 6 }),
      { ...first, computer: "HOST-A" },
      { ...first, eventChannel: "Security" },
    ]);
    expect(plan.skipped).toEqual([{ reason: "ambiguousIdentity", records: 3 }]);
    expect(plan.skippedRecords).toBe(3);
    expect(plan.skipped.map(describeSkippedRecords)[0]).toMatch(/cannot distinguish|ambiguous/i);
    expect(plan.exportableRecords).toBe(3);
    expect(plan.sources).toHaveLength(1);
    expect(plan.sources[0].recordGroups).toEqual([
      { computer: "HOST", channel: "System", records: ["6"].map(subsetRecord) },
      { computer: "HOST-A", channel: "System", records: ["5"].map(subsetRecord) },
      { computer: "HOST", channel: "Security", records: ["5"].map(subsetRecord) },
    ]);
  });

  it("counts only the visible row when a hidden file event shares its XML query key", () => {
    const visible = record({ sourceLabel: "C:\\logs\\Forwarded.evtx", eventRecordId: 7, eventRecordIdText: "100" });
    const hidden = { ...visible, id: 2, sourceLabel: visible.sourceLabel.toUpperCase(), eventRecordId: 8, eventRecordIdText: "00100", eventId: 2 };
    const plan = planEvtxSubsetSources([visible], [hidden, visible, record({ eventRecordId: 6 })]);
    expect(plan).toEqual({
      sources: [], exportableRecords: 0, skippedRecords: 1,
      skipped: [{ reason: "ambiguousIdentity", records: 1 }],
    });
  });

  it("excludes a visible event when a hidden event shares its XML query key through a Windows path separator alias", () => {
    const visible = record({ sourceLabel: "C:\\logs\\Forwarded.evtx", eventRecordId: 7, eventRecordIdText: "100" });
    const hidden = { ...visible, id: 2, sourceLabel: "C:/logs/Forwarded.evtx", eventRecordId: 8, eventId: 2 };
    const plan = planEvtxSubsetSources([visible], [visible, hidden]);
    expect(plan).toEqual({
      sources: [], exportableRecords: 0, skippedRecords: 1,
      skipped: [{ reason: "ambiguousIdentity", records: 1 }],
    });
  });

  it("requests an exact file copy once despite path casing and local row IDs", () => {
    const first = record({ sourceLabel: "C:\\logs\\Forwarded.evtx", eventRecordIdText: "100" });
    const copy = { ...first, id: 2, sourceLabel: first.sourceLabel.toUpperCase() };
    const plan = planEvtxSubsetSources([first, copy], [first, copy]);
    expect(plan.skipped).toEqual([]);
    expect(plan.exportableRecords).toBe(1);
    expect(plan.sources).toEqual([{
      kind: "file", path: first.sourceLabel, recordCount: 1,
      recordGroups: [{ computer: "HOST", channel: "System", records: ["100"].map(subsetRecord) }],
    }]);
  });

  it("returns an empty plan for no records", () => {
    expect(planEvtxSubsetSources([])).toEqual({
      sources: [],
      skipped: [],
      exportableRecords: 0,
      skippedRecords: 0,
    });
  });

  it("accepts an upper-case .EVTX extension", () => {
    const plan = planEvtxSubsetSources([
      record({ sourceLabel: "C:\\logs\\System.EVTX", eventRecordId: 1, eventRecordIdText: "1" }),
    ]);
    expect(plan.sources.map((source) => source.kind)).toEqual(["file"]);
  });
});

const file = (partial: Partial<EvtxSubsetFileResult> = {}): EvtxSubsetFileResult => ({
  kind: "channel",
  sourcePath: "System",
  fileName: "System-subset.evtx",
  outputPath: "C:\\out\\System-subset.evtx",
  requestedRecords: 3,
  status: "exported",
  exportedRecords: 3,
  missing: { count: 0, sample: [] },
  unrequested: { count: 0, sample: [] },
  messagesArchived: true,
  error: null,
  warnings: [],
  ...partial,
});

const unverified = {
  exportedRecords: null,
  missing: null,
  unrequested: null,
} satisfies Partial<EvtxSubsetFileResult>;

describe("fileDiffersFromRequest", () => {
  it("is true only for an exported file verified to be short or to hold extra events", () => {
    expect(fileDiffersFromRequest(file())).toBe(false);
    expect(fileDiffersFromRequest(file({ missing: { count: 1, sample: ["2"] } }))).toBe(true);
    expect(fileDiffersFromRequest(file({ unrequested: { count: 2, sample: ["8", "9"] } }))).toBe(true);
    // Unverified is a state of its own, stated as such, not a difference.
    expect(fileDiffersFromRequest(file(unverified))).toBe(false);
    // A failed file holds nothing to compare.
    expect(fileDiffersFromRequest(file({ status: "failed", ...unverified }))).toBe(false);
  });
});

describe("summarizeEvtxSubsetResult", () => {
  it("counts verified events when every file exported", () => {
    expect(
      summarizeEvtxSubsetResult({
        folder: "C:\\out",
        files: [file(), file({ fileName: "b", outputPath: "b", requestedRecords: 1, exportedRecords: 1 })],
      }),
    ).toBe("Exported 2 EVTX subset files (4 events).");
  });

  it("gives the requested figure, and says it is not verified, when no file could be read back", () => {
    expect(
      summarizeEvtxSubsetResult({
        folder: "C:\\out",
        files: [file({ ...unverified, requestedRecords: 5 })],
      }),
    ).toBe("Exported 1 EVTX subset file (5 requested, count not verified).");
    // Two files, neither verified: one requested figure, never a sum that reads as found.
    expect(
      summarizeEvtxSubsetResult({
        folder: "C:\\out",
        files: [
          file({ ...unverified, requestedRecords: 20 }),
          file({ ...unverified, fileName: "b", outputPath: "b", requestedRecords: 11 }),
        ],
      }),
    ).toBe("Exported 2 EVTX subset files (31 requested, count not verified).");
  });

  it("keeps the verified figure and the requested one apart when only some files were read back", () => {
    const other = (partial: Partial<EvtxSubsetFileResult>) =>
      file({ fileName: "b", outputPath: "b", ...partial });
    expect(
      summarizeEvtxSubsetResult({
        folder: "C:\\out",
        files: [
          file({ requestedRecords: 10, exportedRecords: 10 }),
          other({ ...unverified, requestedRecords: 31 }),
        ],
      }),
    ).toBe("Exported 2 EVTX subset files (10 events; 1 file not verified, 31 requested).");
    expect(
      summarizeEvtxSubsetResult({
        folder: "C:\\out",
        files: [
          file({ requestedRecords: 10, exportedRecords: 10 }),
          other({ ...unverified, requestedRecords: 31 }),
          other({ ...unverified, fileName: "c", outputPath: "c", requestedRecords: 5 }),
        ],
      }),
    ).toBe("Exported 3 EVTX subset files (10 events; 2 files not verified, 36 requested).");
    // A failed file asked for events too, but nothing of it is exported: it is not counted as
    // requested, and it does not make the other files look unverified.
    expect(
      summarizeEvtxSubsetResult({
        folder: "C:\\out",
        files: [
          file({ requestedRecords: 3, exportedRecords: 3 }),
          other({ status: "failed", ...unverified, requestedRecords: 99, error: "denied" }),
          other({ ...unverified, fileName: "c", outputPath: "c", requestedRecords: 5 }),
        ],
      }),
    ).toBe("Exported 2 of 3 EVTX subset files (3 events; 1 file not verified, 5 requested); 1 failed.");
  });

  it("names failures and warns that files may remain when every export failed", () => {
    const failed = file({ status: "failed", ...unverified, error: "denied" });
    expect(summarizeEvtxSubsetResult({ folder: "f", files: [file(), failed] })).toBe(
      "Exported 1 of 2 EVTX subset files (3 events); 1 failed.",
    );
    expect(summarizeEvtxSubsetResult({ folder: "f", files: [failed] })).toBe(
      "1 EVTX subset file failed. Files may remain in the destination folder.",
    );
  });

  it("says how many events were left out, so it never reads as a complete export of the view", () => {
    const result = { folder: "f", files: [file({ requestedRecords: 600, exportedRecords: 600 })] };
    expect(summarizeEvtxSubsetResult(result, 400)).toBe(
      "Exported 1 EVTX subset file (600 events); 400 not included.",
    );
    expect(summarizeEvtxSubsetResult(result, 0)).toBe("Exported 1 EVTX subset file (600 events).");
    expect(summarizeEvtxSubsetResult(result)).toBe("Exported 1 EVTX subset file (600 events).");
    expect(summarizeEvtxSubsetResult(result, 1234)).toContain(`; ${(1234).toLocaleString()} not included.`);
  });

  it("says how many files were found to differ from the request", () => {
    const short = file({ exportedRecords: 2, missing: { count: 1, sample: ["2"] } });
    const extra = file({
      fileName: "b",
      outputPath: "b",
      exportedRecords: 4,
      unrequested: { count: 1, sample: ["9"] },
    });
    expect(summarizeEvtxSubsetResult({ folder: "f", files: [short] })).toBe(
      "Exported 1 EVTX subset file (2 events); 1 file differs from the request.",
    );
    expect(summarizeEvtxSubsetResult({ folder: "f", files: [short, extra, file()] })).toBe(
      "Exported 3 EVTX subset files (9 events); 2 files differ from the request.",
    );
  });

  it("puts failures, left-out events and differences together, in that order", () => {
    const failed = file({ status: "failed", ...unverified });
    const short = file({ exportedRecords: 2, missing: { count: 1, sample: ["2"] } });
    expect(summarizeEvtxSubsetResult({ folder: "f", files: [short, failed] }, 4)).toBe(
      "Exported 1 of 2 EVTX subset files (2 events); 1 failed; 4 not included; 1 file differs from the request.",
    );
    expect(summarizeEvtxSubsetResult({ folder: "f", files: [failed] }, 4)).toBe(
      "1 EVTX subset file failed; 4 not included. Files may remain in the destination folder.",
    );
  });
});
