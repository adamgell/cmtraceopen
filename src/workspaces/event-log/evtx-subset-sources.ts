/**
 * Which of the events on screen an EVTX subset can be cut from (spec 8.17).
 *
 * `EvtExportLog` copies events out of a live channel or out of an `.evtx` file, so only those
 * records can go into a subset. Everything else the list can hold (lines from a text log, events
 * read from inside an archive, events from a remote machine) is counted and named rather than
 * dropped: an export that quietly holds fewer events than the list shows would read as a complete
 * one, and the operator would have no way to know what is missing.
 *
 * Pure, so the grouping is testable without the dialog.
 */
import type {
  EvtxSubsetFileResult,
  EvtxSubsetRecord,
  EvtxSubsetResult,
  EvtxSubsetSourceRequest,
} from "../../lib/commands";
import type { EvtxRecord } from "./types";
import { sameEventContent } from "./evtx-record-identity";

/** `source_label` the live path stamps on every record read from a local channel. */
const LIVE_SOURCE_LABEL = "Live";
const REMOTE_SOURCE_PREFIX = "Remote:";
/** Joins an archive path to the member inside it, as in `bundle.zip::logs/System.evtx`. */
const ARCHIVE_MEMBER_SEPARATOR = "::";

export type EvtxSubsetSkipReason =
  | "remote"
  | "archive"
  | "textLog"
  | "notEvtx"
  | "noRecordId"
  | "idTooLarge"
  | "noComputer"
  | "noSourceChannel"
  | "noEventDescriptor"
  | "ambiguousIdentity";

const plural = (count: number, one: string, many = `${one}s`) => (count === 1 ? one : many);

/** One line saying how many records were left out and why, for the dialog's "Not included" list. */
export function describeSkippedRecords({ reason, records }: EvtxSubsetSkipped): string {
  const n = records.toLocaleString();
  switch (reason) {
    case "remote":
      return `${n} ${plural(records, "event")} from a remote machine (remote export is not supported)`;
    case "archive":
      return `${n} ${plural(records, "event")} read from inside an archive (an archive member has no .evtx file of its own)`;
    case "textLog":
      return `${n} text log ${plural(records, "line")} (not Windows events)`;
    case "notEvtx":
      return `${n} ${plural(records, "event")} not read from an .evtx file`;
    case "noRecordId":
      return `${n} ${plural(records, "event")} without an EventRecordID (they cannot be selected by ID)`;
    case "noComputer":
      return `${n} ${plural(records, "event")} without a source computer`;
    case "noSourceChannel":
      return `${n} ${plural(records, "event")} without a source channel`;
    case "noEventDescriptor":
      return `${n} ${plural(records, "event")} missing a provider, event ID or timestamp`;
    case "ambiguousIdentity":
      return `${n} ${plural(records, "event")} with an ambiguous identity (Windows cannot distinguish different events with the same computer, channel and EventRecordID in this source)`;
    case "idTooLarge":
      return `${n} ${plural(records, "event")} with an EventRecordID above ${MAX_EXACT_RECORD_ID} (too large for the query to match exactly)`;
  }
}

/** The order skipped groups are listed in. */
const SKIP_REASON_ORDER: readonly EvtxSubsetSkipReason[] = [
  "remote",
  "archive",
  "textLog",
  "notEvtx",
  "noRecordId",
  "idTooLarge",
  "noComputer",
  "noSourceChannel",
  "noEventDescriptor",
  "ambiguousIdentity",
];

export interface EvtxSubsetSourcePlan extends EvtxSubsetSourceRequest {
  /** Distinct events (machine, source channel and EventRecordID) requested from this source. */
  recordCount: number;
}

export interface EvtxSubsetSkipped {
  reason: EvtxSubsetSkipReason;
  records: number;
}

export interface EvtxSubsetPlan {
  sources: EvtxSubsetSourcePlan[];
  skipped: EvtxSubsetSkipped[];
  /** Records the plan will request, summed over sources. */
  exportableRecords: number;
  skippedRecords: number;
}

/**
 * EvtExportLog matches System/EventRecordID. A file's numeric header ID can differ
 * from that XML value. Live events have no file header.
 */
export function eventRecordIdText(record: EvtxRecord): string | null {
  const live = record.sourceLabel === LIVE_SOURCE_LABEL;
  const rawText = record.eventRecordIdText?.trim() ?? "";
  if (/^\d+$/.test(rawText) && !/^0+$/.test(rawText)) {
    const id = rawText.replace(/^0+(?=\d)/, "");
    if (live && !Number.isSafeInteger(record.eventRecordId) && !exceedsExactRange(id)) return null;
    return id;
  }
  if (live && !rawText && Number.isSafeInteger(record.eventRecordId) && record.eventRecordId > 0) {
    return String(record.eventRecordId);
  }
  return null;
}

/**
 * The largest EventRecordID the Event Log query language can match exactly: XPath numbers are
 * IEEE doubles. The backend refuses a source that asks for a larger one, so such an event is set
 * aside here and listed, instead of failing every other event of its source.
 */
const MAX_EXACT_RECORD_ID = "9007199254740991";

function exceedsExactRange(id: string): boolean {
  return BigInt(id) > BigInt(MAX_EXACT_RECORD_ID);
}

/**
 * The machine an event was logged on, or null when it names none. The machine is part of an
 * event's identity: a log that collects events can hold the same EventRecordID from two machines.
 */
function computerOf(record: EvtxRecord): string | null {
  return record.computerMissing || !record.computer.trim() ? null : record.computer;
}

/**
 * The log an event was written to, by its own `System/Channel`, or null when it names none. This is
 * not `record.channel`: a live read stamps the log that was queried there, which for a collector
 * such as ForwardedEvents is the collector, not where the event came from. The source log is the
 * third part of an event's identity, because one machine can forward two logs whose
 * EventRecordIDs coincide.
 */
function sourceChannelOf(record: EvtxRecord): string | null {
  const name = record.eventChannel;
  return name == null || name.trim() === "" ? null : name;
}

/**
 * What identifies an event beside its EventRecordID. The backend's `EventOrigin` is the same
 * definition: it names these two parts in the query and compares them when it reads the file back.
 */
function originKey(computer: string, channel: string): string {
  return JSON.stringify([computer, channel]);
}

type Classification =
  | {
      kind: "export";
      source: EvtxSubsetSourceRequest["kind"];
      path: string;
      computer: string;
      channel: string;
      id: string;
    }
  | { kind: "skip"; reason: EvtxSubsetSkipReason };

function classify(record: EvtxRecord): Classification {
  if (record.originKind === "log") return { kind: "skip", reason: "textLog" };
  const label = record.sourceLabel;
  if (label.startsWith(REMOTE_SOURCE_PREFIX)) return { kind: "skip", reason: "remote" };
  const live = label === LIVE_SOURCE_LABEL;
  if (label.includes(ARCHIVE_MEMBER_SEPARATOR)) return { kind: "skip", reason: "archive" };
  if (live ? !record.channel.trim() : !label.toLowerCase().endsWith(".evtx")) {
    return { kind: "skip", reason: "notEvtx" };
  }
  const id = eventRecordIdText(record);
  if (id === null) return { kind: "skip", reason: "noRecordId" };
  if (exceedsExactRange(id)) return { kind: "skip", reason: "idTooLarge" };
  const computer = computerOf(record);
  if (computer === null) return { kind: "skip", reason: "noComputer" };
  const channel = sourceChannelOf(record);
  if (channel === null) return { kind: "skip", reason: "noSourceChannel" };
  return {
    kind: "export",
    source: live ? "channel" : "file",
    path: live ? record.channel : label,
    computer,
    channel,
    id,
  };
}

export function planEvtxSubsetSources(
  records: readonly EvtxRecord[],
  loaded: readonly EvtxRecord[] = records,
): EvtxSubsetPlan {
  type Candidate = { first: EvtxRecord; count: number; ambiguous: boolean };
  type Origin = { computer: string; channel: string; ids: Map<string, Candidate> };
  const groups = new Map<string, {
    kind: EvtxSubsetSourceRequest["kind"];
    path: string;
    byOrigin: Map<string, Origin>;
  }>();
  const skippedByReason = new Map<EvtxSubsetSkipReason, number>();
  function skip(reason: EvtxSubsetSkipReason, count: number) {
    skippedByReason.set(reason, (skippedByReason.get(reason) ?? 0) + count);
  }

  function observe(record: EvtxRecord, visible: boolean) {
    const outcome = classify(record);
    if (outcome.kind === "skip") {
      if (visible) skip(outcome.reason, 1);
      return;
    }
    const sourcePath = outcome.source === "file" ? outcome.path.replaceAll("\\", "/") : outcome.path;
    const key = `${outcome.source}\u0000${sourcePath.toLowerCase()}`;
    let group = groups.get(key);
    if (!group) {
      if (!visible) return;
      group = { kind: outcome.source, path: outcome.path, byOrigin: new Map() };
      groups.set(key, group);
    }
    const origin = originKey(outcome.computer, outcome.channel);
    let events = group.byOrigin.get(origin);
    if (!events) {
      if (!visible) return;
      events = { computer: outcome.computer, channel: outcome.channel, ids: new Map() };
      group.byOrigin.set(origin, events);
    }
    const candidate = events.ids.get(outcome.id);
    if (!candidate) {
      if (visible) events.ids.set(outcome.id, { first: record, count: 1, ambiguous: false });
      return;
    }
    if (visible) candidate.count++;
    const first = candidate.first;
    if (candidate.ambiguous || first === record) return;
    // Only the physical source is case-insensitive. Origin fields matched exactly above.
    const comparable = outcome.source === "file" && record.sourceLabel !== first.sourceLabel
      ? { ...record, sourceLabel: first.sourceLabel }
      : outcome.source === "channel" && record.channel !== first.channel
        ? { ...record, channel: first.channel }
        : record;
    candidate.ambiguous = !sameEventContent(first, comparable);
  }

  for (const record of records) observe(record, true);
  // The sorted visible rows are a subset of this same loaded snapshot.
  if (groups.size && loaded.length > records.length) {
    const visible = new Set(records);
    for (const record of loaded) {
      if (!visible.has(record)) observe(record, false);
    }
  }

  const sources: EvtxSubsetSourcePlan[] = [...groups.values()]
    .map(({ kind, path, byOrigin }) => {
      const recordGroups = [...byOrigin.values()].map(({ computer, channel, ids }) => {
        const records: EvtxSubsetRecord[] = [];
        for (const [recordId, candidate] of ids) {
          if (candidate.ambiguous) {
            skip("ambiguousIdentity", candidate.count);
            continue;
          }
          const { provider, eventId, timestamp, eventDescriptorMissing } = candidate.first;
          if (eventDescriptorMissing || !provider.trim() || !timestamp.trim()) {
            skip("noEventDescriptor", candidate.count);
            continue;
          }
          records.push({ recordId, provider, eventId, timestamp });
        }
        return { computer, channel, records };
      }).filter(({ records }) => records.length > 0);
      return {
        kind,
        path,
        recordGroups,
        recordCount: recordGroups.reduce((sum, group) => sum + group.records.length, 0),
      };
    })
    .filter(({ recordCount }) => recordCount > 0)
    .sort(
      (a, b) =>
        a.kind.localeCompare(b.kind) ||
        a.path.localeCompare(b.path, undefined, { sensitivity: "base" }),
    );
  const skipped = SKIP_REASON_ORDER
    .filter((reason) => skippedByReason.has(reason))
    .map((reason) => ({ reason, records: skippedByReason.get(reason) ?? 0 }));

  return {
    sources,
    skipped,
    exportableRecords: sources.reduce((sum, source) => sum + source.recordCount, 0),
    skippedRecords: skipped.reduce((sum, entry) => sum + entry.records, 0),
  };
}

/**
 * Whether a written file was checked against the request and found to differ from it: an event
 * that was asked for is missing, or one that was not asked for is there. A file that could not be
 * read back is unverified, which is a different state and is stated as such.
 */
export function fileDiffersFromRequest(file: EvtxSubsetFileResult): boolean {
  return (
    file.status === "exported" &&
    ((file.missing?.count ?? 0) > 0 || (file.unrequested?.count ?? 0) > 0)
  );
}

/**
 * The one-line outcome, for the done heading, the polite announcement and the view bar's status
 * line (the last stays on screen after the dialog is gone). It must not read as a complete export
 * of the view when it is not, so it says how many events were left out of the plan, and how many
 * files were found to differ from the request. A file that could not be read back has no count of
 * events found, so its requested figure is given as "requested" and never added to the found one.
 */
export function summarizeEvtxSubsetResult(result: EvtxSubsetResult, notIncluded = 0): string {
  const total = result.files.length;
  const exported = result.files.filter((file) => file.status === "exported");
  const failed = total - exported.length;
  const differing = result.files.filter(fileDiffersFromRequest).length;
  const notes: string[] = [];
  if (exported.length > 0 && failed > 0) notes.push(`${failed} failed`);
  if (notIncluded > 0) notes.push(`${notIncluded.toLocaleString()} not included`);
  if (differing > 0) {
    notes.push(`${differing} ${plural(differing, "file differs", "files differ")} from the request`);
  }
  const suffix = notes.map((note) => `; ${note}`).join("");

  if (exported.length === 0) {
    return `${total} EVTX subset ${plural(total, "file")} failed${suffix}. Files may remain in the destination folder.`;
  }
  // What was found in the files that were read back is a count. What a file that could not be read
  // back was asked for is only a request, so the two are never added into one figure.
  const verifiedFiles = exported.filter((file) => file.exportedRecords !== null);
  const unverifiedFiles = exported.filter((file) => file.exportedRecords === null);
  const found = verifiedFiles.reduce((sum, file) => sum + (file.exportedRecords ?? 0), 0);
  const requested = unverifiedFiles
    .reduce((sum, file) => sum + file.requestedRecords, 0)
    .toLocaleString();
  const foundText = `${found.toLocaleString()} ${plural(found, "event")}`;
  const eventText =
    unverifiedFiles.length === 0
      ? foundText
      : verifiedFiles.length === 0
        ? `${requested} requested, count not verified`
        : `${foundText}; ${unverifiedFiles.length} ${plural(unverifiedFiles.length, "file")} not verified, ${requested} requested`;
  const files =
    failed === 0
      ? `${exported.length} EVTX subset ${plural(exported.length, "file")}`
      : `${exported.length} of ${total} EVTX subset files`;
  return `Exported ${files} (${eventText})${suffix}.`;
}
