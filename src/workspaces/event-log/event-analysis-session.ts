import type { LogEntry } from "../../types/log";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import {
  appendEventLogAnalysisChunk,
  closeEventLogAnalysisSession,
  createEventLogAnalysisSession,
  diagnoseEventLogAnalysisSession,
  eventLogAnalysisRecordForTransport,
  finalizeEventLogAnalysisSession,
  queryEventLogAnalysisTimeline,
  type EventLogAnalysisLogEntryInput,
  type EventLogAnalysisRecordInput,
  type EventLogAnalysisSessionStatus,
  type EventLogAnalysisTimelinePage,
} from "../../lib/commands";
import type { DiagnosisSummary, EvtxCoverageGap, EvtxRecord } from "./types";

export const EVENT_LOG_ANALYSIS_CHUNK_RECORD_LIMIT = 1_000;
export const EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT = 8 * 1024 * 1024;
export const EVENT_LOG_ANALYSIS_PAGE_SIZE = 1_000;
export const EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT = 256;
export const EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT = 8 * 1024;

const utf8Encoder = new TextEncoder();
const LARGE_TEXT_STREAMING_PREFLIGHT_CODE_UNITS = 256 * 1024;
const COMPLETE_RECORD_WRAPPER_BYTES =
  utf8Encoder.encode('{"record":').byteLength +
  utf8Encoder.encode(',"originalSerializedBytes":null}').byteLength;
const COMPLETE_ENTRY_WRAPPER_BYTES =
  utf8Encoder.encode('{"entry":').byteLength +
  utf8Encoder.encode(',"originalSerializedBytes":null}').byteLength;

export class EventLogAnalysisCancelled extends Error {
  constructor() {
    super("Event-log analysis was superseded by newer input.");
    this.name = "EventLogAnalysisCancelled";
  }
}

export interface EventLogAnalysisResult {
  status: EventLogAnalysisSessionStatus;
  initialPage: EventLogAnalysisTimelinePage;
  diagnosis: DiagnosisSummary;
}

export interface BuildEventLogAnalysisOptions {
  records: EvtxRecord[];
  entries: LogEntry[];
  coverageGaps: EvtxCoverageGap[];
  cancelled?: () => boolean;
}

function serializedBytes(value: unknown): number {
  const serialized = JSON.stringify(value);
  if (serialized === undefined) {
    throw new Error("Event-log analysis input could not be serialized.");
  }
  return utf8Encoder.encode(serialized).byteLength;
}

function checkedJsonByteTotal(total: number, additional: number): number {
  const next = total + additional;
  if (!Number.isSafeInteger(next)) {
    throw new Error(
      "Event-log analysis input byte length is not a safe integer.",
    );
  }
  return next;
}

/** Exact byte length of a string after JSON quoting, without materializing the quoted string. */
function jsonStringUtf8ByteLength(value: string): number {
  let bytes = 2;
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (
      unit === 0x22 ||
      unit === 0x5c ||
      unit === 0x08 ||
      unit === 0x09 ||
      unit === 0x0a ||
      unit === 0x0c ||
      unit === 0x0d
    ) {
      bytes = checkedJsonByteTotal(bytes, 2);
    } else if (unit <= 0x1f) {
      bytes = checkedJsonByteTotal(bytes, 6);
    } else if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes = checkedJsonByteTotal(bytes, 4);
        index += 1;
      } else {
        // Well-formed JSON.stringify escapes lone UTF-16 surrogates as `\udxxx`.
        bytes = checkedJsonByteTotal(bytes, 6);
      }
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      bytes = checkedJsonByteTotal(bytes, 6);
    } else if (unit <= 0x7f) {
      bytes = checkedJsonByteTotal(bytes, 1);
    } else if (unit <= 0x7ff) {
      bytes = checkedJsonByteTotal(bytes, 2);
    } else {
      bytes = checkedJsonByteTotal(bytes, 3);
    }
  }
  return bytes;
}

function jsonValueUtf8ByteLength(value: unknown): number | undefined {
  if (value === null) return 4;
  switch (typeof value) {
    case "string":
      return jsonStringUtf8ByteLength(value);
    case "number":
      return Number.isFinite(value) ? String(value).length : 4;
    case "boolean":
      return value ? 4 : 5;
    case "undefined":
    case "function":
    case "symbol":
      return undefined;
    case "bigint":
      throw new TypeError("Event-log analysis input cannot contain a BigInt.");
    case "object":
      break;
  }

  if (Array.isArray(value)) {
    let bytes = 2;
    for (let index = 0; index < value.length; index += 1) {
      const itemBytes = jsonValueUtf8ByteLength(value[index]) ?? 4;
      bytes = checkedJsonByteTotal(bytes, (index === 0 ? 0 : 1) + itemBytes);
    }
    return bytes;
  }

  let bytes = 2;
  let propertyCount = 0;
  const record = value as Record<string, unknown>;
  for (const key in record) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) continue;
    const propertyBytes = jsonValueUtf8ByteLength(record[key]);
    if (propertyBytes === undefined) continue;
    bytes = checkedJsonByteTotal(
      bytes,
      (propertyCount === 0 ? 0 : 1) +
        jsonStringUtf8ByteLength(key) +
        1 +
        propertyBytes,
    );
    propertyCount += 1;
  }
  return bytes;
}

function streamingSerializedBytes(value: unknown): number {
  const bytes = jsonValueUtf8ByteLength(value);
  if (bytes === undefined) {
    throw new Error("Event-log analysis input could not be serialized.");
  }
  return bytes;
}

function recordHasLargeText(record: EvtxRecord): boolean {
  let codeUnits =
    record.timestamp.length +
    record.provider.length +
    record.channel.length +
    record.computer.length +
    record.message.length +
    record.rawXml.length +
    record.sourceLabel.length +
    (record.eventRecordIdText?.length ?? 0) +
    (record.activityId?.length ?? 0) +
    (record.relatedActivityId?.length ?? 0) +
    (record.sessionId?.length ?? 0) +
    (record.deviceId?.length ?? 0) +
    (record.userId?.length ?? 0) +
    (record.processStartTime?.length ?? 0) +
    (record.userSid?.length ?? 0) +
    (record.keywords?.length ?? 0);
  if (codeUnits >= LARGE_TEXT_STREAMING_PREFLIGHT_CODE_UNITS) return true;
  for (const field of record.eventData) {
    codeUnits += field.name.length + field.value.length;
    if (codeUnits >= LARGE_TEXT_STREAMING_PREFLIGHT_CODE_UNITS) return true;
  }
  for (const column of record.mapped ?? []) {
    codeUnits += column.property.length + column.text.length;
    if (codeUnits >= LARGE_TEXT_STREAMING_PREFLIGHT_CODE_UNITS) return true;
  }
  return false;
}

function entryHasLargeText(entry: LogEntry): boolean {
  let codeUnits =
    entry.message.length +
    (entry.component?.length ?? 0) +
    (entry.timestampDisplay?.length ?? 0) +
    (entry.threadDisplay?.length ?? 0) +
    (entry.sourceFile?.length ?? 0) +
    entry.filePath.length +
    (entry.ipAddress?.length ?? 0) +
    (entry.hostName?.length ?? 0) +
    (entry.macAddress?.length ?? 0) +
    (entry.resultCode?.length ?? 0) +
    (entry.gleCode?.length ?? 0) +
    (entry.setupPhase?.length ?? 0) +
    (entry.operationName?.length ?? 0) +
    (entry.httpMethod?.length ?? 0) +
    (entry.uriStem?.length ?? 0) +
    (entry.uriQuery?.length ?? 0) +
    (entry.clientIp?.length ?? 0) +
    (entry.serverIp?.length ?? 0) +
    (entry.userAgent?.length ?? 0) +
    (entry.username?.length ?? 0) +
    (entry.queryName?.length ?? 0) +
    (entry.queryType?.length ?? 0) +
    (entry.responseCode?.length ?? 0) +
    (entry.dnsDirection?.length ?? 0) +
    (entry.dnsProtocol?.length ?? 0) +
    (entry.sourceIp?.length ?? 0) +
    (entry.dnsFlags?.length ?? 0) +
    (entry.zoneName?.length ?? 0) +
    (entry.sectionName?.length ?? 0) +
    (entry.sectionColor?.length ?? 0) +
    (entry.iteration?.length ?? 0);
  if (codeUnits >= LARGE_TEXT_STREAMING_PREFLIGHT_CODE_UNITS) return true;
  for (const span of entry.errorCodeSpans ?? []) {
    codeUnits +=
      span.codeHex.length +
      span.codeDecimal.length +
      span.description.length +
      span.category.length;
    if (codeUnits >= LARGE_TEXT_STREAMING_PREFLIGHT_CODE_UNITS) return true;
  }
  for (const tag of entry.tags ?? []) {
    codeUnits += tag.length;
    if (codeUnits >= LARGE_TEXT_STREAMING_PREFLIGHT_CODE_UNITS) return true;
  }
  return false;
}

function recordSerializedBytes(record: EvtxRecord): number {
  return recordHasLargeText(record)
    ? streamingSerializedBytes(record)
    : serializedBytes(record);
}

function entrySerializedBytes(entry: LogEntry): number {
  return entryHasLargeText(entry)
    ? streamingSerializedBytes(entry)
    : serializedBytes(entry);
}

function boundedOptionalAnalysisText(
  value: string | null | undefined,
  foldAscii = false,
): string | null | undefined {
  return value === null || value === undefined
    ? value
    : boundUtf8WithDigest(value, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT, foldAscii);
}

function boundedNullableAnalysisText(value: string | null): string | null {
  return value === null
    ? null
    : boundUtf8WithDigest(value, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
}

function normalizedEnrollmentId(value: string): string | undefined {
  const match = /^\p{White_Space}*(\{?)([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})(\}?)\p{White_Space}*$/u.exec(value);
  if (!match || match[1].length !== match[3].length) return undefined;
  const guid = match[2].toLowerCase();
  return guid === "00000000-0000-0000-0000-000000000000" ? undefined : guid;
}

// A projected peer can challenge uniqueness only when the original XML confirms the field.
function projectedEnrollmentHint(record: EvtxRecord): string | undefined {
  if (record.originKind === "log" || record.computerMissing || !record.rawXml) return undefined;
  let candidate: string | undefined;
  for (const { name, value } of record.eventData) {
    if (!/^EnrollmentId$/i.test(name)) continue;
    const id = normalizedEnrollmentId(value);
    if (!id || (candidate !== undefined && candidate !== id)) return undefined;
    candidate = id;
  }
  if (!candidate || !record.rawXml.includes("EventData")) return undefined;
  // XML attribute values may spell the field name with numeric character references.
  if (!/EnrollmentId/i.test(record.rawXml) && !record.rawXml.includes("&#")) return undefined;

  const xml = new DOMParser().parseFromString(record.rawXml, "application/xml");
  if (xml.doctype !== null) return undefined;
  const root = xml.documentElement;
  if (root.localName !== "Event") return undefined;
  let confirmed = false;
  for (const section of root.children) {
    // A parser failure can appear directly under Event. UserData belongs to the provider.
    if (section.localName === "parsererror") return undefined;
    if (section.localName !== "EventData") continue;
    for (const field of section.children) {
      if (field.localName !== "Data") continue;
      const name = Array.from(field.attributes).find((attr) => attr.localName === "Name");
      if (!name || !/^EnrollmentId$/i.test(name.value)) continue;
      if (field.childElementCount || normalizedEnrollmentId(field.textContent ?? "") !== candidate) {
        return undefined;
      }
      confirmed = true;
    }
  }
  return confirmed ? candidate : undefined;
}

function projectRecordForAnalysis(record: EvtxRecord): EvtxRecord {
  return {
    id: record.id,
    eventRecordId: record.eventRecordId,
    eventRecordIdText: boundedOptionalAnalysisText(record.eventRecordIdText),
    timestamp: boundUtf8WithDigest(
      record.timestamp,
      EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
    ),
    timestampEpoch: record.timestampEpoch,
    provider: boundUtf8WithDigest(
      record.provider,
      EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
      true,
    ),
    channel: boundUtf8WithDigest(
      record.channel,
      EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
      true,
    ),
    eventId: record.eventId,
    ...(record.providerMissing ? { providerMissing: true } : {}),
    ...(record.eventIdMissing ? { eventIdMissing: true } : {}),
    ...(record.computerMissing ? { computerMissing: true } : {}),
    level: record.level,
    computer: boundUtf8WithDigest(
      record.computer,
      EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
      true,
    ),
    message: boundUtf8WithDigest(
      record.message,
      EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT,
    ),
    eventData: [],
    rawXml: "",
    sourceLabel: boundUtf8WithDigest(
      record.sourceLabel,
      EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
    ),
    originKind: record.originKind,
    task: record.task,
    opcode: record.opcode,
    processId: record.processId,
    activityId: boundedOptionalAnalysisText(record.activityId, true),
    relatedActivityId: boundedOptionalAnalysisText(record.relatedActivityId, true),
    sessionId: boundedOptionalAnalysisText(record.sessionId, true),
    deviceId: boundedOptionalAnalysisText(record.deviceId, true),
    userId: boundedOptionalAnalysisText(record.userId, true),
    processStartTime: boundedOptionalAnalysisText(record.processStartTime),
    threadId: record.threadId,
    userSid: boundedOptionalAnalysisText(record.userSid, true),
    keywords: boundedOptionalAnalysisText(record.keywords),
  };
}

function projectEntryForAnalysis(entry: LogEntry): LogEntry {
  return {
    id: entry.id,
    lineNumber: entry.lineNumber,
    message: boundUtf8WithDigest(
      entry.message,
      EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT,
    ),
    component: boundedNullableAnalysisText(entry.component),
    timestamp: entry.timestamp,
    timestampDisplay: boundedNullableAnalysisText(entry.timestampDisplay),
    severity: entry.severity,
    thread: entry.thread,
    threadDisplay: boundedNullableAnalysisText(entry.threadDisplay),
    sourceFile: boundedNullableAnalysisText(entry.sourceFile),
    format: entry.format,
    filePath: boundUtf8WithDigest(
      entry.filePath,
      EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
    ),
    timezoneOffset: entry.timezoneOffset,
  };
}

function omitClippedMessage(original: string, projected: { message: string }): boolean {
  if (projected.message === original) return false;
  // A clipped account can lose its domain before native redaction sees it.
  const start = projected.message.lastIndexOf("…[truncated:");
  if (start === -1) throw new Error("Missing analysis message digest.");
  const marker = projected.message.slice(start);
  projected.message = `Message omitted by the analysis transport limit ${marker}`;
  return true;
}

// Native fallback summaries repeat up to five fields. Compare against the source
// values so a literal ellipsis or separator cannot consume the following field.
function projectFallbackFields(record: EvtxRecord, projected: EvtxRecord): boolean {
  if (record.originKind === "log" || !record.message.includes("...")) return false;
  const omitFallback = (clippedValue: string) => {
    // A shortened marker can leave less than one digest's worth of display text.
    const original = record.message.length > 31 ? record.message : clippedValue;
    projected.message = boundUtf8WithDigest(original, 31);
    return omitClippedMessage(original, projected);
  };
  let rest = record.message;
  let clipped: string | undefined;
  const fields: EvtxRecord["eventData"] = [];
  for (const field of record.eventData.slice(0, 5)) {
    const { name, value } = field;
    if (name.length > rest.length || !rest.startsWith(`${name}: `)) return false;
    rest = rest.slice(name.length + 2);
    const scalars = Array.from(value.slice(0, 162));
    let preview = value;
    if (scalars.length > 80) {
      const head = scalars.slice(0, 77).join("");
      preview = `${head}...`;
      if (!rest.startsWith(preview)) {
        // Rust can move the cut backwards to keep a complete redaction token.
        // Withhold that ambiguous summary instead of guessing its field boundaries.
        const dots = rest.indexOf("...");
        if (head.lastIndexOf("[") > head.lastIndexOf("]") &&
            dots >= 0 && value.startsWith(rest.slice(0, dots))) {
          return omitFallback(value);
        }
        return false;
      }
      clipped = value;
    } else if (!rest.startsWith(value)) {
      return false;
    }
    rest = rest.slice(preview.length);
    // Any omitted field, including Message, could contradict a retained status.
    if (value.length > EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT ||
        utf8Encoder.encode(value).byteLength > EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT) {
      return omitFallback(value);
    }
    fields.push(field);
    if (!rest) break;
    if (!rest.startsWith("; ")) return false;
    rest = rest.slice(2);
  }
  if (!clipped || rest) return false;
  if (fields.length !== record.eventData.length) return omitFallback(clipped);
  projected.eventData = fields;
  return false;
}

function measureCompleteRecord(record: EvtxRecord) {
  const originalSerializedBytes = recordSerializedBytes(record);
  const transportRecord = eventLogAnalysisRecordForTransport(record);
  const transportRecordBytes =
    transportRecord === record
      ? originalSerializedBytes
      : originalSerializedBytes -
        serializedBytes(record.eventRecordId) +
        serializedBytes(transportRecord.eventRecordId);
  const inputBytes = transportRecordBytes + COMPLETE_RECORD_WRAPPER_BYTES;
  return { originalSerializedBytes, transportRecord, inputBytes,
    fits: inputBytes + 2 <= EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT };
}

function analysisRecordInput(record: EvtxRecord): {
  input: EventLogAnalysisRecordInput;
  serializedBytes: number;
} {
  const { originalSerializedBytes, transportRecord, inputBytes, fits } = measureCompleteRecord(record);
  if (fits) {
    return { input: { record: transportRecord, originalSerializedBytes: null }, serializedBytes: inputBytes };
  }

  const projected = projectRecordForAnalysis(record);
  const messageOmitted = omitClippedMessage(record.message, projected) ||
    projectFallbackFields(record, projected);
  const projectedEnrollmentId = projectedEnrollmentHint(record);
  const input: EventLogAnalysisRecordInput = {
    record: eventLogAnalysisRecordForTransport(projected),
    originalSerializedBytes,
    ...(messageOmitted ? { messageOmitted: true } : {}),
    ...(projectedEnrollmentId ? { projectedEnrollmentId } : {}),
  };
  const projectedBytes = serializedBytes(input);
  if (projectedBytes + 2 > EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT) {
    throw new Error(
      "Projected event record exceeds the 8 MiB analysis transport limit.",
    );
  }
  return { input, serializedBytes: projectedBytes };
}

/** Use the same row envelope and transport ID as the actual session append. */
export function isAnalysisRecordProjected(record: EvtxRecord): boolean {
  // JSON needs at least one UTF-8 byte per code unit, plus the record envelope.
  if (record.message.length + record.rawXml.length >= EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT) return true;
  return !measureCompleteRecord(record).fits;
}

function measureCompleteEntry(displayEntry: LogEntry) {
  let entry = displayEntry;
  if (displayEntry.sourceRecordId !== undefined || displayEntry.retiredSource !== undefined) {
    const { sourceRecordId, mergeTimestamp: _mergeTimestamp, retiredSource, ...sourceEntry } = displayEntry;
    entry = {
      ...sourceEntry,
      id: sourceRecordId ?? sourceEntry.id,
      filePath: retiredSource?.path ?? sourceEntry.filePath,
    };
  }

  const originalSerializedBytes = entrySerializedBytes(entry);
  const inputBytes = originalSerializedBytes + COMPLETE_ENTRY_WRAPPER_BYTES;
  return { entry, originalSerializedBytes, inputBytes,
    fits: inputBytes + 2 <= EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT };
}

export function isAnalysisEntryProjected(entry: LogEntry): boolean {
  return entry.message.length >= EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT || !measureCompleteEntry(entry).fits;
}

function analysisEntryInput(displayEntry: LogEntry): {
  input: EventLogAnalysisLogEntryInput;
  serializedBytes: number;
} {
  const { entry, originalSerializedBytes, inputBytes, fits } = measureCompleteEntry(displayEntry);
  if (fits) {
    return { input: { entry, originalSerializedBytes: null }, serializedBytes: inputBytes };
  }

  const projected = projectEntryForAnalysis(entry);
  const messageOmitted = omitClippedMessage(entry.message, projected);
  const input: EventLogAnalysisLogEntryInput = {
    entry: projected,
    originalSerializedBytes,
    ...(messageOmitted ? { messageOmitted: true } : {}),
  };
  const projectedBytes = serializedBytes(input);
  if (projectedBytes + 2 > EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT) {
    throw new Error(
      "Projected text-log entry exceeds the 8 MiB analysis transport limit.",
    );
  }
  return { input, serializedBytes: projectedBytes };
}

async function appendRecordChunks(
  sessionId: string,
  records: EvtxRecord[],
  cancelled: () => boolean,
): Promise<void> {
  let chunk: EventLogAnalysisRecordInput[] = [];
  let chunkBytes = 2;

  const flush = async () => {
    if (chunk.length === 0) return;
    if (cancelled()) throw new EventLogAnalysisCancelled();
    const pending = chunk;
    chunk = [];
    chunkBytes = 2;
    await appendEventLogAnalysisChunk(sessionId, pending);
  };

  for (const record of records) {
    const { input, serializedBytes: recordBytes } = analysisRecordInput(record);
    const separatorBytes = chunk.length === 0 ? 0 : 1;
    if (
      chunk.length >= EVENT_LOG_ANALYSIS_CHUNK_RECORD_LIMIT ||
      chunkBytes + separatorBytes + recordBytes >
        EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT
    ) {
      await flush();
    }
    chunk.push(input);
    chunkBytes += (chunk.length === 1 ? 0 : 1) + recordBytes;
  }
  await flush();
}

async function appendEntryChunks(
  sessionId: string,
  entries: LogEntry[],
  cancelled: () => boolean,
): Promise<void> {
  let chunk: EventLogAnalysisLogEntryInput[] = [];
  let chunkBytes = 2;

  const flush = async () => {
    if (chunk.length === 0) return;
    if (cancelled()) throw new EventLogAnalysisCancelled();
    const pending = chunk;
    chunk = [];
    chunkBytes = 2;
    await appendEventLogAnalysisChunk(sessionId, [], pending);
  };

  for (const entry of entries) {
    const { input, serializedBytes: entryBytes } = analysisEntryInput(entry);
    const separatorBytes = chunk.length === 0 ? 0 : 1;
    if (
      chunk.length >= EVENT_LOG_ANALYSIS_CHUNK_RECORD_LIMIT ||
      chunkBytes + separatorBytes + entryBytes >
        EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT
    ) {
      await flush();
    }
    chunk.push(input);
    chunkBytes += (chunk.length === 1 ? 0 : 1) + entryBytes;
  }
  await flush();
}

/**
 * Builds one backend-owned analysis session without ever placing the complete record set in a
 * Tauri command payload. The returned first page is enough to paint the timeline immediately;
 * later pages are fetched on demand by the virtualized view.
 */
export async function buildEventLogAnalysisSession({
  records,
  entries,
  coverageGaps,
  cancelled = () => false,
}: BuildEventLogAnalysisOptions): Promise<EventLogAnalysisResult> {
  const created = await createEventLogAnalysisSession();
  const sessionId = created.sessionId;
  try {
    if (cancelled()) throw new EventLogAnalysisCancelled();
    await appendRecordChunks(sessionId, records, cancelled);
    await appendEntryChunks(sessionId, entries, cancelled);
    if (cancelled()) throw new EventLogAnalysisCancelled();
    const status = await finalizeEventLogAnalysisSession(sessionId);
    if (cancelled()) throw new EventLogAnalysisCancelled();
    const [initialPage, diagnosis] = await Promise.all([
      queryEventLogAnalysisTimeline(sessionId, 0, EVENT_LOG_ANALYSIS_PAGE_SIZE),
      diagnoseEventLogAnalysisSession(sessionId, coverageGaps),
    ]);
    if (cancelled()) throw new EventLogAnalysisCancelled();
    return { status, initialPage, diagnosis };
  } catch (error) {
    await closeEventLogAnalysisSession(sessionId).catch(() => undefined);
    throw error;
  }
}
