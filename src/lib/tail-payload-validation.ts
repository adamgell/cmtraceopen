import { isFirewallRecord, isFirewallControl, isFirewallCoverage, isFirewallDecoding } from "./firewall";
import type {
  ErrorCodeOutcome,
  ErrorCodeSpan,
  LogEntry,
  LogFormat,
  ParserImplementation,
  ParserKind,
  ParserSelectionInfo,
  RetiredTailFinalBatch,
  Severity,
  TailEntryAmendment,
  TailPayload,
} from "../types/log";

const SEVERITIES = new Set<Severity>(["Success", "Info", "Warning", "Error"]);
const LOG_FORMATS = new Set<LogFormat>([
  "Ccm",
  "Simple",
  "Plain",
  "Timestamped",
  "DnsDebug",
  "DnsAudit",
  "CmtLog",
]);
const PARSER_KINDS = new Set<ParserKind>([
  "ccm",
  "simple",
  "timestamped",
  "plain",
  "iisW3c",
  "windowsFirewall",
  "panther",
  "cbs",
  "dism",
  "reportingEvents",
  "msi",
  "psadtLegacy",
  "intuneMacOs",
  "intuneDeviceInventory",
  "dhcp",
  "burn",
  "patchMyPcDetection",
  "registry",
  "secureBootLog",
  "dnsDebug",
  "dnsAudit",
  "cmtLog",
  "companyPortal",
]);
const PARSER_IMPLEMENTATIONS = new Set<ParserImplementation>([
  "ccm",
  "simple",
  "genericTimestamped",
  "iisW3c",
  "windowsFirewall",
  "reportingEvents",
  "plainText",
  "msi",
  "psadtLegacy",
  "intuneMacOs",
  "intuneDeviceInventory",
  "dhcp",
  "burn",
  "patchMyPcDetection",
  "registry",
  "secureBootLog",
  "dnsDebug",
  "dnsAudit",
  "cmtLog",
  "companyPortal",
]);
const PARSER_PROVENANCES = new Set(["dedicated", "heuristic", "fallback"]);
const PARSE_QUALITIES = new Set([
  "structured",
  "semiStructured",
  "textFallback",
]);
const RECORD_FRAMINGS = new Set(["physicalLine", "logicalRecord"]);
const DATE_ORDERS = new Set(["monthFirst", "dayFirst"]);
const PARSER_SPECIALIZATIONS = new Set([
  "ime",
  "intuneDeviceInventoryHarvester",
  "intuneDeviceInventoryAdaptor",
  "intuneDeviceInventoryRotationFailure",
]);
const ENTRY_KINDS = new Set(["Log", "Section", "Iteration", "Header"]);
const ERROR_CODE_OUTCOMES = new Set<ErrorCodeOutcome>([
  "failure",
  "success",
  "successRequiresAction",
]);
const OPTIONAL_NULLABLE_STRING_FIELDS = [
  "ipAddress",
  "hostName",
  "macAddress",
  "resultCode",
  "gleCode",
  "setupPhase",
  "operationName",
  "httpMethod",
  "uriStem",
  "uriQuery",
  "clientIp",
  "serverIp",
  "userAgent",
  "username",
  "queryName",
  "queryType",
  "responseCode",
  "dnsDirection",
  "dnsProtocol",
  "sourceIp",
  "dnsFlags",
  "zoneName",
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isSafeInteger(
  value: unknown,
  minimum: number,
  maximum = Number.MAX_SAFE_INTEGER,
): value is number {
  return (
    Number.isSafeInteger(value) &&
    (value as number) >= minimum &&
    (value as number) <= maximum
  );
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isOptionalNullableString(value: unknown): boolean {
  return value === undefined || isNullableString(value);
}

function isOptionalString(value: unknown): boolean {
  return value === undefined || typeof value === "string";
}

function isOptionalInteger(value: unknown, maximum: number): boolean {
  return (
    value === undefined ||
    value === null ||
    isSafeInteger(value, 0, maximum)
  );
}

function isErrorCodeSpan(
  value: unknown,
  minimumStart = 0,
  maximumEnd = Number.MAX_SAFE_INTEGER,
): value is ErrorCodeSpan {
  return (
    isRecord(value) &&
    isSafeInteger(value.start, minimumStart, maximumEnd) &&
    isSafeInteger(value.end, minimumStart + 1, maximumEnd) &&
    value.end > value.start &&
    typeof value.codeHex === "string" &&
    typeof value.codeDecimal === "string" &&
    typeof value.description === "string" &&
    typeof value.category === "string" &&
    // The outcome decides whether a span is counted as a finding, so a payload
    // that omits it or invents a value must not reach the table as a success.
    ERROR_CODE_OUTCOMES.has(value.outcome as ErrorCodeOutcome)
  );
}

function physicalEndLine(entry: LogEntry): number | null {
  const endLine = entry.lineNumber + entry.message.split("\n").length - 1;
  return isSafeInteger(endLine, entry.lineNumber, 4_294_967_295)
    ? endLine
    : null;
}

function isLogEntry(value: unknown): value is LogEntry {
  if (!isRecord(value) || typeof value.message !== "string") {
    return false;
  }
  const message = value.message;

  if (
    (value.firewall === undefined || value.firewall === null || isFirewallRecord(value.firewall)) &&
    value.retiredSource === undefined &&
    isSafeInteger(value.id, 0) &&
    (value.sourceRecordId === undefined || isSafeInteger(value.sourceRecordId, 0)) &&
    isSafeInteger(value.lineNumber, 1, 4_294_967_295) &&
    isNullableString(value.component) &&
    (value.timestamp === null ||
      (typeof value.timestamp === "number" && Number.isFinite(value.timestamp))) &&
    isNullableString(value.timestampDisplay) &&
    typeof value.severity === "string" &&
    SEVERITIES.has(value.severity as Severity) &&
    (value.thread === null || isSafeInteger(value.thread, 0, 4_294_967_295)) &&
    isNullableString(value.threadDisplay) &&
    isNullableString(value.sourceFile) &&
    typeof value.format === "string" &&
    LOG_FORMATS.has(value.format as LogFormat) &&
    typeof value.filePath === "string" &&
    value.filePath.length > 0 &&
    (value.timezoneOffset === null ||
      isSafeInteger(value.timezoneOffset, -2_147_483_648, 2_147_483_647)) &&
    (value.errorCodeSpans === undefined ||
      (Array.isArray(value.errorCodeSpans) &&
        value.errorCodeSpans.every((span) =>
          isErrorCodeSpan(span, 0, message.length),
        ))) &&
    OPTIONAL_NULLABLE_STRING_FIELDS.every((field) =>
      isOptionalNullableString(value[field]),
    ) &&
    isOptionalInteger(value.statusCode, 65_535) &&
    isOptionalInteger(value.subStatus, 65_535) &&
    isOptionalInteger(value.timeTakenMs, Number.MAX_SAFE_INTEGER) &&
    isOptionalInteger(value.serverPort, 65_535) &&
    isOptionalInteger(value.win32Status, 4_294_967_295) &&
    isOptionalInteger(value.dnsEventId, 4_294_967_295) &&
    (value.entryKind === undefined ||
      (typeof value.entryKind === "string" &&
        ENTRY_KINDS.has(value.entryKind))) &&
    (value.whatif === undefined || typeof value.whatif === "boolean") &&
    isOptionalString(value.sectionName) &&
    isOptionalString(value.sectionColor) &&
    isOptionalString(value.iteration) &&
    (value.tags === undefined ||
      (Array.isArray(value.tags) &&
        value.tags.every((tag) => typeof tag === "string")))
  ) {
    return physicalEndLine(value as unknown as LogEntry) !== null;
  }

  return false;
}

function isTailEntryAmendment(value: unknown): value is TailEntryAmendment {
  if (
    !isRecord(value) ||
    !isSafeInteger(value.entryId, 0) ||
    !isSafeInteger(value.entryLineNumber, 1, 4_294_967_295) ||
    !isSafeInteger(value.continuationStartLine, 1, 4_294_967_295) ||
    value.continuationStartLine <= value.entryLineNumber ||
    !isSafeInteger(
      value.continuationEndLine,
      value.continuationStartLine,
      4_294_967_295,
    ) ||
    !isSafeInteger(value.messageUtf16Start, 0) ||
    typeof value.messageSuffix !== "string" ||
    !value.messageSuffix.startsWith("\n") ||
    !Array.isArray(value.errorCodeSpans)
  ) {
    return false;
  }

  const physicalLineCount =
    value.continuationEndLine - value.continuationStartLine + 1;
  const messageUtf16Start = value.messageUtf16Start;
  const messageUtf16End = messageUtf16Start + value.messageSuffix.length;
  return (
    Number.isSafeInteger(messageUtf16End) &&
    value.messageSuffix.split("\n").length - 1 === physicalLineCount &&
    value.errorCodeSpans.every((span) =>
      isErrorCodeSpan(span, messageUtf16Start, messageUtf16End),
    )
  );
}

function isParserSelection(value: unknown): value is ParserSelectionInfo {
  return (
    isRecord(value) &&
    typeof value.parser === "string" &&
    PARSER_KINDS.has(value.parser as ParserKind) &&
    typeof value.implementation === "string" &&
    PARSER_IMPLEMENTATIONS.has(value.implementation as ParserImplementation) &&
    typeof value.provenance === "string" &&
    PARSER_PROVENANCES.has(value.provenance) &&
    typeof value.parseQuality === "string" &&
    PARSE_QUALITIES.has(value.parseQuality) &&
    typeof value.recordFraming === "string" &&
    RECORD_FRAMINGS.has(value.recordFraming) &&
    (value.dateOrder === null ||
      (typeof value.dateOrder === "string" && DATE_ORDERS.has(value.dateOrder))) &&
    (value.specialization === undefined ||
      value.specialization === null ||
      (typeof value.specialization === "string" &&
        PARSER_SPECIALIZATIONS.has(value.specialization)))
  );
}

const FILE_IDENTITY_TOKEN = /^[0-9a-f]{16}:[0-9a-f]{32}$/;

function isFileIdentityToken(value: unknown): value is string {
  return typeof value === "string" && FILE_IDENTITY_TOKEN.test(value);
}

function hasObservedLineBound(
  entries: LogEntry[],
  amendments: TailEntryAmendment[],
  observedThroughLine: number | null,
): boolean {
  let highestObservedLine = 0;
  for (const entry of entries) {
    const endLine = physicalEndLine(entry);
    if (endLine === null) return false;
    highestObservedLine = Math.max(highestObservedLine, endLine);
  }
  for (const amendment of amendments) {
    highestObservedLine = Math.max(highestObservedLine, amendment.continuationEndLine);
  }
  return highestObservedLine <= (observedThroughLine ?? 0);
}

function isRetiredTailFinalBatch(value: unknown, filePath: string): value is RetiredTailFinalBatch {
  if (!isRecord(value) ||
      !Array.isArray(value.entries) ||
      !value.entries.every((entry): entry is LogEntry =>
        isLogEntry(entry) && !entry.firewall && entry.filePath === filePath) ||
      !Array.isArray(value.amendments) ||
      !value.amendments.every(isTailEntryAmendment) ||
      !isSafeInteger(value.parseErrors, 0) ||
      typeof value.readIncomplete !== "boolean" ||
      (value.observedThroughLine !== null && !isSafeInteger(value.observedThroughLine, 1, 4_294_967_295))) {
    return false;
  }
  return hasObservedLineBound(value.entries, value.amendments, value.observedThroughLine);
}

/** Validate the Tauri event boundary before any payload reaches application state. */
export function parseTailPayload(value: unknown): TailPayload | null {
  if (
    !isRecord(value) ||
    !Array.isArray(value.entries) ||
    !value.entries.every(isLogEntry) ||
    !Array.isArray(value.amendments) ||
    !value.amendments.every(isTailEntryAmendment) ||
    typeof value.filePath !== "string" ||
    value.filePath.length === 0 ||
    !isSafeInteger(value.parseErrors, 0) ||
    (value.observedThroughLine !== null &&
      !isSafeInteger(value.observedThroughLine, value.firewallControl === undefined ? 1 : 0, 4_294_967_295)) ||
    (value.parserSelection !== undefined &&
      !isParserSelection(value.parserSelection)) ||
    typeof value.reset !== "boolean"
  ) {
    return null;
  }

  const hasFirewall = ["firewallControl", "firewallReplacements", "firewallCoverage", "firewallDecoding"].some(key => value[key] !== undefined);
  if (hasFirewall) {
    if (value.ordinaryWatchEpoch !== undefined ||
      value.ordinaryTailSeed !== undefined || value.replayFromStart !== undefined ||
      value.ordinaryTailSequence !== undefined || value.sourceIdentity !== undefined ||
      value.replacedIdentity !== undefined || value.retiredSource !== undefined ||
      !isFirewallControl(value.firewallControl) || !isFirewallCoverage(value.firewallCoverage) ||
      !isFirewallDecoding(value.firewallDecoding) || !Array.isArray(value.firewallReplacements) || value.amendments.length !== 0 ||
      !value.entries.every(entry => entry.firewall && entry.filePath === value.filePath)) return null;
    const replacementKeys = new Set<string>();
    for (const replacement of value.firewallReplacements) {
      if (!isRecord(replacement) || !isSafeInteger(replacement.expectedId, 0) ||
        !isSafeInteger(replacement.expectedLineNumber, 1, 4_294_967_295) || !isLogEntry(replacement.entry) ||
        !replacement.entry.firewall || replacement.entry.id !== replacement.expectedId ||
        replacement.entry.lineNumber !== replacement.expectedLineNumber || replacement.entry.filePath !== value.filePath ||
        value.observedThroughLine === null || replacement.entry.lineNumber > (value.observedThroughLine as number)) return null;
      const key = `${replacement.expectedId}:${replacement.expectedLineNumber}`;
      if (replacementKeys.has(key)) return null;
      replacementKeys.add(key);
    }
  } else if (
    !isSafeInteger(value.ordinaryWatchEpoch, 1) ||
    (value.ordinaryTailSequence !== undefined && !isSafeInteger(value.ordinaryTailSequence, 1)) ||
    (value.ordinaryTailSeed !== undefined &&
      (!value.reset || typeof value.ordinaryTailSeed !== "string" || !value.ordinaryTailSeed)) ||
    (value.replayFromStart !== undefined &&
      (value.replayFromStart !== true || !value.ordinaryTailSeed || value.replacedIdentity !== undefined)) ||
    (value.sourceIdentity !== undefined && !isFileIdentityToken(value.sourceIdentity)) ||
    (value.replacedIdentity !== undefined &&
      (!value.reset || !isFileIdentityToken(value.replacedIdentity) ||
        value.sourceIdentity === undefined ||
        value.replacedIdentity === value.sourceIdentity)) ||
    (value.retiredSource !== undefined &&
      (!isRecord(value.retiredSource) || !isSafeInteger(value.ordinaryTailSequence, 1) ||
        !value.reset || value.replacedIdentity === undefined || value.sourceIdentity === undefined ||
        typeof value.retiredSource.path !== "string" || value.retiredSource.path.length === 0 ||
        value.retiredSource.path === value.filePath ||
        (value.retiredSource.finalBatch !== undefined &&
          !isRetiredTailFinalBatch(value.retiredSource.finalBatch, value.filePath)))) ||
    value.entries.some(entry => entry.firewall || entry.filePath !== value.filePath)
  ) {
    return null;
  }

  const payload = value as unknown as TailPayload;
  return hasObservedLineBound(payload.entries, payload.amendments, payload.observedThroughLine)
    ? payload
    : null;
}
