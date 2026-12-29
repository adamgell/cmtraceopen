import { isFirewallTimelineError } from "./timeline-errors";
import { isFirewallCoverage, isFirewallDecoding, isFirewallRecord } from "./firewall";
import type { FirewallControlToken } from "../types/log";
import { invoke } from "@tauri-apps/api/core";
import type { ExportPrivacy } from "../components/dialogs/ExportPrivacyDialog";
import {
  EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT,
  projectDiagnosisCoverageGaps,
} from "./diagnosis-coverage-transport";
import { buildReportChains } from "../workspaces/event-log/evtx-correlation-chains";
import type {
  AggregateParseResult,
  FolderListingResult,
  KnownSourceMetadata,
  LogEntry,
  LogSource,
  ParseResult,
  ParserKind,
  WorkspaceId,
} from "../types/log";
import type {
  DiagnosisCorrelationEdge,
  DiagnosisCoverageGap,
  DiagnosisErrorToken,
  DiagnosisEvidence,
  DiagnosisFinding,
  DiagnosisSummary,
  EventDiagnosis,
  EventLogSourceCoverage,
  EventLogSourceKind,
  EventLogSourceManifest,
  EventLogSourceManifestEntry,
  EventLogSourceSelection,
  EventQueryFilterSubset,
  DiagnosisOverview,
  EvtxCoverageGap,
  EvtxChannelInfo,
  EvtxParseResult,
  EvtxRecord,
  EvtxTailBatch,
  EvtxTailStatus,
} from "../workspaces/event-log/types";
import {
  assertParseResultShape,
  isCanonicalRecordId,
  isNativeCoverageGap,
  parseU64Text,
} from "../workspaces/event-log/evtx-coverage";
import {
  assertUnifiedTimelineShape,
  timelineOriginId,
  type TimelineCorrelationEdge,
  type TimelineCoverageGap,
  type TimelineItem,
  type UnplacedItem,
} from "../workspaces/event-log/unified-timeline";
import type {
  EvidenceArtifactPreview,
  EvidenceBundleDetails,
  EvidenceArtifactIntakeKind,
} from "../types/evidence";
import type { RegistryParseResult } from "../types/registry";
import {
  isSourceOperation,
  recordAccessDenied,
  type AccessDeniedClassification,
} from "./source-error";
import type {
  AppElevationState,
  ElevationRequest,
  RelaunchResult,
  RestoreTicket,
} from "../types/elevation";
import type { IntuneAnalysisResult } from "../workspaces/intune/types";
import type { SysmonAnalysisResult } from "../workspaces/sysmon/types";
import type {
  DeploymentAnalysisResult,
  DeploymentLogFile,
} from "../workspaces/deployment/deployment-store";
import type {
  DsregcmdAnalysisResult,
  DsregcmdCaptureResult,
  DsregcmdResolvedSource,
  DsregcmdShareableBundle,
} from "../workspaces/dsregcmd/types";
import type {
  EspAcquisitionCapability,
  EspAppFlipBackup,
  EspAppFlipResult,
  EspDiagnosticsSnapshot,
  EspElevationState,
  EspGraphOverlay,
  EspGraphRequest,
  EspSessionEnvelope,
} from "../workspaces/esp-diagnostics/types";
import type { EspSessionCaptureMeta } from "../workspaces/esp-diagnostics/esp-session-capture";
import type {
  SccmCaptureResult,
  SccmAdvancedCaptureAuthorizationRequest,
  SccmAdvancedCaptureCapability,
  SccmEnvironmentDiscovery,
} from "../workspaces/sccm/types";
import type { Marker, MarkerCategory, MarkerFile } from "../types/markers";
import type { SignalKind, TimelineBundle } from "../types/timeline";

export interface FileAssociationPromptStatus {
  supported: boolean;
  shouldPrompt: boolean;
  isRegistered: boolean;
}

export type EvtxClearStatusResult =
  | { status: "cleared" | "cancelled" | "empty" }
  | { status: "denied" | "unavailable" | "unsupported"; detail: string };

export interface EvtxClearResponse {
  channel: string;
  result: EvtxClearStatusResult;
}

/** What an EVTX subset is cut from: a registered channel, or an `.evtx` file on disk. */
export type EvtxSubsetSourceKind = "channel" | "file";

/**
 * The events of one source that share a machine and a source channel. `EventRecordID` is only
 * unique per log on the machine that wrote it, so a log that collects events (ForwardedEvents) can
 * hold the same ID from two machines, or from two logs of one machine; the machine and the source
 * channel are part of an event's identity and the export query names them.
 */
export interface EvtxSubsetRecordGroup {
  /** `System/Computer` of these events. */
  computer: string;
  /** The events' own `System/Channel`. */
  channel: string;
  /** The captured events to verify after the export. */
  records: EvtxSubsetRecord[];
}

export interface EvtxSubsetRecord {
  /** Decimal System/EventRecordID, preserved without numeric conversion. */
  recordId: string;
  provider: string;
  eventId: number;
  timestamp: string;
}

/** One source log and the events to keep from it. */
export interface EvtxSubsetSourceRequest {
  kind: EvtxSubsetSourceKind;
  /** The channel name, or the absolute `.evtx` path. */
  path: string;
  recordGroups: EvtxSubsetRecordGroup[];
}

/** Events on one side of the comparison between the request and the written file. */
export interface EvtxSubsetIdDifference {
  count: number;
  /**
   * The first few, as `EventRecordID 101 on HOST-A in System` (the machine and the log only when
   * the event names them). Capped; `count` is the whole.
   */
  sample: string[];
}

export type EvtxSubsetFileStatus = "exported" | "failed";

export interface EvtxSubsetFileResult {
  kind: EvtxSubsetSourceKind;
  sourcePath: string;
  fileName: string;
  outputPath: string;
  /** Distinct events (machine, source channel and `EventRecordID`) that were asked for. */
  requestedRecords: number;
  status: EvtxSubsetFileStatus;
  /** Events found by reading the written file back; null means "not verified", never zero. */
  exportedRecords: number | null;
  /** Requested events the file does not hold; null when the file could not be read back. */
  missing: EvtxSubsetIdDifference | null;
  /** Events the file holds that were not requested; null when it could not be read back. */
  unrequested: EvtxSubsetIdDifference | null;
  /** True only when the localized messages were archived next to the file. */
  messagesArchived: boolean;
  error: string | null;
  warnings: string[];
}

export interface EvtxSubsetResult {
  folder: string;
  files: EvtxSubsetFileResult[];
}

export interface SystemDateTimePreferences {
  datePattern: string;
  timePattern: string;
  amDesignator: string | null;
  pmDesignator: string | null;
}

export interface AnalyzeIntuneLogsOptions {
  includeLiveEventLogs?: boolean;
}

export interface UpdatePolicy {
  updateChecksDisabledByPolicy: boolean;
}

const normalizedCommandErrorMessages = new WeakMap<Error, string>();

/**
 * True only for plain data objects — those whose prototype is `Object.prototype`
 * or `null`. Serialized Rust command errors (e.g. `{ kind, path, message }`)
 * arrive this way, whereas class instances (`Error`, custom classes) do not and
 * must keep falling back. The prototype probe is wrapped so a hostile Proxy that
 * traps `getPrototypeOf` and throws is contained rather than allowed to escape.
 */
function isPlainDataObject(error: object): boolean {
  let prototype: unknown;
  try {
    prototype = Object.getPrototypeOf(error);
  } catch {
    return false;
  }
  return prototype === Object.prototype || prototype === null;
}

/**
 * Reads an own string DATA property without ever invoking a getter.
 *
 * Accessor descriptors (a `get`/`set`) are ignored outright, so a hostile
 * `message` getter is never called. A forged data descriptor — e.g. a Proxy
 * `getOwnPropertyDescriptor` trap that fabricates a value — is rejected unless a
 * direct read of the same own property agrees; a genuine plain data object
 * always agrees, and the direct read cannot trigger a getter because accessor
 * descriptors were already discarded.
 */
function readOwnStringData(error: object, key: string): string | null {
  let descriptor: PropertyDescriptor | undefined;
  try {
    descriptor = Object.getOwnPropertyDescriptor(error, key);
  } catch {
    return null;
  }
  if (
    !descriptor ||
    typeof descriptor.get === "function" ||
    typeof descriptor.set === "function"
  ) {
    return null;
  }
  const value = descriptor.value;
  if (typeof value !== "string") {
    return null;
  }
  let directValue: unknown;
  try {
    directValue = (error as Record<string, unknown>)[key];
  } catch {
    return null;
  }
  if (directValue !== value) {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/** Turns a Rust error `kind` identifier (e.g. `sourceNotFound`) into a readable phrase. */
function humanizeErrorKind(kind: string): string {
  const spaced = kind
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (spaced.length === 0) {
    return kind;
  }
  return spaced.charAt(0).toUpperCase() + spaced.slice(1).toLowerCase();
}

interface CommandRejectionInfo {
  message: string;
  accessDenied: AccessDeniedClassification | null;
}

/**
 * Extracts the backend reason and any Access Denied verdict in a single pass.
 *
 * Message and classification are read together, and the prototype is probed
 * exactly once, because every probe is another chance for a hostile Proxy trap
 * to run. Splitting this into two functions doubled the trap count.
 *
 * Returns a null message for anything that is not a plain data object so the
 * caller keeps the safe fallback.
 */
function inspectPlainDataError(error: object): {
  message: string | null;
  accessDenied: AccessDeniedClassification | null;
} {
  if (!isPlainDataObject(error)) {
    return { message: null, accessDenied: null };
  }

  const kind = readOwnStringData(error, "kind");
  const message = readOwnStringData(error, "message");

  // Every field must be present and valid. A partially-formed payload yields no
  // verdict rather than a half-trusted one, because the only thing a verdict is
  // used for is deciding whether to offer a UAC prompt.
  let accessDenied: AccessDeniedClassification | null = null;
  if (kind === "accessDenied" && message !== null) {
    const operation = readOwnStringData(error, "operation");
    if (isSourceOperation(operation)) {
      accessDenied = {
        kind: "accessDenied",
        operation,
        path: readOwnStringData(error, "path"),
        message,
      };
    }
  }

  if (message !== null) {
    return { message, accessDenied };
  }
  if (kind !== null) {
    return { message: humanizeErrorKind(kind), accessDenied };
  }
  return { message: null, accessDenied };
}

/**
 * Resolves a rejection to displayable text plus any structured verdict.
 *
 * Shared by `getSafeErrorMessage` and the command normalizer so both agree on
 * what a rejection means and neither inspects the value twice.
 */
function inspectCommandRejection(
  error: unknown,
  fallback: string,
): CommandRejectionInfo {
  if (typeof error === "string") {
    return { message: error.trim() || fallback, accessDenied: null };
  }

  if (
    (typeof error === "object" && error !== null) ||
    typeof error === "function"
  ) {
    // Trusted, self-normalized command errors are recorded by exact identity;
    // this WeakMap channel cannot invoke Proxy traps.
    const trusted = normalizedCommandErrorMessages.get(error as Error);
    if (trusted !== undefined) {
      return { message: trusted, accessDenied: null };
    }

    // Serialized Rust command errors arrive as plain data objects. Surface their
    // precise reason while keeping the hostile-Proxy protection intact: only
    // plain-prototype objects are inspected, no getter is ever invoked, and a
    // forged descriptor value is rejected. Class instances, functions, Proxies,
    // and accessor-only objects fall through to the safe fallback.
    if (typeof error === "object") {
      const info = inspectPlainDataError(error);
      if (info.message !== null) {
        return { message: info.message, accessDenied: info.accessDenied };
      }
      return { message: fallback, accessDenied: info.accessDenied };
    }

    return { message: fallback, accessDenied: null };
  }

  return { message: fallback, accessDenied: null };
}

export function getSafeErrorMessage(
  error: unknown,
  fallback = "The operation failed.",
): string {
  return inspectCommandRejection(error, fallback).message;
}

function normalizeCommandInvokeError(
  commandName: string,
  error: unknown,
): Error {
  const { message, accessDenied } = inspectCommandRejection(
    error,
    `Command '${commandName}' failed.`,
  );
  const missingCommandPattern = new RegExp(
    `command\\s+${commandName}\\s+not found`,
    "i",
  );

  let normalizedMessage = message;
  if (missingCommandPattern.test(message)) {
    normalizedMessage = `The running desktop backend does not expose '${commandName}'. Restart CMTrace Open so the frontend and Tauri backend are on the same build.`;
  }

  const normalizedError = new Error(normalizedMessage);
  normalizedCommandErrorMessages.set(normalizedError, normalizedMessage);

  // Carry a confirmed permission refusal across the normalization boundary.
  // Every consumer still sees a plain Error with the same message it always had;
  // only callers that explicitly ask get the structured verdict.
  if (accessDenied) {
    recordAccessDenied(normalizedError, accessDenied);
  }

  return normalizedError;
}

type CommandDecoder<T> = (value: unknown, commandName: string) => T;

async function invokeCommand<Name extends CommandName>(
  commandName: Name,
  args?: Record<string, unknown>,
): Promise<CommandResponse<Name>>;
async function invokeCommand(
  commandName: CommandName,
  args?: Record<string, unknown>,
): Promise<CommandResponse<CommandName>> {
  let response: unknown;
  try {
    response = await invoke<unknown>(commandName, args);
  } catch (error) {
    if (commandName === "build_timeline_cmd" && isFirewallTimelineError(error)) throw error;
    if (commandName === "evtx_export_subset" && typeof error === "object" && error !== null && isPlainDataObject(error)) {
      const refused = readOwnStringData(error, "refused");
      if (refused !== null) throw new EvtxSubsetRefusedError(refused);
    }
    throw normalizeCommandInvokeError(commandName, error);
  }

  const decoder = COMMAND_DECODERS[commandName];
  if (!decoder) {
    throw new Error(`No response decoder registered for '${commandName}'.`);
  }
  return decoder(response, commandName);
}

function isCommandRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonNegativeCommandCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isEvtxFieldResponse(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.name === "string" &&
    typeof value.value === "string"
  );
}

function isEventRecordIdResponse(value: unknown, text: unknown): boolean {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) return false;
  if (text == null) return Number.isSafeInteger(value);
  return isCanonicalRecordId(text, value);
}

function isEvtxRecordResponse(value: unknown): value is EvtxRecord {
  if (
    !isCommandRecord(value) ||
    !isNonNegativeCommandCount(value.id) ||
    !isEventRecordIdResponse(value.eventRecordId, value.eventRecordIdText) ||
    (value.fileHeaderRecordIdText !== undefined &&
      (!isCanonicalRecordId(value.fileHeaderRecordIdText) ||
        (value.eventRecordIdText == null && value.eventRecordId !== 0))) ||
    typeof value.timestamp !== "string" ||
    !(value.timestampEpoch === null || isFiniteCommandNumber(value.timestampEpoch)) ||
    typeof value.provider !== "string" ||
    typeof value.channel !== "string" ||
    !isNonNegativeCommandCount(value.eventId) ||
    value.eventId > 0xffff_ffff ||
    !(
      value.level === "Critical" ||
      value.level === "Error" ||
      value.level === "Warning" ||
      value.level === "Information" ||
      value.level === "Verbose"
    ) ||
    typeof value.computer !== "string" ||
    typeof value.message !== "string" ||
    !Array.isArray(value.eventData) ||
    !value.eventData.every(isEvtxFieldResponse) ||
    !(
      value.insertionStrings === undefined ||
      value.insertionStrings === null ||
      (Array.isArray(value.insertionStrings) &&
        value.insertionStrings.every((item: unknown) => typeof item === "string"))
    ) ||
    typeof value.rawXml !== "string" ||
    typeof value.sourceLabel !== "string"
  ) {
    return false;
  }
  return (
    (value.originKind === undefined ||
      value.originKind === "event" ||
      value.originKind === "log") &&
    (value.task === undefined ||
      value.task === null ||
      isFiniteCommandNumber(value.task)) &&
    (value.opcode === undefined ||
      value.opcode === null ||
      isFiniteCommandNumber(value.opcode)) &&
    (value.processId === undefined ||
      value.processId === null ||
      isFiniteCommandNumber(value.processId)) &&
    (value.eventChannel === undefined ||
      isNullableCommandString(value.eventChannel)) &&
    (value.computerMissing === undefined || typeof value.computerMissing === "boolean") &&
    (value.eventDescriptorMissing === undefined || typeof value.eventDescriptorMissing === "boolean") &&
    (value.activityId === undefined ||
      value.activityId === null ||
      typeof value.activityId === "string") &&
    (value.relatedActivityId === undefined ||
      value.relatedActivityId === null ||
      typeof value.relatedActivityId === "string") &&
    (value.sessionId === undefined ||
      value.sessionId === null ||
      typeof value.sessionId === "string") &&
    (value.deviceId === undefined ||
      value.deviceId === null ||
      typeof value.deviceId === "string") &&
    (value.userId === undefined ||
      value.userId === null ||
      typeof value.userId === "string") &&
    (value.processStartTime === undefined ||
      value.processStartTime === null ||
      typeof value.processStartTime === "string") &&
    (value.threadId === undefined ||
      value.threadId === null ||
      isFiniteCommandNumber(value.threadId)) &&
    (value.userSid === undefined ||
      value.userSid === null ||
      typeof value.userSid === "string") &&
    (value.keywords === undefined ||
      value.keywords === null ||
      typeof value.keywords === "string") &&
    (value.mapped === undefined ||
      (Array.isArray(value.mapped) &&
        value.mapped.every(
          (mapped) =>
            isCommandRecord(mapped) &&
            typeof mapped.property === "string" &&
            typeof mapped.text === "string" &&
            typeof mapped.complete === "boolean",
        )))
  );
}

function isEvtxChannelSourceType(value: unknown): boolean {
  if (value === "live") return true;
  if (!isCommandRecord(value)) return false;
  if (isCommandRecord(value.remote)) {
    return typeof value.remote.machine === "string";
  }
  if (isCommandRecord(value.file)) {
    return typeof value.file.path === "string";
  }
  return false;
}

function isEvtxChannelInfoResponse(value: unknown): value is EvtxChannelInfo {
  return (
    isCommandRecord(value) &&
    typeof value.name === "string" &&
    isNonNegativeCommandCount(value.eventCount) &&
    isEvtxChannelSourceType(value.sourceType) &&
    (value.enabledState === undefined ||
      value.enabledState === "enabled" ||
      value.enabledState === "disabled" ||
      value.enabledState === "unknown")
  );
}
function assertEvtxRecordArray(
  records: unknown[],
  commandName: string,
): asserts records is EvtxRecord[] {
  if (!records.every(isEvtxRecordResponse)) {
    invalidCommandResponse(commandName);
  }
}

function assertEvtxChannelArray(
  channels: unknown[],
  commandName: string,
): asserts channels is EvtxChannelInfo[] {
  if (!channels.every(isEvtxChannelInfoResponse)) {
    invalidCommandResponse(commandName);
  }
}

function isFiniteCommandNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isNullableCommandNumber(value: unknown): value is number | null {
  return value === null || isFiniteCommandNumber(value);
}

function isNullableCommandString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

const DEPLOYMENT_FORMAT_MEMBERS: Record<DeploymentLogFile["format"], true> = {
  "psadt-cmtrace": true,
  "psadt-legacy": true,
  "msi-verbose": true,
  "psadt-wrapper": true,
  burn: true,
  patchmypc: true,
  unknown: true,
};

const DEPLOYMENT_OUTCOME_MEMBERS: Record<DeploymentLogFile["outcome"], true> = {
  success: true,
  failure: true,
  deferred: true,
  unknown: true,
};

function isDeploymentErrorLine(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    isNonNegativeCommandCount(value.lineNumber) &&
    value.lineNumber <= 4_294_967_295 &&
    typeof value.message === "string" &&
    (value.severity === "Error" || value.severity === "Warning")
  );
}

function isDeploymentLogFile(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.path === "string" &&
    typeof value.fileName === "string" &&
    typeof value.format === "string" &&
    Object.prototype.hasOwnProperty.call(DEPLOYMENT_FORMAT_MEMBERS, value.format) &&
    typeof value.outcome === "string" &&
    Object.prototype.hasOwnProperty.call(DEPLOYMENT_OUTCOME_MEMBERS, value.outcome) &&
    (value.exitCode === null ||
      (typeof value.exitCode === "number" &&
        Number.isInteger(value.exitCode) &&
        value.exitCode >= -2_147_483_648 &&
        value.exitCode <= 2_147_483_647)) &&
    isNullableCommandString(value.errorSummary) &&
    Array.isArray(value.errorLines) &&
    value.errorLines.every(isDeploymentErrorLine) &&
    isNullableCommandString(value.appName) &&
    isNullableCommandString(value.appVersion) &&
    isNullableCommandString(value.deployType) &&
    isNullableCommandString(value.startTime) &&
    isNullableCommandString(value.endTime)
  );
}

function decodeDeploymentAnalysisResult(
  value: unknown,
  commandName: string,
): DeploymentAnalysisResult {
  const result = decodeRecordResponse<DeploymentAnalysisResult>(value, commandName, {
    folderPath: (field) => typeof field === "string",
    files: (field) => Array.isArray(field) && field.every(isDeploymentLogFile),
    totalFiles: isNonNegativeCommandCount,
    succeeded: isNonNegativeCommandCount,
    failed: isNonNegativeCommandCount,
    deferred: isNonNegativeCommandCount,
    unknown: isNonNegativeCommandCount,
    limitations: isStringArray,
  });
  const outcomes = { success: 0, failure: 0, deferred: 0, unknown: 0 };
  for (const file of result.files) outcomes[file.outcome] += 1;
  if (
    result.totalFiles !== result.files.length ||
    result.succeeded !== outcomes.success ||
    result.failed !== outcomes.failure ||
    result.deferred !== outcomes.deferred ||
    result.unknown !== outcomes.unknown
  ) {
    return invalidCommandResponse(commandName);
  }
  return result;
}

function isParserSelectionResponse(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.parser === "string" &&
    typeof value.implementation === "string" &&
    typeof value.provenance === "string" &&
    typeof value.parseQuality === "string" &&
    typeof value.recordFraming === "string" &&
    isNullableCommandString(value.dateOrder) &&
    (value.specialization === undefined ||
      isNullableCommandString(value.specialization))
  );
}

function isFirewallSourceMetadata(value: Record<string, unknown>): boolean {
  return (value.firewallSessionId == null ||
    (typeof value.firewallSessionId === "string" && value.firewallSessionId.length > 0 && value.firewallSessionId.length <= 128)) &&
    (value.firewallCoverage == null || isFirewallCoverage(value.firewallCoverage)) &&
    (value.firewallDecoding == null || isFirewallDecoding(value.firewallDecoding));
}

function isLogEntryResponse(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    isFiniteCommandNumber(value.id) &&
    isFiniteCommandNumber(value.lineNumber) &&
    typeof value.message === "string" &&
    isNullableCommandString(value.component) &&
    isNullableCommandNumber(value.timestamp) &&
    isNullableCommandString(value.timestampDisplay) &&
    typeof value.severity === "string" &&
    isNullableCommandNumber(value.thread) &&
    isNullableCommandString(value.threadDisplay) &&
    isNullableCommandString(value.sourceFile) &&
    typeof value.format === "string" &&
    typeof value.filePath === "string" &&
    isNullableCommandNumber(value.timezoneOffset) &&
    (value.firewall == null || isFirewallRecord(value.firewall))
  );
}

function isParseResultResponse(value: unknown): value is ParseResult {
  return (
    isCommandRecord(value) &&
    Array.isArray(value.entries) &&
    value.entries.every(isLogEntryResponse) &&
    typeof value.formatDetected === "string" &&
    isParserSelectionResponse(value.parserSelection) &&
    isFiniteCommandNumber(value.totalLines) &&
    isFiniteCommandNumber(value.parseErrors) &&
    typeof value.filePath === "string" &&
    isFiniteCommandNumber(value.fileSize) &&
    isNullableCommandNumber(value.modifiedUnixMs) &&
    isFiniteCommandNumber(value.byteOffset) &&
    (value.ordinaryTailSeed === undefined || typeof value.ordinaryTailSeed === "string") &&
    isFirewallSourceMetadata(value)
  );
}

function isLogSourceKind(value: unknown): boolean {
  return value === "file" || value === "folder" || value === "known";
}

function isLogSourceResponse(value: unknown): boolean {
  if (!isCommandRecord(value) || !isLogSourceKind(value.kind)) {
    return false;
  }
  if (value.kind === "file" || value.kind === "folder") {
    return typeof value.path === "string";
  }
  return (
    typeof value.sourceId === "string" &&
    typeof value.defaultPath === "string" &&
    (value.pathKind === "file" || value.pathKind === "folder")
  );
}

function isFolderEntryResponse(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.name === "string" &&
    typeof value.path === "string" &&
    typeof value.isDir === "boolean" &&
    isNullableCommandNumber(value.sizeBytes) &&
    isNullableCommandNumber(value.modifiedUnixMs)
  );
}

function isPathDiagnosticResponse(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.path === "string" &&
    typeof value.reason === "string"
  );
}

function isFolderListingResponse(value: unknown): value is FolderListingResult {
  return (
    isCommandRecord(value) &&
    isLogSourceKind(value.sourceKind) &&
    isLogSourceResponse(value.source) &&
    Array.isArray(value.entries) &&
    value.entries.every(isFolderEntryResponse) &&
    (value.childErrors === undefined ||
      (Array.isArray(value.childErrors) &&
        value.childErrors.every(isPathDiagnosticResponse))) &&
    (value.bundleMetadata === undefined ||
      value.bundleMetadata === null ||
      isCommandRecord(value.bundleMetadata))
  );
}
const TIMELINE_PARSER_KIND_MEMBERS = {
  ccm: true,
  simple: true,
  timestamped: true,
  plain: true,
  iisW3c: true,
  windowsFirewall: true,
  panther: true,
  cbs: true,
  dism: true,
  reportingEvents: true,
  msi: true,
  psadtLegacy: true,
  intuneMacOs: true,
  intuneDeviceInventory: true,
  dhcp: true,
  burn: true,
  patchMyPcDetection: true,
  registry: true,
  secureBootLog: true,
  dnsDebug: true,
  dnsAudit: true,
  cmtLog: true,
  companyPortal: true,
} satisfies Record<ParserKind, true>;

const TIMELINE_PARSER_KINDS = new Set(
  Object.keys(TIMELINE_PARSER_KIND_MEMBERS),
);

const TIMELINE_SIGNAL_KIND_MEMBERS = {
  errorSeverity: true,
  knownErrorCode: true,
  imeFailed: true,
} satisfies Record<SignalKind, true>;

const TIMELINE_SIGNAL_KINDS = new Set(
  Object.keys(TIMELINE_SIGNAL_KIND_MEMBERS),
);

function isTimelineSourceKind(value: unknown): boolean {
  if (value === "intuneEvents") return true;
  if (!isCommandRecord(value) || !isCommandRecord(value.logFile)) {
    return false;
  }
  return (
    typeof value.logFile.parserKind === "string" &&
    TIMELINE_PARSER_KINDS.has(value.logFile.parserKind)
  );
}

function isTimelineSourceMeta(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    isFiniteCommandNumber(value.idx) &&
    isTimelineSourceKind(value.kind) &&
    typeof value.path === "string" &&
    typeof value.displayName === "string" &&
    typeof value.color === "string" &&
    isFiniteCommandNumber(value.entryCount) &&
    (value.timestampExcluded == null || isNonNegativeCommandCount(value.timestampExcluded))
  );
}

function isTimelineIncident(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    isFiniteCommandNumber(value.id) &&
    isFiniteCommandNumber(value.tsStartMs) &&
    isFiniteCommandNumber(value.tsEndMs) &&
    isFiniteCommandNumber(value.signalCount) &&
    isFiniteCommandNumber(value.sourceCount) &&
    isFiniteCommandNumber(value.confidence) &&
    (value.anchorEventRef === undefined ||
      value.anchorEventRef === null ||
      (Array.isArray(value.anchorEventRef) &&
        value.anchorEventRef.length === 2 &&
        value.anchorEventRef.every(isFiniteCommandNumber))) &&
    (value.anchorGuid === undefined ||
      value.anchorGuid === null ||
      typeof value.anchorGuid === "string") &&
    typeof value.summary === "string"
  );
}

function isTimelineError(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.path === "string" &&
    typeof value.message === "string"
  );
}

function isTimelineTunables(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    isFiniteCommandNumber(value.overlapWindowMs) &&
    isFiniteCommandNumber(value.minSourceCount) &&
    isFiniteCommandNumber(value.maxIncidentSpanMs) &&
    Array.isArray(value.enabledSignalKinds) &&
    value.enabledSignalKinds.every(
      (kind) => typeof kind === "string" && TIMELINE_SIGNAL_KINDS.has(kind),
    )
  );
}

function isTimelineBundleResponse(value: unknown): value is TimelineBundle {
  return (
    isCommandRecord(value) &&
    typeof value.id === "string" &&
    Array.isArray(value.sources) &&
    value.sources.every(isTimelineSourceMeta) &&
    Array.isArray(value.timeRangeMs) &&
    value.timeRangeMs.length === 2 &&
    value.timeRangeMs.every(isFiniteCommandNumber) &&
    isFiniteCommandNumber(value.totalEntries) &&
    Array.isArray(value.incidents) &&
    value.incidents.every(isTimelineIncident) &&
    isStringArray(value.deniedGuids) &&
    Array.isArray(value.errors) &&
    value.errors.every(isTimelineError) &&
    isTimelineTunables(value.tunables)
  );
}

function decodeTimelineBundle(
  value: unknown,
  commandName: string,
): TimelineBundle {
  if (!isTimelineBundleResponse(value)) {
    return invalidCommandResponse(commandName);
  }
  return value;
}

/** The native export refused the request before any file could be written. */
export class EvtxSubsetRefusedError extends Error {}

export class InvalidCommandResponseError extends Error {}

function invalidCommandResponse(commandName: string): never {
  throw new Error(`Command '${commandName}' returned an invalid response.`);
}

type CommandFieldValidator = (value: unknown) => boolean;

function hasCommandFields(
  value: Record<string, unknown>,
  fields: Record<string, CommandFieldValidator>,
): boolean {
  return Object.entries(fields).every(([key, validator]) =>
    validator(value[key]),
  );
}

function decodeRecordResponse<T>(
  value: unknown,
  commandName: string,
  fields: Record<string, CommandFieldValidator> = {},
): T {
  if (!isCommandRecord(value) || !hasCommandFields(value, fields)) {
    return invalidCommandResponse(commandName);
  }
  return value as T;
}

function decodeRecordArrayResponse<T>(
  value: unknown,
  commandName: string,
  fields: Record<string, CommandFieldValidator> = {},
): T {
  if (
    !Array.isArray(value) ||
    !value.every(
      (item) => isCommandRecord(item) && hasCommandFields(item, fields),
    )
  ) {
    return invalidCommandResponse(commandName);
  }
  return value as T;
}

function decodeStringArrayResponse(
  value: unknown,
  commandName: string,
): string[] {
  if (
    !Array.isArray(value) ||
    !value.every((item) => typeof item === "string")
  ) {
    return invalidCommandResponse(commandName);
  }
  return value;
}

function decodeStringResponse(value: unknown, commandName: string): string {
  if (typeof value !== "string") return invalidCommandResponse(commandName);
  return value;
}

function decodeBooleanResponse(value: unknown, commandName: string): boolean {
  if (typeof value !== "boolean") return invalidCommandResponse(commandName);
  return value;
}

function decodeNullableRecordResponse<T>(
  value: unknown,
  commandName: string,
  fields: Record<string, CommandFieldValidator> = {},
): T | null {
  if (value === null) return null;
  return decodeRecordResponse<T>(value, commandName, fields);
}

function decodeUnitResponse(value: unknown, commandName: string): void {
  if (value !== null && value !== undefined) {
    return invalidCommandResponse(commandName);
  }
}

function decodeWorkspaceIdResponse(
  value: unknown,
  commandName: string,
): WorkspaceId {
  if (!isWorkspaceIdValue(value)) {
    return invalidCommandResponse(commandName);
  }
  return value;
}

function decodeNullableWorkspaceIdResponse(
  value: unknown,
  commandName: string,
): WorkspaceId | null {
  return value === null ? null : decodeWorkspaceIdResponse(value, commandName);
}

function decodePathKindResponse(
  value: unknown,
  commandName: string,
): "file" | "folder" | "unknown" {
  if (value !== "file" && value !== "folder" && value !== "unknown") {
    return invalidCommandResponse(commandName);
  }
  return value;
}

const WORKSPACE_IDS: Record<WorkspaceId, true> = {
  log: true,
  intune: true,
  "new-intune": true,
  dsregcmd: true,
  "macos-diag": true,
  "macos-jamf": true,
  deployment: true,
  "event-log": true,
  "esp-diagnostics": true,
  sccm: true,
  secureboot: true,
  sysmon: true,
  timeline: true,
  "dns-dhcp": true,
};

function isWorkspaceIdValue(value: unknown): value is WorkspaceId {
  return (
    typeof value === "string" &&
    Object.prototype.hasOwnProperty.call(WORKSPACE_IDS, value)
  );
}

function decodeWorkspaceIdArrayResponse(
  value: unknown,
  commandName: string,
): WorkspaceId[] {
  if (!Array.isArray(value) || !value.every(isWorkspaceIdValue)) {
    return invalidCommandResponse(commandName);
  }
  return value;
}

function isCommandRecordArray(value: unknown): boolean {
  return Array.isArray(value) && value.every(isCommandRecord);
}

function isNullableCommandRecord(value: unknown): boolean {
  return value === null || isCommandRecord(value);
}
const EVIDENCE_ARTIFACT_INTAKE_KIND_MEMBERS = {
  log: true,
  registrySnapshot: true,
  eventLogExport: true,
  commandOutput: true,
  screenshot: true,
  export: true,
  unknown: true,
} satisfies Record<EvidenceArtifactIntakeKind, true>;

function isEvidenceArtifactIntakeKind(value: unknown): boolean {
  return (
    typeof value === "string" &&
    Object.prototype.hasOwnProperty.call(
      EVIDENCE_ARTIFACT_INTAKE_KIND_MEMBERS,
      value,
    )
  );
}

function isRegistrySnapshotValuePreview(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.name === "string" &&
    typeof value.valueType === "string" &&
    typeof value.value === "string"
  );
}

function isRegistrySnapshotKeyPreview(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    typeof value.path === "string" &&
    isFiniteCommandNumber(value.valueCount) &&
    Array.isArray(value.values) &&
    value.values.every(isRegistrySnapshotValuePreview)
  );
}

function isRegistrySnapshotSummary(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    isFiniteCommandNumber(value.keyCount) &&
    isFiniteCommandNumber(value.valueCount) &&
    Array.isArray(value.keys) &&
    value.keys.every(isRegistrySnapshotKeyPreview)
  );
}

function isEvidenceEventLogExportPreview(value: unknown): boolean {
  return (
    isCommandRecord(value) &&
    isNullableCommandString(value.channel) &&
    isNullableCommandNumber(value.fileSizeBytes) &&
    isNullableCommandNumber(value.modifiedUnixMs) &&
    typeof value.exportFormat === "string"
  );
}

function isNullableRegistrySnapshotSummary(value: unknown): boolean {
  return value === null || isRegistrySnapshotSummary(value);
}

function isNullableEvidenceEventLogExportPreview(value: unknown): boolean {
  return value === null || isEvidenceEventLogExportPreview(value);
}

function decodeParseResults(
  value: unknown,
  commandName: string,
): ParseResult[] {
  if (!Array.isArray(value) || !value.every(isParseResultResponse)) {
    return invalidCommandResponse(commandName);
  }
  return value;
}

function decodeParseResult(value: unknown, commandName: string): ParseResult {
  if (!isParseResultResponse(value)) {
    return invalidCommandResponse(commandName);
  }
  return value;
}

function decodeAggregateParseResult(
  value: unknown,
  commandName: string,
): AggregateParseResult {
  return decodeRecordResponse<AggregateParseResult>(value, commandName, {
    entries: (entries) =>
      Array.isArray(entries) && entries.every(isLogEntryResponse),
    totalLines: isFiniteCommandNumber,
    parseErrors: isFiniteCommandNumber,
    folderPath: (path) => typeof path === "string",
    files: (files) =>
      Array.isArray(files) &&
      files.every(
        (file) =>
          isCommandRecord(file) &&
          typeof file.filePath === "string" &&
          isFiniteCommandNumber(file.totalLines) &&
          isFiniteCommandNumber(file.parseErrors) &&
          isFiniteCommandNumber(file.fileSize) &&
          isFiniteCommandNumber(file.byteOffset) &&
          (file.ordinaryTailSeed === undefined || typeof file.ordinaryTailSeed === "string") &&
          isFirewallSourceMetadata(file),
      ),
  });
}

function decodeFolderListingResult(
  value: unknown,
  commandName: string,
): FolderListingResult {
  if (!isFolderListingResponse(value)) {
    return invalidCommandResponse(commandName);
  }
  return value;
}
function isMarkerObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isMarkerString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isMarkerTimestamp(value: unknown): value is string {
  if (!isMarkerString(value)) return false;
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.exec(
      value,
    );
  if (!match) return false;
  const [, yearText, monthText, dayText, hourText, minuteText, secondText] =
    match;
  const year = Number(yearText);
  const month = Number(monthText);
  const day = Number(dayText);
  const hour = Number(hourText);
  const minute = Number(minuteText);
  const second = Number(secondText);
  const calendar = new Date(0);
  calendar.setUTCFullYear(year, month - 1, day);
  calendar.setUTCHours(hour, minute, second, 0);
  return (
    calendar.getUTCFullYear() === year &&
    calendar.getUTCMonth() === month - 1 &&
    calendar.getUTCDate() === day &&
    calendar.getUTCHours() === hour &&
    calendar.getUTCMinutes() === minute &&
    calendar.getUTCSeconds() === second &&
    Number.isFinite(Date.parse(value))
  );
}

function decodeMarker(value: unknown): Marker {
  if (
    !isMarkerObject(value) ||
    typeof value.lineId !== "number" ||
    !Number.isSafeInteger(value.lineId) ||
    value.lineId < 0 ||
    (value.identity !== undefined && !isMarkerString(value.identity)) ||
    !isMarkerString(value.category) ||
    !isMarkerString(value.color) ||
    !isMarkerTimestamp(value.added)
  ) {
    throw new Error("load_markers returned an invalid marker");
  }
  return {
    lineId: value.lineId,
    ...(value.identity === undefined ? {} : { identity: value.identity }),
    category: value.category,
    color: value.color,
    added: value.added,
  };
}

function decodeMarkerCategory(value: unknown): MarkerCategory {
  if (
    !isMarkerObject(value) ||
    !isMarkerString(value.id) ||
    !isMarkerString(value.label) ||
    !isMarkerString(value.color)
  ) {
    throw new Error("load_markers returned an invalid marker category");
  }
  return {
    id: value.id,
    label: value.label,
    color: value.color,
  };
}

function decodeMarkerFile(value: unknown): MarkerFile | null {
  if (value === null) return null;
  if (
    !isMarkerObject(value) ||
    typeof value.version !== "number" ||
    !Number.isFinite(value.version) ||
    !Number.isInteger(value.version) ||
    !isMarkerString(value.sourcePath) ||
    typeof value.sourceSize !== "number" ||
    !Number.isSafeInteger(value.sourceSize) ||
    value.sourceSize < 0 ||
    !isMarkerTimestamp(value.created) ||
    !isMarkerTimestamp(value.modified) ||
    !Array.isArray(value.markers) ||
    !Array.isArray(value.categories)
  ) {
    throw new Error("load_markers returned an invalid marker file");
  }
  const markers = value.markers.map(decodeMarker);
  const categories = value.categories.map(decodeMarkerCategory);
  return {
    version: value.version,
    sourcePath: value.sourcePath,
    sourceSize: value.sourceSize,
    created: value.created,
    modified: value.modified,
    markers,
    categories,
  };
}

export async function loadMarkerFile(
  filePath: string,
): Promise<MarkerFile | null> {
  return invokeCommand("load_markers", { filePath });
}

export async function openLogFile(path: string): Promise<ParseResult> {
  return invokeCommand("open_log_file", { path });
}

/** Parse multiple files in parallel on the Rust side (Rayon thread pool).
 *  Returns all results in a single IPC response.  The request ID tags progress
 *  events to the owning source load and the offset makes progress monotonic
 *  across sequential batches. */
export async function parseFilesBatch(
  paths: string[],
  requestId: number,
  completedOffset: number,
): Promise<ParseResult[]> {
  return invokeCommand("parse_files_batch", {
    paths,
    requestId,
    completedOffset,
  });
}

export async function listLogFolder(
  path: string,
): Promise<FolderListingResult> {
  return invokeCommand("list_log_folder", { path });
}

export async function buildTimeline(
  sources: { path: string; displayName?: string }[],
): Promise<TimelineBundle> {
  return invokeCommand("build_timeline_cmd", { sources });
}

const EVENT_LOG_SOURCE_KINDS: readonly EventLogSourceKind[] = [
  "file",
  "folder",
  "wildcard",
  "archive",
  "vss",
];
const EVENT_LOG_SOURCE_COVERAGE_KINDS: readonly EventLogSourceCoverage["kind"][] =
  [
    "unsupported",
    "accessDenied",
    "missing",
    "empty",
    "unmatchedWildcard",
    "wildcardUnsupported",
    "wildcardAccessDenied",
    "invalidPattern",
    "limitReached",
  ];

function isManifestEntry(value: unknown): value is EventLogSourceManifestEntry {
  if (typeof value !== "object" || value === null) return false;
  const entry = value as Partial<EventLogSourceManifestEntry>;
  return (
    typeof entry.sourceId === "string" &&
    typeof entry.path === "string" &&
    typeof entry.kind === "string" &&
    EVENT_LOG_SOURCE_KINDS.includes(entry.kind as EventLogSourceKind)
  );
}

function isSourceCoverage(value: unknown): value is EventLogSourceCoverage {
  if (typeof value !== "object" || value === null) return false;
  const coverage = value as Partial<EventLogSourceCoverage>;
  return (
    typeof coverage.path === "string" &&
    typeof coverage.reason === "string" &&
    typeof coverage.kind === "string" &&
    EVENT_LOG_SOURCE_COVERAGE_KINDS.includes(
      coverage.kind as EventLogSourceCoverage["kind"],
    )
  );
}

function assertEventLogSourceManifest(
  value: unknown,
): asserts value is EventLogSourceManifest {
  if (typeof value !== "object" || value === null) {
    throw new Error("the event log reader returned an invalid source manifest");
  }
  const manifest = value as Partial<EventLogSourceManifest>;

  if (!Array.isArray(manifest.entries)) {
    throw new Error(
      "the event log reader returned an invalid source manifest entries list",
    );
  }
  const invalidEntryIndex = manifest.entries.findIndex(
    (entry) => !isManifestEntry(entry),
  );
  if (invalidEntryIndex >= 0) {
    throw new Error(
      `the event log reader returned an invalid source manifest entry at index ${invalidEntryIndex}`,
    );
  }

  if (!Array.isArray(manifest.coverage)) {
    throw new Error(
      "the event log reader returned an invalid source manifest coverage list",
    );
  }
  const invalidCoverageIndex = manifest.coverage.findIndex(
    (coverage) => !isSourceCoverage(coverage),
  );
  if (invalidCoverageIndex >= 0) {
    throw new Error(
      `the event log reader returned an invalid source manifest coverage at index ${invalidCoverageIndex}`,
    );
  }
}

function decodeEventLogSourceManifest(
  value: unknown,
  _commandName: string,
): EventLogSourceManifest {
  assertEventLogSourceManifest(value);
  return value;
}

function decodeEventLogParseResult(
  value: unknown,
  commandName: string,
): EvtxParseResult {
  const shape = assertParseResultShape(value);
  const reply = value as Record<string, unknown>;
  const totalRecords = shape.totalRecords;
  const parseErrors = reply.parseErrors;
  if (
    totalRecords === null ||
    !isNonNegativeCommandCount(totalRecords) ||
    !isNonNegativeCommandCount(parseErrors)
  ) {
    return invalidCommandResponse(commandName);
  }
  assertEvtxRecordArray(shape.records, commandName);
  assertEvtxChannelArray(shape.channels, commandName);
  const result: EvtxParseResult = {
    records: shape.records,
    channels: shape.channels,
    totalRecords,
    parseErrors,
    errorMessages: shape.errorMessages,
  };
  if (reply.coverageGaps !== undefined)
    result.coverageGaps = shape.coverageGaps;
  if (reply.coverage !== undefined) result.coverage = shape.coverage;
  if (reply.archiveMembers !== undefined)
    result.archiveMembers = shape.archiveMembers;
  return result;
}
function decodeEventLogClearResponse(
  value: unknown,
  commandName: string,
): EvtxClearResponse {
  const response = decodeRecordResponse<EvtxClearResponse>(value, commandName, {
    channel: (field) => typeof field === "string",
    result: isCommandRecord,
  });
  const status = response.result.status;
  if (status === "cleared" || status === "cancelled" || status === "empty") {
    return response;
  }
  if (
    (status === "denied" ||
      status === "unavailable" ||
      status === "unsupported") &&
    typeof response.result.detail === "string"
  ) {
    return response;
  }
  return invalidCommandResponse(commandName);
}

function isEventLogTailMode(value: unknown): value is EvtxTailStatus["mode"] {
  return value === "subscription" || value === "polling" || value === "unsupported";
}

function isTailCoverage(value: unknown): value is EvtxCoverageGap[] {
  return Array.isArray(value) && value.length <= 256 && value.every((gap) =>
    isNativeCoverageGap(gap) && gap.source.trim().length > 0 &&
    (gap.reason.trim().length > 0 || gap.kind === "tailDiagnosticsCoalesced")
  );
}

function isEventLogTailRecord(value: unknown): value is EvtxRecord {
  return (
    isEvtxRecordResponse(value) &&
    (value.timestampEpoch === null || Number.isSafeInteger(value.timestampEpoch))
  );
}

// The sender can only replay a loss after that send failed. Sibling diagnostics
// have a separate sequence space, and callback failures have no sequence.
function deliveryPrecedes(
  gaps: readonly EvtxCoverageGap[],
  source: string,
  exclusive: number,
): boolean {
  return gaps.every((gap) =>
    gap.kind !== "tailDelivery" || gap.source !== source || gap.tailSequence === undefined ||
    (gap.tailLastSequence ?? gap.tailSequence) < exclusive
  );
}

export function isEventLogTailBatch(
  value: unknown,
  sourceFor?: (requestId: string, channel: string) => string,
): value is EvtxTailBatch {
  return isCommandRecord(value) &&
    typeof value.requestId === "string" && value.requestId.trim().length > 0 &&
    typeof value.channel === "string" && value.channel.trim().length > 0 &&
    isNonNegativeCommandCount(value.sequence) && value.sequence < Number.MAX_SAFE_INTEGER &&
    (value.mode === "subscription" || value.mode === "polling") &&
    Array.isArray(value.records) && value.records.every(isEventLogTailRecord) &&
    isTailCoverage(value.coverageGaps) &&
    deliveryPrecedes(
      value.coverageGaps,
      sourceFor?.(value.requestId, value.channel) ?? value.channel,
      value.sequence,
    );
}

class InvalidEventLogTailResponseError extends Error {
  constructor(commandName: string) {
    super(`Command '${commandName}' returned an invalid response.`);
  }
}

/** A native invocation replied, but the reply could not establish tail ownership. */
export function isInvalidEventLogTailResponse(error: unknown): boolean {
  return error instanceof InvalidEventLogTailResponseError;
}

function isEventLogTailStatus(value: unknown): value is EvtxTailStatus {
  return isCommandRecord(value) &&
    typeof value.requestId === "string" && value.requestId.trim().length > 0 &&
    typeof value.channel === "string" && value.channel.trim().length > 0 &&
    isEventLogTailMode(value.mode) && typeof value.active === "boolean" &&
    isNonNegativeCommandCount(value.nextSequence) && isTailCoverage(value.coverageGaps);
}

function decodeEventLogTailStatus(value: unknown, commandName: string): EvtxTailStatus {
  if (!isEventLogTailStatus(value) ||
      (value.active && (value.mode === "unsupported" || commandName === "evtx_stop_tail"))) {
    throw new InvalidEventLogTailResponseError(commandName);
  }
  return value;
}

export async function expandEventLogSources(
  sources: EventLogSourceSelection[],
): Promise<EventLogSourceManifest> {
  return invokeCommand("evtx_expand_sources", {
    sources,
  });
}

export async function parseEventLogManifest(
  manifest: EventLogSourceManifest,
): Promise<EvtxParseResult> {
  return invokeCommand("evtx_parse_manifest", { manifest });
}

export async function clearEventLogChannel(
  channel: string,
  confirmed: boolean,
  remoteMachine: string | null,
): Promise<EvtxClearResponse> {
  const response = await invokeCommand("evtx_clear_channel", {
    channel,
    confirmed,
    remoteMachine,
  });
  if (response.channel !== channel) {
    return invalidCommandResponse("evtx_clear_channel");
  }
  return response;
}

function isEvtxSubsetIdDifference(value: unknown): boolean {
  return (
    value === null ||
    (isCommandRecord(value) &&
      isNonNegativeCommandCount(value.count) &&
      isStringArray(value.sample) &&
      value.sample.length <= value.count)
  );
}

function isEvtxSubsetFileResult(value: unknown): value is EvtxSubsetFileResult {
  return (
    isCommandRecord(value) &&
    hasCommandFields(value, {
      kind: (field) => field === "channel" || field === "file",
      sourcePath: (field) => typeof field === "string",
      fileName: (field) => typeof field === "string",
      outputPath: (field) => typeof field === "string",
      requestedRecords: isNonNegativeCommandCount,
      status: (field) => field === "exported" || field === "failed",
      exportedRecords: (field) =>
        field === null || isNonNegativeCommandCount(field),
      missing: isEvtxSubsetIdDifference,
      unrequested: isEvtxSubsetIdDifference,
      messagesArchived: (field) => typeof field === "boolean",
      error: (field) => field === null || typeof field === "string",
      warnings: isStringArray,
    })
  );
}

function hasConsistentSubsetCounts(file: EvtxSubsetFileResult): boolean {
  // All three counts come from the same read-back. The matched events must agree
  // whether counted from the request or from the file.
  const { exportedRecords, requestedRecords, missing, unrequested } = file;
  if (exportedRecords === null) return missing === null && unrequested === null;
  return (
    file.status === "exported" &&
    missing !== null && unrequested !== null &&
    missing.count <= requestedRecords && unrequested.count <= exportedRecords &&
    requestedRecords - missing.count === exportedRecords - unrequested.count
  );
}

function decodeEventLogSubsetResult(
  value: unknown,
  commandName: string,
): EvtxSubsetResult {
  const result = decodeRecordResponse<EvtxSubsetResult>(value, commandName, {
    folder: (field) => typeof field === "string",
    files: (field) => Array.isArray(field) && field.every(isEvtxSubsetFileResult),
  });
  return result;
}

function requestedSubsetCount(source: EvtxSubsetSourceRequest): number {
  const identities = new Set<string>();
  for (const { computer, channel, records } of source.recordGroups) {
    for (const { recordId: raw } of records) {
      // Mirror the native best-effort count for failed sources without rounding large IDs.
      const id = parseU64Text(raw);
      if (id === null || id === 0n) continue;
      identities.add(JSON.stringify([computer, channel, id.toString()]));
    }
  }
  return identities.size;
}

/**
 * Copies the given events out of live channels and `.evtx` files into new `.evtx` files in
 * `folder`, one per source. The files are raw copies and are not redacted. Windows only.
 */
export async function exportEventLogSubset(
  folder: string,
  sources: EvtxSubsetSourceRequest[],
): Promise<EvtxSubsetResult> {
  const result = await invokeCommand("evtx_export_subset", { folder, sources });
  // One file result per requested source, in request order. Anything else means the response does
  // not describe this request, and showing it would report files that were never asked for.
  if (
    result.folder !== folder ||
    result.files.length !== sources.length ||
    result.files.some(
      (file, index) =>
        !hasConsistentSubsetCounts(file) ||
        file.sourcePath !== sources[index].path ||
        file.kind !== sources[index].kind ||
        file.requestedRecords !== requestedSubsetCount(sources[index]),
    )
  ) {
    return invalidCommandResponse("evtx_export_subset");
  }
  return result;
}

export async function startEventLogTail(args: {
  channel: string;
  requestId: string;
  filter: EventQueryFilterSubset;
  remoteMachine: string | null;
}): Promise<EvtxTailStatus> {
  const commandName = "evtx_start_tail";
  const status = await invokeCommand(commandName, args);
  const source = args.remoteMachine ? `${args.remoteMachine}/${args.channel}` : args.channel;
  if (status.channel !== args.channel || status.requestId !== args.requestId ||
      status.nextSequence !== 0 || !deliveryPrecedes(status.coverageGaps, source, 0)) {
    throw new InvalidEventLogTailResponseError(commandName);
  }
  return status;
}

export async function stopEventLogTail(
  requestId: string,
  channel: string,
  source = channel,
): Promise<EvtxTailStatus> {
  const commandName = "evtx_stop_tail";
  const status = await invokeCommand(commandName, { requestId, channel });
  if (status.channel !== channel || status.requestId !== requestId ||
      !deliveryPrecedes(status.coverageGaps, source, status.nextSequence)) {
    throw new InvalidEventLogTailResponseError(commandName);
  }
  return status;
}

const DIAGNOSIS_COVERAGE_STATES = new Set([
  "covered",
  "unknown",
  "absent",
  "accessDenied",
  "capped",
  "skipped",
  "unsupported",
  "malformed",
  "parseFailed",
  "providerDescriptionUnavailable",
]);
const DIAGNOSIS_FINDING_CLASSES = new Set([
  "confirmedFailure",
  "likelyContributor",
  "symptom",
  "recovered",
  "contradictoryEvidence",
  "coverageGap",
  "unknown",
]);
const DIAGNOSIS_FINDING_SEVERITIES = new Set([
  "info",
  "warning",
  "error",
  "critical",
]);
const DIAGNOSIS_FINDING_CONFIDENCES = new Set([
  "unknown",
  "low",
  "medium",
  "high",
]);
const DIAGNOSIS_EVENT_FAMILIES = new Set([
  "autopilot",
  "esp",
  "mdmEnrollment",
  "configMgrClient",
  "other",
]);
const DIAGNOSIS_OVERVIEW_OUTCOMES = new Set([
  "confirmedFailure",
  "contradictoryEvidence",
  "symptomsOnly",
  "insufficientEvidence",
  "noFindings",
]);
const DIAGNOSIS_CORRELATION_BASES = new Set([
  "exactIdentifier",
  "candidateIdentifier",
  "timestampOnly",
]);
const DIAGNOSIS_CORRELATION_STATUSES = new Set([
  "exact",
  "candidate",
  "ambiguous",
  "coverageBlocked",
  "notCausal",
]);

const MAX_DIAGNOSIS_U64 = 18_446_744_073_709_551_615n;

function isDiagnosisRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isDiagnosisIdentityString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isDiagnosisU64Number(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    Number.isInteger(value) &&
    value >= 0
  );
}

function isDiagnosisInteger(value: unknown): value is number {
  return Number.isSafeInteger(value) && typeof value === "number" && value >= 0;
}
function isDiagnosisEvidence(value: unknown): value is DiagnosisEvidence {
  if (!isDiagnosisRecord(value) || typeof value.kind !== "string") return false;
  if (value.kind === "dsregcmdRaw") {
    return isDiagnosisIdentityString(value.value);
  }
  if (!isDiagnosisRecord(value.value)) return false;
  const evidence = value.value;
  switch (value.kind) {
    case "intune":
    case "esp":
      return (
        isDiagnosisIdentityString(evidence.evidenceId) &&
        isDiagnosisIdentityString(evidence.sourceArtifactId)
      );
    case "sccm":
      return (
        isDiagnosisIdentityString(evidence.artifactId) &&
        isDiagnosisIdentityString(evidence.entryId)
      );
    case "textLog":
      return (
        isDiagnosisIdentityString(evidence.source) &&
        isDiagnosisIdentityString(evidence.filePath) &&
        isDiagnosisInteger(evidence.lineNumber) &&
        evidence.lineNumber > 0 &&
        isDiagnosisInteger(evidence.entryId)
      );
    case "event": {
      if (
        !isDiagnosisIdentityString(evidence.source) ||
        !isDiagnosisIdentityString(evidence.provider) ||
        !isDiagnosisInteger(evidence.eventId) ||
        (evidence.inputRecordIndex !== null &&
          (!isDiagnosisInteger(evidence.inputRecordIndex) || evidence.inputRecordIndex > 0xffff_ffff)) ||
        !isDiagnosisU64Number(evidence.recordId)
      ) {
        return false;
      }
      const recordIdText = evidence.recordIdText;
      let normalizedRecordIdText: string | null = null;
      if (recordIdText !== undefined && recordIdText !== null) {
        if (
          !isDiagnosisIdentityString(recordIdText) ||
          !/^\d+$/.test(recordIdText.trim())
        ) {
          return false;
        }
        normalizedRecordIdText = recordIdText.trim();
        const numericRecordIdIsSafe = Number.isSafeInteger(evidence.recordId);
        const parsedRecordIdText = BigInt(normalizedRecordIdText);
        if (parsedRecordIdText > MAX_DIAGNOSIS_U64) {
          return false;
        }
        if (
          numericRecordIdIsSafe &&
          parsedRecordIdText !== BigInt(evidence.recordId)
        ) {
          return false;
        }
        if (
          !numericRecordIdIsSafe &&
          evidence.recordId !== Number(parsedRecordIdText)
        ) {
          return false;
        }
      } else if (!Number.isSafeInteger(evidence.recordId)) {
        return false;
      }
      return (
        (normalizedRecordIdText !== null
          ? !/^0+$/.test(normalizedRecordIdText)
          : evidence.recordId > 0) ||
        isDiagnosisIdentityString(evidence.fallbackIdentity)
      );
    }
    default:
      return false;
  }
}

function isDiagnosisEvidenceArray(
  value: unknown,
): value is DiagnosisEvidence[] {
  return Array.isArray(value) && value.every(isDiagnosisEvidence);
}

function isOptionalNullableString(value: unknown): boolean {
  return value === undefined || value === null || typeof value === "string";
}

function isOptionalNullableNumber(value: unknown): boolean {
  return (
    value === undefined ||
    value === null ||
    (typeof value === "number" && Number.isSafeInteger(value))
  );
}

function isDiagnosisCoverageGap(value: unknown): value is DiagnosisCoverageGap {
  if (!isDiagnosisRecord(value)) return false;
  return (
    isDiagnosisIdentityString(value.id) &&
    isDiagnosisIdentityString(value.source) &&
    typeof value.state === "string" &&
    DIAGNOSIS_COVERAGE_STATES.has(value.state) &&
    isDiagnosisIdentityString(value.detail) &&
    isDiagnosisEvidenceArray(value.evidence) &&
    (value.inputIndices === undefined ||
      (Array.isArray(value.inputIndices) &&
        value.inputIndices.every(
          (ordinal) =>
            typeof ordinal === "number" &&
            Number.isInteger(ordinal) &&
            ordinal >= 0 &&
            ordinal <= 0xffff_ffff,
        )))
  );
}

function isDiagnosisFinding(value: unknown): value is DiagnosisFinding {
  if (
    !isDiagnosisRecord(value) ||
    !isDiagnosisEvidenceArray(value.evidence) ||
    !isDiagnosisInteger(value.evidenceOmitted) ||
    !Array.isArray(value.coverageGaps)
  ) {
    return false;
  }
  const evidence = Array.isArray(value.evidence) ? value.evidence : [];
  const coverageGaps = Array.isArray(value.coverageGaps)
    ? value.coverageGaps
    : [];
  const hasSupportingData =
    value.class === "coverageGap"
      ? coverageGaps.length > 0
      : evidence.length > 0;
  return (
    isDiagnosisIdentityString(value.findingId) &&
    typeof value.class === "string" &&
    DIAGNOSIS_FINDING_CLASSES.has(value.class) &&
    typeof value.severity === "string" &&
    DIAGNOSIS_FINDING_SEVERITIES.has(value.severity) &&
    typeof value.confidence === "string" &&
    DIAGNOSIS_FINDING_CONFIDENCES.has(value.confidence) &&
    isDiagnosisIdentityString(value.title) &&
    typeof value.summary === "string" &&
    hasSupportingData &&
    value.coverageGaps.every(isDiagnosisCoverageGap) &&
    isStringArray(value.recommendedChecks)
  );
}

function isDiagnosisErrorToken(value: unknown): value is DiagnosisErrorToken {
  if (!isDiagnosisRecord(value)) return false;
  return (
    isDiagnosisIdentityString(value.raw) &&
    isOptionalNullableNumber(value.decimal) &&
    isOptionalNullableString(value.hex) &&
    typeof value.malformed === "boolean" &&
    typeof value.found === "boolean" &&
    isOptionalNullableString(value.description) &&
    isOptionalNullableString(value.category)
  );
}

function isDiagnosisEvent(value: unknown): value is EventDiagnosis {
  if (!isDiagnosisRecord(value)) return false;
  const evidence = value.evidence;
  const findings = value.findings;
  const errorTokens = value.errorTokens;
  return (
    isDiagnosisEvidenceArray(evidence) &&
    Array.isArray(evidence) &&
    evidence.length > 0 &&
    typeof value.family === "string" &&
    DIAGNOSIS_EVENT_FAMILIES.has(value.family) &&
    Array.isArray(findings) &&
    findings.every(isDiagnosisFinding) &&
    Array.isArray(errorTokens) &&
    errorTokens.every(isDiagnosisErrorToken)
  );
}

function isDiagnosisCorrelation(
  value: unknown,
): value is DiagnosisCorrelationEdge {
  if (!isDiagnosisRecord(value)) return false;
  return (
    isDiagnosisIdentityString(value.left) &&
    (value.right === null || isDiagnosisIdentityString(value.right)) &&
    typeof value.basis === "string" &&
    DIAGNOSIS_CORRELATION_BASES.has(value.basis) &&
    typeof value.status === "string" &&
    DIAGNOSIS_CORRELATION_STATUSES.has(value.status) &&
    isStringArray(value.candidateIds) &&
    value.candidateIds.every(isDiagnosisIdentityString) &&
    Array.isArray(value.evidence) &&
    value.evidence.every(
      (item) =>
        isDiagnosisRecord(item) &&
        isDiagnosisIdentityString(item.originId) &&
        isDiagnosisIdentityString(item.field) &&
        isDiagnosisIdentityString(item.value),
    )
  );
}

function isDiagnosisOverview(value: unknown): value is DiagnosisOverview {
  if (!isDiagnosisRecord(value)) return false;
  const count = (candidate: unknown): candidate is number =>
    typeof candidate === "number" &&
    Number.isSafeInteger(candidate) &&
    candidate >= 0;
  return (
    typeof value.outcome === "string" &&
    DIAGNOSIS_OVERVIEW_OUTCOMES.has(value.outcome) &&
    isDiagnosisIdentityString(value.headline) &&
    count(value.findingCount) &&
    count(value.actionableFindingCount) &&
    count(value.coverageGapCount) &&
    count(value.evidenceCount) &&
    count(value.correlationCount) &&
    count(value.errorTokenEventCount)
  );
}

function isDiagnosisSummary(value: unknown): value is DiagnosisSummary {
  if (!isDiagnosisRecord(value)) return false;
  const { findings, evidence, coverageGaps, correlations, events, overview } =
    value;
  if (
    !Array.isArray(findings) ||
    !findings.every(isDiagnosisFinding) ||
    !isDiagnosisEvidenceArray(evidence) ||
    !Array.isArray(coverageGaps) ||
    !coverageGaps.every(isDiagnosisCoverageGap) ||
    !Array.isArray(correlations) ||
    !correlations.every(isDiagnosisCorrelation) ||
    !Array.isArray(events) ||
    !events.every(isDiagnosisEvent) ||
    !isDiagnosisOverview(overview)
  ) {
    return false;
  }
  const actionableFindingPreviewCount = findings.filter(
    (finding) => finding.class !== "coverageGap",
  ).length;
  const errorTokenEventPreviewCount = events.filter(
    (event) => event.errorTokens.length > 0,
  ).length;
  return (
    overview.findingCount >= findings.length &&
    overview.actionableFindingCount >= actionableFindingPreviewCount &&
    overview.actionableFindingCount <= overview.findingCount &&
    overview.coverageGapCount >= coverageGaps.length &&
    overview.evidenceCount >= evidence.length &&
    overview.correlationCount >= correlations.length &&
    overview.errorTokenEventCount >= errorTokenEventPreviewCount
  );
}

function decodeDiagnosisSummary(
  value: unknown,
  commandName: string,
): DiagnosisSummary {
  if (!isDiagnosisSummary(value)) {
    throw new Error(`Command '${commandName}' returned an invalid response.`);
  }
  return value;
}

export type EventLogExportFormat =
  | "csv"
  | "tsv"
  | "json"
  | "xml"
  | "html"
  | "rawXml";

export interface EventLogExportSessionStatus {
  sessionId: string;
  nextSequence: number;
  receivedRecords: number;
  receivedBytes: number;
  expectedRecords: number;
}

export interface EventLogExportResult {
  sessionId: string;
  records: number;
  bytes: number;
}

const EVENT_LOG_SESSION_ID_MAX_BYTES = 128;
const sessionIdEncoder = new TextEncoder();

/**
 * Mirrors the Rust `validate_session_id` of both the analysis and the export session registries:
 * non-empty, at most 128 UTF-8 bytes, and no Unicode control character (`char::is_control`, the
 * Cc category: U+0000-U+001F and U+007F-U+009F).
 */
function isEventLogSessionId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    sessionIdEncoder.encode(value).length <= EVENT_LOG_SESSION_ID_MAX_BYTES &&
    !/[\u0000-\u001f\u007f-\u009f]/.test(value)
  );
}

function decodeEventLogExportSessionStatus(
  value: unknown,
  commandName: string,
): EventLogExportSessionStatus {
  const status = decodeRecordResponse<EventLogExportSessionStatus>(
    value,
    commandName,
    {
      sessionId: isEventLogSessionId,
      nextSequence: isNonNegativeCommandCount,
      receivedRecords: isNonNegativeCommandCount,
      receivedBytes: isNonNegativeCommandCount,
      expectedRecords: isNonNegativeCommandCount,
    },
  );
  if (status.receivedRecords > status.expectedRecords) {
    return invalidCommandResponse(commandName);
  }
  return status;
}

function decodeEventLogExportResult(
  value: unknown,
  commandName: string,
): EventLogExportResult {
  return decodeRecordResponse<EventLogExportResult>(value, commandName, {
    sessionId: isEventLogSessionId,
    records: isNonNegativeCommandCount,
    bytes: isNonNegativeCommandCount,
  });
}

export async function createEventLogExportSession(
  format: EventLogExportFormat,
  destination: string,
  sourcePaths: string[],
  expectedRecords: number,
  privacy: ExportPrivacy,
): Promise<EventLogExportSessionStatus> {
  return invokeCommand("evtx_create_export_session", {
    format,
    destination,
    sourcePaths,
    expectedRecords,
    privacy,
  });
}

export async function appendEventLogExportChunk(
  sessionId: string,
  sequence: number,
  payloadBase64: string,
): Promise<EventLogExportSessionStatus> {
  return invokeCommand("evtx_append_export_chunk", {
    sessionId,
    sequence,
    payloadBase64,
  });
}

export async function finalizeEventLogExportSession(
  sessionId: string,
): Promise<EventLogExportResult> {
  return invokeCommand("evtx_finalize_export_session", { sessionId });
}

export async function closeEventLogExportSession(
  sessionId: string,
): Promise<void> {
  await invokeCommand("evtx_close_export_session", { sessionId });
}

export interface EventLogAnalysisRecordInput {
  record: EvtxRecord;
  originalSerializedBytes: number | null;
  messageOmitted?: true;
  /** XML-confirmed hint that can only weaken a projected enrollment match. */
  projectedEnrollmentId?: string;
}

export interface EventLogAnalysisLogEntryInput {
  entry: LogEntry;
  originalSerializedBytes: number | null;
  messageOmitted?: true;
}

// Keep an unsafe numeric ID in the u64 transport range while the optional text field carries its
// exact identity (or its malformed decimal text) for Rust diagnosis validation.
const DIAGNOSIS_UNSAFE_EVENT_RECORD_ID_FALLBACK = Number.MAX_SAFE_INTEGER + 1;

export function eventLogAnalysisRecordForTransport(
  record: EvtxRecord,
): EvtxRecord {
  const numericId = record.eventRecordId;
  if (
    typeof numericId !== "number" ||
    !Number.isFinite(numericId) ||
    !Number.isInteger(numericId) ||
    numericId < 0
  ) {
    throw new Error("EventRecordID must be a non-negative integer.");
  }
  const textId = record.eventRecordIdText?.trim() ?? "";
  const textIsDecimal = textId.length > 0 && /^\d+$/.test(textId);
  const decimalText = textIsDecimal ? BigInt(textId) : null;
  if (
    decimalText !== null &&
    !Number.isSafeInteger(numericId) &&
    decimalText <= BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    throw new Error(
      "EventRecordID text must preserve an unsafe numeric identity.",
    );
  }
  const eventRecordId = Number.isSafeInteger(numericId)
    ? numericId
    : DIAGNOSIS_UNSAFE_EVENT_RECORD_ID_FALLBACK;
  return eventRecordId === numericId ? record : { ...record, eventRecordId };
}

function transportDiagnosisRecords(
  records: EventLogAnalysisRecordInput[],
): EventLogAnalysisRecordInput[] {
  return records.map(({ record, ...input }) => ({
    record: eventLogAnalysisRecordForTransport(record),
    ...input,
  }));
}

export interface EventLogAnalysisSessionStatus {
  sessionId: string;
  revision: number;
  totalItems: number;
  eventItems: number;
  logItems: number;
  totalUnplaced: number;
  totalEdges: number;
  totalCoverageGaps: number;
  finalized: boolean;
}

export interface EventLogAnalysisTimelinePage extends Omit<
  EventLogAnalysisSessionStatus,
  "finalized"
> {
  offset: number;
  nextOffset: number | null;
  serializedBytes: number;
  items: TimelineItem[];
  unplacedPreview: UnplacedItem[];
  edgesPreview: TimelineCorrelationEdge[];
  coverageGapsPreview: TimelineCoverageGap[];
  /** Source-only evidence on the first page. Null means coverage is unknown. */
  coverageGapSources: EventLogAnalysisCoverageGapSources | null;
}

export interface EventLogAnalysisCoverageGapSources {
  sources: Pick<TimelineCoverageGap, "source">[];
  totalSources: number;
}

export interface EventLogAnalysisTimelineWindow {
  sessionId: string;
  revision: number;
  startMs: number;
  endMs: number;
  /** Timeline offset of the first item at or after `startMs`. */
  offset: number;
  /** Timeline offset of the first in-window item that was left out, or null. */
  nextOffset: number | null;
  totalItems: number;
  /** Every item inside the closed window, returned or not. */
  windowItems: number;
  /** All in-window items strictly before the midpoint, including omitted items. */
  windowItemsBeforeCenter: number;
  omittedItems: number;
  items: TimelineItem[];
  serializedBytes: number;
}

/** Origin IDs per request and combined hits and misses per reply. */
export const EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE = 10_000;

export interface EventLogAnalysisTimelineOrigins {
  sessionId: string;
  revision: number;
  offset: number;
  occurrenceOffset: number;
  /** Position in this same request's originIds, or null when exhausted. */
  nextOffset: number | null;
  /** Timeline occurrences already returned for the origin at nextOffset. */
  nextOccurrenceOffset: number;
  items: TimelineItem[];
  notFoundIds: string[];
  omittedBy: "rows" | "bytes" | null;
  serializedBytes: number;
}

export interface EventLogAnalysisEdgePage {
  sessionId: string;
  revision: number;
  offset: number;
  nextOffset: number | null;
  totalEdges: number;
  edges: TimelineCorrelationEdge[];
  serializedBytes: number;
}

export const EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT = 8 * 1024 * 1024;
const EVENT_LOG_ANALYSIS_GAP_SOURCE_LIMIT = 5_000;
const EVENT_LOG_ANALYSIS_GAP_SOURCE_BYTE_LIMIT = 512 * 1024;

function analysisCount(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new InvalidCommandResponseError(`Invalid event-log analysis response: ${path}`);
  }
  return value;
}

function analysisPageSerializedBytes(value: unknown): number {
  const count = analysisCount(value, "page.serializedBytes");
  if (count === 0 || count > EVENT_LOG_ANALYSIS_PAGE_BYTE_LIMIT) {
    throw new InvalidCommandResponseError(
      "Invalid event-log analysis response: page.serializedBytes",
    );
  }
  return count;
}

function analysisRecord(value: unknown, path: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new InvalidCommandResponseError(`Invalid event-log analysis response: ${path}`);
  }
  return value as Record<string, unknown>;
}

function decodeEventLogAnalysisSessionStatus(
  value: unknown,
): EventLogAnalysisSessionStatus {
  const status = analysisRecord(value, "status");
  const sessionId = analysisSessionId(status.sessionId, "status.sessionId");
  if (typeof status.finalized !== "boolean") {
    throw new Error("Invalid event-log analysis response: status.finalized");
  }
  return {
    sessionId,
    revision: analysisCount(status.revision, "status.revision"),
    totalItems: analysisCount(status.totalItems, "status.totalItems"),
    eventItems: analysisCount(status.eventItems, "status.eventItems"),
    logItems: analysisCount(status.logItems, "status.logItems"),
    totalUnplaced: analysisCount(status.totalUnplaced, "status.totalUnplaced"),
    totalEdges: analysisCount(status.totalEdges, "status.totalEdges"),
    totalCoverageGaps: analysisCount(
      status.totalCoverageGaps,
      "status.totalCoverageGaps",
    ),
    finalized: status.finalized,
  };
}

function decodeEventLogAnalysisCoverageGapSources(
  value: unknown,
  totalCoverageGaps: number | null,
): EventLogAnalysisCoverageGapSources | null {
  if (value === null || typeof value !== "object") return null;
  const { sources, totalSources } = value as { sources?: unknown; totalSources?: unknown };
  if (
    !Array.isArray(sources) ||
    sources.length > EVENT_LOG_ANALYSIS_GAP_SOURCE_LIMIT ||
    typeof totalSources !== "number" ||
    !Number.isSafeInteger(totalSources) ||
    totalSources < sources.length ||
    (totalCoverageGaps !== null &&
      (totalSources > totalCoverageGaps || (totalCoverageGaps > 0 && totalSources === 0)))
  ) {
    return null;
  }
  const names = new Set<string>();
  let remaining = EVENT_LOG_ANALYSIS_GAP_SOURCE_BYTE_LIMIT;
  for (const row of sources as unknown[]) {
    if (row === null || typeof row !== "object" || !("source" in row) || Object.keys(row).length !== 1) return null;
    const { source } = row;
    if (typeof source !== "string" || source.length === 0 || source.length > remaining || names.has(source)) return null;
    // UTF-16 length is a lower bound on serialized UTF-8 bytes.
    remaining -= source.length;
    names.add(source);
  }
  // The initial budget covers the array. A continuation includes its envelope.
  const json = JSON.stringify(totalCoverageGaps === null ? value : sources);
  if (json.length > EVENT_LOG_ANALYSIS_GAP_SOURCE_BYTE_LIMIT ||
      sessionIdEncoder.encode(json).byteLength > EVENT_LOG_ANALYSIS_GAP_SOURCE_BYTE_LIMIT) return null;
  return { sources: Array.from(names, (source) => ({ source })), totalSources };
}

export interface EventLogAnalysisGapSourcePage extends EventLogAnalysisCoverageGapSources {
  sessionId: string;
  revision: number;
  offset: number;
}

function decodeEventLogAnalysisGapSourcePage(value: unknown): EventLogAnalysisGapSourcePage {
  const page = analysisRecord(value, "gapSourcePage");
  const sessionId = analysisSessionId(page.sessionId, "gapSourcePage.sessionId");
  const revision = analysisCount(page.revision, "gapSourcePage.revision");
  const offset = analysisCount(page.offset, "gapSourcePage.offset");
  const evidence = Object.keys(page).length === 5
    ? decodeEventLogAnalysisCoverageGapSources(page, null)
    : null;
  if (!evidence || evidence.sources.length === 0 || offset > evidence.totalSources - evidence.sources.length) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: gapSourcePage.sources");
  }
  return { sessionId, revision, offset, ...evidence };
}

function decodeEventLogAnalysisTimelinePage(
  value: unknown,
): EventLogAnalysisTimelinePage {
  const page = analysisRecord(value, "page");
  const sessionId = analysisSessionId(page.sessionId, "page.sessionId");
  if (
    !Array.isArray(page.items) ||
    !Array.isArray(page.unplacedPreview) ||
    !Array.isArray(page.edgesPreview) ||
    !Array.isArray(page.coverageGapsPreview)
  ) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: page.previews");
  }
  let timeline: ReturnType<typeof assertUnifiedTimelineShape>;
  try {
    // Native selection reserves 4 KiB and charges each wire row plus one separator.
    // Count before decoding can drop optional fields or supply defaults.
    let remaining = 512 * 1024 - 4_096;
    for (const rows of [page.unplacedPreview, page.edgesPreview, page.coverageGapsPreview]) {
      for (const row of rows) {
        remaining -= sessionIdEncoder.encode(JSON.stringify(row)).byteLength + 1;
        if (remaining < 0) {
          throw new Error("Invalid event-log analysis response: page.previews");
        }
      }
    }
    timeline = assertUnifiedTimelineShape({
      items: page.items,
      unplaced: page.unplacedPreview,
      edges: page.edgesPreview,
      coverageGaps: page.coverageGapsPreview,
    });
  } catch (error) {
    throw new InvalidCommandResponseError(
      error instanceof Error ? error.message : "Invalid event-log analysis response: page.timeline",
    );
  }
  const offset = analysisCount(page.offset, "page.offset");
  const totalItems = analysisCount(page.totalItems, "page.totalItems");
  const nextOffset =
    page.nextOffset === null
      ? null
      : analysisCount(page.nextOffset, "page.nextOffset");
  const consumedOffset = offset + timeline.items.length;
  const totalCoverageGaps = analysisCount(page.totalCoverageGaps, "page.totalCoverageGaps");
  if (
    consumedOffset > totalItems ||
    (offset < totalItems && timeline.items.length === 0) ||
    (consumedOffset < totalItems && nextOffset !== consumedOffset) ||
    (consumedOffset >= totalItems && nextOffset !== null)
  ) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: page.nextOffset");
  }
  return {
    sessionId,
    revision: analysisCount(page.revision, "page.revision"),
    offset,
    nextOffset,
    serializedBytes: analysisPageSerializedBytes(page.serializedBytes),
    totalItems,
    eventItems: analysisCount(page.eventItems, "page.eventItems"),
    logItems: analysisCount(page.logItems, "page.logItems"),
    totalUnplaced: analysisCount(page.totalUnplaced, "page.totalUnplaced"),
    totalEdges: analysisCount(page.totalEdges, "page.totalEdges"),
    totalCoverageGaps,
    items: timeline.items,
    unplacedPreview: timeline.unplaced,
    edgesPreview: timeline.edges,
    coverageGapsPreview: timeline.coverageGaps,
    coverageGapSources: offset === 0
      ? decodeEventLogAnalysisCoverageGapSources(page.coverageGapSources, totalCoverageGaps)
      : null,
  };
}

function analysisInteger(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new InvalidCommandResponseError(`Invalid event-log analysis response: ${path}`);
  }
  return value;
}

function analysisSessionId(value: unknown, path: string): string {
  if (!isEventLogSessionId(value)) {
    throw new InvalidCommandResponseError(`Invalid event-log analysis response: ${path}`);
  }
  return value;
}

function decodeEventLogAnalysisTimelineWindow(
  value: unknown,
): EventLogAnalysisTimelineWindow {
  const window = analysisRecord(value, "window");
  const sessionId = analysisSessionId(window.sessionId, "window.sessionId");
  if (!Array.isArray(window.items)) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: window.items");
  }
  let items: EventLogAnalysisTimelineWindow["items"];
  try {
    items = assertUnifiedTimelineShape({
      items: window.items,
      unplaced: [],
      edges: [],
      coverageGaps: [],
    }).items;
  } catch {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: window.items");
  }
  const startMs = analysisInteger(window.startMs, "window.startMs");
  const endMs = analysisInteger(window.endMs, "window.endMs");
  const offset = analysisCount(window.offset, "window.offset");
  const totalItems = analysisCount(window.totalItems, "window.totalItems");
  const windowItems = analysisCount(window.windowItems, "window.windowItems");
  const windowItemsBeforeCenter = analysisCount(
    window.windowItemsBeforeCenter,
    "window.windowItemsBeforeCenter",
  );
  const omittedItems = analysisCount(
    window.omittedItems,
    "window.omittedItems",
  );
  const nextOffset =
    window.nextOffset === null
      ? null
      : analysisCount(window.nextOffset, "window.nextOffset");
  const consumedOffset = offset + items.length;
  if (
    startMs > endMs ||
    offset + windowItems > totalItems ||
    items.length + omittedItems !== windowItems ||
    windowItemsBeforeCenter > windowItems ||
    items.some(
      (item, index) =>
        item.timestampMs < startMs ||
        item.timestampMs > endMs ||
        (item.timestampMs - startMs < endMs - item.timestampMs) !==
          (index < windowItemsBeforeCenter),
    ) ||
    (omittedItems > 0 && nextOffset !== consumedOffset) ||
    (omittedItems === 0 && nextOffset !== null) ||
    (windowItems > 0 && items.length === 0)
  ) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: window.nextOffset");
  }
  return {
    sessionId,
    revision: analysisCount(window.revision, "window.revision"),
    startMs,
    endMs,
    offset,
    nextOffset,
    totalItems,
    windowItems,
    windowItemsBeforeCenter,
    omittedItems,
    items,
    serializedBytes: analysisPageSerializedBytes(window.serializedBytes),
  };
}

function decodeEventLogAnalysisTimelineOrigins(
  value: unknown,
): EventLogAnalysisTimelineOrigins {
  const page = analysisRecord(value, "originPage");
  const { notFoundIds, omittedBy } = page;
  if (
    !Array.isArray(page.items) ||
    !Array.isArray(notFoundIds) ||
    notFoundIds.some((id) => typeof id !== "string" || id.length === 0) ||
    page.items.length + notFoundIds.length > EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE
  ) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: originPage results");
  }
  let items: EventLogAnalysisTimelineOrigins["items"];
  try {
    items = assertUnifiedTimelineShape({
      items: page.items, unplaced: [], edges: [], coverageGaps: [],
    }).items;
  } catch {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: originPage.items");
  }
  const nextOffset = page.nextOffset === null
    ? null
    : analysisCount(page.nextOffset, "originPage.nextOffset");
  const nextOccurrenceOffset = analysisCount(
    page.nextOccurrenceOffset, "originPage.nextOccurrenceOffset",
  );
  if (
    (omittedBy !== null && omittedBy !== "rows" && omittedBy !== "bytes") ||
    (nextOffset === null) !== (omittedBy === null) ||
    (nextOffset === null && nextOccurrenceOffset !== 0)
  ) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: originPage continuation");
  }
  return {
    sessionId: analysisSessionId(page.sessionId, "originPage.sessionId"),
    revision: analysisCount(page.revision, "originPage.revision"),
    offset: analysisCount(page.offset, "originPage.offset"),
    occurrenceOffset: analysisCount(page.occurrenceOffset, "originPage.occurrenceOffset"),
    nextOffset,
    nextOccurrenceOffset,
    items,
    notFoundIds,
    omittedBy,
    serializedBytes: analysisPageSerializedBytes(page.serializedBytes),
  };
}

function decodeEventLogAnalysisEdgePage(
  value: unknown,
): EventLogAnalysisEdgePage {
  const page = analysisRecord(value, "edgePage");
  const sessionId = analysisSessionId(page.sessionId, "edgePage.sessionId");
  if (!Array.isArray(page.edges)) {
    throw new Error("Invalid event-log analysis response: edgePage.edges");
  }
  const edges = assertUnifiedTimelineShape({
    items: [],
    unplaced: [],
    edges: page.edges,
    coverageGaps: [],
  }).edges;
  const offset = analysisCount(page.offset, "edgePage.offset");
  const totalEdges = analysisCount(page.totalEdges, "edgePage.totalEdges");
  const nextOffset =
    page.nextOffset === null
      ? null
      : analysisCount(page.nextOffset, "edgePage.nextOffset");
  const consumedOffset = offset + edges.length;
  if (
    consumedOffset > totalEdges ||
    (offset < totalEdges && edges.length === 0) ||
    (consumedOffset < totalEdges && nextOffset !== consumedOffset) ||
    (consumedOffset >= totalEdges && nextOffset !== null)
  ) {
    throw new Error("Invalid event-log analysis response: edgePage.nextOffset");
  }
  return {
    sessionId,
    revision: analysisCount(page.revision, "edgePage.revision"),
    offset,
    nextOffset,
    totalEdges,
    edges,
    serializedBytes: analysisPageSerializedBytes(page.serializedBytes),
  };
}

export async function createEventLogAnalysisSession(): Promise<EventLogAnalysisSessionStatus> {
  return invokeCommand("evtx_create_analysis_session");
}

export async function appendEventLogAnalysisChunk(
  sessionId: string,
  records: EventLogAnalysisRecordInput[] = [],
  entries: EventLogAnalysisLogEntryInput[] = [],
): Promise<EventLogAnalysisSessionStatus> {
  return invokeCommand("evtx_append_analysis_chunk", {
    sessionId,
    records: transportDiagnosisRecords(records),
    entries,
  });
}

export async function finalizeEventLogAnalysisSession(
  sessionId: string,
): Promise<EventLogAnalysisSessionStatus> {
  return invokeCommand("evtx_finalize_analysis_session", { sessionId });
}

export async function queryEventLogAnalysisTimeline(
  sessionId: string,
  offset: number,
  limit: number,
): Promise<EventLogAnalysisTimelinePage> {
  return invokeCommand("evtx_query_analysis_timeline", {
    sessionId,
    offset,
    limit,
  });
}

/**
 * Timeline items with `startMs <= timestampMs <= endMs`, in timeline order, byte-bounded like a
 * page. `omittedItems` counts in-window items left out and `nextOffset` is the timeline offset of
 * the first of them.
 *
 * To continue a truncated window, loop: set `remaining = omittedItems` and `offset = nextOffset`;
 * while `remaining > 0`, call `queryEventLogAnalysisTimeline(sessionId, offset,
 * Math.min(limit, remaining))`, subtract the number of rows it returned from `remaining`, and
 * continue from that page's `nextOffset`. The byte budget can cut a page short, so this can take
 * more than one call. Never re-window from the last returned timestamp: rows tied on that
 * timestamp would be repeated or dropped.
 */
export async function queryEventLogAnalysisTimelineWindow(
  sessionId: string,
  startMs: number,
  endMs: number,
  limit: number,
): Promise<EventLogAnalysisTimelineWindow> {
  return invokeCommand("evtx_query_analysis_timeline_window", {
    sessionId,
    startMs,
    endMs,
    limit,
  });
}

/** Check a decoded page against the ID range consumed by OriginIndex::page. */
export function originPageMatchesRequest(
  page: EventLogAnalysisTimelineOrigins,
  originIds: readonly string[],
  offset: number,
  occurrenceOffset: number,
): boolean {
  const { nextOffset, nextOccurrenceOffset, items, notFoundIds } = page;
  const end = nextOffset ?? originIds.length;
  if (
    page.offset !== offset || page.occurrenceOffset !== occurrenceOffset ||
    originIds.length > EVENT_LOG_ANALYSIS_ORIGIN_ID_BATCH_SIZE ||
    ![offset, occurrenceOffset, end, nextOccurrenceOffset].every(
      (n) => isNonNegativeCommandCount(n) && n <= 0xffff_ffff,
    ) ||
    offset > end || (offset === originIds.length && occurrenceOffset !== 0) ||
    (nextOffset === null
      ? nextOccurrenceOffset !== 0
      : end >= originIds.length || items.length + notFoundIds.length === 0)
  ) return false;

  // Rust skips repeated IDs, including those seen before this page. Both
  // output arrays retain request order, with adjacent hits for each ID.
  const seen = new Set(originIds.slice(0, offset));
  const hits = items.map(({ origin }) => timelineOriginId(origin));
  let row = 0;
  let miss = 0;
  for (let i = offset; i < originIds.length && i <= end; i++) {
    const id = originIds[i];
    const skipped = i === offset ? occurrenceOffset : 0;
    if (seen.has(id)) {
      if (skipped !== 0 || i === nextOffset) return false;
      continue;
    }
    seen.add(id);
    const start = row;
    while (row < hits.length && hits[row] === id) row++;
    if (i === nextOffset) {
      // The cursor names the first occurrence still outstanding for this ID.
      if (nextOccurrenceOffset !== skipped + (row - start)) return false;
    } else if (row === start) {
      if (skipped !== 0 || notFoundIds[miss] !== id) return false;
      miss++;
    }
  }
  return row === hits.length && miss === notFoundIds.length;
}

/** Placed origin matches and explicit misses, bounded to the supplied analysis revision. */
export async function queryEventLogAnalysisTimelineOrigins(
  sessionId: string,
  revision: number,
  originIds: readonly string[],
  offset: number,
  occurrenceOffset: number,
): Promise<EventLogAnalysisTimelineOrigins> {
  const requestedIds = [...originIds];
  const page = await invokeCommand("evtx_query_analysis_timeline_origins", {
    sessionId,
    revision,
    originIds: requestedIds,
    offset,
    occurrenceOffset,
  });
  if (
    page.sessionId !== sessionId || page.revision !== revision ||
    !originPageMatchesRequest(page, requestedIds, offset, occurrenceOffset)
  ) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: originPage request mismatch");
  }
  return page;
}

export async function queryEventLogAnalysisGapSources(
  sessionId: string,
  revision: number,
  offset: number,
): Promise<EventLogAnalysisGapSourcePage> {
  const page = await invokeCommand("evtx_query_analysis_gap_sources", { sessionId, revision, offset });
  if (page.sessionId !== sessionId || page.revision !== revision || page.offset !== offset) {
    throw new InvalidCommandResponseError("Invalid event-log analysis response: gapSourcePage request mismatch");
  }
  return page;
}

/** Every correlation edge of a finalized session, `limit` edges at a time. */
export async function queryEventLogAnalysisEdges(
  sessionId: string,
  offset: number,
  limit: number,
): Promise<EventLogAnalysisEdgePage> {
  const page = await invokeCommand("evtx_query_analysis_edges", {
    sessionId,
    offset,
    limit,
  });
  if (page.offset !== Math.min(offset, page.totalEdges)) {
    throw new Error("Invalid event-log analysis response: edgePage.offset");
  }
  return page;
}

export { EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT };

function diagnosisCoverageGapsForTransport(
  coverageGaps: EvtxCoverageGap[],
): EvtxCoverageGap[] {
  return projectDiagnosisCoverageGaps(coverageGaps).gaps;
}

export async function diagnoseEventLogAnalysisSession(
  sessionId: string,
  coverageGaps: EvtxCoverageGap[] = [],
): Promise<DiagnosisSummary> {
  const commandName = "evtx_diagnose_analysis_session";
  return invokeCommand(commandName, {
    sessionId,
    coverageGaps: diagnosisCoverageGapsForTransport(coverageGaps),
  });
}

export interface EventLogAnalysisReportInput {
  sessionId: string;
  revision: number;
  totalEdges: number;
  inputOrdinals: number[];
  scope: {
    sourceMode: "live" | "files" | "remote";
    window: [number, number] | null;
    eventSince?: number;
    filters: ("channel" | "level" | "eventId" | "search" | "quickFilter" | "recordScope")[];
  };
  coverageGaps: EvtxCoverageGap[];
}

export async function renderEventLogAnalysisReport(
  input: EventLogAnalysisReportInput,
  signal?: AbortSignal,
): Promise<string> {
  signal?.throwIfAborted();
  const { sessionId, revision, totalEdges, inputOrdinals, coverageGaps } = input;
  const { sourceMode, window, eventSince, filters } = input.scope;
  if (eventSince !== undefined && !Number.isSafeInteger(eventSince)) {
    throw new Error("Invalid report event boundary");
  }
  if (!Number.isSafeInteger(totalEdges) || totalEdges < 0) {
    throw new Error("Invalid report edge count");
  }
  // A later observation can invalidate a link on an earlier page. The edge
  // decoder enforces forward progress and validates the continuation offset.
  const edges: TimelineCorrelationEdge[] = [];
  while (edges.length < totalEdges) {
    const page = await queryEventLogAnalysisEdges(sessionId, edges.length, 1_000);
    signal?.throwIfAborted();
    if (
      page.sessionId !== sessionId || page.revision !== revision ||
      page.totalEdges !== totalEdges || page.offset !== edges.length
    ) {
      throw new Error("Analysis changed while preparing the report");
    }
    edges.push(...page.edges);
  }
  return invokeCommand("evtx_render_analysis_report", {
    sessionId,
    revision,
    inputOrdinals,
    scope: {
      sourceMode, window, filters,
      ...(eventSince === undefined ? {} : { eventSince }),
      chains: buildReportChains(edges),
    },
    coverageGaps: diagnosisCoverageGapsForTransport(coverageGaps),
  });
}

export async function writeEventLogMarkdownReport(
  path: string,
  contents: string,
  sourcePaths: readonly string[],
): Promise<void> {
  return invokeCommand("evtx_write_markdown_report", { path, contents, sourcePaths });
}

export async function closeEventLogAnalysisSession(
  sessionId: string,
): Promise<void> {
  await invokeCommand("evtx_close_analysis_session", { sessionId });
}

export async function inspectEvidenceBundle(
  path: string,
): Promise<EvidenceBundleDetails> {
  return invokeCommand("inspect_evidence_bundle", {
    path,
  });
}

export async function inspectEvidenceArtifact(
  path: string,
  intakeKind: EvidenceArtifactIntakeKind,
  originPath?: string | null,
): Promise<EvidenceArtifactPreview> {
  return invokeCommand("inspect_evidence_artifact", {
    path,
    intakeKind,
    originPath: originPath ?? null,
  });
}

export async function parseRegistryFile(
  path: string,
): Promise<RegistryParseResult> {
  return invokeCommand("parse_registry_file", { path });
}

export async function getKnownLogSources(): Promise<KnownSourceMetadata[]> {
  return invokeCommand("get_known_log_sources");
}

export async function openLogSourceFile(
  source: LogSource,
): Promise<ParseResult> {
  if (source.kind === "file") {
    return openLogFile(source.path);
  }

  if (source.kind === "known" && source.pathKind === "file") {
    return openLogFile(source.defaultPath);
  }

  throw new Error(
    `Source kind '${source.kind}' does not resolve to a single file path.`,
  );
}

export async function listLogSourceFolder(
  source: LogSource,
): Promise<FolderListingResult> {
  if (source.kind === "folder") {
    return listLogFolder(source.path);
  }

  if (source.kind === "known" && source.pathKind === "folder") {
    return listLogFolder(source.defaultPath);
  }

  throw new Error(
    `Source kind '${source.kind}' does not resolve to a folder path.`,
  );
}

export async function openLogFolderAggregate(
  path: string,
): Promise<AggregateParseResult> {
  return invokeCommand("open_log_folder_aggregate", {
    path,
  });
}

export async function openLogSourceFolderAggregate(
  source: LogSource,
): Promise<AggregateParseResult> {
  if (source.kind === "folder") {
    return openLogFolderAggregate(source.path);
  }

  if (source.kind === "known" && source.pathKind === "folder") {
    return openLogFolderAggregate(source.defaultPath);
  }

  throw new Error(
    `Source kind '${source.kind}' does not resolve to a folder path.`,
  );
}

export type TailWatchControl = FirewallControlToken | number;
export type TailWatchStart =
  | { firewallControl: FirewallControlToken }
  | { ordinaryWatchEpoch: number; ordinaryTailSeed: string; replayFromStart?: true };

export async function allocateTailWatchEpoch(): Promise<number> {
  return invokeCommand("allocate_tail_watch_epoch");
}

function tailWatchArgs(control: TailWatchControl) {
  return typeof control === "number"
    ? { ordinaryWatchEpoch: control }
    : { firewallControl: control };
}

export async function startTail(
  path: string,
  start: TailWatchStart,
): Promise<void> {
  return invokeCommand("start_tail", { path, ...start });
}

export async function stopTail(path: string, control: TailWatchControl): Promise<void> {
  return invokeCommand("stop_tail", { path, ...tailWatchArgs(control) });
}

export async function pauseTail(path: string, control: TailWatchControl): Promise<void> {
  return invokeCommand("pause_tail", { path, ...tailWatchArgs(control) });
}

export async function resumeTail(path: string, control: TailWatchControl): Promise<void> {
  return invokeCommand("resume_tail", { path, ...tailWatchArgs(control) });
}

export async function analyzeIntuneLogs(
  path: string,
  requestId: string,
  options?: AnalyzeIntuneLogsOptions & { graphApiEnabled?: boolean },
): Promise<IntuneAnalysisResult> {
  return invokeCommand("analyze_intune_logs", {
    path,
    requestId,
    includeLiveEventLogs: options?.includeLiveEventLogs ?? false,
    graphApiEnabled: options?.graphApiEnabled ?? false,
  });
}

export async function analyzeSysmonLogs(
  path: string,
  requestId: string,
  options?: { includeLiveEventLogs?: boolean },
): Promise<SysmonAnalysisResult> {
  return invokeCommand("analyze_sysmon_logs", {
    path,
    requestId,
    includeLiveEventLogs: options?.includeLiveEventLogs ?? false,
  });
}

export async function analyzeDeploymentFolder(
  folderPath: string,
): Promise<DeploymentAnalysisResult> {
  return invokeCommand("analyze_deployment_folder", { folderPath });
}

export async function analyzeDsregcmd(
  input: string,
  bundlePath?: string | null,
): Promise<DsregcmdAnalysisResult> {
  return invokeCommand("analyze_dsregcmd", {
    input,
    bundlePath: bundlePath ?? null,
  });
}

export async function captureDsregcmd(): Promise<DsregcmdCaptureResult> {
  return invokeCommand("capture_dsregcmd");
}

export async function inspectPathKind(
  path: string,
): Promise<"file" | "folder" | "unknown"> {
  return invokeCommand("inspect_path_kind", {
    path,
  });
}

export async function writeTextOutputFile(
  path: string,
  contents: string,
): Promise<void> {
  return invokeCommand("write_text_output_file", { path, contents });
}

export async function loadDsregcmdSource(
  kind: "file" | "folder",
  path: string,
): Promise<DsregcmdResolvedSource> {
  return invokeCommand("load_dsregcmd_source", {
    kind,
    path,
  });
}

/**
 * Project raw `dsregcmd /status` text.
 *
 * The workspace has to hold the capture text to display it and to hand it back
 * for analysis, so this one egress path has no projected value upstream to
 * route through; it asks the backend for the projection of the text rather than
 * masking at the copy call site (issue #556). Every other thing the workspace
 * copies is already projected by the parser crate before it arrives.
 */
export async function redactDsregcmdStatusText(input: string): Promise<string> {
  return invokeCommand("redact_dsregcmd_status_text", { input });
}

/**
 * Project a capture bundle into the copy that may leave the machine.
 *
 * The working bundle is the analyzer's input and stays raw; this writes the
 * projected copy under `destinationRoot` and returns where it went. The
 * projection itself belongs to the backend, so the classification is the one
 * the analysis path uses rather than a second list kept here (issue #628).
 */
export async function exportDsregcmdShareableBundle(
  bundlePath: string,
  destinationRoot: string,
  expected: {
    rawInput: string;
    evidenceFilePath: string;
    result: DsregcmdAnalysisResult;
  },
): Promise<DsregcmdShareableBundle> {
  return invokeCommand("export_dsregcmd_shareable_bundle", {
    bundlePath,
    destinationRoot,
    expected,
  });
}

export async function getInitialFilePaths(): Promise<string[]> {
  return invokeCommand("get_initial_file_paths");
}

/**
 * Takes the file paths a second launch handed to the running window.
 *
 * The paths wait in the backend until claimed, so a launch detected before the
 * window was listening is still opened when the window claims. Claiming clears
 * them, so an announced launch cannot be opened twice.
 */
export async function takeSecondLaunchPaths(): Promise<string[]> {
  return invokeCommand("take_second_launch_paths");
}

export async function getInitialWorkspace(): Promise<WorkspaceId | null> {
  return invokeCommand("get_initial_workspace");
}

// --- Application-wide elevation ---

export async function getAppElevationState(): Promise<AppElevationState> {
  return invokeCommand("get_app_elevation_state");
}

export async function restartAsAdministrator(
  request: ElevationRequest,
): Promise<RelaunchResult> {
  return invokeCommand("restart_as_administrator", {
    request,
  });
}

/**
 * Claim the single-use restore ticket this process was started with.
 *
 * Returns null for every unusable case — no ticket, expired, malformed, or
 * already consumed — because a failed restore must never stop the app starting.
 */
export async function getInitialElevationRestore(): Promise<RestoreTicket | null> {
  return invokeCommand("get_initial_elevation_restore");
}

export async function getAvailableWorkspaces(): Promise<WorkspaceId[]> {
  return invokeCommand("get_available_workspaces");
}

export async function discoverSccmEnvironment(): Promise<SccmEnvironmentDiscovery> {
  return invokeCommand("discover_sccm_environment");
}

export async function captureSccmDiagnostics(): Promise<SccmCaptureResult> {
  return invokeCommand("capture_sccm_diagnostics");
}

export async function authorizeSccmAdvancedCapture(
  request: SccmAdvancedCaptureAuthorizationRequest,
): Promise<SccmAdvancedCaptureCapability> {
  return invokeCommand("authorize_sccm_advanced_capture", { request });
}

export async function captureSccmAdvancedDiagnostics(
  capabilityHandle: string,
): Promise<SccmCaptureResult> {
  return invokeCommand("capture_sccm_advanced_diagnostics", {
    capabilityHandle,
  });
}

export async function cancelSccmAdvancedCapture(
  capabilityHandle: string,
): Promise<void> {
  return invokeCommand("cancel_sccm_advanced_capture", {
    capabilityHandle,
  });
}

export async function revealInFileManager(path: string): Promise<void> {
  return invokeCommand("reveal_in_file_manager", { path });
}

export async function getUpdatePolicy(): Promise<UpdatePolicy> {
  return invokeCommand("get_update_policy");
}

export interface DnsLoggingStatus {
  dnsServerInstalled: boolean;
  debugLoggingEnabled: boolean;
  logFilePath: string | null;
  dhcpServerInstalled: boolean;
  canRestoreLogging: boolean;
  restoreError: string | null;
}

export async function checkDnsLoggingStatus(): Promise<DnsLoggingStatus> {
  return invokeCommand("check_dns_logging_status");
}

export async function enableDnsDebugLogging(): Promise<string> {
  return invokeCommand("enable_dns_debug_logging");
}

export async function disableDnsDebugLogging(): Promise<string> {
  return invokeCommand("disable_dns_debug_logging");
}

export interface DnsDhcpCollectionProgress {
  requestId: string;
  message: string;
  currentServer: string | null;
  completedServers: number;
  totalServers: number;
}

export interface DnsDhcpServerResult {
  server: string;
  status: string;
  filesCollected: number;
  bytesCopied: number;
  errors: string[];
}

export interface DnsDhcpCollectionResult {
  bundlePath: string;
  servers: DnsDhcpServerResult[];
  totalFiles: number;
  totalBytes: number;
  durationMs: number;
}

export async function collectDnsDhcpFromDomain(
  requestId: string,
  outputRoot?: string,
  servers?: string[],
): Promise<DnsDhcpCollectionResult> {
  return invokeCommand("collect_dns_dhcp_from_domain", {
    requestId,
    outputRoot: outputRoot ?? null,
    servers: servers ?? null,
  });
}

export async function getFileAssociationPromptStatus(): Promise<FileAssociationPromptStatus> {
  return invokeCommand("get_file_association_prompt_status");
}

export async function registerLogFileHandler(): Promise<void> {
  return invokeCommand("register_log_file_handler");
}

export async function openWindowsDefaultApps(): Promise<void> {
  return invokeCommand("open_windows_default_apps");
}

export async function openSponsorPage(): Promise<void> {
  return invokeCommand("open_sponsor_page");
}

export async function setFileAssociationPromptSuppressed(
  suppressed: boolean,
): Promise<void> {
  return invokeCommand("set_file_association_prompt_suppressed", {
    suppressed,
  });
}

export async function getSystemDateTimePreferences(): Promise<SystemDateTimePreferences> {
  return invokeCommand("get_system_date_time_preferences");
}

// --- Diagnostics Collection ---

export interface CollectionResult {
  bundlePath: string;
  bundleId: string;
  artifactCounts: {
    collected: number;
    missing: number;
    failed: number;
    total: number;
  };
  durationMs: number;
  gaps: Array<{
    artifactId: string;
    category: string;
    reason: string;
  }>;
}

export async function collectDiagnostics(
  requestId: string,
  outputRoot?: string | null,
  enabledFamilies?: string[] | null,
): Promise<CollectionResult> {
  return invokeCommand("collect_diagnostics", {
    requestId,
    outputRoot: outputRoot ?? null,
    enabledFamilies: enabledFamilies ?? null,
  });
}

// --- ESP Diagnostics ---

export async function getEspElevationState(): Promise<EspElevationState> {
  return invokeCommand("get_esp_elevation_state");
}

export async function getEspDiagnosticsCapability(): Promise<EspAcquisitionCapability> {
  return invokeCommand("get_esp_diagnostics_capability");
}

export async function analyzeEspEvidence(
  path: string,
  requestId: string,
): Promise<EspDiagnosticsSnapshot> {
  return invokeCommand("analyze_esp_evidence", {
    path,
    requestId,
  });
}

/**
 * Write an ESP session to a user-chosen file.
 *
 * The backend builds the capture: the redaction projection is applied inside
 * the parser crate, which is the only place that can produce an exportable
 * session. The frontend never serializes a snapshot to a file itself
 * (issue #549).
 */
export async function exportEspSession(
  destination: string,
  snapshot: EspDiagnosticsSnapshot,
  meta: EspSessionCaptureMeta,
): Promise<void> {
  return invokeCommand("export_esp_session", {
    destination,
    snapshot,
    meta,
  });
}

export async function startEspDiagnosticsSession(
  requestId: string,
): Promise<EspSessionEnvelope> {
  return invokeCommand("start_esp_diagnostics_session", {
    requestId,
  });
}

export async function getEspDiagnosticsSession(
  sessionId: string,
): Promise<EspSessionEnvelope> {
  return invokeCommand("get_esp_diagnostics_session", {
    sessionId,
  });
}

export async function stopEspDiagnosticsSession(
  sessionId: string,
): Promise<void> {
  return invokeCommand("stop_esp_diagnostics_session", { sessionId });
}

export async function graphFetchEspDiagnostics(
  request: EspGraphRequest,
): Promise<EspGraphOverlay> {
  return invokeCommand("graph_fetch_esp_diagnostics", {
    request,
  });
}

export async function espFlipAppInstalled(
  appId: string,
): Promise<EspAppFlipResult> {
  return invokeCommand("esp_flip_app_installed", { appId });
}

export async function espRestoreAppState(
  backup: EspAppFlipBackup,
): Promise<void> {
  return invokeCommand("esp_restore_app_state", { backup });
}

export async function graphCancelEspDiagnostics(
  requestId: string,
): Promise<void> {
  return invokeCommand("graph_cancel_esp_diagnostics", { requestId });
}

// --- Graph API (Windows only, opt-in) ---

export interface GraphAuthCapabilities {
  managedDevices: boolean;
  serviceConfig: boolean;
  apps: boolean;
  configuration: boolean;
  scripts: boolean;
}

export interface GraphAuthStatus {
  isAuthenticated: boolean;
  userPrincipalName: string | null;
  objectId: string | null;
  tenantId: string | null;
  appRegistrationClientId: string | null;
  grantedScopes: string[];
  missingScopes: string[];
  expiresAt: number | null;
  capabilities: GraphAuthCapabilities;
}

export type GraphHostCapabilityKind =
  | "available"
  | "personalAccountOnly"
  | "noOrganizationalAccount"
  | "providerUnavailable"
  | "unknown";

export interface GraphHostCapability {
  kind: GraphHostCapabilityKind;
}

export type GraphAuthAttemptOutcome =
  "connected" | "cancelled" | "timedOut" | "unavailable" | "failed" | "stale";

export interface GraphAuthAttemptResult {
  outcome: GraphAuthAttemptOutcome;
  status: GraphAuthStatus;
  capability: GraphHostCapability;
  message: string | null;
}

export type GraphPermissionUpgradeOutcome =
  | "upgraded"
  | "unchanged"
  | "cancelled"
  | "timedOut"
  | "denied"
  | "failed"
  | "stale";

export interface GraphPermissionUpgradeResult {
  outcome: GraphPermissionUpgradeOutcome;
  status: GraphAuthStatus;
  message: string | null;
}

export type GraphInteractiveOperationKind =
  "authentication" | "permissionConsent";

export interface GraphInteractiveOperationTicket {
  attemptId: string;
}

function isStringArray(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((item) => typeof item === "string")
  );
}

function isGraphAuthStatus(value: unknown): value is GraphAuthStatus {
  if (!isCommandRecord(value) || !isCommandRecord(value.capabilities))
    return false;
  const capabilities = value.capabilities;
  return (
    typeof value.isAuthenticated === "boolean" &&
    isNullableCommandString(value.userPrincipalName) &&
    isNullableCommandString(value.objectId) &&
    isNullableCommandString(value.tenantId) &&
    isNullableCommandString(value.appRegistrationClientId) &&
    isStringArray(value.grantedScopes) &&
    isStringArray(value.missingScopes) &&
    (value.expiresAt === null ||
      (typeof value.expiresAt === "number" &&
        Number.isFinite(value.expiresAt))) &&
    typeof capabilities.managedDevices === "boolean" &&
    typeof capabilities.serviceConfig === "boolean" &&
    typeof capabilities.apps === "boolean" &&
    typeof capabilities.configuration === "boolean" &&
    typeof capabilities.scripts === "boolean"
  );
}

const GRAPH_HOST_CAPABILITY_KINDS = new Set<GraphHostCapabilityKind>([
  "available",
  "personalAccountOnly",
  "noOrganizationalAccount",
  "providerUnavailable",
  "unknown",
]);

const GRAPH_AUTH_ATTEMPT_OUTCOMES = new Set<GraphAuthAttemptOutcome>([
  "connected",
  "cancelled",
  "timedOut",
  "unavailable",
  "failed",
  "stale",
]);

const GRAPH_PERMISSION_UPGRADE_OUTCOMES =
  new Set<GraphPermissionUpgradeOutcome>([
    "upgraded",
    "unchanged",
    "cancelled",
    "timedOut",
    "denied",
    "failed",
    "stale",
  ]);

function decodeGraphHostCapability(
  value: unknown,
  commandName: string,
): GraphHostCapability {
  if (
    !isCommandRecord(value) ||
    typeof value.kind !== "string" ||
    !GRAPH_HOST_CAPABILITY_KINDS.has(value.kind as GraphHostCapabilityKind)
  ) {
    return invalidCommandResponse(commandName);
  }
  return value as unknown as GraphHostCapability;
}

function decodeGraphAuthStatus(
  value: unknown,
  commandName: string,
): GraphAuthStatus {
  if (!isGraphAuthStatus(value)) return invalidCommandResponse(commandName);
  return value;
}

function decodeGraphAuthAttemptResult(
  value: unknown,
  commandName: string,
): GraphAuthAttemptResult {
  if (
    !isCommandRecord(value) ||
    typeof value.outcome !== "string" ||
    !GRAPH_AUTH_ATTEMPT_OUTCOMES.has(
      value.outcome as GraphAuthAttemptOutcome,
    ) ||
    !isGraphAuthStatus(value.status) ||
    !isNullableCommandString(value.message)
  ) {
    return invalidCommandResponse(commandName);
  }
  decodeGraphHostCapability(value.capability, commandName);
  return value as unknown as GraphAuthAttemptResult;
}

function decodeGraphPermissionUpgradeResult(
  value: unknown,
  commandName: string,
): GraphPermissionUpgradeResult {
  if (
    !isCommandRecord(value) ||
    typeof value.outcome !== "string" ||
    !GRAPH_PERMISSION_UPGRADE_OUTCOMES.has(
      value.outcome as GraphPermissionUpgradeOutcome,
    ) ||
    !isGraphAuthStatus(value.status) ||
    !isNullableCommandString(value.message)
  ) {
    return invalidCommandResponse(commandName);
  }
  return value as unknown as GraphPermissionUpgradeResult;
}

function decodeGraphInteractiveOperationTicket(
  value: unknown,
  commandName: string,
): GraphInteractiveOperationTicket {
  if (
    !isCommandRecord(value) ||
    typeof value.attemptId !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      value.attemptId,
    )
  ) {
    return invalidCommandResponse(commandName);
  }
  return value as unknown as GraphInteractiveOperationTicket;
}

export interface GraphAppInfo {
  id: string;
  displayName: string;
  publisher: string | null;
  odataType: string | null;
}

export interface GraphResolutionResult {
  resolved: Record<string, GraphAppInfo>;
  notFound: string[];
  errors: string[];
}

export async function graphReserveInteractiveOperation(
  kind: GraphInteractiveOperationKind,
): Promise<GraphInteractiveOperationTicket> {
  const commandName = "graph_reserve_interactive_operation";
  return invokeCommand(commandName, { kind });
}

export async function graphAuthenticate(
  attemptId: string,
): Promise<GraphAuthAttemptResult> {
  const commandName = "graph_authenticate";
  return invokeCommand(commandName, { attemptId });
}

export interface GraphAppRegistrationCredentials {
  tenantId: string;
  clientId: string;
  clientSecret: string;
}

export async function graphAuthenticateAppRegistration(
  attemptId: string,
  credentials: GraphAppRegistrationCredentials,
): Promise<GraphAuthAttemptResult> {
  return invokeCommand("graph_authenticate_app_registration", {
    attemptId,
    ...credentials,
  });
}

export async function graphCancelAuthentication(
  attemptId: string,
): Promise<boolean> {
  const commandName = "graph_cancel_authentication";
  return invokeCommand(commandName, { attemptId });
}

export async function graphRequestMissingPermissions(
  attemptId: string,
): Promise<GraphPermissionUpgradeResult> {
  const commandName = "graph_request_missing_permissions";
  return invokeCommand(commandName, { attemptId });
}

export async function graphGetAuthStatus(): Promise<GraphAuthStatus> {
  const commandName = "graph_get_auth_status";
  return invokeCommand(commandName);
}

export async function graphSignOut(): Promise<GraphAuthStatus> {
  return invokeCommand("graph_sign_out");
}

export async function graphResolveGuids(
  guids: string[],
): Promise<GraphResolutionResult> {
  return invokeCommand("graph_resolve_guids", { guids });
}

export async function graphFetchAllApps(): Promise<GraphAppInfo[]> {
  return invokeCommand("graph_fetch_all_apps");
}

// --- macOS Diagnostics ---

import type {
  MacosDiagEnvironment,
  MacosIntuneLogScanResult,
  MacosProfilesResult,
  MacosDefenderResult,
  MacosPackagesResult,
  MacosPackageInfo,
  MacosPackageFiles,
  MacosUnifiedLogResult,
} from "../workspaces/macos-diag/types";

export async function macosScanEnvironment(): Promise<MacosDiagEnvironment> {
  return invokeCommand("macos_scan_environment");
}

export async function macosScanIntuneLogs(): Promise<MacosIntuneLogScanResult> {
  return invokeCommand("macos_scan_intune_logs");
}

export async function macosListProfiles(): Promise<MacosProfilesResult> {
  return invokeCommand("macos_list_profiles");
}

export async function macosInspectDefender(): Promise<MacosDefenderResult> {
  return invokeCommand("macos_inspect_defender");
}

export async function macosListPackages(): Promise<MacosPackagesResult> {
  return invokeCommand("macos_list_packages");
}

export async function macosGetPackageInfo(
  packageId: string,
): Promise<MacosPackageInfo> {
  return invokeCommand("macos_get_package_info", {
    packageId,
  });
}

export async function macosGetPackageFiles(
  packageId: string,
): Promise<MacosPackageFiles> {
  return invokeCommand("macos_get_package_files", {
    packageId,
  });
}

export async function macosQueryUnifiedLog(
  presetId: string,
  timeRangeMinutes: number,
  resultCap: number,
): Promise<MacosUnifiedLogResult> {
  const now = new Date();

  const start = new Date(now.getTime() - timeRangeMinutes * 60 * 1000);
  const fmt = (d: Date) =>
    `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}:${String(d.getSeconds()).padStart(2, "0")}`;
  const timeRange = { start: fmt(start), end: fmt(now) };
  return invokeCommand("macos_query_unified_log", {
    presetId,
    timeRange,
    resultCap,
  });
}

// --- Secure Boot ---

import type { SecureBootAnalysisResult } from "../workspaces/secureboot/types";

export async function analyzeSecureBoot(
  path?: string | null,
): Promise<SecureBootAnalysisResult> {
  return invokeCommand("analyze_secureboot", {
    path: path ?? null,
  });
}

export async function rescanSecureBoot(): Promise<SecureBootAnalysisResult> {
  return invokeCommand("rescan_secureboot", {});
}

export async function runSecureBootDetection(): Promise<SecureBootAnalysisResult> {
  return invokeCommand("run_secureboot_detection", {});
}

export async function runSecureBootRemediation(): Promise<SecureBootAnalysisResult> {
  return invokeCommand("run_secureboot_remediation", {});
}

function decodeSecureBootAnalysisResult(
  value: unknown,
  commandName: string,
): SecureBootAnalysisResult {
  return decodeRecordResponse<SecureBootAnalysisResult>(value, commandName, {
    stage: (field) => typeof field === "string",
    dataSource: (field) => typeof field === "string",
    scanState: isCommandRecord,
    sessions: isCommandRecordArray,
    timeline: isCommandRecordArray,
    diagnostics: isCommandRecordArray,
    scriptResult: isNullableCommandRecord,
  });
}

const decodeSccmCaptureResult: CommandDecoder<SccmCaptureResult> = (
  value,
  commandName,
) =>
  decodeRecordResponse<SccmCaptureResult>(value, commandName, {
    bundleRoot: (field) => typeof field === "string",
    capturedAtUtc: (field) => typeof field === "string",
    roles: isStringArray,
    sources: isCommandRecordArray,
    artifactCount: isFiniteCommandNumber,
    retainedBytes: isFiniteCommandNumber,
  });

const decodeEspSessionEnvelope: CommandDecoder<EspSessionEnvelope> = (
  value,
  commandName,
) =>
  decodeRecordResponse<EspSessionEnvelope>(value, commandName, {
    sessionId: (field) => typeof field === "string",
    requestId: (field) => typeof field === "string",
    sequence: isFiniteCommandNumber,
    state: (field) => typeof field === "string",
    snapshot: isCommandRecord,
  });
const COMMAND_DECODERS = {
  analyze_deployment_folder: decodeDeploymentAnalysisResult,
  open_log_file: decodeParseResult,
  parse_files_batch: decodeParseResults,
  list_log_folder: decodeFolderListingResult,
  load_markers: decodeMarkerFile,
  evtx_expand_sources: decodeEventLogSourceManifest,
  evtx_parse_manifest: decodeEventLogParseResult,
  evtx_clear_channel: decodeEventLogClearResponse,
  evtx_export_subset: decodeEventLogSubsetResult,
  evtx_start_tail: decodeEventLogTailStatus,
  evtx_stop_tail: decodeEventLogTailStatus,
  evtx_create_export_session: decodeEventLogExportSessionStatus,
  evtx_append_export_chunk: decodeEventLogExportSessionStatus,
  evtx_finalize_export_session: decodeEventLogExportResult,
  evtx_close_export_session: decodeUnitResponse,
  evtx_create_analysis_session: decodeEventLogAnalysisSessionStatus,
  evtx_append_analysis_chunk: decodeEventLogAnalysisSessionStatus,
  evtx_finalize_analysis_session: decodeEventLogAnalysisSessionStatus,
  evtx_query_analysis_timeline: decodeEventLogAnalysisTimelinePage,
  evtx_query_analysis_timeline_window: decodeEventLogAnalysisTimelineWindow,
  evtx_query_analysis_timeline_origins: decodeEventLogAnalysisTimelineOrigins,
  evtx_query_analysis_gap_sources: decodeEventLogAnalysisGapSourcePage,
  evtx_query_analysis_edges: decodeEventLogAnalysisEdgePage,
  evtx_diagnose_analysis_session: decodeDiagnosisSummary,
  evtx_render_analysis_report: decodeStringResponse,
  evtx_write_markdown_report: decodeUnitResponse,
  evtx_close_analysis_session: decodeUnitResponse,
  build_timeline_cmd: decodeTimelineBundle,
  inspect_evidence_bundle: (value, commandName) =>
    decodeRecordResponse<EvidenceBundleDetails>(value, commandName, {
      bundleRootPath: (field) => typeof field === "string",
      metadata: isCommandRecord,
      manifestContent: (field) => typeof field === "string",
      artifacts: isCommandRecordArray,
      expectedEvidence: isCommandRecordArray,
      observedGaps: isStringArray,
      priorityQuestions: isStringArray,
    }),
  inspect_evidence_artifact: (value, commandName) =>
    decodeRecordResponse<EvidenceArtifactPreview>(value, commandName, {
      path: (field) => typeof field === "string",
      intakeKind: isEvidenceArtifactIntakeKind,
      summary: (field) => typeof field === "string",
      registrySnapshot: isNullableRegistrySnapshotSummary,
      eventLogExport: isNullableEvidenceEventLogExportPreview,
    }),
  parse_registry_file: (value, commandName) =>
    decodeRecordResponse<RegistryParseResult>(value, commandName, {
      keys: isCommandRecordArray,
      filePath: (field) => typeof field === "string",
      fileSize: isFiniteCommandNumber,
      totalKeys: isFiniteCommandNumber,
      totalValues: isFiniteCommandNumber,
      parseErrors: isFiniteCommandNumber,
    }),
  get_known_log_sources: (value, commandName) =>
    decodeRecordArrayResponse<KnownSourceMetadata[]>(value, commandName, {
      id: (field) => typeof field === "string",
      label: (field) => typeof field === "string",
      description: (field) => typeof field === "string",
      platform: (field) => typeof field === "string",
      sourceKind: isLogSourceKind,
      source: isLogSourceResponse,
      filePatterns: isStringArray,
    }),
  open_log_folder_aggregate: decodeAggregateParseResult,
  allocate_tail_watch_epoch: (value: unknown, commandName: string) =>
    typeof value === "number" && Number.isSafeInteger(value) && value > 0
      ? value
      : invalidCommandResponse(commandName),
  start_tail: decodeUnitResponse,
  stop_tail: decodeUnitResponse,
  pause_tail: decodeUnitResponse,
  resume_tail: decodeUnitResponse,
  analyze_intune_logs: (value, commandName) =>
    decodeRecordResponse<IntuneAnalysisResult>(value, commandName, {
      events: isCommandRecordArray,
      downloads: isCommandRecordArray,
      summary: isCommandRecord,
      diagnostics: isCommandRecordArray,
      sourceFile: (field) => typeof field === "string",
      sourceFiles: isStringArray,
      diagnosticsCoverage: isCommandRecord,
      diagnosticsConfidence: isCommandRecord,
      repeatedFailures: isCommandRecordArray,
      guidRegistry: isCommandRecord,
    }),
  analyze_sysmon_logs: (value, commandName) =>
    decodeRecordResponse<SysmonAnalysisResult>(value, commandName, {
      events: isCommandRecordArray,
      summary: isCommandRecord,
      config: isCommandRecord,
      dashboard: isCommandRecord,
      sourcePath: (field) => typeof field === "string",
    }),
  analyze_dsregcmd: (value, commandName) =>
    decodeRecordResponse<DsregcmdAnalysisResult>(value, commandName, {
      facts: isCommandRecord,
      derived: isCommandRecord,
      diagnostics: isCommandRecordArray,
      policyEvidence: isCommandRecord,
      osVersion: isNullableCommandRecord,
      proxyEvidence: isNullableCommandRecord,
      enrollmentEvidence: isNullableCommandRecord,
      activeEvidence: isNullableCommandRecord,
      scheduledTaskEvidence: isNullableCommandRecord,
      maskedTaskMatches: (matches) => {
        if (matches === undefined) return true;
        if (!Array.isArray(matches) || !isCommandRecord(value)) return false;
        const evidence = value.enrollmentEvidence;
        const rows = isCommandRecord(evidence) ? evidence.enrollments : null;
        const rowCount = Array.isArray(rows) ? rows.length : 0;
        return matches.every(
          (row) =>
            Array.isArray(row) &&
            row.every(
              (index) => isNonNegativeCommandCount(index) && index < rowCount,
            ),
        );
      },
      eventLogAnalysis: isNullableCommandRecord,
    }),
  capture_dsregcmd: (value, commandName) =>
    decodeRecordResponse<DsregcmdCaptureResult>(value, commandName, {
      input: (field) => typeof field === "string",
      bundlePath: isNullableCommandString,
      evidenceFilePath: isNullableCommandString,
    }),
  inspect_path_kind: decodePathKindResponse,
  write_text_output_file: decodeUnitResponse,
  redact_dsregcmd_status_text: decodeStringResponse,
  export_dsregcmd_shareable_bundle: (value, commandName) =>
    decodeRecordResponse<DsregcmdShareableBundle>(value, commandName, {
      bundlePath: (field) => typeof field === "string" && field.trim().length > 0,
      artifactCount: (field) => isNonNegativeCommandCount(field) && field > 0,
    }),
  load_dsregcmd_source: (value, commandName) =>
    decodeRecordResponse<DsregcmdResolvedSource>(value, commandName, {
      input: (field) => typeof field === "string",
      bundlePath: isNullableCommandString,
      resolvedPath: isNullableCommandString,
      evidenceFilePath: isNullableCommandString,
    }),
  get_initial_file_paths: decodeStringArrayResponse,
  take_second_launch_paths: decodeStringArrayResponse,
  get_initial_workspace: decodeNullableWorkspaceIdResponse,
  get_app_elevation_state: (value, commandName) =>
    decodeRecordResponse<AppElevationState>(value, commandName, {
      platformSupported: (field) => typeof field === "boolean",
      isElevated: (field) => typeof field === "boolean",
    }),
  restart_as_administrator: (value, commandName) =>
    decodeRecordResponse<RelaunchResult>(value, commandName, {
      launched: (field) => typeof field === "boolean",
      reason: (field) => typeof field === "string",
    }),
  get_initial_elevation_restore: (value, commandName) =>
    decodeNullableRecordResponse<RestoreTicket>(value, commandName, {
      schemaVersion: isFiniteCommandNumber,
      ticketId: (field) => typeof field === "string",
      createdAtMs: isFiniteCommandNumber,
      originPid: isFiniteCommandNumber,
      workspace: isWorkspaceIdValue,
      target: isCommandRecord,
      reason: (field) => typeof field === "string",
      retryAttempted: (field) => typeof field === "boolean",
    }),
  get_available_workspaces: decodeWorkspaceIdArrayResponse,
  discover_sccm_environment: (value, commandName) =>
    decodeRecordResponse<SccmEnvironmentDiscovery>(value, commandName, {
      supported: (field) => typeof field === "boolean",
      configmgrVersion: isNullableCommandString,
      siteVersion: isNullableCommandString,
      roles: isCommandRecordArray,
      sources: isCommandRecordArray,
      issues: isCommandRecordArray,
      advancedSources: isCommandRecordArray,
    }),
  capture_sccm_diagnostics: decodeSccmCaptureResult,
  authorize_sccm_advanced_capture: (value, commandName) =>
    decodeRecordResponse<SccmAdvancedCaptureCapability>(value, commandName, {
      capabilityHandle: (field) => typeof field === "string",
      cardId: (field) => typeof field === "string",
      cardVersion: (field) => typeof field === "string",
      sourceId: (field) => typeof field === "string",
      roleScope: (field) => typeof field === "string",
      pathClass: (field) => typeof field === "string",
      sourceVersion: isNullableCommandString,
    }),
  capture_sccm_advanced_diagnostics: decodeSccmCaptureResult,
  cancel_sccm_advanced_capture: decodeUnitResponse,
  reveal_in_file_manager: decodeUnitResponse,
  get_update_policy: (value, commandName) =>
    decodeRecordResponse<UpdatePolicy>(value, commandName, {
      updateChecksDisabledByPolicy: (field) => typeof field === "boolean",
    }),
  check_dns_logging_status: (value, commandName) =>
    decodeRecordResponse<DnsLoggingStatus>(value, commandName, {
      dnsServerInstalled: (field) => typeof field === "boolean",
      debugLoggingEnabled: (field) => typeof field === "boolean",
      logFilePath: isNullableCommandString,
      dhcpServerInstalled: (field) => typeof field === "boolean",
      canRestoreLogging: (field) => typeof field === "boolean",
      restoreError: (field) => field === null || (typeof field === "string" && field.length <= 512),
    }),
  enable_dns_debug_logging: decodeStringResponse,
  disable_dns_debug_logging: decodeStringResponse,
  collect_dns_dhcp_from_domain: (value, commandName) =>
    decodeRecordResponse<DnsDhcpCollectionResult>(value, commandName, {
      bundlePath: (field) => typeof field === "string",
      servers: isCommandRecordArray,
      totalFiles: isFiniteCommandNumber,
      totalBytes: isFiniteCommandNumber,
      durationMs: isFiniteCommandNumber,
    }),
  get_file_association_prompt_status: (value, commandName) =>
    decodeRecordResponse<FileAssociationPromptStatus>(value, commandName, {
      supported: (field) => typeof field === "boolean",
      shouldPrompt: (field) => typeof field === "boolean",
      isRegistered: (field) => typeof field === "boolean",
    }),
  register_log_file_handler: decodeUnitResponse,
  open_windows_default_apps: decodeUnitResponse,
  open_sponsor_page: decodeUnitResponse,
  set_file_association_prompt_suppressed: decodeUnitResponse,
  get_system_date_time_preferences: (value, commandName) =>
    decodeRecordResponse<SystemDateTimePreferences>(value, commandName, {
      datePattern: (field) => typeof field === "string",
      timePattern: (field) => typeof field === "string",
      amDesignator: isNullableCommandString,
      pmDesignator: isNullableCommandString,
    }),
  collect_diagnostics: (value, commandName) =>
    decodeRecordResponse<CollectionResult>(value, commandName, {
      bundlePath: (field) => typeof field === "string",
      bundleId: (field) => typeof field === "string",
      artifactCounts: isCommandRecord,
      durationMs: isFiniteCommandNumber,
      gaps: isCommandRecordArray,
    }),
  get_esp_diagnostics_capability: (value, commandName) =>
    decodeRecordResponse<EspAcquisitionCapability>(value, commandName, {
      offlineAnalysisSupported: (field) => typeof field === "boolean",
      liveAcquisitionSupported: (field) => typeof field === "boolean",
      liveAcquisitionDetail: (field) =>
        field === null || typeof field === "string",
    }),
  get_esp_elevation_state: (value, commandName) =>
    decodeRecordResponse<EspElevationState>(value, commandName, {
      isElevated: (field) => typeof field === "boolean",
      restartSupported: (field) => typeof field === "boolean",
      restrictedSources: isStringArray,
    }),
  analyze_esp_evidence: (value, commandName) =>
    decodeRecordResponse<EspDiagnosticsSnapshot>(value, commandName, {
      schemaVersion: isFiniteCommandNumber,
      scenario: (field) => typeof field === "string",
      phase: (field) => typeof field === "string",
      generatedAtUtc: (field) => typeof field === "string",
      elevation: isCommandRecord,
      identity: isCommandRecord,
      profile: isNullableCommandRecord,
      enrollments: isCommandRecordArray,
      sessions: isCommandRecordArray,
      workloads: isCommandRecordArray,
      installerCorrelations: isCommandRecordArray,
      nodeCache: isCommandRecordArray,
      registrationEvents: isCommandRecordArray,
      deliveryOptimization: isNullableCommandRecord,
      hardware: isNullableCommandRecord,
      activity: isCommandRecordArray,
      findings: isCommandRecordArray,
      coverage: isCommandRecordArray,
      rawEvidence: isCommandRecordArray,
      graph: isNullableCommandRecord,
    }),
  export_esp_session: decodeUnitResponse,
  start_esp_diagnostics_session: decodeEspSessionEnvelope,
  get_esp_diagnostics_session: decodeEspSessionEnvelope,
  stop_esp_diagnostics_session: decodeUnitResponse,
  graph_fetch_esp_diagnostics: (value, commandName) =>
    decodeRecordResponse<EspGraphOverlay>(value, commandName, {
      requestId: (field) => typeof field === "string",
      requestedAtUtc: (field) => typeof field === "string",
      deviceMatch: isCommandRecord,
      autopilotIdentity: isCommandRecord,
      deploymentProfile: isCommandRecord,
      intendedDeploymentProfile: isCommandRecord,
      profileAssignments: isCommandRecord,
      autopilotEvents: isCommandRecord,
      enrollmentConfiguration: isCommandRecord,
      apps: isCommandRecord,
      policies: isCommandRecord,
      scripts: isCommandRecord,
    }),
  esp_flip_app_installed: (value, commandName) =>
    decodeRecordResponse<EspAppFlipResult>(value, commandName, {
      appId: (field) => typeof field === "string",
      installationState: isFiniteCommandNumber,
      backup: isCommandRecord,
    }),
  esp_restore_app_state: decodeUnitResponse,
  graph_cancel_esp_diagnostics: decodeUnitResponse,
  graph_reserve_interactive_operation: decodeGraphInteractiveOperationTicket,
  graph_authenticate: decodeGraphAuthAttemptResult,
  graph_authenticate_app_registration: decodeGraphAuthAttemptResult,
  graph_cancel_authentication: decodeBooleanResponse,
  graph_request_missing_permissions: decodeGraphPermissionUpgradeResult,
  graph_get_auth_status: decodeGraphAuthStatus,
  graph_sign_out: decodeGraphAuthStatus,
  graph_resolve_guids: (value, commandName) =>
    decodeRecordResponse<GraphResolutionResult>(value, commandName, {
      resolved: isCommandRecord,
      notFound: isStringArray,
      errors: isStringArray,
    }),
  graph_fetch_all_apps: (value, commandName) =>
    decodeRecordArrayResponse<GraphAppInfo[]>(value, commandName, {
      id: (field) => typeof field === "string",
      displayName: (field) => typeof field === "string",
      publisher: isNullableCommandString,
      odataType: isNullableCommandString,
    }),
  macos_scan_environment: (value, commandName) =>
    decodeRecordResponse<MacosDiagEnvironment>(value, commandName, {
      macosVersion: (field) => typeof field === "string",
      macosBuild: (field) => typeof field === "string",
      fullDiskAccess: (field) => typeof field === "string",
      tools: isCommandRecord,
      directories: isCommandRecord,
      summary: (field) => typeof field === "string",
    }),
  macos_scan_intune_logs: (value, commandName) =>
    decodeRecordResponse<MacosIntuneLogScanResult>(value, commandName, {
      files: isCommandRecordArray,
      scannedDirectories: isStringArray,
      totalSizeBytes: isFiniteCommandNumber,
    }),
  macos_list_profiles: (value, commandName) =>
    decodeRecordResponse<MacosProfilesResult>(value, commandName, {
      profiles: isCommandRecordArray,
      enrollmentStatus: isCommandRecord,
      rawOutput: (field) => typeof field === "string",
    }),
  macos_inspect_defender: (value, commandName) =>
    decodeRecordResponse<MacosDefenderResult>(value, commandName, {
      health: isNullableCommandRecord,
      logFiles: isCommandRecordArray,
      diagFiles: isCommandRecordArray,
    }),
  macos_list_packages: (value, commandName) =>
    decodeRecordResponse<MacosPackagesResult>(value, commandName, {
      packages: isCommandRecordArray,
      totalCount: isFiniteCommandNumber,
      microsoftCount: isFiniteCommandNumber,
    }),
  macos_get_package_info: (value, commandName) =>
    decodeRecordResponse<MacosPackageInfo>(value, commandName, {
      packageId: (field) => typeof field === "string",
      version: (field) => typeof field === "string",
      volume: isNullableCommandString,
      location: isNullableCommandString,
      installTime: isNullableCommandString,
    }),
  macos_get_package_files: (value, commandName) =>
    decodeRecordResponse<MacosPackageFiles>(value, commandName, {
      packageId: (field) => typeof field === "string",
      files: isStringArray,
      fileCount: isFiniteCommandNumber,
    }),
  macos_query_unified_log: (value, commandName) =>
    decodeRecordResponse<MacosUnifiedLogResult>(value, commandName, {
      entries: isCommandRecordArray,
      totalMatched: isFiniteCommandNumber,
      capped: (field) => typeof field === "boolean",
      resultCap: isFiniteCommandNumber,
      predicateUsed: (field) => typeof field === "string",
      timeRange: isNullableCommandRecord,
    }),
  analyze_secureboot: decodeSecureBootAnalysisResult,
  rescan_secureboot: decodeSecureBootAnalysisResult,
  run_secureboot_detection: decodeSecureBootAnalysisResult,
  run_secureboot_remediation: decodeSecureBootAnalysisResult,
} satisfies Record<string, CommandDecoder<unknown>>;

type CommandName = keyof typeof COMMAND_DECODERS;
type CommandResponse<Name extends CommandName> = ReturnType<
  (typeof COMMAND_DECODERS)[Name]
>;
