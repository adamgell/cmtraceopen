import type { EvidenceBundleMetadata } from "./evidence";

export type Severity = "Success" | "Info" | "Warning" | "Error";
export type LogFormat = "Ccm" | "Simple" | "Plain" | "Timestamped" | "DnsDebug" | "DnsAudit" | "CmtLog";
export type EntryKind = "Log" | "Section" | "Iteration" | "Header";
export type ParserKind =
  | "ccm"
  | "simple"
  | "timestamped"
  | "plain"
  | "iisW3c"
  | "windowsFirewall"
  | "panther"
  | "cbs"
  | "dism"
  | "reportingEvents"
  | "msi"
  | "psadtLegacy"
  | "intuneMacOs"
  | "intuneDeviceInventory"
  | "dhcp"
  | "burn"
  | "patchMyPcDetection"
  | "registry"
  | "secureBootLog"
  | "dnsDebug"
  | "dnsAudit"
  | "cmtLog"
  | "companyPortal";
export type ParserImplementation =
  | "ccm"
  | "simple"
  | "genericTimestamped"
  | "iisW3c"
  | "windowsFirewall"
  | "reportingEvents"
  | "plainText"
  | "msi"
  | "psadtLegacy"
  | "intuneMacOs"
  | "intuneDeviceInventory"
  | "dhcp"
  | "burn"
  | "patchMyPcDetection"
  | "registry"
  | "secureBootLog"
  | "dnsDebug"
  | "dnsAudit"
  | "cmtLog"
  | "companyPortal";
export type ParserProvenance = "dedicated" | "heuristic" | "fallback";
export type ParseQuality = "structured" | "semiStructured" | "textFallback";
export type RecordFraming = "physicalLine" | "logicalRecord";
export type DateFieldOrder = "monthFirst" | "dayFirst";
export type ParserSpecialization =
  | "ime"
  | "intuneDeviceInventoryHarvester"
  | "intuneDeviceInventoryAdaptor"
  | "intuneDeviceInventoryRotationFailure";

export type LogSourceKind = "file" | "folder" | "known";
export type KnownSourcePathKind = "file" | "folder";
export type PlatformKind = "all" | "windows" | "macos" | "linux";
export type WorkspaceId =
  | "log"
  | "intune"
  | "new-intune"
  | "dsregcmd"
  | "macos-diag"
  | "macos-jamf"
  | "deployment"
  | "event-log"
  | "esp-diagnostics"
  | "sccm"
  | "secureboot"
  | "sysmon"
  | "timeline"
  | "dns-dhcp";
export type KnownSourceDefaultFileSelectionBehavior =
  | "none"
  | "preferFileName"
  | "preferFileNameThenPattern"
  | "preferPattern";

export type LogSource =
  | {
    kind: "file";
    path: string;
  }
  | {
    kind: "folder";
    path: string;
  }
  | {
    kind: "known";
    sourceId: string;
    defaultPath: string;
    pathKind: KnownSourcePathKind;
  };

export interface FolderEntry {
  name: string;
  path: string;
  isDir: boolean;
  sizeBytes: number | null;
  modifiedUnixMs: number | null;
}

export const PATH_DIAGNOSTIC_KINDS = [
  "accessDenied",
  "missing",
  "unsupported",
  "limitReached",
  "other",
] as const;

/** A path-specific diagnostic from folder or bundle traversal. */
export interface PathDiagnostic {
  path: string;
  kind: (typeof PATH_DIAGNOSTIC_KINDS)[number];
  reason: string;
}

export interface FolderListingResult {
  sourceKind: LogSourceKind;
  source: LogSource;
  entries: FolderEntry[];
  childErrors?: PathDiagnostic[];
  bundleMetadata?: EvidenceBundleMetadata | null;
}

export type { EvidenceBundleMetadata } from "./evidence";

export interface KnownSourceGroupingMetadata {
  familyId: string;
  familyLabel: string;
  groupId: string;
  groupLabel: string;
  groupOrder: number;
  sourceOrder: number;
}

export interface KnownSourceDefaultFileIntent {
  selectionBehavior: KnownSourceDefaultFileSelectionBehavior;
  preferredFileNames: string[];
}

export interface KnownSourceMetadata {
  id: string;
  label: string;
  description: string;
  platform: PlatformKind;
  sourceKind: LogSourceKind;
  source: LogSource;
  filePatterns: string[];
  grouping?: KnownSourceGroupingMetadata;
  defaultFileIntent?: KnownSourceDefaultFileIntent;
}

export interface KnownSourceToolbarGroup {
  id: string;
  label: string;
  sortOrder: number;
  sources: KnownSourceMetadata[];
}

export interface KnownSourceToolbarFamily {
  id: string;
  label: string;
  sortOrder: number;
  groups: KnownSourceToolbarGroup[];
}

/** What a code says about the operation that produced it. */
export type ErrorCodeOutcome = "failure" | "success" | "successRequiresAction";

export interface ErrorCodeSpan {
  start: number;
  end: number;
  codeHex: string;
  codeDecimal: string;
  description: string;
  category: string;
  /** Whether the code reports a failure, a completed operation, or a
   *  completed operation that still requires action. */
  outcome: ErrorCodeOutcome;
}

export interface FirewallMetric { count: string; lines: number[]; }
export interface FirewallCoverage {
  padding: FirewallMetric;
  malformed: FirewallMetric;
  oversized: FirewallMetric;
  lossEvents: FirewallMetric;
  lostEvents: FirewallMetric;
  unknownLossCount: FirewallMetric;
  unplacedTimestamps: FirewallMetric;
}
export interface FirewallField { name: string; value: string | null; }
export interface FirewallRecord {
  rawLine: string;
  declaredFields: string[];
  fields: FirewallField[];
  schemaOrigin: "header" | "canonical" | "unavailable";
  timeBasis: "local" | "utc" | "unknown";
  recordKind: "traffic" | "eventsLost" | "malformed";
  truncated: boolean;
}

export interface RetiredLogSource {
  path: string;
  identity: string;
  /** In-place reset count before this generation was archived. */
  generation?: number;
}

export interface LogEntry {
  firewall?: FirewallRecord | null;
  id: number;
  /** Parser record number within the current generation of the source file. */
  sourceRecordId?: number;
  /** Physical destination proved by the watcher. The row keeps its logical source. */
  retiredSource?: RetiredLogSource;
  lineNumber: number;
  message: string;
  component: string | null;
  timestamp: number | null;
  /**
   * Set only by `mergeEntries`: the time this entry sorts at in a merged view.
   * Equals `timestamp`, or for an untimestamped line, the timestamp of the
   * nearest timestamped line in the same file (so a stack-trace line stays
   * with its record). Null when the whole file has no timestamps.
   */
  mergeTimestamp?: number | null;
  timestampDisplay: string | null;
  severity: Severity;
  thread: number | null;
  threadDisplay: string | null;
  sourceFile: string | null;
  format: LogFormat;
  filePath: string;
  timezoneOffset: number | null;
  errorCodeSpans?: ErrorCodeSpan[];
  ipAddress?: string | null;
  hostName?: string | null;
  macAddress?: string | null;
  resultCode?: string | null;
  gleCode?: string | null;
  setupPhase?: string | null;
  operationName?: string | null;
  httpMethod?: string | null;
  uriStem?: string | null;
  uriQuery?: string | null;
  statusCode?: number | null;
  subStatus?: number | null;
  timeTakenMs?: number | null;
  clientIp?: string | null;
  serverIp?: string | null;
  userAgent?: string | null;
  serverPort?: number | null;
  username?: string | null;
  win32Status?: number | null;
  queryName?: string | null;
  queryType?: string | null;
  responseCode?: string | null;
  dnsDirection?: string | null;
  dnsProtocol?: string | null;
  sourceIp?: string | null;
  dnsFlags?: string | null;
  dnsEventId?: number | null;
  zoneName?: string | null;
  entryKind?: EntryKind;
  whatif?: boolean;
  sectionName?: string;
  sectionColor?: string;
  iteration?: string;
  tags?: string[];
}

export interface ParserSelectionInfo {
  parser: ParserKind;
  implementation: ParserImplementation;
  provenance: ParserProvenance;
  parseQuality: ParseQuality;
  recordFraming: RecordFraming;
  dateOrder: DateFieldOrder | null;
  specialization?: ParserSpecialization | null;
}

export interface FirewallControlToken { sourceSessionId: string; watchEpoch: number; }
export interface FirewallRowReplacement { expectedId: number; expectedLineNumber: number; entry: LogEntry; }
export interface FirewallDecodingStatus {
  kind: "ready" | "pending" | "gap";
  pendingBytes: number;
  reason: "readFailed" | "invalidEncoding" | "generationUnverifiable" | null;
}
export interface FirewallSourceMetadata {
  firewallSessionId?: string | null;
  firewallCoverage?: FirewallCoverage | null;
  firewallDecoding?: FirewallDecodingStatus | null;
}

export interface ParseResult extends FirewallSourceMetadata {
  /** Native watch state from this parse. The viewer carries it unchanged. */
  ordinaryTailSeed?: string;
  entries: LogEntry[];
  formatDetected: LogFormat;
  parserSelection: ParserSelectionInfo;
  totalLines: number;
  parseErrors: number;
  filePath: string;
  fileSize: number;
  /**
   * When the source file was last modified, in epoch milliseconds, or `null`
   * when no file metadata is available or the platform cannot report one.
   * Zero is a real epoch timestamp, not a missing value.
   */
  modifiedUnixMs: number | null;
  byteOffset: number;
}

export interface AggregateParsedFileResult extends FirewallSourceMetadata {
  ordinaryTailSeed?: string;
  filePath: string;
  totalLines: number;
  parseErrors: number;
  fileSize: number;
  byteOffset: number;
}

/**
 * One file inside an aggregate folder stream, with the parser that read it.
 *
 * The merged stream has no parser selection of its own — each file was read by
 * whichever parser matched it — so the provenance the status bar reports for
 * the merged view is derived from these per-file selections.
 */
export interface AggregateSourceFile extends AggregateParsedFileResult {
  formatDetected: LogFormat;
  parserSelection: ParserSelectionInfo;
}

export interface AggregateParseResult {
  entries: LogEntry[];
  totalLines: number;
  parseErrors: number;
  folderPath: string;
  files: AggregateParsedFileResult[];
  childErrors?: PathDiagnostic[];
}

/** A bounded continuation suffix for an already-rendered logical record. */
export interface TailEntryAmendment {
  entryId: number;
  entryLineNumber: number;
  continuationStartLine: number;
  continuationEndLine: number;
  /** Expected JS/UTF-16 length of the message before this suffix is applied. */
  messageUtf16Start: number;
  messageSuffix: string;
  /** Absolute JS/UTF-16 spans in the amended message. */
  errorCodeSpans: ErrorCodeSpan[];
}

/** Final content read from the verified old handle as part of a rollover. */
export interface RetiredTailFinalBatch {
  entries: LogEntry[];
  amendments: TailEntryAmendment[];
  observedThroughLine: number | null;
  parseErrors: number;
  readIncomplete: boolean;
}

/** Payload emitted by the Rust tail watcher */
export interface TailPayload {
  /** Path-bound native checkpoint for restarting a rewritten file at byte zero. */
  ordinaryTailSeed?: string;
  replayFromStart?: boolean;
  ordinaryWatchEpoch?: number;
  ordinaryTailSequence?: number;
  sourceIdentity?: string;
  replacedIdentity?: string;
  retiredSource?: { path: string; finalBatch?: RetiredTailFinalBatch };
  firewallControl?: FirewallControlToken;
  firewallReplacements?: FirewallRowReplacement[];
  firewallCoverage?: FirewallCoverage;
  firewallDecoding?: FirewallDecodingStatus;
  entries: LogEntry[];
  amendments: TailEntryAmendment[];
  filePath: string;
  /** Parse/framing coverage gaps observed in this incremental batch. */
  parseErrors: number;
  /** Highest physical source line consumed by this batch. */
  observedThroughLine: number | null;
  parserSelection?: ParserSelectionInfo;
  /**
   * Signals a fresh read from line 1 after truncation or replacement.
   * Retiring existing rows requires the corresponding native rollover proof.
   */
  reset: boolean;
}
