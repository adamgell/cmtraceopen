export interface EvtxRecord {
  id: number;
  eventRecordId: number;
  /** Exact System/EventRecordID. Missing XML uses numeric zero with no text. */
  eventRecordIdText?: string | null;
  /** Physical EVTX header number, independent of the event's XML identity. */
  fileHeaderRecordIdText?: string;
  timestamp: string;
  /** Null when the source cannot establish an absolute instant. Zero is a valid instant. */
  timestampEpoch: number | null;
  provider: string;
  /** True when System/Provider supplied no name and the parser substituted a display label. */
  providerMissing?: boolean;
  /**
   * The log the record was read from: the queried channel, or for an `.evtx` file the event's own
   * channel. For a collector log such as ForwardedEvents this is the collector.
   */
  channel: string;
  /** The event's own `System/Channel`; absent or null when the XML names none. */
  eventChannel?: string | null;
  /** True when the parser supplied the display placeholder for a missing System/Computer. */
  computerMissing?: boolean;
  /** True when a missing provider or event ID was replaced for display. */
  eventDescriptorMissing?: boolean;
  eventId: number;
  /** True when System/EventID was absent or invalid. Zero is a valid ID. */
  eventIdMissing?: boolean;
  level: EvtxLevel;
  computer: string;
  message: string;
  eventData: EvtxField[];
  /** Native positional values, including empty slots; absent/null means unavailable. */
  insertionStrings?: string[] | null;
  rawXml: string;
  sourceLabel: string;
  /** Distinguishes archived text records from Windows event records. */
  originKind?: "event" | "log";
  /** Provider-defined task grouping, absent when the event declares none. */
  task?: number | null;
  /** Operation within the task. */
  opcode?: number | null;
  /** Emitting process. */
  processId?: number | null;
  /** Provider-declared correlation ActivityID. */
  activityId?: string | null;
  /** Provider-declared related ActivityID. */
  relatedActivityId?: string | null;
  /** Explicit session/device/user identity values from event XML/data. */
  sessionId?: string | null;
  deviceId?: string | null;
  userId?: string | null;
  /** Explicit process start evidence, paired with processId. */
  processStartTime?: string | null;
  /** Emitting thread. */
  threadId?: number | null;
  /** Raw security identifier; not resolved to an account name. */
  userSid?: string | null;
  /** Keyword bitmask as written by the provider. */
  keywords?: string | null;
  /** Columns produced by an EvtxECmd map; empty when no map covers this event type. */
  mapped?: EvtxMappedColumn[];
}

export interface EvtxMappedColumn {
  property: string;
  text: string;
  /** False when the map referenced a field this event did not carry. */
  complete: boolean;
}

export interface EvtxField {
  name: string;
  value: string;
}

/** Fields used by the shared visibility predicate and its searchable columns. */
export type EvtxFilterRecord = Pick<
  EvtxRecord,
  "timestampEpoch" | "provider" | "channel" | "eventId" | "eventIdMissing" | "level" | "originKind"
> &
  Partial<Pick<
    EvtxRecord,
    "timestamp" | "eventRecordId" | "eventRecordIdText" | "computer" | "message" | "sourceLabel" |
    "task" | "opcode" | "processId" | "threadId" | "keywords" | "mapped" | "insertionStrings"
  >> & { eventData?: readonly { name?: string; value: string }[] };

export type EvtxLevel = "Critical" | "Error" | "Warning" | "Information" | "Verbose";

/**
 * What the Event Log service reports about a channel's configuration.
 *
 * `unknown` is not a third answer but the absence of one: the configuration could not be read, the
 * channel has no configuration the service will answer for, or nothing asked. It is fail-open --
 * a channel whose configuration could not be read is still listed, selected and acquired -- because
 * the alternative is hiding a channel that may be perfectly readable. It must never be read as
 * `disabled`, which is the state that removes a channel from the bulk paths.
 */
export type EvtxChannelEnabledState = "enabled" | "disabled" | "unknown";

export interface EvtxChannelInfo {
  name: string;
  eventCount: number;
  sourceType: "live" | { remote: { machine: string } } | { file: { path: string } };
  /**
   * Absent means `unknown`, mirroring the backend's default for a payload that omits it. Read it
   * through `channelCanHoldEvents` rather than directly, so the three states stay distinguished.
   */
  enabledState?: EvtxChannelEnabledState;
}

export type EvtxCoverageGapKind =
  | "unsupported"
  | "accessDenied"
  | "missing"
  | "unmatchedWildcard"
  | "wildcardUnsupported"
  | "wildcardAccessDenied"
  | "invalidPattern"
  | "limitReached"
  | "tailDelivery"
  | "tailReceiptMissing"
  | "tailStart"
  | "tailStop"
  | "tailPollingFallback"
  | "tailDiagnosticsCoalesced"
  | "empty"
  | "file"
  | "chunk"
  | "record"
  | "xml"
  | "provider"
  | "limit"
  | "cancelled";

export type ProviderMessageStage = "openPublisherMetadata" | "formatMessage";

export interface ProviderMessageCoverage {
  provider: string;
  stage: ProviderMessageStage;
  errorCode: number;
}

export interface EvtxCoverageGap {
  source: string;
  kind: EvtxCoverageGapKind;
  reason: string;
  /** Remote machine proved by the owning live request, only for that request's source. */
  remoteMachine?: string;
  /** Exact requested channel whose native scan could not read it. */
  unreadChannel?: string;
  /** Positive canonical decimal u128, present only on a coalesced tail diagnostic. */
  coalescedCount?: string;
  /** Watch lifetime, assigned by the frontend after checking ownership. */
  tailWatchGeneration?: number;
  /** Tail delivery sequence or first missing receipt. */
  tailSequence?: number;
  /** Last missing sequence, inclusive, on a multi-batch range. */
  tailLastSequence?: number;
  /** Records excluded when a batch arrived after the frontend retired the watch. */
  tailExcludedRecords?: number;
  chunkId?: number;
  eventRecordId?: number;
  /** Exact decimal u64 identity when the JSON number is outside JavaScript's safe range. */
  eventRecordIdText?: string;
  /** Native provider-message failure context, present only for live provider gaps. */
  providerMessage?: ProviderMessageCoverage;
}

export type EvtxArchiveMemberKind = "evtx" | "text" | "registry" | "binary" | "directory";
export type EvtxArchiveMemberOutcome =
  | "parsed"
  | "inventoryOnly"
  | "unsupported"
  | "malformed"
  | "duplicate"
  | "limit";
export interface EvtxArchiveMember {
  path: string;
  kind: EvtxArchiveMemberKind;
  sha256?: string;
  outcome: EvtxArchiveMemberOutcome;
  omittedCount?: number;
}
export interface EvtxParseResult {
  records: EvtxRecord[];
  channels: EvtxChannelInfo[];
  totalRecords: number;
  parseErrors: number;
  errorMessages: string[];
  coverageGaps?: EvtxCoverageGap[];
  coverage?: EventLogSourceCoverage[];
  archiveMembers?: EvtxArchiveMember[];
}

export type EventLogSourceKind = "file" | "folder" | "wildcard" | "archive" | "vss";

export interface EventLogSourceSelection {
  path: string;
  kind: EventLogSourceKind;
}
export interface EventLogSourceManifestEntry {
  sourceId: string;
  path: string;
  kind: EventLogSourceKind;
}

export type EventLogSourceCoverage =
  | { kind: "unsupported"; path: string; reason: string }
  | { kind: "accessDenied"; path: string; reason: string }
  | { kind: "missing"; path: string; reason: string }
  | { kind: "empty"; path: string; reason: string }
  | { kind: "unmatchedWildcard"; path: string; reason: string }
  | { kind: "wildcardUnsupported"; path: string; reason: string }
  | { kind: "wildcardAccessDenied"; path: string; reason: string }
  | { kind: "invalidPattern"; path: string; reason: string }
  | { kind: "limitReached"; path: string; reason: string };

export interface EventLogSourceManifest {
  entries: EventLogSourceManifestEntry[];
  coverage: EventLogSourceCoverage[];
}
export type EvtxLiveMode = "subscription" | "polling" | "mixed" | "unsupported";

export interface EvtxTailStatus {
  requestId: string;
  channel: string;
  mode: EvtxLiveMode;
  active: boolean;
  nextSequence: number;
  coverageGaps: EvtxCoverageGap[];
}

export interface EvtxTailBatch {
  requestId: string;
  channel: string;
  sequence: number;
  mode: EvtxLiveMode;
  records: EvtxRecord[];
  coverageGaps: EvtxCoverageGap[];
}

export type EvtxClearResult =
  | { status: "cleared" | "cancelled" | "empty"; channel: string }
  | { status: "denied" | "unavailable" | "unsupported"; channel: string; detail: string };


/**
 * How far back a live query reaches.
 *
 * Applied by the Event Log service as an XPath predicate, so events outside the window are never
 * fetched or rendered. This is the difference between a bounded query and a walk of every channel:
 * FullEventLogView filters time client-side, which is why its seven-day default is slow.
 */
export type EvtxTimeWindow = "1h" | "24h" | "7d" | "30d" | "all";

export const EVTX_TIME_WINDOW_MS: Record<Exclude<EvtxTimeWindow, "all">, number> = {
  "1h": 60 * 60 * 1000,
  "24h": 24 * 60 * 60 * 1000,
  "7d": 7 * 24 * 60 * 60 * 1000,
  "30d": 30 * 24 * 60 * 60 * 1000,
};

export const EVTX_TIME_WINDOW_LABELS: Record<EvtxTimeWindow, string> = {
  "1h": "Last hour",
  "24h": "Last 24 hours",
  "7d": "Last 7 days",
  "30d": "Last 30 days",
  all: "All time",
};

/**
 * The time span of a query, mirroring `cmtraceopen_parser::event_query::TimeWindow`.
 *
 * Rust tags the enum with `kind` and camel-cases the variant names, so the wire shape is
 * `{"kind":"last","milliseconds":n}` or `{"kind":"between","from":"...","to":"..."}`. `from` and
 * `to` are ISO 8601 UTC strings such as `2026-08-09T00:00:00.000Z`, and both bounds are inclusive.
 * A `null` or absent bound leaves that end of the range open, and a `between` with neither bound
 * compiles to no time predicate at all, which reads the whole channel. Always send both when a
 * bounded period is meant.
 */
export type EventQueryTimeWindow =
  | { kind: "last"; milliseconds: number }
  | { kind: "between"; from?: string | null; to?: string | null };

/**
 * The subset of the backend's query filter this workspace currently sends.
 *
 * Deliberately not the whole contract. `cmtraceopen_parser::event_query::EventQueryFilter` also
 * carries `eventIds`, `eventIdMode`, `providerMode` and `keywords`. The Rust struct is
 * `#[serde(default)]`, so omitting them deserializes to defaults and this works; what is absent is
 * UI for them, not backend support.
 *
 * Named as a subset so nobody reads a missing field here as a capability the backend lacks.
 */
export interface EventQueryFilterSubset {
  time?: EventQueryTimeWindow;
  levels?: number[];
  providers?: string[];
}
export type DiagnosisCoverageState =
  | "covered"
  | "unknown"
  | "absent"
  | "accessDenied"
  | "capped"
  | "skipped"
  | "unsupported"
  | "malformed"
  | "parseFailed"
  | "providerDescriptionUnavailable";

export type DiagnosisFindingClass =
  | "confirmedFailure"
  | "likelyContributor"
  | "symptom"
  | "recovered"
  | "contradictoryEvidence"
  | "coverageGap"
  | "unknown";

export type DiagnosisFindingSeverity = "info" | "warning" | "error" | "critical";
export type DiagnosisFindingConfidence = "unknown" | "low" | "medium" | "high";

export interface DiagnosisIntuneEvidence {
  evidenceId: string;
  sourceArtifactId: string;
}

export interface DiagnosisSccmEvidence {
  artifactId: string;
  entryId: string;
  lineStart?: number | null;
  lineEnd?: number | null;
}

export interface DiagnosisTextLogEvidence {
  /** Zero-based submitted archive record position, absent for standalone or ambiguous citations. */
  archiveRecordIndex?: number;
  source: string;
  filePath: string;
  lineNumber: number;
  entryId: number;
}

export interface DiagnosisEventEvidence {
  /** Zero-based position in the session's submitted records, or null when attribution is uncertain. */
  inputRecordIndex: number | null;
  source: string;
  provider: string;
  eventId: number;
  recordId: number;
  recordIdText?: string | null;
  fallbackIdentity?: string | null;
  machine?: string | null;
  channel?: string | null;
  activityId?: string | null;
}

export type DiagnosisEvidence =
  | { kind: "intune"; value: DiagnosisIntuneEvidence }
  | { kind: "esp"; value: DiagnosisIntuneEvidence }
  | { kind: "sccm"; value: DiagnosisSccmEvidence }
  | { kind: "dsregcmdRaw"; value: string }
  | { kind: "textLog"; value: DiagnosisTextLogEvidence }
  | { kind: "event"; value: DiagnosisEventEvidence };

export interface DiagnosisCoverageGap {
  id: string;
  source: string;
  state: DiagnosisCoverageState;
  detail: string;
  evidence: DiagnosisEvidence[];
  /**
   * Ordinals of the caller-supplied coverage gaps this row reports; absent for a gap the engine
   * found itself. Unlike the row's text, these survive the engine's redacted display projection.
   */
  inputIndices?: number[];
}

export interface DiagnosisFinding {
  findingId: string;
  class: DiagnosisFindingClass;
  severity: DiagnosisFindingSeverity;
  confidence: DiagnosisFindingConfidence;
  title: string;
  summary: string;
  evidence: DiagnosisEvidence[];
  evidenceOmitted: number;
  coverageGaps: DiagnosisCoverageGap[];
  recommendedChecks: string[];
}

export interface DiagnosisErrorToken {
  raw: string;
  decimal?: number | null;
  hex?: string | null;
  malformed: boolean;
  found: boolean;
  description?: string | null;
  category?: string | null;
}

export interface EventDiagnosis {
  evidence: DiagnosisEvidence[];
  family: "autopilot" | "esp" | "mdmEnrollment" | "configMgrClient" | "other";
  findings: DiagnosisFinding[];
  errorTokens: DiagnosisErrorToken[];
}

export type DiagnosisCorrelationBasis =
  | "exactIdentifier"
  | "candidateIdentifier"
  | "timestampOnly";
export type DiagnosisCorrelationStatus =
  | "exact"
  | "candidate"
  | "ambiguous"
  | "coverageBlocked"
  | "notCausal";

export interface DiagnosisCorrelationEvidence {
  originId: string;
  field: string;
  value: string;
}

export interface DiagnosisCorrelationEdge {
  left: string;
  right: string | null;
  basis: DiagnosisCorrelationBasis;
  status: DiagnosisCorrelationStatus;
  candidateIds: string[];
  evidence: DiagnosisCorrelationEvidence[];
}

export interface DiagnosisOverview {
  outcome:
    | "confirmedFailure"
    | "contradictoryEvidence"
    | "symptomsOnly"
    | "insufficientEvidence"
    | "noFindings";
  headline: string;
  findingCount: number;
  actionableFindingCount: number;
  coverageGapCount: number;
  evidenceCount: number;
  correlationCount: number;
  errorTokenEventCount: number;
}

export interface DiagnosisSummary {
  findings: DiagnosisFinding[];
  evidence: DiagnosisEvidence[];
  coverageGaps: DiagnosisCoverageGap[];
  correlations: DiagnosisCorrelationEdge[];
  events: EventDiagnosis[];
  overview: DiagnosisOverview;
}
