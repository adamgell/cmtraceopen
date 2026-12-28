import { memo, useEffectEvent, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button } from "@fluentui/react-components";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import type { LogEntry } from "../../types/log";
import {
  EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
  isAnalysisEntryProjected,
  isAnalysisRecordProjected,
} from "./event-analysis-session";
import { bundleOfSource } from "./evtx-collector-bundle";
import { type buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { normalizedProvenance } from "./evtx-origin-text";
import type { EvtxRecord } from "./types";
import { isEventOrigin, type TimelineOrigin, type UnifiedTimeline } from "./unified-timeline";

// Match diagnosis_display_text_prefix when a scalar boundary splits a masking token.
function summaryCut(value: string, prefix: string) {
  const start = prefix.lastIndexOf("[");
  if (start >= 0) {
    const token = /\[(?:redacted|[a-z]+:[0-9a-fA-F]{16})\]/y;
    token.lastIndex = start;
    const marker = token.exec(value)?.[0];
    if (marker && token.lastIndex > prefix.length) return { prefix: prefix.slice(0, start), marker };
  }
  return { prefix, marker: "" };
}

// Expand only a native summary reproduced exactly from its ordered source fields.
function clippedMessage(record: EvtxRecord): (() => string) | null {
  const fields = record.eventData.slice(0, 5);
  if (fields.filter(({ name }) => name === "Message").length !== 1) return null;
  let clipped = false;
  const parts = fields.map(({ name, value }) => {
    const scalars = Array.from(value.slice(0, 162));
    if (scalars.length <= 80) return `${name}: ${value}`;
    if (name === "Message") clipped = true;
    const { prefix, marker } = summaryCut(value, scalars.slice(0, 77).join(""));
    if (!marker || marker.length > 77) return `${name}: ${prefix}...`;
    const shorter = scalars.slice(0, 77 - marker.length).join("");
    return `${name}: ${summaryCut(prefix, shorter).prefix}...${marker}`;
  });
  if (!clipped) return null;
  if (parts.join("; ") !== record.message) {
    // rendered.rs appends conflict details after summarizing the provider fields.
    // Only the original insertions can distinguish them from same-named provider data.
    const { insertionStrings } = record;
    if (!insertionStrings || record.eventData.length !== fields.length ||
        fields[fields.length - 1].name !== "IdentityConflict") return null;
    let count = 0;
    for (const value of insertionStrings) {
      if (value === "") continue;
      if (count >= fields.length - 1 || fields[count].value !== value) return null;
      count++;
    }
    if (fields.some(({ name }, i) => i >= count && name !== "IdentityConflict")) return null;
    if (parts.slice(0, count).join("; ") !== record.message) return null;
    fields.length = count;
  }
  return () => fields.map(({ name, value }, i) =>
    name === "Message" ? `${name}: ${value}` : parts[i],
  ).join("; ");
}

interface MessageInput {
  row: UnifiedTimeline["unplaced"][number];
  records: ReturnType<typeof buildOriginIndex> | undefined;
  entries: readonly LogEntry[] | undefined;
}

function archivedIdentityMatches(origin: Extract<TimelineOrigin, { kind: "log" }>, record: EvtxRecord): boolean {
  const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
  const file = boundUtf8WithDigest(record.sourceLabel, limit);
  if (origin.file !== file || origin.source !== file) return false;

  const compact = (value: string | null, foldAscii = false) =>
    value === null ? null : boundUtf8WithDigest(value, limit, foldAscii);
  const bundle = bundleOfSource(record.sourceLabel);
  const machine = normalizedProvenance(record.computer);
  const boundedComputer = boundUtf8WithDigest(record.computer, limit, true);

  // Rust derives provenance from the received record before compacting the log origin.
  const nativeMatches = origin.bundle === compact(bundle)
    && origin.component === compact(normalizedProvenance(record.provider))
    && origin.machine === (machine === record.computer ? boundedComputer : compact(machine, true));
  // Transport projection bounds the source and folds provider and computer digests first.
  const projectedMatches = origin.bundle === (file === record.sourceLabel ? bundle : bundleOfSource(file))
    && origin.component === normalizedProvenance(boundUtf8WithDigest(record.provider, limit, true))
    && origin.machine === normalizedProvenance(boundedComputer);

  // Measuring the complete record is only necessary when projection changes the verdict.
  if (nativeMatches === projectedMatches) return nativeMatches;
  return isAnalysisRecordProjected(record) ? projectedMatches : nativeMatches;
}

function localMessage({ row, records, entries }: MessageInput, archive: EvtxRecord | null): (() => string) | null {
  const { origin, logInput } = row;
  const original = (message: string) => message !== row.message ? () => message : null;
  if (isEventOrigin(origin)) {
    const record = records && !logInput && soleRecordForOrigin(origin, records);
    if (!record || record.timestampEpoch !== null) return null;
    return clippedMessage(record) ?? original(record.message);
  }
  if (logInput?.kind === "record") return archive ? original(archive.message) : null;
  const entry = standaloneLogEntry(row, entries);
  return entry ? original(entry.message) : null;
}

function validLogPosition(ordinal: number, recordId: number): boolean {
  return Number.isSafeInteger(ordinal) && ordinal >= 0 && Number.isSafeInteger(recordId) && recordId >= 0;
}

/** Resolve the submitted archive row independently of whether its message needs expansion. */
function archivedLogRecord(row: MessageInput["row"], records: MessageInput["records"]): EvtxRecord | null {
  const { origin, logInput } = row;
  if (origin.kind !== "log" || logInput?.kind !== "record" ||
      !validLogPosition(logInput.ordinal, origin.recordId)) return null;
  const record = records?.inputs?.[logInput.ordinal];
  if (record?.originKind !== "log" || record.timestampEpoch !== null ||
      record.eventRecordId !== origin.recordId || origin.line !== Math.min(record.eventRecordId, 0xffff_ffff) ||
      !archivedIdentityMatches(origin, record)) return null;
  return record;
}

/** Resolve the exact standalone analysis input before expanding text or opening its viewer line. */
export function standaloneLogEntry(row: MessageInput["row"], entries: MessageInput["entries"]): LogEntry | null {
  const { origin, logInput } = row;
  if (origin.kind !== "log" || logInput?.kind !== "entry" ||
      !validLogPosition(logInput.ordinal, origin.recordId)) return null;
  const entry = entries?.[logInput.ordinal];
  if (!entry || entry.timestamp !== null || (entry.sourceRecordId ?? entry.id) !== origin.recordId ||
      entry.lineNumber !== origin.line || origin.machine !== null) return null;
  const compact = (value: string | null) => value === null ? null
    : boundUtf8WithDigest(value, EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
  const file = entry.retiredSource?.path ?? entry.filePath;
  const source = entry.sourceFile ?? file;
  if (origin.component !== compact(entry.component) || origin.file !== compact(file) ||
      origin.source !== compact(source)) return null;

  // Rust derives the bundle from the received paths before compacting the log origin.
  const nativeMatches = origin.bundle === compact(bundleOfSource(source) ?? bundleOfSource(file));
  if (source !== origin.source || file !== origin.file) {
    const projectedMatches = origin.bundle === (bundleOfSource(origin.source) ?? bundleOfSource(origin.file));
    if (nativeMatches !== projectedMatches && isAnalysisEntryProjected(entry)) {
      return projectedMatches ? entry : null;
    }
  }
  return nativeMatches ? entry : null;
}

export function messagePreview(message: string) {
  return <div style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{message}</div>;
}

export const FullMessage = memo(function FullMessage(input: MessageInput & {
  sourceKey?: string;
  preview?: ReactNode;
  renderActions?: (archive: EvtxRecord | null) => ReactNode;
  onFocusedUnmount?: () => void;
  fitToContainer?: boolean;
}) {
  const { row, records, entries } = input;
  const archive = useMemo(() => archivedLogRecord(row, records), [row, records]);
  const read = useMemo(() => localMessage({ row, records, entries }, archive), [row, records, entries, archive]);
  const preview = input.preview ?? messagePreview(row.message);
  return (
    <>
      {input.renderActions?.(archive)}
      {read ? (
        <ExpandableMessage
          key={input.sourceKey}
          read={read}
          preview={preview}
          onFocusedUnmount={input.onFocusedUnmount}
          fitToContainer={input.fitToContainer}
        />
      ) : preview}
    </>
  );
});

function ExpandableMessage({ read, preview, onFocusedUnmount, fitToContainer }: {
  read: () => string;
  preview: ReactNode;
  onFocusedUnmount?: () => void;
  fitToContainer?: boolean;
}) {
  const button = useRef<HTMLButtonElement>(null);
  const region = useRef<HTMLDivElement>(null);
  const restoreFocus = useEffectEvent(() => {
    if (!onFocusedUnmount) return;
    const doc = button.current?.ownerDocument;
    if (doc?.hasFocus() && (doc.activeElement === button.current || doc.activeElement === region.current)) {
      onFocusedUnmount();
    }
  });
  useLayoutEffect(() => () => restoreFocus(), []);
  const [open, setOpen] = useState(false);
  // Keep the focus outline inside the timeline scrollport.
  const ceiling = "16rem";
  const maxHeight = fitToContainer ? `min(${ceiling}, calc(100cqh - 4px))` : ceiling;
  return (
    <>
      {!open && preview}
      <Button ref={button} size="small" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Hide full message" : "Show full message"}
      </Button>
      {open && (
        <div ref={region} role="region" aria-label="Full message" tabIndex={0}
          style={{ flexBasis: "100%", minWidth: 0, maxHeight, overflow: "auto", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
          {read()}
        </div>
      )}
    </>
  );
}
