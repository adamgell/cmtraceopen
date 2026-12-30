import { memo, useEffectEvent, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button } from "@fluentui/react-components";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import type { LogEntry } from "../../types/log";
import {
  EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
  isAnalysisEntryProjected,
} from "./event-analysis-session";
import { bundleOfSource } from "./evtx-collector-bundle";
import { archiveRecordForEvidence } from "./evtx-insights-data";
import { archivedIdentityMatches, type buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { messagePreviewProps } from "./evtx-unplaced";
import type { EvtxRecord } from "./types";
import { isEventOrigin, type UnplacedItem } from "./unified-timeline";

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

/** Check the entire received preview before either view limits the rows on display. */
export function conflictingUnplacedInputs(rows: readonly UnplacedItem[]): ReadonlySet<UnplacedItem> {
  const first = new Map<string, UnplacedItem>();
  const conflicts = new Set<UnplacedItem>();
  for (const row of rows) {
    const { origin, logInput } = row;
    if (origin.kind === "event" && logInput) continue;
    const input = origin.kind === "event" ? { kind: "record", ordinal: origin.inputOrdinal } : logInput;
    if (!input || input.ordinal === undefined || !Number.isSafeInteger(input.ordinal) || input.ordinal < 0) continue;
    const key = `${input.kind}:${input.ordinal}`;
    const previous = first.get(key);
    if (previous) {
      conflicts.add(previous);
      conflicts.add(row);
    } else {
      first.set(key, row);
    }
  }
  return conflicts;
}

interface MessageInput {
  row: UnplacedItem;
  records: ReturnType<typeof buildOriginIndex> | undefined;
  entries: readonly LogEntry[] | undefined;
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
  if (origin.kind !== "log" || logInput?.kind !== "record" || !records?.inputs) return null;
  const record = archiveRecordForEvidence(
    { archiveRecordIndex: logInput.ordinal, entryId: origin.recordId, lineNumber: origin.line },
    records.inputs,
  );
  if (!record || record.timestampEpoch !== null || !archivedIdentityMatches(origin, record)) return null;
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

export function messagePreview(row: UnplacedItem) {
  if (!row.message) return null;
  return (
    <div {...messagePreviewProps(row)} style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
      {row.message}
    </div>
  );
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
  const preview = input.preview ?? messagePreview(row);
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
  const fullText = useMemo(() => open ? read() : null, [open, read]);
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
          {fullText}
        </div>
      )}
    </>
  );
}
