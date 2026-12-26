/**
 * How the diagnose command carries coverage gaps to the engine, as a pure projection.
 *
 * Kept apart from `commands.ts` so code that needs to know what the engine received (which input
 * ordinal is which caller gap) can compute it without the IPC module, which many tests replace.
 */
import { boundUtf8WithDigest } from "./bounded-utf8";
import { remoteHostKey } from "./event-log-machine";
import { retainDiagnosisCoverageGaps } from "../workspaces/event-log/evtx-coverage";
import type { EvtxCoverageGap } from "../workspaces/event-log/types";

export const EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT = 4 * 1024;
const EVENT_LOG_DIAGNOSIS_COVERAGE_GAP_LIMIT = 256;
const DIAGNOSIS_COVERAGE_PROJECTION_SOURCE = "diagnosis-input-projection";
const MAX_U64_TEXT = "18446744073709551615";

function canonicalCoverageRecordIdText(value: string): string {
  if (!/^\d+$/.test(value)) {
    throw new Error("EventRecordID text must be an unsigned decimal integer.");
  }
  let firstSignificant = 0;
  while (
    firstSignificant < value.length - 1 &&
    value.charCodeAt(firstSignificant) === 0x30
  ) {
    firstSignificant += 1;
  }
  const canonical = value.slice(firstSignificant);
  if (
    canonical.length > MAX_U64_TEXT.length ||
    (canonical.length === MAX_U64_TEXT.length && canonical > MAX_U64_TEXT)
  ) {
    throw new Error("EventRecordID text exceeds the unsigned 64-bit range.");
  }
  return canonical;
}

function boundDiagnosisCoverageReason(reason: string, remoteMachine?: string): string {
  const bounded = boundUtf8WithDigest(reason, EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT);
  if (remoteMachine === undefined || bounded === reason) return bounded;

  const marker = /…\[truncated:[0-9a-f]{16}\]$/u.exec(bounded);
  if (marker === null) return bounded;
  // Keep the original digest and complete earlier occurrences for the native redactor.
  const start = Math.max(0, marker.index - remoteMachine.length + 1);
  const end = marker.index + remoteMachine.length - 1;
  const contextStart = Math.max(0, start - 2);
  const asciiLowercase = (text: string) => text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  const alias = asciiLowercase(remoteHostKey(remoteMachine)).replace(/[.*+?^$(){}|[\]\\]/g, "\\$&");
  // A sentence period ends a hostname, while a dot followed by a label does not.
  const labelChar = "[\\p{Alphabetic}\\p{Number}_-]";
  const leftChar = "[\\p{Alphabetic}\\p{Number}_.-]";
  const pattern = new RegExp("(?<!" + leftChar + ")" + alias + "(?!" + labelChar + "|\\." + labelChar + ")", "gu");
  pattern.lastIndex = start - contextStart;
  const occurrence = pattern.exec(asciiLowercase(reason.slice(contextStart, end + 3)));
  const occurrenceStart = occurrence === null ? marker.index : contextStart + occurrence.index;
  return occurrenceStart < marker.index ? bounded.slice(0, occurrenceStart) + marker[0] : bounded;
}

/** Each echoed input index addresses the corresponding original in wire order.
 * The transport notice has no corresponding caller gap. */
export function projectDiagnosisCoverageGaps(coverageGaps: EvtxCoverageGap[]): {
  gaps: EvtxCoverageGap[];
  retainedOriginals: EvtxCoverageGap[];
} {
  let compactedFieldCount = 0;
  const originals = new Map<EvtxCoverageGap, EvtxCoverageGap>();
  const projected = coverageGaps.map((gap) => {
    const source = boundUtf8WithDigest(
      gap.source,
      EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT,
    );
    const reason = boundDiagnosisCoverageReason(gap.reason, gap.remoteMachine);
    const provider =
      gap.providerMessage === undefined
        ? undefined
        : boundUtf8WithDigest(
            gap.providerMessage.provider,
            EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT,
          );
    const eventRecordIdText =
      gap.eventRecordIdText === undefined
        ? undefined
        : canonicalCoverageRecordIdText(gap.eventRecordIdText);
    compactedFieldCount += Number(source !== gap.source);
    compactedFieldCount += Number(reason !== gap.reason);
    compactedFieldCount += Number(
      provider !== undefined && provider !== gap.providerMessage?.provider,
    );
    const unchanged =
      source === gap.source &&
      reason === gap.reason &&
      provider === gap.providerMessage?.provider &&
      eventRecordIdText === gap.eventRecordIdText;
    if (unchanged) return gap;
    const bounded: EvtxCoverageGap = {
      ...gap,
      source,
      reason,
      ...(eventRecordIdText === undefined ? {} : { eventRecordIdText }),
      ...(gap.providerMessage === undefined
        ? {}
        : {
            providerMessage: {
              ...gap.providerMessage,
              provider: provider!,
            },
          }),
    };
    originals.set(bounded, gap);
    return bounded;
  });

  if (compactedFieldCount === 0 && projected.length <= EVENT_LOG_DIAGNOSIS_COVERAGE_GAP_LIMIT) {
    return { gaps: originals.size ? projected : coverageGaps, retainedOriginals: coverageGaps };
  }

  // A capped merge has already reserved a slot. Preserve its omission count
  // alongside the transport notice without displacing another original gap.
  const last = projected[projected.length - 1];
  const previousNotice = projected.length === EVENT_LOG_DIAGNOSIS_COVERAGE_GAP_LIMIT &&
    last.source === "frontend-diagnosis" && last.kind === "limitReached"
    ? projected.pop()
    : undefined;
  const retained = retainDiagnosisCoverageGaps(projected, EVENT_LOG_DIAGNOSIS_COVERAGE_GAP_LIMIT - 1);
  const omittedOriginalGapCount = projected.length - retained.length;
  const fieldLabel = compactedFieldCount === 1 ? "field" : "fields";
  const gapLabel = omittedOriginalGapCount === 1 ? "gap" : "gaps";
  const reason =
    `Diagnosis coverage transport compacted ${compactedFieldCount} oversized text ${fieldLabel} ` +
    `to ${EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT} UTF-8 bytes` +
    (previousNotice
      ? `. ${previousNotice.reason}`
      : ` and omitted ${omittedOriginalGapCount} original coverage ${gapLabel} to reserve this projection notice.`);
  return {
    retainedOriginals: retained.map((gap) => originals.get(gap) ?? gap),
    gaps: [
      ...retained,
      {
        source: DIAGNOSIS_COVERAGE_PROJECTION_SOURCE,
        kind: "limit",
        reason: boundUtf8WithDigest(reason, EVENT_LOG_DIAGNOSIS_COVERAGE_FIELD_BYTE_LIMIT),
      },
    ],
  };
}
