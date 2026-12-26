import { Button } from "@fluentui/react-components";
import { useMemo } from "react";
import { resolveMarkerClick, selectabilityPhrase } from "./evtx-correlation-dock-model";
import { WAIT_FOR_UPDATE_REASON } from "./evtx-unplaced";
import type { EvtxRecord } from "./types";
import type { TimelineOrigin } from "./unified-timeline";

type LogOrigin = Extract<TimelineOrigin, { kind: "log" }>;

export interface ArchiveRecordNavigation {
  records: readonly EvtxRecord[];
  inputRecords?: readonly EvtxRecord[];
  untimedOnly?: boolean;
  show: (origin: LogOrigin, citedRecord?: EvtxRecord, untimedOnly?: boolean) => void;
}

interface EvtxArchiveRecordActionProps {
  origin: LogOrigin | null;
  label: string;
  updating: boolean;
  fontSize: number;
  navigation: ArchiveRecordNavigation;
  citedRecord?: EvtxRecord;
}

export function EvtxArchiveRecordAction({ origin, label, updating, fontSize, navigation, citedRecord }: EvtxArchiveRecordActionProps) {
  const { records, inputRecords, show, untimedOnly } = navigation;
  const match = useMemo(() => {
    return origin === null ? null : resolveMarkerClick(origin, records, citedRecord, untimedOnly, inputRecords);
  }, [origin, records, citedRecord, untimedOnly, inputRecords]);
  const reason = updating
    ? WAIT_FOR_UPDATE_REASON
    : match?.kind === "select"
      ? null
      : selectabilityPhrase(match?.selectability === "ambiguous" ? "ambiguous" : "notLoaded", "log");

  return (
    <Button
      appearance="subtle"
      size="small"
      style={{ fontSize: `${fontSize}px` }}
      aria-label={`Show in table: ${label}`}
      aria-description={reason ?? undefined}
      title={reason ?? undefined}
      disabledFocusable={reason !== null}
      onClick={reason === null && origin !== null && match?.kind === "select" ? () => {
        const rendered = citedRecord ?? records.find((record) => record.id === match.recordId);
        if (rendered !== undefined) show(origin, rendered, untimedOnly);
      } : undefined}
    >
      Show in table
    </Button>
  );
}
