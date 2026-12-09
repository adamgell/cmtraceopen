import { Button } from "@fluentui/react-components";
import { useMemo } from "react";
import { resolveMarkerClick } from "./evtx-correlation-dock-model";
import { WAIT_FOR_UPDATE_REASON } from "./evtx-unplaced";
import type { EvtxRecord } from "./types";
import type { TimelineOrigin } from "./unified-timeline";

type LogOrigin = Extract<TimelineOrigin, { kind: "log" }>;

export interface ArchiveRecordNavigation {
  records: readonly EvtxRecord[];
  show: (origin: LogOrigin, citedRecord?: EvtxRecord) => void;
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
  const { records, show } = navigation;
  const match = useMemo(() => {
    if (origin === null || (citedRecord !== undefined && !records.includes(citedRecord))) return null;
    return resolveMarkerClick(origin, records);
  }, [origin, records, citedRecord]);
  const reason = updating
    ? WAIT_FOR_UPDATE_REASON
    : match?.kind === "select"
      ? null
      : match?.selectability === "ambiguous"
        ? "More than one loaded log record matches this entry, so none is selected."
        : "No loaded log record matches this entry, so no record is selected.";

  return (
    <Button
      appearance="subtle"
      size="small"
      style={{ fontSize: `${fontSize}px` }}
      aria-label={`Show in table: ${label}`}
      aria-description={reason ?? undefined}
      title={reason ?? undefined}
      disabledFocusable={reason !== null}
      onClick={reason === null && origin !== null ? () => show(origin, citedRecord) : undefined}
    >
      Show in table
    </Button>
  );
}
