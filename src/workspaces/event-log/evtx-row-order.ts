/**
 * The order the record grid renders, shared by the grid and by Details Previous and Next so the
 * two cannot drift: sorted by the grid's sort, grouped by Group by, and with the records of
 * collapsed groups left out (they are not rows).
 */
import { buildGroupedRows, type EvtxGroupField } from "./evtx-filter";
import type { EvtxTimeZoneMode } from "./evtx-time";
import type { EvtxRecord } from "./types";

/** The records that have a row, in row order. */
export function renderedRecords(
  sorted: EvtxRecord[],
  groupBy: EvtxGroupField[],
  collapsedGroups: ReadonlySet<string>,
  timeZoneMode: EvtxTimeZoneMode,
): EvtxRecord[] {
  const records: EvtxRecord[] = [];
  for (const row of buildGroupedRows(sorted, groupBy, collapsedGroups, timeZoneMode)) {
    if (row.kind === "record") records.push(row.record);
  }
  return records;
}
