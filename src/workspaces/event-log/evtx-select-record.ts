/**
 * The one entry point for selecting a record from a view (spec section 9, "Row click (any view)"):
 * select it, switch the rail to Details and show the rail if it is hidden.
 *
 * It is an action rather than an effect on `selectedRecordId` on purpose. The store reassigns the
 * selection when it reconciles or restores records, and those changes must not reopen a rail the
 * user closed; and clicking the row that is already selected changes no id, yet must still bring
 * the Details tab back. Every view calls this from its click and Enter/Space handlers.
 */
import { focusTableViewTab } from "./evtx-correlation-actions";
import { resolveMarkerClick } from "./evtx-correlation-dock-model";
import { buildGroupedRows } from "./evtx-filter";
import { useEvtxLayoutStore } from "./evtx-layout-store";
import { useEvtxStore } from "./evtx-store";
import type { EvtxRecord } from "./types";
import type { TimelineOrigin } from "./unified-timeline";

/**
 * A row click or Enter/Space on a row. Arrow, Home and End are selection moves and call
 * `setSelectedRecordId` directly. Clearing the selection is the Close button's job, so this takes
 * an id only and a click on the selected row keeps it selected.
 */
export function selectRecordAndShowDetails(id: number): void {
  useEvtxStore.getState().setSelectedRecordId(id);
  const layout = useEvtxLayoutStore.getState();
  layout.setRailTab("details");
  layout.setPanel("insights", true);
}

export function showArchiveRecord(origin: Extract<TimelineOrigin, { kind: "log" }>, citedRecord?: EvtxRecord, untimedOnly = false): void {
  const { records, groupBy, collapsedGroups, timeZoneMode, toggleGroup } = useEvtxStore.getState();
  const match = resolveMarkerClick(origin, records, { citedRecord, untimedOnly });
  if (match.kind !== "select") return;
  if (collapsedGroups.size > 0) {
    const target = citedRecord ?? records.find((record) => record.id === match.recordId);
    if (!target) return;
    // Walk the target's full ancestry, including groups hidden under a collapsed parent.
    for (const row of buildGroupedRows([target], groupBy, new Set(), timeZoneMode)) {
      if (row.kind === "group" && collapsedGroups.has(row.key)) toggleGroup(row.key);
    }
  }
  useEvtxLayoutStore.getState().setActiveView("table");
  selectRecordAndShowDetails(match.recordId);
  focusTableViewTab();
}
