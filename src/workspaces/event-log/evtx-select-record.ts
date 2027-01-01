/**
 * The one entry point for selecting a record from a view (spec section 9, "Row click (any view)"):
 * select it, switch the rail to Details and show the rail if it is hidden.
 *
 * It is an action rather than an effect on `selectedRecordId` on purpose. The store reassigns the
 * selection when it reconciles or restores records, and those changes must not reopen a rail the
 * user closed; and clicking the row that is already selected changes no id, yet must still bring
 * the Details tab back. Every view calls this from its click and Enter/Space handlers.
 */
import { filesWindowAnchor } from "./evtx-comparison";
import { buildGroupedRows, selectVisibleRecords } from "./evtx-filter";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { comparisonVisibility, useEvtxStore } from "./evtx-store";
import type { EvtxRecord } from "./types";

/**
 * A row click or Enter/Space on a row. Arrow, Home and End are selection moves and call
 * `setSelectedRecordId` directly. Clearing the selection is the Close button's job, so this takes
 * an id only and a click on the selected row keeps it selected.
 */
export function selectRecordAndShowDetails(id: number): void {
  useEvtxStore.getState().setSelectedRecordId(id);
  showDetails();
}

function showDetails(): void {
  const layout = useEvtxLayoutStore.getState();
  layout.setRailTab("details");
  layout.setPanel("insights", true);
}

export function isUniqueArchiveTarget(target: EvtxRecord, records: readonly EvtxRecord[]): boolean {
  if (target.originKind !== "log" || !Number.isSafeInteger(target.id) || target.id < 0) return false;
  // A filter can hide a second row with the same grid ID.
  let found = false;
  for (const record of records) {
    if (record.id !== target.id) continue;
    if (found || record !== target) return false;
    found = true;
  }
  return found;
}

/** Recheck the submitted object against the filters in effect at activation. */
export function isRecordVisible(
  target: EvtxRecord, state: ReturnType<typeof useEvtxStore.getState>,
  nowEpoch = state.sourceMode === "files" ? filesWindowAnchor(state.records, Date.now()) : Date.now(),
): boolean {
  return selectVisibleRecords({
    ...comparisonVisibility(state),
    records: state.records,
    timeWindow: state.timeWindow,
    nowEpoch,
    timeRange: state.timeRange,
    scopeRecords: state.recordScope?.records ?? null,
  }).includes(target);
}

/** Recheck the verified analysis input against the current table before changing the view. */
export function showArchiveRecord(target: EvtxRecord, nowEpoch?: number): boolean {
  const state = useEvtxStore.getState();
  const { records, groupBy, collapsedGroups, timeZoneMode, toggleGroup } = state;
  if (state.isLoading || !isUniqueArchiveTarget(target, records) || !isRecordVisible(target, state, nowEpoch)) return false;

  if (collapsedGroups.size > 0) {
    // Include child groups hidden beneath a collapsed parent.
    for (const row of buildGroupedRows([target], groupBy, new Set(), timeZoneMode)) {
      if (row.kind === "group" && collapsedGroups.has(row.key)) toggleGroup(row.key);
    }
  }
  useEvtxLayoutStore.getState().setActiveView("table");
  state.selectAndRevealRecord(target.id);
  showDetails();
  document.getElementById(evtxViewTabId("table"))?.focus();
  return true;
}
