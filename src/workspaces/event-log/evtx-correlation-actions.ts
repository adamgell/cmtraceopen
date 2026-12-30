import type { CorrelationChain } from "./evtx-correlation-chains";
import { chainTitle } from "./evtx-correlation-view-model";
import type { EvtxRecordScopeCounts } from "./evtx-filter";
import { archiveRecordForEvidence, describeScopeCounts } from "./evtx-insights-data";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { archivedIdentityMatches, buildOriginIndex } from "./evtx-origin-record";
import { scopeForChain } from "./evtx-origin-scope";
import { useEvtxStore } from "./evtx-store";
import type { EvtxRecord } from "./types";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";

/** Build on demand so live-tail batches do not repeatedly index every loaded record. */
export function loadedOriginIndex(inputs: readonly EvtxRecord[]) {
  return buildOriginIndex(useEvtxStore.getState().records, inputs);
}

/** Only claim an absence for entries that could actually be looked up. */
export function scopeFailureText(counts: EvtxRecordScopeCounts, eventsLoading: boolean): string {
  if (eventsLoading) {
    return "The table was not filtered: events are still loading. Try again when loading has finished.";
  }
  const reasons = describeScopeCounts(counts, "chain");
  return reasons.length > 0
    ? `The table was not filtered: this chain names no event it can show. ${reasons.join(" ")}`
    : "The table was not filtered: this chain names no event it can show.";
}

/** Resolve the timed claim before checking ownership in the current grid. */
export function archiveChainRecord(data: EvtxCorrelationData, id: string, disputed?: ReadonlySet<number>) {
  const item = data.itemsById.get(id);
  if (!item || data.updating || data.stage !== "ready" || data.error !== null || data.builtFor === null) return null;
  const { origin, logInput, timestampMs } = item;
  if (origin.kind !== "log" || logInput?.kind !== "record" || data.origins?.get(id) !== origin ||
      data.duplicateOriginIds?.has(id) || disputed?.has(logInput.ordinal) || !Number.isSafeInteger(timestampMs)) return null;
  const record = archiveRecordForEvidence(
    { archiveRecordIndex: logInput.ordinal, entryId: origin.recordId, lineNumber: origin.line },
    data.inputRecords, data.currentDisputedOrdinals,
  );
  return record && record.timestampEpoch === timestampMs && archivedIdentityMatches(origin, record) ? record : null;
}

function uniqueOwner(rows: readonly EvtxRecord[]) {
  let owners: Map<number, EvtxRecord | null> | undefined;
  return (record: EvtxRecord) => {
    if (!owners) {
      owners = new Map();
      for (const row of rows) owners.set(row.id, owners.has(row.id) ? null : row);
    }
    return owners.get(record.id) === record;
  };
}

/** Return any refusal for the caller to announce next to the action. */
export function showChainInTable(
  chain: CorrelationChain, data: EvtxCorrelationData, disputed?: ReadonlySet<number>,
): string | null {
  const { model } = data;
  if (data.updating || !data.hasItems || model === null || !model.chains.includes(chain)) return null;
  const submitted = uniqueOwner(data.inputRecords);
  const loaded = uniqueOwner(useEvtxStore.getState().records);
  const chainScope = scopeForChain(chain, data.origins, loadedOriginIndex(data.inputRecords), {
    edgeInputComplete: model.edgeInputComplete,
    archiveRecord: (id) => {
      const record = archiveChainRecord(data, id, disputed);
      return record && submitted(record) && loaded(record) ? record : null;
    },
  });
  const applied = useEvtxStore.getState().setRecordScope({
    ...chainScope,
    kind: "chain",
    title: chainTitle(chain),
    records: new Set(chainScope.records),
  });
  if (!applied) return scopeFailureText(chainScope.counts, useEvtxStore.getState().isLoading);

  useEvtxLayoutStore.getState().setActiveView("table");
  document.getElementById(evtxViewTabId("table"))?.focus();
  return null;
}
