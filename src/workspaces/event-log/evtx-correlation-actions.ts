import type { CorrelationChain } from "./evtx-correlation-chains";
import { chainTitle } from "./evtx-correlation-view-model";
import type { EvtxRecordScopeCounts } from "./evtx-filter";
import { describeScopeCounts } from "./evtx-insights-data";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { buildOriginIndex } from "./evtx-origin-record";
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

/** Return any refusal for the caller to announce next to the action. */
export function showChainInTable(chain: CorrelationChain, data: EvtxCorrelationData): string | null {
  const { model } = data;
  if (data.updating || !data.hasItems || model === null || !model.chains.includes(chain)) return null;
  const chainScope = scopeForChain(chain, data.origins, loadedOriginIndex(data.inputRecords), {
    edgeInputComplete: model.edgeInputComplete,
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
