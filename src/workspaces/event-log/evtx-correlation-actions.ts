import { CORRELATION_CHAIN_RENDER_LIMIT, resolveOmittedChain, type ChainSelection, type CorrelationChain, type CorrelationChainModel } from "./evtx-correlation-chains";
import { renderCapNotice } from "./evtx-correlation-copy";
import { chainTitle } from "./evtx-correlation-view-model";
import type { EvtxRecordScopeCounts } from "./evtx-filter";
import { archiveRecordForEvidence, describeScopeCounts } from "./evtx-insights-data";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { submittedEventTime } from "./evtx-detail-context-model";
import { archivedIdentityMatches, buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { scopeForChain, withholdDisputedOrigins } from "./evtx-origin-scope";
import { useEvtxStore } from "./evtx-store";
import type { EvtxRecord } from "./types";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";

/** Keep the ranked prefix intact. Table actions must receive the same model that owns the displayed row. */
export function withSelectedChain(data: EvtxCorrelationData, target: ChainSelection): EvtxCorrelationData {
  const { model, counts } = data;
  // A retry can retain complete detail even before the first page settles or after lookup fails.
  const retainedChoice = "chainId" in target && counts !== null && !counts.updating && counts.builtFor === data.builtFor &&
    (data.stage === "pending" || data.stage === "scanning" || data.stage === "edgesOnly");
  if (!model?.beyondCap || model.chains.length !== CORRELATION_CHAIN_RENDER_LIMIT ||
      (!retainedChoice && (data.stage !== "ready" || data.error !== null)) || data.updating || !data.hasItems || data.builtFor === null ||
      !model.edgeInputComplete || !data.edges.complete || data.edges.error !== null || data.scan.state !== "complete" ||
      model.chains.some(row => "memberId" in target ? row.memberIds.includes(target.memberId) : row.id === target.chainId)) {
    return data;
  }
  const extra = resolveOmittedChain(model, target, data.itemsById);
  if (!extra || extra.rejectedEvidence) return data;
  if (!extra.memberIds.length) {
    const { unplaced, unplacedList, origins } = data;
    if (!unplaced.scanComplete || !unplaced.unplacedListComplete || !unplacedList || !origins ||
        !extra.unresolvedMemberIds.length) return data;
    const verified = new Set(unplacedList.items
      .filter(row => !unplacedList.disputedRows?.has(row))
      .map(row => row.origin));
    for (const id of extra.unresolvedMemberIds) {
      const origin = origins.get(id);
      if (!unplaced.unplacedIds.has(id) || data.duplicateOriginIds?.has(id) || !origin ||
          Array.isArray(origin) || origin.kind !== "event" || origin.inputOrdinal === undefined ||
          data.currentDisputedOrdinals?.has(origin.inputOrdinal) || !verified.has(origin)) return data;
      const record = data.inputRecords[origin.inputOrdinal];
      if (!record || submittedEventTime(record) !== null ||
          soleRecordForOrigin(origin, buildOriginIndex([record], data.inputRecords)) !== record) return data;
    }
  }
  return { ...data, model: { ...model, chains: [...model.chains, extra], omittedCount: model.omittedCount - 1 } };
}

export function chainListNotice(model: CorrelationChainModel): string | null {
  if (model.chains.length <= CORRELATION_CHAIN_RENDER_LIMIT) {
    return renderCapNotice({ ...model, shown: model.chains.length });
  }
  return model.omittedCount === 0 ? null
    : `Showing the first ${CORRELATION_CHAIN_RENDER_LIMIT} rows and the selected row of ${model.totalCount.toLocaleString()}. ${model.omittedCount.toLocaleString()} omitted.`;
}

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
  let origins = data.origins;
  if (origins && (data.currentDisputedOrdinals?.size || disputed?.size)) {
    const ordinals = new Set(data.currentDisputedOrdinals);
    for (const ordinal of disputed ?? []) ordinals.add(ordinal);
    const checked = new Map(origins);
    withholdDisputedOrigins(checked, data.inputRecords, ordinals, new Set<string>());
    origins = checked;
  }
  const chainScope = scopeForChain(chain, origins, loadedOriginIndex(data.inputRecords), {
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
