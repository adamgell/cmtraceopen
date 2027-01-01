import {
  CORRELATION_CHAIN_RENDER_LIMIT, resolveOmittedChain, type ChainSelection,
} from "./evtx-correlation-chains";
import { buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { submittedEventTime } from "./evtx-time";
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
