import { withSelectedChain } from "./evtx-correlation-selection";
import { projectChainEvidence, type CorrelationChain } from "./evtx-correlation-chains";
import { recordOrdinal, samePreviewOrigin } from "./evtx-correlation-load";
import { scopeDisclosure } from "./evtx-correlation-copy";
import { buildChainPlot, type ChainPlot } from "./evtx-correlation-view-model";
import { dockCitationVetoed, machine, type bindWindowSelection } from "./evtx-detail-context-model";
import { timelineOriginId, type TimelineItem } from "./unified-timeline";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";

function currentClaim(item: TimelineItem, id: string | null, data: EvtxCorrelationData): boolean {
  // Duplicate IDs belong to the displayed model. Position and PID vetoes follow the current inputs.
  if (id !== null && data.duplicateOriginIds?.has(id)) return false;
  const position = recordOrdinal(item);
  if (position === undefined) return item.origin.kind === "log" && item.logInput?.kind === "entry";
  if (data.currentDisputedOrdinals?.has(position)) return false;
  const observed = data.currentObservedProcessIds?.get(position);
  return item.origin.kind !== "event" || item.origin.processId == null || observed === undefined ||
    item.origin.processId === observed;
}

function matchesMember(item: TimelineItem, id: string, data: EvtxCorrelationData): boolean {
  const member = data.itemsById.get(id);
  // The published lookup authorizes its own item. The window was decoded independently.
  return member !== undefined && data.origins?.get(id) === member.origin &&
    member.timestampMs === item.timestampMs && recordOrdinal(member) === recordOrdinal(item) &&
    member.logInput?.kind === item.logInput?.kind && member.logInput?.ordinal === item.logInput?.ordinal &&
    samePreviewOrigin(item.origin, member.origin);
}

export function dockEdgesComplete(data: EvtxCorrelationData): boolean {
  return data.edges.complete && data.edges.error === null && data.model?.edgeInputComplete === true;
}

/** Only a verified occurrence can open a row in the current Correlation view. */
export function activeDockChain(
  binding: ReturnType<typeof bindWindowSelection>,
  data: EvtxCorrelationData,
  conflicts?: ReadonlySet<string>,
): CorrelationChain | null {
  if (!binding?.selected || data.stage !== "ready" || data.updating || data.error !== null ||
    !data.hasItems || !data.model || !dockEdgesComplete(data) || data.builtFor !== binding.sessionKey ||
    data.inputRecords !== binding.inputRecords) return null;

  const { selected } = binding;
  const id = binding.uniqueSelectedId();
  if (id === null || recordOrdinal(selected) === undefined || !currentClaim(selected, id, data) ||
    !matchesMember(selected, id, data)) return null;

  const disputed = (member: string) => {
    const item = data.itemsById.get(member);
    return binding.duplicateOriginIds.has(member) || conflicts?.has(member) ||
      data.linkIdentity?.conflictingIds.has(member) ||
      (item ? !currentClaim(item, member, data) : data.duplicateOriginIds?.has(member));
  };
  const chain = withSelectedChain(data, { memberId: id }).model?.chains.find((row) =>
    (row.strength === "exact" || row.strength === "candidate") && row.memberIds.includes(id) &&
    !row.rejectedEvidence && row.unresolvedMemberIds.length === 0);
  if (!chain) return null;
  let scope: string | null = null;
  for (const member of chain.memberIds) {
    const item = data.itemsById.get(member);
    if (!item || disputed(member) || !binding.verifiedMember(item)) return null;
    if (item.origin.kind !== "event") continue;
    const host = machine(item);
    if (!host || (scope !== null && scope !== host)) return null;
    scope = host;
  }
  return projectChainEvidence(chain, row => dockCitationVetoed(row, data, binding.occurrences));
}

export function buildDockPlot(
  binding: ReturnType<typeof bindWindowSelection>,
  data: EvtxCorrelationData,
  conflicts?: ReadonlySet<string>,
): ChainPlot | null {
  if (!binding || (!binding.selected && !binding.archiveSelection)) return null;
  const { selected, window } = binding;
  const current = data.builtFor === binding.sessionKey && data.inputRecords === binding.inputRecords;
  const occurrenceIds = new Map<TimelineItem, string>();
  const displayId = (item: TimelineItem) => {
    if (!currentClaim(item, null, data)) return null;
    const id = timelineOriginId(item.origin);
    if (!binding.duplicateOriginIds.has(id) && !(current && data.duplicateOriginIds?.has(id))) return id;
    // A verified log position can identify a marker without authorizing a chain link.
    if (item.origin.kind !== "log" || !item.logInput) return null;
    const key = `dock:${item.logInput.kind}:${item.logInput.ordinal}:${id}`;
    occurrenceIds.set(item, key);
    return key;
  };
  const itemsById = new Map<string, TimelineItem>();
  let selectedId: string | null = null;
  if (selected) {
    selectedId = displayId(selected);
    if (selectedId === null) return null;
    itemsById.set(selectedId, selected);
  }

  const chain = activeDockChain(binding, data, conflicts);
  const members = new Set(chain?.memberIds);
  const nearby: TimelineItem[] = [];
  for (const item of binding.nearbyCandidates()) {
    if (!selected && (item.logInput?.kind !== "record" ||
        binding.inputRecords[item.logInput.ordinal]?.timestampEpoch !== item.timestampMs ||
        !binding.verifyArchive(item))) continue;
    const id = displayId(item);
    if (id === null) continue;
    if (members.has(id)) {
      if (matchesMember(item, id, data)) itemsById.set(id, item);
    } else {
      nearby.push(item);
    }
  }

  if (!selected && nearby.length === 0) return null;
  return buildChainPlot({
    chain, itemsById, nearby, gaps: data.gaps,
    focus: { id: selectedId, maxLanes: 5, occurrenceIds },
    window: { startMs: window.startMs, endMs: window.endMs },
    edgeInputComplete: chain !== null && data.model?.edgeInputComplete === true && data.edges.complete,
    narrowed: !current || !window.complete || scopeDisclosure(data.scope) !== null,
  });
}
