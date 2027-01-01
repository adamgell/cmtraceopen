/**
 * What the Correlation view shows in its detail area: a chain (spec section 9, "Open in
 * Correlation view") or the "Not placed" pane (spec 8.11a).
 *
 * Transient on purpose, and deliberately NOT persisted: a chain id embeds origin ids, which carry
 * the machine, the source and the file path, and spec section 9 bars record content from anything
 * saved. The layout store persists the active view and nothing here, so reloading the app opens
 * the view with no chain selected and the view picks its first.
 *
 * The selection is kept here and not in the view because the view is lazy and not kept alive: its
 * own state would be lost on every switch to another view, and the dock and the rail (later
 * phases) select a chain from outside it.
 *
 * "Not placed" is a selection of its own, not a chain id: a reserved id would fail the view's
 * check that a selected chain still exists, and be replaced and announced as lost. The rail's
 * "Review unplaced lines" opens it from outside the view (`openUnplacedList`).
 */
import { create } from "zustand";
import { useEvtxLayoutStore } from "./evtx-layout-store";

import type { ZoomState } from "./evtx-correlation-overview";
import type { detailLinks, detailLinkTargets } from "./evtx-detail-context-model";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";

type DetailTargets = NonNullable<ReturnType<typeof detailLinkTargets>>;
type DetailZoom = ZoomState & { targets: DetailTargets };

/** Both activation and later evidence updates must identify the same unique direct link chain. */
export function verifiedDetailChainId(
  targets: DetailTargets, model: EvtxCorrelationData["model"], links: ReturnType<typeof detailLinks>,
): string | null {
  const { selectedId, peers } = targets;
  if (!model || !selectedId || !links.size) return null;
  const matches = model.chains.filter(chain => !chain.rejectedEvidence && chain.memberIds.includes(selectedId) &&
    chain.edges.some(({ left, right, strength }) => {
      const other = left === selectedId ? right : right === selectedId ? left : null;
      const peer = other === null ? undefined : peers.get(other);
      return peer !== undefined && links.get(peer) === strength;
    }));
  return matches.length === 1 ? matches[0]?.id ?? null : null;
}

interface EvtxCorrelationSelectionState {
  /** Consumed once by the destination view, including when it is already mounted. */
  detailZoom: DetailZoom | null;
  /** The selected chain's id, or null for none (the view then shows its first chain). */
  selectedChainId: string | null;
  /** The "Not placed" pane is the one shown, in place of a chain's detail. */
  unplacedOpen: boolean;
  /** Selects a chain (or none) and leaves the "Not placed" pane. */
  selectChain: (chainId: string | null) => void;
  /** Shows the "Not placed" pane. The selected chain is kept, to be there when the pane is left. */
  showUnplaced: () => void;
}

export const useEvtxCorrelationStore = create<EvtxCorrelationSelectionState>()((set) => ({
  selectedChainId: null,
  unplacedOpen: false,
  detailZoom: null,
  selectChain: (chainId) => set({ selectedChainId: chainId, unplacedOpen: false, detailZoom: null }),
  showUnplaced: () => set({ unplacedOpen: true, detailZoom: null }),
}));

/**
 * A chain or a verified Details range selects its row. Opening the view without a target
 * preserves the current selection and cancels any pending range.
 */
export function openCorrelationView(target?: string | DetailZoom | null): void {
  const current = useEvtxCorrelationStore.getState();
  if (typeof target === "string") {
    current.selectChain(target);
  } else if (target) {
    useEvtxCorrelationStore.setState({ selectedChainId: target.chainId, unplacedOpen: false, detailZoom: target });
  } else if (current.detailZoom) {
    useEvtxCorrelationStore.setState({ detailZoom: null });
  }
  useEvtxLayoutStore.getState().setActiveView("correlation");
}

/**
 * Switches to the Correlation view with the "Not placed" pane shown ("Review unplaced lines", spec
 * 8.11a). The selected chain and the rail tab are left alone.
 */
export function openUnplacedList(): void {
  useEvtxCorrelationStore.getState().showUnplaced();
  useEvtxLayoutStore.getState().setActiveView("correlation");
}
