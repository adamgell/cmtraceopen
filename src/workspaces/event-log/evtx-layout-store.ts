/**
 * Presentation state for the Event Logs workbench layout (spec sections 5, 8.2 and 9).
 *
 * Kept apart from `evtx-store`, which is load-bearing for queries and holds record data. Nothing
 * here carries record content. The layout saves the active view, visible panels, rail tab,
 * panel sizes and correlation window. Collapse lasts only while the dock is open.
 *
 * Persistence mirrors `ui-store` and `evtx-filter-store`: zustand `persist` over localStorage
 * under a dedicated key. Every persisted value is sanitized in `merge`, which runs on each
 * rehydration, so a hand-edited or stale envelope cannot reach the UI with an unknown view or an
 * out-of-range size (`migrate` only runs when the stored version differs).
 */
import { create } from "zustand";
import { persist } from "zustand/middleware";

export const EVTX_VIEW_IDS = [
  "table",
  "grouped",
  "timeline",
  "charts",
  "correlation",
] as const;
export type EvtxViewId = (typeof EVTX_VIEW_IDS)[number];

export const EVTX_VIEW_LABELS: Record<EvtxViewId, string> = {
  table: "Table",
  grouped: "Grouped",
  timeline: "Timeline",
  charts: "Charts",
  correlation: "Correlation",
};

/** Id of the tabpanel the Layout tablist controls. */
export const EVTX_VIEW_PANEL_ID = "evtx-view-panel";
export const evtxViewTabId = (view: EvtxViewId) => `evtx-view-tab-${view}`;

/** Ids that link each rail tab to its panel. */
export const evtxRailTabId = (tab: "insights" | "chains" | "details") => `evtx-rail-tab-${tab}`;
export const evtxRailPanelId = (tab: "insights" | "chains" | "details") => `evtx-rail-panel-${tab}`;

/** Tab ids of the Insights rail (spec section 8.13: Insights, Chains, Details). */
export const EVTX_RAIL_TAB_IDS = ["insights", "chains", "details"] as const;
export type EvtxRailTabId = (typeof EVTX_RAIL_TAB_IDS)[number];

export const EVTX_PANEL_IDS = ["channels", "insights", "dock"] as const;
export type EvtxPanelId = (typeof EVTX_PANEL_IDS)[number];
export type EvtxPanels = Record<EvtxPanelId, boolean>;
export const evtxPanelToggleId = (panel: EvtxPanelId) => `evtx-panel-toggle-${panel}`;

/** Half-width around the selected event in milliseconds (spec 8.12). */
export const EVTX_DOCK_WINDOW_OPTIONS_MS = [30_000, 75_000, 120_000, 300_000] as const;
type EvtxDockWindowMs = (typeof EVTX_DOCK_WINDOW_OPTIONS_MS)[number];
const DEFAULT_DOCK_WINDOW_MS: EvtxDockWindowMs = 75_000;

export const EVTX_LAYOUT_STORAGE_KEY = "cmtraceopen-evtx-layout";

export const DEFAULT_RAIL_WIDTH = 340;
export const MIN_RAIL_WIDTH = 280;
export const MAX_RAIL_WIDTH = 480;
export const DEFAULT_DOCK_HEIGHT = 210;
export const MIN_DOCK_HEIGHT = 160;
/** The dock may take at most half the viewport height; applied in pixels at use time. */
export const MAX_DOCK_HEIGHT_RATIO = 0.5;

const DEFAULT_PANELS: EvtxPanels = { channels: true, insights: true, dock: false };

/** Persist version of the layout envelope. 2: the Insights rail shipped and defaults on. */
export const EVTX_LAYOUT_VERSION = 2;

function clampNumber(value: unknown, fallback: number, min: number, max: number): number {
  const number = typeof value === "number" && Number.isFinite(value) ? value : fallback;
  return Math.min(max, Math.max(min, Math.round(number)));
}

export function clampRailWidth(value: unknown): number {
  return clampNumber(value, DEFAULT_RAIL_WIDTH, MIN_RAIL_WIDTH, MAX_RAIL_WIDTH);
}

/** The pixel ceiling for the dock at the current viewport height. Never below the minimum. */
export function maxDockHeightFor(viewportHeight: number): number {
  return Math.max(MIN_DOCK_HEIGHT, Math.floor(viewportHeight * MAX_DOCK_HEIGHT_RATIO));
}

/**
 * Clamps the dock height. The ceiling depends on the viewport, so callers pass the height at use
 * time; the store itself only enforces the minimum plus a sane absolute bound.
 */
export function clampDockHeight(value: unknown, viewportHeight?: number): number {
  const max =
    viewportHeight === undefined || !Number.isFinite(viewportHeight)
      ? Number.MAX_SAFE_INTEGER
      : maxDockHeightFor(viewportHeight);
  return clampNumber(value, DEFAULT_DOCK_HEIGHT, MIN_DOCK_HEIGHT, max);
}

function isOneOf<T extends string | number>(list: readonly T[], value: unknown): value is T {
  return (list as readonly unknown[]).includes(value);
}

export interface EvtxPersistedLayout {
  activeView: EvtxViewId;
  panels: EvtxPanels;
  railTab: EvtxRailTabId;
  railWidth: number;
  dockHeight: number;
  dockWindowMs: EvtxDockWindowMs;
}

/** Builds a valid layout from anything read back from storage. Unknown keys are dropped. */
export function sanitizeLayout(raw: unknown): EvtxPersistedLayout {
  const source = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const rawPanels = (
    source.panels && typeof source.panels === "object" ? source.panels : {}
  ) as Record<string, unknown>;
  const panel = (id: EvtxPanelId): boolean =>
    typeof rawPanels[id] === "boolean" ? (rawPanels[id] as boolean) : DEFAULT_PANELS[id];
  return {
    activeView: isOneOf(EVTX_VIEW_IDS, source.activeView) ? source.activeView : "table",
    panels: { channels: panel("channels"), insights: panel("insights"), dock: panel("dock") },
    railTab: isOneOf(EVTX_RAIL_TAB_IDS, source.railTab) ? source.railTab : "insights",
    railWidth: clampRailWidth(source.railWidth),
    dockHeight: clampDockHeight(source.dockHeight),
    dockWindowMs: isOneOf(EVTX_DOCK_WINDOW_OPTIONS_MS, source.dockWindowMs) ? source.dockWindowMs : DEFAULT_DOCK_WINDOW_MS,
  };
}

interface EvtxLayoutState extends EvtxPersistedLayout {
  dockCollapsed: boolean;
  setDockCollapsed: (collapsed: boolean) => void;
  setDockWindowMs: (windowMs: number) => void;
  setActiveView: (view: EvtxViewId) => void;
  setPanel: (panel: EvtxPanelId, visible: boolean) => void;
  togglePanel: (panel: EvtxPanelId) => void;
  setRailTab: (tab: EvtxRailTabId) => void;
  setRailWidth: (width: number) => void;
  /** Pass the viewport height to apply the 50vh ceiling in pixels. */
  setDockHeight: (height: number, viewportHeight?: number) => void;
}

export const useEvtxLayoutStore = create<EvtxLayoutState>()(
  persist(
    (set, get) => ({
      ...sanitizeLayout(undefined),
      dockCollapsed: false,
      setDockCollapsed: (collapsed) => set({ dockCollapsed: collapsed === true }),
      setDockWindowMs: (windowMs) => {
        if (isOneOf(EVTX_DOCK_WINDOW_OPTIONS_MS, windowMs)) set({ dockWindowMs: windowMs });
      },
      setActiveView: (view) => {
        if (isOneOf(EVTX_VIEW_IDS, view)) set({ activeView: view });
      },
      setPanel: (panel, visible) => {
        if (!isOneOf(EVTX_PANEL_IDS, panel)) return;
        set((state) => ({
          panels: { ...state.panels, [panel]: visible },
          ...(panel === "dock" && visible ? { dockCollapsed: false } : {}),
        }));
      },
      togglePanel: (panel) => {
        const { panels, setPanel } = get();
        setPanel(panel, !panels[panel]);
      },
      setRailTab: (tab) => {
        if (isOneOf(EVTX_RAIL_TAB_IDS, tab)) set({ railTab: tab });
      },
      setRailWidth: (width) => set({ railWidth: clampRailWidth(width) }),
      setDockHeight: (height, viewportHeight) =>
        set({ dockHeight: clampDockHeight(height, viewportHeight) }),
    }),
    {
      name: EVTX_LAYOUT_STORAGE_KEY,
      version: EVTX_LAYOUT_VERSION,
      partialize: (state): EvtxPersistedLayout => ({
        activeView: state.activeView,
        panels: state.panels,
        railTab: state.railTab,
        railWidth: state.railWidth,
        dockHeight: state.dockHeight,
        dockWindowMs: state.dockWindowMs,
      }),
      merge: (persisted, current) => ({ ...current, ...sanitizeLayout(persisted) }),
    },
  ),
);
