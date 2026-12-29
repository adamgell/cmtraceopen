import { create } from "zustand";
import { persist } from "zustand/middleware";
import {
  clampLogDetailsFontSize,
  clampLogListFontSize,
  DEFAULT_LOG_DETAILS_FONT_SIZE,
  DEFAULT_LOG_LIST_FONT_SIZE,
  DEFAULT_LOG_TEXT_LINE_LIMIT,
  normalizeLogTextLineLimit,
} from "../lib/log-accessibility";
import type { ThemeId } from "../lib/themes/types";
import { DEFAULT_THEME_ID, getAllThemes } from "../lib/themes";
import { useLogStore } from "./log-store";
import { clearAllTabSnapshots, clearCachedTabSnapshot } from "../lib/tab-snapshot-cache";
import { useFilterStore } from "./filter-store";
import type { ColumnId } from "../lib/column-config";
import type {
  CollectionResult,
  GraphAuthAttemptOutcome,
  GraphHostCapability,
} from "../lib/commands";
import type { WorkspaceId } from "../types/log";
import type { ElevationRequest } from "../types/elevation";
import { getAvailableWorkspaces as getRegistryWorkspaces, getWorkspace } from "../workspaces/registry";

/** A pending administrator-restart confirmation awaiting the user's decision. */
export interface ElevationPrompt {
  request: ElevationRequest;
}

export type { WorkspaceId } from "../types/log";

export interface ErrorLookupHistoryEntry {
  codeHex: string;
  codeDecimal: string;
  description: string;
  category: string;
  found: boolean;
  timestamp: number;
}

export type GraphApiPhase =
  | "disconnected"
  | "signingIn"
  | "cancelling"
  | "connected"
  | "unsupported"
  | "error";

export interface GraphApiLastAttempt {
  outcome: GraphAuthAttemptOutcome;
  message: string | null;
}

export type IntuneWorkspaceId = "intune" | "new-intune";
export type AppView = WorkspaceId;

export type PlatformId = "windows" | "macos" | "linux";

export interface CollectionProgressState {
  requestId: string;
  message: string;
  currentItem: string | null;
  completedItems: number;
  totalItems: number;
}

export function getAvailableWorkspaces(
  platform: PlatformId,
  enabledWorkspaces?: readonly WorkspaceId[] | null,
): WorkspaceId[] {
  return getRegistryWorkspaces(platform, enabledWorkspaces).map((ws) => ws.id);
}

/** Source context for a tab — enough to restore sidebar and skip redundant folder re-parsing. */
export interface TabSourceContext {
  /** The broad source container kind that produced this tab's content. */
  sourceKind: "file" | "folder" | "known";
  /** The folder or known-source container path (null for standalone file tabs). */
  sourcePath: string | null;
  /** The full LogSource object for restoring state on tab switch. */
  source: import("../types/log").LogSource;
}

export type TabFileKind = "log" | "registry";

export interface TabState {
  id: string;
  filePath: string;
  fileName: string;
  scrollPosition: number;
  selectedLineId: number | null;
  /** Source context — where this file was loaded from. Null for legacy/migrated tabs. */
  sourceContext: TabSourceContext | null;
  /** What kind of viewer to use for this tab. Defaults to "log". */
  fileKind: TabFileKind;
}

export function isIntuneWorkspace(workspace: WorkspaceId): workspace is IntuneWorkspaceId {
  return workspace === "intune" || workspace === "new-intune";
}

export interface UiChromeStatus {
  viewLabel: string;
  detailsLabel: string;
  infoLabel: string;
}

export function getUiChromeStatus(
  activeView: AppView,
  showDetails: boolean,
  showInfoPane: boolean
): UiChromeStatus {
  const workspace = getWorkspace(activeView as WorkspaceId);
  const viewLabel = workspace.statusLabel ?? `${workspace.label} workspace`;

  if (workspace.capabilities?.detailsPane) {
    return {
      viewLabel,
      detailsLabel: showDetails ? "Details on" : "Details off",
      infoLabel: showInfoPane ? "Info on" : "Info off",
    };
  }

  return {
    viewLabel,
    detailsLabel: `Details hidden in ${viewLabel}`,
    infoLabel: `Info hidden in ${viewLabel}`,
  };
}

export type ModalOwner =
  | "filter"
  | "errorLookup"
  | "about"
  | "settings"
  | "evidenceBundle"
  | "guidRegistry"
  | "mergeTabs"
  | "diffConfig"
  | "fileAssociationPrompt"
  | "collectDiagnostics"
  | "update"
  | "elevationPrompt"
  | "collectionResult"
  | "eventLogChannelClear"
  | "eventLogSubsetExport"
  | "espForceAction";

export interface UiState {
  activeWorkspace: WorkspaceId;
  activeView: AppView;
  showInfoPane: boolean;
  showDetails: boolean;
  infoPaneHeight: number;
  showFindBar: boolean;
  showFilterDialog: boolean;
  showErrorLookupDialog: boolean;
  showAboutDialog: boolean;
  showSettingsDialog: boolean;
  showEvidenceBundleDialog: boolean;
  showGuidRegistryDialog: boolean;
  showMergeTabsDialog: boolean;
  showDiffConfigDialog: boolean;
  showFileAssociationPrompt: boolean;
  /** The only modal surface currently allowed to render. */
  modalOwner: ModalOwner | null;
  /** Pending modal requests, ordered by arrival. */
  modalQueue: ModalOwner[];
  /** Registration/readback/default-apps continuation currently owns the prompt. */
  fileAssociationPromptBusy: boolean;
  /**
   * The pending "restart as administrator" confirmation, or null when none is
   * open. Carries the request rather than a bare boolean so the menu action and
   * the Access Denied recovery prompt can describe different restore targets
   * through one dialog. Deliberately absent from `partialize`: a restore intent
   * must never survive a restart and come back as stale, untrusted state.
   */
  elevationPrompt: ElevationPrompt | null;
  logListFontSize: number;
  logTextLineLimit: number;
  logDetailsFontSize: number;
  fontFamily: string | null;
  themeId: ThemeId;
  showSponsorLink: boolean;
  columnWidths: Record<string, number>;
  columnOrder: ColumnId[] | null;
  sidebarCollapsed: boolean;
  openTabs: TabState[];
  activeTabIndex: number;
  errorLookupHistory: ErrorLookupHistoryEntry[];
  focusedErrorCode: {
    codeHex: string;
    codeDecimal: string;
    description: string;
    category: string;
  } | null;
  /** Error code string to pre-populate in the Error Lookup dialog on next open. Consumed and cleared by the dialog. */
  lookupErrorCode: string | null;
  currentPlatform: PlatformId;
  // Pin the main window above other windows. Persisted; re-applied on startup.
  alwaysOnTop: boolean;
  enabledWorkspaces: WorkspaceId[] | null;
  collectionProgress: CollectionProgressState | null;
  collectionResult: CollectionResult | null;
  showCollectDiagnosticsDialog: boolean;
  autoUpdateEnabled: boolean;
  defaultShowInfoPane: boolean;
  confirmTabClose: boolean;
  showUpdateDialog: boolean;
  dismissedDnsBannerPaths: string[];
  recentSessions: string[];
  graphApiEnabled: boolean;
  graphApiStatus: GraphApiPhase;
  graphApiCapability: GraphHostCapability | null;
  graphApiLastAttempt: GraphApiLastAttempt | null;

  setActiveWorkspace: (workspace: WorkspaceId) => void;
  setCurrentPlatform: (platform: PlatformId) => void;
  setAlwaysOnTop: (enabled: boolean) => void;
  setEnabledWorkspaces: (workspaces: WorkspaceId[] | null) => void;
  setActiveView: (view: AppView) => void;
  ensureWorkspaceVisible: (workspace: WorkspaceId, trigger: string) => void;
  ensureLogViewVisible: (trigger: string) => void;
  toggleInfoPane: () => void;
  toggleDetails: () => void;
  setInfoPaneHeight: (height: number) => void;
  setShowFindBar: (show: boolean) => void;
  setShowFilterDialog: (show: boolean) => void;
  setShowErrorLookupDialog: (show: boolean) => void;
  setShowAboutDialog: (show: boolean) => void;
  setShowSettingsDialog: (show: boolean) => void;
  setShowEvidenceBundleDialog: (show: boolean) => void;
  setShowGuidRegistryDialog: (show: boolean) => void;
  setShowMergeTabsDialog: (show: boolean) => void;
  setShowDiffConfigDialog: (show: boolean) => void;
  setShowFileAssociationPrompt: (show: boolean) => void;
  requestModal: (owner: ModalOwner) => void;
  releaseModal: (owner: ModalOwner) => void;
  setFileAssociationPromptBusy: (busy: boolean) => void;
  setElevationPrompt: (prompt: ElevationPrompt | null) => void;
  setLogListFontSize: (fontSize: number) => void;
  setLogTextLineLimit: (limit: number) => void;
  increaseLogListFontSize: () => void;
  decreaseLogListFontSize: () => void;
  resetLogListFontSize: () => void;
  setLogDetailsFontSize: (fontSize: number) => void;
  resetLogDetailsFontSize: () => void;
  setFontFamily: (family: string | null) => void;
  resetFontFamily: () => void;
  setThemeId: (id: ThemeId) => void;
  setShowSponsorLink: (show: boolean) => void;
  resetLogAccessibilityPreferences: () => void;
  setFocusedErrorCode: (
    code: {
      codeHex: string;
      codeDecimal: string;
      description: string;
      category: string;
    } | null
  ) => void;
  /** Pre-populate the Error Lookup dialog with a code string, then clear it after consumption. */
  setLookupErrorCode: (code: string | null) => void;
  addErrorLookupHistoryEntry: (entry: ErrorLookupHistoryEntry) => void;
  clearErrorLookupHistory: () => void;
  closeTransientDialogs: (trigger: string) => void;
  setAutoUpdateEnabled: (enabled: boolean) => void;
  setDefaultShowInfoPane: (show: boolean) => void;
  setConfirmTabClose: (confirm: boolean) => void;
  setColumnWidth: (columnId: string, width: number) => void;
  setColumnWidths: (updates: Record<string, number>) => void;
  resetColumnWidths: () => void;
  setColumnOrder: (order: ColumnId[]) => void;
  resetColumnOrder: () => void;
  toggleSidebar: () => void;
  resetColumns: () => void;
  openTab: (
    filePath: string,
    fileName: string,
    sourceContext?: TabSourceContext | null,
    fileKind?: TabFileKind,
    options?: { activate?: boolean },
  ) => void;
  closeTab: (index: number) => void;
  clearTabs: () => void;
  switchTab: (index: number) => void;
  saveTabScrollState: (index: number, scrollPosition: number, selectedLineId: number | null) => void;
  setCollectionProgress: (progress: CollectionProgressState | null) => void;
  setCollectionResult: (result: CollectionResult | null) => void;
  setShowCollectDiagnosticsDialog: (show: boolean) => void;
  setShowUpdateDialog: (show: boolean) => void;
  dismissDnsBannerPath: (path: string) => void;
  addRecentSession: (path: string) => void;
  clearRecentSessions: () => void;
  setGraphApiEnabled: (enabled: boolean) => void;
  setGraphApiStatus: (status: GraphApiPhase) => void;
  setGraphApiCapability: (capability: GraphHostCapability | null) => void;
  setGraphApiLastAttempt: (attempt: GraphApiLastAttempt | null) => void;
}

type BooleanModalKey =
  | "showFilterDialog"
  | "showErrorLookupDialog"
  | "showAboutDialog"
  | "showSettingsDialog"
  | "showEvidenceBundleDialog"
  | "showGuidRegistryDialog"
  | "showMergeTabsDialog"
  | "showDiffConfigDialog"
  | "showFileAssociationPrompt"
  | "showCollectDiagnosticsDialog"
  | "showUpdateDialog";

function requestModalState(
  state: UiState,
  owner: ModalOwner,
): Partial<UiState> {
  if (state.modalOwner === owner || state.modalQueue.includes(owner)) {
    return {};
  }

  if (state.modalOwner === null) {
    return { modalOwner: owner };
  }

  return { modalQueue: [...state.modalQueue, owner] };
}

function releaseModalState(
  state: UiState,
  owner: ModalOwner,
): Partial<UiState> {
  if (owner === "fileAssociationPrompt" && state.fileAssociationPromptBusy) {
    return {};
  }

  const remainingQueue = state.modalQueue.filter((queued) => queued !== owner);

  if (state.modalOwner !== owner) {
    return remainingQueue.length === state.modalQueue.length
      ? {}
      : { modalQueue: remainingQueue };
  }

  const [nextOwner, ...nextQueue] = remainingQueue;
  return {
    modalOwner: nextOwner ?? null,
    modalQueue: nextQueue,
  };
}

function setBooleanModalState(
  state: UiState,
  key: BooleanModalKey,
  owner: ModalOwner,
  show: boolean,
): Partial<UiState> {
  if (
    !show &&
    owner === "fileAssociationPrompt" &&
    state.fileAssociationPromptBusy
  ) {
    return {};
  }

  return {
    [key]: show,
    ...(show
      ? requestModalState(state, owner)
      : releaseModalState(state, owner)),
  };
}

const DEFAULT_WORKSPACE: WorkspaceId = "log";

const sanitizePersistedUiState = (
  state: Partial<UiState>
): Partial<UiState> => {
  const sanitized: Partial<UiState> = { ...state };

  // Authentication lifecycle state is process-local. Ignore stale or
  // externally injected values during rehydration even though current writes
  // already omit them through `partialize`.
  delete sanitized.graphApiStatus;
  delete sanitized.graphApiCapability;
  delete sanitized.graphApiLastAttempt;

  // Banner dismissals are session-local; discard any legacy persisted values.
  delete sanitized.dismissedDnsBannerPaths;

  if (sanitized.logListFontSize !== undefined) {
    const raw = Number(sanitized.logListFontSize);
    const base = Number.isFinite(raw) ? raw : DEFAULT_LOG_LIST_FONT_SIZE;
    sanitized.logListFontSize = clampLogListFontSize(base);
  }

  if (sanitized.logTextLineLimit !== undefined) {
    sanitized.logTextLineLimit = normalizeLogTextLineLimit(sanitized.logTextLineLimit);
  }

  if (sanitized.logDetailsFontSize !== undefined) {
    const raw = Number(sanitized.logDetailsFontSize);
    const base = Number.isFinite(raw) ? raw : DEFAULT_LOG_DETAILS_FONT_SIZE;
    sanitized.logDetailsFontSize = clampLogDetailsFontSize(base);
  }

  if (sanitized.fontFamily !== undefined && sanitized.fontFamily !== null) {
    if (typeof sanitized.fontFamily !== "string") {
      sanitized.fontFamily = null;
    }
  }

  if (sanitized.themeId !== undefined) {
    const validThemeIds: string[] = getAllThemes().map((theme) => theme.id);

    if (!validThemeIds.includes(sanitized.themeId as string)) {
      sanitized.themeId = DEFAULT_THEME_ID;
    }
  }

  return sanitized;
};

export const useUiStore = create<UiState>()(
  persist(
    (set, get) => ({
      activeWorkspace: DEFAULT_WORKSPACE,
      activeView: DEFAULT_WORKSPACE,
      showInfoPane: true,
      showDetails: true,
      infoPaneHeight: 200,
      showFindBar: false,
      showFilterDialog: false,
      showErrorLookupDialog: false,
      showAboutDialog: false,
      showSettingsDialog: false,
      showEvidenceBundleDialog: false,
      showGuidRegistryDialog: false,
      showMergeTabsDialog: false,
      showDiffConfigDialog: false,
      showFileAssociationPrompt: false,
      modalOwner: null,
      modalQueue: [],
      fileAssociationPromptBusy: false,
      elevationPrompt: null,
      logListFontSize: DEFAULT_LOG_LIST_FONT_SIZE,
      logTextLineLimit: DEFAULT_LOG_TEXT_LINE_LIMIT,
      logDetailsFontSize: DEFAULT_LOG_DETAILS_FONT_SIZE,
      fontFamily: null,
      themeId: DEFAULT_THEME_ID,
      showSponsorLink: true,
      columnWidths: {},
      columnOrder: null,
      sidebarCollapsed: false,
      openTabs: [],
      activeTabIndex: -1,
      errorLookupHistory: [],
      focusedErrorCode: null,
      lookupErrorCode: null,
      currentPlatform: "windows" as PlatformId,
      alwaysOnTop: false,
      enabledWorkspaces: null,
      autoUpdateEnabled: false,
      defaultShowInfoPane: true,
      confirmTabClose: false,
      collectionProgress: null,
      collectionResult: null,
      showCollectDiagnosticsDialog: false,
      showUpdateDialog: false,
      dismissedDnsBannerPaths: [],
      recentSessions: [],
      graphApiEnabled: false,
      graphApiStatus: "disconnected",
      graphApiCapability: null,
      graphApiLastAttempt: null,

      setCurrentPlatform: (platform) => set({ currentPlatform: platform }),
      setAlwaysOnTop: (alwaysOnTop) => set({ alwaysOnTop }),
      setEnabledWorkspaces: (workspaces) => {
        const nextWorkspaces =
          workspaces && workspaces.length > 0
            ? Array.from(new Set(workspaces))
            : null;
        const available = getAvailableWorkspaces(
          get().currentPlatform,
          nextWorkspaces
        );
        const nextState: Partial<UiState> = {
          enabledWorkspaces: nextWorkspaces,
        };

        if (!available.includes(get().activeWorkspace)) {
          nextState.activeWorkspace = DEFAULT_WORKSPACE;
          nextState.activeView = DEFAULT_WORKSPACE;
        }

        set(nextState);
      },
      setActiveWorkspace: (workspace) => {
        const available = getAvailableWorkspaces(
          get().currentPlatform,
          get().enabledWorkspaces
        );
        if (!available.includes(workspace)) {
          console.warn(`Workspace "${workspace}" not available on ${get().currentPlatform}`);
          return;
        }

        const previousWorkspace = get().activeWorkspace;

        if (previousWorkspace === workspace) {
          return;
        }

        console.info("[ui-store] changing active workspace", {
          previousWorkspace,
          workspace,
        });

        set({
          activeWorkspace: workspace,
          activeView: workspace,
        });
      },
      setActiveView: (view) => {
        get().setActiveWorkspace(view);
      },
      ensureWorkspaceVisible: (workspace, trigger) => {
        const available = getAvailableWorkspaces(
          get().currentPlatform,
          get().enabledWorkspaces
        );
        if (!available.includes(workspace)) {
          console.warn(`Workspace "${workspace}" not available on ${get().currentPlatform}`);
          return;
        }

        if (get().activeWorkspace === workspace) {
          console.info("[ui-store] workspace already visible", { trigger, workspace });
          return;
        }

        console.info("[ui-store] switching workspace for command", {
          trigger,
          workspace,
        });

        set({
          activeWorkspace: workspace,
          activeView: workspace,
        });
      },
      ensureLogViewVisible: (trigger) => {
        const activeWorkspace = get().activeWorkspace;
        const workspace = getWorkspace(activeWorkspace);

        const keeps = workspace.capabilities?.keepsViewOnLogLoad;
        const keepsView =
          keeps === true || (typeof keeps === "object" && keeps.includes(trigger));
        if (keepsView) {
          // This workspace shows the log it loaded itself, so a log load that
          // started in it stays there. Explicit navigation still switches.
          console.info("[ui-store] keeping workspace visible for log load", {
            trigger,
            workspace: activeWorkspace,
          });
          return;
        }

        get().ensureWorkspaceVisible("log", trigger);
      },
      toggleInfoPane: () =>
        set((state) => ({ showInfoPane: !state.showInfoPane })),
      toggleDetails: () =>
        set((state) => ({ showDetails: !state.showDetails })),
      setInfoPaneHeight: (height) => set({ infoPaneHeight: height }),
      setShowFindBar: (show) => set({ showFindBar: show }),
      requestModal: (owner) => set((state) => requestModalState(state, owner)),
      releaseModal: (owner) => set((state) => releaseModalState(state, owner)),
      setFileAssociationPromptBusy: (busy) =>
        set({ fileAssociationPromptBusy: busy }),
      setShowFilterDialog: (show) =>
        set((state) => setBooleanModalState(state, "showFilterDialog", "filter", show)),
      setShowErrorLookupDialog: (show) =>
        set((state) =>
          setBooleanModalState(state, "showErrorLookupDialog", "errorLookup", show)
        ),
      setShowAboutDialog: (show) =>
        set((state) => setBooleanModalState(state, "showAboutDialog", "about", show)),
      setShowSettingsDialog: (show) =>
        set((state) =>
          setBooleanModalState(state, "showSettingsDialog", "settings", show)
        ),
      setShowEvidenceBundleDialog: (show) =>
        set((state) =>
          setBooleanModalState(
            state,
            "showEvidenceBundleDialog",
            "evidenceBundle",
            show
          )
        ),
      setShowGuidRegistryDialog: (show) =>
        set((state) =>
          setBooleanModalState(state, "showGuidRegistryDialog", "guidRegistry", show)
        ),
      setShowMergeTabsDialog: (show) =>
        set((state) =>
          setBooleanModalState(state, "showMergeTabsDialog", "mergeTabs", show)
        ),
      setShowDiffConfigDialog: (show) =>
        set((state) =>
          setBooleanModalState(state, "showDiffConfigDialog", "diffConfig", show)
        ),
      setShowFileAssociationPrompt: (show) =>
        set((state) =>
          setBooleanModalState(
            state,
            "showFileAssociationPrompt",
            "fileAssociationPrompt",
            show
          )
        ),
      setElevationPrompt: (prompt) =>
        set((state) => ({
          elevationPrompt: prompt,
          ...(prompt
            ? requestModalState(state, "elevationPrompt")
            : releaseModalState(state, "elevationPrompt")),
        })),
      setLogListFontSize: (fontSize) =>
        set({ logListFontSize: clampLogListFontSize(fontSize) }),
      setLogTextLineLimit: (limit) =>
        set({ logTextLineLimit: normalizeLogTextLineLimit(limit) }),
      increaseLogListFontSize: () =>
        set((state) => ({
          logListFontSize: clampLogListFontSize(state.logListFontSize + 1),
        })),
      decreaseLogListFontSize: () =>
        set((state) => ({
          logListFontSize: clampLogListFontSize(state.logListFontSize - 1),
        })),
      resetLogListFontSize: () => set({ logListFontSize: DEFAULT_LOG_LIST_FONT_SIZE }),
      setLogDetailsFontSize: (fontSize) =>
        set({ logDetailsFontSize: clampLogDetailsFontSize(fontSize) }),
      resetLogDetailsFontSize: () =>
        set({ logDetailsFontSize: DEFAULT_LOG_DETAILS_FONT_SIZE }),
      setFontFamily: (family) => set({ fontFamily: family }),
      resetFontFamily: () => set({ fontFamily: null }),
      setThemeId: (id) => set({ themeId: id }),
      setShowSponsorLink: (show) => set({ showSponsorLink: show }),
      resetLogAccessibilityPreferences: () =>
        set({
          logListFontSize: DEFAULT_LOG_LIST_FONT_SIZE,
          logTextLineLimit: DEFAULT_LOG_TEXT_LINE_LIMIT,
          logDetailsFontSize: DEFAULT_LOG_DETAILS_FONT_SIZE,
          fontFamily: null,
          themeId: DEFAULT_THEME_ID,
          showSponsorLink: true,
        }),
      setFocusedErrorCode: (code) => set({ focusedErrorCode: code }),
      setLookupErrorCode: (code) => set({ lookupErrorCode: code }),
      addErrorLookupHistoryEntry: (entry) =>
        set((state) => ({
          errorLookupHistory: [
            entry,
            ...state.errorLookupHistory.filter((e) => e.codeHex !== entry.codeHex),
          ].slice(0, 10),
        })),
      clearErrorLookupHistory: () => set({ errorLookupHistory: [] }),
      closeTransientDialogs: (trigger) => {
        const state = get();
        const lockedAssociationPrompt =
          state.fileAssociationPromptBusy &&
          state.modalOwner === "fileAssociationPrompt";
        const preservedModalRequests = [
          ...(state.modalOwner ? [state.modalOwner] : []),
          ...state.modalQueue,
        ].filter(
          (owner) =>
            owner === "eventLogChannelClear" ||
            // An export that is copying events must not lose its dialog to an unrelated dismissal.
            owner === "eventLogSubsetExport" ||
            owner === "espForceAction" ||
            owner === "collectionResult" ||
            (owner === "fileAssociationPrompt" && lockedAssociationPrompt),
        );
        if (
          state.collectionResult &&
          !preservedModalRequests.includes("collectionResult")
        ) {
          preservedModalRequests.push("collectionResult");
        }
        const [preservedOwner, ...preservedQueue] = preservedModalRequests;
        const hasTransientModalOwner =
          (state.modalOwner !== null && state.modalOwner !== "collectionResult") ||
          state.modalQueue.some((owner) => owner !== "collectionResult");

        if (
          !state.showFindBar &&
          !state.showFilterDialog &&
          !state.showErrorLookupDialog &&
          !state.showAboutDialog &&
          !state.showSettingsDialog &&
          !state.showEvidenceBundleDialog &&
          !state.showGuidRegistryDialog &&
          !state.showMergeTabsDialog &&
          !state.showDiffConfigDialog &&
          !state.showFileAssociationPrompt &&
          !state.showCollectDiagnosticsDialog &&
          !state.showUpdateDialog &&
          state.elevationPrompt === null &&
          !hasTransientModalOwner
        ) {
          return;
        }

        console.info("[ui-store] closing transient dialogs", { trigger });

        set({
          showFindBar: false,
          showFilterDialog: false,
          showErrorLookupDialog: false,
          showAboutDialog: false,
          showSettingsDialog: false,
          showEvidenceBundleDialog: false,
          showGuidRegistryDialog: false,
          showMergeTabsDialog: false,
          showDiffConfigDialog: false,
          showFileAssociationPrompt:
            lockedAssociationPrompt && state.showFileAssociationPrompt,
          showCollectDiagnosticsDialog: false,
          showUpdateDialog: false,
          // Dismissing the confirmation is the "user cancelled" path: no backend
          // call was made, so there is nothing to unwind.
          elevationPrompt: null,
          // Collection results are valuable output, not transient intent. Keep
          // the payload and promote it after every dismissible request is gone.
          modalOwner: preservedOwner ?? null,
          modalQueue: preservedQueue,
        });
      },

      setAutoUpdateEnabled: (enabled) => set({ autoUpdateEnabled: enabled }),
      setDefaultShowInfoPane: (show) => set({ defaultShowInfoPane: show }),
      setConfirmTabClose: (confirm) => set({ confirmTabClose: confirm }),
      setColumnWidth: (columnId, width) =>
        set((state) => ({
          columnWidths: { ...state.columnWidths, [columnId]: width },
        })),
      setColumnWidths: (updates) =>
        set((state) => ({
          columnWidths: { ...state.columnWidths, ...updates },
        })),
      resetColumnWidths: () => set({ columnWidths: {} }),
      setColumnOrder: (order) => set({ columnOrder: order }),
      resetColumnOrder: () => set({ columnOrder: null }),
      toggleSidebar: () =>
        set((state) => ({ sidebarCollapsed: !state.sidebarCollapsed })),
      resetColumns: () => set({ columnWidths: {}, columnOrder: null }),

      openTab: (filePath, fileName, sourceContext, fileKind, { activate = true } = {}) => {
        if (!filePath) {
          console.warn("[ui-store] openTab called with empty filePath, ignoring");
          return;
        }
        const { openTabs } = get();
        const existingIndex = openTabs.findIndex((t) => t.filePath === filePath);
        if (existingIndex >= 0) {
          if (!activate) return;
          // Update source context and fileKind if provided (may have changed)
          const updates: Partial<TabState> = {};
          if (sourceContext) updates.sourceContext = sourceContext;
          if (fileKind) updates.fileKind = fileKind;
          if (Object.keys(updates).length > 0) {
            const updatedTabs = [...openTabs];
            updatedTabs[existingIndex] = { ...updatedTabs[existingIndex], ...updates };
            set({ openTabs: updatedTabs, activeTabIndex: existingIndex });
          } else {
            set({ activeTabIndex: existingIndex });
          }
          return;
        }
        const newTab: TabState = {
          id: crypto.randomUUID(),
          filePath,
          fileName,
          scrollPosition: 0,
          selectedLineId: null,
          sourceContext: sourceContext ?? null,
          fileKind: fileKind ?? "log",
        };
        set({
          openTabs: [...openTabs, newTab],
          ...(activate ? {
            activeTabIndex: openTabs.length,
            showInfoPane: get().defaultShowInfoPane,
          } : {}),
        });
      },

      closeTab: (index) => {
        const { openTabs, activeTabIndex } = get();
        if (index < 0 || index >= openTabs.length) {
          console.warn("[ui-store] closeTab: invalid index", { index, tabCount: openTabs.length });
          return;
        }
        if (get().confirmTabClose) {
          const tab = openTabs[index];
          const fileName = tab.filePath.split(/[/\\]/).pop() ?? tab.filePath;
          const confirmed = window.confirm(`Close "${fileName}"?`);
          if (!confirmed) return;
        }
        // Evict parsed entry cache for the closed tab
        clearCachedTabSnapshot(openTabs[index].filePath);
        const newTabs = openTabs.filter((_, i) => i !== index);
        let newActive = activeTabIndex;
        if (newTabs.length === 0) {
          newActive = -1;
          // Clear stale log content and filters when all tabs are closed
          useLogStore.getState().clearActiveFile();
          useFilterStore.getState().clearFilter();
        } else if (index === activeTabIndex) {
          newActive = index > 0 ? index - 1 : 0;
        } else if (index < activeTabIndex) {
          newActive = activeTabIndex - 1;
        }
        set({ openTabs: newTabs, activeTabIndex: newActive });
      },

      switchTab: (index) => {
        const { openTabs } = get();
        if (index < 0 || index >= openTabs.length) {
          console.warn("[ui-store] switchTab: invalid index", { index, tabCount: openTabs.length });
          return;
        }
        set({ activeTabIndex: index });
      },

      clearTabs: () => {
        // Mirror closeTab's last-tab path: when no tabs remain, the active
        // log content and filter must go too, otherwise callers can leave
        // the app showing stale entries with no tab to attribute them to.
        clearAllTabSnapshots();
        useLogStore.getState().clearActiveFile();
        useFilterStore.getState().clearFilter();
        set({ openTabs: [], activeTabIndex: -1 });
      },

      saveTabScrollState: (index, scrollPosition, selectedLineId) => {
        const { openTabs } = get();
        if (index < 0 || index >= openTabs.length) {
          console.warn("[ui-store] saveTabScrollState: invalid index", { index, tabCount: openTabs.length });
          return;
        }
        const updated = [...openTabs];
        updated[index] = { ...updated[index], scrollPosition, selectedLineId };
        set({ openTabs: updated });
      },
      setCollectionProgress: (progress) => set({ collectionProgress: progress }),
      setCollectionResult: (result) =>
        set((state) => ({
          collectionResult: result,
          ...(result
            ? requestModalState(state, "collectionResult")
            : releaseModalState(state, "collectionResult")),
        })),
      setShowCollectDiagnosticsDialog: (show) =>
        set((state) =>
          setBooleanModalState(
            state,
            "showCollectDiagnosticsDialog",
            "collectDiagnostics",
            show
          )
        ),
      setShowUpdateDialog: (show) =>
        set((state) =>
          setBooleanModalState(state, "showUpdateDialog", "update", show)
        ),
      dismissDnsBannerPath: (path) =>
        set((state) => ({
          dismissedDnsBannerPaths: state.dismissedDnsBannerPaths.includes(path)
            ? state.dismissedDnsBannerPaths
            : [...state.dismissedDnsBannerPaths, path],
        })),
      addRecentSession: (path) =>
        set((state) => {
          const filtered = state.recentSessions.filter((p) => p !== path);
          return { recentSessions: [path, ...filtered].slice(0, 5) };
        }),
      clearRecentSessions: () => set({ recentSessions: [] }),
      setGraphApiEnabled: (enabled) => set({ graphApiEnabled: enabled }),
      setGraphApiStatus: (status) => set({ graphApiStatus: status }),
      setGraphApiCapability: (capability) => set({ graphApiCapability: capability }),
      setGraphApiLastAttempt: (attempt) => set({ graphApiLastAttempt: attempt }),
    }),
    {
      name: "cmtraceopen-ui-preferences",
      partialize: (state) => ({
        logListFontSize: state.logListFontSize,
        logTextLineLimit: state.logTextLineLimit,
        logDetailsFontSize: state.logDetailsFontSize,
        fontFamily: state.fontFamily,
        themeId: state.themeId,
        showSponsorLink: state.showSponsorLink,
        columnWidths: state.columnWidths,
        columnOrder: state.columnOrder,
        sidebarCollapsed: state.sidebarCollapsed,
        autoUpdateEnabled: state.autoUpdateEnabled,
        defaultShowInfoPane: state.defaultShowInfoPane,
        confirmTabClose: state.confirmTabClose,
        alwaysOnTop: state.alwaysOnTop,
        graphApiEnabled: state.graphApiEnabled,
        recentSessions: state.recentSessions,
      }),
      merge: (persistedState, currentState) => {
        const raw = (persistedState ?? {}) as Partial<UiState> & {
          logSeverityPaletteMode?: string;
        };

        // Migration: map legacy logSeverityPaletteMode to themeId
        if (raw.logSeverityPaletteMode && !raw.themeId) {
          raw.themeId =
            raw.logSeverityPaletteMode === "classic"
              ? "classic-cmtrace"
              : "light";
          delete raw.logSeverityPaletteMode;
        }

        const sanitized = sanitizePersistedUiState(raw);
        return {
          ...currentState,
          ...sanitized,
        };
      },
    }
  )
);
