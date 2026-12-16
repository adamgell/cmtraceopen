import {
  useState,
  useEffect,
  useCallback,
  useRef,
  useSyncExternalStore,
  type FormEvent,
} from "react";
import { Button, Field, Input, tokens } from "@fluentui/react-components";
import { useUiStore } from "../../../stores/ui-store";
import {
  graphAuthenticate,
  graphAuthenticateAppRegistration,
  graphCancelAuthentication,
  graphGetAuthStatus,
  graphReserveInteractiveOperation,
  graphRequestMissingPermissions,
  graphSignOut,
  graphFetchAllApps,
  type GraphAppRegistrationCredentials,
  type GraphAuthStatus,
  type GraphAuthAttemptResult,
  type GraphHostCapabilityKind,
  type GraphPermissionUpgradeOutcome,
  type GraphPermissionUpgradeResult,
} from "../../../lib/commands";
import { useIntuneStore } from "../../../workspaces/intune/intune-store";
import { buildGraphRegistryEntries } from "../../../lib/graph-registry";

const GRAPH_CAPABILITY_ROWS = [
  [
    "Managed devices",
    "managedDevices",
    "DeviceManagementManagedDevices.Read.All",
  ],
  [
    "Service configuration",
    "serviceConfig",
    "DeviceManagementServiceConfig.Read.All",
  ],
  ["Apps", "apps", "DeviceManagementApps.Read.All"],
  ["Configuration", "configuration", "DeviceManagementConfiguration.Read.All"],
  ["Scripts", "scripts", "DeviceManagementScripts.Read.All"],
] as const;

const PERMISSION_NOTICE_COPY: Record<GraphPermissionUpgradeOutcome, string> = {
  upgraded:
    "Permissions updated. Additional Graph capabilities are now available.",
  unchanged:
    "No additional permissions were granted. A tenant administrator may need to approve the missing permissions.",
  cancelled:
    "Permission request cancelled. Your existing Graph permissions are unchanged.",
  timedOut:
    "The Windows permission request timed out. Your existing Graph permissions are unchanged.",
  denied:
    "Consent was not granted. Your existing Graph permissions remain available. A tenant administrator may need to approve the missing permissions.",
  failed:
    "Windows could not complete the permission request. Your existing Graph permissions remain available.",
  stale:
    "The permission request was superseded by a newer Graph connection change.",
};

type GraphAction = "signIn" | "signOut" | "cache" | "permissions";
type PermissionNoticeTone = "success" | "warning" | "error";

interface SharedGraphAction {
  action: GraphAction;
  generation: number;
  attemptId: string | null;
  statusAtStart: GraphAuthStatus | null;
  retired: boolean;
}

let graphActionGeneration = 0;
let sharedGraphAction: SharedGraphAction | null = null;
const graphActionSubscribers = new Set<() => void>();

function notifyGraphActionSubscribers() {
  for (const subscriber of graphActionSubscribers) {
    subscriber();
  }
}

function subscribeGraphAction(subscriber: () => void) {
  graphActionSubscribers.add(subscriber);
  return () => graphActionSubscribers.delete(subscriber);
}

function getSharedGraphAction() {
  return sharedGraphAction;
}

function beginSharedGraphAction(
  action: GraphAction,
  statusAtStart: GraphAuthStatus | null,
): number | null {
  if (sharedGraphAction !== null) return null;
  graphActionGeneration += 1;
  sharedGraphAction = {
    action,
    generation: graphActionGeneration,
    attemptId: null,
    statusAtStart,
    retired: false,
  };
  notifyGraphActionSubscribers();
  return graphActionGeneration;
}

function attachSharedGraphAttemptId(generation: number, attemptId: string) {
  if (
    sharedGraphAction?.generation !== generation ||
    sharedGraphAction.retired ||
    sharedGraphAction.attemptId !== null
  ) {
    return false;
  }
  sharedGraphAction = { ...sharedGraphAction, attemptId };
  notifyGraphActionSubscribers();
  return true;
}

function isCurrentSharedGraphAction(generation: number) {
  return (
    sharedGraphAction?.generation === generation &&
    graphActionGeneration === generation
  );
}

function canApplySharedGraphAction(generation: number) {
  return (
    isCurrentSharedGraphAction(generation) &&
    sharedGraphAction?.retired === false
  );
}

function retireSharedGraphAction(generation: number) {
  if (sharedGraphAction?.generation !== generation) return;
  sharedGraphAction = { ...sharedGraphAction, retired: true };
  notifyGraphActionSubscribers();
}

function finishSharedGraphAction(action: GraphAction, generation: number) {
  if (
    sharedGraphAction?.action !== action ||
    sharedGraphAction.generation !== generation ||
    graphActionGeneration !== generation
  ) {
    return;
  }
  sharedGraphAction = null;
  notifyGraphActionSubscribers();
}

function invalidateSharedGraphActions() {
  graphActionGeneration += 1;
  sharedGraphAction = null;
  notifyGraphActionSubscribers();
}

interface PermissionNotice {
  tone: PermissionNoticeTone;
  message: string;
}

const GRAPH_DISCONNECTED_RECONCILIATION_NOTICE: PermissionNotice = {
  tone: "error",
  message:
    "Microsoft Graph is no longer connected. Sign in again to request permissions.",
};

const GRAPH_COMPLETE_RECONCILIATION_NOTICE: PermissionNotice = {
  tone: "success",
  message: "Microsoft Graph permissions are already up to date.",
};

const GRAPH_FAILED_PERMISSION_NOTICE: PermissionNotice = {
  tone: "error",
  message: PERMISSION_NOTICE_COPY.failed,
};

function buildPermissionReconciliationNotice(
  status: GraphAuthStatus,
): PermissionNotice {
  if (!status.isAuthenticated) {
    return GRAPH_DISCONNECTED_RECONCILIATION_NOTICE;
  }
  if (status.missingScopes.length === 0) {
    return GRAPH_COMPLETE_RECONCILIATION_NOTICE;
  }
  return GRAPH_FAILED_PERMISSION_NOTICE;
}

function buildPermissionNotice(
  result: GraphPermissionUpgradeResult,
): PermissionNotice {
  const tone: PermissionNoticeTone =
    result.outcome === "upgraded"
      ? "success"
      : result.outcome === "unchanged" || result.outcome === "cancelled"
        ? "warning"
        : "error";
  const nativeMessage = result.message?.trim();
  const useNativeMessage =
    result.outcome === "denied" ||
    result.outcome === "failed" ||
    result.outcome === "timedOut" ||
    result.outcome === "stale";

  return {
    tone,
    message:
      useNativeMessage && nativeMessage
        ? nativeMessage
        : PERMISSION_NOTICE_COPY[result.outcome],
  };
}

function graphApiPhaseFromStatus(
  status: GraphAuthStatus,
): "connected" | "disconnected" {
  return status.isAuthenticated ? "connected" : "disconnected";
}

function graphApiPhaseFromAttempt(
  result: GraphAuthAttemptResult,
): "connected" | "disconnected" | "unsupported" | "error" {
  if (result.status.isAuthenticated) return "connected";
  if (result.outcome === "unavailable") return "unsupported";
  if (result.outcome === "failed") return "error";
  return "disconnected";
}

function unsupportedCapabilityMessage(
  kind: GraphHostCapabilityKind | undefined,
): string | null {
  switch (kind) {
    case "personalAccountOnly":
      return "Only a personal Microsoft account is available. Add a Windows work or school account to continue.";
    case "noOrganizationalAccount":
      return "No Windows work or school account is available for Microsoft Graph.";
    case "providerUnavailable":
      return "Windows Web Account Manager is unavailable on this host.";
    default:
      return null;
  }
}

export function GraphApiTab() {
  const graphApiEnabled = useUiStore((state) => state.graphApiEnabled);
  const graphApiStatus = useUiStore((state) => state.graphApiStatus);
  const graphApiCapability = useUiStore((state) => state.graphApiCapability);
  const graphApiLastAttempt = useUiStore((state) => state.graphApiLastAttempt);
  const setGraphApiEnabled = useUiStore((state) => state.setGraphApiEnabled);
  const currentPlatform = useUiStore((state) => state.currentPlatform);

  const [authStatus, setAuthStatus] = useState<GraphAuthStatus | null>(null);
  const [cachedAppCount, setCachedAppCount] = useState<number | null>(null);
  const [cacheError, setCacheError] = useState<string | null>(null);
  const [permissionNotice, setPermissionNotice] =
    useState<PermissionNotice | null>(null);
  const [showConfirmEnable, setShowConfirmEnable] = useState(false);
  const [appSecretFieldVersion, setAppSecretFieldVersion] = useState(0);
  const activeSharedAction = useSyncExternalStore(
    subscribeGraphAction,
    getSharedGraphAction,
    getSharedGraphAction,
  );
  const mountedRef = useRef(true);
  const localRefreshGeneration = useRef(0);
  const skipNextSettledActionRefresh = useRef(false);
  const activeAction = activeSharedAction?.action ?? null;
  const displayedAuthStatus =
    authStatus ?? activeSharedAction?.statusAtStart ?? null;
  const appRegistrationClientId = displayedAuthStatus?.appRegistrationClientId ?? null;
  const canRequestAppCache =
    appRegistrationClientId !== null || displayedAuthStatus?.capabilities.apps === true;
  const loading = activeAction === "signIn";
  const cacheLoading = activeAction === "cache";
  const permissionsLoading = activeAction === "permissions";
  const graphActionBusy = activeAction !== null;

  const isCurrentMountedGraphAction = useCallback((generation: number) => {
    return mountedRef.current && canApplySharedGraphAction(generation);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      localRefreshGeneration.current += 1;
    };
  }, []);

  const refreshStatus = useCallback(async () => {
    if (!graphApiEnabled || activeAction !== null) return;
    if (skipNextSettledActionRefresh.current) {
      skipNextSettledActionRefresh.current = false;
      return;
    }
    const localGeneration = ++localRefreshGeneration.current;
    const actionGenerationAtStart = graphActionGeneration;
    const isCurrentRefresh = () =>
      mountedRef.current &&
      localGeneration === localRefreshGeneration.current &&
      actionGenerationAtStart === graphActionGeneration &&
      sharedGraphAction === null &&
      useUiStore.getState().graphApiEnabled;
    try {
      const status = await graphGetAuthStatus();
      if (!isCurrentRefresh()) return;
      setAuthStatus(status);
      useUiStore.getState().setGraphApiStatus(graphApiPhaseFromStatus(status));
    } catch {
      if (isCurrentRefresh()) {
        useUiStore.getState().setGraphApiStatus("error");
      }
    }
  }, [activeAction, graphApiEnabled]);

  useEffect(() => {
    refreshStatus();
  }, [refreshStatus]);

  const handleToggle = (checked: boolean) => {
    if (checked) {
      setShowConfirmEnable(true);
    } else {
      const interactiveAction =
        sharedGraphAction?.action === "signIn" ||
        sharedGraphAction?.action === "permissions"
          ? sharedGraphAction
          : null;
      if (interactiveAction) {
        retireSharedGraphAction(interactiveAction.generation);
        if (interactiveAction.attemptId) {
          void graphCancelAuthentication(interactiveAction.attemptId).catch(
            () => false,
          );
        }
      } else {
        invalidateSharedGraphActions();
      }
      localRefreshGeneration.current += 1;
      setGraphApiEnabled(false);
      setAuthStatus(null);
      setCachedAppCount(null);
      setCacheError(null);
      setPermissionNotice(null);
      useUiStore.getState().setGraphApiStatus("disconnected");
      useUiStore.getState().setGraphApiCapability(null);
      useUiStore.getState().setGraphApiLastAttempt(null);
    }
  };

  const confirmEnable = () => {
    useUiStore.getState().setGraphApiCapability(null);
    useUiStore.getState().setGraphApiLastAttempt(null);
    setGraphApiEnabled(true);
    if (
      sharedGraphAction?.action === "signIn" ||
      sharedGraphAction?.action === "permissions"
    ) {
      useUiStore.getState().setGraphApiStatus("cancelling");
    }
    setShowConfirmEnable(false);
  };

  const beginGraphAction = (action: GraphAction): number | null => {
    return beginSharedGraphAction(action, displayedAuthStatus);
  };

  const finishGraphAction = (
    action: GraphAction,
    generation: number,
    refreshOnSettle = false,
  ) => {
    if (mountedRef.current && canApplySharedGraphAction(generation)) {
      skipNextSettledActionRefresh.current = !refreshOnSettle;
    }
    finishSharedGraphAction(action, generation);
  };

  const handleSignIn = async (credentials?: GraphAppRegistrationCredentials) => {
    const generation = beginGraphAction("signIn");
    if (generation === null) return;
    setPermissionNotice(null);
    useUiStore.getState().setGraphApiStatus("signingIn");
    try {
      const { attemptId } =
        await graphReserveInteractiveOperation("authentication");
      if (
        !mountedRef.current ||
        !canApplySharedGraphAction(generation) ||
        !useUiStore.getState().graphApiEnabled ||
        !attachSharedGraphAttemptId(generation, attemptId)
      ) {
        await graphCancelAuthentication(attemptId).catch(() => false);
        return;
      }
      const result = credentials
        ? await graphAuthenticateAppRegistration(attemptId, credentials)
        : await graphAuthenticate(attemptId);
      if (!canApplySharedGraphAction(generation)) return;
      if (useUiStore.getState().graphApiEnabled) {
        useUiStore.getState().setGraphApiLastAttempt({
          outcome: result.outcome,
          message: result.message,
        });
        if (result.outcome === "stale") {
          const statusAtStart = sharedGraphAction?.statusAtStart;
          useUiStore
            .getState()
            .setGraphApiStatus(
              statusAtStart
                ? graphApiPhaseFromStatus(statusAtStart)
                : "disconnected",
            );
        } else {
          if (!credentials) {
            useUiStore.getState().setGraphApiCapability(result.capability);
          }
          useUiStore
            .getState()
            .setGraphApiStatus(graphApiPhaseFromAttempt(result));
        }
      }
      if (
        result.outcome !== "stale" &&
        isCurrentMountedGraphAction(generation) &&
        useUiStore.getState().graphApiEnabled
      ) {
        setAuthStatus(result.status);
        if (result.status.isAuthenticated) setCacheError(null);
      }
    } catch {
      if (!canApplySharedGraphAction(generation)) return;
      if (useUiStore.getState().graphApiEnabled) {
        useUiStore.getState().setGraphApiLastAttempt({
          outcome: "failed",
          message: credentials
            ? "Could not connect the Microsoft Graph app registration."
            : "Windows could not complete Microsoft Graph sign-in.",
        });
        useUiStore.getState().setGraphApiStatus("error");
      }
    } finally {
      finishGraphAction("signIn", generation);
    }
  };

  const handleAppRegistrationSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    const tenantId = values.get("tenantId");
    const clientId = values.get("clientId");
    const secret = form.elements.namedItem("clientSecret");
    if (
      typeof tenantId !== "string" ||
      typeof clientId !== "string" ||
      !(secret instanceof HTMLInputElement)
    ) return;
    const clientSecret = secret.value;
    setAppSecretFieldVersion((version) => version + 1);
    void handleSignIn({ tenantId, clientId, clientSecret });
  };

  const handleSignOut = async () => {
    const generation = beginGraphAction("signOut");
    if (generation === null) return;
    try {
      const disconnected = await graphSignOut();
      if (!isCurrentSharedGraphAction(generation)) return;
      useUiStore.getState().setGraphApiStatus("disconnected");
      useUiStore.getState().setGraphApiLastAttempt(null);
      if (isCurrentMountedGraphAction(generation)) {
        setAuthStatus(disconnected);
        setCachedAppCount(null);
        setPermissionNotice(null);
      }
    } catch {
      // ignore
    } finally {
      finishGraphAction("signOut", generation);
    }
  };

  const handleRequestMissingPermissions = async () => {
    const generation = beginGraphAction("permissions");
    if (generation === null) return;
    setPermissionNotice(null);
    try {
      const { attemptId } =
        await graphReserveInteractiveOperation("permissionConsent");
      if (
        !mountedRef.current ||
        !canApplySharedGraphAction(generation) ||
        !useUiStore.getState().graphApiEnabled ||
        !attachSharedGraphAttemptId(generation, attemptId)
      ) {
        await graphCancelAuthentication(attemptId).catch(() => false);
        return;
      }
      const result = await graphRequestMissingPermissions(attemptId);
      if (!canApplySharedGraphAction(generation)) return;
      if (useUiStore.getState().graphApiEnabled) {
        useUiStore
          .getState()
          .setGraphApiStatus(graphApiPhaseFromStatus(result.status));
      }
      if (
        isCurrentMountedGraphAction(generation) &&
        useUiStore.getState().graphApiEnabled
      ) {
        setAuthStatus(result.status);
        setPermissionNotice(buildPermissionNotice(result));
      }
    } catch {
      if (!canApplySharedGraphAction(generation)) return;
      try {
        const status = await graphGetAuthStatus();
        if (!canApplySharedGraphAction(generation)) return;
        if (useUiStore.getState().graphApiEnabled) {
          useUiStore
            .getState()
            .setGraphApiStatus(graphApiPhaseFromStatus(status));
        }
        if (isCurrentMountedGraphAction(generation)) {
          setAuthStatus(status);
          setPermissionNotice(buildPermissionReconciliationNotice(status));
        }
      } catch {
        if (isCurrentMountedGraphAction(generation)) {
          setPermissionNotice(GRAPH_FAILED_PERMISSION_NOTICE);
        }
      }
    } finally {
      finishGraphAction("permissions", generation);
    }
  };

  const handleCancelAuthentication = async () => {
    const action = sharedGraphAction;
    if (
      !action?.attemptId ||
      (action.action !== "signIn" && action.action !== "permissions")
    ) {
      return;
    }
    useUiStore.getState().setGraphApiStatus("cancelling");
    await graphCancelAuthentication(action.attemptId).catch(() => false);
  };

  const handlePrePopulateCache = async () => {
    const generation = beginGraphAction("cache");
    if (generation === null) return;
    setCacheError(null);
    setCachedAppCount(null);
    let cacheFailed = false;
    try {
      const apps = await graphFetchAllApps();
      if (!isCurrentMountedGraphAction(generation)) return;
      setCachedAppCount(apps.length);

      if (apps.length > 0) {
        useIntuneStore
          .getState()
          .mergeGuidRegistry(buildGraphRegistryEntries(apps));
      }
    } catch (e) {
      if (!isCurrentMountedGraphAction(generation)) return;
      const msg = e instanceof Error ? e.message : String(e);
      cacheFailed = true;
      setCacheError(msg);
    } finally {
      finishGraphAction("cache", generation, cacheFailed);
    }
  };

  if (currentPlatform !== "windows") {
    return (
      <div style={{ fontSize: "12px", color: tokens.colorNeutralForeground3 }}>
        Graph API integration is available on Windows.
      </div>
    );
  }

  return (
    <div>
      <div
        style={{
          fontSize: "12px",
          color: tokens.colorNeutralForeground3,
          marginBottom: "16px",
          lineHeight: 1.5,
        }}
      >
        Optionally connect to Microsoft Graph to resolve Intune app GUIDs to
        display names. This feature is off by default.
      </div>

      {/* Warning banner - always visible */}
      <div
        style={{
          padding: "10px 12px",
          marginBottom: "16px",
          borderRadius: "4px",
          backgroundColor: tokens.colorPaletteYellowBackground1,
          border: `1px solid ${tokens.colorPaletteYellowBorder1}`,
          fontSize: "11px",
          lineHeight: 1.6,
          color: tokens.colorNeutralForeground1,
        }}
      >
        <div style={{ fontWeight: 700, marginBottom: "4px" }}>
          Before you enable this feature:
        </div>
        <ul style={{ margin: "0", paddingLeft: "16px" }}>
          <li>
            Connect with your Windows sign-in session (WAM) or your
            organization’s app registration.
          </li>
          <li>
            It sends read-only requests to your Intune tenant to resolve app
            GUIDs.
          </li>
          <li>
            Even with read-only permissions, your organization may have policies
            governing API access.{" "}
            <strong>
              Validate with your security team before enabling in production.
            </strong>
          </li>
          <li>
            Windows sign-in uses the Microsoft Graph PowerShell public client ID.
          </li>
          <li>
            Windows sign-in requests these delegated read permissions. App
            registrations need the relevant application permissions with admin consent.
            <ul style={{ margin: "2px 0 0", paddingLeft: "16px" }}>
              {GRAPH_CAPABILITY_ROWS.map(([, , scope]) => (
                <li key={scope}>
                  <code>{scope}</code>
                </li>
              ))}
            </ul>
          </li>
        </ul>
      </div>

      {/* Enable toggle */}
      <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
        <label
          style={{
            display: "flex",
            alignItems: "flex-start",
            gap: "8px",
            fontSize: "12px",
            color: tokens.colorNeutralForeground1,
            cursor: "pointer",
          }}
        >
          <input
            type="checkbox"
            checked={graphApiEnabled}
            onChange={(e) => handleToggle(e.target.checked)}
            style={{ marginTop: "2px", cursor: "pointer" }}
          />
          <div>
            <div style={{ fontWeight: 600 }}>
              Enable Graph API GUID resolution
            </div>
            <div
              style={{
                fontSize: "11px",
                color: tokens.colorNeutralForeground3,
                marginTop: "2px",
              }}
            >
              When enabled, Intune app GUIDs in logs can be resolved to display
              names via Microsoft Graph.
            </div>
          </div>
        </label>

        {/* Confirmation dialog when enabling */}
        {showConfirmEnable && (
          <div
            style={{
              padding: "12px",
              borderRadius: "4px",
              backgroundColor: tokens.colorNeutralBackground3,
              border: `1px solid ${tokens.colorNeutralStroke1}`,
              fontSize: "12px",
            }}
          >
            <div style={{ fontWeight: 600, marginBottom: "8px" }}>
              Confirm: Enable Graph API connection
            </div>
            <div
              style={{
                marginBottom: "10px",
                lineHeight: 1.5,
                color: tokens.colorNeutralForeground2,
              }}
            >
              You can connect using Windows sign-in or a Microsoft Entra app
              registration. CMTrace Open makes read-only requests to Microsoft
              Graph for Intune data.
            </div>
            <div style={{ display: "flex", gap: "8px" }}>
              <button
                type="button"
                onClick={confirmEnable}
                style={{
                  padding: "4px 12px",
                  fontSize: "12px",
                  border: `1px solid ${tokens.colorBrandStroke1}`,
                  backgroundColor: tokens.colorBrandBackground,
                  color: tokens.colorNeutralForegroundOnBrand,
                  borderRadius: "4px",
                  cursor: "pointer",
                }}
              >
                I understand, enable it
              </button>
              <button
                type="button"
                onClick={() => setShowConfirmEnable(false)}
                style={{
                  padding: "4px 12px",
                  fontSize: "12px",
                  border: `1px solid ${tokens.colorNeutralStroke1}`,
                  backgroundColor: "transparent",
                  color: tokens.colorNeutralForeground1,
                  borderRadius: "4px",
                  cursor: "pointer",
                }}
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {/* Auth status & sign-in (only when enabled) */}
        {graphApiEnabled && (
          <div
            style={{
              padding: "10px 12px",
              borderRadius: "4px",
              backgroundColor: tokens.colorNeutralBackground3,
              fontSize: "12px",
            }}
          >
            <div
              style={{
                fontWeight: 600,
                marginBottom: "8px",
                fontSize: "12px",
              }}
            >
              Connection Status
            </div>

            {displayedAuthStatus?.isAuthenticated ? (
              <div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                    marginBottom: "6px",
                  }}
                >
                  <span
                    style={{
                      width: "8px",
                      height: "8px",
                      borderRadius: "50%",
                      backgroundColor: tokens.colorPaletteGreenBackground3,
                      display: "inline-block",
                    }}
                  />
                  <span>
                    {appRegistrationClientId
                      ? "Connected using an app registration"
                      : displayedAuthStatus.missingScopes.length > 0
                        ? "Connected with partial permissions"
                        : "Connected"}
                  </span>
                </div>
                {displayedAuthStatus.userPrincipalName && (
                  <div
                    style={{
                      color: tokens.colorNeutralForeground3,
                      marginBottom: "4px",
                    }}
                  >
                    Signed in as: {displayedAuthStatus.userPrincipalName}
                  </div>
                )}
                {displayedAuthStatus.tenantId && (
                  <div
                    style={{
                      color: tokens.colorNeutralForeground3,
                      marginBottom: "8px",
                      fontFamily: "monospace",
                      fontSize: "11px",
                    }}
                  >
                    Tenant: {displayedAuthStatus.tenantId}
                  </div>
                )}
                {appRegistrationClientId ? (
                  <p>
                    Application ID {appRegistrationClientId}. Microsoft Graph
                    checks the application permissions on each read.
                  </p>
                ) : (
                  <div
                    aria-label="Graph delegated capabilities"
                    style={{
                      display: "grid",
                      gap: "4px",
                      marginBottom: "8px",
                      color: tokens.colorNeutralForeground2,
                      fontSize: "11px",
                    }}
                  >
                    {GRAPH_CAPABILITY_ROWS.map(([label, capability, scope]) => {
                      const available = displayedAuthStatus.capabilities[capability];
                      return (
                        <div key={scope}>
                          <span
                            style={{
                              color: available
                                ? tokens.colorPaletteGreenForeground1
                                : tokens.colorPaletteYellowForeground2,
                              fontWeight: 600,
                            }}
                          >
                            {label} ·{" "}
                            {available ? "Available" : "Missing permission"}
                          </span>
                          {!available && (
                            <span style={{ fontFamily: "monospace" }}>
                              {` — ${scope}`}
                            </span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    flexWrap: "wrap",
                    gap: "8px",
                    marginBottom: cachedAppCount != null ? "8px" : "0",
                  }}
                >
                  {!appRegistrationClientId && displayedAuthStatus.missingScopes.length > 0 && (
                    <button
                      type="button"
                      onClick={handleRequestMissingPermissions}
                      disabled={graphActionBusy}
                      style={{
                        padding: "4px 12px",
                        fontSize: "12px",
                        border: `1px solid ${tokens.colorBrandStroke1}`,
                        backgroundColor: tokens.colorBrandBackground,
                        color: tokens.colorNeutralForegroundOnBrand,
                        borderRadius: "4px",
                        cursor: permissionsLoading
                          ? "wait"
                          : graphActionBusy
                            ? "not-allowed"
                            : "pointer",
                        opacity: graphActionBusy ? 0.7 : 1,
                      }}
                    >
                      {permissionsLoading
                        ? "Requesting permissions..."
                        : "Request missing permissions"}
                    </button>
                  )}
                  {permissionsLoading && (
                    <button
                      type="button"
                      onClick={handleCancelAuthentication}
                      disabled={graphApiStatus === "cancelling"}
                      style={{
                        padding: "4px 12px",
                        fontSize: "12px",
                        border: `1px solid ${tokens.colorNeutralStroke1}`,
                        backgroundColor: "transparent",
                        color: tokens.colorNeutralForeground2,
                        borderRadius: "4px",
                        cursor:
                          graphApiStatus === "cancelling" ? "wait" : "pointer",
                      }}
                    >
                      {graphApiStatus === "cancelling"
                        ? "Cancelling..."
                        : "Cancel permission request"}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={handlePrePopulateCache}
                    disabled={
                      graphActionBusy || !canRequestAppCache
                    }
                    style={{
                      padding: "4px 12px",
                      fontSize: "12px",
                      border: `1px solid ${tokens.colorNeutralStroke1}`,
                      backgroundColor: "transparent",
                      color: tokens.colorNeutralForeground2,
                      borderRadius: "4px",
                      cursor: cacheLoading
                        ? "wait"
                        : graphActionBusy ||
                            !canRequestAppCache
                          ? "not-allowed"
                          : "pointer",
                      opacity:
                        graphActionBusy ||
                        !canRequestAppCache
                          ? 0.7
                          : 1,
                    }}
                  >
                    {cacheLoading
                      ? "Fetching apps..."
                      : "Pre-populate app cache"}
                  </button>
                  <button
                    type="button"
                    onClick={handleSignOut}
                    disabled={graphActionBusy}
                    style={{
                      padding: "4px 12px",
                      fontSize: "12px",
                      border: `1px solid ${tokens.colorNeutralStroke1}`,
                      backgroundColor: "transparent",
                      color: tokens.colorNeutralForeground2,
                      borderRadius: "4px",
                      cursor: graphActionBusy ? "not-allowed" : "pointer",
                      opacity: graphActionBusy ? 0.7 : 1,
                    }}
                  >
                    Sign out
                  </button>
                </div>
                {!canRequestAppCache && (
                  <div
                    style={{
                      fontSize: "11px",
                      color: tokens.colorPaletteYellowForeground2,
                      marginTop: "6px",
                    }}
                  >
                    App cache requires DeviceManagementApps.Read.All.
                  </div>
                )}
                {cachedAppCount != null && (
                  <div
                    style={{
                      fontSize: "11px",
                      color:
                        cachedAppCount > 0
                          ? tokens.colorPaletteGreenForeground1
                          : tokens.colorNeutralForeground3,
                    }}
                  >
                    {cachedAppCount > 0
                      ? `Cached ${cachedAppCount} app${cachedAppCount !== 1 ? "s" : ""} from Intune. GUIDs will be resolved automatically during log analysis.`
                      : "No apps returned from Graph API. Check permissions."}
                  </div>
                )}
                {cacheError && (
                  <div
                    style={{
                      fontSize: "11px",
                      color: tokens.colorPaletteRedForeground1,
                      marginTop: "4px",
                    }}
                  >
                    {cacheError}
                  </div>
                )}
              </div>
            ) : (
              <div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                    marginBottom: "8px",
                  }}
                >
                  <span
                    style={{
                      width: "8px",
                      height: "8px",
                      borderRadius: "50%",
                      backgroundColor: tokens.colorNeutralForeground3,
                      display: "inline-block",
                    }}
                  />
                  <span>
                    {graphApiStatus === "unsupported"
                      ? "Work or school account unavailable"
                      : graphApiStatus === "cancelling"
                        ? "Cancelling sign-in..."
                        : "Not connected"}
                  </span>
                </div>
                {graphApiLastAttempt?.message && (
                  <div
                    role="alert"
                    style={{
                      color: tokens.colorPaletteRedForeground1,
                      marginBottom: "8px",
                      fontSize: "11px",
                    }}
                  >
                    {graphApiLastAttempt.message}
                  </div>
                )}
                {graphApiStatus === "unsupported" &&
                  !graphApiLastAttempt?.message && (
                    <div
                      role="status"
                      style={{
                        color: tokens.colorPaletteYellowForeground2,
                        marginBottom: "8px",
                        fontSize: "11px",
                      }}
                    >
                      {unsupportedCapabilityMessage(graphApiCapability?.kind)}
                    </div>
                  )}
                {loading ? (
                  <button
                    type="button"
                    onClick={handleCancelAuthentication}
                    disabled={graphApiStatus === "cancelling"}
                    style={{
                      padding: "4px 12px",
                      fontSize: "12px",
                      border: `1px solid ${tokens.colorNeutralStroke1}`,
                      backgroundColor: "transparent",
                      color: tokens.colorNeutralForeground2,
                      borderRadius: "4px",
                      cursor:
                        graphApiStatus === "cancelling" ? "wait" : "pointer",
                    }}
                  >
                    {graphApiStatus === "cancelling"
                      ? "Cancelling..."
                      : "Cancel sign-in"}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => void handleSignIn()}
                    disabled={graphActionBusy}
                    style={{
                      padding: "4px 12px",
                      fontSize: "12px",
                      border: `1px solid ${tokens.colorBrandStroke1}`,
                      backgroundColor: tokens.colorBrandBackground,
                      color: tokens.colorNeutralForegroundOnBrand,
                      borderRadius: "4px",
                      cursor: graphActionBusy ? "wait" : "pointer",
                      opacity: graphActionBusy ? 0.7 : 1,
                    }}
                  >
                    Sign in with Windows
                  </button>
                )}
                {displayedAuthStatus && <details style={{ marginTop: 12 }}>
                  <summary>Use an app registration</summary>
                  <form autoComplete="off" onSubmit={handleAppRegistrationSubmit}>
                    <fieldset
                      disabled={graphActionBusy}
                      style={{ border: 0, padding: 0, display: "grid", gap: 8, marginTop: 8 }}
                    >
                      <Field label="Directory (tenant) ID" required>
                        <Input name="tenantId" size="small" />
                      </Field>
                      <Field label="Application (client) ID" required>
                        <Input name="clientId" size="small" />
                      </Field>
                      <Field
                        key={appSecretFieldVersion}
                        label="Client secret"
                        required
                        hint="Enter the secret value. CMTrace Open uses it once for this connection."
                      >
                        <Input name="clientSecret" type="password" size="small" maxLength={4096} />
                      </Field>
                      <div>
                        <Button type="submit" size="small" appearance="primary">
                          Connect app registration
                        </Button>
                      </div>
                    </fieldset>
                  </form>
                </details>}
              </div>
            )}
            {permissionNotice && (
              <div
                role={permissionNotice.tone === "error" ? "alert" : "status"}
                aria-label={permissionNotice.message}
                style={{
                  marginTop: "8px",
                  padding: "7px 9px",
                  borderRadius: "4px",
                  border: `1px solid ${
                    permissionNotice.tone === "success"
                      ? tokens.colorPaletteGreenBorder1
                      : permissionNotice.tone === "warning"
                        ? tokens.colorPaletteYellowBorder1
                        : tokens.colorPaletteRedBorder1
                  }`,
                  backgroundColor:
                    permissionNotice.tone === "success"
                      ? tokens.colorPaletteGreenBackground1
                      : permissionNotice.tone === "warning"
                        ? tokens.colorPaletteYellowBackground1
                        : tokens.colorPaletteRedBackground1,
                  color:
                    permissionNotice.tone === "success"
                      ? tokens.colorPaletteGreenForeground1
                      : permissionNotice.tone === "warning"
                        ? tokens.colorPaletteYellowForeground2
                        : tokens.colorPaletteRedForeground1,
                  fontSize: "11px",
                  lineHeight: 1.5,
                }}
              >
                {permissionNotice.message}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
