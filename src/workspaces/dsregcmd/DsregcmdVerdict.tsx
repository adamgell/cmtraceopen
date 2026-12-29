import { useRef, type CSSProperties } from "react";
import {
  Button,
  Menu,
  MenuButton,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
  Tooltip,
  tokens,
} from "@fluentui/react-components";
import {
  ArrowDownload16Regular,
  CheckmarkCircle12Regular,
  CheckmarkCircle24Regular,
  Copy16Regular,
  DismissCircle12Regular,
  ErrorCircle24Regular,
  Info12Regular,
  Info24Regular,
  Warning12Regular,
  Warning24Regular,
} from "@fluentui/react-icons";
import { readableOn } from "../../lib/color-contrast";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import {
  formatConfidenceLabel,
  formatHourDuration,
  getNgcCaption,
  getNgcReadinessValue,
  qualifyByCaptureConfidence,
  toneForJoinType,
  toneForNgcReadiness,
  toneForPrtState,
  type DisplayConfidenceAssessment,
  type DisplayPhaseAssessment,
  type FactRow,
} from "./dsregcmd-formatters";
import {
  getMdmState,
  getTopIssueLine,
  getVerdictHeadline,
  getVerdictTone,
} from "./dsregcmd-verdict";
import type { DsregcmdAnalysisResult } from "./types";

interface DsregcmdVerdictProps {
  result: DsregcmdAnalysisResult;
  stage: DisplayPhaseAssessment;
  confidence: DisplayConfidenceAssessment;
  errorCount: number;
  warningCount: number;
  onCopySummary: () => void;
  onCopyJson: () => void;
  onStatusExport: (action: "copy" | "save", trigger: HTMLElement | null) => void;
  onSaveExport: (kind: "json" | "summary") => void;
  onShowRawInput: () => void;
}

const numeric: CSSProperties = {
  fontFamily: tokens.fontFamilyNumeric,
  fontVariantNumeric: "tabular-nums",
};

const chipIcons = {
  good: <CheckmarkCircle12Regular aria-label="Pass" />,
  warn: <Warning12Regular aria-label="Warn" />,
  bad: <DismissCircle12Regular aria-label="Bad" />,
  neutral: <Info12Regular aria-label="Neutral" />,
};

export function DsregcmdVerdict({
  result, stage, confidence, errorCount, warningCount,
  onCopySummary, onCopyJson, onStatusExport, onSaveExport, onShowRawInput,
}: DsregcmdVerdictProps) {
  const exportButton = useRef<HTMLButtonElement>(null);
  const themeId = useUiStore((s) => s.themeId);
  const fontSize = getLogListMetrics(useUiStore((s) => s.logListFontSize)).fontSize;
  const { fluentTheme, severityPalette } = getThemeById(themeId);
  const { derived, facts, diagnostics } = result;
  const tone = getVerdictTone(result);
  const topIssue = getTopIssueLine(result);
  const infoCount = diagnostics.length - errorCount - warningCount;
  const { reason } = confidence;
  const shortReason = reason.length > 80 ? `${reason.slice(0, 79)}…` : reason;
  const qualify = (caption: string) => qualifyByCaptureConfidence(confidence.confidence, caption);
  const mdm = getMdmState(result);
  const auth = facts.deviceDetails.deviceAuthStatus;
  const { azureAdPrtPresent, stalePrt, prtAgeHours, certificateDaysRemaining: days } = derived;
  const prt = azureAdPrtPresent === null ? "Not reported"
    : !azureAdPrtPresent ? "Missing"
    : !stalePrt ? "Present"
    : prtAgeHours === null ? "Present · stale"
    : `Present · stale ${Number(prtAgeHours.toFixed(1))} h`;

  // Check the preferred severity colors against the Fluent fills painted below.
  const success = {
    ...severityPalette.status.success,
    background: fluentTheme.colorPaletteGreenBackground1,
  };
  const warning = {
    ...severityPalette.status.warning,
    ...severityPalette.warning,
    background: fluentTheme.colorPaletteYellowBackground1,
  };
  const warningMark = readableOn(warning.background, warning.foreground, 3);
  const good = {
    backgroundColor: tokens.colorPaletteGreenBackground1,
    borderColor: tokens.colorPaletteGreenBackground3,
    color: readableOn(success.background, success.foreground, 4.5),
  };
  const bad = {
    backgroundColor: severityPalette.error.background,
    borderColor: tokens.colorPaletteRedBorder2,
    color: severityPalette.error.text,
  };
  const banner = {
    error: { style: bad, icon: <ErrorCircle24Regular aria-label="Error" /> },
    warning: {
      style: {
        backgroundColor: tokens.colorPaletteYellowBackground1,
        borderColor: tokens.colorPaletteMarigoldBorder2,
        color: warningMark,
      },
      icon: <Warning24Regular aria-label="Warning" />,
    },
    healthy: { style: good, icon: <CheckmarkCircle24Regular aria-label="Healthy" /> },
    neutral: {
      style: {
        backgroundColor: tokens.colorNeutralBackground2,
        borderColor: tokens.colorNeutralStroke1,
        color: tokens.colorNeutralForeground2,
      },
      icon: <Info24Regular aria-label="Neutral" />,
    },
  }[tone];
  const chipStyles = {
    good,
    bad,
    warn: {
      backgroundColor: tokens.colorPaletteYellowBackground1,
      borderColor: warningMark,
      color: readableOn(warning.background, warning.text, 4.5),
    },
    neutral: {
      backgroundColor: tokens.colorNeutralBackground3,
      borderColor: tokens.colorNeutralStroke1,
      color: tokens.colorNeutralForeground2,
    },
  };

  function chip(
    key: string,
    value: string,
    state: FactRow["tone"] = "neutral",
    caption: string,
    numericValue = false,
  ) {
    return (
      <Tooltip content={caption} relationship="description">
        <span
          role="listitem"
          tabIndex={0}
          aria-description={caption}
          style={{
            display: "inline-flex", alignItems: "center", gap: 6,
            minWidth: 0, maxWidth: "100%", boxSizing: "border-box",
            padding: "4px 12px 4px 10px", border: "1px solid",
            borderRadius: tokens.borderRadiusXLarge,
            fontSize: fontSize - 2, lineHeight: 1.4,
            ...chipStyles[state],
          }}
        >
          {chipIcons[state]}
          <span style={{ fontWeight: 600, whiteSpace: "nowrap" }}>{key}</span>
          <span style={{ overflowWrap: "anywhere", ...(numericValue ? numeric : {}) }}>{value}</span>
        </span>
      </Tooltip>
    );
  }

  return (
    <section
      aria-label="Verdict"
      style={{
        display: "flex", flexDirection: "column", gap: 14, padding: "18px 20px",
        border: "1px solid", borderRadius: tokens.borderRadiusXLarge,
        overflowWrap: "anywhere", ...banner.style,
      }}
    >
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", gap: 12 }}>
        <div style={{ display: "flex", flex: "1 1 440px", minWidth: 0, gap: 10 }}>
          <span style={{ display: "flex", flexShrink: 0 }}>{banner.icon}</span>
          <div style={{ minWidth: 0, color: tone === "error" ? "inherit" : tokens.colorNeutralForeground1 }}>
            <h1 style={{ margin: 0, fontSize: 20, lineHeight: 1.25, fontWeight: 600 }}>
              {getVerdictHeadline(result)}
            </h1>
            {topIssue && <div style={{ marginTop: 4, fontSize, fontWeight: 600 }}>{topIssue}</div>}
            <div style={{
              marginTop: 4, fontSize: fontSize - 1, lineHeight: 1.5,
              color: tone === "error" ? "inherit"
                : tone === "warning" ? readableOn(warning.background, fluentTheme.colorNeutralForeground2, 4.5)
                : tokens.colorNeutralForeground2,
            }}>
              <span style={numeric}>
                {errorCount} {errorCount === 1 ? "error" : "errors"} · {warningCount}{" "}
                {warningCount === 1 ? "warning" : "warnings"} · {infoCount} info
              </span>
              {" · Capture confidence: "}{formatConfidenceLabel(confidence.confidence)}
              {reason && (
                <Tooltip content={reason} relationship="description">
                  <span tabIndex={reason === shortReason ? undefined : 0}> ({shortReason})</span>
                </Tooltip>
              )}
            </div>
          </div>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "flex-end", gap: 8, marginLeft: "auto" }}>
          <Button appearance="secondary" size="small" icon={<Copy16Regular />} onClick={onCopySummary}>
            Copy summary
          </Button>
          <Menu positioning="below-end">
            <MenuTrigger disableButtonEnhancement>
              <MenuButton ref={exportButton} appearance="secondary" size="small" icon={<ArrowDownload16Regular />}>
                Export
              </MenuButton>
            </MenuTrigger>
            <MenuPopover>
              <MenuList>
                <MenuItem onClick={onCopyJson}>Copy JSON</MenuItem>
                <MenuItem onClick={() => onStatusExport("copy", exportButton.current)}>Copy status text</MenuItem>
                <MenuItem onClick={() => onSaveExport("json")}>Save JSON...</MenuItem>
                <MenuItem onClick={() => onStatusExport("save", exportButton.current)}>Save status text...</MenuItem>
                <MenuItem onClick={() => onSaveExport("summary")}>Save summary...</MenuItem>
                <MenuItem onClick={onShowRawInput}>Show raw input</MenuItem>
              </MenuList>
            </MenuPopover>
          </Menu>
        </div>
      </div>
      <div role="list" aria-label="Status" style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
        {chip("Join", derived.joinTypeLabel,
          derived.joinType === "Unknown" ? "neutral" : toneForJoinType(derived.joinType),
          "Derived from AzureAdJoined and DomainJoined fields.")}
        {chip("Device auth", auth ?? "Not reported",
          auth === null ? "neutral" : auth.toUpperCase() === "SUCCESS" ? "good" : "bad",
          qualify("Device authentication status comes from DeviceAuthStatus in Device Details."))}
        {chip("PRT", prt, toneForPrtState(azureAdPrtPresent, stalePrt),
          qualify(azureAdPrtPresent === null
            ? "The SSO state did not report whether a Primary Refresh Token is present."
            : !azureAdPrtPresent
              ? "The SSO state reports no Primary Refresh Token for this sign-in."
              : stalePrt
                ? `PRT looks stale by ${formatHourDuration(prtAgeHours)}.`
                : "Primary Refresh Token presence was derived from SSO state."),
          azureAdPrtPresent === true && stalePrt === true && prtAgeHours !== null)}
        {chip("MDM", mdm.label, mdm.tone === "pass" ? "good" : mdm.tone,
          qualify(mdm.kind === "no-urls"
            ? "Empty MDM URLs mean MDM isn't configured or this user isn't in MDM scope. They don't show whether the device is managed."
            : "visible tenant management metadata can be out of scope, not configured, or simply absent from this capture."))}
        {chip("WHfB", getNgcReadinessValue(result), toneForNgcReadiness(result), qualify(getNgcCaption(result)))}
        {chip("Certificate", days === null ? "Not reported" : `${days} ${days === 1 ? "day" : "days"} left`,
          days === null ? "neutral" : derived.certificateExpiringSoon ? "warn" : "good",
          "Remaining device certificate lifetime, when the validity range was parsed.", days !== null)}
        {chip("Stage", stage.label, "neutral", stage.summary)}
      </div>
    </section>
  );
}
