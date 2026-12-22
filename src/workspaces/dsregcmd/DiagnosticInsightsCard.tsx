import { Button, tokens } from "@fluentui/react-components";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { LOG_MONOSPACE_FONT_FAMILY } from "../../lib/log-accessibility";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import type { DsregcmdDiagnosticInsight } from "./types";

function EvidenceStrip({ evidence }: { evidence: readonly string[] }) {
  const content = useRef<HTMLDivElement>(null);
  const disclosure = useRef<HTMLButtonElement>(null);
  const [expanded, setExpanded] = useState(false);
  const [overflow, setOverflow] = useState({ count: 0, hiddenFrom: evidence.length });
  const id = useId();

  useLayoutEffect(() => {
    const node = content.current;
    if (!node) return;
    // Include partially clipped items in the count. Use the actual wrapped
    // lines so different fonts and pane widths don't change what is omitted.
    const measure = () => {
      const bottom = node.getBoundingClientRect().top + 2 * parseFloat(getComputedStyle(node).lineHeight);
      let count = 0;
      let hiddenFrom = evidence.length;
      Array.from(node.children).forEach((item, index) => {
        const rect = item.getBoundingClientRect();
        if (rect.bottom > bottom + 0.5) count++;
        if (rect.top >= bottom && rect.height) hiddenFrom = Math.min(hiddenFrom, index);
      });
      if (count === 0 && disclosure.current && document.activeElement === disclosure.current) {
        node.focus();
      }
      setOverflow((old) => old.count === count && old.hiddenFrom === hiddenFrom
        ? old : { count, hiddenFrom });
    };
    measure();
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(measure);
    observer?.observe(node);
    document.fonts?.addEventListener("loadingdone", measure);
    return () => {
      observer?.disconnect();
      document.fonts?.removeEventListener("loadingdone", measure);
    };
  }, [evidence]);

  return (
    <div style={{ backgroundColor: tokens.colorNeutralBackground3, padding: "6px 10px", borderRadius: 4 }}>
      <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: "0.06em", textTransform: "uppercase" }}>
        Evidence
      </div>
      <div
        id={id}
        ref={content}
        tabIndex={-1}
        role="group"
        aria-label="Evidence"
        style={{
          fontFamily: LOG_MONOSPACE_FONT_FAMILY,
          fontSize: 12,
          lineHeight: "18px",
          maxHeight: expanded ? undefined : 36,
          overflow: "hidden",
          overflowWrap: "anywhere",
        }}
      >
        {evidence.map((item, index) => (
          <span key={index} aria-hidden={!expanded && index >= overflow.hiddenFrom ? true : undefined}>
            {index > 0 && " · "}{item}
          </span>
        ))}
      </div>
      {overflow.count > 0 && (
        <Button
          appearance="subtle"
          size="small"
          ref={disclosure}
          aria-controls={id}
          aria-expanded={expanded}
          onClick={() => setExpanded((value) => !value)}
        >
          {expanded ? "Show less" : `+${overflow.count} more`}
        </Button>
      )}
    </div>
  );
}

function FindingDetails({ label, items }: { label: string; items: readonly string[] }) {
  const [expanded, setExpanded] = useState(false);
  return (
    <div>
      <Button
        appearance="subtle"
        size="small"
        aria-expanded={expanded}
        onClick={() => setExpanded((value) => !value)}
      >
        {label}
      </Button>
      {expanded && (
        <ul style={{ margin: "4px 0", paddingLeft: 20 }}>
          {items.map((item, index) => <li key={index}>{item}</li>)}
        </ul>
      )}
    </div>
  );
}

export function IssueCard({
  issue,
  linkedIds,
  onOpenEvents,
  onViewRaw,
}: {
  issue: DsregcmdDiagnosticInsight;
  linkedIds?: ReadonlySet<number>;
  onViewRaw?: () => void;
  onOpenEvents?: (buttonId: string, ids?: ReadonlySet<number>) => void;
}) {
  const status = useUiStore((s) => getThemeById(s.themeId).severityPalette.status);
  const tone = issue.severity === "Error" ? status.error : status.warning;
  const badge = issue.severity === "Info"
    ? { color: tokens.colorPaletteBlueForeground2, backgroundColor: tokens.colorPaletteBlueBackground2 }
    : { color: tone.foreground, backgroundColor: tone.background };
  const [next, ...additional] = issue.nextChecks;
  return (
    <article
      style={{
        display: "flex",
        flexDirection: "column",
        gap: 8,
        minWidth: 0,
        overflowWrap: "anywhere",
        border: `1px solid ${tokens.colorNeutralStroke2}`,
        borderTop: `3px solid ${badge.color}`,
        background: tokens.colorNeutralBackground1,
        color: tokens.colorNeutralForeground2,
        padding: "14px 16px",
        borderRadius: 6,
        fontSize: 13,
        lineHeight: 1.5,
      }}
    >
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "baseline", gap: 8, fontSize: 11 }}>
        <span style={{ ...badge, borderRadius: 4, padding: "1px 6px", fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.04em" }}>
          {issue.severity}
        </span>
        <span style={{ marginLeft: "auto", fontFamily: LOG_MONOSPACE_FONT_FAMILY, color: tokens.colorNeutralForeground3 }}>
          rule: {issue.id}
        </span>
      </div>
      <h3 style={{ margin: 0, fontSize: 15, color: tokens.colorNeutralForeground1 }}>{issue.title}</h3>
      <div>{issue.summary}</div>
      {issue.evidence.length > 0 && <EvidenceStrip evidence={issue.evidence} />}
      <div style={{ display: "flex", alignItems: "flex-start", flexWrap: "wrap", gap: 8 }}>
        {next && (
          <div style={{ flex: "1 1 200px", minWidth: 0 }}>
            <strong>Next:</strong> {next}
            {additional.length > 0 && (
              <FindingDetails
                label={`+${additional.length} more check${additional.length === 1 ? "" : "s"}`}
                items={additional}
              />
            )}
          </div>
        )}
        {onViewRaw && (
          <Button
            appearance="subtle"
            size="small"
            style={{ marginLeft: "auto", color: tokens.colorBrandForeground1 }}
            onClick={onViewRaw}
          >
            View raw lines
          </Button>
        )}
        {onOpenEvents && (
          <Button
            id={`dsregcmd-finding-events-${issue.id}`}
            appearance="subtle"
            size="small"
            style={{ marginLeft: onViewRaw ? 0 : "auto", color: tokens.colorBrandForeground1 }}
            onClick={(event) => onOpenEvents(event.currentTarget.id, linkedIds)}
          >
            {linkedIds?.size
              ? `View ${linkedIds.size} linked event${linkedIds.size === 1 ? "" : "s"}`
              : "Open event logs"}
          </Button>
        )}
      </div>
      {issue.suggestedFixes.length > 0 && (
        <FindingDetails label={`Suggested fixes (${issue.suggestedFixes.length})`} items={issue.suggestedFixes} />
      )}
    </article>
  );
}
