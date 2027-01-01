import { Button, tokens } from "@fluentui/react-components";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { getLogListMetrics, LOG_MONOSPACE_FONT_FAMILY } from "../../lib/log-accessibility";
import { getThemeById } from "../../lib/themes";
import { useUiStore } from "../../stores/ui-store";
import type { DsregcmdDiagnosticInsight } from "./types";

function EvidenceStrip({ evidence, fontSize }: { evidence: readonly string[]; fontSize: number }) {
  const content = useRef<HTMLDivElement>(null);
  const disclosure = useRef<HTMLButtonElement>(null);
  const id = useId();
  const [expanded, setExpanded] = useState(false);
  const [overflow, setOverflow] = useState({ count: 0, hiddenFrom: evidence.length });
  const lineHeight = Math.ceil((fontSize - 2) * 1.5);

  useLayoutEffect(() => {
    const node = content.current;
    if (!node) return;
    const measure = () => {
      const bottom = node.getBoundingClientRect().top + 2 * lineHeight;
      let count = 0;
      let hiddenFrom = evidence.length;
      // A partially clipped item also needs the disclosure, even if it is the only item.
      Array.from(node.children).forEach((item, index) => {
        const rect = item.getBoundingClientRect();
        if (rect.bottom > bottom + 0.5) count++;
        if (rect.height && rect.top >= bottom) hiddenFrom = Math.min(hiddenFrom, index);
      });
      if (count === 0 && disclosure.current) {
        if (document.activeElement === disclosure.current) node.focus({ preventScroll: true });
        setExpanded(false);
      }
      setOverflow((previous) => previous.count === count && previous.hiddenFrom === hiddenFrom
        ? previous : { count, hiddenFrom });
    };
    measure();
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(measure);
    observer?.observe(node);
    document.fonts?.addEventListener("loadingdone", measure);
    return () => {
      observer?.disconnect();
      document.fonts?.removeEventListener("loadingdone", measure);
    };
  }, [evidence, lineHeight]);

  return (
    <div style={{ backgroundColor: tokens.colorNeutralBackground3, padding: "6px 10px", borderRadius: 4 }}>
      <div style={{ fontSize: Math.max(9, fontSize - 4), fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase" }}>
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
          fontSize: fontSize - 2,
          lineHeight: `${lineHeight}px`,
          maxHeight: expanded ? undefined : 2 * lineHeight,
          overflow: "hidden",
          whiteSpace: "pre-wrap",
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
          style={{ fontSize: "inherit" }}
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
  const id = useId();
  return (
    <div>
      <Button
        appearance="subtle"
        size="small"
        style={{ fontSize: "inherit" }}
        aria-expanded={expanded}
        aria-controls={id}
        onClick={() => setExpanded((value) => !value)}
      >
        {label}
      </Button>
      <ul id={id} hidden={!expanded} style={{ margin: "4px 0", paddingLeft: 20 }}>
        {items.map((item, index) => <li key={index}>{item}</li>)}
      </ul>
    </div>
  );
}

export function IssueCard({ issue, onViewRaw, onOpenEvents, linkedEventCount = 0 }: {
  issue: DsregcmdDiagnosticInsight;
  linkedEventCount?: number;
  onViewRaw?: () => void;
  onOpenEvents?: (fromKeyboard: boolean) => void;
}) {
  const fontSize = useUiStore((s) => getLogListMetrics(s.logListFontSize).fontSize);
  const palette = useUiStore((s) => getThemeById(s.themeId).severityPalette);
  const tone = issue.severity === "Error" ? palette.error : issue.severity === "Warning" ? palette.warning : null;
  const severityStyle = tone
    ? { color: tone.text, backgroundColor: tone.background }
    : { color: tokens.colorPaletteBlueForeground2 };
  const [next, ...additional] = issue.nextChecks;

  return (
    <article style={{
      display: "flex", flexDirection: "column", gap: 8, minWidth: 0, overflowWrap: "anywhere",
      border: `1px solid ${tokens.colorNeutralStroke2}`, borderTop: `3px solid ${severityStyle.color}`,
      backgroundColor: tokens.colorNeutralBackground1, color: tokens.colorNeutralForeground2,
      padding: "14px 16px", borderRadius: 6, fontSize: fontSize - 1, lineHeight: 1.5,
    }}>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "baseline", gap: 8 }}>
        <span style={{
          ...severityStyle, fontSize: Math.max(10, fontSize - 3), fontWeight: 700,
          textTransform: "uppercase", letterSpacing: "0.08em",
        }}>
          {issue.severity}
        </span>
        <span style={{
          marginLeft: "auto", fontFamily: LOG_MONOSPACE_FONT_FAMILY, fontSize: fontSize - 2,
          fontWeight: 400, color: tokens.colorNeutralForeground3,
        }}>
          rule: {issue.id}
        </span>
      </div>
      <h3 style={{ margin: 0, fontSize: fontSize + 2, fontWeight: 600, color: tokens.colorNeutralForeground1 }}>
        {issue.title}
      </h3>
      <div>{issue.summary}</div>
      {issue.evidence.length > 0 && <EvidenceStrip evidence={issue.evidence} fontSize={fontSize} />}
      {(next !== undefined || onViewRaw || onOpenEvents) && (
        <div style={{ display: "flex", alignItems: "flex-start", flexWrap: "wrap", gap: 8 }}>
          {next !== undefined && (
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
          {(onViewRaw || onOpenEvents) && (
            <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "flex-end", marginLeft: "auto", gap: 8 }}>
              {onViewRaw && (
                <Button appearance="subtle" size="small" onClick={onViewRaw}
                  style={{ color: tokens.colorBrandForeground1, fontSize: "inherit" }}>
                  View raw lines
                </Button>
              )}
              {onOpenEvents && (
                <Button appearance="subtle" size="small" onClick={(event) => onOpenEvents(event.detail === 0)}
                  style={{ color: tokens.colorBrandForeground1, fontSize: "inherit" }}>
                  {linkedEventCount > 0
                    ? `View ${linkedEventCount} linked event${linkedEventCount === 1 ? "" : "s"}`
                    : "Open event logs"}
                </Button>
              )}
            </div>
          )}
        </div>
      )}
      {issue.suggestedFixes.length > 0 && (
        <FindingDetails label={`Suggested fixes (${issue.suggestedFixes.length})`} items={issue.suggestedFixes} />
      )}
    </article>
  );
}
