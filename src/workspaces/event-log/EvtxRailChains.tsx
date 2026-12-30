import { useLayoutEffect, useState } from "react";
import { Button, tokens } from "@fluentui/react-components";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { showChainInTable } from "./evtx-correlation-actions";
import {
  coverageGapNotice,
  edgeErrorNotice,
  edgeInputNotice,
  renderCapNotice,
  scanNotice,
  scopeDisclosure,
  unresolvedNotice,
  whyStatement,
} from "./evtx-correlation-copy";
import { chainKeyEvidence } from "./evtx-correlation-chains";
import { openCorrelationView } from "./evtx-correlation-store";
import { chainAccessibleName, chainTitle, entriesText, spanText } from "./evtx-correlation-view-model";
import { evtxViewTabId } from "./evtx-layout-store";
import { useRailTextColors } from "./evtx-rail-text";
import { useEvtxStore } from "./evtx-store";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";

/** A retained model can belong to the previous input. Never expose its count or actions. */
export function railChainsFor(
  data: EvtxCorrelationData,
  current: boolean,
  input: { missing: boolean; filtered: boolean },
  unplacedLine: string | null,
) {
  const model = current && data.stage === "ready" && data.hasItems && data.error === null
    ? data.model : null;
  if (!model) return { data, model: null, count: null, notices: [] };

  const scope = scopeDisclosure(data.scope);
  const gap = coverageGapNotice(data.gaps) ?? (data.gaps.originIds.size > 0
    ? "Coverage gaps mean some entries may not have been correlated." : null);
  const notices = [
    input.missing ? "Some event data may be missing. Check coverage in Insights." : null,
    scope?.strengthNote ?? (input.filtered ? "Correlation is limited to the current filters." : null),
    scope?.textLogNote,
    edgeInputNotice({
      edgeInputComplete: model.edgeInputComplete && data.edges.complete,
      unloadedEdgeCount: model.unloadedEdgeCount,
    }),
    edgeErrorNotice(data.edges.error),
    gap,
    scanNotice(data.scan),
    unplacedLine,
    model.ignoredRelationCount > 0 ? "Some relationships lacked distinct endpoints and could not be displayed." : null,
    data.duplicateOriginIds?.size ? "Some entries have conflicting identifiers." : null,
  ].filter((line): line is string => Boolean(line));

  // Totals precede the shared 100-row cap. A partial read cannot establish absence.
  const linked = model.counts.exact + model.counts.candidate;
  const canCount = data.edges.complete && model.edgeInputComplete && data.scan.state === "complete" &&
    data.edges.error === null && !data.gaps.global && !data.gaps.previewCut;
  const count = canCount && (linked > 0 || (notices.length === 0 && model.counts.coverageBlocked === 0))
    ? linked : null;
  const cap = renderCapNotice({ ...model, shown: model.chains.length });
  if (cap) notices.push(cap);
  return { data, model, count, notices };
}

export type RailChains = ReturnType<typeof railChainsFor>;

export function EvtxRailChains({ chains }: { chains: RailChains | null }) {
  const { strengths } = useEvtxVisualTokens();
  const text = useRailTextColors();
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const font = getLogListMetrics(useUiStore((s) => s.logListFontSize)).fontSize;
  const caption = `${Math.max(10, font - 3)}px`;
  const data = chains?.data;
  const [failure, setFailure] = useState<{ chainId: string; text: string } | null>(null);
  useLayoutEffect(() => {
    setFailure(null);
  }, [data, chains?.model]);
  if (data?.error != null) {
    return <div role="alert" style={{ color: text.primary }}>Correlation could not be built: {data.error}</div>;
  }
  if (!chains?.model) {
    return (
      <div role="status" style={{ color: text.secondary }}>
        {!data || data.stage === "unavailable"
          ? "No event analysis is available. Load events to see correlation."
          : data.updating ? "Updating correlation..." : "Reading correlation edges..."}
      </div>
    );
  }

  const { model, count, notices } = chains;
  return (
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: "12px", color: text.primary, fontSize: `${font}px` }}>
      {notices.length > 0 && (
        <ul style={{ margin: 0, paddingLeft: "18px", color: text.secondary }}>
          {notices.map((notice) => <li key={notice}>{notice}</li>)}
        </ul>
      )}
      {model.chains.length === 0 && (
        <div role="status">
          {count === 0
            ? "No linked events. Correlation requires a shared identifier; time proximity alone is not a link."
            : "No chains were found among the edges that were loaded."}
        </div>
      )}
      {model.chains.map((chain) => {
        const badge = strengths[chain.strength];
        const Icon = badge.Icon;
        const linked = chain.strength === "exact" || chain.strength === "candidate";
        const span = spanText(chain.startMs, chain.endMs, timeZoneMode);
        const partial = unresolvedNotice(chain, chains.data.unplaced);
        const evidence = linked ? chainKeyEvidence(chain) : null;
        return (
          <article
            key={chain.id}
            aria-label={chainAccessibleName(chain)}
            style={{
              display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: linked ? "6px" : "3px",
              padding: linked ? "10px 12px" : "6px 12px", borderRadius: "6px",
              border: `1px solid ${tokens.colorNeutralStroke2}`,
              backgroundColor: tokens.colorNeutralBackground1, color: tokens.colorNeutralForeground1,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "6px", flexWrap: "wrap" }}>
              <span style={{
                display: "inline-flex", alignItems: "center", gap: "3px", padding: "1px 6px",
                borderRadius: "8px", fontSize: caption, fontWeight: 700,
                color: badge.foreground, backgroundColor: badge.background,
                border: `1px ${badge.borderStyle} ${badge.border}`,
              }}>
                {Icon && <Icon aria-hidden="true" />}
                {badge.label}
              </span>
              <span style={{ color: text.cardSecondary, fontSize: caption, fontFamily: tokens.fontFamilyNumeric }}>
                {span ?? "No loaded timeline position"}
              </span>
            </div>
            <strong style={{ fontWeight: 600 }}>{chainTitle(chain)}</strong>
            {linked && (
              <span style={{ fontFamily: tokens.fontFamilyNumeric, color: text.cardSecondary, fontSize: caption }}>
                {entriesText(chain.memberCount)}
              </span>
            )}
            {evidence?.partial && <span>{whyStatement(chain, evidence)}</span>}
            {partial && <span style={{ color: text.cardSecondary }}>{partial}</span>}
            {linked && (
              <>
                <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                  <Button
                    size="small"
                    appearance="subtle"
                    style={{ maxWidth: "100%", whiteSpace: "normal" }}
                    onClick={() => {
                      setFailure(null);
                      openCorrelationView(chain.id);
                      document.getElementById(evtxViewTabId("correlation"))?.focus();
                    }}
                  >
                    Open in correlation view
                  </Button>
                  <Button
                    size="small"
                    appearance="subtle"
                    style={{ maxWidth: "100%", whiteSpace: "normal" }}
                    onClick={() => {
                      const reason = showChainInTable(chain, chains.data);
                      setFailure(reason === null ? null : { chainId: chain.id, text: reason });
                    }}
                  >
                    Show in table
                  </Button>
                </div>
                {failure?.chainId === chain.id && <span role="alert">{failure.text}</span>}
              </>
            )}
          </article>
        );
      })}
    </div>
  );
}
