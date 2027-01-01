import { useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type MouseEventHandler } from "react";
import { Button, tokens } from "@fluentui/react-components";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { archiveChainRecord, chainListNotice, showChainInTable, withSelectedChain } from "./evtx-correlation-actions";
import {
  coverageGapNotice,
  edgeErrorNotice,
  edgeInputNotice,
  keyKindLabel,
  scanNotice,
  scopeDisclosure,
  unresolvedNotice,
  whyStatement,
} from "./evtx-correlation-copy";
import { chainKeyEvidence, LINK_DISPUTE_NOTICE, projectChainEvidence } from "./evtx-correlation-chains";
import { gapsClearCompleteness } from "./evtx-correlation-gaps";
import { recordOrdinal } from "./evtx-correlation-load";
import { timelineOriginId } from "./unified-timeline";
import { openCorrelationView, openUnplacedList } from "./evtx-correlation-store";
import { chainAccessibleName, chainTitle, entriesText, keyHeader, levelOfSeverity, spanText } from "./evtx-correlation-view-model";
import { ConnectorSwatch, LegendItem } from "./EvtxCorrelationLegendParts";
import { EvtxKindChip } from "./EvtxKindChip";
import { chipForOriginKind } from "./evtx-kind-chip-value";
import { eventDateKey, formatClock, submittedEventTime, timeZoneLabel } from "./evtx-time";
import { evtxViewTabId, useEvtxLayoutStore } from "./evtx-layout-store";
import { buildOriginIndex, soleRecordForOrigin } from "./evtx-origin-record";
import { isUniqueArchiveTarget } from "./evtx-select-record";
import { useRailTextColors } from "./evtx-rail-text";
import type { EvtxRecord } from "./types";
import { useEvtxStore } from "./evtx-store";
import { useEvtxVisualTokens } from "./evtx-visual-tokens";
import type { EvtxCorrelationData } from "./useEvtxCorrelation";

function affectedOriginNotice(data: EvtxCorrelationData): string | null {
  const { originIds } = data.gaps;
  if (!data.origins || !originIds.size) return null;
  const disputed = data.currentDisputedOrdinals;
  const unplaced = data.unplacedList;
  const disputedUnplaced = new Set<string>();
  if (unplaced && (disputed?.size || unplaced.disputedRows)) {
    for (const row of unplaced.items) {
      const ordinal = recordOrdinal(row);
      if (unplaced.disputedRows?.has(row) || (ordinal !== undefined && disputed?.has(ordinal))) {
        disputedUnplaced.add(timelineOriginId(row.origin));
      }
    }
  }
  let count = 0;
  let eventsOnly = true;
  for (const id of originIds) {
    const origin = data.origins.get(id);
    if (!origin || Array.isArray(origin) || origin.kind === "disputed" ||
        data.duplicateOriginIds?.has(id) || disputedUnplaced.has(id)) continue;
    const item = data.itemsById.get(id);
    const ordinal = origin.kind === "event" ? origin.inputOrdinal : item && recordOrdinal(item);
    if (ordinal !== undefined && disputed?.has(ordinal)) continue;
    count++;
    if (origin.kind === "log") eventsOnly = false;
  }
  if (!count) return null;
  const affected = eventsOnly
    ? `${count.toLocaleString()} ${count === 1 ? "event" : "events"}`
    : entriesText(count);
  const lowerBound = gapsClearCompleteness(data.gaps) || count < originIds.size;
  return `${lowerBound ? "At least " : ""}${affected} could not be fully correlated, so links involving ${count === 1 ? "it" : "them"} may be missing.`;
}

/** A retained model can belong to the previous input. Never expose its count or actions. */
export function railChainsFor(
  data: EvtxCorrelationData,
  current: boolean,
  input: { missing: boolean; filtered: boolean },
  unplacedLine: string | null,
) {
  const model = current && data.stage === "ready" && data.hasItems && data.error === null
    ? data.model : null;
  if (!model) {
    // During replacement, nextScan belongs to the new counts while builtFor still identifies the old detail.
    const lookupCurrent = data.updating
      ? data.counts?.updating === false && data.counts.builtFor !== data.builtFor
      : current;
    const lookup = lookupCurrent && data.error === null && data.stage === "scanning" &&
      data.nextScan?.state === "running" ? data.nextScan : null;
    return { data, model: null, count: null, canCount: false, notices: [], lookup };
  }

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
    affectedOriginNotice(data),
    model.linksWithheld ? LINK_DISPUTE_NOTICE : null,
    scanNotice(data.scan),
    model.ignoredRelationCount > 0 ? "Some relationships lacked distinct endpoints and could not be displayed." : null,
    data.duplicateOriginIds?.size ? "Some entries have conflicting identifiers." : null,
  ].filter((line): line is string => Boolean(line));

  // Totals precede the shared 100-row cap. A partial read cannot establish absence.
  const linked = model.counts.exact + model.counts.candidate;
  const canCount = data.edges.complete && model.edgeInputComplete && data.scan.state === "complete" &&
    data.edges.error === null && !data.gaps.global && !data.gaps.previewCut;
  const count = canCount && (linked > 0 || (!unplacedLine && notices.length === 0 && model.counts.coverageBlocked === 0))
    ? linked : null;
  return { data, model, count, canCount, notices, unplacedLine };
}

export type RailChains = ReturnType<typeof railChainsFor>;

const STEP_LIMIT = 6;

function selectedMemberId(
  data: EvtxCorrelationData,
  record: EvtxRecord,
  disputedOrdinals: ReadonlySet<number> | undefined,
): string | null {
  if (data.updating || !data.model || !data.origins) return null;
  const claimsRecord = ({ inputOrdinal }: { inputOrdinal?: number }) =>
    inputOrdinal !== undefined && data.inputRecords[inputOrdinal] === record;
  // Only the selected loaded object needs membership verification. Keep the original input order.
  const index = buildOriginIndex([record], data.inputRecords);
  let memberId: string | null = null;
  for (const [id, origin] of data.origins) {
    if (Array.isArray(origin) || origin.kind === "disputed") {
      const claims = Array.isArray(origin) ? origin : origin.claims;
      if (claims.some(claimsRecord)) return null;
      continue;
    }
    if (origin.kind === "log") {
      if (record.originKind !== "log") continue;
      const item = data.itemsById.get(id);
      const input = item?.logInput;
      if (!item || input?.kind !== "record" || data.inputRecords[input.ordinal] !== record) continue;
      if (memberId !== null || archiveChainRecord(data, id, disputedOrdinals) !== record) return null;
      memberId = id;
      continue;
    }
    if (origin.inputOrdinal === undefined || !claimsRecord(origin)) continue;
    const timestamp = submittedEventTime(record);
    const placementMatches = timestamp === null
      ? data.unplaced.scanComplete && data.unplaced.unplacedListComplete && data.unplaced.unplacedIds.has(id) &&
        !data.itemsById.has(id) && data.unplacedList?.items.some(row =>
          row.origin === origin && !data.unplacedList?.disputedRows?.has(row))
      : data.itemsById.get(id)?.timestampMs === timestamp;
    if (memberId !== null || data.duplicateOriginIds?.has(id) ||
        disputedOrdinals?.has(origin.inputOrdinal) || data.currentDisputedOrdinals?.has(origin.inputOrdinal) ||
        !placementMatches || soleRecordForOrigin(origin, index) !== record) {
      return null;
    }
    memberId = id;
  }
  return memberId;
}

function returnFocusToPanel(button: HTMLElement) {
  if (button.ownerDocument.activeElement !== button || !button.ownerDocument.hasFocus()) return;
  const { panels, railTab } = useEvtxLayoutStore.getState();
  if (panels.insights && railTab === "chains") {
    button.closest<HTMLElement>('[role="tabpanel"]')?.focus({ preventScroll: true });
  }
}

function ChainAction({ children, chainName, onClick, style }: {
  children: string;
  chainName?: string;
  onClick: MouseEventHandler<HTMLElement>;
  style?: CSSProperties;
}) {
  const ref = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    const button = ref.current;
    if (!button) return;
    return () => returnFocusToPanel(button);
  }, []);
  return (
    <Button ref={ref} size="small" appearance="subtle"
      aria-label={chainName === undefined ? undefined : `${children}: ${chainName}`}
      style={{ maxWidth: "100%", whiteSpace: "normal", ...style }} onClick={onClick}>
      {children}
    </Button>
  );
}

export function EvtxRailChains({ chains, announceSharedUpdates, selectedRecord, disputedOrdinals, canReviewUnplaced }: {
  chains: RailChains | null;
  announceSharedUpdates: boolean;
  canReviewUnplaced: boolean;
  selectedRecord: EvtxRecord | null;
  disputedOrdinals?: ReadonlySet<number>;
}) {
  const statusRole = announceSharedUpdates ? "status" : undefined;
  const { strengths, levels, selection, markOutline } = useEvtxVisualTokens();
  const text = useRailTextColors();
  const timeZoneMode = useEvtxStore((s) => s.timeZoneMode);
  const font = getLogListMetrics(useUiStore((s) => s.logListFontSize)).fontSize;
  const captionSize = Math.max(10, font - 3);
  const caption = `${captionSize}px`;
  const data = chains?.data;
  const current = chains?.model ? chains.data : null;
  const archiveRows = useEvtxStore((s) => selectedRecord?.originKind === "log" && !s.isLoading ? s.records : null);
  const memberId = useMemo(() => {
    if (!current || !selectedRecord) return null;
    // Verify ownership once per selection, outside the origin loop.
    if (selectedRecord.originKind === "log" && (current.builtFor === null || !archiveRows ||
        !isUniqueArchiveTarget(selectedRecord, archiveRows) ||
        !isUniqueArchiveTarget(selectedRecord, current.inputRecords))) return null;
    return selectedMemberId(current, selectedRecord, disputedOrdinals);
  }, [current, selectedRecord, disputedOrdinals, archiveRows]);
  const displayed = useMemo(() => {
    if (!current || memberId === null) return current;
    if (current.itemsById.has(memberId)) return withSelectedChain(current, { memberId });
    // selectedMemberId verified this unplaced event against the complete preview and submitted record.
    const model = current.model;
    if (!model?.beyondCap || model.chains.some(row => row.unresolvedMemberIds.includes(memberId))) return current;
    const omitted = model.beyondCap.find(row => row.members.includes(memberId));
    return omitted ? withSelectedChain(current, { chainId: omitted.id }) : current;
  }, [current, memberId]);
  const [failure, setFailure] = useState<{ chainId: string; text: string } | null>(null);
  useLayoutEffect(() => {
    setFailure(null);
  }, [data, chains?.model]);
  const interrupted = current && !current.updating && (
    current.edges.error !== null ||
    (current.scan.state === "incomplete" && (current.scan.stoppedBy === "error" || current.scan.stoppedBy === "budget")) ||
    (!current.gaps.global && (current.gaps.sourceLoadFailed || current.gaps.sourcePageRejected))
  );
  const retry = data && data.stage !== "scanning" && data.nextScan?.state !== "running" &&
    (data.error !== null || interrupted) ? (
      <ChainAction style={{ justifySelf: "start" }} onClick={({ currentTarget }) => {
        returnFocusToPanel(currentTarget);
        data.retry();
      }}>Retry</ChainAction>
    ) : null;
  if (data?.error != null) {
    return (
      <>
        <div role={announceSharedUpdates ? "alert" : undefined} style={{ color: text.primary }}>
          Correlation could not be built: {data.error}
        </div>
        {retry}
      </>
    );
  }
  // The rail announces lookup progress outside its busy tabpanel.
  if (chains?.lookup) return null;
  if (!chains || !displayed?.model) {
    return (
      <div role={statusRole} style={{ color: text.secondary }}>
        {!data || data.stage === "unavailable"
          ? "No event analysis is available. Load events to see correlation."
          : data.updating ? "Updating correlation..." : "Reading correlation edges..."}
      </div>
    );
  }

  const { model } = displayed;
  const { count } = chains;
  const selectedId = memberId === null ? null : model.chains.find(row =>
    row.memberIds.includes(memberId) || row.unresolvedMemberIds.includes(memberId))?.id;
  const cap = chainListNotice(model);
  const notices = cap ? [...chains.notices, cap] : chains.notices;
  return (
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: "12px", color: text.primary, fontSize: `${font}px` }}>
      {notices.length > 0 && (
        <ul style={{ margin: 0, paddingLeft: "18px", color: text.secondary }}>
          {notices.map((notice) => <li key={notice}>{notice}</li>)}
        </ul>
      )}
      {retry}
      {model.chains.length > 0 && (
        <div
          role="group"
          aria-label="Legend"
          style={{ display: "flex", flexWrap: "wrap", columnGap: "14px", rowGap: "4px" }}
        >
          <LegendItem label="Exact match" color={text.secondary} size={captionSize}>
            <ConnectorSwatch strength="exact" />
          </LegendItem>
          <LegendItem label="Candidate identity" color={text.secondary} size={captionSize}>
            <ConnectorSwatch strength="candidate" />
          </LegendItem>
        </div>
      )}
      {model.chains.some(row => row.memberIds.length > 0 && (row.strength === "exact" || row.strength === "candidate")) && (
        <span style={{ color: text.secondary, fontSize: caption }}>Recorded time order does not imply cause.</span>
      )}
      {model.chains.length === 0 && (
        <div role={statusRole}>
          {count === 0
            ? "No linked events. Correlation requires a shared identifier; time proximity alone is not a link."
            : "No chains were found among the edges that were loaded."}
        </div>
      )}
      {!chains.data.updating && chains.data.nextScan?.state !== "running" && model.chains.length > 0 &&
        model.counts.exact === 0 && model.counts.candidate === 0 && (
          <div role={statusRole}>
            {count === 0 ? "No exact or candidate links." : "No exact or candidate links in the loaded results."}
          </div>
        )}
      {model.chains.length > 0 && (
        <ol aria-label="Chains, strongest first" role="list" style={{
          display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: "12px", listStyle: "none", margin: 0, padding: 0,
        }}>
          {model.chains.map((chain) => {
            const selected = chain.id === selectedId;
            const secondary = selected ? selection.foreground : text.cardSecondary;
            const badge = strengths[chain.strength];
            const Icon = badge.Icon;
            const linked = chain.strength === "exact" || chain.strength === "candidate";
            const chainName = `${linked ? "" : `${badge.label}, `}${chainAccessibleName(chain)}`;
            const span = spanText(chain.startMs, chain.endMs, timeZoneMode);
            const partial = unresolvedNotice(chain, chains.data.unplaced);
            const articleName = linked
              ? `${chainName}, ${badge.label}, ${entriesText(chain.memberCount)}${partial ? ", partial" : ""}`
              : chainName;
            const verified = linked && !chain.rejectedEvidence && !chains.data.updating
              ? projectChainEvidence(chain, () => false) : null;
            const evidence = chainKeyEvidence(verified ?? chain);
            const canOrder = verified !== null && evidence.partial === null;
            const header = canOrder ? keyHeader(evidence.keys) : null;
            const entries = canOrder ? verified.memberIds : [];
            const steps = entries.slice(0, STEP_LIMIT).flatMap((id) => {
              const item = chains.data.itemsById.get(id);
              if (!item) return [];
              return [{
                id,
                timestampMs: item.timestampMs,
                level: levelOfSeverity(item.severity),
                kind: item.origin.kind,
                message: item.message,
                messageProjected: item.messageProjected,
              }];
            });
            return (
              <li key={chain.id}>
                <article
                  aria-current={selected || undefined}
                  aria-label={`${articleName}${selected ? ", contains the selected entry" : ""}`}
                  style={{
                    display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: linked ? "6px" : "3px",
                    padding: linked ? "10px 12px" : "6px 12px", borderRadius: "6px",
                    border: `1px solid ${tokens.colorNeutralStroke2}`,
                    backgroundColor: selected ? selection.background : tokens.colorNeutralBackground1,
                    color: selected ? selection.foreground : tokens.colorNeutralForeground1,
                    boxShadow: selected ? `inset 3px 0 0 ${selection.border}` : undefined,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "6px", flexWrap: "wrap" }}>
                    <span style={{
                      display: "inline-flex", alignItems: "center", gap: "3px", padding: "1px 6px",
                      borderRadius: "8px", fontSize: caption, fontWeight: 700,
                      color: badge.foreground,
                      backgroundColor: selected && chain.strength === "exact" ? tokens.colorNeutralBackground1 : badge.background,
                      border: `1px ${badge.borderStyle} ${badge.border}`,
                    }}>
                      {Icon && <Icon aria-hidden="true" />}
                      {badge.label}
                    </span>
                    <span style={{ color: secondary, fontSize: caption, fontFamily: tokens.fontFamilyNumeric }}>
                      {span ?? "No loaded timeline position"}
                    </span>
                  </div>
                  <strong style={{ fontWeight: 600 }}>{chainTitle(chain)}</strong>
                  {linked && (
                    <span style={{ fontFamily: tokens.fontFamilyNumeric, color: secondary, fontSize: caption }}>
                      {entriesText(chain.memberCount)}
                    </span>
                  )}
                  {header && (
                    <span style={{ color: secondary, fontSize: caption }}>
                      key {keyKindLabel(header.kind)}{" "}
                      <span title={header.value} style={{ fontFamily: tokens.fontFamilyNumeric }}>{header.shortValue}</span>
                      {header.more > 0 ? ` and ${header.more.toLocaleString()} more` : ""}
                    </span>
                  )}
                  {(!linked || (!chains.data.updating && evidence.partial)) && <span>{whyStatement(chain, evidence)}</span>}
                  {linked && !chains.data.updating && !verified && evidence.partial === null && (
                    <span>Ordered steps are hidden because at least one pair lacks a verified observation citing both entries.</span>
                  )}
                  {steps.length > 0 && (
                    <ol aria-label={`${articleName}, entries in recorded time order`} style={{
                      display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: "4px", listStyle: "none", margin: 0, padding: 0,
                      fontSize: `${Math.max(10, font - 2)}px`,
                    }}>
                      {steps.map((step, index) => {
                        const previous = steps[index - 1];
                        const day = eventDateKey(step.timestampMs, timeZoneMode);
                        const zone = timeZoneLabel(timeZoneMode, step.timestampMs);
                        const showContext = !previous || eventDateKey(previous.timestampMs, timeZoneMode) !== day ||
                          timeZoneLabel(timeZoneMode, previous.timestampMs) !== zone;
                        return (
                          <li key={step.id} style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "2px 6px", minWidth: 0 }}>
                            {showContext && (
                              <span style={{ flexBasis: "100%", fontSize: caption, color: secondary, fontFamily: tokens.fontFamilyNumeric }}>
                                {day} {zone}
                              </span>
                            )}
                            <span role="img" aria-label={step.level} title={step.level} style={{
                              width: "8px", height: "8px", flexShrink: 0, borderRadius: "50%", backgroundColor: levels[step.level].dotColor,
                              outline: selected ? `1px solid ${markOutline("selected")}` : undefined,
                            }} />
                            <span style={{ fontSize: caption, color: secondary, fontFamily: tokens.fontFamilyNumeric,
                              fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
                              {formatClock(step.timestampMs, timeZoneMode, true)}
                            </span>
                            <EvtxKindChip chip={chipForOriginKind(step.kind)} />
                            <span title={step.message} style={{ flex: "1 1 10ch", minWidth: 0, overflowWrap: "anywhere",
                              display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden" }}>
                              {step.message}
                            </span>
                            {step.messageProjected && (
                              <span style={{ flexBasis: "100%", fontSize: caption, color: secondary }}>
                                Projected message
                              </span>
                            )}
                            {previous?.timestampMs === step.timestampMs && (
                              <span style={{ flexBasis: "100%", fontSize: caption, color: secondary }}>
                                Same timestamp as the entry above. Their order is not established.
                              </span>
                            )}
                          </li>
                        );
                      })}
                    </ol>
                  )}
                  {entries.length > steps.length && (
                    <span style={{ fontSize: caption, color: secondary }}>+{(entries.length - steps.length).toLocaleString()} more</span>
                  )}
                  {partial && <span style={{ color: secondary }}>{partial}</span>}
                  {!chains.data.updating && (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                      <ChainAction chainName={chainName} onClick={() => {
                        setFailure(null);
                        openCorrelationView(chain.id);
                        document.getElementById(evtxViewTabId("correlation"))?.focus();
                      }}>
                        Open in correlation view
                      </ChainAction>
                      {linked && (
                        <ChainAction chainName={chainName} onClick={() => {
                          const reason = showChainInTable(chain, displayed, disputedOrdinals);
                          setFailure(reason === null ? null : { chainId: chain.id, text: reason });
                        }}>
                          Show in table
                        </ChainAction>
                      )}
                    </div>
                  )}
                  {linked && failure?.chainId === chain.id && <span role="alert">{failure.text}</span>}
                </article>
              </li>
            );
          })}
        </ol>
      )}
      {chains.unplacedLine && (
        <article aria-label="Not placed" style={{
          display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: "4px",
          padding: "8px 12px", borderRadius: "6px",
          backgroundColor: tokens.colorNeutralBackground3, color: tokens.colorNeutralForeground2,
        }}>
          <strong>Not placed</strong>
          <span>{chains.unplacedLine}</span>
          {canReviewUnplaced && (
            <ChainAction
              style={{ justifySelf: "start", color: tokens.colorNeutralForeground2, textDecoration: "underline" }}
              onClick={() => {
                openUnplacedList();
                document.getElementById(evtxViewTabId("correlation"))?.focus();
              }}
            >
              Review unplaced lines
            </ChainAction>
          )}
        </article>
      )}
    </div>
  );
}
