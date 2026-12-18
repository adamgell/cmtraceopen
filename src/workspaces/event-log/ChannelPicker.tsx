import { memo, useMemo, useRef, useState, useCallback } from "react";
import {
  Button,
  Input,
  tokens,
} from "@fluentui/react-components";
import { getLogListMetrics } from "../../lib/log-accessibility";
import { useUiStore } from "../../stores/ui-store";
import { cancelActiveLoad, channelCanHoldEvents, isEventLogSourceClearing, useEvtxStore } from "./evtx-store";
import { ChannelClearControls, ChannelClearDialog } from "./ChannelClearControls";
import { useChannelClear } from "./use-channel-clear";
import { EvtxResizeHandle } from "./EvtxResizeHandle";
import { effectiveResizeRange, proposeResize, useRowCappedSize } from "./use-row-capped-size";
import type { EvtxChannelInfo } from "./types";

// ── Tree data structure ─────────────────────────────────────────────────────

interface TreeNode {
  name: string;
  fullPath: string;
  channel: EvtxChannelInfo | null; // leaf node if present
  children: Map<string, TreeNode>;
}

const WINDOWS_LOGS = new Set(["Application", "Security", "Setup", "System", "ForwardedEvents"]);
const WINDOWS_LOGS_ORDER = ["Application", "Security", "System", "Setup", "ForwardedEvents"];

function buildTree(channels: EvtxChannelInfo[]): { windowsLogs: EvtxChannelInfo[]; serviceTree: TreeNode } {
  const windowsLogs: EvtxChannelInfo[] = [];
  const root: TreeNode = { name: "", fullPath: "", channel: null, children: new Map() };

  for (const ch of channels) {
    if (WINDOWS_LOGS.has(ch.name)) {
      windowsLogs.push(ch);
      continue;
    }

    // Split channel path: "Microsoft-Windows-AAD/Operational"
    // → split on "/" first, then split the provider part on "-"
    const slashParts = ch.name.split("/");
    const providerParts = slashParts[0].split("-");
    const allParts = [...providerParts, ...slashParts.slice(1)];

    let node = root;
    for (const part of allParts) {
      if (!node.children.has(part)) {
        node.children.set(part, {
          name: part,
          fullPath: "",
          channel: null,
          children: new Map(),
        });
      }
      node = node.children.get(part)!;
    }
    node.channel = ch;
    node.fullPath = ch.name;
  }

  // Collapse single-child chains: if a node has exactly one child and no channel,
  // merge it with its child (e.g., "Microsoft" → "Windows" becomes "Microsoft-Windows" if Windows only has children)
  collapseChains(root);

  windowsLogs.sort(
    (a, b) => WINDOWS_LOGS_ORDER.indexOf(a.name) - WINDOWS_LOGS_ORDER.indexOf(b.name)
  );

  return { windowsLogs, serviceTree: root };
}

function collapseChains(node: TreeNode) {
  // Process children first (bottom-up)
  for (const child of node.children.values()) {
    collapseChains(child);
  }

  // If this node has exactly one child, no channel, and child also has no channel,
  // merge child's name into this node
  if (node.children.size === 1 && !node.channel) {
    const [childName, child] = [...node.children.entries()][0];
    if (!child.channel || child.children.size > 0) {
      // Merge: combine names with "-"
      const mergedName = node.name ? `${node.name}-${childName}` : childName;
      node.name = mergedName;
      node.channel = child.channel;
      node.fullPath = child.fullPath;
      node.children = child.children;
    }
  }
}

function countLeaves(node: TreeNode): number {
  if (node.children.size === 0) return node.channel ? 1 : 0;
  let count = node.channel ? 1 : 0;
  for (const child of node.children.values()) {
    count += countLeaves(child);
  }
  return count;
}

function getSortedChildren(node: TreeNode): TreeNode[] {
  return [...node.children.values()].sort((a, b) => a.name.localeCompare(b.name));
}

// ── Constants ───────────────────────────────────────────────────────────────

const MIN_SIDEBAR_WIDTH = 200;
const MAX_SIDEBAR_WIDTH = 500;
const DEFAULT_SIDEBAR_WIDTH = 250;
const CHANNEL_PANE_ID = "evtx-channel-pane";

// ── Component ───────────────────────────────────────────────────────────────

export function ChannelPicker() {
  const tailMode = useEvtxStore((s) => s.tailMode);
  const clearingSource = useEvtxStore(isEventLogSourceClearing);
  const startLiveTail = useEvtxStore((s) => s.startLiveTail);
  const stopLiveTail = useEvtxStore((s) => s.stopLiveTail);
  const clearChannel = useEvtxStore((s) => s.clearChannel);
  const channelFilterRef = useRef<HTMLInputElement | null>(null);
  const channels = useEvtxStore((s) => s.channels);
  const selectedChannels = useEvtxStore((s) => s.selectedChannels);
  const toggleChannel = useEvtxStore((s) => s.toggleChannel);
  const selectAllChannels = useEvtxStore((s) => s.selectAllChannels);
  const deselectAllChannels = useEvtxStore((s) => s.deselectAllChannels);
  const sourceMode = useEvtxStore((s) => s.sourceMode);
  const loadedChannels = useEvtxStore((s) => s.loadedChannels);
  const loadSelectedChannels = useEvtxStore((s) => s.loadSelectedChannels);
  const refreshLoadedChannels = useEvtxStore((s) => s.refreshLoadedChannels);
  const isLoading = useEvtxStore((s) => s.isLoading);
  const logListFontSize = useUiStore((s) => s.logListFontSize);
  const metrics = useMemo(() => getLogListMetrics(logListFontSize), [logListFontSize]);
  const smallFontSize = Math.max(9, metrics.fontSize - 3);

  const [search, setSearch] = useState("");
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set(["Windows Logs"]));
  const [sidebarWidth, setSidebarWidth] = useState(DEFAULT_SIDEBAR_WIDTH);
  // On a narrow window the workspace caps this pane below `sidebarWidth`; the handle reports and
  // steps from the width actually rendered, and its maximum never exceeds the cap.
  const { ref: paneRef, ...paneMeasure } = useRowCappedSize(2, sidebarWidth);
  const resizeRange = effectiveResizeRange(
    sidebarWidth,
    MIN_SIDEBAR_WIDTH,
    MAX_SIDEBAR_WIDTH,
    paneMeasure,
  );

  const clearWorkflow = useChannelClear({
    clearChannel,
    loadedChannels,
    channelFilterRef,
    isDeferredError: (channel, message) => {
      const deferred = useEvtxStore.getState().deferredClearError;
      return deferred?.channel === channel && deferred.message === message;
    },
  });

  const { windowsLogs, serviceTree } = useMemo(() => buildTree(channels), [channels]);

  const filteredChannels = useMemo(() => {
    if (!search.trim()) return null;
    const lower = search.toLowerCase();
    return channels.filter((c) => c.name.toLowerCase().includes(lower));
  }, [channels, search]);

  const unloadedSelectedCount =
    sourceMode !== "live"
      ? 0
      : [...selectedChannels].filter((ch) => !loadedChannels.has(ch)).length;

  const toggleExpand = useCallback((key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  return (
    // The pane is exactly `sidebarWidth` wide including its 1 px right border (spec 5.2). The
    // resize strip is overlaid on that border rather than adding a band beside it.
    <div
      id={CHANNEL_PANE_ID}
      ref={paneRef}
      style={{
        display: "flex",
        // Shrinkable only so the 40% cap on the workspace's channel wrapper (the body row's
        // flex child) can take effect. A percentage cap here would resolve against that
        // shrink-to-fit wrapper, i.e. against the pane's own width.
        flexShrink: 1,
        position: "relative",
        boxSizing: "border-box",
        width: `${sidebarWidth}px`,
        minWidth: 0,
        borderRight: `1px solid ${tokens.colorNeutralStroke2}`,
      }}
    >
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          height: "100%",
          width: "100%",
          backgroundColor: tokens.colorNeutralBackground2,
          overflow: "hidden",
        }}
      >
        {/* Header */}
        <div
          style={{
            padding: "8px",
            borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
            display: "flex",
            flexDirection: "column",
            gap: "4px",
            flexShrink: 0,
          }}
        >
          <Input
            ref={channelFilterRef}
            value={search}
            onChange={(_, data) => setSearch(data.value)}
            placeholder="Filter channels..."
            size="small"
            input={{ style: { fontSize: `${metrics.fontSize}px` } }}
            style={{ width: "100%" }}
          />
          <div style={{ display: "flex", gap: "4px" }}>
            <Button
              size="small"
              appearance="subtle"
              onClick={selectAllChannels}
              style={{ fontSize: `${metrics.fontSize}px` }}
            >
              Select all
            </Button>
            <Button
              size="small"
              appearance="subtle"
              onClick={deselectAllChannels}
              style={{ fontSize: `${metrics.fontSize}px` }}
            >
              Deselect all
            </Button>
          </div>
          {sourceMode === "live" && (
            <div style={{ display: "flex", gap: "4px" }}>
              {isLoading ? (
                <Button
                  size="small"
                  appearance="primary"
                  onClick={() => void cancelActiveLoad()}
                  title="Stop the running channel load and keep what has arrived so far"
                  style={{ flex: 1, fontSize: `${metrics.fontSize}px` }}
                >
                  Stop load
                </Button>
              ) : (
                unloadedSelectedCount > 0 && (
                  <Button
                    size="small"
                    appearance="primary"
                    disabled={clearingSource}
                    onClick={loadSelectedChannels}
                    style={{ flex: 1, fontSize: `${metrics.fontSize}px` }}
                  >
                    Load {unloadedSelectedCount}
                  </Button>
                )
              )}
              <Button
                size="small"
                appearance="subtle"
                disabled={isLoading || clearingSource}
                onClick={refreshLoadedChannels}
                title="Reload all loaded channels"
                style={{ fontSize: `${metrics.fontSize}px` }}
              >
                Refresh
              </Button>
            </div>
          )}
          {sourceMode === "live" && loadedChannels.size > 0 && (
            <>
              <div style={{ display: "flex", gap: "4px", alignItems: "center" }}>
                <Button
                  size="small"
                  appearance={tailMode ? "secondary" : "subtle"}
                  disabled={isLoading || clearingSource}
                  onClick={() => {
                    void (tailMode ? stopLiveTail() : startLiveTail());
                  }}
                  style={{ fontSize: `${metrics.fontSize}px` }}
                >
                  {tailMode ? "Stop live tail" : "Start live tail"}
                </Button>
                {tailMode && (
                  <span
                    aria-label={`Live tail mode: ${tailMode}`}
                    style={{ fontSize: `${smallFontSize}px`, color: tokens.colorNeutralForeground3 }}
                  >
                    {tailMode}
                  </span>
                )}
              </div>
              <ChannelClearControls
                workflow={clearWorkflow}
                loadedChannels={loadedChannels}
                isLoading={isLoading}
                isClearingSource={clearingSource}
                fontSize={metrics.fontSize}
                smallFontSize={smallFontSize}
              />
            </>
          )}
        </div>
        <ChannelClearDialog workflow={clearWorkflow} />

        {/* Tree */}
        <div style={{ flex: 1, overflowY: "auto", padding: "2px 0", fontSize: `${metrics.fontSize}px` }}>
          {filteredChannels ? (
            // Flat search results
            filteredChannels.map((ch) => (
              <ChannelLeaf
                key={ch.name}
                name={ch.name}
                channel={ch}
                selected={selectedChannels.has(ch.name)}
                loaded={loadedChannels.has(ch.name)}
                onToggle={() => toggleChannel(ch.name)}
                depth={0}
                rowHeight={metrics.rowHeight}
                smallFontSize={smallFontSize}
              />
            ))
          ) : (
            <>
              {/* Windows Logs */}
              <FolderRow
                label="Windows Logs"
                expanded={expanded.has("Windows Logs")}
                onToggle={() => toggleExpand("Windows Logs")}
                depth={0}
                rowHeight={metrics.rowHeight}
                smallFontSize={smallFontSize}
              />
              {expanded.has("Windows Logs") &&
                windowsLogs.map((ch) => (
                  <ChannelLeaf
                    key={ch.name}
                    name={ch.name}
                    channel={ch}
                    selected={selectedChannels.has(ch.name)}
                    loaded={loadedChannels.has(ch.name)}
                    onToggle={() => toggleChannel(ch.name)}
                    depth={1}
                    rowHeight={metrics.rowHeight}
                    smallFontSize={smallFontSize}
                  />
                ))}

              {/* Applications and Services Logs */}
              <FolderRow
                label="Applications and Services Logs"
                expanded={expanded.has("AppServices")}
                onToggle={() => toggleExpand("AppServices")}
                depth={0}
                count={countLeaves(serviceTree)}
                rowHeight={metrics.rowHeight}
                smallFontSize={smallFontSize}
              />
              {expanded.has("AppServices") && (
                <TreeNodeView
                  node={serviceTree}
                  depth={1}
                  expanded={expanded}
                  toggleExpand={toggleExpand}
                  selectedChannels={selectedChannels}
                  loadedChannels={loadedChannels}
                  toggleChannel={toggleChannel}
                  rowHeight={metrics.rowHeight}
                  smallFontSize={smallFontSize}
                />
              )}
            </>
          )}
          {filteredChannels && filteredChannels.length === 0 && (
            <div
              style={{
                fontSize: `${smallFontSize}px`,
                color: tokens.colorNeutralForeground4,
                padding: "12px 8px",
                textAlign: "center",
              }}
            >
              No channels match filter
            </div>
          )}
        </div>
      </div>

      <EvtxResizeHandle
        orientation="vertical"
        edge="end"
        label="Resize channel pane"
        controls={CHANNEL_PANE_ID}
        value={resizeRange.value}
        min={resizeRange.min}
        max={resizeRange.max}
        direction={1}
        onChange={(next) => {
          // Only an interaction that changes the visible width may change the stored one; while
          // the cap binds, a proposal equal to the rendered width must not overwrite the request.
          const proposed = proposeResize(next, resizeRange);
          if (proposed !== null) setSidebarWidth(proposed);
        }}
      />
    </div>
  );
}

// ── Tree rendering ──────────────────────────────────────────────────────────

function TreeNodeView({
  node,
  depth,
  expanded,
  toggleExpand,
  selectedChannels,
  loadedChannels,
  toggleChannel,
  rowHeight,
  smallFontSize,
}: {
  node: TreeNode;
  depth: number;
  expanded: Set<string>;
  toggleExpand: (key: string) => void;
  selectedChannels: Set<string>;
  loadedChannels: Set<string>;
  toggleChannel: (name: string) => void;
  rowHeight: number;
  smallFontSize: number;
}) {
  const children = getSortedChildren(node);

  return (
    <>
      {children.map((child) => {
        const key = child.fullPath || child.name;
        const hasChildren = child.children.size > 0;
        const isExpanded = expanded.has(key);

        if (!hasChildren && child.channel) {
          // Pure leaf — just a channel
          return (
            <ChannelLeaf
              key={key}
              name={child.name}
              channel={child.channel}
              selected={selectedChannels.has(child.channel.name)}
              loaded={loadedChannels.has(child.channel.name)}
              onToggle={() => toggleChannel(child.channel!.name)}
              depth={depth}
              rowHeight={rowHeight}
              smallFontSize={smallFontSize}
            />
          );
        }

        // Folder node (may also have a channel)
        return (
          <div key={key}>
            <FolderRow
              label={child.name}
              expanded={isExpanded}
              onToggle={() => toggleExpand(key)}
              depth={depth}
              count={countLeaves(child)}
              channel={child.channel ?? undefined}
              selected={child.channel ? selectedChannels.has(child.channel.name) : undefined}
              loaded={child.channel ? loadedChannels.has(child.channel.name) : undefined}
              onChannelToggle={child.channel ? () => toggleChannel(child.channel!.name) : undefined}
              rowHeight={rowHeight}
              smallFontSize={smallFontSize}
            />
            {isExpanded && (
              <TreeNodeView
                node={child}
                depth={depth + 1}
                expanded={expanded}
                toggleExpand={toggleExpand}
                selectedChannels={selectedChannels}
                loadedChannels={loadedChannels}
                toggleChannel={toggleChannel}
                rowHeight={rowHeight}
                smallFontSize={smallFontSize}
              />
            )}
          </div>
        );
      })}
    </>
  );
}

// ── Leaf & folder rows ──────────────────────────────────────────────────────

const ChannelLeaf = memo(function ChannelLeaf({
  name,
  channel,
  selected,
  loaded,
  onToggle,
  depth,
  rowHeight,
  smallFontSize,
}: {
  name: string;
  channel: EvtxChannelInfo;
  selected: boolean;
  loaded: boolean;
  onToggle: () => void;
  depth: number;
  rowHeight: number;
  smallFontSize: number;
}) {
  const selectable = channelCanHoldEvents(channel);
  return (
    <label
      style={{
        display: "flex",
        alignItems: "center",
        gap: "4px",
        paddingLeft: `${4 + depth * 16}px`,
        paddingRight: "4px",
        height: `${rowHeight}px`,
        cursor: "pointer",
        color: tokens.colorNeutralForeground1,
        whiteSpace: "nowrap",
      }}
      title={channel.name}
    >
      <span style={{ width: "14px", flexShrink: 0 }} />
      <input
        type="checkbox"
        checked={selected}
        onChange={onToggle}
        disabled={!selectable}
        style={{ cursor: "pointer", margin: 0, flexShrink: 0 }}
      />
      <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>{name}</span>
      {!selectable && (
        // Listed and marked rather than hidden: the channel exists, it is simply not recording, and
        // that is why Select all leaves it out. Nothing in it is missing from the view.
        <span
          style={{
            fontSize: `${smallFontSize}px`,
            color: tokens.colorNeutralForeground4,
            flexShrink: 0,
          }}
        >
          disabled
        </span>
      )}
      {loaded && channel.eventCount > 0 && (
        <span style={{ fontSize: `${smallFontSize}px`, color: tokens.colorNeutralForeground4, flexShrink: 0 }}>
          ({channel.eventCount})
        </span>
      )}
    </label>
  );
});

const FolderRow = memo(function FolderRow({
  label,
  expanded,
  onToggle,
  depth,
  count,
  channel,
  selected,
  loaded,
  onChannelToggle,
  rowHeight,
  smallFontSize,
}: {
  label: string;
  expanded: boolean;
  onToggle: () => void;
  depth: number;
  count?: number;
  channel?: EvtxChannelInfo;
  selected?: boolean;
  loaded?: boolean;
  onChannelToggle?: () => void;
  rowHeight: number;
  smallFontSize: number;
}) {
  // A folder row that carries a channel is a channel row, and the same rule governs its control.
  // A folder with no channel of its own has nothing to judge and keeps its disclosure only.
  const selectable = channel === undefined || channelCanHoldEvents(channel);
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        gap: "4px",
        paddingLeft: `${4 + depth * 16}px`,
        paddingRight: "4px",
        height: `${rowHeight}px`,
        whiteSpace: "nowrap",
      }}
    >
      <button
        type="button"
        onClick={onToggle}
        aria-label={`${expanded ? "Collapse" : "Expand"} ${label}`}
        aria-expanded={expanded}
        style={{
          width: "14px",
          flexShrink: 0,
          background: "none",
          border: "none",
          cursor: "pointer",
          padding: 0,
          fontSize: `${Math.max(8, smallFontSize - 2)}px`,
          color: tokens.colorNeutralForeground3,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        {expanded ? "\u25BC" : "\u25B6"}
      </button>
      {onChannelToggle != null && (
        <input
          type="checkbox"
          checked={selected ?? false}
          onChange={onChannelToggle}
          disabled={!selectable}
          aria-label={`Select ${channel?.name ?? label}`}
          style={{ cursor: "pointer", margin: 0, flexShrink: 0 }}
        />
      )}
      <span
        onClick={onToggle}
        style={{
          cursor: "pointer",
          fontWeight: 500,
          color: tokens.colorNeutralForeground1,
          overflow: "hidden",
          textOverflow: "ellipsis",
          flex: 1,
        }}
      >
        {label}
      </span>
      {channel !== undefined && !selectable && (
        <span style={{ fontSize: `${smallFontSize}px`, color: tokens.colorNeutralForeground4, flexShrink: 0 }}>
          disabled
        </span>
      )}
      {count != null && count > 0 && (
        <span style={{ fontSize: `${smallFontSize}px`, color: tokens.colorNeutralForeground4, flexShrink: 0 }}>
          {count}
        </span>
      )}
      {loaded && channel && channel.eventCount > 0 && (
        <span style={{ fontSize: `${smallFontSize}px`, color: tokens.colorNeutralForeground4, flexShrink: 0 }}>
          ({channel.eventCount})
        </span>
      )}
    </div>
  );
});
