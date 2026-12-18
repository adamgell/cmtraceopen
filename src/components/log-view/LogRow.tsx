import { tokens } from "@fluentui/react-components";
import type { LogEntry, ErrorCodeSpan, Severity } from "../../types/log";
import type { Marker, MarkerCategory } from "../../types/markers";
import type { LogSeverityPalette } from "../../lib/constants";
import type { CMTraceTheme } from "../../lib/themes";
import { parseHex, readableOn } from "../../lib/color-contrast";
import { ROW_MARKER_WIDTH, type ColumnDefinition } from "../../lib/column-config";
import { formatLogEntryTimestamp } from "../../lib/date-time-format";
import { LOG_UI_FONT_FAMILY } from "../../lib/log-accessibility";

interface LogRowProps {
  entry: LogEntry;
  rowDomId: string;
  isSelected: boolean;
  isMultiSelected?: boolean;
  isFindMatch: boolean;
  visibleColumns: ColumnDefinition[];
  gridTemplateColumns: string;
  listFontSize: number;
  rowLineHeight: number;
  logTextLineLimit: number;
  theme: CMTraceTheme;
  highlightText: string;
  highlightCaseSensitive: boolean;
  onClick: (id: number, event: React.MouseEvent) => void;
  onContextMenu: (entry: LogEntry, event: React.MouseEvent) => void;
  onErrorCodeClick?: (span: ErrorCodeSpan) => void;
  mergeFileColor?: string | null;
  isCorrelated?: boolean;
  correlationColor?: string | null;
  sectionBandColor?: string | null;
  marker?: Marker | null;
  /** Receives the entry's filePath so callers can scope markers to the
   * correct file in aggregate-folder mode. */
  onToggleMarker?: (filePath: string, lineId: number) => void;
  onSetMarkerCategory?: (filePath: string, lineId: number, category: string) => void;
  markerCategories?: MarkerCategory[];
}

// Resolve the same flat tint for paint and contrast, including overlapping selections.
function tintRow(background: string, tint: string, alpha: number): string {
  if (!/^#(?:[\da-f]{3}|[\da-f]{6})$/i.test(tint)) return background;
  const rgb = parseHex(tint);
  return "#" + parseHex(background).map((channel, i) =>
    Math.round(channel + (rgb[i] - channel) * alpha).toString(16).padStart(2, "0")
  ).join("");
}

const severityKey = {
  Error: "error",
  Warning: "warning",
  Success: "success",
  Info: "info",
} as const satisfies Record<Severity, keyof LogSeverityPalette>;

function highlightMessage(
  text: string,
  highlight: string,
  caseSensitive: boolean,
  palette: LogSeverityPalette
): React.ReactNode {
  if (!highlight) return text;
  const flags = caseSensitive ? "g" : "gi";
  const escaped = highlight.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const regex = new RegExp(`(${escaped})`, flags);
  const parts = text.split(regex);

  return parts.map((part, i) => {
    const isMatch = caseSensitive
      ? part === highlight
      : part.toLowerCase() === highlight.toLowerCase();

    if (isMatch) {
      return (
        <mark
          key={i}
          style={{
            backgroundColor: palette.highlightDefault,
            color: tokens.colorNeutralForeground1,
          }}
        >
          {part}
        </mark>
      );
    }

    return part;
  });
}

function renderMessageWithSpans(
  text: string,
  spans: ErrorCodeSpan[] | undefined,
  highlight: string,
  caseSensitive: boolean,
  palette: LogSeverityPalette,
  isSelected: boolean,
  onSpanClick?: (span: ErrorCodeSpan) => void
): React.ReactNode {
  if (!spans || spans.length === 0) {
    return highlightMessage(text, highlight, caseSensitive, palette);
  }

  const segments: React.ReactNode[] = [];
  let lastEnd = 0;

  for (let i = 0; i < spans.length; i++) {
    const span = spans[i];

    // Defensive: skip spans that overlap with previous
    if (span.start < lastEnd) continue;

    // Plain text before this span
    if (span.start > lastEnd) {
      const plainText = text.slice(lastEnd, span.start);
      segments.push(
        <span key={`plain-${i}`}>
          {highlightMessage(plainText, highlight, caseSensitive, palette)}
        </span>
      );
    }

    // The error code span itself
    const codeText = text.slice(span.start, span.end);
    segments.push(
      <span
        key={`code-${span.start}`}
        title={`${span.codeHex} — ${span.description} [${span.category}]`}
        onClick={
          onSpanClick
            ? (e) => {
                e.stopPropagation();
                onSpanClick(span);
              }
            : undefined
        }
        onKeyDown={
          onSpanClick
            ? (e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  e.stopPropagation();
                  onSpanClick(span);
                }
              }
            : undefined
        }
        role={onSpanClick ? "button" : undefined}
        tabIndex={onSpanClick ? 0 : undefined}
        style={{
          textDecoration: "underline dotted",
          textDecorationColor: isSelected
            ? "currentColor"
            : tokens.colorPaletteRedBorder2,
          textUnderlineOffset: "2px",
          cursor: onSpanClick ? "pointer" : "inherit",
          borderRadius: "2px",
        }}
      >
        {codeText}
      </span>
    );

    lastEnd = span.end;
  }

  // Remaining text after last span
  if (lastEnd < text.length) {
    segments.push(
      <span key="tail">
        {highlightMessage(
          text.slice(lastEnd),
          highlight,
          caseSensitive,
          palette
        )}
      </span>
    );
  }

  return <>{segments}</>;
}


const detailCellStyle: React.CSSProperties = {
  overflow: "hidden",
  textOverflow: "ellipsis",
  padding: "1px 4px",
  borderLeft: `1px solid ${tokens.colorNeutralStroke1}`,
};

import { memo, useState, useCallback } from "react";

export const LogRow = memo(function LogRow({
  entry,
  rowDomId,
  isSelected,
  isMultiSelected,
  isFindMatch,
  visibleColumns,
  gridTemplateColumns,
  listFontSize,
  rowLineHeight,
  logTextLineLimit,
  theme,
  highlightText,
  highlightCaseSensitive,
  onClick,
  onContextMenu,
  onErrorCodeClick,
  mergeFileColor,
  isCorrelated,
  correlationColor,
  sectionBandColor,
  marker,
  onToggleMarker,
  onSetMarkerCategory,
  markerCategories,
}: LogRowProps) {
  const { severityPalette, fluentTheme } = theme;
  const pair = severityPalette[severityKey[entry.severity]];
  const base = isSelected ? fluentTheme.colorBrandBackground : pair.background;
  const preferred = isSelected ? fluentTheme.colorNeutralForegroundOnBrand : pair.text;
  const showMultiSelectHighlight = isMultiSelected && !marker;
  let fill = showMultiSelectHighlight ? tintRow(base, "#3b82f6", 0.08) : base;
  if (!isSelected && isCorrelated && correlationColor) {
    fill = tintRow(fill, correlationColor, 0x30 / 255);
  }
  if (!isSelected && marker) fill = tintRow(fill, marker.color, 0x17 / 255);
  const color = isSelected || fill !== base ? readableOn(fill, preferred, 4.5) : preferred;
  const dotStyle = entry.severity === "Info"
    ? { backgroundColor: isSelected ? "currentColor" : tokens.colorNeutralForeground4 }
    : {
        // Keep the severity visible when the row uses a different surface.
        backgroundColor: pair.text,
        boxShadow: isSelected || color !== preferred
          ? `0 0 0 1px ${pair.background}, 0 0 0 2px currentColor`
          : undefined,
      };
  const isUnparsedImeRecord =
    entry.format === "Plain" &&
    entry.tags?.includes("cmtrace:unparsed-ime-record");

  // ── Marker gutter context menu ────────────────────────────────────
  const [gutterMenu, setGutterMenu] = useState<{ x: number; y: number } | null>(null);

  const handleGutterContextMenu = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      e.stopPropagation();
      setGutterMenu({ x: e.clientX, y: e.clientY });
    },
    []
  );

  const closeGutterMenu = useCallback(() => setGutterMenu(null), []);

  // Determine left-edge indicator: marker > mergeFileColor > sectionBandColor > default
  const leftBorderColor = marker
    ? marker.color
    : mergeFileColor
      ? mergeFileColor
      : sectionBandColor
        ? sectionBandColor
        : isSelected
          ? color
          : "transparent";

  const leftEdge = `inset ${marker ? 3 : 4}px 0 0 ${leftBorderColor}`;
  const rowShadow = isFindMatch && !isSelected
    ? `${leftEdge}, inset 0 0 0 1px currentColor`
    : leftEdge;

  return (
    <div
      id={rowDomId}
      role="option"
      aria-selected={isSelected}
      data-selected={isSelected}
      className="log-row"
      style={{
        backgroundColor: fill,
        color,
        display: "grid",
        gridTemplateColumns: `${ROW_MARKER_WIDTH}px ${gridTemplateColumns}`,
        cursor: "pointer",
        borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
        fontSize: `${listFontSize}px`,
        fontFamily: LOG_UI_FONT_FAMILY,
        lineHeight: `${rowLineHeight}px`,
        whiteSpace: "nowrap",
        transition: "filter 80ms linear",
        boxShadow: rowShadow,
        ...(entry.whatif ? { opacity: 0.6 } : {}),
        ...(isMultiSelected && (!marker || !isSelected)
          ? {
              outline: "1px solid rgba(59, 130, 246, 0.5)",
              outlineOffset: -1,
            }
          : {}),
      }}
      onClick={(e) => onClick(entry.id, e)}
      onContextMenu={(e) => onContextMenu(entry, e)}
    >
      {/* Marker gutter */}
      <div
        data-testid="log-row-marker-gutter"
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          width: 20,
          cursor: "pointer",
          flexShrink: 0,
        }}
        onClick={(e) => {
          e.stopPropagation();
          onToggleMarker?.(entry.filePath, entry.id);
        }}
        onContextMenu={handleGutterContextMenu}
      >
        <span
          style={{
            display: "inline-block",
            width: 8,
            height: 8,
            borderRadius: "50%",
            backgroundColor: marker ? marker.color : "transparent",
            border: marker ? "none" : `1px solid ${tokens.colorNeutralStroke2}`,
            flexShrink: 0,
          }}
        />
      </div>

      {/* Gutter context menu (positioned overlay) */}
      {gutterMenu && markerCategories && (
        <div
          style={{
            position: "fixed",
            top: gutterMenu.y,
            left: gutterMenu.x,
            zIndex: 9999,
            backgroundColor: tokens.colorNeutralBackground1,
            color: tokens.colorNeutralForeground1,
            border: `1px solid ${tokens.colorNeutralStroke1}`,
            borderRadius: 4,
            boxShadow: tokens.shadow8,
            padding: "4px 0",
            minWidth: 140,
          }}
          onMouseLeave={closeGutterMenu}
        >
          {markerCategories.map((cat) => (
            <div
              key={cat.id}
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                padding: "4px 12px",
                cursor: "pointer",
                fontSize: `${listFontSize}px`,
                lineHeight: `${rowLineHeight}px`,
              }}
              onMouseEnter={(e) => {
                (e.currentTarget as HTMLElement).style.backgroundColor =
                  tokens.colorNeutralBackground1Hover;
              }}
              onMouseLeave={(e) => {
                (e.currentTarget as HTMLElement).style.backgroundColor = "transparent";
              }}
              onClick={(e) => {
                e.stopPropagation();
                if (!marker) {
                  // First toggle it on, then set category
                  onToggleMarker?.(entry.filePath, entry.id);
                }
                onSetMarkerCategory?.(entry.filePath, entry.id, cat.id);
                closeGutterMenu();
              }}
            >
              <span
                style={{
                  display: "inline-block",
                  width: 8,
                  height: 8,
                  borderRadius: "50%",
                  backgroundColor: cat.color,
                  flexShrink: 0,
                }}
              />
              <span>{cat.label}</span>
            </div>
          ))}
          {marker && (
            <>
              <div
                style={{
                  borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
                  margin: "4px 0",
                }}
              />
              <div
                style={{
                  padding: "4px 12px",
                  cursor: "pointer",
                  fontSize: `${listFontSize}px`,
                  lineHeight: `${rowLineHeight}px`,
                  color: tokens.colorPaletteRedForeground1,
                }}
                onMouseEnter={(e) => {
                  (e.currentTarget as HTMLElement).style.backgroundColor =
                    tokens.colorNeutralBackground1Hover;
                }}
                onMouseLeave={(e) => {
                  (e.currentTarget as HTMLElement).style.backgroundColor = "transparent";
                }}
                onClick={(e) => {
                  e.stopPropagation();
                  onToggleMarker?.(entry.filePath, entry.id);
                  closeGutterMenu();
                }}
              >
                Remove Marker
              </div>
            </>
          )}
        </div>
      )}

      {visibleColumns.map((col) => {
        // Severity column: colored dot indicator + WhatIf badge
        if (col.id === "severity") {
          return (
            <div
              key="severity"
              aria-label={isUnparsedImeRecord ? "Unparsed" : entry.severity}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                gap: 2,
                overflow: "hidden",
                padding: "1px 2px",
              }}
            >
              <span
                style={{
                  display: "inline-block",
                  width: 8,
                  height: 8,
                  borderRadius: "50%",
                  ...dotStyle,
                  flexShrink: 0,
                }}
              />
              {entry.whatif && (
                <span
                  style={{
                    fontSize: 9,
                    fontWeight: 600,
                    lineHeight: "12px",
                    padding: "0 4px",
                    borderRadius: 4,
                    backgroundColor: severityPalette.whatifOverlay,
                    color: severityPalette.whatifText,
                    whiteSpace: "nowrap",
                    flexShrink: 0,
                  }}
                >
                  WhatIf
                </span>
              )}
            </div>
          );
        }

        // Message column: rich rendering with highlights and error code spans
        if (col.id === "message") {
          const message = (
            <>
              {isUnparsedImeRecord && (
                <span
                  title="Incomplete IME record. Raw text and source line are retained; metadata has not been inferred."
                  style={{ fontWeight: 600, marginRight: 8 }}
                >
                  [Unparsed record]
                </span>
              )}
              {renderMessageWithSpans(
                entry.message,
                entry.errorCodeSpans,
                highlightText,
                highlightCaseSensitive,
                severityPalette,
                isSelected,
                onErrorCodeClick
              )}
            </>
          );
          return (
            <div
              key="message"
              className="col-message"
              style={{
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                padding: "1px 4px",
                ...(entry.whatif ? { fontStyle: "italic" } : {}),
              }}
            >
              {logTextLineLimit > 1 ? (
                <div
                  onBlur={({ currentTarget, relatedTarget }) => {
                    if (!currentTarget.contains(relatedTarget)) currentTarget.scrollTop = 0;
                  }}
                  style={{
                    display: "-webkit-box",
                    WebkitBoxOrient: "vertical",
                    WebkitLineClamp: logTextLineLimit,
                    whiteSpace: "normal",
                    overflowWrap: "anywhere",
                    overflow: "hidden",
                  }}
                >
                  {message}
                </div>
              ) : message}
            </div>
          );
        }

        // DateTime column: use dedicated formatter
        if (col.id === "dateTime") {
          return (
            <div key="dateTime" style={detailCellStyle}>
              {formatLogEntryTimestamp(entry) ?? ""}
            </div>
          );
        }

        // All other columns: use the accessor
        const value = col.accessor(entry);
        return (
          <div key={col.id} style={detailCellStyle}>
            {value != null ? String(value) : ""}
          </div>
        );
      })}
    </div>
  );
});
