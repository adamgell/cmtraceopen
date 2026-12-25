import { useEffect, useMemo, useState } from "react";
import { Button, tokens } from "@fluentui/react-components";
import { invoke } from "@tauri-apps/api/core";
import {
  LOG_MONOSPACE_FONT_FAMILY,
  LOG_UI_FONT_FAMILY,
  clampLogDetailsFontSize,
  getLogDetailsLineHeight,
} from "../../lib/log-accessibility";
import { useMarkerStore } from "../../stores/marker-store";
import { useUiStore } from "../../stores/ui-store";
import type { ErrorCodeOutcome } from "../../types/log";
import {
  evtxMarkerKey,
  getEvtxMarker,
  isEvtxMarkerAddressable,
  loadEvtxMarkers,
  toggleEvtxBookmark,
  toggleEvtxTag,
} from "./evtx-marker-adapter";
import { isEventRecord } from "./evtx-filter";
import { useEvtxStore } from "./evtx-store";
import { EvtxMarkerControls } from "./EvtxTimelineRow";

/** One error code found in an event's text, as the parser crate reports it. */
interface ErrorCodeMention {
  start: number;
  end: number;
  codeHex: string;
  codeDecimal: string;
  /** Empty when `known` is false. */
  description: string;
  /** Empty when `known` is false. */
  category: string;
  outcome: ErrorCodeOutcome | null;
  known: boolean;
}

export function EvtxDetailPane() {
  const markersByFile = useMarkerStore((s) => s.markersByFile);
  const records = useEvtxStore((s) => s.records);
  const selectedRecordId = useEvtxStore((s) => s.selectedRecordId);
  const [showRawXml, setShowRawXml] = useState(false);
  const [resolvedCodes, setResolvedCodes] = useState<{
    text: string;
    mentions: ErrorCodeMention[];
  } | null>(null);

  const logDetailsFontSize = useUiStore((s) => s.logDetailsFontSize);
  const fontSize = clampLogDetailsFontSize(logDetailsFontSize);
  const detailLineHeight = getLogDetailsLineHeight(logDetailsFontSize);
  const monoFontSize = Math.max(10, fontSize - 1);
  const labelFontSize = Math.max(10, fontSize - 2);

  const record = useMemo(() => {
    if (selectedRecordId == null) return null;
    return records.find((r) => r.id === selectedRecordId) ?? null;
  }, [records, selectedRecordId]);
  /**
   * The text an operator is reading here: the message and the event data, which
   * is where MDM, AppX and Windows Update codes tend to sit. `rawXml` repeats
   * both, so it is left out rather than scanned twice.
   */
  const codeSourceText = useMemo(() => {
    if (!record) return "";
    return [record.message, ...record.eventData.map((field) => field.value)]
      .filter((value) => value.length > 0)
      .join("\n");
  }, [record]);
  const errorCodes = resolvedCodes?.text === codeSourceText ? resolvedCodes.mentions : [];

  // Detection lives in the parser crate, so this asks rather than decides what a
  // code looks like. A code the database does not hold comes back marked unknown.
  useEffect(() => {
    if (codeSourceText.length === 0) {
      setResolvedCodes(null);
      return;
    }
    let cancelled = false;
    invoke<ErrorCodeMention[]>("resolve_error_codes_in_text", {
      text: codeSourceText,
    })
      .then((mentions) => {
        if (cancelled) return;
        // One line per distinct code: an event that repeats a code in its event
        // data should not repeat it in the list.
        const seen = new Set<string>();
        setResolvedCodes({
          text: codeSourceText,
          mentions: (Array.isArray(mentions) ? mentions : []).filter((mention) => {
            if (seen.has(mention.codeHex)) return false;
            seen.add(mention.codeHex);
            return true;
          }),
        });
      })
      .catch(() => {
        if (!cancelled) setResolvedCodes(null);
      });
    return () => {
      cancelled = true;
    };
  }, [codeSourceText]);

  const marker = useMemo(
    () => (record ? getEvtxMarker(record, markersByFile) : null),
    [record, markersByFile]
  );

  useEffect(() => {
    if (record) loadEvtxMarkers([record.sourceLabel]);
  }, [record?.sourceLabel]);

  if (!record) {
    return (
      <div
        role="region"
        aria-label="Event log details"
        style={{
          padding: "16px",
          color: tokens.colorNeutralForeground4,
          fontSize: `${fontSize}px`,
          fontFamily: LOG_UI_FONT_FAMILY,
          textAlign: "center",
        }}
      >
        Select a record to view details.
      </div>
    );
  }

  const markerAddressable = isEvtxMarkerAddressable(record);

  return (
    <div
      role="region"
      aria-label="Event log details"
      style={{
        display: "flex",
        flexDirection: "column",
        height: "100%",
        overflow: "auto",
        padding: "12px",
        fontFamily: LOG_UI_FONT_FAMILY,
        fontSize: `${fontSize}px`,
        lineHeight: `${detailLineHeight}px`,
        gap: "12px",
      }}
    >
      {/* Header */}
      <div
        data-evtx-marker-key={evtxMarkerKey(record)}
        style={{
          display: "flex",
          alignItems: "center",
          gap: "12px",
          flexWrap: "wrap",
        }}
      >
        <span
          style={{
            fontWeight: 600,
            color: tokens.colorNeutralForeground1,
          }}
        >
          {isEventRecord(record)
            ? `Event ${record.eventId}`
            : `Line ${record.eventRecordIdText ?? record.eventRecordId}`}
        </span>
        <span
          style={{
            fontSize: `${monoFontSize}px`,
            color: tokens.colorNeutralForeground3,
            fontFamily: LOG_MONOSPACE_FONT_FAMILY,
          }}
        >
          {record.timestamp}
        </span>
        <span
          style={{
            fontSize: `${monoFontSize}px`,
            color: tokens.colorNeutralForeground4,
          }}
        >
          {record.level}
        </span>
        <EvtxMarkerControls
          record={record}
          marker={marker}
          markerAddressable={markerAddressable}
          fontSize={fontSize}
          variant="detail"
          onTag={toggleEvtxTag}
          onBookmark={toggleEvtxBookmark}
        />
      </div>

      {/* Message */}
      {record.message && (
        <div
          style={{
            fontSize: `${monoFontSize}px`,
            fontFamily: LOG_MONOSPACE_FONT_FAMILY,
            whiteSpace: "pre-wrap",
            wordBreak: "break-word",
            backgroundColor: tokens.colorNeutralBackground1,
            border: `1px solid ${tokens.colorNeutralStroke1}`,
            padding: "8px",
            borderRadius: "4px",
            color: tokens.colorNeutralForeground1,
            minHeight: "60px",
            maxHeight: "200px",
            overflow: "auto",
            flexShrink: 0,
          }}
        >
          {record.message}
        </div>
      )}

      {errorCodes.length > 0 && (
        <div
          style={{
            border: `1px solid ${tokens.colorNeutralStroke1}`,
            borderRadius: "4px",
            padding: "8px",
            flexShrink: 0,
          }}
        >
          <div
            style={{
              fontSize: `${labelFontSize}px`,
              color: tokens.colorNeutralForeground3,
              marginBottom: "4px",
            }}
          >
            Error codes in this event
          </div>
          <ul
            style={{
              margin: 0,
              paddingLeft: "18px",
              fontSize: `${monoFontSize}px`,
              lineHeight: `${detailLineHeight}px`,
            }}
          >
            {errorCodes.map((mention) => (
              <li key={mention.codeHex}>
                <span style={{ fontFamily: LOG_MONOSPACE_FONT_FAMILY }}>
                  {mention.codeHex}
                </span>
                {": "}
                {mention.known ? (
                  <span>
                    {mention.description}
                    {mention.category ? ` (${mention.category})` : ""}
                  </span>
                ) : (
                  // Not silence: the code is real, the database just cannot
                  // explain it, and the operator needs to see that difference.
                  <span style={{ color: tokens.colorNeutralForeground3 }}>
                    Not in the error database
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      {(record.activityId ||
        record.relatedActivityId ||
        record.sessionId ||
        record.deviceId ||
        record.userId ||
        record.processStartTime) && (
        <div
          style={{
            border: `1px solid ${tokens.colorNeutralStroke2}`,
            padding: "8px",
            borderRadius: "4px",
            backgroundColor: tokens.colorNeutralBackground2,
          }}
        >
          <div
            style={{
              fontSize: `${labelFontSize}px`,
              fontWeight: 600,
              color: tokens.colorNeutralForeground3,
              textTransform: "uppercase",
              marginBottom: "4px",
            }}
          >
            Correlation identity
          </div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "max-content 1fr",
              gap: "2px 12px",
              fontFamily: LOG_MONOSPACE_FONT_FAMILY,
              fontSize: `${monoFontSize}px`,
            }}
          >
            {[
              ["Activity ID", record.activityId],
              ["Related activity ID", record.relatedActivityId],
              ["Session ID", record.sessionId],
              ["Device ID", record.deviceId],
              ["User ID", record.userId],
              ["Process start", record.processStartTime],
            ]
              .filter(([, value]) => value)
              .map(([label, value]) => (
                <div key={label} style={{ display: "contents" }}>
                  <span style={{ color: tokens.colorNeutralForeground3 }}>{label}</span>
                  <span style={{ color: tokens.colorNeutralForeground1, wordBreak: "break-all" }}>
                    {value}
                  </span>
                </div>
              ))}
          </div>
        </div>
      )}

      {/* Event Data key-value table */}
      {record.eventData.length > 0 && (
        <div>
          <div
            style={{
              fontSize: `${labelFontSize}px`,
              fontWeight: 600,
              color: tokens.colorNeutralForeground3,
              textTransform: "uppercase",
              marginBottom: "4px",
            }}
          >
            Event Data
          </div>
          <table
            style={{
              width: "100%",
              borderCollapse: "collapse",
              fontSize: `${monoFontSize}px`,
              fontFamily: LOG_MONOSPACE_FONT_FAMILY,
            }}
          >
            <tbody>
              {record.eventData.map((field, i) => (
                <tr
                  key={`${field.name}-${i}`}
                  style={{
                    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
                  }}
                >
                  <td
                    style={{
                      padding: "4px 8px 4px 0",
                      fontWeight: 600,
                      color: tokens.colorNeutralForeground3,
                      verticalAlign: "top",
                      whiteSpace: "nowrap",
                      width: "1%",
                    }}
                  >
                    {field.name}
                  </td>
                  <td
                    style={{
                      padding: "4px 0",
                      color: tokens.colorNeutralForeground1,
                      wordBreak: "break-all",
                    }}
                  >
                    {field.value}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Metadata */}
      <div
        style={{
          display: "flex",
          gap: "16px",
          flexWrap: "wrap",
          fontSize: `${monoFontSize}px`,
          color: tokens.colorNeutralForeground3,
        }}
      >
        <span>
          <strong>Provider:</strong> {record.provider}
        </span>
        <span>
          <strong>Channel:</strong> {record.channel}
        </span>
        <span>
          <strong>Computer:</strong> {record.computer}
        </span>
        <span>
          <strong>Record ID:</strong> {record.eventRecordIdText ?? record.eventRecordId}
        </span>
        <span>
          <strong>Source:</strong> {record.sourceLabel}
        </span>
        {/* System-block fields. Rendered only when the provider actually wrote them, so an absent
            value reads as absent rather than as a zero the provider never claimed. */}
        {record.task != null && (
          <span>
            <strong>Task:</strong> {record.task}
          </span>
        )}
        {record.opcode != null && (
          <span>
            <strong>Opcode:</strong> {record.opcode}
          </span>
        )}
        {record.processId != null && (
          <span>
            <strong>PID:</strong> {record.processId}
          </span>
        )}
        {record.threadId != null && (
          <span>
            <strong>TID:</strong> {record.threadId}
          </span>
        )}
        {record.keywords && (
          <span>
            <strong>Keywords:</strong> {record.keywords}
          </span>
        )}
        {record.userSid && (
          <span title="Raw security identifier; not resolved to an account name">
            <strong>User SID:</strong> {record.userSid}
          </span>
        )}
      </div>

      {/* Map-derived columns. Only present where a map covers this event type, so the section is
          hidden entirely rather than showing an empty heading. */}
      {record.mapped && record.mapped.length > 0 && (
        <div style={{ marginTop: "10px" }}>
          <div
            style={{
              fontSize: `${monoFontSize}px`,
              fontWeight: 600,
              marginBottom: "4px",
              color: tokens.colorNeutralForeground2,
            }}
          >
            Mapped fields
          </div>
          {record.mapped.map((column) => (
            <div
              key={column.property}
              style={{
                display: "flex",
                gap: "8px",
                fontSize: `${monoFontSize}px`,
                fontFamily: LOG_MONOSPACE_FONT_FAMILY,
              }}
            >
              <span
                style={{
                  minWidth: "110px",
                  color: tokens.colorNeutralForeground3,
                }}
              >
                {column.property}
              </span>
              <span
                title={
                  column.complete
                    ? undefined
                    : "The map references a field this event did not carry; the unresolved placeholder is shown as-is"
                }
                style={{
                  color: column.complete
                    ? tokens.colorNeutralForeground1
                    : tokens.colorPaletteMarigoldForeground1,
                }}
              >
                {column.text}
              </span>
            </div>
          ))}
        </div>
      )}

      {/* Raw XML */}
      <div>
        <Button
          size="small"
          appearance="subtle"
          onClick={() => setShowRawXml(!showRawXml)}
          style={{ fontSize: `${fontSize}px` }}
        >
          {showRawXml ? "Hide Raw XML" : "Show Raw XML"}
        </Button>
        {showRawXml && (
          <pre
            style={{
              marginTop: "6px",
              fontSize: `${Math.max(10, monoFontSize - 1)}px`,
              fontFamily: LOG_MONOSPACE_FONT_FAMILY,
              whiteSpace: "pre-wrap",
              wordBreak: "break-all",
              backgroundColor: tokens.colorNeutralBackground3,
              border: `1px solid ${tokens.colorNeutralStroke2}`,
              padding: "8px",
              borderRadius: "4px",
              maxHeight: "300px",
              overflow: "auto",
              color: tokens.colorNeutralForeground1,
            }}
          >
            {record.rawXml}
          </pre>
        )}
      </div>
    </div>
  );
}
