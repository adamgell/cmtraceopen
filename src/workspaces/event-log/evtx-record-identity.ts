import type { EvtxRecord } from "./types";

/** Mutable grid IDs and mapped columns do not identify the source event. */
function eventParts(record: EvtxRecord) {
  return [
    record.sourceLabel,
    record.channel,
    record.timestamp,
    record.timestampEpoch,
    record.provider,
    record.eventId,
    record.level,
    record.computer,
    record.message,
    record.eventData,
    record.rawXml,
    record.originKind ?? "event",
    record.task,
    record.opcode,
    record.processId,
    record.activityId,
    record.relatedActivityId,
    record.sessionId,
    record.deviceId,
    record.userId,
    record.processStartTime,
    record.threadId,
    record.userSid,
    record.keywords,
  ];
}

/** Compare a transport copy without retaining a second copy of its payload. */
export function sameEventContent(left: EvtxRecord, right: EvtxRecord): boolean {
  const other = eventParts(right);
  return eventParts(left).every((part, index) => {
    const value = other[index];
    if ((part ?? null) === (value ?? null)) return true;
    return (
      Array.isArray(part) &&
      Array.isArray(value) &&
      part.length === value.length &&
      part.every((field, i) => field.name === value[i].name && field.value === value[i].value)
    );
  });
}

export function eventContent(record: EvtxRecord): string {
  return JSON.stringify(
    eventParts(record).map((part) =>
      Array.isArray(part) ? part.map((field) => [field.name, field.value]) : part
    )
  );
}
