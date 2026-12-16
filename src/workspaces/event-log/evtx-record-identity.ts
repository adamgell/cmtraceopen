import type { EvtxRecord } from "./types";

/** Content retained by the store when two observations reuse a producer number. */
export function eventContent(record: EvtxRecord): string {
  return JSON.stringify([
    record.sourceLabel,
    record.channel,
    record.timestamp,
    record.timestampEpoch,
    record.provider,
    record.eventId,
    record.level,
    record.computer,
    record.message,
    record.eventData.map((field) => [field.name, field.value]),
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
  ]);
}
