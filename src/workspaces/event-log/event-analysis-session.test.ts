import { beforeEach, describe, expect, it, vi } from "vitest";
import { mergeEntries } from "../../lib/merge-entries";

const mocks = vi.hoisted(() => ({
  append: vi.fn(),
  close: vi.fn(),
  create: vi.fn(),
  diagnose: vi.fn(),
  finalize: vi.fn(),
  query: vi.fn(),
}));

vi.mock("../../lib/commands", () => ({
  appendEventLogAnalysisChunk: mocks.append,
  closeEventLogAnalysisSession: mocks.close,
  createEventLogAnalysisSession: mocks.create,
  diagnoseEventLogAnalysisSession: mocks.diagnose,
  eventLogAnalysisRecordForTransport: (record: EvtxRecord) =>
    Number.isSafeInteger(record.eventRecordId)
      ? record
      : { ...record, eventRecordId: Number.MAX_SAFE_INTEGER + 1 },
  finalizeEventLogAnalysisSession: mocks.finalize,
  queryEventLogAnalysisTimeline: mocks.query,
}));

import {
  buildEventLogAnalysisSession,
  isAnalysisRecordProjected,
  EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT,
  EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
  EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT,
} from "./event-analysis-session";
import type { ErrorCodeSpan, LogEntry } from "../../types/log";
import type { EvtxRecord } from "./types";

const encoder = new TextEncoder();

const CREATED_STATUS = {
  sessionId: "analysis-session",
  revision: 0,
  totalItems: 0,
  eventItems: 0,
  logItems: 0,
  totalUnplaced: 0,
  totalEdges: 0,
  totalCoverageGaps: 0,
  finalized: false,
};

const FINAL_STATUS = {
  ...CREATED_STATUS,
  revision: 2,
  totalItems: 1,
  eventItems: 1,
  finalized: true,
};

function logEntry(overrides: Partial<LogEntry> = {}): LogEntry {
  return {
    id: 7,
    lineNumber: 19,
    message: "Ordinary anchored test log message",
    component: "Example component",
    timestamp: 1_755_523_200_000,
    timestampDisplay: "08-18-2026 12:00:00.000",
    severity: "Info",
    thread: 42,
    threadDisplay: "42 (0x002A)",
    sourceFile: "example.log",
    format: "Ccm",
    filePath: "C:\\Logs\\example.log",
    timezoneOffset: 0,
    ...overrides,
  };
}

describe("isAnalysisRecordProjected", () => {
  const log = logEntry();
  const archive: EvtxRecord = {
    id: log.id, eventRecordId: log.lineNumber, timestamp: "", timestampEpoch: null,
    provider: log.component ?? "", channel: log.filePath, eventId: 0, level: "Information",
    computer: "", message: log.message, eventData: [], rawXml: "", sourceLabel: log.filePath, originKind: "log",
  };

  it.each(["message", "rawXml"] as const)("skips unrelated fields when %s alone fills the chunk", (field) => {
    const readData = vi.fn(() => archive.eventData);
    const record = { ...archive, [field]: "x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT),
      get eventData() { return readData(); } };
    expect(isAnalysisRecordProjected(record)).toBe(true);
    expect(readData).not.toHaveBeenCalled();
  });

  it("counts UTF-8 and escaped quotes at the exact single-record chunk limit", () => {
    const record = { ...archive, message: `${archive.message} "🙂"` };
    const bytes = encoder.encode(JSON.stringify([{ record, originalSerializedBytes: null }])).byteLength;
    const message = record.message + "x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT - bytes);
    expect(isAnalysisRecordProjected({ ...record, message })).toBe(false);
    expect(isAnalysisRecordProjected({ ...record, message: message + "x" })).toBe(true);
  });
});

describe("buildEventLogAnalysisSession", () => {
  beforeEach(() => {
    mocks.append.mockReset().mockResolvedValue(CREATED_STATUS);
    mocks.close.mockReset().mockResolvedValue(undefined);
    mocks.create.mockReset().mockResolvedValue(CREATED_STATUS);
    mocks.finalize.mockReset().mockResolvedValue(FINAL_STATUS);
    mocks.query.mockReset().mockResolvedValue({
      ...FINAL_STATUS,
      offset: 0,
      nextOffset: null,
      serializedBytes: 1_024,
      items: [],
      unplacedPreview: [],
      edgesPreview: [],
      coverageGapsPreview: [],
      coverageGapSources: { sources: [], totalSources: 0 },
    });
    mocks.diagnose.mockReset().mockResolvedValue({
      findings: [],
      evidence: [],
      coverageGaps: [],
      correlations: [],
      events: [],
      overview: {
        outcome: "noFindings",
        headline: "No issues detected.",
        findingCount: 0,
        actionableFindingCount: 0,
        coverageGapCount: 0,
        evidenceCount: 0,
        correlationCount: 0,
        errorTokenEventCount: 0,
      },
    });
  });

  it("preserves source record IDs when sending merged rows to analysis", async () => {
    const later = logEntry();
    const earlier = logEntry({
      id: 31,
      lineNumber: 24,
      filePath: "C:\\Logs\\earlier.log",
      timestamp: 1_755_523_199_000,
    });
    const merged = mergeEntries({
      [later.filePath]: [later],
      [earlier.filePath]: [earlier],
    });
    expect(merged.map(({ id }) => id)).toEqual([0, 1]);

    await buildEventLogAnalysisSession({
      records: [],
      entries: merged,
      coverageGaps: [],
    });

    expect(mocks.append).toHaveBeenCalledTimes(1);
    const outbound = mocks.append.mock.calls[0][2] as Array<{ entry: LogEntry }>;
    const references = outbound.map(({ entry: { id, filePath, lineNumber } }) => ({
      id,
      filePath,
      lineNumber,
    }));
    expect(references).toEqual([
      { id: earlier.id, filePath: earlier.filePath, lineNumber: earlier.lineNumber },
      { id: later.id, filePath: later.filePath, lineNumber: later.lineNumber },
    ]);
    for (const { entry } of outbound) {
      expect(entry).not.toHaveProperty("sourceRecordId");
      expect(entry).not.toHaveProperty("mergeTimestamp");
    }
    expect(merged.map(({ id }) => id)).toEqual([0, 1]);
  });

  it("keeps a retired entry distinct from its live replacement in analysis", async () => {
    const live = logEntry({ sourceRecordId: 5 });
    const retiredPath = "C:\\Logs\\example.lo_";
    const retired = {
      ...live,
      id: 8,
      retiredSource: { path: retiredPath, identity: "test-archive" },
    };

    await buildEventLogAnalysisSession({ records: [], entries: [retired, live], coverageGaps: [] });

    const outbound = mocks.append.mock.calls[0][2] as Array<{ entry: LogEntry }>;
    expect(outbound.map(({ entry: { id, filePath, lineNumber } }) => ({ id, filePath, lineNumber })))
      .toEqual([
        { id: 5, filePath: retiredPath, lineNumber: live.lineNumber },
        { id: 5, filePath: live.filePath, lineNumber: live.lineNumber },
      ]);
    expect(outbound[0].entry).not.toHaveProperty("retiredSource");
    expect(retired.filePath).toBe(live.filePath);
  });

  it.each([
    "",
    '<UserData><p:parsererror xmlns:p="urn:example:provider"/></UserData>',
  ])("keeps a confirmed enrollment peer separate from projected fallback fields (%s)", async (userData) => {
    const guid = "12345678-1234-4321-8765-abcdefabcdef";
    const value = "a".repeat(100);
    const fields = [
      { name: "EnrollmentId", value: guid },
      { name: "Note", value },
    ];
    const rawXml = `<Event><EventData><Data Name="EnrollmentId">${guid}</Data>` +
      `<Data Name="Note">${value}</Data></EventData>${userData}<!--${"x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT)}--></Event>`;
    const record: EvtxRecord = {
      id: 1, eventRecordId: 101, timestamp: "2026-08-18T12:00:00Z",
      timestampEpoch: 1_755_523_200_000, provider: "Example Provider",
      channel: "Application", eventId: 42, level: "Information",
      computer: "TEST-PC", message: `EnrollmentId: ${guid}; Note: ${value.slice(0, 77)}...`,
      eventData: fields, rawXml, sourceLabel: "sample.evtx", originKind: "event",
    };
    await buildEventLogAnalysisSession({
      records: [record, { ...record, id: 2, eventRecordId: 102, computerMissing: true }],
      entries: [], coverageGaps: [],
    });
    const [first, missing] = mocks.append.mock.calls[0][1];
    expect(first.record.eventData).toEqual(fields);
    expect(first.record.rawXml).toBe("");
    expect(first.projectedEnrollmentId).toBe(guid);
    expect(missing.record.computerMissing).toBe(true);
    expect(missing.projectedEnrollmentId).toBeUndefined();
  });

  it("retains only a canonical EnrollmentId hint on a projected event", async () => {
    const guid = "12345678-1234-4321-8765-abcdefabcdef";
    const eventData = [
      { name: "Payload", value: "<!DOCTYPE html>" },
      { name: "EnrollmentId", value: `{${guid.toUpperCase()}}` },
      { name: "DeviceId", value: guid },
    ];
    const data = `<Data Name="EnrollmentID">${guid}</Data>`;
    const payload = `<Data Name="Payload"><![CDATA[<!DOCTYPE html>]]></Data>`;
    const rawXml = `<Event><EventData>${data}${payload}</EventData></Event>`;
    const excluded = [
      `<!DOCTYPE Event>${rawXml}`,
      `<Event><UserData><Wrapper><EnrollmentId>${guid}</EnrollmentId></Wrapper></UserData></Event>`,
      `<Event><EventData><Wrapper>${data}</Wrapper></EventData></Event>`,
      `<Event><EventData><Data Name="EnrollmentId"><Value>${guid}</Value></Data></EventData></Event>`,
      rawXml.replace(guid, "11111111-2222-3333-4444-555555555555"),
      `${rawXml}<Broken>`,
      "",
    ];
    const record: EvtxRecord = {
      id: 1, eventRecordId: 101, timestamp: "2026-08-18T12:00:00Z",
      timestampEpoch: 1_755_523_200_000, provider: "Example Provider",
      channel: "Application", eventId: 42, level: "Information",
      computer: "TEST-PC", message: "x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT),
      eventData, rawXml,
      sourceLabel: "sample.evtx", originKind: "event",
    };
    const records = [
      record,
      ...excluded.map((xml, index) => ({
        ...record, id: index + 3, eventRecordId: index + 103, rawXml: xml,
      })),
      { ...record, id: 2, eventRecordId: 102, eventData: [
        { name: "EnrollmentId", value: `${guid} extra` },
        { name: "OtherEnrollmentId", value: guid },
      ] },
    ];
    await buildEventLogAnalysisSession({ records, entries: [], coverageGaps: [] });

    const outbound = mocks.append.mock.calls[0][1];
    expect(outbound).toHaveLength(records.length);
    expect(outbound[0].originalSerializedBytes).toBeGreaterThan(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    expect(outbound[0].record.rawXml).toBe("");
    expect(outbound[0].record.eventData).toEqual([]);
    expect(outbound[0].projectedEnrollmentId).toBe(guid);
    for (const input of outbound.slice(1)) {
      expect(input.projectedEnrollmentId, 'unexpected evidence for ' + input.record.id).toBeUndefined();
      expect(input.record.eventData, `record ${input.record.id}`).toEqual([]);
    }
    expect(records.map((row) => row.rawXml)).toEqual([rawXml, ...excluded, rawXml]);
    expect(record.eventData[1].value).toBe(`{${guid.toUpperCase()}}`);
  });

  it.each(["", ".", " "])("projects one oversized ordinary event without mutating the source record, session suffix %j", async (suffix) => {
    const oversizedMessage = `Example event message ${"🙂".repeat(
      Math.ceil(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT / 4) + 1_024,
    )}`;
    const eventData = [{ name: "Payload", value: "ordinary event data" }];
    const mapped = [
      { property: "Mapped detail", text: "ordinary detail", complete: true },
    ];
    const record: EvtxRecord = {
      id: 1,
      eventRecordId: 101,
      timestamp: "2026-08-18T12:00:00Z",
      timestampEpoch: 1_755_523_200_000,
      provider: "Example Provider",
      channel: "Application",
      eventId: 42,
      level: "Information",
      computer: "TEST-PC",
      message: oversizedMessage,
      sessionId: "S".repeat(300) + suffix,
      eventData,
      insertionStrings: ["alpha", "", "gamma"],
      rawXml: "<Event><System><EventID>42</EventID></System></Event>",
      sourceLabel: "sample.evtx",
      originKind: "event",
      mapped,
    };
    const originalSerializedBytes = encoder.encode(
      JSON.stringify(record),
    ).byteLength;

    await expect(
      buildEventLogAnalysisSession({
        records: [record],
        entries: [],
        coverageGaps: [],
      }),
    ).resolves.toMatchObject({ status: FINAL_STATUS });

    expect(mocks.append).toHaveBeenCalledTimes(1);
    const outboundRecords = mocks.append.mock.calls[0][1] as Array<{
      record: EvtxRecord;
      originalSerializedBytes: number | null;
    }>;
    expect(
      encoder.encode(JSON.stringify(outboundRecords)).byteLength,
    ).toBeLessThanOrEqual(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    expect(outboundRecords).toHaveLength(1);
    expect(outboundRecords[0].originalSerializedBytes).toBe(
      originalSerializedBytes,
    );
    expect(originalSerializedBytes).toBeGreaterThan(
      EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT,
    );

    const projected = outboundRecords[0].record;
    expect(projected).not.toBe(record);
    expect(projected.sessionId).toBe(
      `${"S".repeat(225)}…[truncated:366cc5419687a304]`,
    );
    expect(record.sessionId).toBe("S".repeat(300) + suffix);
    expect(projected.provider).toBe(record.provider);
    expect(projected.channel).toBe(record.channel);
    expect(projected.eventId).toBe(record.eventId);
    expect(projected.timestampEpoch).toBe(record.timestampEpoch);
    expect(projected.level).toBe(record.level);
    expect(projected.eventRecordId).toBe(record.eventRecordId);
    expect(projected.rawXml).toBe("");
    expect(projected.eventData).toEqual([]);
    expect(projected).not.toHaveProperty("insertionStrings");
    expect(record.insertionStrings).toEqual(["alpha", "", "gamma"]);
    expect(Object.prototype.hasOwnProperty.call(projected, "mapped")).toBe(
      false,
    );
    expect(encoder.encode(projected.message).byteLength).toBeLessThanOrEqual(
      EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT,
    );
    expect(projected.message).toMatch(/…\[truncated:[0-9a-f]{16}\]$/);

    expect(record.message).toBe(oversizedMessage);
    expect(record.rawXml).toBe(
      "<Event><System><EventID>42</EventID></System></Event>",
    );
    expect(record.eventData).toBe(eventData);
    expect(record.mapped).toBe(mapped);
  });

  it("protects a clipped fallback when transport drops the full EventData value", async () => {
    const value = `${"x".repeat(68)} jane.doe@example.invalid ${"x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT / 2)}`;
    const eventData = [
      { name: "Status", value: "Failure" },
      { name: "Message", value },
      { name: "ErrorCode", value: "0x80070005" },
    ];
    const message = `Status: Failure; Message: ${value.slice(0, 77)}...; ErrorCode: 0x80070005`;
    const fields = eventData.map(field => `<Data Name='${field.name}'>${field.value}</Data>`).join("");
    const record: EvtxRecord = {
      id: 0,
      eventRecordId: 1234,
      eventRecordIdText: "1234",
      timestamp: "",
      timestampEpoch: null,
      provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
      channel: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
      eventId: 76,
      level: "Error",
      computer: "TESTHOST-01",
      message,
      eventData,
      rawXml: `<Event><EventData>${fields}</EventData></Event>`,
      sourceLabel: "Live",
      originKind: "event",
    };
    expect(message).toContain("jane.doe...; ErrorCode");
    expect(encoder.encode(message).byteLength).toBeLessThan(EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT);

    await buildEventLogAnalysisSession({ records: [record], entries: [], coverageGaps: [] });

    const [sent] = mocks.append.mock.calls[0][1] as Array<{
      record: EvtxRecord;
      originalSerializedBytes: number | null;
    }>;
    expect(sent.originalSerializedBytes).toBeGreaterThan(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    expect(sent.record).toMatchObject({
      eventRecordId: 1234, eventRecordIdText: "1234", timestampEpoch: null, rawXml: "",
    });
    expect(sent).toMatchObject({
      messageOmitted: true,
      record: { eventData: [], rawXml: "" },
    });
    expect(sent.record.message).toMatch(/^Message omitted by the analysis transport limit …\[truncated:[0-9a-f]{16}\]$/);
    expect(JSON.stringify(sent)).not.toContain("jane.doe");
    expect(record.message).toContain("ErrorCode: 0x80070005");
    expect(record.message).toBe(message);
    expect(record.eventData[1].value).toBe(value);
  });

  it("preserves contradictory completion evidence in an oversized fallback or withholds diagnosis", async () => {
    const signal = "Enrollment completed.";
    const sent = await projectOversizedFallback(
      [{ name: "Status", value: "Failure" }], "Status: Failure", `${signal} `,
    );
    const retained = sent.record.eventData.find(field => field.name === "Message");
    if (!sent.record.message.includes(signal) && !retained?.value.includes(signal)) {
      expect(sent.messageOmitted).toBe(true);
      expect(sent.record.eventData).toEqual([]);
      expect(sent.record.message).toMatch(/^Message omitted by the analysis transport limit …\[truncated:[0-9a-f]{16}\]$/);
    }
  });

  async function projectOversizedFallback(
    prefix: EvtxRecord["eventData"],
    summary: string,
    lead = `${"x".repeat(68)} jane.doe@example.invalid `,
  ) {
    const value = `${lead}${"x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT / 2)}`;
    const eventData = [...prefix.map(field => ({ ...field })), { name: "Message", value }];
    const message = `${summary}; Message: ${value.slice(0, 77)}...`;
    const fields = eventData.map(field => `<Data Name='${field.name}'>${field.value}</Data>`).join("");
    const record: EvtxRecord = {
      id: 0, eventRecordId: 1234, eventRecordIdText: "1234", timestamp: "", timestampEpoch: null,
      provider: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
      channel: "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
      eventId: 76, level: "Error", computer: "TESTHOST-01", message, eventData,
      rawXml: `<Event><EventData>${fields}</EventData></Event>`, sourceLabel: "Live", originKind: "event",
    };
    await buildEventLogAnalysisSession({ records: [record], entries: [], coverageGaps: [] });
    const [sent] = mocks.append.mock.calls[0][1] as import("../../lib/commands").EventLogAnalysisRecordInput[];
    expect(sent.originalSerializedBytes).toBeGreaterThan(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    expect(record.message).toBe(message);
    expect(record.eventData).toEqual([...prefix, { name: "Message", value }]);
    return sent;
  }

  it("protects oversized fallback identifiers after adjacent ellipses", async () => {
    const head = "x".repeat(58);
    const sent = await projectOversizedFallback([
      { name: "A", value: `${head}[redacted][redacted]tail` },
      { name: "ID", value: "..." },
    ], `A: ${head}...[redacted]; ID: ...`);
    expect(sent.record.message).not.toContain("jane.doe");
  });

  it("keeps oversized fallback status evidence together or explicitly omits it", async () => {
    const result = `Success ${"x".repeat(EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT)}`;
    const statuses = [{ name: "Status", value: "Failure" }, { name: "Result", value: result }];
    const sent = await projectOversizedFallback(statuses, `Status: Failure; Result: ${result.slice(0, 77)}...`);
    if (sent.record.eventData.length === 0) {
      expect(sent.messageOmitted).toBe(true);
      expect(sent.record.message).toMatch(/^Message omitted by the analysis transport limit …\[truncated:[0-9a-f]{16}\]$/);
    } else {
      expect(sent.record.eventData).toEqual(expect.arrayContaining(statuses));
    }
  });

  it("omits clipped event messages for both timed and untimed records", async () => {
    const account = "CaseyProbe@example.test";
    const prefix = `Service stopped. ${" ".repeat(8134)}`;
    const boundary = `${prefix}${account}\nThe service wrote another diagnostic line.`;
    const short = `Service stopped. ${account}`;
    const oversizedXml = `<Event>${"x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT)}</Event>`;
    const { boundUtf8WithDigest } = await import("../../lib/bounded-utf8");
    expect(boundUtf8WithDigest(boundary, EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT)).toBe(
      `${prefix}CaseyProbe…[truncated:027f87c77529574b]`,
    );

    const event = (eventRecordId: number, message: string, rawXml = ""): EvtxRecord => ({
      id: eventRecordId,
      eventRecordId,
      eventRecordIdText: String(eventRecordId),
      timestamp: "",
      timestampEpoch: null,
      provider: "Service Control Manager",
      channel: "System",
      eventId: 7036,
      level: "Information",
      computer: "TEST-PC",
      message,
      eventData: [],
      rawXml,
      sourceLabel: "sample.evtx",
      originKind: "event",
    });
    const ordinary = `Service stopped. ${"x".repeat(EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT)}`;
    const bounded = boundUtf8WithDigest(ordinary, EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT);
    const marker = bounded.slice(bounded.lastIndexOf("…[truncated:"));
    const invalidTimestamp = "not a timestamp";
    const validTimestamp = "2026-08-09T12:00:00.000Z";
    const epoch = Date.parse(validTimestamp);
    await buildEventLogAnalysisSession({
      records: [
        event(7, boundary),
        event(8, short, oversizedXml),
        event(9, boundary, oversizedXml),
        { ...event(10, ordinary, oversizedXml), timestamp: invalidTimestamp },
        { ...event(11, boundary, oversizedXml), timestamp: validTimestamp },
        { ...event(12, boundary, oversizedXml), timestamp: validTimestamp, timestampEpoch: epoch },
        { ...event(13, short, oversizedXml), timestamp: validTimestamp, timestampEpoch: epoch },
      ],
      entries: [],
      coverageGaps: [],
    });

    const sent = mocks.append.mock.calls.flatMap(([, records]) => records) as Array<{
      record: EvtxRecord;
      originalSerializedBytes: number | null;
    }>;
    expect(sent.map(({ record }) => [record.eventRecordId, record.eventRecordIdText])).toEqual([
      [7, "7"], [8, "8"], [9, "9"], [10, "10"], [11, "11"], [12, "12"], [13, "13"],
    ]);
    const [complete, xmlOnly, clipped, invalidText, validText, timed, timedXmlOnly] = sent;
    expect(complete.originalSerializedBytes).toBeNull();
    expect(complete.record.message).toBe(boundary);
    for (const projected of [xmlOnly, clipped, invalidText, validText, timed, timedXmlOnly]) {
      expect(projected.originalSerializedBytes).toBeGreaterThan(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
      expect(projected.record.rawXml).toBe("");
    }
    for (const whole of [xmlOnly, timedXmlOnly]) {
      expect(whole.record.message).toBe(short);
      expect(whole).not.toHaveProperty("messageOmitted");
    }
    const notice = "Message omitted by the analysis transport limit …[truncated:027f87c77529574b]";
    expect(clipped).toMatchObject({ messageOmitted: true, record: { message: notice } });
    expect(invalidText).toMatchObject({
      messageOmitted: true,
      record: {
        timestamp: invalidTimestamp,
        timestampEpoch: null,
        message: `Message omitted by the analysis transport limit ${marker}`,
      },
    });
    expect(validText).toMatchObject({
      messageOmitted: true,
      record: { timestamp: validTimestamp, timestampEpoch: null, message: notice },
    });
    expect(timed).toMatchObject({
      messageOmitted: true,
      record: { timestamp: validTimestamp, timestampEpoch: epoch, message: notice },
    });
  });

  it("counts a 64 MiB event exactly without stringifying or encoding the full source", async () => {
    const asciiLength = 64 * 1024 * 1024 + 1;
    const rawXmlTail = '"\\\n\ud800🙂';
    const rawXml = `${"x".repeat(asciiLength)}${rawXmlTail}`;
    const record: EvtxRecord = {
      id: 1,
      eventRecordId: 101,
      timestamp: "2026-08-18T12:00:00Z",
      timestampEpoch: 1_755_523_200_000,
      provider: "Unknown",
      providerMissing: true,
      channel: "Application",
      eventId: 0,
      eventIdMissing: true,
      eventDescriptorMissing: true,
      level: "Information",
      computer: "TEST-PC",
      message: "An ordinary event with an oversized raw XML envelope",
      eventData: [],
      rawXml,
      sourceLabel: "sample.evtx",
      originKind: "event",
    };
    const emptyRawXmlBytes = encoder.encode(
      JSON.stringify({ ...record, rawXml: "" }),
    ).byteLength;
    const tailJsonBytes = 2 + 2 + 2 + 6 + 4;
    const expectedOriginalBytes =
      emptyRawXmlBytes + asciiLength + tailJsonBytes;
    const stringify = vi.spyOn(JSON, "stringify");
    const encode = vi.spyOn(TextEncoder.prototype, "encode");

    try {
      await buildEventLogAnalysisSession({
        records: [record],
        entries: [],
        coverageGaps: [],
      });

      const outboundRecords = mocks.append.mock.calls[0][1] as Array<{
        record: EvtxRecord;
        originalSerializedBytes: number | null;
      }>;
      expect(outboundRecords[0].record).toMatchObject({ provider: "Unknown", providerMissing: true, eventId: 0, eventIdMissing: true, rawXml: "" });
      expect(outboundRecords[0].originalSerializedBytes).toBe(
        expectedOriginalBytes,
      );
      expect(stringify.mock.calls.some(([value]) => value === record)).toBe(
        false,
      );
      expect(encode.mock.calls.some(([value]) => value === rawXml)).toBe(false);
      expect(record.rawXml).toBe(rawXml);
      expect(record.rawXml.length).toBe(asciiLength + rawXmlTail.length);
    } finally {
      stringify.mockRestore();
      encode.mockRestore();
    }
  }, 30_000);

  it("omits clipped text-log messages for both timed and untimed entries", async () => {
    const prefix = `Service stopped. ${" ".repeat(8134)}`;
    const timedEntry = logEntry({
      message: `${prefix}CaseyProbe@example.test\nThe service wrote another diagnostic line.`,
      operationName: "x".repeat(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT),
    });
    const unplacedEntry = { ...timedEntry, id: 8, timestamp: null, timestampDisplay: null };
    const shortEntry = { ...timedEntry, id: 9, message: "Service stopped. CaseyProbe@example.test" };

    await buildEventLogAnalysisSession({
      records: [],
      entries: [unplacedEntry, timedEntry, shortEntry],
      coverageGaps: [],
    });

    const [unplaced, timed, short] = mocks.append.mock.calls.flatMap(([, , entries]) => entries) as Array<{
      entry: LogEntry;
      originalSerializedBytes: number | null;
    }>;
    for (const projected of [unplaced, timed, short]) {
      expect(projected.originalSerializedBytes).toBeGreaterThan(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    }
    const notice = "Message omitted by the analysis transport limit …[truncated:027f87c77529574b]";
    expect(unplaced).toMatchObject({
      messageOmitted: true,
      entry: { id: unplacedEntry.id, timestamp: null, message: notice },
    });
    expect(timed).toMatchObject({
      messageOmitted: true,
      entry: { id: timedEntry.id, timestamp: timedEntry.timestamp, message: notice },
    });
    expect(short.entry.message).toBe(shortEntry.message);
    expect(short).not.toHaveProperty("messageOmitted");
  });

  it("projects one oversized text-log entry without mutating the source", async () => {
    const message = `Anchored sample message ${"🙂".repeat(
      Math.ceil(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT / 4) + 1_024,
    )}`;
    const errorCodeSpans: ErrorCodeSpan[] = [
      {
        start: 0,
        end: 10,
        codeHex: "0x80070005",
        codeDecimal: "2147942405",
        description: "Access is denied",
        category: "Win32",
        outcome: "failure",
      },
    ];
    const tags = ["deployment", "anchored-test"];
    const entry = logEntry({
      message,
      component: "component-".repeat(100),
      filePath: `C:\\Logs\\${"nested-".repeat(100)}example.log`,
      errorCodeSpans,
      operationName: "Apply drivers",
      tags,
    });
    const emptyMessageBytes = encoder.encode(
      JSON.stringify({ ...entry, message: "" }),
    ).byteLength;
    const expectedOriginalBytes =
      emptyMessageBytes + encoder.encode(message).byteLength;
    const stringify = vi.spyOn(JSON, "stringify");
    const encode = vi.spyOn(TextEncoder.prototype, "encode");

    try {
      await expect(
        buildEventLogAnalysisSession({
          records: [],
          entries: [entry],
          coverageGaps: [],
        }),
      ).resolves.toMatchObject({ status: FINAL_STATUS });

      expect(mocks.append).toHaveBeenCalledTimes(1);
      const outboundEntries = mocks.append.mock.calls[0][2] as Array<{
        entry: LogEntry;
        originalSerializedBytes: number | null;
      }>;
      expect(
        encoder.encode(JSON.stringify(outboundEntries)).byteLength,
      ).toBeLessThanOrEqual(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
      expect(outboundEntries).toHaveLength(1);
      expect(outboundEntries[0].originalSerializedBytes).toBe(
        expectedOriginalBytes,
      );
      const projected = outboundEntries[0].entry;
      expect(projected).not.toBe(entry);
      expect(projected.id).toBe(entry.id);
      expect(projected.lineNumber).toBe(entry.lineNumber);
      expect(projected.timestamp).toBe(entry.timestamp);
      expect(projected.severity).toBe(entry.severity);
      expect(projected.sourceFile).toBe(entry.sourceFile);
      expect(encoder.encode(projected.message).byteLength).toBeLessThanOrEqual(
        EVENT_LOG_ANALYSIS_MESSAGE_BYTE_LIMIT,
      );
      expect(projected.message).toMatch(/…\[truncated:[0-9a-f]{16}\]$/);
      expect(
        encoder.encode(projected.component ?? "").byteLength,
      ).toBeLessThanOrEqual(EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT);
      expect(encoder.encode(projected.filePath).byteLength).toBeLessThanOrEqual(
        EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT,
      );
      expect(
        Object.prototype.hasOwnProperty.call(projected, "errorCodeSpans"),
      ).toBe(false);
      expect(
        Object.prototype.hasOwnProperty.call(projected, "operationName"),
      ).toBe(false);
      expect(Object.prototype.hasOwnProperty.call(projected, "tags")).toBe(
        false,
      );
      expect(stringify.mock.calls.some(([value]) => value === entry)).toBe(
        false,
      );
      expect(encode.mock.calls.some(([value]) => value === message)).toBe(
        false,
      );
      expect(entry.message).toBe(message);
      expect(entry.errorCodeSpans).toBe(errorCodeSpans);
      expect(entry.operationName).toBe("Apply drivers");
      expect(entry.tags).toBe(tags);
    } finally {
      stringify.mockRestore();
      encode.mockRestore();
    }
  }, 30_000);

  it("includes the exact record-wrapper overhead when splitting normal chunks", async () => {
    const baseRecord: EvtxRecord = {
      id: 1,
      eventRecordId: 101,
      timestamp: "2026-08-18T12:00:00Z",
      timestampEpoch: 1_755_523_200_000,
      provider: "Example Provider",
      channel: "Application",
      eventId: 42,
      level: "Information",
      computer: "TEST-PC",
      message: "",
      eventData: [],
      rawXml: "",
      sourceLabel: "sample.evtx",
      originKind: "event",
    };
    const emptyWrapperBytes = encoder.encode(
      JSON.stringify({ record: baseRecord, originalSerializedBytes: null }),
    ).byteLength;
    const targetWrapperBytes =
      Math.floor((EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT - 3) / 2) + 1;
    const message = "x".repeat(targetWrapperBytes - emptyWrapperBytes);
    const first = { ...baseRecord, message };
    const second = {
      ...baseRecord,
      id: 2,
      eventRecordId: 102,
      message,
    };
    const wrappers = [first, second].map((record) => ({
      record,
      originalSerializedBytes: null,
    }));

    expect(encoder.encode(JSON.stringify(wrappers[0])).byteLength).toBe(
      targetWrapperBytes,
    );
    expect(encoder.encode(JSON.stringify(wrappers)).byteLength).toBe(
      EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT + 1,
    );

    await buildEventLogAnalysisSession({
      records: [first, second],
      entries: [],
      coverageGaps: [],
    });

    expect(mocks.append).toHaveBeenCalledTimes(2);
    for (const [, outboundRecords] of mocks.append.mock.calls) {
      expect(
        encoder.encode(JSON.stringify(outboundRecords)).byteLength,
      ).toBeLessThanOrEqual(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    }
    expect(mocks.append.mock.calls[0][1]).toEqual([wrappers[0]]);
    expect(mocks.append.mock.calls[1][1]).toEqual([wrappers[1]]);
  });

  it("includes the exact entry-wrapper overhead when splitting normal chunks", async () => {
    const baseEntry = logEntry({ message: "" });
    const emptyWrapperBytes = encoder.encode(
      JSON.stringify({ entry: baseEntry, originalSerializedBytes: null }),
    ).byteLength;
    const targetWrapperBytes =
      Math.floor((EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT - 3) / 2) + 1;
    const message = "x".repeat(targetWrapperBytes - emptyWrapperBytes);
    const first = { ...baseEntry, message };
    const second = { ...baseEntry, id: 8, lineNumber: 20, message };
    const wrappers = [first, second].map((entry) => ({
      entry,
      originalSerializedBytes: null,
    }));

    expect(encoder.encode(JSON.stringify(wrappers[0])).byteLength).toBe(
      targetWrapperBytes,
    );
    expect(encoder.encode(JSON.stringify(wrappers)).byteLength).toBe(
      EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT + 1,
    );

    await buildEventLogAnalysisSession({
      records: [],
      entries: [first, second],
      coverageGaps: [],
    });

    expect(mocks.append).toHaveBeenCalledTimes(2);
    for (const [, outboundRecords, outboundEntries] of mocks.append.mock
      .calls) {
      expect(outboundRecords).toEqual([]);
      expect(
        encoder.encode(JSON.stringify(outboundEntries)).byteLength,
      ).toBeLessThanOrEqual(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
    }
    expect(mocks.append.mock.calls[0][2]).toEqual([wrappers[0]]);
    expect(mocks.append.mock.calls[1][2]).toEqual([wrappers[1]]);
  });

  it("accounts for unsafe EventRecordID transport normalization before chunking", async () => {
    const unsafeEventRecordId = 1e100;
    const baseRecord: EvtxRecord = {
      id: 1,
      eventRecordId: unsafeEventRecordId,
      eventRecordIdText: `1${"0".repeat(100)}`,
      timestamp: "2026-08-18T12:00:00Z",
      timestampEpoch: 1_755_523_200_000,
      provider: "Example Provider",
      channel: "Application",
      eventId: 42,
      level: "Information",
      computer: "TEST-PC",
      message: "",
      eventData: [],
      rawXml: "",
      sourceLabel: "sample.evtx",
      originKind: "event",
    };
    const transportBase = {
      ...baseRecord,
      eventRecordId: Number.MAX_SAFE_INTEGER + 1,
    };
    const emptyTransportWrapperBytes = encoder.encode(
      JSON.stringify({
        record: transportBase,
        originalSerializedBytes: null,
      }),
    ).byteLength;
    const targetWrapperBytes =
      Math.floor((EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT - 3) / 2) + 1;
    const message = "x".repeat(targetWrapperBytes - emptyTransportWrapperBytes);
    const first = { ...baseRecord, message };
    const second = { ...baseRecord, id: 2, message };

    await buildEventLogAnalysisSession({
      records: [first, second],
      entries: [],
      coverageGaps: [],
    });

    expect(mocks.append).toHaveBeenCalledTimes(2);
    for (const [, outboundRecords] of mocks.append.mock.calls) {
      expect(
        encoder.encode(JSON.stringify(outboundRecords)).byteLength,
      ).toBeLessThanOrEqual(EVENT_LOG_ANALYSIS_CHUNK_BYTE_LIMIT);
      expect(outboundRecords[0].record.eventRecordId).toBe(
        Number.MAX_SAFE_INTEGER + 1,
      );
    }
  });
});
