import { firewallEntry, firewallPayload } from "../test-utils/firewall";
import { describe, expect, it } from "vitest";
import type {
  ErrorCodeOutcome,
  LogEntry,
  TailEntryAmendment,
  TailPayload,
} from "../types/log";
import { parseTailPayload } from "./tail-payload-validation";

function entry(overrides: Partial<LogEntry> = {}): LogEntry {
  return {
    id: 0,
    lineNumber: 1,
    message: "started",
    component: null,
    timestamp: null,
    timestampDisplay: null,
    severity: "Info",
    thread: null,
    threadDisplay: null,
    sourceFile: null,
    format: "Timestamped",
    filePath: "/logs/Log_1.log",
    timezoneOffset: null,
    ...overrides,
  };
}

function amendment(
  overrides: Partial<TailEntryAmendment> = {},
): TailEntryAmendment {
  return {
    entryId: 0,
    entryLineNumber: 1,
    continuationStartLine: 2,
    continuationEndLine: 2,
    messageUtf16Start: 7,
    messageSuffix: "\ncontinued",
    errorCodeSpans: [],
    ...overrides,
  };
}

function payload(overrides: Partial<TailPayload> = {}): TailPayload {
  return {
    ordinaryWatchEpoch: 1,
    entries: [],
    amendments: [],
    filePath: "/logs/Log_1.log",
    parseErrors: 0,
    observedThroughLine: null,
    reset: false,
    ...overrides,
  };
}

describe("parseTailPayload", () => {
  it.each([undefined, null, 0, -1, 1.5, "1", Number.MAX_SAFE_INTEGER + 1])(
    "rejects an ordinary watcher epoch of %s",
    (ordinaryWatchEpoch) => {
      expect(parseTailPayload({ ...payload(), ordinaryWatchEpoch })).toBeNull();
    },
  );

  it("rejects a retired target embedded directly in a live row", () => {
    expect(parseTailPayload(payload({
      entries: [entry({ retiredSource: { path: "/logs/explicit-archive.lo_", identity: "fixture" } })],
      observedThroughLine: 1,
    }))).toBeNull();
  });

  it("rejects a replacement that omits the new source identity", () => {
    const reset = payload({ reset: true, ordinaryTailSequence: 2 });
    expect(parseTailPayload(reset)).toEqual(reset);
    expect(parseTailPayload({
      ...reset,
      replacedIdentity: "0000000000000001:00000000000000000000000000000001",
    })).toBeNull();
  });

  it("rejects an ordinary row that belongs to a different file", () => {
    expect(parseTailPayload(payload({
      entries: [entry({ filePath: "/logs/another.log" })],
      observedThroughLine: 1,
    }))).toBeNull();
  });

  it("validates retired rows against their own source and line bound", () => {
    const value = payload({
      reset: true,
      ordinaryTailSequence: 2,
      replacedIdentity: "0000000000000001:00000000000000000000000000000001",
      sourceIdentity: "0000000000000001:00000000000000000000000000000002",
      entries: [entry()],
      observedThroughLine: 1,
    });
    const finalBatch = {
      entries: [entry({ lineNumber: 3 })],
      amendments: [amendment()],
      observedThroughLine: 3,
      parseErrors: 0,
      readIncomplete: false,
    };
    const receipt = (batch: unknown) => ({
      ...value, retiredSource: { path: "/logs/explicit-archive.lo_", finalBatch: batch },
    });
    expect(parseTailPayload(receipt(finalBatch))).toEqual(receipt(finalBatch));
    expect(parseTailPayload(receipt({ ...finalBatch, observedThroughLine: 2 }))).toBeNull();
    expect(parseTailPayload(receipt({
      ...finalBatch, entries: [entry({ filePath: "/logs/another.log" })],
    }))).toBeNull();
  });

  it("binds replay checkpoints to ordinary resets only", () => {
    const replay = payload({ reset: true, ordinaryTailSeed: "origin", replayFromStart: true });
    expect(parseTailPayload(replay)).toEqual(replay);
    expect(parseTailPayload({ ...replay, ordinaryTailSeed: "" })).toBeNull();
    expect(parseTailPayload({ ...replay, ordinaryTailSeed: undefined })).toBeNull();
    expect(parseTailPayload({ ...replay, reset: false })).toBeNull();
    expect(parseTailPayload({ ...replay, replayFromStart: "true" })).toBeNull();
    expect(parseTailPayload({ ...firewallPayload(), reset: true, ordinaryTailSeed: "origin" })).toBeNull();
  });

  it("rejects competing ordinary and firewall controls", () => {
    expect(parseTailPayload({ ...firewallPayload(), ordinaryWatchEpoch: 1 })).toBeNull();
  });

  it.each([-1, 0.5, Number.MAX_SAFE_INTEGER + 1])("rejects an invalid source record number %s", sourceRecordId => {
    expect(parseTailPayload(payload({
      entries: [entry({ sourceRecordId })],
      observedThroughLine: 1,
    }))).toBeNull();
  });

  it.each([
    {
      name: "entry start line",
      value: payload({
        entries: [entry({ lineNumber: 3 })],
        observedThroughLine: 2,
      }),
    },
    {
      name: "entry message physical span",
      value: payload({
        entries: [entry({ lineNumber: 2, message: "first\nsecond" })],
        observedThroughLine: 2,
      }),
    },
    {
      name: "amendment physical span",
      value: payload({
        amendments: [amendment({ continuationEndLine: 3, messageSuffix: "\na\nb" })],
        observedThroughLine: 2,
      }),
    },
    {
      name: "missing observation for an entry",
      value: payload({ entries: [entry()] }),
    },
    {
      name: "missing observation for an amendment",
      value: payload({ amendments: [amendment()] }),
    },
  ])("rejects observedThroughLine below the $name", ({ value }) => {
    expect(parseTailPayload(value)).toBeNull();
  });

  it.each([
    {
      name: "continuation at the entry start line",
      value: amendment({ continuationStartLine: 1, continuationEndLine: 1 }),
    },
    {
      name: "span before the appended suffix",
      value: amendment({
        errorCodeSpans: [
          {
            start: 6,
            end: 7,
            codeHex: "0x0",
            codeDecimal: "0",
            description: "success",
            category: "Win32",
            outcome: "failure",
          },
        ],
      }),
    },
    {
      name: "span after the appended suffix",
      value: amendment({
        errorCodeSpans: [
          {
            start: 8,
            end: 18,
            codeHex: "0x0",
            codeDecimal: "0",
            description: "success",
            category: "Win32",
            outcome: "failure",
          },
        ],
      }),
    },
  ])("rejects an amendment with $name", ({ value }) => {
    expect(
      parseTailPayload(
        payload({
          amendments: [value],
          observedThroughLine: value.continuationEndLine,
        }),
      ),
    ).toBeNull();
  });

  const validOptionalFields: Record<string, unknown> = {
    errorCodeSpans: [
      {
        start: 0,
        end: 7,
        codeHex: "0x00000000",
        codeDecimal: "0",
        description: "success",
        category: "Win32",
        outcome: "failure",
      },
    ],
    ipAddress: "192.0.2.1",
    hostName: "device",
    macAddress: "00-11-22-33-44-55",
    resultCode: "0x00000000",
    gleCode: "0x00000000",
    setupPhase: "SetupPhaseInstall",
    operationName: "Apply Drivers",
    httpMethod: "GET",
    uriStem: "/health",
    uriQuery: "full=true",
    statusCode: 200,
    subStatus: 0,
    timeTakenMs: 25,
    clientIp: "192.0.2.2",
    serverIp: "192.0.2.3",
    userAgent: "CMTraceOpen",
    serverPort: 443,
    username: "CONTOSO\\user",
    win32Status: 0,
    queryName: "example.test",
    queryType: "A",
    responseCode: "NOERROR",
    dnsDirection: "Rcv",
    dnsProtocol: "UDP",
    sourceIp: "192.0.2.4",
    dnsFlags: "8180",
    dnsEventId: 257,
    zoneName: "example.test",
    entryKind: "Log",
    whatif: false,
    sectionName: "Detection",
    sectionColor: "#5b9aff",
    iteration: "1",
    tags: ["test", "tail"],
  };

  it("accepts every serialized optional LogEntry field", () => {
    const value = payload({
      entries: [entry({ message: "success", ...validOptionalFields })],
      observedThroughLine: 1,
    });

    expect(parseTailPayload(value)).toEqual(value);
  });

  it("preserves nullable optional LogEntry fields", () => {
    const nullableFields = Object.fromEntries(
      [
        ...Object.keys(validOptionalFields).filter(
          (field) =>
            ![
              "errorCodeSpans",
              "entryKind",
              "whatif",
              "sectionName",
              "sectionColor",
              "iteration",
              "tags",
            ].includes(field),
        ),
      ].map((field) => [field, null]),
    );
    const value = payload({
      entries: [entry(nullableFields)],
      observedThroughLine: 1,
    });

    expect(parseTailPayload(value)).toEqual(value);
  });

  it("rejects a span whose outcome is missing or unknown", () => {
    // The outcome decides whether a span is counted as a finding, so a payload
    // that omits it or invents a value must not be accepted as a span.
    const span = {
      start: 0,
      end: 7,
      codeHex: "0x80070005",
      codeDecimal: "2147942405",
      description: "Access is denied",
      category: "Win32",
    };
    const withOutcome = (outcome: ErrorCodeOutcome) =>
      payload({
        entries: [entry({ errorCodeSpans: [{ ...span, outcome }] })],
        observedThroughLine: 1,
      });

    // Deliberately invalid values, cast only to reach the validator.
    for (const outcome of [
      undefined,
      null,
      "Success",
      "failure ",
      1,
    ] as unknown as ErrorCodeOutcome[]) {
      expect(parseTailPayload(withOutcome(outcome))).toBeNull();
    }

    expect(parseTailPayload(withOutcome("failure"))).not.toBeNull();
  });

  it("validates message spans in JavaScript UTF-16 offsets", () => {
    const value = payload({
      entries: [
        entry({
          message: "🙂",
          errorCodeSpans: [
            {
              start: 0,
              end: 2,
              codeHex: "0x0",
              codeDecimal: "0",
              description: "success",
              category: "Win32",
              outcome: "failure",
            },
          ],
        }),
      ],
      observedThroughLine: 1,
    });

    expect(parseTailPayload(value)).toEqual(value);
  });

  it("validates large tail batches without spreading them into function arguments", () => {
    const entries = Array.from({ length: 200_000 }, (_, index) =>
      entry({ id: index, lineNumber: index + 1 }),
    );
    const value = payload({
      entries,
      observedThroughLine: entries.length,
    });

    expect(parseTailPayload(value)).toEqual(value);
  });

  it.each(
    Object.keys(validOptionalFields).map((field) => [
      field,
      field === "tags" ? ["valid", 1] : {},
    ]),
  )("rejects an invalid optional LogEntry %s", (field, invalidValue) => {
    expect(
      parseTailPayload(
        payload({
          entries: [
            {
              ...entry(),
              [field]: invalidValue,
            },
          ],
          observedThroughLine: 1,
        }),
      ),
    ).toBeNull();
  });

  it.each([
    {
      name: "status code above u16",
      entry: entry({ statusCode: 65_536 }),
    },
    {
      name: "Win32 status above u32",
      entry: entry({ win32Status: 4_294_967_296 }),
    },
    {
      name: "error span beyond the message",
      entry: entry({
        message: "short",
        errorCodeSpans: [
          {
            start: 0,
            end: 6,
            codeHex: "0x0",
            codeDecimal: "0",
            description: "success",
            category: "Win32",
            outcome: "failure",
          },
        ],
      }),
    },
  ])("rejects a LogEntry $name", ({ entry: invalidEntry }) => {
    expect(
      parseTailPayload(
        payload({
          entries: [invalidEntry],
          observedThroughLine: 1,
        }),
      ),
    ).toBeNull();
  });
});

describe("Windows Firewall transport", () => {
  it("accepts full replacements and a zero-line empty generation reset", () => {
    const row = firewallEntry();
    const value = firewallPayload({ firewallReplacements: [{ expectedId: row.id, expectedLineNumber: row.lineNumber, entry: row }] });
    expect(parseTailPayload(value)).toEqual(value);
    const empty = firewallPayload({ reset: true, observedThroughLine: 0 });
    expect(parseTailPayload(empty)).toEqual(empty);
  });
  it.each([
    ["time basis", (v: any) => { v.entries[0].firewall.timeBasis = "viewerLocal"; }],
    ["field value", (v: any) => { v.entries[0].firewall.fields[0].value = 42; }],
    ["schema origin", (v: any) => { v.entries[0].firewall.schemaOrigin = "guessed"; }],
    ["record kind", (v: any) => { v.entries[0].firewall.recordKind = "blockedError"; }],
    ["partial replacement", (v: any) => { v.firewallReplacements = [{ expectedId: 0, expectedLineNumber: 4, entry: { message: "partial" } }]; }],
    ["replacement identity", (v: any) => { v.firewallReplacements = [{ expectedId: 9, expectedLineNumber: 4, entry: firewallEntry() }]; }],
    ["replacement line", (v: any) => { v.firewallReplacements = [{ expectedId: 0, expectedLineNumber: 3, entry: firewallEntry() }]; }],
    ["stale path", (v: any) => { v.entries[0].filePath = "/synthetic/other.log"; }],
    ["missing token", (v: any) => { delete v.firewallControl; }],
    ["epoch", (v: any) => { v.firewallControl.watchEpoch = -1; }],
    ["rounded counter", (v: any) => { v.firewallCoverage.lostEvents.count = 9999999999999999; }],
    ["overflow counter", (v: any) => { v.firewallCoverage.lostEvents.count = "18446744073709551616"; }],
    ["too many samples", (v: any) => { v.firewallCoverage.padding = { count: "9", lines: [1,2,3,4,5,6,7,8,9] }; }],
    ["unknown gap", (v: any) => { v.firewallDecoding = { kind: "gap", pendingBytes: 0, reason: "invented" }; }],
  ])("rejects invalid %s", (_name, mutate) => {
    const value = firewallPayload({ entries: [firewallEntry()] }); mutate(value);
    expect(parseTailPayload(value)).toBeNull();
  });
});

it("accepts explicit unparsed entries in tail payloads", () => {
  const value = payload({ entries: [entry({ tags: ["cmtrace:unparsed-ime-record"] })], observedThroughLine: 1 });
  expect(parseTailPayload(value)).toEqual(value);
});
