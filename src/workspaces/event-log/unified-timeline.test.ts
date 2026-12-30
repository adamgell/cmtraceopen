import { describe, expect, it } from "vitest";
import {
  assertUnifiedTimelineShape,
  isEventOrigin,
  originContext,
  originDetail,
  originLabel,
  timelineCounts,
  unplacedSummary,
  type TimelineOrigin,
  type UnifiedTimeline,
} from "./unified-timeline";

const logOrigin: TimelineOrigin = {
  kind: "log",
  file: "C:\\ProgramData\\Microsoft\\IntuneManagementExtension\\Logs\\IntuneManagementExtension.log",
  component: "IME",
  line: 42,
  source:
    "C:\\ProgramData\\Microsoft\\IntuneManagementExtension\\Logs\\IntuneManagementExtension.log",
  machine: "HOST-A",
  bundle: null,
  recordId: 42,
};

const eventOrigin: TimelineOrigin = {
  stableId:
    "source4:Live|machine6:HOST-A|channel72:Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin|record1234",
  kind: "event",
  source: "Live",
  machine: "HOST-A",
  bundle: null,
  channel:
    "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin",
  provider:
    "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider",
  processId: 4321,
  activityId: "{activity}",
  eventId: 76,
  recordId: 1234,
};

function timeline(partial: Partial<UnifiedTimeline> = {}): UnifiedTimeline {
  return {
    items: [],
    unplaced: [],
    edges: [],
    coverageGaps: [],
    ...partial,
  };
}

describe("assertUnifiedTimelineShape", () => {
  const item = {
    timestampMs: 2,
    severity: "error",
    message: "b",
    origin: eventOrigin,
  };

  it.each([[0, 7], [7, 0]])(
    "preserves placed input ordinal %i and unplaced input ordinal %i",
    (placedOrdinal, unplacedOrdinal) => {
      const items = [{ ...item, origin: { ...eventOrigin, inputOrdinal: placedOrdinal } }];
      const unplaced = [{
        origin: { ...eventOrigin, inputOrdinal: unplacedOrdinal },
        reason: "missingTimestamp",
        message: item.message,
      }];
      const wire = { ...timeline(), items, unplaced };
      expect(assertUnifiedTimelineShape(wire)).toStrictEqual(wire);
    },
  );

  it.each([null, false, "0", -1, 0.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity])(
    "rejects invalid input ordinal %s at the affected event origin",
    (inputOrdinal) => {
      const origin = { ...eventOrigin, inputOrdinal };
      const items = [item, { ...item, origin }];
      const unplaced = [{ origin, reason: "missingTimestamp", message: item.message }];
      expect(() => assertUnifiedTimelineShape({ ...timeline(), items })).toThrow(
        "Invalid unified timeline: items[1].origin.inputOrdinal",
      );
      expect(() => assertUnifiedTimelineShape({ ...timeline(), unplaced })).toThrow(
        "Invalid unified timeline: unplaced[0].origin.inputOrdinal",
      );
    },
  );

  it("preserves a missing Event ID through timeline decoding and labels", () => {
    const zero = { ...eventOrigin, eventId: 0 };
    const items = [
      { ...item, origin: zero },
      { ...item, origin: { ...zero, eventIdMissing: true } },
    ];
    const [known, missing] = assertUnifiedTimelineShape({ ...timeline(), items }).items;
    expect(originLabel(known.origin)).toBe("Admin (0)");
    expect(originDetail(known.origin)).toContain("event 0");
    expect(originLabel(missing.origin)).toBe("Admin (no event ID)");
    expect(originDetail(missing.origin)).toContain("(no event ID)");
  });

  it("preserves record, entry and omitted logInput on otherwise identical timed logs", () => {
    const timed = { ...item, timestampMs: 0, origin: logOrigin };
    const items = [
      { ...timed, logInput: { kind: "record", ordinal: 0 } },
      { ...timed, logInput: { kind: "entry", ordinal: 7 } },
      timed,
    ];
    expect(assertUnifiedTimelineShape({ ...timeline(), items }).items).toStrictEqual(items);
  });

  const untimed = { origin: logOrigin, reason: "missingTimestamp", message: "a" };

  it("preserves record, entry and omitted logInput on otherwise identical unplaced logs", () => {
    const unplaced = [
      { ...untimed, logInput: { kind: "record", ordinal: 0 } },
      { ...untimed, logInput: { kind: "entry", ordinal: 7 } },
      untimed,
    ];
    expect(assertUnifiedTimelineShape({ ...timeline(), unplaced }).unplaced).toStrictEqual(unplaced);
  });

  it.each([
    [logOrigin, null],
    [logOrigin, "record"],
    [logOrigin, { ordinal: 0 }],
    [logOrigin, { kind: "other", ordinal: 0 }],
    [logOrigin, { kind: "record" }],
    [logOrigin, { kind: "entry", ordinal: null }],
    [logOrigin, { kind: "record", ordinal: false }],
    [logOrigin, { kind: "entry", ordinal: "0" }],
    [logOrigin, { kind: "record", ordinal: -1 }],
    [logOrigin, { kind: "entry", ordinal: 0.5 }],
    [logOrigin, { kind: "record", ordinal: Number.MAX_SAFE_INTEGER + 1 }],
    [logOrigin, { kind: "entry", ordinal: NaN }],
    [logOrigin, { kind: "record", ordinal: Infinity }],
    [eventOrigin, { kind: "record", ordinal: 0 }],
    [eventOrigin, { kind: "entry", ordinal: 0 }],
  ])("rejects invalid logInput case %# on timed and unplaced items", (origin, logInput) => {
    const items = [item, { ...item, origin, logInput }];
    expect(() => assertUnifiedTimelineShape({ ...timeline(), items })).toThrow(
      "Invalid unified timeline: items[1].logInput",
    );
    const unplaced = [untimed, { ...untimed, origin, logInput }];
    expect(() => assertUnifiedTimelineShape({ ...timeline(), unplaced })).toThrow(
      "Invalid unified timeline: unplaced[1].logInput",
    );
  });

  it("preserves true, false and omitted unplaced messageProjected values", () => {
    const unplaced = [
      { ...untimed, messageProjected: true },
      { ...untimed, messageProjected: false },
      untimed,
    ];
    expect(assertUnifiedTimelineShape({ ...timeline(), unplaced }).unplaced).toStrictEqual(unplaced);
  });

  it.each([null, "true", 1])(
    "rejects unplaced messageProjected %j at the affected item path",
    (messageProjected) => {
      const unplaced = [untimed, { ...untimed, messageProjected }];
      expect(() => assertUnifiedTimelineShape({ ...timeline(), unplaced })).toThrow(
        "Invalid unified timeline: unplaced[1].messageProjected",
      );
    },
  );

  it("distinguishes a missing provider from a literal Unknown provider", () => {
    const origin = { ...eventOrigin, provider: "Unknown" };
    const items = [
      { ...item, origin: { ...origin, providerMissing: true } },
      { ...item, origin: { ...origin, providerMissing: false } },
      { ...item, origin },
    ];
    expect(assertUnifiedTimelineShape({ ...timeline(), items }).items).toStrictEqual([
      items[0],
      items[2],
      items[2],
    ]);
  });

  it.each([null, "true", 1])(
    "rejects providerMissing %j at the affected origin path",
    (providerMissing) => {
      const origin = { ...eventOrigin, provider: "Unknown", providerMissing };
      const items = [item, { ...item, origin }];
      expect(() => assertUnifiedTimelineShape({ ...timeline(), items })).toThrow(
        "Invalid unified timeline: items[1].origin.providerMissing",
      );
    },
  );

  it("preserves true, false and omitted messageProjected values", () => {
    const items = [
      { ...item, messageProjected: true },
      { ...item, messageProjected: false },
      item,
    ];
    expect(assertUnifiedTimelineShape({ ...timeline(), items }).items).toStrictEqual(items);
  });

  it.each([null, "true", 1])(
    "rejects messageProjected %j at the affected item path",
    (messageProjected) => {
      const items = [item, { ...item, messageProjected }];
      expect(() => assertUnifiedTimelineShape({ ...timeline(), items })).toThrow(
        "Invalid unified timeline: items[1].messageProjected",
      );
    },
  );
});

describe("originLabel", () => {
  it("shows the log file name and component, not the whole path", () => {
    expect(originLabel(logOrigin)).toBe("IntuneManagementExtension.log [IME]");
  });

  it("omits the component when the format has none", () => {
    expect(originLabel({ ...logOrigin, component: null })).toBe(
      "IntuneManagementExtension.log",
    );
  });

  it("shows the channel leaf and event id, not the Microsoft-Windows prefix", () => {
    expect(originLabel(eventOrigin)).toBe("Admin (76)");
  });

  it("falls back to the whole value when there is no separator", () => {
    expect(originLabel({ ...eventOrigin, channel: "Security" })).toBe(
      "Security (76)",
    );
    expect(
      originLabel({ ...logOrigin, file: "app.log", component: null }),
    ).toBe("app.log");
  });
});
describe("originContext", () => {
  it("shows machine and source provenance without changing the stable label", () => {
    expect(originContext(eventOrigin)).toBe("HOST-A · Live");
    expect(originContext({ ...logOrigin, machine: null })).toContain(
      "machine unknown",
    );
  });
});

describe("originDetail", () => {
  it("gives the full path and line for a log", () => {
    expect(originDetail(logOrigin)).toContain(
      "IntuneManagementExtension.log:42",
    );
    expect(originDetail(logOrigin)).toContain("(IME)");
  });

  it("gives channel, provider, event and record for an event", () => {
    const detail = originDetail(eventOrigin);
    expect(detail).toContain(eventOrigin.channel);
    expect(detail).toContain(eventOrigin.provider);
    expect(detail).toContain("event 76");
    expect(detail).toContain("record 1234");
  });

  it("includes source machine process and activity provenance for an event", () => {
    const detail = originDetail(eventOrigin);
    expect(detail).toContain("source Live");
    expect(detail).toContain("machine HOST-A");
    expect(detail).toContain("process 4321");
    expect(detail).toContain("activity {activity}");
    expect(detail).toContain(
      "stable source4:Live|machine6:HOST-A|channel72:Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin|record1234",
    );
  });

  it("does not present a missing EventRecordID as record zero", () => {
    const detail = originDetail({ ...eventOrigin, recordId: 0 });
    expect(detail).toContain("record missing");
    expect(detail).not.toContain("record 0");
  });

  it("treats zero-equivalent lossless text as a missing record", () => {
    const detail = originDetail({
      ...eventOrigin,
      recordId: 0,
      recordIdText: "000",
    });
    expect(detail).toContain("record missing");
    expect(detail).not.toContain("record 000");
  });

  it("does not display an unsafe numeric EventRecordID as a rounded decimal", () => {
    const detail = originDetail({
      ...eventOrigin,
      recordId: Number.MAX_SAFE_INTEGER + 2,
      stableId: "source4:Live|channel72:...|record9007199254740993",
    });
    expect(detail).toContain("record unavailable (see stable identity)");
    expect(detail).toContain("record9007199254740993");
  });
});

describe("isEventOrigin", () => {
  it("distinguishes the two sources", () => {
    expect(isEventOrigin(eventOrigin)).toBe(true);
    expect(isEventOrigin(logOrigin)).toBe(false);
  });
});

describe("unplacedSummary", () => {
  it("returns null when nothing was dropped", () => {
    // A reassuring "0 items" invites no attention, so the caller hides the notice entirely.
    expect(unplacedSummary(timeline())).toBeNull();
  });

  it("counts both sources and says why", () => {
    const summary = unplacedSummary(
      timeline({
        unplaced: [
          { origin: logOrigin, reason: "missingTimestamp", message: "a" },
          { origin: logOrigin, reason: "missingTimestamp", message: "c" },
          { origin: eventOrigin, reason: "missingTimestamp", message: "b" },
        ],
      }),
    );
    expect(summary).toBe(
      "2 log lines and 1 event could not be placed: no timestamp",
    );
  });

  it("uses singular wording for a single item", () => {
    expect(
      unplacedSummary(
        timeline({
          unplaced: [{ origin: logOrigin, reason: "missingTimestamp", message: "a" }],
        }),
      ),
    ).toBe("1 log line could not be placed: no timestamp");
  });

  it("mentions only the source that actually contributed", () => {
    const summary = unplacedSummary(
      timeline({
        unplaced: [{ origin: eventOrigin, reason: "missingTimestamp", message: "b" }],
      }),
    );
    expect(summary).toBe("1 event could not be placed: no timestamp");
  });
});

describe("timelineCounts", () => {
  it("separates events from log lines", () => {
    const counts = timelineCounts(
      timeline({
        items: [
          { timestampMs: 1, severity: "info", message: "a", origin: logOrigin },
          {
            timestampMs: 2,
            severity: "error",
            message: "b",
            origin: eventOrigin,
          },
          { timestampMs: 3, severity: "info", message: "c", origin: logOrigin },
        ],
        unplaced: [{ origin: logOrigin, reason: "missingTimestamp", message: "a" }],
      }),
    );
    expect(counts).toEqual({ logs: 2, events: 1, unplaced: 1 });
  });

  it("counts an empty timeline as zero everywhere", () => {
    expect(timelineCounts(timeline())).toEqual({
      logs: 0,
      events: 0,
      unplaced: 0,
    });
  });
});
