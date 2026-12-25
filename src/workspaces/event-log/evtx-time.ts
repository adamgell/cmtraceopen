/**
 * Formatting event timestamps in a stated zone.
 *
 * Three places rendered event times three different ways: the list column printed the raw ISO
 * string Windows wrote, which is UTC; the unified timeline printed local time; and day grouping
 * bucketed by local date. So the same event showed a different clock depending on where you looked
 * at it, and nothing on screen said which zone any of them was. An admin correlating an event to
 * the time a user reported a problem would be silently hours out.
 *
 * Everything now goes through here, and the zone is always labelled.
 *
 * Windows writes sub-millisecond precision (`.390987`) that an epoch-milliseconds value cannot
 * hold. Those digits are read back off the original string rather than dropped, because ordering
 * two events inside the same millisecond is exactly the kind of question this tool exists to
 * answer.
 */

/** Which clock event times are shown in. */
export type EvtxTimeZoneMode = "local" | "utc";

/** Match native Option ordering and keep unplaced rows separate from epoch zero. */
export function compareEventTimes(a: number | null, b: number | null): number {
  if (a === b) return 0;
  if (a === null) return -1;
  if (b === null) return 1;
  return a - b;
}

const pad = (value: number, width = 2) => String(value).padStart(width, "0");

/**
 * The fractional-seconds digits Windows wrote, beyond the three an epoch value keeps.
 *
 * Returns an empty string when the source had no more precision to offer, so nothing is invented.
 */
function extraPrecision(isoTimestamp: string | undefined): string {
  if (!isoTimestamp) return "";
  const match = /\.(\d+)/.exec(isoTimestamp);
  if (!match) return "";
  return match[1].slice(3);
}

/** Windows 100 ns ticks within a millisecond, independent of the displayed zone. */
export function subMillisecondTicks(timestamp: string): number {
  return Number(extraPrecision(timestamp).slice(0, 4).padEnd(4, "0"));
}

/**
 * Formats an event time as `YYYY-MM-DD HH:MM:SS.mmm`.
 *
 * `isoTimestamp` is optional and only supplies precision past milliseconds. The value shown always
 * comes from `epochMs`, so a row cannot disagree with the order it was sorted into.
 */
export function formatEventTime(
  epochMs: number,
  mode: EvtxTimeZoneMode,
  isoTimestamp?: string
): string {
  const date = new Date(epochMs);
  const parts =
    mode === "utc"
      ? {
          year: date.getUTCFullYear(),
          month: date.getUTCMonth() + 1,
          day: date.getUTCDate(),
          hours: date.getUTCHours(),
          minutes: date.getUTCMinutes(),
          seconds: date.getUTCSeconds(),
          ms: date.getUTCMilliseconds(),
        }
      : {
          year: date.getFullYear(),
          month: date.getMonth() + 1,
          day: date.getDate(),
          hours: date.getHours(),
          minutes: date.getMinutes(),
          seconds: date.getSeconds(),
          ms: date.getMilliseconds(),
        };

  return (
    `${parts.year}-${pad(parts.month)}-${pad(parts.day)} ` +
    `${pad(parts.hours)}:${pad(parts.minutes)}:${pad(parts.seconds)}.` +
    `${pad(parts.ms, 3)}${extraPrecision(isoTimestamp)}`
  );
}

/**
 * The date an event falls on, for grouping.
 *
 * Uses the same zone as the displayed time, so an event never appears under a day that disagrees
 * with the timestamp printed next to it.
 */
export function eventDateKey(epochMs: number, mode: EvtxTimeZoneMode): string {
  const date = new Date(epochMs);
  return mode === "utc"
    ? `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}`
    : `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

const MONTH_ABBREVIATIONS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

/** The wall clock of an instant in the chosen zone. */
function wallClock(epochMs: number, mode: EvtxTimeZoneMode) {
  const date = new Date(epochMs);
  return mode === "utc"
    ? {
        month: date.getUTCMonth(),
        day: date.getUTCDate(),
        hours: date.getUTCHours(),
        minutes: date.getUTCMinutes(),
        seconds: date.getUTCSeconds(),
      }
    : {
        month: date.getMonth(),
        day: date.getDate(),
        hours: date.getHours(),
        minutes: date.getMinutes(),
        seconds: date.getSeconds(),
      };
}

/** `HH:mm`, or `HH:mm:ss` with `withSeconds`, in the chosen zone. */
export function formatClock(epochMs: number, mode: EvtxTimeZoneMode, withSeconds = false): string {
  const clock = wallClock(epochMs, mode);
  const hhmm = `${pad(clock.hours)}:${pad(clock.minutes)}`;
  return withSeconds ? `${hhmm}:${pad(clock.seconds)}` : hhmm;
}

/** Between the two times of a range label: an en dash, the spec's glyph (section 8.4). */
export const TIME_RANGE_SEPARATOR = "\u2013";

/** A range shorter than this shows seconds, so its two ends do not read as the same minute. */
const SECONDS_BELOW_MS = 2 * 60 * 1000;

/**
 * A half-open time range as a label: `09:00-09:45` on one day, `Oct 16 22:00-Oct 17 03:00` across
 * days, and with seconds when the range is shorter than two minutes. The days are the zone's own,
 * and the last instant inside the range decides whether it crosses one, so a range that ends at
 * midnight stays on its day. The separator is `TIME_RANGE_SEPARATOR`.
 */
export function formatTimeRange(startMs: number, endMs: number, mode: EvtxTimeZoneMode): string {
  const withSeconds = endMs - startMs < SECONDS_BELOW_MS;
  const crossesDays = eventDateKey(startMs, mode) !== eventDateKey(Math.max(startMs, endMs - 1), mode);
  const end = (epochMs: number) => {
    const { month, day } = wallClock(epochMs, mode);
    const clock = formatClock(epochMs, mode, withSeconds);
    return crossesDays ? `${MONTH_ABBREVIATIONS[month]} ${day} ${clock}` : clock;
  };
  const startZone = timeZoneLabel(mode, startMs);
  const endZone = timeZoneLabel(mode, endMs);
  if (startZone !== endZone) {
    return `${end(startMs)} (${startZone})${TIME_RANGE_SEPARATOR}${end(endMs)} (${endZone})`;
  }
  return `${end(startMs)}${TIME_RANGE_SEPARATOR}${end(endMs)}`;
}

/**
 * How the current zone is labelled in the UI.
 *
 * A time with no zone next to it is a time the reader has to guess at, which is the problem this
 * module exists to remove. The local label carries the actual offset rather than the word "local",
 * so a screenshot or an exported note still says which clock it was.
 */
export function timeZoneLabel(mode: EvtxTimeZoneMode, epochMs = Date.now()): string {
  if (mode === "utc") return "UTC";
  // getTimezoneOffset is minutes *behind* UTC, so the sign is inverted for display.
  const offsetMinutes = -new Date(epochMs).getTimezoneOffset();
  const sign = offsetMinutes < 0 ? "-" : "+";
  const absolute = Math.abs(offsetMinutes);
  return `UTC${sign}${pad(Math.floor(absolute / 60))}:${pad(absolute % 60)}`;
}
