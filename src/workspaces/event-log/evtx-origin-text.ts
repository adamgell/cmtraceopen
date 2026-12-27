import { boundUtf8WithDigest, trimUnicodeWhitespace } from "../../lib/bounded-utf8";
import { EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT } from "./event-analysis-session";

const NO_PROVENANCE = new Set([
  "unknown",
  "n/a",
  "na",
  "none",
  "null",
  "not available",
  "not_applicable",
]);

/** Match normalized_provenance in event_log/timeline.rs before identity compaction. */
export function normalizedProvenance(raw: string): string | null {
  const trimmed = trimUnicodeWhitespace(raw);
  if (trimmed === "") return null;
  const lowered = trimmed.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
  return NO_PROVENANCE.has(lowered) ? null : trimmed;
}

/** The transport preserves source case. Native Windows source digests fold ASCII. */
export function timelineTextMatches(
  origin: string,
  raw: string,
  field: "source" | "channel" | "provider" = "source",
): boolean {
  if (origin === raw) return true;
  const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
  if (field !== "source") return origin === boundUtf8WithDigest(raw, limit, true);
  if (origin === boundUtf8WithDigest(raw, limit)) return true;
  const path = trimUnicodeWhitespace(raw);
  const windows = /^[a-zA-Z]:/.test(path) || (!path.startsWith("/") && path.includes("\\"));
  return windows && origin === boundUtf8WithDigest(raw, limit, true);
}

/** Native records normalize first. Projected records reach Rust already bounded. */
export function provenanceAgrees(origin: string | null, raw: string): boolean {
  const normalized = normalizedProvenance(raw);
  if (origin === normalized) return true;
  const limit = EVENT_LOG_ANALYSIS_IDENTITY_BYTE_LIMIT;
  if (normalized !== null && origin === boundUtf8WithDigest(normalized, limit, true)) return true;
  return origin === normalizedProvenance(boundUtf8WithDigest(raw, limit, true));
}
