import { describe, expect, it } from "vitest";
import { boundUtf8WithDigest } from "../../lib/bounded-utf8";
import { normalizedProvenance, provenanceAgrees, timelineTextMatches } from "./evtx-origin-text";

describe("timelineTextMatches", () => {
  it("keeps short identities and token-shaped labels literal", () => {
    const token = "Remote: [host:0123456789abcdef]";
    expect(timelineTextMatches(token, token)).toBe(true);
    expect(timelineTextMatches(token, "Remote: LAB-PC-07")).toBe(false);
    expect(timelineTextMatches("Live", "Live ")).toBe(false);
    expect(timelineTextMatches("Application", "application", "channel")).toBe(false);
    expect(timelineTextMatches("P", "P.", "provider")).toBe(false);
  });

  it("accepts native and transport Windows digests with the exact prefix and tail", () => {
    const raw = `C:/Cases/INC1/${"x".repeat(286)}`;
    const prefix = raw.slice(0, 225);
    for (const digest of ["60043cd504133dd0", "6186dd754c130cf0"]) {
      const origin = `${prefix}…[truncated:${digest}]`;
      expect(timelineTextMatches(origin, raw)).toBe(true);
      expect(timelineTextMatches(origin, `${raw.slice(0, -1)}y`)).toBe(false);
      expect(timelineTextMatches(origin.replace("Cases", "cases"), raw)).toBe(false);
    }
    expect(timelineTextMatches(`C:/${"案".repeat(74)}…[truncated:fc62b40b9b4acf6b]`, `C:/${"案".repeat(90)}`)).toBe(true);
  });

  it("keeps absolute Unix paths case sensitive even with a backslash", () => {
    const raw = `/${"A".repeat(300)}\\X`;
    const origin = boundUtf8WithDigest(raw, 256);
    expect(timelineTextMatches(origin, raw)).toBe(true);
    expect(timelineTextMatches(origin, `${raw.slice(0, -1)}x`)).toBe(false);
    expect(timelineTextMatches(boundUtf8WithDigest(raw, 256, true), raw)).toBe(false);
  });

  it.each([
    ["channel", `Microsoft-Windows-${"x".repeat(239)}`, "8c148c963de9bf0e"],
    ["provider", `Contoso-Provider-${"x".repeat(283)}`, "e1c17e63e56e901a"],
  ] as const)("uses only the folded digest for a long %s", (field, raw, digest) => {
    const origin = `${raw.slice(0, 225)}…[truncated:${digest}]`;
    expect(timelineTextMatches(origin, raw, field)).toBe(true);
    expect(timelineTextMatches(origin, `${raw.slice(0, -1)}y`, field)).toBe(false);
    expect(timelineTextMatches(boundUtf8WithDigest(raw, 256), raw, field)).toBe(false);
  });
});

describe("machine provenance", () => {
  it("uses Rust whitespace and ASCII placeholder rules", () => {
    for (const word of ["", "Unknown", "N/A", "NA", "None", "NULL", "Not Available", "not_applicable"]) {
      expect(normalizedProvenance(`\u0085${word} `)).toBeNull();
    }
    expect(normalizedProvenance("\ufeffunknown")).toBe("\ufeffunknown");
    expect(provenanceAgrees(null, "  N/A  ")).toBe(true);
    expect(provenanceAgrees(null, "unknown-host")).toBe(false);
    expect(provenanceAgrees("HOST", "\u0085HOST\u0085")).toBe(true);
    expect(provenanceAgrees("[host:0123456789abcdef]", "LAB-PC-07")).toBe(false);
  });

  it("matches both native and transport normalization orders", () => {
    const padded = `HOST.${" ".repeat(256)}`;
    expect(provenanceAgrees("HOST.", padded)).toBe(true);
    expect(provenanceAgrees("HOST", padded)).toBe(true);
    const origin = `HOST-${"N".repeat(220)}…[truncated:263b275c3b917039]`;
    expect(provenanceAgrees(origin, `  HOST-${"N".repeat(295)}  `)).toBe(true);
    expect(provenanceAgrees(origin, `  HOST-${"N".repeat(294)}M  `)).toBe(false);
  });
});
