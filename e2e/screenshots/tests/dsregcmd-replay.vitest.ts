import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { dsregcmdScreenshotData } from "../../fixtures/screenshot-data";

const { cases } = JSON.parse(readFileSync("e2e/fixtures/dsregcmd-engine.json", "utf8"));

it("keeps the recorded DSRegCmd cases, inputs and engine sources in sync", () => {
  execFileSync(process.execPath, ["e2e/fixtures/capture-dsregcmd-replies.mjs", "--check"]);
});

it.each(["healthy", "warning", "error"] as const)(
  "replays the %s engine result with the production source context",
  (name) => {
    const { context, ...sample } = dsregcmdScreenshotData(name);
    expect(sample).toStrictEqual(cases[name]);

    const { rawInput } = sample;
    const label = "Synthetic dsregcmd sample";
    const bundlePath = name === "warning" ? "C:\\Fixture\\Enrollment" : null;
    const evidenceFilePath = bundlePath
      ? `${bundlePath}\\evidence\\command-output\\dsregcmd-status.txt`
      : null;
    expect(context).toStrictEqual({
      source: bundlePath ? { kind: "folder", path: bundlePath } : { kind: "text", label },
      requestedPath: bundlePath,
      resolvedPath: evidenceFilePath,
      bundlePath,
      evidenceFilePath,
      displayLabel: bundlePath ? "dsregcmd-status.txt" : label,
      rawLineCount: rawInput.split(/\r?\n/).length,
      rawCharCount: rawInput.length,
      capturedAt: null,
    });
  },
);
