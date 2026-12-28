import { execFileSync } from "node:child_process";
import { appendFileSync, cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { dsregcmdScreenshotData } from "../../fixtures/screenshot-data";

const { cases } = JSON.parse(readFileSync("e2e/fixtures/dsregcmd-engine.json", "utf8"));

it("keeps the recorded DSRegCmd cases, inputs and engine sources in sync", () => {
  execFileSync(process.execPath, ["e2e/fixtures/capture-dsregcmd-replies.mjs", "--check"]);
});

it("ignores source metadata and backups but detects changed Rust code", () => {
  const root = mkdtempSync(join(tmpdir(), "dsregcmd-replay-"));
  const crate = "crates/cmtraceopen-parser";
  const recorder = "e2e/fixtures/capture-dsregcmd-replies.mjs";
  const check = () => execFileSync(process.execPath, [recorder, "--check"], { cwd: root, stdio: "pipe" });
  try {
    for (const input of [
      recorder, "e2e/fixtures/dsregcmd-engine.json", "Cargo.toml", "Cargo.lock",
      `${crate}/Cargo.toml`, `${crate}/src`, `${crate}/tests/dsregcmd_screenshot_replay.rs`,
    ]) {
      cpSync(input, join(root, input), { recursive: true, dereference: true });
    }
    check();
    const dir = join(root, crate, "src/dsregcmd");
    writeFileSync(join(dir, ".DS_Store"), "metadata");
    writeFileSync(join(dir, "rules.rs.bak"), "backup");
    check();

    appendFileSync(join(dir, "rules.rs"), "\n// Changed in the temporary replay copy.\n");
    expect(check).toThrow("engineSourceSha256 mismatch");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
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
