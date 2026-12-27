#!/usr/bin/env node
// Run with --check for a read-only freshness check. Rust replay verifies engine equality.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const crate = "crates/cmtraceopen-parser";
const test = "dsregcmd_screenshot_replay";
const target = path.join(here, "dsregcmd-engine.json");
const regenerate = "Regenerate with node e2e/fixtures/capture-dsregcmd-replies.mjs";
const read = (file) => readFileSync(path.resolve(root, file), "utf8").replaceAll("\r\n", "\n");
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

function sourceHashes() {
  const src = `${crate}/src`;
  const files = readdirSync(path.join(root, src), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && (entry.name.endsWith(".rs") || entry.name.endsWith(".json")))
    .map((entry) => path.relative(root, path.join(entry.parentPath, entry.name)).split(path.sep).join("/"));
  files.push(`${crate}/Cargo.toml`, "Cargo.toml", "Cargo.lock");
  const engine = createHash("sha256");
  for (const file of files.sort()) engine.update(file).update("\0").update(read(file)).update("\0");
  return {
    inputSha256: sha256(read(`${crate}/tests/${test}.rs`)),
    engineSourceSha256: engine.digest("hex"),
  };
}

function validate({ provenance, cases }) {
  assert.equal(provenance.schemaVersion, 1);
  assert.equal(provenance.synthetic, true);
  assert.equal(provenance.engine, "cmtraceopen_parser::dsregcmd::analyze_text_with_evidence");
  assert.equal(provenance.evaluatedAt, "2026-07-13T06:02:11Z");
  assert.deepEqual(Object.keys(cases).sort(), ["error", "healthy", "warning"]);
  for (const [name, { rawInput, result }] of Object.entries(cases)) {
    assert.ok(typeof rawInput === "string" && rawInput.trim(), `${name} missing input`);
    assert.ok(result?.derived && Array.isArray(result.diagnostics), `${name} missing analysis`);
  }
  assert.equal(cases.warning.result.scheduledTaskEvidence?.querySucceeded, true);
  assert.deepEqual(cases.warning.result.scheduledTaskEvidence.enterpriseMgmtGuids, []);
  assert.equal(cases.warning.result.enrollmentEvidence?.enrollmentCount, 0);
  assert.equal(cases.warning.result.derived.mdmEnrolled, false);
  return sha256(JSON.stringify(cases));
}

const args = process.argv.slice(2);
assert.ok(!args.length || (args.length === 1 && args[0] === "--check"), "Expected only --check");
const hashes = sourceHashes();
if (args.length) {
  const fixture = JSON.parse(read(target));
  const casesSha256 = validate(fixture);
  for (const [key, value] of Object.entries({ ...hashes, casesSha256 })) {
    assert.equal(fixture.provenance[key], value, `${key} mismatch. ${regenerate}`);
  }
} else {
  // Stage beside the target so publication is one same-filesystem rename.
  const dir = mkdtempSync(path.join(here, ".dsregcmd-capture-"));
  try {
    const output = path.join(dir, "replies.json");
    execFileSync("cargo", [
      "test", "--locked", "-p", "cmtraceopen-parser", "--test", test,
      "--", "--ignored", "--exact", "capture_dsregcmd_replies",
    ], { cwd: root, stdio: "inherit", env: { ...process.env, CMTRACE_DSREGCMD_OUTPUT: output } });
    const rawCases = read(output);
    const provenance = {
      schemaVersion: 1,
      engine: "cmtraceopen_parser::dsregcmd::analyze_text_with_evidence",
      evaluatedAt: "2026-07-13T06:02:11Z",
      synthetic: true,
      ...hashes,
    };
    provenance.casesSha256 = validate({ provenance, cases: JSON.parse(rawCases) });
    assert.deepEqual(sourceHashes(), hashes, "Sources changed during capture");
    // Preserve Rust numeric types, including 0.0, across the JS publication step.
    const envelope = `{"provenance":${JSON.stringify(provenance)},"cases":${rawCases}}\n`;
    writeFileSync(output, envelope);
    renameSync(output, target);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
