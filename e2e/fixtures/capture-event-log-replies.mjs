#!/usr/bin/env node
/**
 * Regenerates Event Logs inputs and replies for the full dataset, both brushes, both resizes,
 * finding, Enrollment triage and linked events.
 *
 * Why this exists
 * ---------------
 * Those replies must never be hand-written. A hand-written "no findings" diagnosis for a dataset
 * that holds 11 failed MDM enrollments is a claim the engine cannot make. So this script runs the
 * REAL engine (`EventLogAnalysisSession` in src-tauri/src/event_log/analysis_session.rs) over the
 * fixture's events and text entries and records the same call sequence the UI makes
 * (event-analysis-session.ts). Create, append events then text in separate chunks, finalize, read every
 * timeline page of 1,000, look up linked origins, read the requested timeline windows, then
 * diagnose with the coverage gaps.
 *
 * Why not the debug IPC bridge (127.0.0.1:1422)
 * ---------------------------------------------
 * The bridge (src-tauri/src/ipc_bridge.rs) is a hand-written `match` over a few file-parsing and
 * lookup commands. It has no arm for any `evtx_*` command (unknown commands answer "debug IPC
 * bridge does not implement command"), and the session commands need `tauri::State<AppState>`,
 * which the bridge does not hold. Starting `npm run app:dev` would therefore not answer them. The
 * capture runs the engine's own session type in-process instead: same code, no Tauri runtime.
 *
 * How it works
 * ------------
 * 1. Writes each canonical input and its window requests together in a temporary file.
 * 2. Runs the ignored capture_event_log_replies test for each scope with distinct temporary
 *    input and output paths. The Rust test runs the real analysis engine.
 * 3. Checks the session ID, windows and diagnosis overview and adds provenance for every reply set.
 * 4. Publishes eight input/reply pairs and two window manifests together, one for the full
 *    dataset and one for linked events. Each file is staged
 *    next to its target, existing targets are backed up, and the staged files are renamed into
 *    place (same directory, so each rename is atomic). If a rename fails, the files already
 *    renamed are restored from their backups. A failed or interrupted capture therefore leaves the
 *    committed input and replies as they were. The temp directory is always removed.
 *
 * Regenerate (from the repo root; needs a Rust toolchain and Node 22.18+ or 23.6+, where TypeScript
 * type stripping is on by default; Node 22.6 to 22.17 need `--experimental-strip-types`):
 *
 *   node e2e/fixtures/capture-event-log-replies.mjs
 *
 * Check, read-only, that the committed replies still match the dataset and the engine source
 * (no cargo, no writes; exits 1 with a reason when they do not):
 *
 *   node e2e/fixtures/capture-event-log-replies.mjs --check
 *
 * The replies record `inputSha256` (the exact engine input) and `engineSourceSha256` (the engine
 * sources). The spec compares the first at test time and fails if the dataset changed; only
 * `--check` can compare the second, because spec code must not shell out. Run `--check` after any
 * change under src-tauri/src/event_log or crates/cmtraceopen-parser/src.
 *
 * Beyond this script, `cargo test event_log::analysis_session` (CI: Check & Test (Rust)) runs the
 * non-ignored test `screenshot_replies::committed_engine_replies_match_the_engine`, which replays
 * the committed input through the engine and requires the result to equal the committed replies
 * (ignoring `about`, `provenance.engineCommit`, `provenance.engineTreeDirty` and
 * `provenance.capturedBy`). It also pins `provenance.inputSha256` to the SHA-256 of the committed
 * input bytes; `--check` verifies `engineSourceSha256`. A hand edit of the replies fails there.
 *
 * Re-run the capture whenever the dataset (event-log-data.ts), the frontend's analysis call
 * sequence, or the engine's session/diagnosis logic changes. The spec fails loudly if the UI's
 * requests no longer match what was captured, so a stale file cannot be replayed silently.
 *
 * Determinism: the session id is a fixed placeholder, so for the same input and engine source a
 * re-run reproduces the engine's replies exactly. Only `provenance.engineCommit` and
 * `engineTreeDirty` track the checkout and so change with it.
 */
import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import {
  buildParseResult,
  captureInputs,
  engineInput,
  windowsMatch,
} from "./event-log-data.ts";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");
const TAURI = path.join(REPO, "src-tauri");
const TEST_NAME = "event_log::analysis_session::screenshot_replies::capture_event_log_replies";

/** Sources whose behavior decides the replies. Whole directories: a false alarm costs 12 s. */
const ENGINE_SOURCES = [
  "src-tauri/src/event_log",
  "crates/cmtraceopen-parser/src",
  "src-tauri/Cargo.toml",
  "Cargo.lock",
];
const DIRTY_PATHS = [...ENGINE_SOURCES, "e2e/fixtures/event-log-data.ts"];

function git(...args) {
  return execFileSync("git", args, { cwd: REPO, encoding: "utf8" }).trim();
}

/** Content hash of the working-tree engine sources, so it is right on a dirty or clean tree. */
function engineSourceSha256() {
  const files = git("ls-files", "--cached", "--others", "--exclude-standard", "--", ...ENGINE_SOURCES)
    .split("\n")
    .filter(Boolean)
    .sort();
  const hash = createHash("sha256");
  for (const file of files) {
    let content = Buffer.alloc(0);
    try {
      // Strip CR so a Windows checkout with core.autocrlf=true hashes the same as the LF original.
      content = Buffer.from(
        readFileSync(path.join(REPO, file)).filter((byte) => byte !== 0x0d),
      );
    } catch {
      // Tracked but deleted in the working tree: the hash still changes via the missing content.
    }
    hash.update(file).update("\0").update(content).update("\0");
  }
  return hash.digest("hex");
}

/**
 * Publishes the committed fixtures (`[target, text]` pairs, in order) so a failure at any point
 * leaves the old set intact. This is the only place the script writes under e2e/fixtures.
 *
 * Each new file is first written in full next to its target (same directory, so the final
 * `renameSync` is atomic on one filesystem and never exposes a truncated file). Every existing
 * target is copied to a same-directory backup. The targets are then renamed into place one by
 * one; if any rename fails, the ones already done are restored from their backups. Staged and
 * backup files are removed in a `finally`.
 */
function publishFixtures(pairs) {
  const staged = pairs.map(([target]) => `${target}.staged-${process.pid}`);
  const backups = pairs.map(([target]) => `${target}.backup-${process.pid}`);
  const published = [];
  try {
    pairs.forEach(([target, text], i) => {
      writeFileSync(staged[i], text);
      if (existsSync(target)) copyFileSync(target, backups[i]);
    });
    pairs.forEach(([target], i) => {
      renameSync(staged[i], target);
      published.push(i);
    });
  } catch (error) {
    for (const i of published.reverse()) {
      if (existsSync(backups[i])) renameSync(backups[i], pairs[i][0]);
      else rmSync(pairs[i][0], { force: true });
    }
    throw error;
  } finally {
    for (const file of [...staged, ...backups]) rmSync(file, { force: true });
  }
}

const inputs = captureInputs(buildParseResult());
const sourceHash = engineSourceSha256();

if (process.argv.includes("--check")) {
  const problems = [];
  for (const { name, parseResult, inputPath, repliesPath, inputSha256, timelineWindows, windowFile } of inputs) {
    const input = engineInput(parseResult, name);
    if (windowFile && (!existsSync(windowFile.path) || readFileSync(windowFile.path, "utf8") !== windowFile.text)) {
      problems.push(`${name} window requests are missing or differ from the dataset`);
    }
    if (!existsSync(inputPath) || readFileSync(inputPath, "utf8") !== JSON.stringify(input)) {
      problems.push(`${name} input is missing or differs from the dataset`);
    }
    if (!existsSync(repliesPath)) {
      problems.push(`${name} replies are missing`);
      continue;
    }
    const replies = JSON.parse(readFileSync(repliesPath, "utf8"));
    const { provenance, sessionId, diagnosis } = replies;
    if (sessionId !== input.sessionId || !diagnosis?.overview) {
      problems.push(`${name} replies lack the expected session ID or diagnosis`);
    }
    if (!windowsMatch(timelineWindows, replies)) problems.push(`${name} timeline windows differ from the requests`);
    if (provenance?.inputSha256 !== inputSha256) {
      problems.push(`${name} dataset changed since capture`);
    }
    if (provenance?.engineSourceSha256 !== sourceHash) {
      problems.push(`${name} engine sources changed since capture`);
    }
  }
  if (problems.length > 0) {
    console.error(`Event Logs captures are stale: ${problems.join("; ")}.`);
    console.error("Regenerate with `node e2e/fixtures/capture-event-log-replies.mjs`.");
    console.error(
      "(The cargo test event_log::analysis_session::screenshot_replies replays the committed " +
        "input against the committed replies on every run.)",
    );
    process.exit(1);
  }
  console.log("Each Event Logs capture matches the dataset and the engine sources.");
  process.exit(0);
}

const engineCommit = git("rev-parse", "HEAD");
const engineTreeDirty = git("status", "--porcelain", "--", ...DIRTY_PATHS) !== "";

function capture({ name, parseResult, inputPath: targetInput, repliesPath, inputSha256, timelineWindows, windowFile }, tempDir) {
  const inputPath = path.join(tempDir, `${name}-input.json`);
  const outputPath = path.join(tempDir, `${name}-output.json`);
  const input = engineInput(parseResult, name);
  const inputText = JSON.stringify(input);
  writeFileSync(inputPath, JSON.stringify({ input, timelineWindows }));

  execFileSync(
    "cargo",
    ["test", "--locked", "--lib", TEST_NAME, "--", "--ignored", "--exact", "--nocapture"],
    {
      cwd: TAURI,
      stdio: "inherit",
      env: {
        ...process.env,
        CMTRACE_EVENT_LOG_REPLIES_INPUT: inputPath,
        CMTRACE_EVENT_LOG_REPLIES_OUTPUT: outputPath,
      },
    },
  );
  if (!existsSync(outputPath)) {
    throw new Error("the capture test ran but wrote no output (was the test name filtered out?)");
  }

  const engine = JSON.parse(readFileSync(outputPath, "utf8"));
  if (engine.sessionId !== input.sessionId || !engine.diagnosis?.overview) {
    throw new Error("the capture output is not an engine reply set (missing sessionId or diagnosis)");
  }
  if (!windowsMatch(timelineWindows, engine)) throw new Error(`${name} capture returned mismatched timeline windows`);
  const replies = {
    about:
      "Replies captured from the real event-log analysis engine (EventLogAnalysisSession) over the " +
      "inputs in event-log-data.ts. Do not edit by hand. Regenerate with " +
      "`node e2e/fixtures/capture-event-log-replies.mjs`; engineCommit is the commit the engine " +
      "was built from.",
    provenance: {
      engineCommit,
      engineTreeDirty,
      capturedBy: "e2e/fixtures/capture-event-log-replies.mjs",
      inputSha256,
      engineSourceSha256: sourceHash,
    },
    ...engine,
  };
  const repliesText = JSON.stringify(replies, null, 2) + "\n";

  console.log(
    `captured ${path.relative(REPO, repliesPath)} ` +
      `(outcome ${replies.diagnosis.overview.outcome}, ` +
      `${replies.diagnosis.overview.findingCount} findings, commit ${engineCommit})`,
  );
  return [
    [targetInput, inputText],
    [repliesPath, repliesText],
    ...(windowFile ? [[windowFile.path, windowFile.text]] : []),
  ];
}

const tempDir = mkdtempSync(path.join(os.tmpdir(), "cmtrace-event-log-capture-"));
try {
  const pairs = inputs.flatMap((input) => capture(input, tempDir));
  publishFixtures(pairs);
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
