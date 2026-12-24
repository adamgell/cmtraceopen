import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const workflowDir = join(repoRoot, ".github/workflows");

/**
 * The `dtolnay/rust-toolchain` ref that installs the channel this repository
 * pins. Its `action.yml` hardcodes that version, so the ref *is* the version —
 * which is why the SHA has to change whenever the channel does.
 *
 * The test cannot verify the SHA really is that action ref while offline; it can
 * verify that the file, the comment and every workflow agree, which is what
 * drifts in practice.
 */
const PINNED_REF = {
  sha: "ce678459e9fc7500d337468f904b95f1b5c10b5e",
  version: "1.98.1",
};

/**
 * The ref used by steps that pass an explicit `toolchain:` input. Version refs
 * remove that input, so the MSRV job needs an input-accepting ref for both
 * the desktop and parser floors.
 */
const INPUT_ACCEPTING_REF = {
  sha: "29eef336d9b2848a0b548edc03f92a220660cdb8",
  version: "stable",
};

const USES = /uses:\s*dtolnay\/rust-toolchain@([0-9a-f]{40})\s*(?:#\s*(.*))?$/;

function toolchainSteps(contents) {
  const lines = contents.split("\n");
  const steps = [];
  let job = null;

  lines.forEach((line, index) => {
    const jobHeader = /^  ([\w-]+):\s*$/.exec(line);
    if (jobHeader) job = jobHeader[1];
    const match = USES.exec(line.trim());
    if (!match) {
      return;
    }

    // An explicit `toolchain:` input in the step's `with:` block is what tells
    // the two ref families apart.
    const lookahead = lines.slice(index + 1, index + 4).join("\n");
    const inputMatch = /^\s+toolchain:\s*"?([^"\n]+?)"?\s*$/m.exec(lookahead);
    steps.push({
      job,
      name: /^\s*- name: (.+)$/.exec(lines[index - 1]?.trimEnd() ?? "")?.[1] ?? null,
      sha: match[1],
      comment: (match[2] ?? "").trim(),
      hasInput: inputMatch !== null,
      inputVersion: inputMatch ? inputMatch[1].trim() : null,
      line: index + 1,
    });
  });

  return steps;
}

test("rust-toolchain.toml pins the channel the workflows install", () => {
  const manifest = readFileSync(join(repoRoot, "rust-toolchain.toml"), "utf8");
  const match = manifest.match(/^channel\s*=\s*"([^"]+)"/m);
  assert.ok(match, "rust-toolchain.toml must declare a channel");
  assert.equal(
    match[1],
    PINNED_REF.version,
    "rust-toolchain.toml and the pinned action ref must name the same version",
  );
});

test("every workflow installs the pinned toolchain, or asks for its own", () => {
  const offenders = workflowNames().flatMap((workflow) =>
    refOffenders(workflow, readFileSync(join(workflowDir, workflow), "utf8")),
  );

  assert.deepEqual(
    offenders,
    [],
    "a step without a `toolchain:` input installs the pinned channel, so it must " +
      "use the pinned ref; a step with one must use a ref that accepts inputs",
  );
});

/**
 * The MSRV job asks for the floor `src-tauri/Cargo.toml` declares. Any other
 * explicit `toolchain:` input is a second source of truth for the channel, and
 * a second source of truth is how the Source Quality job came to run rustfmt
 * from 1.92.0 while every local `cargo fmt` ran the pinned 1.98.1: the ref was
 * right for a step with an input, so nothing objected to the version.
 */
const MSRV_INPUT = "1.94";
const PARSER_MSRV_INPUT = "1.88";

for (const [path, expected] of [
  ["src-tauri/Cargo.toml", MSRV_INPUT],
  ["crates/tauri-plugin-single-instance/Cargo.toml", MSRV_INPUT],
  ["crates/cmtraceopen-parser/Cargo.toml", PARSER_MSRV_INPUT],
]) {
  test(`${path} declares Rust ${expected}`, () => {
    const manifest = readFileSync(join(repoRoot, path), "utf8");
    assert.equal(manifest.match(/^rust-version\s*=\s*"([^"]+)"/m)?.[1], expected);
  });
}

test("CI installs both floors and checks the parser separately", () => {
  const workflow = readFileSync(join(workflowDir, "cmtrace-ci.yml"), "utf8").replaceAll("\r\n", "\n");
  const job = workflow.match(/^  msrv:\n[\s\S]*?(?=^  [\w-]+:)/m)?.[0];
  assert.ok(job, "the MSRV job must exist");
  assert.deepEqual(
    toolchainSteps(job).map(({ name, inputVersion }) => [name, inputVersion]),
    [
      [`Setup parser Rust ${PARSER_MSRV_INPUT}`, PARSER_MSRV_INPUT],
      [`Setup Rust ${MSRV_INPUT}`, MSRV_INPUT],
    ],
  );
  const lines = job.split("\n").map((line) => line.trim());
  assert.ok(lines.includes(`name: Rust MSRV (${MSRV_INPUT} / \${{ matrix.os }})`));
  assert.ok(lines.includes(`restore-keys: \${{ runner.os }}-cargo-msrv-${MSRV_INPUT}-`));
  const parserCheck = lines.indexOf("- name: Parser Rust MSRV check");
  assert.ok(parserCheck >= 0 && parserCheck < lines.indexOf("- name: Rust MSRV check"));
  assert.equal(lines[parserCheck + 1], `run: cargo +${PARSER_MSRV_INPUT} check -p cmtraceopen-parser --all-features --locked`);
});

/**
 * The workflow filenames the guards scan.
 *
 * Asserted non-empty. The filter here once required a literal backslash
 * (`/\\.ya?ml$/`), which matches no real filename, so the guard below passed
 * while inspecting no workflow at all. An empty list has to fail rather than
 * pass silently, because every assertion built on it is vacuous when it is empty.
 */
function workflowNames() {
  const names = readdirSync(workflowDir).filter((name) =>
    /\.ya?ml$/.test(name),
  );
  assert.ok(
    names.length > 0,
    "expected workflows to scan; an empty list would make this guard vacuous",
  );
  return names;
}

/**
 * The explicit `toolchain:` inputs that are neither the pinned channel nor the
 * MSRV floor, collected by the same rule the workflow-wide guard applies.
 *
 * Shared with the drift tests deliberately. A drift test that only parsed its
 * fixture and asserted `inputVersion !== PINNED_REF.version` keeps passing if the
 * policy itself starts allowing the drifted value — it never consults the policy,
 * so it cannot notice the policy becoming wrong. Routing the fixture through this
 * function makes the test fail for that reason too.
 */
function inputOffenders(workflow, contents) {
  const offenders = [];

  for (const step of toolchainSteps(contents)) {
    if (step.inputVersion === null) {
      continue;
    }
    const isFloor = workflow === "cmtrace-ci.yml" && step.job === "msrv" && (
      (step.name === `Setup Rust ${MSRV_INPUT}` && step.inputVersion === MSRV_INPUT) ||
      (step.name === `Setup parser Rust ${PARSER_MSRV_INPUT}` && step.inputVersion === PARSER_MSRV_INPUT)
    );
    if (step.inputVersion !== PINNED_REF.version && !isFloor) {
      offenders.push(
        `${workflow}:${step.line} asks for ${step.inputVersion}, expected ${PINNED_REF.version} or the MSRV floors ${MSRV_INPUT}/${PARSER_MSRV_INPUT}`,
      );
    }
  }

  return offenders;
}

/**
 * The steps whose ref does not match what their shape calls for: a step with a
 * `toolchain:` input must use an input-accepting ref, and a step without one must
 * use the pinned ref, with a comment naming the channel it installs.
 *
 * Shared with the drift tests for the same reason as `inputOffenders`: a test that
 * only parsed its fixture never consulted this rule.
 */
function refOffenders(workflow, contents) {
  const offenders = [];

  for (const step of toolchainSteps(contents)) {
    const expected = step.hasInput ? INPUT_ACCEPTING_REF : PINNED_REF;
    if (step.sha !== expected.sha) {
      offenders.push(
        `${workflow}:${step.line} uses ${step.sha}, expected ${expected.sha} (${expected.version})`,
      );
      continue;
    }
    if (step.comment !== expected.version) {
      offenders.push(
        `${workflow}:${step.line} is commented "${step.comment}", expected "${expected.version}"`,
      );
    }
  }

  return offenders;
}

test("an explicit toolchain input is the pinned channel or the MSRV floor", () => {
  const offenders = workflowNames().flatMap((workflow) =>
    inputOffenders(workflow, readFileSync(join(workflowDir, workflow), "utf8")),
  );

  assert.deepEqual(
    offenders,
    [],
    "a step must install the pinned channel unless it is the MSRV job",
  );
});

test("the guard detects a step pinned to a third channel", () => {
  const drifted = [
    "      - name: Setup Rust",
    `        uses: dtolnay/rust-toolchain@${INPUT_ACCEPTING_REF.sha} # stable`,
    "        with:",
    '          toolchain: "1.92.0"',
  ].join("\n");

  // Routed through the guard's own policy rather than merely parsed. Asserting
  // only `inputVersion !== PINNED_REF.version` would keep passing if the policy
  // started allowing 1.92.0, which is the drift this test exists to catch.
  const offenders = inputOffenders("fixture.yml", drifted);
  assert.equal(
    offenders.length,
    1,
    "the guard must report a version that overrides the pin",
  );
  assert.match(offenders[0], /1\.92\.0/, "the report must name the version");
});

test("the guard detects a step left on the wrong ref", () => {
  const drifted = [
    "      - name: Setup Rust",
    `        uses: dtolnay/rust-toolchain@${INPUT_ACCEPTING_REF.sha} # stable`,
    "",
  ].join("\n");

  // Routed through the guard's own rule rather than only parsed, so the test also
  // fails if the ref policy itself becomes wrong.
  const offenders = refOffenders("fixture.yml", drifted);
  assert.equal(
    offenders.length,
    1,
    `a step with no input must use the pinned ref: ${JSON.stringify(offenders)}`,
  );
});

/**
 * The enumeration has to match real filenames, and it has to fail rather than pass
 * when it matches nothing.
 *
 * The filter here once read `/\\.ya?ml$/`, which requires a **literal backslash**
 * and therefore matched no workflow at all: `workflows` was empty, the loop never
 * ran and `offenders` stayed `[]`. A workflow could have adopted
 * `toolchain: "1.92.0"` — the exact drift the guard exists to catch — and the test
 * would still have passed.
 */
test("the workflow filter matches real filenames, and the old one matched none", () => {
  const files = ["cmtrace-ci.yml", "codesign.yml", "nightly.yaml"];
  assert.deepEqual(
    files.filter((name) => /\.ya?ml$/.test(name)),
    files,
    "plain .yml and .yaml names must match",
  );

  assert.deepEqual(
    ["trailing-backslash.yml\\", "readme.md", "workflow.yml.bak"].filter((name) =>
      /\.ya?ml$/.test(name),
    ),
    [],
    "a trailing backslash is not a special case, and non-workflow names do not match",
  );

  assert.deepEqual(
    files.filter((name) => /\\.ya?ml$/.test(name)),
    [],
    "the filter this guard used to carry matched no real filename, which made every " +
      "assertion built on it vacuous",
  );
});

test("the guard discovers real workflows rather than an empty list", () => {
  const names = workflowNames();

  assert.ok(
    names.includes("cmtrace-ci.yml"),
    `the CI workflow must be discovered, found: ${names.join(", ")}`,
  );
  assert.ok(
    names.length >= 2,
    `expected several workflows, discovered ${names.length}`,
  );
  for (const name of names) {
    assert.match(name, /\.ya?ml$/, `${name} must be a workflow filename`);
  }
});

test("a drifted step planted in a discovered workflow reaches the offender set", () => {
  const name = "cmtrace-ci.yml";
  const planted =
    readFileSync(join(workflowDir, name), "utf8") +
    [
      "",
      "      - name: Drifted",
      `        uses: dtolnay/rust-toolchain@${INPUT_ACCEPTING_REF.sha} # stable`,
      "        with:",
      '          toolchain: "1.92.0"',
      "",
    ].join("\n");

  const offenders = inputOffenders(name, planted);
  assert.equal(
    offenders.length,
    1,
    `the planted step must be reported: ${JSON.stringify(offenders)}`,
  );
  assert.match(offenders[0], /1\.92\.0/, "the report must name the planted version");
});

test("the drift policy accepts the pin and the floor, and rejects anything else", () => {
  const step = (version) =>
    [
      "      - name: Setup Rust",
      `        uses: dtolnay/rust-toolchain@${INPUT_ACCEPTING_REF.sha} # stable`,
      "        with:",
      `          toolchain: "${version}"`,
    ].join("\n");

  assert.deepEqual(
    inputOffenders("fixture.yml", step(PINNED_REF.version)),
    [],
    "the repository pin is accepted",
  );
  assert.equal(
    inputOffenders("fixture.yml", step(MSRV_INPUT)).length,
    1,
    "the desktop floor is rejected for a generic workflow step",
  );
  assert.equal(
    inputOffenders("fixture.yml", step(PARSER_MSRV_INPUT)).length,
    1,
    "the parser-only MSRV floor is rejected for a generic workflow step",
  );
  assert.equal(
    inputOffenders("fixture.yml", step("1.92.0")).length,
    1,
    "a stale explicit version is rejected",
  );
  assert.equal(
    inputOffenders("fixture.yml", step("1.70.0")).length,
    1,
    "an unknown explicit version is rejected",
  );
});

test("the ref guard rejects a comment that names the wrong channel", () => {
  const mislabelled = [
    "      - name: Setup Rust",
    `        uses: dtolnay/rust-toolchain@${PINNED_REF.sha} # stable`,
    "",
  ].join("\n");

  const offenders = refOffenders("fixture.yml", mislabelled);
  assert.equal(
    offenders.length,
    1,
    `the comment must name the channel the ref installs: ${JSON.stringify(offenders)}`,
  );
});

for (const [name, version] of [
  [`Setup Rust ${MSRV_INPUT}`, MSRV_INPUT],
  [`Setup parser Rust ${PARSER_MSRV_INPUT}`, PARSER_MSRV_INPUT],
]) {
  test(`${name} is restricted to the CI MSRV job`, () => {
    const fixture = (job, label) => [
      `  ${job}:`,
      "    steps:",
      `      - name: ${label}`,
      `        uses: dtolnay/rust-toolchain@${INPUT_ACCEPTING_REF.sha} # stable`,
      "        with:",
      `          toolchain: "${version}"`,
    ].join("\n");
    assert.deepEqual(inputOffenders("cmtrace-ci.yml", fixture("msrv", name)), []);
    assert.equal(inputOffenders("cmtrace-ci.yml", fixture("msrv", "Setup Rust")).length, 1);
    assert.equal(inputOffenders("cmtrace-ci.yml", fixture("frontend", name)).length, 1);
    assert.equal(inputOffenders("other.yml", fixture("msrv", name)).length, 1);
  });
}

test("Windows signature CI runs both fixed signing suites with exact Pester", () => {
  const workflow = readFileSync(join(workflowDir, "cmtrace-ci.yml"), "utf8");
  const windowsJob = workflow.slice(workflow.indexOf("  windows-esp:"));
  assert.match(windowsJob, /- name: Test Windows release signature guard\n\s+shell: pwsh\n\s+run: pwsh -NoLogo -NoProfile -NonInteractive -File scripts\/run-windows-signing-contract-tests\.ps1/);
  const setupStart = windowsJob.indexOf("- name: Ensure exact Pester for signing contract tests");
  const guardStart = windowsJob.indexOf("- name: Test Windows release signature guard");
  assert.ok(setupStart >= 0 && setupStart < guardStart);
  const setup = windowsJob.slice(setupStart, guardStart);
  assert.match(setup, /Install-Module -Name Pester -RequiredVersion 5\.7\.1 -Repository PSGallery -Scope CurrentUser -Force -ErrorAction Stop/);
  assert.match(setup, /Get-Module -ListAvailable -Name Pester/);
  assert.match(setup, /\$_.Version -eq \[version\]'5\.7\.1'/);
  assert.match(setup, /Import-Module Pester -RequiredVersion 5\.7\.1 -ErrorAction Stop/);
  assert.doesNotMatch(setup, /SkipPublisherCheck|Set-PSRepository|AllUsers|secrets\.|permissions:/);
  const runner = readFileSync(join(repoRoot, "scripts/run-windows-signing-contract-tests.ps1"), "utf8");
  assert.match(runner, /Import-Module Pester -RequiredVersion 5\.7\.1 -ErrorAction Stop/);
  assert.ok(runner.includes("'verify-windows-release-signatures.Tests.ps1'"));
  assert.ok(runner.includes("'tests/sign-tauri-windows-temp.Tests.ps1'"));
  assert.ok(windowsJob.includes('"./src-tauri/installer/remove-file-associations.Tests.ps1"'));
  assert.ok(windowsJob.includes('"./scripts/collection/tests/Invoke-CmtraceEvidenceCollection.Tests.ps1"'));
});
