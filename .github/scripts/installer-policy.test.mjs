import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

describe("MSI DISABLEUPDATECHECKS policy (#576)", () => {
  it("exposes DISABLEUPDATECHECKS as a public property passed through SecureCustomProperties", async () => {
    const pkg = JSON.parse(
      await readFile(path.join(repoRoot, "src-tauri/installer/package.signed.json"), "utf8")
    );

    const properties = pkg.msi.properties ?? [];
    const disable = properties.find((p) => p.name === "DISABLEUPDATECHECKS");
    const secure = properties.find((p) => p.name === "SecureCustomProperties");

    assert.equal(disable?.value, "0");
    assert.equal(secure?.value, "DISABLEUPDATECHECKS");
  });

  it("schedules exactly one failing-hard update-policy CA only when DISABLEUPDATECHECKS=1", async () => {
    const pkg = JSON.parse(
      await readFile(path.join(repoRoot, "src-tauri/installer/package.signed.json"), "utf8")
    );
    const actions = pkg.msi.customActions?.powershell ?? [];
    const policyActions = actions.filter((action) =>
      /set-disable-update-checks-policy\.ps1$/.test(action.filePath)
    );
    assert.equal(policyActions.length, 1);

    const [action] = policyActions;
    assert.match(action.filePath, /set-disable-update-checks-policy\.ps1$/);
    assert.equal(action.condition, 'DISABLEUPDATECHECKS="1" AND REMOVE<>"ALL"');
    assert.equal(action.sequence, "EndOfExecution");
    assert.equal(action.continueOnError, false);
  });

  it("writes HKLM via System32 reg.exe /reg:64 so Constrained Language Mode cannot abort install", async () => {
    const script = await readFile(
      path.join(repoRoot, "src-tauri/installer/set-disable-update-checks-policy.ps1"),
      "utf8"
    );
    const executable = script
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith("#"))
      .join("\n");

    assert.doesNotMatch(executable, /Microsoft\.Win32\.RegistryKey/);
    assert.match(executable, /System32\\reg\.exe/);
    assert.match(executable, /\/reg:64/);
    assert.match(executable, /DisableUpdateChecks/);
    assert.match(executable, /HKLM\\Software\\CMTrace Open/);
    assert.match(executable, /exit 1/);
  });
});

describe("Windows MSI signing", () => {
  it("leaves signing to the release workflows", async () => {
    const pkg = JSON.parse(
      await readFile(path.join(repoRoot, "src-tauri/installer/package.signed.json"), "utf8")
    );
    assert.equal(pkg.digitalSignature, undefined);
    assert.equal(pkg.msi.digitalSignature, undefined);
  });

  for (const [workflow, stem, verify] of [
    ["codesign.yml", "CMTrace-Open_${{ env.VERSION }}", "Verify signed MSI"],
    ["cmtrace-nightly-signed.yml", "${{ env.ASSET_PREFIX }}", "Verify MSI output and signature"],
  ]) {
    it(`${workflow} checks updater markers before packaging`, async () => {
      const source = await readFile(path.join(repoRoot, ".github/workflows", workflow), "utf8");
      const steps = source.replaceAll("\r\n", "\n").split(/^      - /m);
      const signed = steps.findIndex(s => /^name: Sign (release|nightly) EXEs\n/.test(s));
      const build = steps.findIndex(s => s.startsWith("name: Build MSI with mpdev\n"));
      assert.ok(signed > 0 && signed < build);
      const pack = steps[build].split("mpdev build ")[0];
      assert.ok(pack.includes(". ./scripts/verify-nsis-payload.ps1"));
      for (const edition of ["FULL", "LITE"]) {
        assert.ok(pack.includes(edition + "_EXE_PATH: ${{ steps.stage_artifacts.outputs." + edition.toLowerCase() + "_exe_path }}"));
        assert.ok(pack.includes(`Assert-WindowsUpdaterMarker -Path $env:${edition}_EXE_PATH -Expected UNK`));
      }
      const payload = steps.slice(signed + 1, build).find(s => s.includes("./scripts/verify-nsis-payload.ps1"));
      assert.ok(payload?.includes("NSIS_PATH: ${{ steps.stage_artifacts.outputs.nsis_path }}"));
      if (workflow === "codesign.yml") {
        assert.ok(payload.includes("Write-NsisPayloadReceipt -InstallerPath $env:NSIS_PATH"));
      } else {
        assert.ok(payload.includes("Get-VerifiedNsisPayload -InstallerPath $env:NSIS_PATH"));
        assert.ok(payload.includes("cmtrace-open-nightly.exe"));
      }
    });

    it(`${workflow} signs the exact MSI after packaging and before verification`, async () => {
      const source = await readFile(path.join(repoRoot, ".github/workflows", workflow), "utf8");
      const steps = source.replaceAll("\r\n", "\n").split(/^      - /m);
      const build = steps.findIndex((s) => s.startsWith("name: Build MSI with mpdev\n"));
      const check = steps.findIndex((s) => s.startsWith(`name: ${verify}\n`));
      const attest = steps.findIndex((s) => s.startsWith("name: Attest MSI\n"));
      assert.ok(build > 0 && build < check && check < attest);
      const updater = steps.findIndex(s => s.includes("scripts/sign-windows-updaters.ps1"));
      const upload = steps.findIndex(s => s.includes("uses: actions/upload-artifact@") && s.includes("outputs.nsis_path"));
      assert.ok(attest < updater && updater < upload);
      const sign = steps[updater];
      assert.ok(sign.includes("MSI_PATH: ${{ steps.verify_msi.outputs.msi_path }}"));
      assert.ok(sign.includes("NSIS_PATH: ${{ steps.stage_artifacts.outputs.nsis_path }}"));
      for (const output of ["steps.stage_artifacts.outputs.nsis_path", "steps.verify_msi.outputs.msi_path"]) {
        assert.ok(steps[upload].includes("${{ " + output + " }}.sig"));
      }
      if (workflow === "codesign.yml") {
        const publish = steps.find(s => s.includes("gh release upload "));
        for (const kind of ["MSI", "NSIS"]) {
          assert.ok(publish.includes('"$($env:' + kind + '_PATH).sig"'));
        }
      }
      assert.doesNotMatch(steps[build], /secrets\.|AZURE_|SIGNING_/);
      const signer = steps.slice(0, build).find((s) => /^name: Sign (release|nightly) EXEs\n/.test(s));
      const pin = signer.match(/^ +uses: (azure\/trusted-signing-action@[a-f0-9]{40})\b/m)?.[1];
      assert.ok(pin);
      const signing = steps.slice(build + 1, check).filter((s) => s.includes(`uses: ${pin}`));
      assert.equal(signing.length, 1);
      const inputs = signing[0].split("\n").map((line) => line.trim());
      const target = "${{ github.workspace }}\\release-artifacts\\" + stem + "_${{ matrix.artifact_suffix }}.msi";
      assert.deepEqual(inputs.filter((s) => /^files(?:-|:)/.test(s)), [`files: ${target}`]);
      assert.ok(inputs.includes("file-digest: SHA256"));
      assert.ok(inputs.includes("timestamp-rfc3161: http://timestamp.acs.microsoft.com"));
      assert.ok(inputs.includes("timestamp-digest: SHA256"));
    });
  }
});
