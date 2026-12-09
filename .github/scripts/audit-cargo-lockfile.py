"""Audit the workspace lockfile, including the published base of vendored Tauri."""

from pathlib import Path
import subprocess
import sys
import tomllib


def main():
    root = Path(__file__).resolve().parents[2]
    manifest = root / "crates/tauri-utils/Cargo.toml"
    tauri = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]
    checksum = tauri["metadata"]["cmtraceopen"]["registry-checksum"]
    lockfile = (root / "Cargo.lock").read_text(encoding="utf-8")
    packages = [
        package
        for package in tomllib.loads(lockfile)["package"]
        if package["name"] == "tauri-utils"
    ]
    if (
        len(packages) != 1
        or packages[0].get("source") is not None
        or packages[0]["version"] != tauri["version"]
    ):
        raise SystemExit("Expected the vendored tauri-utils version in Cargo.lock")

    version = tauri["version"]
    header = f'[[package]]\nname = "tauri-utils"\nversion = "{version}"\n'
    if lockfile.count(header) != 1:
        raise SystemExit("Could not locate the vendored tauri-utils lockfile entry")

    # RustSec matches registry advisories by source as well as name and version.
    registry = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    audit_header = header + registry + f'checksum = "{checksum}"\n'
    audit_input = lockfile.replace(header, audit_header)
    return subprocess.run(
        ["cargo", "audit", "--file", "-", *sys.argv[1:]],
        cwd=root,
        input=audit_input,
        encoding="utf-8",
        check=False,
    ).returncode


if __name__ == "__main__":
    sys.exit(main())
