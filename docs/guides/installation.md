# Install CMTrace Open on Windows, macOS, or Linux

| Platform | Direct downloads |
| --- | --- |
| Windows x64 | [Full EXE][win] · [Lite EXE][lite] · [MSI][msi] |
| Windows ARM64 | [Full EXE][winarm] |
| macOS (Apple silicon) | [DMG][mac] |
| Linux x64 | [AppImage][linux] |

For Windows setup installers, ARM64 Lite and MSI builds, or Linux DEB
and RPM packages, [browse all stable downloads][download].
If your organization uses [Patch My PC][patchmypc], search the catalog
for **CMTrace Open**.

## Full or Lite

Choose **Full** to open Windows Event Log files (`.evtx`), investigate
Intune or Autopilot failures, or use other
[diagnostic workspaces](endpoint-diagnostics.md).

Choose **Lite** on Windows if you only need [Log Explorer](log-explorer.md),
Timeline, and DNS / DHCP. You can follow a live text log, filter messages,
and look up Windows error codes in either edition.

## Windows installers and portable builds

- **Portable EXE** — Run Full or Lite directly without an installer.
- **MSI** — Install both editions on the same machine.
- **Setup EXE** — Choose the file ending in `-setup.exe` to install Full.

### WinGet

Install the [CMTrace Open package][winget] from PowerShell.

```powershell
winget install --id AdamGell.CMTraceOpen --exact
```

### Scoop

Add the [project bucket](../../bucket/README.md) once.

```powershell
scoop bucket add cmtraceopen https://github.com/adamgell/cmtraceopen
```

Run `scoop install cmtrace` for Full or `scoop install cmtrace-lite` for Lite.

## macOS with Homebrew

On Apple silicon, install the [Homebrew cask][brew] from Terminal.

```sh
brew install --cask cmtrace-open
```

## Linux packages

Choose the AppImage for a standalone download, or select the DEB or RPM
package for your distribution. The published Linux builds target x64.

## Manage update checks on Windows

Startup update checks are off by default. Opt in under **Settings → Updates**.
To disable all app update checks by policy, choose the command for your
installer and replace the example filename with the file you downloaded.

### MSI deployment

```powershell
msiexec.exe /i "CMTrace-Open_<version>_x64.msi" /qn DISABLEUPDATECHECKS=1
```

The MSI writes `DisableUpdateChecks=1` under `HKLM\Software\CMTrace Open`.
The setting survives upgrades and uninstall.

### Setup EXE deployment

```powershell
& ".\CMTrace-Open_<version>_x64-setup.exe" /S /DisableUpdateChecks
```

The setup executable writes the same value under the selected install
hive. In both cases, policy takes precedence over user preferences.

## Next steps

[Open a Windows event log](windows-event-viewer.md) ·
[Try a sample ConfigMgr log](log-explorer.md#did-the-vpn-install) ·
[Return to CMTrace Open](../../README.md)

[download]: https://download.cmtraceopen.com/?source=github-readme
[win]: https://win.cmtrace.net
[winarm]: https://winarm.cmtrace.net
[lite]: https://lite.cmtrace.net
[msi]: https://msi.cmtrace.net
[mac]: https://mac.cmtrace.net
[linux]: https://linux.cmtrace.net
[patchmypc]: https://patchmypc.com/supported-products/
[winget]: https://github.com/microsoft/winget-pkgs/tree/master/manifests/a/AdamGell/CMTraceOpen
[brew]: https://formulae.brew.sh/cask/cmtrace-open
