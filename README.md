# ![Flame](src-tauri/icons/32x32.png) CMTrace Open

**A Windows event viewer and live log explorer in one app.**

CMTrace Open is a free, open-source CMTrace alternative for Windows,
macOS, and Linux. Read Windows events and text logs on one timeline to
trace ConfigMgr (SCCM) deployments, investigate Intune app failures, and
troubleshoot Windows Autopilot.

**[Download CMTrace Open][download]** · [Direct links](#install) ·
[Troubleshooting guides](#troubleshooting-guides) · [Changelog](CHANGELOG.md)

## Install

| Platform | Direct downloads |
| --- | --- |
| Windows x64 | [Full EXE][win] · [Lite EXE][lite] · [MSI][msi] |
| Windows ARM64 | [Full EXE][winarm] |
| macOS (Apple silicon) | [DMG][mac] |
| Linux x64 | [AppImage][linux] |

Choose **Full** for the EVTX viewer and endpoint diagnostics.
**Lite** includes Log Explorer, Timeline, and DNS / DHCP.
The Windows MSI installs both editions.

For Windows setup installers, ARM64 Lite and MSI builds, or Linux DEB
and RPM packages, [browse all stable downloads][download].

CMTrace Open is also available in the [Patch My PC catalog][patchmypc].
See the [installation guide][install] for package managers and deployment.

![Windows Event Log Viewer showing a day of events by provider and an MDM enrollment finding](screenshots/event-logs-timeline.png)

*Event Log Viewer in the [nightly build][nightly].
[Follow an enrollment error from 1,331 events to one record][case].*

## Troubleshooting guides

| Guide | What you can do |
| --- | --- |
| [Windows Event Viewer][events] | Open EVTX files or query live channels. |
| [Log Explorer][logs] | Merge SCCM logs and check whether a retry worked. |
| [Endpoint diagnostics][diag] | Troubleshoot Intune, Autopilot, and Entra ID. |
| [EVTX export][export] | Export Windows events to CSV or JSON from a script. |

<details>
<summary>Build from source</summary>

After installing the [prerequisites](CONTRIBUTING.md#prerequisites),
start the desktop app from the repository root.

```sh
npm ci
npm run app:dev
```

To build just the [event log exporter][export], run these commands from
the repository root. This build only needs the native prerequisites.

```sh
cd src-tauri
cargo build --locked --release --no-default-features --features event-log --bin event-log-export
```

</details>

## Help and community

[Field Guide][guide] · [Wiki][wiki] · [Questions and feedback][feedback] ·
[Report a vulnerability](SECURITY.md) · [Contribute](CONTRIBUTING.md)

CMTrace Open is an independent [MIT-licensed](LICENSE) project.
It has [no affiliation with Microsoft](DISCLAIMER.md).

[download]: https://download.cmtraceopen.com/?source=github-readme
[win]: https://win.cmtrace.net
[winarm]: https://winarm.cmtrace.net
[lite]: https://lite.cmtrace.net
[msi]: https://msi.cmtrace.net
[mac]: https://mac.cmtrace.net
[linux]: https://linux.cmtrace.net
[install]: docs/guides/installation.md
[events]: docs/guides/windows-event-viewer.md
[case]: docs/guides/windows-event-viewer.md#trace-an-enrollment-error
[logs]: docs/guides/log-explorer.md
[diag]: docs/guides/endpoint-diagnostics.md
[export]: docs/guides/event-log-export.md
[nightly]: https://adamgell.com/cmtraceopen/
[patchmypc]: https://patchmypc.com/supported-products/
[guide]: https://cmtraceopen.com/field-guide/
[wiki]: https://github.com/adamgell/cmtraceopen/wiki
[feedback]: https://github.com/adamgell/cmtraceopen/issues/new?template=feedback.yml

<!-- markdownlint-configure-file
{
  "MD013": { "code_blocks": false },
  "MD033": { "allowed_elements": ["details", "summary"] }
}
-->
