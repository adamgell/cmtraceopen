# Endpoint diagnostics for Intune, Autopilot, and Entra ID

In [CMTrace Open Full](installation.md#full-or-lite), use the
**Workspace** menu to choose the tool that matches your question.

- [Which Intune app or script failed?](#intune-log-analysis)
- [What is holding up Autopilot?](#windows-autopilot-esp-diagnostics)
- [Did the device join Microsoft Entra ID?](#dsregcmd-and-entra-id)
- [Other diagnostic tools](#other-diagnostic-tools)

## Intune log analysis

In **Intune Diagnostics**, open an Intune Management Extension (IME)
log or the entire `C:\ProgramData\Microsoft\IntuneManagementExtension\Logs`
folder. Check **Timeline** for app and script results, then **Downloads**
for transfer times.

![Intune Management Extension timeline with separate failures for 7-Zip and Detect-DiskSpace.ps1](../../screenshots/intune-diagnostics.png)

In this example, 7-Zip failed detection and a separate PowerShell script
reported access denied. Check each event's source log and error code
before treating the failures as related.

[Read the Intune workspace guide][intune]

## Windows Autopilot ESP diagnostics

In **ESP Diagnostics**, check the Enrollment Status Page (ESP) or Device
Preparation phase, then inspect required apps and Windows Installer
activity. On Windows, follow live logs alongside the findings. On any
supported platform, open a captured evidence folder, `manifest.json`,
CAB, or ZIP.

![Autopilot ESP Diagnostics showing a blocking app, an MSIEXEC process, and live deployment logs](../../screenshots/esp-diagnostics-1200x800-docked.png)

Check **Local coverage** for missing sources before ruling out a failure.
An optional Microsoft Graph connection adds app names and assignments.
You can also [check Windows enrollment events][events] for the same time
period.

**On a live device**, the **Force past ESP** action changes the local
registry after confirmation. It lets enrollment proceed past a failed
app without installing it.

## dsregcmd and Entra ID

On Windows, open **dsregcmd** to capture device status or paste
`dsregcmd /status` output. Check the join state, Primary Refresh Token
(PRT), and mobile device management (MDM) signals separately.

![Microsoft Entra join confirmed with a PRT present and MDM status unknown](../../screenshots/dsregcmd.png)

Here the device is joined and has a PRT. The capture leaves MDM
enrollment unknown. See the [device registration guide][join] for
additional checks.

## Other diagnostic tools

| Task | Workspace |
| --- | --- |
| Review certificate logs or scan a Windows PC | **Secure Boot Certs** |
| Inspect a ConfigMgr client or site system on Windows | **SCCM Diagnostics** |
| Find installer exit codes in a folder on Windows | **Software Deployment** |
| Inspect Sysmon events on Windows | **Sysmon** |
| Check Mac profiles or Jamf logs | **macOS Diagnostics** or **macOS JAMF** |

On Windows, use **Tools → Collect Diagnostics** to gather logs, registry
exports, and events for a handoff. See the [collection guide][collection]
for scripted collection and handling sensitive data. Keep raw logs out of
public issues and redact identifiers in screenshots.

[Return to CMTrace Open](../../README.md)

[events]: windows-event-viewer.md#trace-an-enrollment-error
[collection]: ../../scripts/collection/README.md
[intune]: https://github.com/adamgell/cmtraceopen/wiki/Intune-Workspace
[join]: https://github.com/adamgell/cmtraceopen/wiki/DSRegCmd-Workspace
