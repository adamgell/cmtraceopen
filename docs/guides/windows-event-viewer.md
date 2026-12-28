# Windows Event Viewer for EVTX files and live channels

In [CMTrace Open Full](installation.md#full-or-lite), choose
**Workspace → Event Log Viewer (Preview)**. You can open saved Windows
event logs on Windows, macOS, and Linux. Live channels require Windows.

## Open an EVTX file or connect to a computer

| Source | How to open it |
| --- | --- |
| Saved events | Select one or more `.evtx` files. |
| A folder of event logs | Select **Open folder recursively**. |
| Local Windows channels | Choose **This computer** and select channels. |
| Remote Windows channels | Enter a name and choose **Remote computer**. |

Remote connections use your current Windows sign-in. Check any coverage
warnings for channels you couldn't read before drawing conclusions.

## Compare event logs with deployment logs

1. Open a timestamped installer or ConfigMgr log in
   [Log Explorer](log-explorer.md).
2. Switch to **Event Log Viewer** and open the Application and System
   event logs from the same device.
3. Use the unified timeline to check which Windows events appeared before
   and after the install attempt. Compare the provider, message, and
   identifiers before attributing the failure to a nearby event.

To find recurring errors, filter by channel, level, or event ID. Group by
provider to see which service or application reported them. Select a
record to inspect the event data and raw XML.

## Trace an enrollment error

This example follows a day of activity on a sample device. The screenshots
show the [nightly build][nightly]. Select any image to enlarge it.

### Compare channels and event IDs

The **Charts** view shows 1,331 events across four channels. Switch to
**Grouped** to see that the device management provider reported event
ID `404` three times. Each occurrence has its own record number in that log.

| Charts | Grouped |
| --- | --- |
| ![Events by channel and hour][charts] | ![Counts by event ID][grouped] |

### Narrow the time range

Select **15:40–16:00 UTC** on the histogram. That leaves 23 events.
**Insights** links the enrollment finding to record `89131` at
**15:43:23 UTC**.

| Time range | Event details |
| --- | --- |
| ![23 events in 20 minutes][range] | ![Event 404 and its source][record] |

The record reports a failed mobile device management (MDM) command.
Check the provider's error fields for the reason. The viewer also flags
that access to `Security.evtx` was denied, so the totals cover only
the four channels it could read.

## Export a filtered event log

Use **Export** to save the filtered events. For repeatable exports without
opening the app, see [Export EVTX files to CSV or JSON](event-log-export.md).

[Investigate enrollment in ESP Diagnostics](endpoint-diagnostics.md#windows-autopilot-esp-diagnostics)
· [Return to CMTrace Open](../../README.md)

[charts]: ../../screenshots/event-logs-charts-view.png
[grouped]: ../../screenshots/event-logs-grouped.png
[range]: ../../screenshots/event-logs-brushed.png
[record]: ../../screenshots/event-logs-selected.png
[nightly]: https://adamgell.com/cmtraceopen/
