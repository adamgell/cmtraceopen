# Log Explorer for ConfigMgr (SCCM) and Windows logs

[CMTrace Open Full and Lite](installation.md#full-or-lite) both include
Log Explorer. Open a file or drag in a folder. The viewer automatically
detects the log format, including CCM, CBS, DISM, Panther, and plain text.

## Follow live logs and find Windows error codes

- **Pause** stops following new entries while you read. Resume when
  you're ready to watch the log again.
- **Filter** narrows the list to a component, thread, or message.
  Use **Highlight** to keep matching text visible in context.
- Click an underlined error code to see its description in the details
  pane. Use **Error lookup** to check a code from another source.
- With two or more log tabs open, choose **Merge tabs** to read their
  entries in time order.

For Windows event log files (`.evtx`), open
[Event Log Viewer](windows-event-viewer.md) in the Full edition.

## Did the VPN install?

The sample ConfigMgr deployment below shows three errors. To check
whether the VPN client installed, follow the retry through detection.

![ConfigMgr AppEnforce log showing error 0x80070643 and a successful VPN installation on retry](../../screenshots/log-viewer.png)

1. Open the [sample ConfigMgr log][sample] on GitHub and choose
   **Download raw file**. Drag the saved file into **Log Explorer**.
2. Press **Ctrl+F** (**⌘F** on macOS) and search for `exitcode:`.
   When Find shows two matches, press **Enter** to move between them.
3. Click the underlined `0x80070643` between the matches to read its
   description. Check the detection result after the second attempt.

**Yes.** The first installer process returned `1603`. The retry returned
`0`, and ConfigMgr then detected the Contoso VPN client.

[Log viewer wiki][wiki] · [Return to CMTrace Open](../../README.md)

[sample]: ../../e2e/fixtures/demo/ConfigMgr_AppEnforce_demo.log
[wiki]: https://github.com/adamgell/cmtraceopen/wiki/Log-Viewer
