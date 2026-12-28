# Export EVTX files to CSV or JSON from the command line

Use `event-log-export` to filter saved Windows event logs without opening
the desktop app. For an interactive export, open the
[Windows Event Viewer](windows-event-viewer.md#export-a-filtered-event-log).

## Get the exporter

From the [release assets][releases], choose the separate
`event-log-export` binary for Windows x64, macOS ARM64, or Linux x64.
Rename it to `event-log-export` (`event-log-export.exe` on Windows).
On macOS and Linux, run `chmod u+x ./event-log-export` from the directory
containing the renamed file. Then move the file to a directory on your `PATH`.

To build from source, expand **Build from source** in the
[project README](../../README.md). The binary goes into
`src-tauri/target/release/`. Linux requires the GTK and WebKit runtime
libraries even when you run the exporter without the desktop app.

## Export a Windows channel to CSV

This command reads `System.evtx` in the current directory and writes the
System channel to `system.csv`.

```sh
event-log-export --source System.evtx --channel System --format csv --output system.csv
```

## Save critical and error events as JSON

Repeat `--level` to keep records at either level. This example writes the
matching events to `errors.json`.

```sh
event-log-export --source Application.evtx --level Critical --level Error --format json --output errors.json
```

## Filters and output formats

- Repeat `--source` for multiple files.
- Filter by `--channel`, `--level`, `--event-id`, or `--search`. A record
  must match each filter type. Multiple levels, channels, or event IDs
  are alternatives within that type.
- Choose `csv`, `tsv`, `json`, `xml`, `html`, or `rawXml`. Use `--output -`
  for standard output.

## Use an export manifest

If you already have an export manifest, supply `--manifest` in place of
the source and filter arguments. This example prints JSON to standard
output.

```sh
event-log-export --manifest export.json --format json --output -
```

[Return to CMTrace Open](../../README.md)

[releases]: https://github.com/adamgell/cmtraceopen/releases

<!-- markdownlint-configure-file { "MD013": { "code_blocks": false } } -->
