# CLI and JSON contract

The current development release uses report schema version 1. This document records the interface under test. A stable 1.0 promise starts only with a published 1.0 release.

## Commands

| Command | Behavior |
| --- | --- |
| `scan [PATH...]` | Scan selected project roots, or global locations when no path is given. |
| `scan --all` | Scan eligible local filesystem roots and global locations. It conflicts with explicit paths. |
| `scan --preview` | List eligible inputs without a vulnerability query. |
| `scan --json` | Write one JSON report to stdout. Progress and diagnostics go to stderr. |
| `install` | Configure and register a per-user scheduled scan. Interactive setup requires a terminal. |
| `status` | Show saved schedule, most recent scan status and scheduler information. |
| `schedule enable` / `schedule disable` | Enable or disable the installed schedule. |
| `test-notification` | Request a desktop test notification. |
| `report` | Print the most recent scheduled scan report as JSON. |
| `uninstall [--purge]` | Remove the schedule. Purge additionally deletes configuration, state and report. |

`scan` returns 0 for complete results without findings, 1 for complete results with findings, 2 for incomplete or failed results, and 3 for invalid arguments or configuration. Preview does not assess vulnerabilities. Unknown severity remains visible when a threshold is selected.

## Schema version 1

The top-level object has `schema_version` as an integer, `timestamp_unix` as seconds since the Unix epoch, `scope` as `global`, `projects` or `all`, `scan_roots` as a string array, `preview` as a boolean, and `status` as `complete`, `preview` or `incomplete`.

`inventory` is an array of objects containing `package`, `origins` and `evidence`. A package has `ecosystem`, `name` and `version` strings. Evidence contains `installed`, `locked` or `declared`. A locked or declared version does not establish that it is installed.

`findings` is an array with the same package and origin fields plus `advisory`, `aliases`, `severity`, `severity_evidence`, `fix_boundaries`, `suggested_version` and `note`. The suggested version is either a string or null. It represents an OSV-rechecked advisory boundary, with no guarantee of availability or compatibility.

`excluded` is a count of filtered package keys. `skipped` and `errors` are arrays of human-readable diagnostics. Treat their contents as unstable strings. They may include local paths or package names. An incomplete status overrides a zero-finding result.

Consumers should ignore unknown object fields and should not depend on array ordering or diagnostic wording. Incompatible changes will increment `schema_version`. The application keeps JSON on stdout and human progress on stderr, even when a scan is incomplete. The report can include private metadata, so review before sharing.
