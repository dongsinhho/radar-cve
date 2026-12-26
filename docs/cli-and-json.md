# CLI and JSON contract

The current development release uses report schema version 1. The policy below applies to future project releases from its adoption on `main`; it does not change an existing tagged binary. A stable 1.0 promise starts only with a published 1.0 release.

## Compatibility policy

- During `0.x`, patch releases preserve documented command names, options, their meanings and scan exit codes. A minor release may make a breaking CLI change, documented in its release notes. Human-readable output, help wording and diagnostics are not stable interfaces.
- JSON schema version 1 keeps the documented fields, their types and meanings. New optional fields may be added without changing `schema_version`; consumers must ignore fields they do not recognize. Removing a documented field, changing its type or meaning, or introducing incompatible values requires a new schema version, even during `0.x`.
- Arrays may be reordered and may contain new values where new ecosystems or evidence types are supported. Consumers must tolerate unknown string values and should not infer a complete scan from an empty `findings` array. Text in `note`, `severity_evidence`, `skipped` and `errors` is descriptive and may change.
- `scan --json` reserves stdout for the report when a scan is performed; argument or configuration errors can exit before a report exists. The saved scheduled report uses the same schema. Exact vulnerability results and supported discovery formats vary with input and the online provider.
- Before declaring `1.0`, review this policy and publish any broader CLI compatibility promise with the release. Security and correctness fixes may change results and coverage without changing the JSON schema.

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

## Incomplete scans and traversal limits

When a scan hits a directory-traversal budget (such as `--max-entries`), it stops walking further entries, marks the report `status` as `"incomplete"`, records the reason in `errors`, and exits with code `2`—even if `findings` is empty.

Synthetic example. Create a directory named `demo-workspace` containing two empty files. The root counts toward the budget.

```sh
radar-cve scan demo-workspace --preview --json --max-entries 1
```

```json
{
  "schema_version": 1,
  "timestamp_unix": 1760000000,
  "scope": "projects",
  "scan_roots": ["demo-workspace"],
  "preview": true,
  "status": "incomplete",
  "inventory": [],
  "findings": [],
  "excluded": 0,
  "skipped": [],
  "errors": ["demo-workspace: traversal entry limit reached (budget: 1 entries per root)"]
}
```

Exit code: `2` (incomplete or failed result).

The walk already prunes nested `.git`, `node_modules` and `target` directories. Other cache and generated directories can contain project metadata, so exclude them explicitly when they are outside the scope you want to scan.

- Pass a narrower project directory instead of a broad parent folder (for example, `radar-cve scan demo-workspace/services/api`).
- Exclude large generated or cache directories with `--exclude-dir`.
- Increase `--max-entries` only when you intentionally want to scan more entries. Raising a limit increases scan time and I/O work and does not guarantee complete coverage (other limits or unreadable directories can still leave a scan incomplete).

## Metadata coverage boundaries

All adapters read static files. They do not install, resolve or execute dependencies. See [coverage and privacy](../README.md#coverage-and-limitations) for the current supported inputs.

| Input | Current handling and reason |
| --- | --- |
| Poetry 2.1 | Exact locked versions with explicit public PyPI provenance can be checked. Unspecified sources require opt-in. Custom sources, paths and direct URLs are skipped. Markers describe locked candidates rather than the installed environment. |
| Yarn Berry | Reports an unsupported format. A future adapter must distinguish npm locators from patches, workspaces and direct sources before querying. |
| Binary Bun locks | Reports an unsupported format. The text lock adapter is supported and avoids invoking Bun to convert a project file. |
| Python marker or editable requirement | Reports incomplete coverage. A marker needs environment context and an editable reference does not establish a public package and version. |
| npm links and local Go replacements | Report incomplete coverage. Local targets do not establish a public registry identity. |
