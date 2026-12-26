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
| `scan PATH... --root-only` | Inspect only direct files at each selected root. Requires explicit paths. Incompatible with `--all`, `--max-depth` and `--include-caches`. |
| `scan --include-caches` | Include recognized package cache trees during recursive discovery. Explicit path exclusions still apply. |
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

## Terminal views

The default view groups findings by ecosystem, package name and version. The summary covers all results, including rows outside the first page. Severity counts refer to findings. Each row shows the highest severity for that version and the number of matching advisories. Unknown severity remains visible in the counts even with a severity filter.

Illustrative output from a synthetic project follows.

```text
radar-cve / projects   FINDINGS
2 affected / 85 eligible package versions
4 findings   1 CRITICAL   2 HIGH   1 MEDIUM
Verify candidate availability and compatibility before upgrading.
Review = no confirmed upgrade candidate.

 #  Max risk  Package         Version   Candidate  Issues
 1  CRITICAL  npm:example     1.0.0     1.3.0           3
 2  MEDIUM    PyPI:sample     2.0       Review          1

-i browse & search   --details full report
```

| View | How to use it |
| --- | --- |
| Summary | Up to five rows, two example errors and two most frequent skip reasons. Narrow terminals use a stacked layout. A shortened name ends in `...`. |
| `-i` or `--interactive` | Expand files with Enter or type to search all sources. See [keyboard controls](#interactive-tree-and-progress). Search filters the displayed rows only. Counts and exit codes always refer to the original scan. |
| `--details` | Print all affected versions with advisory links, aliases, evidence, fixed boundaries and origins. With `--preview`, print every eligible input and origin. Both include all errors and skipped entries. |
| `--show-skipped` | Expand skipped entries while keeping the summary table. |
| `--json` | Return the complete schema v1 report. Human display limits never truncate JSON. |

Default output never waits for input. Interactive mode needs a terminal and falls back to a summary when output is redirected. On Linux it can read commands from the controlling terminal when a shell pipeline supplies standard input. The browser makes no additional network requests. Use `NO_COLOR=1` to disable colors. Redirected report streams are plain text. Interactive mode conflicts with `--details`, `--json` and `--show-skipped`. The full text and JSON modes are mutually exclusive.

### Interactive tree and progress

In [Windows CMD with WSL](../README.md#command-prompt-with-wsl), put the pipe inside the quoted `bash -c` command. A pipe created by CMD can leave WSL with a visible terminal that receives no keystrokes. The current one-shot helper detects this case and shows the summary with a retry command. Older helpers can leave the browser waiting for input.

Run `radar-cve scan . -i` to group affected packages by source file. Add `--preview` to browse all eligible inputs locally. Shared package versions appear under each relevant source. The summary and search results count each package version once.

| Action | Keys |
| --- | --- |
| Select a file, package, skipped entries or errors | Up and Down, Home and End, Page Up and Page Down |
| Expand or collapse a file and open package details | Enter |
| Expand a file or move to its first child | Right |
| Return to a parent or collapse a branch | Left |
| Find a package, version, ecosystem, path, severity, advisory or CVE | Start typing in the tree. Backspace edits the filter. Package and advisory matches appear before path matches. |
| Close details, clear search or step back | Esc |
| Exit and return to the summary | Ctrl+C in the browser, or Esc at a collapsed top-level row |

Longer operations show an indicator on stderr after 300 ms. Discovery shows elapsed time and the number of directories read by the walker. The final tree size is unknown until traversal ends. Network checks show the current operation with an animated indicator for individual requests. Percentages count processed package versions, advisory matches within a batch or upgrade checks within their own stage. They do not estimate total time or establish complete coverage. Progress is disabled for JSON and redirected streams. The original scan determines the exit code.

## Schema version 1

The top-level object has `schema_version` as an integer, `timestamp_unix` as seconds since the Unix epoch, `scope` as `global`, `projects` or `all`, `scan_roots` as a string array, `preview` as a boolean, and `status` as `complete`, `preview` or `incomplete`.

`inventory` is an array of objects containing `package`, `origins` and `evidence`. A package has `ecosystem`, `name` and `version` strings. Evidence contains `installed`, `locked` or `declared`. A locked or declared version does not establish that it is installed.

`findings` is an array with the same package and origin fields plus `advisory`, `aliases`, `severity`, `severity_evidence`, `fix_boundaries`, `suggested_version` and `note`. The suggested version is either a string or null. It represents an OSV-rechecked advisory boundary, with no guarantee of availability or compatibility.

`excluded` is a count of filtered package keys. `skipped` and `errors` are arrays of human-readable diagnostics. Treat their contents as unstable strings. They may include local paths or package names. An incomplete status overrides a zero-finding result.

Consumers should ignore unknown object fields and should not depend on array ordering or diagnostic wording. Incompatible changes will increment `schema_version`. The application keeps JSON on stdout and human progress on stderr, even when a scan is incomplete. The report can include private metadata, so review before sharing.

## Incomplete scans and traversal limits

An exhausted entry budget stops traversal of the affected root. Other roots are still scanned. A depth limit stops descent along the affected branch. Both record an error, set `status` to `"incomplete"` and return exit code `2` even when `findings` is empty.

**Traversal in v0.2.6**

Each root is scanned breadth first. Files in the current directory are checked before any child directory is opened. A lockfile does not end discovery because nested projects can have independent dependencies. Use `--root-only` for an intentionally nonrecursive scan. The optional schema v1 fields `root_only` (boolean) and `cache_dirs_pruned` (integer) record this scope and the number of recognized cache directories omitted. These scope choices alone do not mark the report incomplete.

- The automatic budget allows 100,000 directories and matching metadata files combined per root. The root and directory entry errors count toward this limit. Ordinary files still require listing and count toward a separate 5,000,000-entry ceiling. Version 0.2.5 counts all entries toward 100,000.
- Explicit `--max-entries N` replaces automatic counting with a strict count of all non-excluded entries, including the root. The range is 1 to 5,000,000. This can be more restrictive than automatic counting. Depth defaults to 32. Pending directory paths are limited to 64 MiB per root.
- Recursive scans omit nested directories with these path suffixes by default. Cargo uses `.cargo/registry` and `.cargo/git/db`. Go uses `go/pkg/mod` and `.cache/go-build`. JavaScript caches include `.npm/_cacache`, `npm-cache/_cacache`, `.cache/yarn`, `.local/share/pnpm/store` and `AppData/Local/pnpm/store`. Python caches include `.cache/pip`, `.cache/uv`, `.cache/pypoetry`, `AppData/Local/pip/Cache` and `AppData/Local/uv/cache`.
- These are path conventions. A matching folder could contain a real project. Pass it as an explicit root or use `--include-caches` to inspect it. Cached dependencies may be unrelated to active projects. Generic folders such as `cache`, `build`, `vendor`, `.venv` and hidden projects are still searched.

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

The walk always prunes nested `.git`, `node_modules` and `target` directories. For additional control, use these options.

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
