# radar-cve implementation plan

**Stage: M4 release preparation · Targets: Windows and Linux · Language: Rust**

This document records product decisions and the delivery history. [HANDOFF.md](HANDOFF.md) tracks current progress. Examples in planning sections describe intended behavior; see the [README](README.md) for implemented functionality. Version v0.2.10 is the latest public release.

## 1. Product decisions

A developer should be able to check a machine once with a single binary, or opt into periodic scans and receive a desktop alert when a dependency becomes affected.

| Decision | Scope |
| --- | --- |
| Distribution | Public, MIT-licensed Rust CLI. Start with one binary per target and a single crate. |
| Discovery | Global packages, selected project directories or all eligible local disks. Keep full-disk access opt-in. |
| Online checks | Internet is required for every vulnerability scan. Query public providers directly from the user's machine. |
| Storage | No vulnerability database, mirrors, feed pipeline, hosted service, accounts or telemetry. Use memory for each run. |
| Monitoring | Daily, weekly or monthly via the user's OS scheduler. No permanent background process. |
| Remediation | Explain affected locations and suggest supported upgrade candidates. Never install or upgrade dependencies. |
| Boundaries | OS and kernel scanning are deferred. Docker is open to community proposals outside the initial scope. No GUI, offline vulnerability mode or cloud inventory. |

CLI spelling, release numbers, library choices and scheduling defaults below are proposals. Keep this distinction when revising the plan.

## 2. User workflows and command contract

| Proposed invocation | Intended behavior |
| --- | --- |
| `radar-cve scan` | One-shot global scan for the current user. |
| `radar-cve scan .` | Search the current directory recursively for supported projects. |
| `radar-cve scan ./api ./web` | Limit discovery to the supplied paths. |
| `radar-cve scan --all` | Combine globals with projects on eligible local volumes. |
| `radar-cve scan --only npm,pip,go` | Restrict scanners. Translate CLI aliases to canonical provider ecosystems. |
| `radar-cve scan --exclude-package '@internal/*' --exclude-dir vendor` | Filter inventory locally before requests. Allow repeatable exclusions. |
| `radar-cve scan --preview` | Show intended package lookups locally. Make zero requests and issue no vulnerability verdict. |
| `radar-cve scan --severity high --json` | Produce structured output for the selected threshold, including coverage and errors. |
| `radar-cve install` | Walk through scope, exclusions, data disclosure, schedule, severity and a notification test. |
| `radar-cve install --weekly --day monday --at 09:00` | Preselect the schedule and prompt for scope and network disclosure. Non-interactive setup must explicitly provide both. |
| `radar-cve status` | Display task registration, last attempt, last successful scan and next run when available. |
| `radar-cve schedule disable` / `radar-cve schedule enable` | Pause or resume without losing preferences. |
| `radar-cve uninstall` | Remove only the task and managed files owned by this installation. Explicit purge removes saved preferences and state. |

Reject contradictory options, unknown scanners, missing explicit paths and invalid clock values with corrective messages. A one-shot scan never schedules anything. A portable run writes no application state by default. The caller can redirect stdout to save a report.

### Result semantics

- **0** means the requested checks completed with no findings meeting the selected threshold.
- **1** means checks completed and at least one finding met the threshold.
- **2** means incomplete coverage or execution failure. Preserve any confirmed findings. This takes precedence over 1.
- **3** means invalid arguments or configuration. Do no work until corrected.

Always distinguish zero packages, zero matches, opted-out paths, unsupported inputs, unavailable sources and failed lookups. A missing optional manager is normal. An explicitly requested scanner that cannot run is an error. An empty inventory must say “No eligible packages found”. Never print a clean bill of health for an incomplete scan.

## 3. Data flow

`CLI or scheduled job → discovery → local filters → normalized inventory → online queries → advisory analysis → recommendations → output`

| Component | Responsibility | Must stay out of this component |
| --- | --- | --- |
| CLI and configuration | Parse flags, resolve scope, validate options, select output | Provider-specific matching |
| Discovery | Return package evidence and diagnostics from local metadata | Network calls or installing packages |
| Normalization | Resolve canonical names and exact versions, deduplicate lookups, retain origins | Turning ranges into guessed versions |
| Provider | Query a public API with minimal typed inputs and return advisories | Filesystem paths, project metadata, command arguments |
| Analysis | Group aliases, assess severity and evaluate upgrade candidates | Running an upgrade command |
| Output | Terminal, JSON, desktop alerts and local status | Network calls or a background web server |
| Scheduler | Register, inspect, update and remove per-user jobs | Package parsing or alert policy |

Start with modules in one Rust crate. Add separate crates only when there is a concrete reuse or build boundary. Keep scanner and provider interfaces small so a contributor can add one ecosystem using fixtures without changing the scheduler.

### Data contracts

| Record | Minimum fields |
| --- | --- |
| Package observation | Ecosystem, original name, version or constraint, evidence kind, local origin, direct/transitive/unknown relationship |
| Lookup key | Provider ecosystem, normalized name, exact provider-compatible version |
| Advisory | Source ID, aliases, affected package and ranges, references, severity evidence, withdrawal status |
| Finding | Lookup key, all locations, advisory IDs, severity or unknown, upgrade evidence and uncertainty |
| Coverage | Requested scanners, discovered observations, unique lookups, queried, excluded, unresolved, failed, diagnostics |
| Report | Schema version, timestamp, scope, completion status, coverage, findings, errors |

The same package at the same version in ten projects produces one lookup and ten locations. Keep different versions and ecosystems separate. Preserve local display names and versions for troubleshooting. Only the minimal lookup type may enter a package request.

## 4. Discovery strategy

### Scope and safety

1. Locate supported user-level install roots or explicit project roots. Enumerate fixed local volumes only for `--all`. Avoid pseudo-filesystems, network mounts and removable media by default.
2. Apply path exclusions before traversal. Skip VCS internals and avoid following symlinks, junctions and reparse points by default. Deduplicate overlapping roots.
3. Use breadth-first traversal with separate limits for directory and metadata work, total entries, queued paths and depth. Keep explicit `--max-entries` as an all-entry limit. Support direct files only with `--root-only` for selected roots. Report omitted package caches and allow `--include-caches`. Keep nested projects discoverable by default. Record inaccessible roots, malformed metadata, limits reached and permission failures. Never escalate privileges.
4. Prefer resolved lockfiles and installed metadata. Track installed, locked, declared and cached evidence separately. Omit caches by default. A constraint alone cannot establish the installed version.
5. Treat project files as untrusted data. Never evaluate scripts, launch MCP servers, run project hooks, load project plugins or resolve dependencies by installing them. Prefer static metadata. Review any proposed manager subprocess for working-directory, PATH and plugin risks.

### Ecosystem milestones

| Scanner | First reliable evidence | Edge cases and later work |
| --- | --- | --- |
| npm | Installed global package metadata and `package-lock.json` v2/v3 entries | Scoped names, aliases, workspaces, links, nested versions, private registries |
| Python / PyPI | Installed distribution metadata and exact pins in supported requirements files | Normalize names, handle markers and virtualenvs, defer ambiguous URLs, add pipx and uv |
| Go | Explicit module requirements and versioned replacements in `go.mod` | Separate declared from selected versions, skip local replacements, avoid treating `go.sum` as inventory, evaluate installed binary metadata |
| Cargo | `Cargo.lock` registry entries and global install metadata | Distinguish crates.io from git, path and custom registries |
| MCP | Local client configuration with pinned npx or uvx packages | Reuse npm and PyPI lookups. Skip remote endpoints, unpinned commands, secrets and ambiguous wrappers. Never send arguments. |
| Additional JS/Python | pnpm, Yarn, Bun, Poetry and uv lockfiles | Implement independently by format version with documented coverage |
| WinGet applications | Installed application ID and exact version from a reviewed inventory source | Require a reliable mapping to an advisory provider. Report unmapped apps separately. OS components remain out of scope. |

For each scanner publish supported formats, unsupported cases, the provider mapping and synthetic fixtures. A declaration or cached copy must never be presented as proof of active use.

## 5. Online provider and privacy

Use [OSV batch queries](https://google.github.io/osv.dev/post-v1-querybatch/) for initial matches and [advisory details](https://google.github.io/osv.dev/get-v1-vulns/) for analysis. Follow the [OSV schema](https://ossf.github.io/osv-schema/) for affected ranges, withdrawn records and aliases.

- Document the provider hostname and exact payload before the first scan and during installation. A direct connection also reveals the user's IP to the provider. Package names may disclose private work.
- Provide package and directory exclusions, including scoped npm patterns. Apply filters to original and normalized identities before batching. Skip known private or unsupported registry sources by default. Private names cannot always be inferred. Make preview available without creating state.
- Requests contain only the ecosystem, package name and version, or an advisory ID and pagination data as needed. Do not transmit source, absolute paths, usernames, hostnames, registry tokens, environment values, project names, full manifests or MCP settings.
- Use HTTPS with certificate validation. Restrict destinations to approved provider endpoints. Avoid logging payloads or following URLs supplied by project files or advisory descriptions.
- Start with up to 200 unique keys per batch and bounded parallelism. Tune from tests. Check result counts, associate responses with their input slots and follow pagination per query. Deduplicate detail requests in memory.
- Respect rate limits and retry hints. Use timeouts, bounded backoff with jitter and an overall deadline. Retry transient failures only. Handle malformed responses, failed pages and unavailable details explicitly.
- On network failure, surface incomplete coverage and retry at a later scheduled attempt. Never fall back to old findings as if freshly verified. No persistent advisory cache.

**Privacy acceptance test:** capture requests with a local mock provider. Seed fixtures with fake secrets, private names and sentinel paths. Assert exact allowed fields and prove no excluded value appears in URLs, headers, bodies or logs.

## 6. Findings and upgrade advice

1. Check that an advisory applies to the queried ecosystem and package. Ignore withdrawn records. Keep the original advisory ID even when a CVE alias exists. Avoid duplicate rows for verified aliases. A related advisory is not automatically the same issue.
2. Preserve severity source, score and vector when available. Use a validated scorer for supported CVSS versions. Mark missing or conflicting evidence explicitly. Do not convert unknown severity into low risk.
3. Read fixed events for the relevant package and release branch. Respect reintroduced ranges, exclusive limits and last-affected boundaries. Apply ecosystem-specific version ordering and prerelease rules.
4. Compare candidates against **all** matched advisories for the package. Prefer the lowest supported upgrade on the current compatible line. Flag major changes or unresolved constraints. Recheck the candidate online when feasible and disclose any additional version lookup.
5. If a candidate is only an advisory boundary, label it accordingly. Do not promise that a release exists, is compatible or fixes unrelated vulnerabilities. Show “No confirmed fixed version” when evidence is insufficient. Never fabricate a next version or default to latest.
6. For a transitive dependency, identify the parent or lockfile if known. Avoid recommending an unverified direct dependency override. Never run updates.

**Example:** a synthetic package at 1.2.0 is affected by two advisories fixed at 1.2.3 and 1.2.5 on the same branch. Suggest 1.2.5 only if both ranges exclude that candidate and the other checks succeed. When one advisory has no known fix, show partial remediation and the remaining issue.

## 7. Reporting and scheduled mode

### Reports

Terminal output should answer which package, version, project, advisory, severity and potential fix matter. Show a bounded summary grouped by ecosystem, name and version with highest severity first. Keep coverage gaps and remediation limitations visible. Provide full text with `--details` and an expandable source tree with live search in `--interactive` using the same in-memory report. Count a shared version once in search and show all its sources in details. Escape untrusted terminal sequences. Show elapsed time during discovery and percentages only for measurable work within each network stage. Keep progress on terminal stderr and complete versioned JSON on stdout. Path redaction for shareable reports remains a future goal. Notifications should omit private paths and show a short summary plus a way to inspect results.

### Installation and lifecycle

- **Windows:** use a per-user Task Scheduler entry with an absolute executable path and correctly quoted arguments. Test interactive desktop notifications.
- **Linux:** prefer a systemd user timer and service. Evaluate cron as an opt-in fallback. Detect missing notification services or a headless session and expose failures in status.
- Use local time. Propose daily at 09:00, weekly on a chosen weekday, monthly on days 1–28 initially. Document DST, missed runs and laptop sleep. Coalesce missed occurrences into at most one catch-up run.
- Keep installation idempotent. Show the scope and next run. Validate registration before declaring success. Roll back only newly owned artifacts on failure. Prevent overlapping runs with a per-user lock.
- Save `config.toml` and a small `state.json` in platform user directories with restrictive permissions and atomic replacement. Store only preferences, last attempt, last complete run, status and finding fingerprints required for alerts. No advisory database or raw project manifests.
- Identify alerts by ecosystem, package, version and stable advisory identity. Notify on first appearance, reopening or escalation across the threshold. Suppress unchanged repeats. Keep unknown severity visible. Never resolve a finding because its query failed, a scope was excluded or a scan was interrupted.
- Advance delivered-alert state only after successful notification. Preserve the last complete baseline on partial scans. Limit repeated connectivity notices. Verify disable, re-enable and uninstall on each OS.

## 8. Milestones and acceptance criteria

Each milestone is a proposed release boundary. Use small, reviewable pull requests. Check items only after verification.

### M0 — Public foundation

- [x] Publish the project scope, MIT license, contribution guide, conduct expectations, issue and pull request templates, security reporting instructions and handoff.
- [x] Record decisions, privacy boundaries, proposed CLI, verification approach and release gates.
- [x] Obtain the maintainer's go-ahead to start implementation.

### M1 — One-shot CLI · proposed v0.1

- [x] Create the Rust binary crate, lockfile, CLI parsing, data contracts and Windows/Linux checks.
- [x] Build an npm vertical slice with synthetic lockfiles, filters, mock OSV, terminal output and JSON.
- [x] Integrate the live provider behind an explicit online test using public sample packages only.
- [x] Add Python, Go and Cargo support with per-ecosystem fixtures and documented limitations.
- [x] Implement upgrade analysis, severity filters, exclusions, preview and exit statuses.

**Exit gate:** scan a global inventory and a selected project on both platforms. Demonstrate a match, an unknown fix, zero matches and an interrupted batch. Prove excluded names never reach the mock provider.

The exit gate was exercised using isolated synthetic inventories on Linux and Windows. An explicit live test queries public sample data. M1 covers the formats listed in the README, and skipped or unsupported inputs are reported as incomplete. This milestone does not imply exhaustive detection of every installation or advisory format.

### M2 — Wider discovery · proposed v0.2

- [x] Add bounded full-disk traversal, multiple roots and overlap handling.
- [x] Add MCP configuration discovery, then independent pnpm, Yarn, Bun and uv adapters.
- [x] Evaluate WinGet application coverage with a fixture-backed example and defer unsupported products explicitly. See [the evaluation](docs/winget-evaluation.md).

**Exit gate:** a mixed synthetic filesystem with loops, duplicate roots, denied access, private packages and pinned MCP tools terminates predictably and reports accurate coverage.

The fixture suite covers overlap, bounded scans, private sources and pinned MCP configurations on Windows and Linux. The Unix suite additionally covers a symbolic-link loop and a denied directory when permissions are enforceable. Unsupported lockfile formats, local or remote MCP tools and inaccessible inputs remain explicit in the report. The implementation scopes and limits are documented in the README.

### M3 — Monitoring · proposed v0.3

- [x] Implement guided setup, configuration validation and persistent alert fingerprints.
- [x] Add per-user scheduling, notifications, status, pause, resume and removal.
- [x] Test repeat suppression, delivery failure, reopening, incomplete scans and recovery using simulated services.

**Exit gate:** on real Windows and Linux desktop sessions, install twice, trigger a job, confirm one notification for a new finding, rerun unchanged, simulate failure, recover and uninstall without touching unrelated tasks.

Scheduler registration and removal were tested on Windows and Linux. A Windows scheduled scan displayed a popup with two findings. On a Raspberry Pi Wayland session, a notify-send test popup was visually observed through Raspberry Pi Connect and a real systemd job passed repeat suppression and incomplete-scan recovery checks with a public fixture. A process-scoped network namespace blocked network access for a scheduled-run invocation. The OSV error left delivered alerts and the last complete timestamp intact. A subsequent online systemd run succeeded without another notification. The outage test isolated the process rather than disconnecting the host, preserving remote access.

### M4 — Release readiness · 0.x

- [x] Document the 0.x CLI and JSON contract, supported platforms, limitations, privacy, upgrade and removal. No 1.0 compatibility promise is made.
- [x] Build versioned binaries in CI from reviewed tags, with checksums and verification procedure. The v0.2.4 public release artifacts passed checksums and provenance checks. See the [verification guide](docs/releases.md).
- [x] Test clean-machine installation and removal. Fresh hosted Windows and Linux x86-64/ARM64 runners verified the draft artifacts and scheduler lifecycle; graphical desktop testing used existing machines. Package-manager distribution, self-update and remote bootstrap scripts remain deferred.

**Exit gate:** a contributor can reproduce the documented example on a clean host and verify the downloaded artifact. Version v0.2.4 was published at the maintainer?s request with attribution review still open. A 1.0 compatibility promise and code signing remain deferred.

**Status: complete for 0.x release readiness.** The v0.2.3 draft passed release and fresh-runner checks, and both one-shot scripts were exercised with a synthetic preview. Desktop testing used existing sessions. The maintainer published v0.2.4 with the outstanding [license review](docs/license-review.md) documented; Windows signing and a 1.0 promise remain deferred.

The [v0.1.1 release review](docs/release-review.md) records candidate notes and verification evidence. The `v0.1.2` draft is superseded after failure injection exposed a rollback bug. The `v0.1.3` draft contains the fix and passed the real Windows task test. The `v0.2.0` draft adds Windows task-definition snapshots and target-specific toolchain notices; fresh-runner checks, checksums and provenance passed. The [license review](docs/license-review.md) identifies remaining attribution questions. The 1.0 release promise remains open.

## 9. Verification strategy

| Layer | Required scenarios |
| --- | --- |
| Unit | Normalization, ecosystem version ordering, aliases, matching boundaries, unknown severity, multiple fixes, CLI conflicts |
| Fixture | Sanitized lockfiles, malformed files, empty inventories, local replacements, scoped packages and unsupported formats |
| Provider | Mocked pagination, reordered work completion, count mismatch, timeout, 429, 5xx, withdrawn record and missing details |
| End-to-end | Stable JSON, stderr separation, exit codes, redaction, unchanged input, private filters and no state written by one-shot mode |
| Platform | Windows paths with spaces, Linux permissions, junctions, symlinks, network mounts, time changes and notification availability |
| Performance | Measure elapsed time, peak memory, open files and request count on a repeatable synthetic tree before setting budgets |

Once Rust exists, run formatting, Clippy with warnings denied and locked tests on Windows and Linux. Routine tests use fixtures and mocks. Keep live tests optional and isolated from personal inventories. Review dependencies, licenses and privileged workflow changes before release.

## 10. Follow-up work

The current implementation and limitations are documented in the [README](README.md). Maintenance work is tracked in GitHub Issues rather than a second list of stale planning questions:

- [Improve traversal limits for large scans](https://github.com/dongsinhho/radar-cve/issues/1).
- [Make one-shot verification more resilient](https://github.com/dongsinhho/radar-cve/issues/2).
- [Complete third-party attribution review](https://github.com/dongsinhho/radar-cve/issues/3).
- [Expand metadata coverage](https://github.com/dongsinhho/radar-cve/issues/4).
- [Investigate WinGet mapping](https://github.com/dongsinhho/radar-cve/issues/5).

A stable 1.0 compatibility promise, code signing, package-manager distribution and OS-level scanning remain deferred. Unknown-source exclusions, unknown-severity handling and local scheduled reports are implemented as described in the README.
