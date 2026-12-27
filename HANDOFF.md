# radar-cve handoff

**Current phase:** 0.x maintenance. M0 through M4 are complete for the accepted 0.x release-readiness scope. [v0.2.4](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.4) is the first public release; 1.0 compatibility and code signing are deferred.

## Public release v0.2.10

[v0.2.10](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.10) is public and latest. Tag points to `d0e3120`. The candidate build and [fresh runner verification](https://github.com/dongsinhho/radar-cve/actions/runs/52084651433) passed on Windows x64 and Linux x64 and ARM64. All seven payloads passed checksums and provenance. Windows and Linux x64 artifacts passed live OSV tests with a synthetic fixture. The Windows artifact passed CMD keyboard tests. Helpers on main default to v0.2.10. Tagged helpers default to v0.2.9. Next, monitor one-shot verification.

## Public release v0.2.9

Documentation was reviewed for clarity, including the Windows and Linux one-time commands. The helper scripts retain their existing behavior. Next, review the documentation changes and publish them when ready.

[v0.2.9](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.9) is public and latest. Tag points to `f50b63f`. The candidate build and fresh runner verification passed on Windows x64 and Linux x64 and ARM64. All seven payloads passed checksum and provenance verification. Windows and Linux x64 binaries passed live OSV tests with a synthetic fixture. The Windows artifact passed CMD keyboard tests. Helpers on main default to v0.2.9. Tagged helpers default to v0.2.8. Next, monitor one-shot verification and Windows downloads.

## Native Windows quick start

The [CMD quick start](README.md#windows-command-prompt) invokes Windows PowerShell and the public v0.2.8 helper, which downloads a pinned GitHub CLI temporarily if missing or too old. WSL and GitHub login are optional. Verified a local preview and keyboard navigation in both preview and online modes from CMD with a synthetic fixture and no GitHub credentials. One concurrent verification failed, then passed when run separately. The cause is unconfirmed. Verified missing and incompatible GitHub CLI cases against the public release. Next, monitor verification failures during simultaneous runs.

## Public release v0.2.8

[v0.2.8](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.8) is public and marked latest. The annotated tag points to `fd5a19e`. The [candidate build](https://github.com/dongsinhho/radar-cve/actions/runs/51975524176) and [fresh-runner verification](https://github.com/dongsinhho/radar-cve/actions/runs/51976177347) passed on Windows x64 MSVC and Linux x64 and ARM64 musl, including schedule management. All seven payloads passed SHA-256 and GitHub provenance checks. All 56 project files in the source bundle matched the tag. See the [license review](docs/license-review.md#public-v028-follow-up).

The [optional WSL command](README.md#command-prompt-with-wsl) runs the entire pipeline inside WSL so keystrokes reach the browser. When CMD pipes Windows curl directly into the WSL launcher, the updated helper shows a summary and a retry command. The native Windows browser separately disables QuickEdit and VT input while reading keys and restores the original console input mode on exit.

Formatting, Clippy on both targets, 54 standard Linux tests, 50 standard Windows GNU tests and the public OSV test passed. The downloaded MSVC binary passed navigation, search, Ctrl+C and mode restoration in both input modes under cmd.exe. Both x64 binaries returned four findings for a public lodash fixture. The Linux x64 binary passed the 105,000-file traversal test and both CMD pipeline cases with the updated helper logic.

The helpers on main target v0.2.8. Set `RADAR_CVE_VERSION=v0.2.8` for the scripts in the tagged archive, which still default to v0.2.7. Next, monitor reports from other Windows and WSL terminal hosts.

## Public release v0.2.7

[v0.2.7](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.7) was published. The annotated tag points to `1451210`. The [candidate build](https://github.com/dongsinhho/radar-cve/actions/runs/51961063645) and [fresh-runner tests](https://github.com/dongsinhho/radar-cve/actions/runs/51961575524) passed on Windows x64 MSVC and Linux x64 and ARM64 musl. All seven payloads passed SHA-256 and GitHub provenance checks against the tagged revision. See the [license review](docs/license-review.md#public-v027-follow-up).

The [interactive browser](docs/cli-and-json.md#interactive-tree-and-progress) groups results by source file. Enter expands files or opens a version, typing searches across collapsed branches and Esc restores the prior selection. Progress shows elapsed time, directory counts and per-stage network counters on terminal stderr. Skipped Go replacements now share one reason in the summary.

Checked formatting, Clippy, 54 standard Linux tests, the public OSV test and 50 standard Windows GNU tests. Both downloaded x64 binaries returned four findings for a public lodash fixture. Verified expansion, search, details and exit on Windows and WSL, including piped stdin and progress in WSL. Both Linux runners tested the interactive tree with piped stdin. The Linux x64 binary found nested projects among 105,000 ordinary files by default and returned exit code 2 under a strict 100,000-entry budget. Fresh runners also exercised schedule management.

The one-shot scripts and README demo were updated for v0.2.7. Set `RADAR_CVE_VERSION=v0.2.7` for the scripts in the tagged source archive, which still default to v0.2.6.

## Public release v0.2.6

[v0.2.6](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.6) was published. The annotated tag points to `4f350ca`. The [candidate build](https://github.com/dongsinhho/radar-cve/actions/runs/51952854241) and [draft verification](https://github.com/dongsinhho/radar-cve/actions/runs/51953436948) passed for Windows x64 MSVC and Linux x64 and ARM64 musl. Verified all seven payloads against SHA256SUMS, GitHub attestations and the signing workflow revision. Fresh runners exercised traversal, summary and detail output, and schedule management. The Windows build tested rollback after an injected task update failure.

Both downloaded x64 binaries completed a live OSV scan with the public lodash fixture. In a synthetic tree with 105,000 ordinary files the Linux x64 artifact found both eligible projects by default and returned incomplete status and exit code 2 with an explicit 100,000-entry limit.

The helpers were updated to v0.2.6 after publication. Set `RADAR_CVE_VERSION=v0.2.6` when using the older defaults in the tagged source archive. The README demo showed the terminal summary.

## v0.2.6 terminal views (2026-12-26)

Version v0.2.6 includes both the traversal changes below and a new [terminal summary and browser](docs/cli-and-json.md#terminal-views). The default shows up to five package versions ordered by highest severity, full counts, up to two example errors and two common skip reasons. `scan -i` searches and pages the current in-memory report. `--details` prints unabridged package and diagnostic information. JSON, scan exit codes and scheduled report behavior are independent of terminal formatting.

Formatting and Clippy passed on WSL, including Windows GNU Clippy. Ran 51 standard Linux tests, the live OSV test and 47 standard tests with Windows GNU executables on Windows. The two ignored Windows tests were not run. Verified a live synthetic lodash scan and Linux pseudo-terminal interactions at 40 and 80 columns, including piped input, search, details and NO_COLOR. A native Windows PowerShell terminal preview passed search, row selection, source inspection, back and quit. The large fixture checks bounded output and complete JSON with 100 eligible packages, 100 skipped entries and eight errors.

See the [engineering review](docs/license-review.md#public-v026-follow-up) for dependency changes and verified archive contents.

## v0.2.6 traversal improvements (2026-12-26)

Version v0.2.6 scans each root breadth first, prunes known package cache paths by default and retains nested projects. The automatic budget covers 100,000 directories and matching metadata files plus a separate ceiling of 5,000,000 entries per root. Explicit `--max-entries` still counts every non-excluded entry. The queue limits pending path bytes to 64 MiB. See the [CLI contract](docs/cli-and-json.md#incomplete-scans-and-traversal-limits) for `--root-only`, `--include-caches`, optional JSON fields and scope boundaries. Linked roots are rejected. The walker uses the standard library and removes the walkdir dependency.

Verified with Rust formatting, Linux and Windows GNU Clippy, 45 offline tests and the live public OSV fixture on WSL, 41 standard Windows tests and a Windows junction smoke test. The two ignored Windows tests were not run. On two synthetic WSL trees with four projects and 110,000 ordinary or cached files, the v0.2.5 source build hit the default entry limit. The updated build found all four projects with no traversal errors. The direct-only scan found just the one top-level project. Checked the old-binary exclusion workaround against synthetic caches.

## Public release v0.2.5

[v0.2.5](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.5) was published before v0.2.6. The [candidate build](https://github.com/dongsinhho/radar-cve/actions/runs/51947165285) and [fresh-runner artifact verification](https://github.com/dongsinhho/radar-cve/actions/runs/51947700425) passed for Windows x86-64 and Linux x86-64/ARM64. Verified all seven payloads against SHA256SUMS, checked GitHub provenance and the signed workflow revision, inspected the source/notice archives, and ran preview, Poetry, traversal and scheduler tests. A Windows artifact also completed a live OSV scan of a synthetic lodash fixture.

The v0.2.5 source archive contains helpers from before that release.

## Resume here

Read [PLAN.md](PLAN.md), [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md); inspect the working tree and recent commits before editing. Preserve uncommitted work and keep public documentation in English.

## Decisions to preserve

- Rust CLI for Windows and Linux; public MIT project with community contributions.
- One-shot and scheduled scans. Explicit paths and opt-in full-disk scans; global discovery is bounded to supported locations.
- Internet is required for vulnerability lookups. Discovery is local; send only eligible package names, ecosystems and versions or advisory IDs to OSV. No hosted service, telemetry or vulnerability database.
- Do not execute project-supplied code. Never publish credentials, local inventories, personal paths or MCP configuration. Suggest upgrades only when evidence supports them; never upgrade packages automatically.
- Windows uses per-user Task Scheduler; Linux uses systemd user timers. Task definition snapshots protect against accidental collisions, not malicious processes running as the same user. Schedules installed by v0.1.3 or earlier require removal with the old executable before upgrade.

## Current implementation and verification

The CLI supports preview, JSON, exclusions, severity filters, bounded traversal, incomplete-scan reporting, and supported npm, Python, Go, Cargo and pinned MCP metadata. Windows and Linux scheduled scans, notifications, suppression and recovery were tested with synthetic fixtures; a Raspberry Pi desktop displayed a scheduled finding notification. Full limitations are in the [README](README.md).

The v0.2.4 [release workflow](https://github.com/dongsinhho/radar-cve/actions/runs/50631587678) and [fresh-runner checks](https://github.com/dongsinhho/radar-cve/actions/runs/50632023538) passed for Windows x86-64 and Linux x86-64/ARM64. Seven downloaded assets passed checksum and provenance checks. Release artifacts include source, dependency materials and target-specific notices; the engineering review records the published source and target notice evidence.

One-shot scripts on `main` download public assets without GitHub login and verify provenance. On Linux, an old or missing GitHub CLI triggers a temporary pinned CLI download with checksum verification. A no-token WSL preview passed with `gh` 2.46; ARM64 fallback verified the CLI and artifact and reported an intentionally missing test path. A previous immutable-URL run stalled at provenance verification and raw `main` returned stale cache. The Linux helper now bounds downloads and provenance verification; it fails closed with a timeout message. A no-token WSL preview and a simulated verification timeout passed. The Windows helper also passed a no-token preview. The immutable v0.2.4 source archive contains earlier helper scripts.

The README now starts with a one-command Linux preview and an illustrative GIF reconstructed from a synthetic public lodash fixture. Rust formatting, clippy and tests passed on WSL (the network-dependent test remained ignored).

## Contributor PR review (2026-12-24)

Reviewed PRs #9 (7ec6899), #10 (b89dc5b), and #11 (63406d5), then posted changes-requested reviews. PR #10 puts traversal-limit diagnostics in `skipped` although current output uses `errors`; reproduced with a synthetic preview fixture and exit code 2. PR #9 describes manual verification but does not cover the actual one-shot helper rate-limit and prerequisite behavior requested by #7. PR #11 adds useful offline tests, but its count assertions do not fully check both grouped reasons or exact JSON entries. PR #11 passed `cargo fmt`, clippy, and `cargo test` on WSL (one live OSV test ignored). The original fork workflows required approval. The corrected maintainer changes were validated on main.

## Maintainer follow-up (2026-12-26)

The maintainer integrated and corrected contributor work from PRs #9, #10 and #11. The troubleshooting guide distinguishes manual verification from the anonymous helpers. Traversal examples report the budget in `errors`, and CLI tests check exact grouped counts and JSON entries.

The scan now avoids canonicalizing unrelated files and reports the affected root and budget. A synthetic 512-file test checks incomplete status and explicit pruning. The Poetry 2.1 adapter keeps unknown registry origins opt-in, skips unsupported sources and reports lock evidence. Other unsupported cases retain incomplete reporting.

Both public-release helpers now bound provenance verification. The guide explains the independent script and release pins. The one-shot workflow exercises missing and old GitHub CLI on native Linux x86-64/ARM64 and anonymous verification on Windows.

The v0.2.4 engineering attribution review records verified source and toolchain notices. The WinGet evaluation records fixture coverage and does not enable automatic matching. Future format adapters and WinGet integration require their own evidence and scope.

Issues #1 through #8 and contributor PRs #9 through #11 were closed after publishing the corrected changes on main. The contribution is credited in commit `c2e2c95`. The public v0.2.4 release notes now distinguish the current helpers from the older tagged source scripts.

The [public helper workflow](https://github.com/dongsinhho/radar-cve/actions/runs/51944064374) passed on native Linux x86-64 and ARM64 and Windows. WSL formatting, Clippy, tests, the live OSV fixture, and a simulated verification timeout passed. The [Rust workflow](https://github.com/dongsinhho/radar-cve/actions/runs/51944064472) records platform tests, including Windows Task Scheduler rollback.

Use Git history for earlier milestone details. At the end of substantive work update this handoff with verified state, blockers and the next action; update PLAN when product decisions change.
