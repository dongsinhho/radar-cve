# radar-cve handoff

**Current phase:** M4 release preparation in progress. No tag, draft release or binary release has been published.

## Resume here

1. Read [PLAN.md](PLAN.md) for decisions and acceptance criteria. Check [README.md](README.md) for the public promise.
2. Run `git status --short --branch` and `git log -5 --oneline`. Compare the current tree and open pull requests with this summary. Preserve uncommitted work.
3. If the maintainer requests planning only, stay in documentation. A subsequent explicit request to implement is sufficient to proceed.

## Decisions to preserve

- Use the name `radar-cve`. Build in Rust for Windows and Linux. Keep the project public, MIT-licensed and contributor-friendly.
- Offer one-shot global, directory and opt-in full-disk scans. Add daily, weekly and monthly scheduling with native alerts later.
- Internet is required. Discover locally, exclude private data before requests and query online advisory providers. No vulnerability database, mirror, always-on daemon, analytics or hosted backend.
- Recommend upgrade versions where evidence supports them. Leave package changes to the user.
- Defer OS-level scanning. Docker can be proposed by contributors. Treat WinGet applications separately from OS vulnerability coverage.

## Current work and verification

The CLI queries OSV in batches with pagination, supports preview, exclusions, JSON, severity filtering and reports incomplete coverage. Unknown registry origins are omitted unless explicitly enabled. It reports advisory boundaries and queries OSV again for potential upgrade versions. Python candidates use PEP 440 and the remaining supported ecosystems use semantic version ordering. It supports CVSS v3 base vectors and provider severity labels.

M1 was verified with isolated global and project fixtures on Linux and Windows, a live OSV query using public package data, unit and CLI tests, formatting and Clippy. Mocked tests cover private exclusions, pagination, interrupted pages, zero matches, unknown fixes and a verified candidate. Windows tests used a MinGW cross-build executed on Windows. Ubuntu WSL has Rust and a MinGW cross compiler installed.

M2 adds bounded `scan --all` on eligible local volumes, duplicate-root handling, MCP configuration discovery, pnpm v9, Yarn v1, Bun text v0/v1, uv v1 and uv tool environment discovery. Unknown origins remain excluded by default. OSV receives no configuration contents or paths. The WinGet mapping assessment and fixture are in [docs/winget-evaluation.md](docs/winget-evaluation.md). WinGet and NVD integration are deferred.

Verification used synthetic fixtures, bounded full-volume discovery and direct execution of cross-compiled Windows test binaries. Linux passed 23 offline tests and Windows passed 22, plus an opt-in public OSV test was run in M1. Unix-only tests cover symlink loops and denied permissions. Formatting and Clippy passed. No full scan of the user's machine was performed.

Coverage remains limited to documented metadata formats and common global locations. Yarn Berry, binary Bun locks and unsupported versions, Python markers and editable installs, npm links, local Go replacements, custom registries and remote or unpinned MCP servers are not checked. Encountering these makes the scan incomplete. Linux selects only the documented filesystem types and can include removable media. CVSS versions other than v3 can remain unknown. Upgrade candidates do not prove release availability or compatibility. Keep real inventories and credentials out of commits.

Repository settings to preserve are public visibility, default branch `main`, Issues, Discussions, forks and private vulnerability reports. Check the [repository](https://github.com/dongsinhho/radar-cve) for live settings and current work.

## Next work when implementation is requested

1. Review the M4 changes and run the release workflow against a reviewed version tag on main. Confirm runner support, attestation generation, draft assets and checksum verification on GitHub.
2. Test actual downloaded draft assets on clean Windows, Linux x86-64 and Linux ARM64 hosts, including scheduled notification and removal. Verify provenance with GitHub CLI. Publish only after the release is reviewed.
3. Review scheduler ownership, Windows task recovery, dependency licenses and privacy behavior before release. Extend formats through focused fixtures.

M4 adds a manual release-candidate workflow for Linux x86-64, Linux ARM64 and Windows MSVC. It validates tag, Cargo version and main ancestry, runs tests, creates provenance attestations and prepares a draft release with checksums. Action references are pinned. Local verification passed Linux tests, Clippy, formatting, actionlint and cargo package verification. Two JSON contract tests passed on both Linux and cross-compiled Windows. Local Linux and Windows GNU release binaries ran the preview fixture, and their sample SHA-256 checksums verified. Those binaries are not release artifacts. The release workflow has not been run on GitHub, and its MSVC/ARM64 assets, attestations and clean-host checks do not exist yet. The [release guide](docs/releases.md) and [CLI and JSON contract](docs/cli-and-json.md) describe the intended process and current interface. The contract is not a 1.0 compatibility promise. No tag was created.

GitHub CI passed on Ubuntu and Windows for commit `55fe05c`. A subsequent action update addresses a Node runtime deprecation warning. The release-candidate workflow still requires an actual tagged run before its behavior is considered verified.

M3 adds interactive or flag-based install, daily/weekly/monthly scheduling, status, enable/disable, uninstall, report and test-notification commands. Windows Task Scheduler and Linux systemd registration were exercised by installing twice, checking status, disabling, enabling and purging the test schedule. A Windows scheduled scan displayed two findings and completed. On an ARM64 Raspberry Pi with an active Wayland desktop, a real systemd job scanned a public lodash fixture, persisted two delivered alerts and produced no notification requests on the unchanged second run. A notify-send test popup was visually observed through Raspberry Pi Connect. A second test ran the same scheduled-run entrypoint as the user in a network namespace with no network, preserving SSH and desktop access. OSV failed, the last complete timestamp and two delivered alerts were preserved, and the subsequent online systemd run completed without duplicate notifications. The scheduled tasks and temporary source were removed. Rust, libnotify-bin and xfce4-notifyd were installed on the Pi for these checks. A 10-second timeout prevents a hung Linux notification client. Simulated-service tests cover notification failure and reappearance. The application has not been installed for ongoing monitoring.

## Keeping this handoff useful

At the end of a substantive session, replace stale status, link the relevant milestone or pull request, record checks actually run and any limitations, then name the next concrete step. Update [PLAN.md](PLAN.md) when decisions change. Keep the handoff short and safe to publish. Use Git history for the full change log.
