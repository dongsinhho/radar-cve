# radar-cve handoff

**Current phase:** M4 release candidate verification in progress. `v0.1.2` is a superseded draft, not a published release; `v0.1.3` is being prepared.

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

1. Build and verify the `v0.1.3` draft, its release notes, sources, checksums, attestations and Windows rollback test on the actual MSVC runner.
2. Resolve remaining [third-party license review](docs/license-review.md) items, assess Windows task metadata ownership, and review any 1.0 compatibility promise before publication.
3. Extend formats through focused fixtures as requested.

The README now organizes source builds, one-shot scans, scheduling, privacy and coverage into a user-oriented guide. It identifies `v0.1.1` as a draft and retains the outstanding M4 verification gate.

M4 adds a manual release-candidate workflow for Linux x86-64, Linux ARM64 and Windows MSVC. It validates tag, Cargo version and main ancestry, runs tests, creates provenance attestations and prepares a draft release with checksums. Action references are pinned. The `v0.1.0` draft is superseded: its ARM64 GNU binary requires glibc 2.39 and failed on Debian 12. The `v0.1.1` candidate uses musl for Linux; its [workflow](https://github.com/dongsinhho/radar-cve/actions/runs/50600578293) succeeded for all three targets. Downloaded draft assets passed SHA-256 checks and GitHub CLI attestation verification. The Windows and Linux x86-64 binaries ran a synthetic preview; the ARM64 binary ran preview and a live OSV scan on Debian 12. Those initial hosts were not clean installations. Formatting, Linux tests, Clippy and actionlint passed. The [release guide](docs/releases.md) and [CLI and JSON contract](docs/cli-and-json.md) describe the process and current interface; the contract is not a 1.0 compatibility promise.

Further artifact testing used a freshly installed Debian 13 WSL distribution and a new user: the Linux x86-64 binary ran preview and registered, disabled, enabled and purged a systemd user timer. `libnotify-bin` and `dbus-user-session` were installed, but this environment had no desktop popup verification. The Windows artifact registered, disabled, enabled and purged a Task Scheduler task on the existing Windows host. The ARM64 artifact did the same on the existing Raspberry Pi and `test-notification` returned successfully; the popup was not visually verified in this run. Neither Windows nor ARM64 was tested on a clean host during those lifecycle checks. The Debian WSL distribution and its test user remain installed. Subsequent fresh-runner and desktop checks are recorded below.

On a later attempt, the user supplied a screenshot confirming the `v0.1.1` ARM64 test-notification popup. Orca computer use accessed the Raspberry Pi Connect window. An isolated public lodash fixture was scanned by a systemd job using the downloaded ARM64 artifact: the report was complete and local state recorded two high-severity findings as delivered. A second systemd run succeeded; duplicate suppression was not independently observed in that run. A subsequent fresh fixture run visibly displayed the scheduled finding popup through Raspberry Pi Connect. The schedule, saved test data and temporary files were removed.

The [fresh-runner workflow](https://github.com/dongsinhho/radar-cve/actions/runs/50611908825) downloaded the draft assets, checked SHA-256, ran synthetic previews and installed, disabled, enabled and removed schedules on new GitHub-hosted Windows x86-64 and Linux x86-64/ARM64 runners. These runners are headless; graphical notification verification used the existing Raspberry Pi desktop, and earlier Windows desktop testing used a locally built binary. The first workflow attempt lacked permission to read a draft; the successful workflow requires contents write access for draft access and should only be dispatched by trusted maintainers. Public release and the 1.0 contract review remain open.

The release review adds draft notes and identifies distribution-license materials and Windows task ownership/recovery as unresolved. The CLI/JSON document now states a forward-looking 0.x compatibility policy and schema evolution rules; this policy was added after the v0.1.1 tag and is not a 1.0 promise. A contract test checks incomplete JSON and exit code 2. Linux formatting, Clippy and all offline tests passed; the live OSV test remains opt-in. M4 remains open.

The `v0.1.2` [draft workflow](https://github.com/dongsinhho/radar-cve/actions/runs/50613590885) succeeded and includes a source archive with the tagged project, vendored locked dependencies and license-expression inventory. All four downloaded assets passed checksum and attestation verification; the archive includes the MPL-2.0 dependency source and license, and its vendored metadata resolved offline. The [fresh-runner workflow](https://github.com/dongsinhho/radar-cve/actions/runs/50613991519) passed preview and scheduler lifecycle checks for all three binaries. Windows scheduling checks the task's sole executable action against the previous saved configuration before changing or deleting it, snapshots XML before replacement and attempts restoration on failure. Local Windows GNU checks covered install, update, disable, enable, remove, rejection of a changed action, configuration rollback and manual XML export/import. The restoration failure path had not been injected end to end at that stage. Action matching reduces accidental collisions but does not verify other task properties or prove ownership. The earlier `v0.1.1` draft does not contain these changes. M4 and public release remain open.

An injected failure after updating an actual temporary Windows task exposed a v0.1.2 bug: the open XML backup prevented `schtasks` from reading it. The test task was removed, the draft was marked superseded, and closing the file handle before restoring made the same Windows GNU test pass. The test also checks that the original trigger and action are restored; it is opt-in locally and added to Windows CI and future release workflows. A separate simulated test covers restoration failure reporting. The [license review](docs/license-review.md) found three vendored crates without root license files and further Rust standard-library/musl notice work. Review release notes and all relevant notices before distribution; M4 remains open.

GitHub CI passed on Ubuntu and Windows for commit `55fe05c`. A subsequent action update addresses a Node runtime deprecation warning.

M3 adds interactive or flag-based install, daily/weekly/monthly scheduling, status, enable/disable, uninstall, report and test-notification commands. Windows Task Scheduler and Linux systemd registration were exercised by installing twice, checking status, disabling, enabling and purging the test schedule. A Windows scheduled scan displayed two findings and completed. On an ARM64 Raspberry Pi with an active Wayland desktop, a real systemd job scanned a public lodash fixture, persisted two delivered alerts and produced no notification requests on the unchanged second run. A notify-send test popup was visually observed through Raspberry Pi Connect. A second test ran the same scheduled-run entrypoint as the user in a network namespace with no network, preserving SSH and desktop access. OSV failed, the last complete timestamp and two delivered alerts were preserved, and the subsequent online systemd run completed without duplicate notifications. The scheduled tasks and temporary source were removed. Rust, libnotify-bin and xfce4-notifyd were installed on the Pi for these checks. A 10-second timeout prevents a hung Linux notification client. Simulated-service tests cover notification failure and reappearance. The application has not been installed for ongoing monitoring.

## Keeping this handoff useful

At the end of a substantive session, replace stale status, link the relevant milestone or pull request, record checks actually run and any limitations, then name the next concrete step. Update [PLAN.md](PLAN.md) when decisions change. Keep the handoff short and safe to publish. Use Git history for the full change log.
