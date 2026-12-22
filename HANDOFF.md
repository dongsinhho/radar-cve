# radar-cve handoff

**Current phase:** 0.x maintenance. M0?M4 are complete for the accepted 0.x release-readiness scope. [v0.2.4](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.4) is the first public release; 1.0 compatibility and code signing are deferred.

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

The v0.2.4 [release workflow](https://github.com/dongsinhho/radar-cve/actions/runs/50631587678) and [fresh-runner checks](https://github.com/dongsinhho/radar-cve/actions/runs/50632023538) passed for Windows x86-64 and Linux x86-64/ARM64. Seven downloaded assets passed checksum and provenance checks. Release artifacts include source, dependency materials and target-specific notices; attribution review remains open despite the maintainer's explicit request to publish.

One-shot scripts on `main` download public assets without GitHub login and verify provenance. On Linux, an old or missing GitHub CLI triggers a temporary pinned CLI download with checksum verification. A no-token WSL preview passed with `gh` 2.46; ARM64 fallback verified the CLI and artifact and reported an intentionally missing test path. A previous immutable-URL run stalled at provenance verification and raw `main` returned stale cache. The Linux helper now bounds downloads and provenance verification; it fails closed with a timeout message. A no-token WSL preview and a simulated verification timeout passed. The Windows helper also passed a no-token preview. The immutable v0.2.4 source archive contains earlier helper scripts.

The README now starts with a one-command Linux preview and an illustrative GIF reconstructed from a synthetic public lodash fixture. Rust formatting, clippy and tests passed on WSL (the network-dependent test remained ignored).

## Open work

- [Large-scan traversal limits](https://github.com/dongsinhho/radar-cve/issues/1): v0.2.4 reports incomplete coverage and suggests narrower paths or a higher limit; the broader user experience remains open.
- [One-shot timeout and cache resilience](https://github.com/dongsinhho/radar-cve/issues/2): Linux timeouts are implemented; cache resilience and broader verification remain open.
- [Third-party license and attribution review](https://github.com/dongsinhho/radar-cve/issues/3); see [license review](docs/license-review.md).
- [Additional metadata coverage](https://github.com/dongsinhho/radar-cve/issues/4) and [WinGet mapping](https://github.com/dongsinhho/radar-cve/issues/5).

Three contributor-friendly issues are open: [skipped-entry tests](https://github.com/dongsinhho/radar-cve/issues/6), [one-shot troubleshooting](https://github.com/dongsinhho/radar-cve/issues/7), and [incomplete-scan example](https://github.com/dongsinhho/radar-cve/issues/8). Next, monitor contributor questions and continue the open work above.

Use Git history for earlier milestone details. At the end of substantive work update this handoff with verified state, blockers and the next action; update PLAN when product decisions change.
