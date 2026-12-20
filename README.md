# radar-cve

A Rust CLI for developers who want to know **which dependencies are affected, where they appear, and which version to consider next**.

**Early development.** The CLI scans supported npm, Python, Go, Cargo and MCP metadata through OSV. Scheduled monitoring is available for testing on Windows and Linux.

Run `radar-cve install` for interactive setup, or for example `radar-cve install --weekly --day monday --at 09:00 --path /absolute/project --ack-network`. Without a path, installation monitors global locations. Use `--all` for all eligible local disks. The executable must remain at its installed path.

Use `radar-cve status` to inspect the schedule and last attempt, `radar-cve test-notification` to test the desktop, `radar-cve report` for the last local report, `radar-cve schedule disable` and `radar-cve schedule enable` to pause and resume. `radar-cve uninstall` removes the scheduler entry and keeps saved data. Add `--purge` to delete configuration, state and report. Linux uses a systemd user timer and requires `notify-send` and an active graphical notification service. Windows uses an interactive per-user task and a message box.

Schedules use local time. Linux uses systemd's persistent timer for a missed run. Windows uses Task Scheduler and runs only during an interactive user session. Missed-run and daylight-saving behavior follows the platform scheduler. The local report includes package names and paths. The state contains hashed identifiers and is kept in the per-user configuration directory. Notifications omit paths. A failed or incomplete scan preserves existing alert state.

With a current stable Rust toolchain, run `cargo build --locked --release` to build the CLI. Run `cargo run -- scan ./workspace --preview` to inspect eligible packages locally. Run `cargo run -- scan ./workspace` to query OSV, or omit the path for supported global locations. Add `--json` for structured output, `--only npm,pip,go,cargo` to select ecosystems, and repeat `--exclude-package 'pattern'` or `--exclude-dir 'pattern'` to exclude names and directories. Packages with an unknown registry source are skipped unless `--include-unknown-source` is explicitly set. Review the preview and skipped entries before sending names to OSV.

The scanner reads npm lockfile versions 2 and 3, pnpm v9, Yarn v1, Bun text lockfiles v0/v1, uv lockfiles v1, exact pins from requirements.txt, Go module requirements and crates.io Cargo.lock records. MCP discovery recognizes pinned npx and uvx packages in supported JSON and Codex TOML configurations. Local replacements, linked packages, remote MCP servers, unpinned commands, custom registries and other formats are skipped. A lockfile, MCP configuration or go.mod is evidence of a declaration or lock, not proof that the package is installed or active. Skips and errors make a scan incomplete.

Use `cargo run -- scan --all --preview` to inspect eligible local disks and global locations. Windows selects fixed drives. On Linux the supported mounted filesystem types are ext2, ext3, ext4, xfs, btrfs, zfs, f2fs, ntfs, ntfs3, vfat, exfat and overlay. Other mount types, including network filesystems, are not selected automatically. The JSON report lists the selected roots. A supported filesystem on removable media may be included on Linux. Symlinks and filesystem boundaries are not followed. Traversal is limited by default to 100,000 entries and depth 32 per root. Adjust these with `--max-entries` and `--max-depth`. Reaching a limit or encountering a permission error makes the report incomplete. The full-disk scan can take time and access many directories.

Global discovery checks common npm directories, Python distribution metadata in standard user and system locations, uv's tool directory, Cargo's install metadata, and Go binaries in the configured GOBIN or first GOPATH. It also checks common MCP configuration paths. It does not search every runtime manager or virtual environment. Add project or environment paths explicitly when they are elsewhere. Go module requirements are minimum declarations and do not establish the selected dependency graph. Python markers, requirement includes and editable installs are reported as unsupported. npm links and local Go replacements require manual review.

OSV receives ecosystem, name and version plus the network address of the caller. Advisory fixed boundaries are displayed as context. A suggested version is an advisory boundary that produced no OSV matches at query time. It does not guarantee that the release exists, is compatible or is safe against unknown vulnerabilities. Python candidates are ordered using PEP 440 and npm, Go and Cargo candidates using semantic version ordering. Unsupported ordering produces no recommendation. CVSS v3 base vectors and provider severity labels are supported. Other severity information may remain unknown.

Exit code 0 means the requested scan completed without findings above the filter. Code 1 means findings were reported. Code 2 indicates skipped inputs or an incomplete scan and takes precedence over findings. Code 3 indicates invalid arguments or configuration. A preview does not establish whether anything is vulnerable.

| Goal | Proposed command |
| --- | --- |
| Check globally installed tools once | `radar-cve scan` |
| Check a project or workspace | `radar-cve scan ./workspace` |
| Find projects across local disks and include global packages | `radar-cve scan --all` |
| Schedule a weekly check with desktop alerts | `radar-cve install --weekly --day monday --at 09:00` |

The first targets are Windows and Linux. WinGet application matching has been evaluated and is not implemented. See the [evaluation](docs/winget-evaluation.md). The scanner suggests upgrades and leaves changes to the developer.

## What leaves your machine?

Discovery and reporting run locally. **Internet access is required** for advisory lookups. The proposed OSV integration sends package names, ecosystems and exact versions, then looks up advisory IDs. Even a package name can disclose a private project. The design includes exclusions and a local preview before sharing inventory. It excludes source files, file paths, credentials and MCP configuration from requests.

There is no hosted radar-cve service, local vulnerability database, account or telemetry. Scheduled mode will retain a small local configuration and alert history.

## Join the project

- Read the [implementation plan](PLAN.md) and [current handoff](HANDOFF.md).
- Suggest a use case in [Discussions](https://github.com/dongsinhho/radar-cve/discussions) or [open an issue](https://github.com/dongsinhho/radar-cve/issues/new/choose).
- See [how to contribute](CONTRIBUTING.md) for small first tasks, review expectations and the [code of conduct](CODE_OF_CONDUCT.md).
- [Report a security concern privately](SECURITY.md).

Contributions are welcome under the [MIT license](LICENSE).

The [CLI and JSON contract](docs/cli-and-json.md) describes the current interface. [Release preparation and verification](docs/releases.md) documents the draft release process. No binary release has been published yet.
