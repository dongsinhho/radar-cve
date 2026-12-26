# radar-cve

A Rust command-line tool that checks developer dependencies for known vulnerabilities, shows where they were found, and suggests a version to consider when the advisory data supports one.

Scan once or schedule desktop alerts on Windows and Linux. Discovery runs locally; online checks query OSV and require Internet access.

![Interactive terminal scan showing source expansion, live search and advisory details for lodash](docs/media/scan-demo.gif)

*Illustrative reconstruction from a scan of a public lodash fixture. Advisory data can change.*

Try a local preview of the current directory. Each helper downloads and verifies the binary for its platform. Review the [Windows](scripts/scan-once.ps1) or [Linux](scripts/scan-once.sh) script before running it.

**Windows Command Prompt (CMD)** uses Windows PowerShell. No WSL or GitHub login is required.

```cmd
powershell.exe -NoProfile -Command "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/dongsinhho/radar-cve/main/scripts/scan-once.ps1))) . --preview"
```

**Linux or a WSL shell**

```sh
curl -fsSL https://raw.githubusercontent.com/dongsinhho/radar-cve/main/scripts/scan-once.sh | bash -s -- . --preview
```

Replace `--preview` with `-i` to [browse vulnerability findings](#reading-the-terminal-report), or use `--preview -i` to explore the local inventory. Online checks send package names, ecosystems and versions to OSV, which also sees your IP address.

**Status: early development.** One-shot scanning and scheduled monitoring are implemented for Windows and Linux. Version `v0.2.9` is the latest public release. Fresh runner checks and desktop tests have been performed. The accepted 0.x release-readiness scope is complete; the [engineering attribution review](docs/license-review.md) records the public release evidence. A 1.0 compatibility commitment remains open. See [HANDOFF.md](HANDOFF.md) for the verified state and [PLAN.md](PLAN.md) for the roadmap.

## Run a downloaded binary

Download the asset for your platform and `SHA256SUMS` from [GitHub Releases](https://github.com/dongsinhho/radar-cve/releases), verify its checksum and provenance using the [release guide](docs/releases.md), then run it directly. No Rust installation is needed.

Windows Command Prompt or PowerShell (replace the filename with the downloaded asset):

```powershell
.\radar-cve-v0.2.9-x86_64-pc-windows-msvc.exe scan --preview
.\radar-cve-v0.2.9-x86_64-pc-windows-msvc.exe scan C:\projects\my-project
```

Linux:

```sh
chmod +x ./radar-cve-v0.2.9-x86_64-unknown-linux-musl
./radar-cve-v0.2.9-x86_64-unknown-linux-musl scan --preview
./radar-cve-v0.2.9-x86_64-unknown-linux-musl scan ./my-project
```

Omit the project path to inspect supported global locations, or use `scan --all` to include eligible local disks. A real scan sends package names and versions to OSV; preview stays local.

For a one-time run, download [scan-once.sh](scripts/scan-once.sh) on Linux or [scan-once.ps1](scripts/scan-once.ps1) on Windows and run `bash scan-once.sh ./my-project` or `./scan-once.ps1 C:\projects\my-project`. Linux needs `curl`, Python 3, `tar`, `timeout` and `sha256sum`; if GitHub CLI is missing or too old, the script downloads a temporary pinned copy and checks its SHA-256. Windows downloads a pinned, checksum-verified GitHub CLI temporarily when one with attestation support is unavailable. The scripts download a public release, verify checksum and provenance, run the scan, and remove temporary files. No GitHub login is required; anonymous GitHub API rate limits apply. They default to `v0.2.9`; set `RADAR_CVE_VERSION` to select another public release. Draft releases are not supported. Review scripts before running downloaded code. See [one-shot troubleshooting](docs/releases.md#troubleshooting-one-shot-verification) for timeouts, cached scripts and rate limits.

### Windows Command Prompt

Run an interactive scan from CMD with the native Windows x64 executable. The helper invokes GitHub CLI for verification and removes the temporary executable when you exit.

```cmd
powershell.exe -NoProfile -Command "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/dongsinhho/radar-cve/main/scripts/scan-once.ps1))) . -i"
```

If you already have the verified executable, run `radar-cve-v0.2.9-x86_64-pc-windows-msvc.exe scan . -i` directly from its directory.

### Linux and PowerShell

For a one-time scan on Linux, run the following command.

```sh
curl -fsSL https://raw.githubusercontent.com/dongsinhho/radar-cve/main/scripts/scan-once.sh | bash -s -- .
```

Or in Windows PowerShell:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/dongsinhho/radar-cve/main/scripts/scan-once.ps1))) .
```

### Command Prompt with WSL

Use this optional command to run the Linux binary from CMD. For the Windows binary, use [Windows Command Prompt](#windows-command-prompt) above. Keep the double quotes around both commands so WSL can receive keystrokes.

```cmd
wsl.exe -e bash -c "curl -fsSL https://raw.githubusercontent.com/dongsinhho/radar-cve/main/scripts/scan-once.sh | bash -s -- . -i"
```

This uses the Linux binary in the current directory's WSL mount. Add `--preview` before the closing quote for a local preview. For native Windows scanning, run the [Windows executable](#run-a-downloaded-binary) with `scan . -i`.

## Build from source

- Windows or Linux and an Internet connection for vulnerability checks.
- A current stable [Rust toolchain](https://www.rust-lang.org/tools/install) to build from source.
- The Windows MSVC release binary dynamically depends on the Microsoft Visual C++ runtime. If it is missing, install a sufficiently recent [Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/) for x64.
- For scheduled desktop alerts: an interactive Windows session, or a Linux desktop with a systemd user session, `notify-send`, and a running notification service.

Clone the repository and build:

```sh
git clone https://github.com/dongsinhho/radar-cve.git
cd radar-cve
cargo build --locked --release
```

The executable is `target/release/radar-cve` on Linux and `target\release\radar-cve.exe` on Windows. Put it on your `PATH`, or use its full path in the examples below. PowerShell requires `./` or `.\` when running an executable in the current directory. For scheduled monitoring, keep the executable at a permanent path: the scheduler uses that path. You can also run commands from the checkout with `cargo run -- <command>`.

Download public binaries from [GitHub Releases](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.9). See the [release guide](docs/releases.md) for verification. Candidate releases include source and third-party license materials, with separate target-specific toolchain notice archives.

## Scan once

Start with a local preview to inspect the inventory before sharing package names:

```sh
radar-cve scan --preview                 # supported global locations
radar-cve scan ./my-project --preview    # a project or workspace
radar-cve scan --all --preview           # eligible disks and global locations
```

Remove `--preview` to run an online vulnerability scan.

```sh
radar-cve scan
radar-cve scan ./my-project
radar-cve scan --all
```

You can provide multiple project paths. Full-disk discovery is opt-in, can take time and may encounter inaccessible directories. Windows selects fixed drives and Linux selects the filesystem types listed below, which can include removable media. The walker skips symlinks and filesystem boundaries.

### Scanning a large workspace

Scan a project directory or pass several paths. For a large workspace, start with a local preview and check the selected scope.

```sh
radar-cve scan ./api ./web --preview
radar-cve scan ./api ./web --root-only --preview
radar-cve scan . --preview --exclude-dir 'vendor'
```

The scanner visits shallower directories first, omits [known package caches](docs/cli-and-json.md#incomplete-scans-and-traversal-limits) and still finds nested projects. The default budget counts directories and relevant metadata separately from ordinary files. To check only files directly in the given folders, use `--root-only`. Use `--include-caches` with a recursive scan to include cached copies.

Useful options can be combined:

```sh
radar-cve scan ./my-project --only npm,pip --severity high
radar-cve scan ./my-project --exclude-package 'private-*' --exclude-dir 'vendor'
radar-cve scan ./my-project --json
radar-cve scan --help
```

`--only` accepts `npm`, `pip`, `go`, `cargo` and `mcp`. Exclusion options can be repeated and accept glob patterns. Unknown registry origins are skipped by default; `--include-unknown-source` opts in to sending them to OSV. Unknown severity remains visible even with a severity filter. JSON goes to standard output, while progress goes to standard error.

Skipped entries are summarized by reason. Add `--show-skipped` to print each entry or use `--json` for the complete list. Traversal defaults to depth 32. Use `--max-depth` to change it or `--max-entries` to set a strict entry count per root (up to 5,000,000). Limits or access errors make the scan incomplete. See the [traversal example](docs/cli-and-json.md#incomplete-scans-and-traversal-limits).

Exit codes: **0** means no findings above the filter, **1** means findings were reported, **2** means incomplete coverage or skipped inputs (takes precedence over findings), and **3** means invalid arguments or configuration. Preview cannot determine vulnerability status.

### Reading the terminal report

The summary shows up to five package versions, highest risk first. **SCAN INCOMPLETE** means there are gaps even if the table is empty. **Candidate** is an upgrade to verify. **Review** means no candidate was confirmed. A preview lists eligible inputs without checking vulnerabilities.

```sh
radar-cve scan ./my-project -i                  # browse one scan
radar-cve scan ./my-project --preview --details # inspect every eligible input locally
```

Longer scans show elapsed time and progress for the current stage. In `-i`, move with the arrow keys and press Enter to expand a source file or inspect a package. Type `lodash` or a CVE directly to search all sources, including collapsed branches. Esc goes back or clears the search. Ctrl+C exits the browser. Browsing uses the results already in memory.

Use `--details` for complete text or `--json` for automation. See the [terminal guide](docs/cli-and-json.md#terminal-views) for an example.

## Schedule scans and alerts

Run `radar-cve install` for guided setup, or configure it with flags. Examples use local time:

```sh
radar-cve install --daily --at 09:00 --ack-network
radar-cve install --weekly --day monday --at 09:00 --path ./my-project --ack-network
radar-cve install --monthly --day 1 --at 09:00 --all --ack-network
```

Without `--path` or `--all`, monitoring scans supported global locations. Repeat `--path` for multiple roots. `--ack-network` acknowledges that package names, ecosystems and versions are sent to OSV. Scheduled notifications default to `high` severity; use `--severity` to change the threshold. Run `radar-cve install --help` for exclusions and other options.

```sh
radar-cve test-notification   # check desktop delivery
radar-cve status              # inspect the schedule and last attempt
radar-cve report              # show the last scheduled report
radar-cve schedule disable    # pause
radar-cve schedule enable     # resume
radar-cve uninstall           # remove the schedule; retain saved data
radar-cve uninstall --purge   # remove the schedule and saved data
```

Windows uses an interactive per-user Task Scheduler task and a message box. Linux uses a systemd user timer and `notify-send`; a persistent timer can catch a missed run. Missed-run and daylight-saving behavior follows the platform scheduler. Alerts omit paths. Unchanged findings are suppressed; failed or incomplete scans preserve existing alert state. The local report contains package names and paths, and the per-user state retains hashed identifiers.

On Windows, radar-cve records a local snapshot of the registered task and refuses to modify a task whose definition no longer matches it. This prevents accidental changes to a different task; it is not a security boundary against another process running as the same user. When upgrading a schedule installed by v0.1.3 or earlier, use the old executable to run `uninstall`, then install the new version. Saved data is retained unless `--purge` is used.

## Coverage and limitations

The scanner reads npm lockfile versions 2 and 3, pnpm v9, Yarn v1, Bun text lockfiles v0/v1, uv lockfiles v1, Poetry lockfiles v2.1, exact pins from requirements.txt, Go module requirements and crates.io Cargo.lock records. MCP discovery recognizes pinned npx and uvx packages in supported JSON and Codex TOML configurations. These are declarations or lock records, not proof that a package is installed or active.

Global discovery checks common npm directories, Python distribution metadata in standard user and system locations, uv tools, Cargo install metadata, Go binaries in GOBIN or the first GOPATH, and common MCP configuration paths. It does not find every runtime manager or virtual environment. Provide other project or environment paths explicitly.

Poetry records without an explicit public PyPI source are either treated as unknown (when no source is recorded) or skipped (for explicit unsupported sources). Poetry records describe locked candidates across groups and markers.

Unsupported or skipped inputs include linked npm packages, local Go replacements, Python markers, requirement includes and editable installs, custom registries, remote or unpinned MCP servers, Yarn Berry and binary Bun locks. Go module requirements do not establish the selected dependency graph. Skips and errors make the scan incomplete. WinGet matching is [evaluated but not implemented](docs/winget-evaluation.md); OS-level vulnerability scanning is deferred.

Linux `--all` selects ext2, ext3, ext4, xfs, btrfs, zfs, f2fs, ntfs, ntfs3, vfat, exfat and overlay mounts. Other mount types, including network filesystems, are not selected automatically. The JSON report lists selected roots.

A suggested upgrade is an advisory boundary that had no OSV matches when checked. It does not guarantee that the version exists, is compatible, or is safe from unknown issues. Python versions use PEP 440 ordering; npm, Go and Cargo use semantic version ordering. Unsupported ordering yields no recommendation. CVSS v3 base vectors and provider severity labels are supported; other severity information can remain unknown. The tool never upgrades packages.

## Privacy

Discovery and reporting run locally. For an online scan, OSV receives package names, ecosystems, exact versions and the caller's network address; advisory IDs may also be queried. A package name can reveal private information. Use preview and exclusions before scanning. Source files, local paths, credentials and MCP configuration contents are not sent to OSV.

There is no hosted radar-cve service, vulnerability database, account or telemetry. Scheduled mode stores per-user configuration, alert state and the latest report locally.

## Contributing

Contributions are welcome under the [MIT license](LICENSE). Read the [contribution guide](CONTRIBUTING.md), [code of conduct](CODE_OF_CONDUCT.md), [plan](PLAN.md), and [CLI and JSON contract](docs/cli-and-json.md). Open an [issue](https://github.com/dongsinhho/radar-cve/issues/new/choose), join [Discussions](https://github.com/dongsinhho/radar-cve/discussions), or [report a security concern privately](SECURITY.md).
