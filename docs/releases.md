# Release preparation

The following describes the candidate pipeline for maintainers and the verification procedure for downloaded releases.

## Prepare a draft

1. Review the release commit on `main`. Run the checks in [CONTRIBUTING.md](../CONTRIBUTING.md) and review dependency licenses and changes.
2. Set the version in `Cargo.toml`, update `Cargo.lock` and prepare release notes. The version and tag must match.
3. Create and push a reviewed tag such as `v0.1.0`. Run the **Build release candidate** workflow from `main` and supply the existing tag. The workflow rejects tags that do not match the package version or are not ancestors of `main`.
4. The workflow tests and builds Linux x86-64 and ARM64 using musl, plus Windows x86-64, on native GitHub-hosted runners. It creates build provenance attestations for each binary and notice archive, and a draft GitHub release with SHA-256 checksums. The source-materials job prepares an archive of the tagged project source, vendored locked dependencies and an inventory of upstream license expressions. Each target's notice archive includes Rust standard-library attribution and license texts from its build toolchain; Linux archives also include the build runner's musl package copyright file. Review the generated artifacts and applicable notices before distributing any candidate.
5. Download the draft assets on clean test hosts, verify them, exercise preview, scheduling, notifications and removal, and inspect the generated release and provenance. Publish the draft only after review. Deleting or moving tags and publishing a release require normal maintainer judgment.

Workflow dispatch has repository write access in its final job. Only trusted maintainers should run it. Review workflow changes and pin action revisions before creating a tag.

## Verify a downloaded candidate

Obtain the binary and `SHA256SUMS` from the same draft or release. On Linux, from the directory containing the downloaded files, verify the relevant line:

```sh
grep '  radar-cve-v0.1.1-x86_64-unknown-linux-musl$' SHA256SUMS | sha256sum --check
gh attestation verify radar-cve-v0.1.1-x86_64-unknown-linux-musl -R dongsinhho/radar-cve
```

On Windows PowerShell, compare the result of `Get-FileHash -Algorithm SHA256 .\radar-cve-v0.1.1-x86_64-pc-windows-msvc.exe` against the corresponding line in `SHA256SUMS`, then run:

```powershell
gh attestation verify .\radar-cve-v0.1.1-x86_64-pc-windows-msvc.exe -R dongsinhho/radar-cve
```

Replace names with the actual version and target. Checksums detect mismatches but do not independently authenticate a release. Verify provenance using GitHub CLI and check that the repository and workflow identity match expectations. Provenance does not establish that the source or its dependencies are safe. See [GitHub's attestation guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

Linux musl binaries are statically linked, although kernel and architecture compatibility still need verification. Linux desktop notifications need `notify-send` and an active notification service. Windows scheduled notifications require an interactive user session.

The v0.2.1 candidate workflow pins Rust 1.100.1 and explicitly links the runner's `musl-dev` archive; it checks the linker map and packages the corresponding musl and musl-dev copyright notices. It links Rust's `libunwind` separately and includes its pinned upstream license in the target notices. Verify these checks and materials in the actual release run.

The v0.1.2 Windows MSVC binary imports Visual C++ runtime DLLs. A target system may need a sufficiently recent [x64 Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/). Check the runtime imports for each candidate; hosted Windows runners may already have the runtime installed.

To run a downloaded Linux binary, mark it executable with `chmod +x`, then use `./radar-cve-<version>-<target> scan . --preview`. Keep the binary at a permanent path before using `install`. To remove a schedule and its saved files, run `uninstall --purge`, then remove the binary. A plain `uninstall` retains user data.

## Troubleshooting one-shot verification

The [Linux helper](../scripts/scan-once.sh) and [Windows helper](../scripts/scan-once.ps1) download public releases. For manual verification, follow [Verify a downloaded candidate](#verify-a-downloaded-candidate).

- **Missing prerequisites:** Linux needs Bash, curl, Python 3, tar and coreutils (`sha256sum`, `timeout`); it downloads a pinned, checksum-verified copy of GitHub CLI if the installed version is missing or too old. Windows downloads a pinned, checksum-verified GitHub CLI temporarily if one with attestation support is unavailable. Install the x64 Visual C++ Redistributable linked above if the Windows binary reports a missing runtime DLL.
- **GitHub API rate limits:** The helpers fetch attestation bundles anonymously. Signing in to `gh` does not authenticate that request. Wait for the API limit to reset, or download the assets and follow the manual verification steps. Keep checksum and provenance checks enabled.
- **Stale helper:** A raw URL pointing to `main` may serve a cached revision. Use GitHub's file permalink (press `y` when viewing the file) to select a specific script revision, then use its raw URL or download it before running it. `RADAR_CVE_VERSION` selects the release assets, independently of the script revision.
- **Timeout or verification failure:** Check network connectivity, proxy settings and system time. Download the binary and checksum file from the same official release. Retry when the connection is stable and run the binary only after both checks pass.
