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

When running the verification commands above for a public release on Linux or Windows:

- **Missing prerequisites (`gh`, `sha256sum`, or Visual C++ runtime):** install GitHub CLI (`gh`) and verify it is on `PATH` (`gh --version`). On Linux, ensure coreutils provides `sha256sum` and `grep`. On Windows, use PowerShell's built-in `Get-FileHash -Algorithm SHA256`, and install the [x64 Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/) if the binary reports a missing runtime DLL.
- **GitHub API rate limits:** unauthenticated `gh attestation verify` calls can hit GitHub's API limits. Sign in with `gh auth login` (or wait for the limit window to reset) and re-run the verification command. Do not skip attestation verification just to work around a rate limit.
- **Failed checksum or provenance verification:** stop and do not run the binary. Confirm that both the binary and `SHA256SUMS` came from the same release tag/draft, re-download from the official `dongsinhho/radar-cve` release page, and re-run both the SHA-256 check and `gh attestation verify <file> -R dongsinhho/radar-cve`. Never bypass checksum or provenance checks.
- **Linux verification timeouts:** slow or restricted networks can cause `gh attestation verify` to time out. Check connectivity to `api.github.com` and any configured proxy variables, verify your clock is synchronized, and retry once network conditions improve. If verification still fails, do not proceed with an unverified binary.
