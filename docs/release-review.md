# v0.1.1 release review

This is a review of the existing `v0.1.1` draft, not a published release or a declaration that the 1.0 milestone is complete. The draft is still subject to maintainer review. The superseded `v0.1.0` draft must not be published: its ARM64 GNU binary did not run on Debian 12.

## Candidate release notes

radar-cve is an early Rust CLI for online OSV checks of supported developer dependency metadata. It provides project, supported global and opt-in full-disk scans; a local preview; JSON reports; exclusions; and per-user scheduled checks with desktop alerts. It can suggest advisory boundaries rechecked against OSV, but does not upgrade packages or guarantee a suggested release is available or compatible. Internet is required. See the [README](../README.md) for scope, privacy and limitations.

The draft contains Windows x86-64 and statically linked Linux x86-64 and ARM64 binaries, plus SHA-256 checksums. Verify provenance and checksums as described in the [release guide](releases.md). The draft is not a stable 1.0 release, and its tagged source predates the compatibility policy adopted later on `main`.

## Evidence reviewed

- The [release build](https://github.com/dongsinhho/radar-cve/actions/runs/50600578293) succeeded for all three targets, including tests and provenance attestations. Downloaded artifacts passed checksum and GitHub CLI attestation verification.
- The [fresh-runner checks](https://github.com/dongsinhho/radar-cve/actions/runs/50611908825) exercised synthetic preview and scheduler registration, disable, enable and removal on Windows and both Linux architectures. The runners were headless.
- On an existing Raspberry Pi desktop, the downloaded ARM64 binary ran a systemd job and displayed a finding notification. Earlier Windows desktop notification testing used a locally built binary, not this exact MSVC artifact.
- Changes on `main` since `v0.1.1` include documentation, verification workflows and later scheduler and source-packaging work; they are not included in the `v0.1.1` artifact.

## Remaining release decisions and risks

1. **Third-party notices and source:** `cargo metadata --locked` reported licenses for all resolved packages across all targets. The actual dependency graph includes `option-ext` 0.2.0, licensed MPL-2.0, through `directories` and `dirs-sys`. The v0.1.1 draft distributes raw binaries and checksums without a third-party license/notice bundle or an explicit corresponding-source offer for covered code. A later workflow change prepares an archive containing the tagged project source, all vendored locked dependencies and a license-expression inventory; verify the new archive and applicable obligations before distribution. Other metadata includes `webpki-roots` under CDLA-Permissive-2.0 and dual-licensed dependencies; metadata is not a legal compliance determination or a target-specific bill of materials.
2. **Windows scheduler ownership and recovery:** a later implementation change compares the existing task's sole executable action and arguments with the saved configuration before update, enable/disable or removal; it snapshots task XML for restoration on update failure. An injected post-update failure on a real temporary Windows task showed that v0.1.2 could not restore an open XML backup. That draft is superseded. A subsequent fix closed the handle before restoring and passed the same test, which is now part of Windows CI and the next candidate workflow. This remains a collision safeguard, not proof of ownership, and does not independently authenticate other task properties.
3. **Compatibility:** the [CLI/JSON policy](cli-and-json.md) now defines a forward-looking `0.x` policy and schema evolution rules. A `1.0` CLI promise and release require separate review; schema version 1 is not the product version.
4. **Release readiness:** the tag is `v0.1.1`, not `v1.0.0`. The subsequent `v0.1.2` draft adds scheduler changes and source materials; verify the new candidate separately. Do not publish the superseded `v0.1.0` draft or imply that `v0.1.1` already contains later documentation.
