# v0.1.1 release review

This is a review of the existing `v0.1.1` draft, not a published release or a declaration that the 1.0 milestone is complete. The draft is still subject to maintainer review. The superseded `v0.1.0` draft must not be published: its ARM64 GNU binary did not run on Debian 12.

## Candidate release notes

radar-cve is an early Rust CLI for online OSV checks of supported developer dependency metadata. It provides project, supported global and opt-in full-disk scans; a local preview; JSON reports; exclusions; and per-user scheduled checks with desktop alerts. It can suggest advisory boundaries rechecked against OSV, but does not upgrade packages or guarantee a suggested release is available or compatible. Internet is required. See the [README](../README.md) for scope, privacy and limitations.

The draft contains Windows x86-64 and statically linked Linux x86-64 and ARM64 binaries, plus SHA-256 checksums. Verify provenance and checksums as described in the [release guide](releases.md). The draft is not a stable 1.0 release, and its tagged source predates the compatibility policy adopted later on `main`.

## Evidence reviewed

- The [release build](https://github.com/dongsinhho/radar-cve/actions/runs/50600578293) succeeded for all three targets, including tests and provenance attestations. Downloaded artifacts passed checksum and GitHub CLI attestation verification.
- The [fresh-runner checks](https://github.com/dongsinhho/radar-cve/actions/runs/50611908825) exercised synthetic preview and scheduler registration, disable, enable and removal on Windows and both Linux architectures. The runners were headless.
- On an existing Raspberry Pi desktop, the downloaded ARM64 binary ran a systemd job and displayed a finding notification. Earlier Windows desktop notification testing used a locally built binary, not this exact MSVC artifact.
- Changes on `main` since `v0.1.1` are documentation and verification workflow changes; they are not included in the tagged artifact.

## Remaining release decisions and risks

1. **Third-party notices and source:** `cargo metadata --locked` reported licenses for all resolved packages across all targets. The actual dependency graph includes `option-ext` 0.2.0, licensed MPL-2.0, through `directories` and `dirs-sys`. The draft currently distributes raw binaries and checksums without a third-party license/notice bundle or an explicit corresponding-source offer for covered code. Review the applicable license obligations and add appropriate materials to a new candidate before distribution. Other metadata includes `webpki-roots` under CDLA-Permissive-2.0 and dual-licensed dependencies; metadata is not a legal compliance determination or a target-specific bill of materials.
2. **Windows scheduler ownership and recovery:** the implementation identifies its task using a per-user name and checks for saved configuration before replacing or deleting an existing task; it does not verify the existing task action against that configuration. Recovery after a failed update of an existing task also needs further review. A conflicting or externally modified task must not be assumed to be owned solely because the configuration file exists. Avoid claiming full ownership verification until addressed.
3. **Compatibility:** the [CLI/JSON policy](cli-and-json.md) now defines a forward-looking `0.x` policy and schema evolution rules. A `1.0` CLI promise and release require separate review; schema version 1 is not the product version.
4. **Release readiness:** the tag is `v0.1.1`, not `v1.0.0`. Prepare reviewed release notes and license materials with a new immutable tag, rebuild and reverify any changed artifact. Do not publish the superseded draft or imply that the draft already contains later documentation.
