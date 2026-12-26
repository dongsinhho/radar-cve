# Third-party license review

This engineering review records the evidence for public `v0.2.4` and retains the earlier draft checks for context. Re-run it when the lockfile, Rust toolchain, system libraries or release targets change. Legal interpretation is outside this review.

## Evidence and scope

The checked archive contains the project source, the locked Cargo package sources, and a license-expression inventory for all resolved targets. Package license expressions are upstream metadata, not proof of which code appears in each binary. The Rust toolchain and system libraries are outside Cargo metadata and need separate review.

The locked graph includes `option-ext` 0.2.0 under MPL-2.0 via `directories`/`dirs-sys`; the archive contains its source and `LICENSE.txt`. Mozilla explains that distributors of executables containing unchanged MPL code must inform recipients how to obtain the covered source: see [MPL 2.0 section 3.2](https://www.mozilla.org/en-US/MPL/2.0/) and the [Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/). The v0.1.2 draft has a source archive, but its generated release text does not tell binary recipients where to find it. A subsequent workflow change adds that notice to candidate release notes; verify it on the next draft before publishing.

Inspection of the v0.1.2 Windows MSVC binary also found dynamic dependencies on `VCRUNTIME140.dll` and Universal C Runtime DLLs. This is a deployment prerequisite rather than a library included in the asset: Microsoft documents the required [Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/). A runner with build tools installed does not establish that a fresh Windows installation has that runtime. Recheck the imports and requirements for each new candidate.

`webpki-roots` declares CDLA-Permissive-2.0 and includes its license in the vendor archive. The [agreement](https://cdla.dev/permissive-2-0/) requires its text to be made available when sharing the data. MIT and Apache-2.0 packages also have notice and redistribution terms; see the [MIT license](https://opensource.org/license/mit) and [Apache 2.0 license](https://www.apache.org/licenses/LICENSE-2.0). The archive preserves upstream source files, license files and notices as present in the crate packages, and lists declared license expressions. The inventory alone does not replace those texts.

Of 213 vendored package directories in the v0.1.2 archive, a filename scan found three without a root file named license or notice: `r-efi`, `winapi-i686-pc-windows-gnu` and `winapi-x86_64-pc-windows-gnu`. Further inspection found that `r-efi` includes an `AUTHORS` file with its licensing terms, including the MIT permission text. The Windows GNU crates' source headers identify the winapi-rs developers and offer MIT or Apache-2.0; the separately vendored `winapi` crate carries both license texts. Target-specific Cargo tree checks found no `r-efi` or either Windows GNU import-library crate in the release target graphs (Windows MSVC or Linux x86-64/ARM64 musl). They are nonetheless present in the all-target source archive. Confirm attribution and applicable terms before redistribution; do not rely solely on filename matching.

## Historical findings from earlier candidates

- The v0.2.1 workflow pins Rust 1.100.1, links Linux binaries against the runner's installed `musl-dev` archive using `musl-gcc`, and checks the linker map before packaging notices. Both target builds passed on GitHub, and the downloaded notice archives report the enforced mapping and musl/musl-dev version 1.2.4-2. Rust's supplied `libunwind.a` is linked separately and its license from the pinned Rust LLVM submodule is included. Local tests also showed that the notice generator rejects a self-contained musl linker map. Review remaining distribution attribution before publication.
- The release workflow now prepares per-target archives containing the actual build toolchain's Rust standard-library copyright document and license texts, plus the installed musl package copyright file on Linux. A source archive also includes supplemental winapi GNU license texts without modifying the vendored crates. Verify these generated artifacts for the next candidate and confirm their notices and attribution are sufficient for each distribution; the Cargo vendor archive alone does not document the Rust toolchain or system libraries.
- A local Rust musl linker map used the toolchain's self-contained `libc.a`; it did not establish which musl archive was linked in the GitHub builds. The build runner's installed musl package notice is useful evidence but must not be assumed to describe the linked copy. Identify the actual musl provenance and applicable notice for each release target before distribution.
- The v0.2.0 notice archives report Rust commit `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf` and runner package musl 1.2.4. The Rust source at that commit contains [one musl build script](https://github.com/rust-lang/rust/blob/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/src/ci/docker/scripts/musl.sh) and [one toolchain script](https://github.com/rust-lang/rust/blob/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf/src/ci/docker/scripts/musl-toolchain.sh) that reference musl 1.2.5 with patches. Those scripts do not by themselves prove which sysroot was used for each distributed binary. Resolve that mapping and verify the matching copyright notice rather than treating the runner package's version as definitive.
- Review target-specific dependencies and dual-license choices. Recheck Apache NOTICE files and any required attribution, including the supplementary texts for the two Windows GNU crates in the all-target archive.
- Verify the next draft's release text and source archive together. Obtain appropriate legal review when needed; an automated inventory or this document is not a compliance guarantee.


## Public v0.2.4 evidence

All seven payloads matched the published `SHA256SUMS` in the retained release download. The [public release notice](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.4) identifies the source archive with the MPL-covered source and the three target notice archives.

| Target | Verified notice contents and provenance |
| --- | --- |
| Linux x86-64 | Build record identifies system musl-dev `libc.a`, package `1.2.4-2` for amd64, and the Rust toolchain's `libunwind.a`. Archive contains both musl package notices, LLVM libunwind license, and Rust library copyright and license files. |
| Linux ARM64 | Same linkage checks and contents with arm64 musl-dev package `1.2.4-2`. |
| Windows x86-64 MSVC | Build record identifies Rust `1.100.1` for MSVC; archive includes its library copyright and license files and an LLVM license copy. The public notes identify the VC++ runtime prerequisite. |

The source archive retains the license-expression inventory, MPL license and source for `option-ext`, the CDLA license for `webpki-roots`, supplemental MIT and Apache texts for the vendored WinAPI GNU crates, and vendored notices including those for `cfg_aliases` and `gobin`. Retain both upstream offerings for dual-licensed packages. The archive inventory records upstream expressions and is not an individual legal election for each crate.


## Public v0.2.5 follow-up

Compared with v0.2.4, the release Cargo lockfile changes only the radar-cve package version. The three target notice archives and the source archive passed checksums, GitHub provenance and a repeat inspection of the toolchain records and upstream source and license materials described above. See the [v0.2.5 release](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.5) and [fresh-runner verification](https://github.com/dongsinhho/radar-cve/actions/runs/51947700425).

## Public v0.2.6 follow-up

The [v0.2.6 release](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.6) adds `terminal_size` 0.4.4 and makes previously locked `anstream` 1.0.1 and `unicode-width` 0.2.3 direct dependencies. The source archive includes both MIT and Apache-2.0 license texts and the upstream expressions for all three. The lockfile drops `walkdir`, `same-file` and `winapi-util`.

Verified the source archive against the tagged lockfile and checked the vendored MPL source, webpki-roots license and supplementary WinAPI notices. The three toolchain archives retained the Rust and LLVM notices, plus musl and musl-dev notices and the linker map record on Linux. Windows MSVC still imports VCRUNTIME140.dll and Universal CRT libraries. Checksums and provenance passed on [fresh runners](https://github.com/dongsinhho/radar-cve/actions/runs/51953436948).

## Public v0.2.7 follow-up

The [v0.2.7 release](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.7) adds 12 packages to the lockfile. The source archive includes MIT licenses for `crossterm` 0.29.0, `crossterm_winapi` and `redox_syscall`. It includes both MIT and Apache-2.0 texts for `document-features`, `litrs`, `lock_api`, `parking_lot`, `parking_lot_core`, `scopeguard`, `signal-hook`, `signal-hook-mio` and `signal-hook-registry`. All 12 entries appear in the generated license inventory.

Verified the tagged lockfile and terminal sources, vendored MPL material, webpki-roots license, supplementary WinAPI notices and the three toolchain notice archives. The Windows binary still imports VCRUNTIME140.dll and Universal CRT libraries. The payloads passed checksums and GitHub provenance verification locally and on [fresh runners](https://github.com/dongsinhho/radar-cve/actions/runs/51961575524).

## Public v0.2.8 follow-up

The [v0.2.8 release](https://github.com/dongsinhho/radar-cve/releases/tag/v0.2.8) enables the console API feature of the existing `windows-sys` dependency. Only the project version changed in Cargo.lock. Verified source and toolchain notices, SHA-256 checksums and GitHub attestations. All 56 project files in the source bundle matched the tagged Git archive. See the [fresh-runner verification](https://github.com/dongsinhho/radar-cve/actions/runs/51976177347).
