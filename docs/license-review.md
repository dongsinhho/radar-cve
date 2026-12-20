# Third-party license review

This is an engineering inventory of the `v0.1.2` draft source archive, not a legal determination. The candidate is not published. Re-run this review when the lockfile, Rust toolchain, system libraries or release targets change.

## Evidence and scope

The checked archive contains the project source, the locked Cargo package sources, and a license-expression inventory for all resolved targets. Package license expressions are upstream metadata, not proof of which code appears in each binary. The Rust toolchain and system libraries are outside Cargo metadata and need separate review.

The locked graph includes `option-ext` 0.2.0 under MPL-2.0 via `directories`/`dirs-sys`; the archive contains its source and `LICENSE.txt`. Mozilla explains that distributors of executables containing unchanged MPL code must inform recipients how to obtain the covered source: see [MPL 2.0 section 3.2](https://www.mozilla.org/en-US/MPL/2.0/) and the [Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/). The v0.1.2 draft has a source archive, but its generated release text does not tell binary recipients where to find it. A subsequent workflow change adds that notice to candidate release notes; verify it on the next draft before publishing.

Inspection of the v0.1.2 Windows MSVC binary also found dynamic dependencies on `VCRUNTIME140.dll` and Universal C Runtime DLLs. This is a deployment prerequisite rather than a library included in the asset: Microsoft documents the required [Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/). A runner with build tools installed does not establish that a fresh Windows installation has that runtime. Recheck the imports and requirements for each new candidate.

`webpki-roots` declares CDLA-Permissive-2.0 and includes its license in the vendor archive. The [agreement](https://cdla.dev/permissive-2-0/) requires its text to be made available when sharing the data. MIT and Apache-2.0 packages also have notice and redistribution terms; see the [MIT license](https://opensource.org/license/mit) and [Apache 2.0 license](https://www.apache.org/licenses/LICENSE-2.0). The archive preserves upstream source files, license files and notices as present in the crate packages, and lists declared license expressions. The inventory alone does not replace those texts.

Of 213 vendored package directories in the v0.1.2 archive, a filename scan found three without a root file named license or notice: `r-efi`, `winapi-i686-pc-windows-gnu` and `winapi-x86_64-pc-windows-gnu`. Further inspection found that `r-efi` includes an `AUTHORS` file with its licensing terms, including the MIT permission text. The Windows GNU crates' source headers identify the winapi-rs developers and offer MIT or Apache-2.0; the separately vendored `winapi` crate carries both license texts. Target-specific Cargo tree checks found no `r-efi` or either Windows GNU import-library crate in the release target graphs (Windows MSVC or Linux x86-64/ARM64 musl). They are nonetheless present in the all-target source archive. Confirm attribution and applicable terms before redistribution; do not rely solely on filename matching.

## Remaining before publication

- The release workflow now prepares per-target archives containing the actual build toolchain's Rust standard-library copyright document and license texts, plus the installed musl package copyright file on Linux. A source archive also includes supplemental winapi GNU license texts without modifying the vendored crates. Verify these generated artifacts for the next candidate and confirm their notices and attribution are sufficient for each distribution; the Cargo vendor archive alone does not document the Rust toolchain or system libraries.
- Review target-specific dependencies and dual-license choices. Recheck Apache NOTICE files and any required attribution, including the supplementary texts for the two Windows GNU crates in the all-target archive.
- Verify the next draft's release text and source archive together. Obtain appropriate legal review when needed; an automated inventory or this document is not a compliance guarantee.
