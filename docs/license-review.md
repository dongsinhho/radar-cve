# Third-party license review

This is an engineering inventory of the `v0.1.2` draft source archive, not a legal determination. The candidate is not published. Re-run this review when the lockfile, Rust toolchain, system libraries or release targets change.

## Evidence and scope

The checked archive contains the project source, the locked Cargo package sources, and a license-expression inventory for all resolved targets. Package license expressions are upstream metadata, not proof of which code appears in each binary. The Rust toolchain and system libraries are outside Cargo metadata and need separate review.

The locked graph includes `option-ext` 0.2.0 under MPL-2.0 via `directories`/`dirs-sys`; the archive contains its source and `LICENSE.txt`. Mozilla explains that distributors of executables containing unchanged MPL code must inform recipients how to obtain the covered source: see [MPL 2.0 section 3.2](https://www.mozilla.org/en-US/MPL/2.0/) and the [Mozilla FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/). The v0.1.2 draft has a source archive, but its generated release text does not tell binary recipients where to find it. A subsequent workflow change adds that notice to candidate release notes; verify it on the next draft before publishing.

`webpki-roots` declares CDLA-Permissive-2.0 and includes its license in the vendor archive. The [agreement](https://cdla.dev/permissive-2-0/) requires its text to be made available when sharing the data. MIT and Apache-2.0 packages also have notice and redistribution terms; see the [MIT license](https://opensource.org/license/mit) and [Apache 2.0 license](https://www.apache.org/licenses/LICENSE-2.0). The archive preserves upstream source files, license files and notices as present in the crate packages, and lists declared license expressions. The inventory alone does not replace those texts.

Of 213 vendored package directories in the v0.1.2 archive, three lacked a root license or notice file: `r-efi`, `winapi-i686-pc-windows-gnu` and `winapi-x86_64-pc-windows-gnu`. The latter two declare MIT/Apache-2.0 and the separately vendored `winapi` crate carries both texts. `r-efi` declares MIT OR Apache-2.0 OR LGPL-2.1-or-later. Target-specific Cargo tree checks found no `r-efi` or either Windows GNU import-library crate in the release target graphs (Windows MSVC or Linux x86-64/ARM64 musl). They are nonetheless present in the all-target source archive. Check their upstream distribution terms and notices before redistributing that archive; do not assume that a different package's license file applies without review.

## Remaining before publication

- Verify that every distributed binary is accompanied by all required copyright notices, applicable license texts and source access, including Rust standard library and any statically linked musl/system components. The Cargo vendor archive does not by itself document those components.
- Resolve missing upstream license/notice files in the all-target archive and review target-specific dependencies and dual-license choices. Recheck Apache NOTICE files and any required attribution.
- Verify the next draft's release text and source archive together. Obtain appropriate legal review when needed; an automated inventory or this document is not a compliance guarantee.
