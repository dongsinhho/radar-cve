# WinGet application coverage evaluation

M2 does not query WinGet or NVD. The user requested that OS-level vulnerability scanning remain deferred. A future application-only adapter can use the following evaluation without treating missing mappings as a clean result.

[WinGet export](https://learn.microsoft.com/en-us/windows/package-manager/winget/export) can include installed package identifiers and versions, but Microsoft documents that export may not match every installed application. A WinGet identifier is not a CPE. A reviewed mapping is needed per product and version scheme.

The fixture in `tests/fixtures/winget-evaluation.json` covers a public application identity, an unknown identifier, a missing version, and a synthetic ambiguous identity. [The NVD CPE dictionary entry](https://nvd.nist.gov/products/cpe/detail/d3c3b5d7-9a28-4b2f-ae31-d8d8d30e0dc5?keyword=cpe%3A2.3%3Aa%3A7-zip%3A7-zip&namingFormat=2.2&orderBy=CPEURI&status=FINAL%2CDEPRECATED) identifies 7-Zip 23.01, and [CVE-2024-11477](https://nvd.nist.gov/vuln/detail/cve-2024-11477) includes a range ending before 24.07. The offline test resolves one of four fixture rows to an independently reviewed CPE. The other rows report unmapped, missing-version or ambiguous. This fraction measures fixture outcomes only and does not estimate real-world coverage.

An adapter proposal should provide source provenance, match confidence, CPE escaping, version normalization, exact source matching, pagination, rate-limit handling and tests for unmapped apps, ambiguous products, product forks and incomplete NVD enrichment. It must report unmapped and failed items and must not infer that an unmatched item is safe. NVD's [CVE API](https://nvd.nist.gov/developers/vulnerabilities) supports CPE queries. Adding it would introduce another external destination and a separate privacy disclosure.


## Evaluation decision

Keep WinGet out of automatic vulnerability lookups until a maintained, reviewed product mapping is available. A future adapter can accept an explicitly provided WinGet export, match the identifier and exact version against a reviewed local table, and report unmapped, missing-version and ambiguous records as incomplete. It should send only the reviewed public CPE for approved lookups and never forward a raw export, paths, or unmatched identifiers. A mapping is evidence of identity, not a vulnerability verdict. OS-level scanning remains outside this proposal.
