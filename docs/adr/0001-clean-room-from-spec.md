# 0001 — Clean-room, from-spec implementation

Status: accepted (2026-08-31)

## Context

The project's goal is a rewrite of OpenSSL with an unimpeachable supply chain, licensed Apache-2.0. Translating OpenSSL's C source line-by-line into Rust would make the result a derivative work of OpenSSL's code, entangling its provenance and undercutting the entire "trustworthy replacement" pitch — even though both projects are Apache-2.0, "did they copy the code?" must have an unambiguous answer.

## Decision

All implementation derives from **specifications and observable behavior only**: RFCs, NIST/FIPS publications, X.680/X.690, OpenSSL documentation (man pages, release notes), and black-box observation of the oracle binary. Reading OpenSSL's C source to write oxi-ssl code is prohibited. If a behavior is undocumented, characterize it through differential testing and document the finding in this repo.

## Consequences

- Provenance is defensible; the Apache-2.0 grant is entirely ours to make.
- Undocumented OpenSSL quirks are more expensive to replicate — the conformance suite is the discovery tool, and quirk findings become documentation other projects can use.
- Contributors must be told the rule; it belongs in CONTRIBUTING when one exists.
