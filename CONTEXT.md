# CONTEXT

Glossary for the oxi-ssl project. Terms only — implementation decisions live in `docs/adr/`.

## Terms

- **oxi-ssl** — the project and its facade crate: a from-spec, safe-Rust rewrite of OpenSSL. The local directory is named `openssl-rs` for historical reasons; the product, repo, and every published crate use the `oxi-ssl` name.
- **Parity** — behavioral equivalence with the parity target: same wire behavior, same file formats read and written, same CLI flags and outputs. Explicitly *not* a mirror of OpenSSL's C API; the Rust API is idiomatic.
- **Parity target** — the exact OpenSSL release line a given oxi-ssl release claims to drop-in replace. Currently OpenSSL 3.5 LTS. Declared per release, decoupled from our own semver (ADR 0002).
- **Oracle** — a real `openssl` binary used as the reference implementation in differential tests. Absent oracle ⇒ differential tests skip, loudly.
- **Conformance suite** — the `oxi-ssl-conformance` crate: known-answer tests (NIST CAVP, Wycheproof, RFC vectors) plus differential tests against the oracle.
- **Core crate** — a `no_std + alloc` workspace crate (bignum, asn1, pem, hash, symm, pkey, x509, pkcs) with a default-on `std` feature. Contrast with the std crates (rand, tls, cli).
- **Facade** — the `oxi-ssl` crate: re-exports the sub-crates as modules; the workspace's default member and the thing most users depend on.
- **Entropy seam** — the trait boundary in `oxi-ssl-rand` separating raw OS entropy (supplied by `getrandom`) from the in-tree DRBG that consumes it.
- **DRBG** — deterministic random bit generator; the in-tree CSPRNG matching OpenSSL's RAND behavior, fed through the entropy seam.
- **Policy gates** — the mechanical CI checks (`scripts/policy-gates.sh` + cargo-deny) enforcing the headline guarantees: `forbid(unsafe_code)` in every crate root, no `build.rs`, runtime-dependency allowlist.
- **Clean room / from-spec** — implementation derives from specifications (RFCs, NIST publications, OpenSSL man pages, observed oracle behavior), never from reading OpenSSL source (ADR 0001).
