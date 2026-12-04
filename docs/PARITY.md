# Parity

## Target

**OpenSSL 4.1**, the newest release line (ADR 0005). Each oxi-ssl release declares the exact OpenSSL release line it aims to drop-in replace; the declaration lives here and in release notes, decoupled from our own crate versions (ADR 0002). OpenSSL 3.5 LTS runs beside the target as a second oracle: where the two lines differ, oxi-ssl follows 4.1 and records the difference.

## What parity means

Parity is defined at the level of **behavior, formats, and wire protocol** — never the C API surface.

| Surface | Parity claim |
|---|---|
| Formats | Reads and writes the same DER/PEM/PKCS artifacts, bit-for-bit where the format is deterministic |
| Wire | TLS interoperates with OpenSSL 4.1 peers, and with 3.5 LTS peers, across the same protocol versions, groups, and cipher suites |
| CLI | `oxi-ssl` accepts the same subcommands, flags, and inputs as `openssl(1)` 4.1 and produces the same output |
| API | **No claim.** The Rust API is idiomatic safe Rust; `EVP_*`-shaped mirroring is a non-goal |

## How parity is measured

1. **Known-answer tests** — NIST CAVP, Project Wycheproof, RFC test vectors, run in `oxi-ssl-conformance`.
2. **Differential tests** — the same operation run through oxi-ssl and through real `openssl` binaries (the oracles: the newest 4.1 patch release, and 3.5 LTS beside it); outputs compared. Skip-if-absent, so the suite runs anywhere but only bites where an oracle is installed (CI installs both).

## Aspirations recorded, not yet claimed

- A sans-io core for `oxi-ssl-tls`, so embedded/async runtimes aren't forced through std sockets.
- FIPS-style self-test hooks, if ever demanded; not a goal today.
