# Parity

## Target

**OpenSSL 3.5 LTS.** Each oxi-ssl release declares the exact OpenSSL release line it aims to drop-in replace; the declaration lives here and in release notes, decoupled from our own crate versions (ADR 0002).

## What parity means

Parity is defined at the level of **behavior, formats, and wire protocol** — never the C API surface.

| Surface | Parity claim |
|---|---|
| Formats | Reads and writes the same DER/PEM/PKCS artifacts, bit-for-bit where the format is deterministic |
| Wire | TLS/DTLS interoperates with OpenSSL 3.5 peers across the same protocol versions and cipher suites |
| CLI | `oxi-ssl` accepts the same subcommands, flags, and inputs as `openssl(1)` 3.5 and produces compatible output |
| API | **No claim.** The Rust API is idiomatic safe Rust; `EVP_*`-shaped mirroring is a non-goal |

## How parity is measured

1. **Known-answer tests** — NIST CAVP, Project Wycheproof, RFC test vectors, run in `oxi-ssl-conformance`.
2. **Differential tests** — the same operation run through oxi-ssl and through a real `openssl` 3.5 binary (the oracle); outputs compared. Skip-if-absent, so the suite runs anywhere but only bites where an oracle is installed (CI installs one).

## Aspirations recorded, not yet claimed

- A sans-io core for `oxi-ssl-tls`, so embedded/async runtimes aren't forced through std sockets.
- FIPS-style self-test hooks, if ever demanded; not a goal today.
