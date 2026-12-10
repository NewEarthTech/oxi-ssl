# Parity

## Target

**OpenSSL 4.1**, the newest release line (ADR 0005). Each oxi-ssl release declares the OpenSSL release line it replaces here, in its release notes, and in code as `oxi_ssl::PARITY_TARGET`, apart from oxi-ssl's own crate versions (ADR 0002). A conformance test fails when this file or the README names a line other than `PARITY_TARGET`.

The target is always the newest OpenSSL release line, so byte-for-byte output follows one line. When OpenSSL ships a new release line, a new ADR moves the target and records what changed, and the recorded command lines and the differential suite run again against the new line. The command lines are recorded from 4.1.1, the line's newest patch release, and `scripts/cli-cases.sh` refuses to record from a binary outside the 4.1 line. OpenSSL 3.5 LTS runs beside the target as a second oracle: where the two lines differ, oxi-ssl follows 4.1 and records the difference.

## What parity means

Parity is defined at the level of behavior, formats, and wire protocol, never the C API.

| Surface | Parity claim |
|---|---|
| Formats | Reads and writes the same DER, PEM, and PKCS files, byte for byte where the format is deterministic |
| Wire | TLS interoperates with OpenSSL 4.1 peers, and with 3.5 LTS peers, across the same protocol versions, groups, and cipher suites in scope |
| CLI | `oxi-ssl` accepts the same commands, options, and inputs as `openssl(1)` 4.1 for everything in scope, and produces the same output |
| API | **No claim.** The Rust API is idiomatic safe Rust. Mirroring `EVP_*` is a non-goal |

Each deliberate difference is recorded with its rule, as a pending command line with its reason (`rust/app-cases/pending.jsonl`) or in the notes under `docs/research/`.

## Scope

Release 1.0 covers tiers 1 to 3 of `docs/ROADMAP.md` (ADR 0008). ADR 0012 places the commands and options that the tiers do not name: in 1.0, after 1.0, or out.

### Commands

`openssl` 4.1.1 lists 54 commands besides `help` (`openssl list -commands`). oxi-ssl has all 35 that release 1.0 covers.

| Place | Commands | Decided in |
|---|---|---|
| In 1.0 and in oxi-ssl (35) | `asn1parse`, `ciphers`, `cms`, `crl`, `crl2pkcs7`, `dgst`, `dhparam`, `ec`, `ecparam`, `enc`, `genpkey`, `genrsa`, `kdf`, `list`, `mac`, `ocsp`, `passwd`, `pkcs12`, `pkcs7`, `pkcs8`, `pkey`, `pkeyparam`, `pkeyutl`, `prime`, `rand`, `rehash`, `req`, `rsa`, `s_client`, `s_server`, `sess_id`, `smime`, `verify`, `version`, `x509` | ADR 0008, and ADR 0012 for `asn1parse`, `ec`, `ecparam`, `genrsa`, `passwd`, `pkcs8`, `prime`, `rehash`, and `rsa` |
| After 1.0 (6) | `ca`, `speed`, and `s_time`; `cmp`, `ech`, and `ts`, which are tier 4 (CMP, ECH, and RFC 3161 timestamps) | ADR 0012; ADR 0008 |
| Out (13) | `dsa`, `dsaparam`, and `gendsa`, with DSA; `rsautl`, which OpenSSL replaced with `pkeyutl`; `nseq` and `spkac`, Netscape formats; `srp`; `configutl`, `errstr`, `fipsinstall`, `info`, `skeyutl`, and `storeutl`, which work on OpenSSL's own machinery | ADR 0012 |

oxi-ssl also takes `help` and the digest and cipher commands, such as `oxi-ssl sha256` and `oxi-ssl aes-256-cbc`.

### Options

Within those commands, an option is in 1.0 unless ADR 0012 places it after 1.0 or out.

- **Out:** TLS 1.0 and 1.1; TLS compression; renegotiation; SRP; Suite B; NPN; the NULL, DSS, ARIA, and Camellia TLS suites; explicit EC parameters; custom DH parameters in TLS; proxy certificates; `-async`, `-nbio_test`, and `-debug_broken_protocol`; the `-debug` and `-state` dumps; and the `ssl_conf` module of `openssl.cnf` with `-ssl_config`.
- **After 1.0:** DANE; raw public keys (RFC 7250); certificate compression and CMS CompressedData; curves beyond P-256, P-384, P-521, X25519, and X448; and `-trace` and `-tlsextdebug`.
- **In 1.0, beside the commands:** the TLS settings that act on the wire (`-serverpref`, `-prioritize_chacha`, `-client_sigalgs`, `-no_ca_names`, `-no_dhe`, `-no_resume_ephemeral`, and `-strict`); `-bugs` and `-named_curve`, accepted with no effect; `-nbio`; `enc -null`; `-x509_strict` in `cms -verify`; and `-provider default`, `-provider base`, and `-provider-path`, accepted with no effect, with every other provider, `-provparam`, and a non-empty `-propquery` refused.

### Progress

Recorded command lines measure each command. The 8,716 lines in `rust/app-cases/cases.jsonl` were recorded from `openssl` 4.1.1, and `cargo test` replays each one against `oxi-ssl` byte for byte (`crates/oxi-ssl-cli/tests/corpus.rs`), 296 of them only on the platforms `platforms.jsonl` names. The 449 lines in `pending.jsonl` still differ, each with its reason: work that 1.0 still needs, a difference kept on purpose with its rule, or a line that ADR 0012 places after 1.0 or out. The `cli_pending` test runs every pending line against both oracles and fails on a line that no longer differs. `docs/ROADMAP.md` lists the work left.

## How parity is measured

1. **Known-answer tests:** NIST ACVP and CAVP, Project Wycheproof, C2SP, and RFC test vectors, run in `oxi-ssl-conformance`.
2. **Differential tests:** the same operation runs through oxi-ssl and through real `openssl` binaries, the oracles, and the outputs are compared. The oracles are the newest 4.1 patch release and 3.5 LTS beside it. A test skips when no oracle is installed, so the suite runs anywhere and bites where an oracle is installed. CI's `differential` job installs both.
3. **Recorded command lines:** the replay above.

## Beyond parity

The TLS core is sans-I/O (ADR 0009). `oxi-ssl-tls` takes the bytes a peer sent and returns the bytes to send. It never opens a socket, blocks, or reads a clock, and it builds without `std`, which CI's `no-std` job checks. `Stream`, behind the `std` feature, drives a connection over any `Read + Write` transport, and `s_client` and `s_server` feed the core from their sockets.

## Not claimed

FIPS-style self-test hooks are not a goal today. They would be added if users ask for them.
