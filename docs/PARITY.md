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

Release 1.0 covers tiers 1 to 3 of `docs/ROADMAP.md` (ADR 0008). ADR 0012 places the commands and options that the tiers do not name: in 1.0, after 1.0, or out. ADR 0013 places, by the same tests, the pending lines that no earlier decision placed.

### Commands

`openssl` 4.1.1 lists 54 commands besides `help` (`openssl list -commands`). oxi-ssl has all 35 that release 1.0 covers.

| Place | Commands | Decided in |
|---|---|---|
| In 1.0 and in oxi-ssl (35) | `asn1parse`, `ciphers`, `cms`, `crl`, `crl2pkcs7`, `dgst`, `dhparam`, `ec`, `ecparam`, `enc`, `genpkey`, `genrsa`, `kdf`, `list`, `mac`, `ocsp`, `passwd`, `pkcs12`, `pkcs7`, `pkcs8`, `pkey`, `pkeyparam`, `pkeyutl`, `prime`, `rand`, `rehash`, `req`, `rsa`, `s_client`, `s_server`, `sess_id`, `smime`, `verify`, `version`, `x509` | ADR 0008, and ADR 0012 for `asn1parse`, `ec`, `ecparam`, `genrsa`, `passwd`, `pkcs8`, `prime`, `rehash`, and `rsa` |
| After 1.0 (6) | `ca`, `speed`, and `s_time`; `cmp`, `ech`, and `ts`, which are tier 4 (CMP, ECH, and RFC 3161 timestamps) | ADR 0012; ADR 0008 |
| Out (13) | `dsa`, `dsaparam`, and `gendsa`, with DSA; `rsautl`, which OpenSSL replaced with `pkeyutl`; `nseq` and `spkac`, Netscape formats; `srp`; `configutl`, `errstr`, `fipsinstall`, `info`, `skeyutl`, and `storeutl`, which work on OpenSSL's own machinery | ADR 0012 |

oxi-ssl also takes `help` and the digest and cipher commands, such as `oxi-ssl sha256` and `oxi-ssl aes-256-cbc`.

### Options

Within those commands, an option is in 1.0 unless it needs a tier 4 feature (ADR 0008) or ADR 0012 or ADR 0013 places it after 1.0 or out.

- **Out:** TLS 1.0 and 1.1; TLS compression; renegotiation; SRP; Suite B; NPN; the NULL, DSS, ARIA, and Camellia TLS suites; explicit EC parameters; custom DH parameters in TLS; proxy certificates; `-async`, `-nbio_test`, and `-debug_broken_protocol`; the `-debug` and `-state` dumps; the `ssl_conf` module of `openssl.cnf` with `-ssl_config`; `enc`'s opaque-key options and `-storepass`; and `list`'s `-decoders`, `-encoders`, `-key-managers`, `-providers`, `-random-instances`, `-random-generators`, `-skey-managers`, `-store-loaders`, `-public-key-methods`, and `-disabled`, which describe OpenSSL's provider machinery and build configuration (ADR 0012, amended 2026-12-11). By ADR 0013: `-security_debug` and `-security_debug_verbose`, which report the security levels OpenSSL has and oxi-ssl does not; `s_server -ext_cache`; `asn1parse -item` beyond `X509`, `X509_CRL`, and `CMS_ContentInfo`; and `s_client -bind`, which `std::net` cannot do, while ADR 0003 stands.
- **After 1.0:** DANE; raw public keys (RFC 7250); certificate compression and CMS CompressedData; curves beyond P-256, P-384, P-521, X25519, and X448; and `-trace` and `-tlsextdebug` (ADR 0012). By ADR 0013: `-serverinfo`, and DHKEM, which comes with HPKE in tier 4.
- **In 1.0, beside the commands:** the TLS settings that act on the wire (`-serverpref`, `-prioritize_chacha`, `-client_sigalgs`, `-no_ca_names`, `-no_dhe`, `-no_resume_ephemeral`, and `-strict`); `-bugs` and `-named_curve`, accepted with no effect; `-nbio`; `enc -null`; `-x509_strict` in `cms -verify`; `list`'s `-objects`, `-cipher-commands`, `-tls-signature-algorithms`, `-verbose`, `-all-algorithms`, `-asymcipher-algorithms`, and `-options`, as lists of what oxi-ssl has; and the provider options as ADR 0012's amendment of 2026-12-11 reads them: `-provider default`, `-provider base`, and `-provider-path` accepted, with every other provider refused; `-provider base` named without `-provider default` failing a command where 4.1.1, with its base provider alone, finds no algorithm to fetch; a valid `-provparam` accepted; and a `-propquery` read against the default provider's properties and refused exactly where 4.1.1 fails its fetch under it (ADR 0012). By ADR 0013: the stitched AES-CBC-HMAC-SHA1 and -SHA256 names, which CMAC and KRB5KDF take as AES-CBC and `list` lists; `-crl_download` in `s_client` and `s_server`; PBES2 under OFB, CFB, CTR, and the AES key wraps; and CMS content under ARIA.

Lists and option tables (`help`, `list`, `ciphers`, `ecparam -list_curves`, and each command's `-help`) show what oxi-ssl has, so they differ from 4.1.1's by design (ADR 0012 and ADR 0013).

### Progress

Recorded command lines measure each command. The 9,541 lines in `rust/app-cases/cases.jsonl` were recorded from `openssl` 4.1.1, and `cargo test` replays each one against `oxi-ssl` byte for byte (`crates/oxi-ssl-cli/tests/corpus.rs`), 307 of them only on the platforms `platforms.jsonl` names. The 478 lines in `pending.jsonl` still differ, and each reason cites the ruling that keeps its line there:

- work that 1.0 still needs, citing its item in the roadmap's punch list or the decision that puts it in 1.0;
- a difference kept on purpose, marked `deliberate` with its rule;
- behavior that is done but whose output is random or carries an error stack the corpus cannot compare, marked `tier N, done` with the test that covers it;
- a line that tier 4 (ADR 0008), ADR 0012, or ADR 0013 places after 1.0 or out, the lists and option tables among them.

The `cli_pending` test runs every pending line against both oracles and fails on a line that no longer differs or a reason that cites no ruling. `docs/ROADMAP.md` lists the work left.

## How parity is measured

1. **Known-answer tests:** NIST ACVP and CAVP, Project Wycheproof, C2SP, and RFC test vectors, run in `oxi-ssl-conformance`.
2. **Differential tests:** the same operation runs through oxi-ssl and through real `openssl` binaries, the oracles, and the outputs are compared. The oracles are the newest 4.1 patch release and 3.5 LTS beside it. A test skips when no oracle is installed, so the suite runs anywhere and bites where an oracle is installed. CI's `differential` job installs both.
3. **Recorded command lines:** the replay above.

## Beyond parity

The TLS core is sans-I/O (ADR 0009). `oxi-ssl-tls` takes the bytes a peer sent and returns the bytes to send. It never opens a socket, blocks, or reads a clock, and it builds without `std`, which CI's `no-std` job checks. `Stream`, behind the `std` feature, drives a connection over any `Read + Write` transport, and `s_client` and `s_server` feed the core from their sockets.

## Not claimed

FIPS-style self-test hooks are not a goal today. They would be added if users ask for them.
