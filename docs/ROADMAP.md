# Roadmap

oxi-ssl is finished when it is a stable, up-to-date, memory-safe port of OpenSSL that handles post-quantum cryptography. This file turns each part of that sentence into a check, splits the work into milestones, and says which milestone is in progress. Decisions live in `docs/adr/`. The decision log for each working session lives in `docs/audit/decisions.tsv`.

## Definition of done

The project is finished when every check below passes on `main`.

| Requirement | Check |
|---|---|
| Memory-safe | `scripts/policy-gates.sh` passes. No Rust file in the tree uses `unsafe`, every crate root has `#![forbid(unsafe_code)]`, every crate inherits the workspace lint that forbids it, no crate has a `build.rs`, and the runtime dependencies are `getrandom`, `subtle`, and `zeroize` only. `cargo deny check` passes. |
| Stable | CI passes on Linux, macOS, and Windows, on stable Rust and on the MSRV, with zero warnings. Every parser has a fuzz target that runs for one CPU hour with no panic, hang, or out-of-memory. |
| Up-to-date | The parity target is the newest OpenSSL release line (ADR 0005). The differential suite passes against the newest patch release of that line. |
| Port of OpenSSL | Every surface in the agreed scope passes conformance. Each algorithm passes its known-answer tests. Each file format round-trips with the oracle. Each TLS version and group completes a handshake with the oracle. Each in-scope CLI subcommand passes its recorded cases. |
| Post-quantum | ML-KEM-512, ML-KEM-768, ML-KEM-1024, ML-DSA-44, ML-DSA-65, ML-DSA-87, and the 12 SLH-DSA parameter sets pass the NIST ACVP vectors. Their keys, ciphertexts, and signatures round-trip with the oracle in both directions. A TLS 1.3 handshake with the oracle negotiates `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and the pure ML-KEM groups. |

## Scope

OpenSSL 4.1 has about 60 CLI subcommands, more than 100 algorithms, and seven protocol families, so the work is split into tiers. Release 1.0 covers tiers 1 to 3 (ADR 0008).

| Tier | Contents | Scope |
|---|---|---|
| 1 | Digests, HMAC, ML-KEM, ML-DSA, SLH-DSA, DER, PEM, PKCS#8, SPKI, the DRBG, and the CLI commands that use them | 1.0, in progress |
| 2 | Post-quantum TLS 1.3: X25519, X448, the NIST P-curves, Ed25519, Ed448, RSA, AES-GCM, ChaCha20-Poly1305, HKDF, X.509, TLS 1.3, `s_client`, `s_server`, `req`, `x509`, `verify` | 1.0, in progress |
| 3 | Mainstream parity: TLS 1.2, PKCS#12, CMS, PKCS#7, OCSP, the remaining default-provider ciphers, modes, MACs, and KDFs, and their CLI commands | 1.0 |
| 4 | DTLS 1.2 and 1.3, QUIC, ECH, HPKE, CMP, RFC 3161 timestamps, Certificate Transparency, SM2, SM3, SM4, LMS, and the legacy provider | After 1.0 |

## Milestones

| Id | Milestone | Depends on | State |
|---|---|---|---|
| M0 | This plan, the contributor rules, the shared test helpers, and oracle selection | none | done |
| M1 | Digests: SHA-1, SHA-2, SHA-3, SHAKE, and HMAC | M0 | open |
| M2 | ML-KEM, ML-DSA, and SLH-DSA | M1 | open |
| M3 | DER and PEM, then PKCS#8 and SPKI for the post-quantum keys | M0, then M2 | open |
| M4 | AES, CTR-DRBG, and OS entropy | M0 | done |
| M5 | CLI: `dgst`, `genpkey`, `pkey`, `pkeyutl`, `list`, `rand`, and `version` for the tier 1 algorithms | M1 to M4 | open |
| M6 | Classical algorithms for TLS 1.3 | M1, M4 | open |
| M7 | X.509 parsing, building, and path validation, with ML-DSA certificates | M3, M6 | open |
| M8 | TLS 1.3 client and server with the hybrid ML-KEM groups | M6, M7 | open |
| M9 | CLI parity for `req`, `x509`, `verify`, `s_client`, `s_server`, and `enc` | M7, M8 | open |
| M10 | Tier 3 | M9 | open |

### M1 digests

- `oxi-ssl-hash` implements SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256, and HMAC over each fixed-length digest.
- Verified by the NIST ACVP and CAVP vectors and by `openssl dgst` on random inputs of every length from 0 to 1,000 bytes.

### M2 post-quantum algorithms

- `oxi-ssl-pkey` gets one module per standard: `ml_kem` (FIPS 203), `ml_dsa` (FIPS 204), and `slh_dsa` (FIPS 205).
- Each module exposes the standard's deterministic internal functions and a wrapper that draws randomness from `oxi_ssl_rand::Rng`.
- Verified by the NIST ACVP vectors for key generation, encapsulation, decapsulation, signing, and verification, and by the Wycheproof and C2SP vectors where they exist.

### M3 encodings

- `oxi-ssl-asn1` implements a DER reader and writer. `oxi-ssl-pem` implements RFC 7468 PEM.
- The post-quantum keys encode as PKCS#8 and SPKI in the formats the oracle reads and writes, byte for byte for keys made from the same seed.
- Verified by round-trips with the oracle and by the fixtures in `crates/oxi-ssl-conformance/vectors/oracle/`.

### M4 randomness

- `oxi-ssl-symm` implements constant-time AES-128, AES-192, and AES-256.
- `oxi-ssl-rand` implements the entropy seam and CTR-DRBG with AES-256 and the derivation function (SP 800-90A), with OS entropy from `getrandom` behind the `std` feature.
- Verified by the FIPS 197 and ACVP AES vectors and the ACVP DRBG vectors.

### M5 command line

- `oxi-ssl` accepts the subcommands and flags `openssl(1)` accepts for the tier 1 algorithms and writes the same output.
- Verified by replaying CLI cases recorded from the oracle (`rust/app-cases/`, replayed with `rust-anything app replay`) and by round-trips: oxi-ssl writes, the oracle reads, and the reverse.
- `scripts/cli-cases.sh` records the cases from 4.1.1, one per command line in `rust/app-cases/cases.jsonl`. Replay them from the repository root with `cargo build --release -p oxi-ssl-cli`, then `rust-anything app replay . --build "$PWD/target/release/oxi-ssl"`; every case must pass. `rust/app-cases/README.md` says what the corpus leaves out and why.

## How a unit is verified

1. Known-answer tests run the NIST, Wycheproof, C2SP, and RFC vectors in `crates/oxi-ssl-conformance/vectors/`. The README in that folder names each source, commit, and license.
2. Differential tests run the same input through oxi-ssl and through every oracle in `OXI_SSL_ORACLES`, a colon-separated list of `openssl` binaries that defaults to `openssl` on `PATH`. They compare deterministic output byte for byte and round-trip everything else.
3. The gates are `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` on stable and on Rust 1.98, the no_std check, and `scripts/policy-gates.sh`.
4. A second reviewer reads each algorithm against its specification and against the rules in `CONTRIBUTING.md` before it merges.

## Claims

A session claims a unit here before it starts and marks the unit done with its verification result.

| Unit | Branch | State |
|---|---|---|
| M0 | `pqc-slice` | done |
| M1 digests and HMAC | `pqc-slice-hash`, `pqc-slice-hash-fix` | merged: 2,282 ACVP records, 139,196 oracle comparisons per oracle; reviewed on two models; the fix round's first wave finishes every hash, XOF, and HMAC in place, wipes the message schedule and block buffer after each compression, keeps no padded HMAC key, and absorbs and squeezes SHAKE a lane at a time, so residue probes find no copy of an input, key, padded key, or midstate; the second wave moved ML-KEM, Ed25519, Ed448, and `dgst` to the in-place forms and deleted the by-value ones, which took ML-KEM's last stack copies to zero |
| M2 test vectors | `pqc-slice-pqc-vectors` | done: 43 files from ACVP, CCTV, and Wycheproof, checked against models written from the FIPS text |
| M2 and M5 oracle survey and fixtures | `pqc-slice-oracle` | done: fixtures regenerate byte for byte from 4.1.1 |
| M3 DER and PEM | `pqc-slice-der-pem`, `pqc-slice-der-pem-fix` | merged: 17 of 17 oracle fixtures byte-equal on both oracles, 56 PEM leniency cases; reviewed on two models; the fix round adds a BER-to-DER normalizer used only at the key-file boundary, so the six BER key files both oracles read and RFC 5958 requires now read and write back as DER, adds a label-first PEM read, makes `Pem`'s fields private and `pem::encode` zeroizing, redacts `Debug` on every type that can hold a secret, and accepts a blank line after BEGIN only in OpenSSL's layout; 188 of 195 mutants are killed, the rest being the zeroize removals the no-`unsafe` ruling accepts and one equivalent; a differential of 20,000 inputs per oracle against `asn1parse` finds 0 bytes different and 0 over-accepts |
| M4 AES and CTR-DRBG | `pqc-slice-aes-drbg`, `pqc-slice-aes-fix` | done: FIPS 197, ACVP AES-ECB and CTR-DRBG, NIST CAVP CTR_DRBG (480 records through `CtrDrbg::new`), 592 blocks per oracle; reviewed on two models, all 10 findings fixed with a test that kills each mutation |
| M5 option parser, `help`, `version` | `pqc-slice` | done |
| M5 `dgst`, `rand`, `list`, and the CLI corpus | `pqc-slice-cli` | merged: all 299 recorded OpenSSL 4.1.1 command lines replay (`rust/app-cases/`); `dgst` output byte-equal to both oracles over 154,173 comparisons each, HMAC included; reviewed on two models with the key commands, fixes below |
| M6 X25519, X448, Ed25519, Ed448 | `pqc-slice-curves` | merged: RFC 7748 and 8032, Wycheproof, ACVP XECDH and EDDSA, ed25519-speccheck, and crafted edge cases; every acceptance rule and every deterministic signature agrees with both oracles; reviewed on two models; the fix round (`pqc-slice-curves-fix`) keeps every secret in a zeroizing heap home built in place and wipes the stack each operation used, so stack probes find no copy of the seed, secret scalar, nonce prefix, private key, or shared secret after any operation, in release and debug builds |
| M6 ECDH and ECDSA over P-256, P-384, P-521 | `pqc-slice-nist-ec`, `pqc-slice-ec-perf` | merged: ACVP, CAVP, RFC 6979, and Wycheproof vectors; ECDH, ECDSA, and RFC 6979 agree with both oracles; reviewed on two models; the fix round (`pqc-slice-ec-fix`) closed all 7 findings, each with a test shown to catch its mutation, and a P-256 stack probe finds no copy of d, k, k⁻¹, or the shared secret after signing or key agreement; the speed unit (`pqc-slice-ec-perf`) adds a fixed-base comb for k·G, a signed window for d·Q, Jacobian doubling runs, a Mersenne reduction for P-521, and variable-time verification on public values only, so P-256 signs in 1.39 times OpenSSL's time (was 5.5 to 13 times), verifies in 1.54 and agrees in 1.75, while P-384 and P-521 run 2 to 8 times faster than OpenSSL; `scripts/ct-check.sh` scans every secret path on all three curves and finds nothing, and stack probes still find no secret; independent review in progress |
| M6 big integers and RSA signatures | `pqc-slice-rsa`, `pqc-slice-rsa-fix`, `pqc-slice-rsa-perf` | merged: constant-time Montgomery arithmetic and FIPS 186-5 key generation; ACVP keyGen, sigGen, sigVer, and signature primitive, and 12 Wycheproof files; PKCS#1 v1.5 signatures byte-equal to both oracles, PSS verified both ways under every salt setting, generated keys pass `openssl rsa -check`; reviewed on two models; the fix round wipes every big-integer scratch buffer, keeps the Montgomery constants in one heap home, routes every secret selection through `subtle`, removes division by secret shift counts, and wipes the stack after each private-key operation, so residue probes find no copy of p, q, dP, dQ, or the Montgomery constants after key loading, generation, signing, or drop; 33 of 35 mutants are killed, and the other two are an equivalent one and one that exposed dead code, now deleted; the speed unit adds separated-operand Montgomery kernels with a dedicated square, loads primes at their own width, checks a key's consistency through dP and dQ, and refuses any part longer than the modulus before arithmetic, so RSA-2048 signing takes 34% fewer instructions, verification matches OpenSSL's instruction count, loading costs a quarter of what it did, and a crafted key with 64 KiB primes is refused in 0.2 ms instead of 32 s; `scripts/ct-check.sh` scans RSA and its big-integer code and finds nothing; RSA-2048 signing remains about twice OpenSSL's time, whose AVX2 and mulx code needs `unsafe` |
| M6 AES-GCM, ChaCha20-Poly1305, CBC, CTR, HKDF, PBKDF2 | `pqc-slice-aead`, `pqc-slice-aead-fix`, `pqc-slice-aead-fix2` | merged: RFC 8439, ACVP AES-GCM, CBC, and CTR, Wycheproof AES-GCM, ChaCha20-Poly1305, and HKDF, RFC 5869, 6070, and 7914; CBC, CTR, HKDF, and PBKDF2 byte-equal to `openssl enc` and `openssl kdf` on both oracles, failures included; reviewed on two models; the fix round keeps GHASH's key, the ChaCha20 key and state, and Poly1305's r, s, and accumulator in zeroized heap homes built in place, finishes every MAC in place, routes Poly1305's final select through `subtle`, and wipes the stack after every seal, open, HKDF, and PBKDF2 call, so residue probes find no key material where they found 464 copies before; `scripts/ct-check.sh` scans the AEADs and their cores on riscv64 and x86_64 and finds nothing; 81 of 84 mutants are killed, one is equivalent and one survives only in release builds; a follow-up round gives CTR's keystream, CBC's buffered blocks, and HMAC's states heap homes and wipes the stack after every HMAC call, so residue probes find none of 1,243 copies they found before, including the HMAC midstates the TLS record-layer review measured |
| M3 PKCS#8 and SPKI, part 1 | `pqc-slice-pkcs8`, `pqc-slice-pkcs8-fix` | merged: every ML-KEM, ML-DSA, and SLH-DSA key file from both oracles (144 per version, all six private-key forms) and the X25519, X448, Ed25519, Ed448, and EC fixtures read and write back byte for byte; keys oxi-ssl writes pass 207 checks per oracle; no panic over 660,010 truncations and 3,990 random changes; the DER writer wipes its buffer when it grows; reviewed on two models; the fix round checks 111 edge cases against both oracles' verdicts and needs no oracle to check oxi-ssl's, parses the `[0]` attributes, draws the message of the ML-KEM import pairwise test from the caller's generator as OpenSSL does by default, and records every input OpenSSL reads and oxi-ssl refuses on purpose; all 45 mutants are killed; BER key files and the label-first PEM read come with the DER and PEM fix round |
| M3 encrypted PKCS#8, SEC 1, and RSA key files, part 2 | `pqc-slice-pkcs8-part2` | merged: PBES2 with PBKDF2 over 11 HMAC PRFs and AES-128, 192, and 256-CBC, read and written with 4.1.1's defaults; 64 encrypted fixtures per oracle decrypt to the oracle's plaintext and write back byte for byte, and 6 unsupported schemes are refused; a wrong passphrase, bad padding, and a malformed decrypted key give one error; SEC 1 EC keys, and RSA and RSA-PSS keys in PKCS#8, PKCS#1, and SPKI round-trip with both oracles, multi-prime keys refused; 202 recorded edge cases; no panic over about 450,000 truncations and 6,890 random changes per oracle; every key file passes through the BER normalizer and every nested encoding through `Reader::encapsulated`; independent review in progress |
| M2 ML-KEM | `pqc-slice-ml-kem`, `pqc-slice-ml-kem-fix` | merged: ACVP (201 records), Wycheproof (171), and C2SP CCTV; keys, ciphertexts, and shared secrets agree with both oracles in both directions, implicit rejection included; reviewed on two models; the fix round reduces every coefficient with exact arithmetic and no select, builds every secret in place in a zeroizing heap home, and refuses an expanded key whose ŝ is not reduced, as both oracles do; `scripts/ct-check.sh` scans the optimized riscv64 and x86_64 code of key generation, encapsulation, and decapsulation for any branch, select, memory index, or division on a secret and finds none; the hash crate's second wave removed the last stack copies of σ and r, so residue probes find no ML-KEM secret after any operation on any set |
| M2 ML-DSA | `pqc-slice-ml-dsa`, `pqc-slice-ml-dsa-fix` | merged: ACVP (231 records), Wycheproof (557), and C2SP CCTV; keys and deterministic, context, raw-message, and external-mu signatures byte-equal to both oracles, and each side verifies the other's hedged signatures; reviewed on two models; the fix round reduces with exact arithmetic and no secret-derived masks, so `scripts/ct-check.sh` finds no branch, select, memory index, or division on a secret in key generation, key loading, or signing on riscv64 and x86_64; signing stops at the attempt limit of FIPS 204 Appendix C; 9 more ACVP records sign with every pre-hash function; residue probes find no secret after any operation |
| M2 SLH-DSA | `pqc-slice-slh-dsa`, `pqc-slice-slh-dsa-fix` | merged: all 12 parameter sets; ACVP key generation, signing, and verification; keys and deterministic, hedged, raw-message, and pre-hash signatures byte-equal to both oracles; reviewed on two models; the fix round keeps the private key in one zeroizing heap allocation filled in place and derives every WOTS+ and FORS secret straight into the slot that ends up holding its public image, so residue probes find no copy of SK.seed, SK.prf, or a chain secret after any operation; all 12 pre-hash functions are checked offline against fixtures from both oracles, and every length and context check has a test that catches its mutation |
| M5 `genpkey`, `pkey`, `pkeyutl`, and `dgst -sign` and `-verify` | `pqc-slice-cli-keys`, `pqc-slice-cli-fix` | merged: all 865 recorded OpenSSL 4.1.1 command lines replay; keys, KEM secrets, signatures, and derived secrets pass both ways with both oracles, 152 round trips per oracle; integer options read as 4.1.1 reads them; 58 cases pending with their reasons, the encrypted, RSA, and SEC 1 key cases waiting for M3b part 2; reviewed on two models; the fix round makes `-` stdin and stdout as 4.1.1 does, digests ECDSA input under `-digest` and `-rawin`, takes arguments as the bytes given, matches 4.1.1's integer, format-name, and `version` handling, reads BER and SEC 1 private keys, and leaves no key text, seed, or derived secret in freed memory; all 978 recorded cases now replay inside `cargo test` on every CI platform; a write failure exits 1 on purpose where 4.1.1 exits 0 and can lose a new key; a closed stdin reads as empty, because Rust's runtime reopens it as /dev/null before main and telling the two apart needs `libc` |
| M7 X.509 certificates, part 1 | `pqc-slice-x509` | merged: certificates parse, write back byte for byte, verify, and are built and signed for ML-DSA, SLH-DSA, Ed25519, Ed448, and ECDSA; per oracle, 126 fixtures read and write back and 120 signatures verify, and 41 self-signed certificates and 11 chains that oxi-ssl builds equal the oracle's byte for byte and pass `openssl verify`; all 112 certificates of the system trust store read and write back; a 42-case strictness survey records each oracle's verdict; RSA signatures wait for RSA key files (M3b part 2), and path validation is part 2 |
| M7 X.509 path validation, part 2 | `pqc-slice-x509-path` | merged: path building through untrusted intermediates with backtracking, bounded at 1024 expansions; RFC 5280 section 6.1 validation with the RFC 9618 policy graph, name constraints, purposes, RFC 9525 identities, and security levels; errors carry `openssl verify`'s code, depth, and text; trust stores from a CA file or a hashed directory, the subject hash matching `x509 -subject_hash` on all 112 system roots; RSA and RSASSA-PSS verification; 857 oracle fixture runs and the 9,785 cases of x509-limbo, where oxi-ssl agrees with the expected result on 9,732 against 9,696 for 4.1.1 and every difference carries its rule; both part 1 reviews' findings fixed, the quadratic duplicate-extension check among them; RFC 9618's exponential policy chain in 2.5 ms; independent review pending |
| M8 TLS 1.3 key schedule and record layer | `pqc-slice-tls-records` | merged: sans-I/O (ADR 0009); all five RFC 8448 traces derive every secret and seal and open every record byte for byte; 18 real sessions between the oracles' `s_server` and `s_client` (three suites with X25519MLKEM768, X25519, and P-256, on both oracles) open record by record from the logged secrets, KeyUpdate and the exporter included; the key schedule equals `openssl kdf` under every suite; record throughput is bounded by the portable AEADs, 8 to 37 times below OpenSSL's AES-NI and vector code |
