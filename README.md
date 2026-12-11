# oxi-ssl

OpenSSL, rewritten in Rust. From the specs, not the source.

I know. I've heard the jokes too. But here's the thing: OpenSSL is the C codebase with the biggest blast radius still shipping — TLS for most of the internet, parsing attacker-controlled bytes all day, decades of memory-safety CVEs behind it. That's not a dunk on the OpenSSL team. That's just what C does to parsers.

So: same behavior, same formats, same wire protocol, same CLI flags. None of the C.

## The rules

1. **No unsafe code in this tree.** `#![forbid(unsafe_code)]` in every crate. CI checks. Not a vibe — a compiler error.
2. **No build scripts.** Zero `build.rs`. What you read is what compiles.
3. **Dependencies you can count on one hand.** Exactly three: `getrandom`, `subtle`, `zeroize` — the three places where "write it yourself" is *less* safe than a small audited crate. Every addition needs an ADR (see `docs/adr/0003`). Everything else — bignum, ASN.1, ciphers, TLS — gets written here.
4. **Clean room.** Built from RFCs, NIST pubs, and observed behavior. Nobody here reads OpenSSL's source. Provenance stays boring.

## Parity

Target: **OpenSSL 4.1**, the newest release line. Parity means behavior — interoperates on the wire, reads and writes the same files, `oxi-ssl` takes the same flags as `openssl(1)`. It does NOT mean a mirrored C API. You will not find `EVP_PKEY_CTX_new_from_pkey` here and you should thank us for that.

Crate versions are our own semver (starting 0.x); the OpenSSL line each release replaces is declared in [docs/PARITY.md](docs/PARITY.md), and in code as `oxi_ssl::PARITY_TARGET`. Measured three ways: known-answer vectors (ACVP, CAVP, Wycheproof, C2SP, RFCs), differential tests against real `openssl` 4.1 and 3.5 binaries, and 9,081 command lines recorded from `openssl` 4.1.1 that `oxi-ssl` replays byte for byte.

## Layout

- `crates/oxi-ssl` — the facade. Start here.
- `crates/oxi-ssl-*` — the libraries: bignum, asn1, pem, hash, symm, pkey, rand, x509, pkcs, cms, ocsp, tls. All twelve and the facade build as `no_std` + `alloc`, and CI checks each one on a bare-metal target.
- `crates/oxi-ssl-cli` — the `oxi-ssl` command: 35 commands, every `openssl` 4.1.1 command that 1.0 covers. [docs/PARITY.md](docs/PARITY.md#commands) lists them and where the other 19 go.
- `crates/oxi-ssl-conformance` — the test-vector and oracle suite.
- `crates/oxi-ssl-fuzz`, `crates/oxi-ssl-bench`, `crates/oxi-ssl-ct-*` — the fuzzer, the benchmarks, and the constant-time scanner's self-test. Not published.
- `docs/adr/` — why things are the way they are.

## Status

Pre-release, 0.1.0-alpha.2, with the facade, the twelve libraries, and the command line on crates.io. The guarantees are enforced and the crypto is written, checked against known-answer vectors and real `openssl` binaries: ML-KEM, ML-DSA, and SLH-DSA; RSA with two or more primes, finite-field Diffie-Hellman, the NIST curves, X25519, X448, Ed25519, and Ed448; AES and its modes, ChaCha20-Poly1305, Triple DES, Camellia, and ARIA; the digests, MACs, and KDFs; X.509, PKCS #8, PKCS #12, CMS, and OCSP; TLS 1.3 with the hybrid ML-KEM groups, and TLS 1.2; and the `oxi-ssl` command line.

1.0 still needs four groups of options to match 4.1.1: property queries, three MACs in `dgst -mac`, three options of `genpkey` and `pkeyutl`, and `list`'s options. Then the release commit needs a clean CI run, every fuzz target's CPU hour, the long correctness tests CI skips, and a performance run on a quiet machine. [docs/ROADMAP.md](docs/ROADMAP.md) tracks each item. The API will change before 0.1.0. It is not ready for production use yet.
