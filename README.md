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

Crate versions are our own semver (starting 0.x); the OpenSSL line each release replaces is declared in [docs/PARITY.md](docs/PARITY.md). Measured two ways: known-answer vectors (CAVP, Wycheproof, RFCs) and differential tests against a real `openssl` binary.

## Layout

- `crates/oxi-ssl` — the facade. Start here.
- `crates/oxi-ssl-*` — bignum, asn1, pem, hash, symm, pkey, rand, x509, pkcs, cms, tls, cli. Core crates are `no_std` + `alloc`.
- `crates/oxi-ssl-conformance` — the test-vector and oracle suite.
- `docs/adr/` — why things are the way they are.

## Status

Pre-release, 0.1.0-alpha.1. The guarantees are enforced and the crypto is written, checked against known-answer vectors and real `openssl` binaries: ML-KEM, ML-DSA, and SLH-DSA; RSA, the NIST curves, Ed25519, and Ed448; AES and ChaCha20-Poly1305; X.509, PKCS #8, and CMS; TLS 1.3 and 1.2; and the `oxi-ssl` command line. The API will change before 0.1.0. It is not ready for production use yet.
