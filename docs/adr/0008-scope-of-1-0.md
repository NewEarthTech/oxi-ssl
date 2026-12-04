# 0008: Release 1.0 covers tiers 1 to 3

Status: accepted (2026-12-04)

## Context

OpenSSL 4.1 has about 60 CLI subcommands, more than 100 algorithms, and seven protocol families. The roadmap splits that surface into four tiers (docs/ROADMAP.md, Scope). The definition of done asks that every surface in the agreed scope pass conformance, so the scope has to be fixed before 1.0 can be called finished.

## Decision

Release 1.0 covers tiers 1 to 3:

1. The post-quantum core: digests, HMAC, ML-KEM, ML-DSA, SLH-DSA, DER, PEM, PKCS#8, SPKI, the DRBG, and the CLI commands that use them.
2. Post-quantum TLS 1.3: the classical algorithms TLS 1.3 needs, X.509, TLS 1.3 with the hybrid ML-KEM groups, and `s_client`, `s_server`, `req`, `x509`, and `verify`.
3. Mainstream parity: TLS 1.2, PKCS#12, CMS, PKCS#7, OCSP, the remaining default-provider ciphers, modes, MACs, and KDFs, and their CLI commands.

Tier 4 (DTLS 1.2 and 1.3, QUIC, ECH, HPKE, CMP, RFC 3161 timestamps, Certificate Transparency, SM2, SM3, SM4, LMS, and the legacy provider) comes after 1.0.

## Consequences

- Work runs in tier order. A tier 3 unit starts only when no tier 1 or tier 2 unit is waiting for a free slot.
- Tier 4 code is not written before 1.0.
- Moving any item between tiers needs a new ADR.
