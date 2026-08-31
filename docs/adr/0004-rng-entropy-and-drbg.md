# 0004 — Entropy via getrandom, DRBG in-tree

Status: accepted (2026-08-31)

## Context

std exposes no public RNG, and reaching OS entropy directly means raw syscalls — `unsafe`, per-platform, and exactly the code most likely to be subtly wrong. Meanwhile OpenSSL's RAND behavior (a seeded DRBG) is domain logic we must own for parity.

## Decision

`oxi-ssl-rand` splits at an **entropy seam**: a trait for raw entropy sources, with the production source backed by `getrandom` (the ecosystem's audited syscall shim; admissible under ADR 0003 criterion 1). The **DRBG itself is implemented in-tree**, matching OpenSSL's DRBG behavior (CTR-DRBG per NIST SP 800-90A as the default, as OpenSSL does). no_std consumers supply their own entropy source through the seam.

## Consequences

- One dependency buys us every platform's entropy correctly; the security-relevant DRBG logic stays ours and testable against CAVP DRBG vectors.
- The seam makes deterministic seeding trivial in tests without feature-flag contortions.
