# 0007: SystemRng reads the operating system's generator on every request

Status: accepted (2026-12-04)

## Context

OpenSSL's `RAND_bytes` draws from a chain of CTR-DRBG instances in user space, seeded from the operating system. A user-space generator keeps state in process memory, so a forked child starts with its parent's state and, unless something reseeds it, repeats its parent's output. A repeated nonce or key share breaks ECDSA, ML-DSA hedging, and TLS. OpenSSL detects a fork and reseeds; safe Rust has no hook into `fork`, and a check of the process id misses a child that gets the same id in a new PID namespace.

The kernel's generator has none of these problems: it is fork-safe, it reseeds itself, and on Linux it also handles virtual-machine snapshots. Randomness in TLS is a few hundred bytes per handshake, so a system call per request costs little next to the handshake's arithmetic.

## Decision

`oxi_ssl_rand::SystemRng`, the generator the CLI and TLS use, reads the operating system's generator through `getrandom` on every request. It is also an `EntropySource`. `CtrDrbg` stays public and keeps its known-answer tests, for callers who want SP 800-90A output, and for no_std targets, which seed it from their own `EntropySource`.

## Consequences

- No state in process memory can repeat across a fork.
- `openssl list -random-instances` describes DRBG instances that oxi-ssl does not keep; a future `list` implementation reports what oxi-ssl does instead.
- A FIPS 140-3 configuration, if one is ever wanted, would route `SystemRng` through `CtrDrbg` with fork detection; that is a new ADR.
