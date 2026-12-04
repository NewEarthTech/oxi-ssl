# 0006: oxi-ssl-rand is a core crate

Status: accepted (2026-12-04)

## Context

ADR 0004 puts an entropy seam in `oxi-ssl-rand` and says no_std users supply their own entropy through it. Key generation, encapsulation, and randomized signing in `oxi-ssl-pkey` need randomness, and `oxi-ssl-pkey` is a no_std crate. A no_std crate cannot depend on a std-only crate.

## Decision

`oxi-ssl-rand` builds with `no_std` and `alloc`, like the other core crates. It defines the `Rng` trait that key generation takes and the `EntropySource` trait that feeds the DRBG. The CTR-DRBG builds without std. The `std` feature, on by default, adds the OS entropy source backed by `getrandom`.

## Consequences

- `oxi-ssl-pkey` depends on `oxi-ssl-rand` with default features off.
- The no_std CI job checks `oxi-ssl-rand`.
- `oxi-ssl-rand` depends on `oxi-ssl-symm` for AES, which CTR-DRBG uses.
