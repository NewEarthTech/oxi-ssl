# 0003 — Runtime dependency policy

Status: accepted (2026-08-31)

## Context

The pitch is an unimpeachable supply chain. Zero dependencies is the ideal, but taken literally it forbids OS entropy, constant-time primitives, and secret scrubbing — the places where "write it yourself in safe Rust" is either impossible or *less* safe than a small, heavily-audited crate. The failure mode on the other side is reflexive `cargo add`.

## Decision

A runtime dependency is admissible only when it is at least one of:

1. **A platform interface** (e.g. `getrandom` — raw OS entropy syscalls).
2. **A security property safe Rust cannot guarantee alone** (e.g. `subtle` for constant-time selection, `zeroize` for non-elided secret scrubbing).
3. **Impossible in safe std Rust** for some other demonstrated reason.

Every addition requires its own ADR and an entry in the allowlist in `scripts/policy-gates.sh`, which CI enforces against `cargo metadata`. Pre-approved by this ADR and ADR 0004: `getrandom`, `subtle`, `zeroize`. Dev-dependencies (criterion, test-vector tooling) are unrestricted but still pass cargo-deny.

**Honesty clause:** the guarantee we advertise is "no unsafe code *in our tree*, and a named, vetted, minimal set of dependencies that use unsafe where safe Rust cannot go" — not a purity we can't deliver. Say it that way everywhere.

## Consequences

- The dependency graph stays enumerable in one sentence; cargo-deny plus the allowlist make drift a CI failure, not a review nitpick.
- Everything else — bignum, ASN.1, ciphers, TLS — is written in-tree, which is the point and also the cost.
