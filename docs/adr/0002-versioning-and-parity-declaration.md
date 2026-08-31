# 0002 — Own semver, explicit parity declaration

Status: accepted (2026-08-31)

## Context

The intuitive scheme — crate version mirrors the OpenSSL version it replaces — burns semver: publishing `3.5.0` forfeits majors 0–3 and leaves no honest way to signal our own breaking changes without lying about parity. crates.io versions must carry *our* compatibility contract.

## Decision

Crates use their **own semver, starting at 0.x**. The OpenSSL release line a release drop-in replaces is declared explicitly instead: in `docs/PARITY.md`, in release notes, and in code as a queryable constant (e.g. `oxi_ssl_conformance::PARITY_TARGET`). All workspace crates share one version (workspace `version`), bumped in lockstep.

## Consequences

- We can break our Rust API without implying anything about OpenSSL compatibility, and vice versa.
- Users must read the parity declaration rather than the version number; the README and docs must keep it prominent.
- Rejected: mirroring major.minor only — still couples our breaking-change cadence to OpenSSL's release calendar.
