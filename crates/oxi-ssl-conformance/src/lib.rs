//! Conformance suite for oxi-ssl.
//!
//! Two halves, both aimed at the OpenSSL 3.5 LTS baseline (docs/PARITY.md):
//! 1. Known-answer tests: NIST CAVP, Project Wycheproof, RFC vectors.
//! 2. Differential tests against a real `openssl` binary (the "oracle").

#![forbid(unsafe_code)]

use std::process::Command;

/// The OpenSSL release line conformance is measured against.
pub const PARITY_TARGET: &str = "3.5";

/// Locate a usable `openssl` oracle binary, if one is on PATH.
///
/// Differential tests call this and skip (pass vacuously, loudly) when the
/// oracle is absent, so the suite runs anywhere but only *bites* where an
/// oracle exists (CI installs one).
pub fn oracle() -> Option<Oracle> {
    let out = Command::new("openssl").arg("version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(Oracle {
        version: String::from_utf8_lossy(&out.stdout).trim().to_string(),
    })
}

/// A resolved `openssl` binary to test against.
pub struct Oracle {
    /// Output of `openssl version`.
    pub version: String,
}
