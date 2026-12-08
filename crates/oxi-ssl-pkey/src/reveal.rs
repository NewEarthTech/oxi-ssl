//! The few values that leave the constant-time code: the outcomes the
//! specifications let a key operation show, and whether the random generator
//! filled a buffer.
//!
//! Each is an out-of-line function that the constant-time scans
//! (`scripts/ct-scans/*.scan`) name with `declassify`. The scans then take
//! what one returns as public, so a branch on it is allowed, while every
//! other branch, memory index, or division on a secret is still found.

use oxi_ssl_rand::Rng;
use subtle::Choice;

/// Whether `outcome` holds, released: an outcome the specifications let a
/// key operation show, which every caller reports or answers with a new
/// candidate. There are five:
///
/// - a degenerate product or signature: a scalar multiple that is the point
///   at infinity, which no valid key or nonce gives and which is reported as
///   an error, or an ECDSA `r` or `s` of zero, which FIPS 186-5 answers with
///   a new nonce, at odds below 2^-32;
/// - a rejected candidate: a nonce or key candidate out of range (FIPS
///   186-5 appendices A.2.2 and A.3.2, RFC 6979 section 3.2, SP 800-56A
///   Rev. 3 section 5.6.1.1.4), an RSA key from new primes whose `d` is not
///   above `2^(nlen / 2)` (FIPS 186-5 Appendix A.1.1, step 3.c), an RSA
///   blinding value with no inverse modulo `n`, or an ML-DSA signing
///   candidate that fails a norm or hint check (FIPS 204
///   Algorithm 7, and the module documentation of `crate::ml_dsa`, "Side
///   channels"), whose rate of rejection does not depend on the key;
/// - whether a private key read from its encoding is valid, which the
///   caller is told by the error it gets;
/// - an all-zero Diffie-Hellman shared secret, which only a peer key of
///   small order gives and which is refused, as OpenSSL refuses it;
/// - an RSA private operation whose result fails its check against `e`,
///   which only a fault in the computation gives and which is reported as
///   an error.
///
/// One function serves all five: the compiler merges functions with the
/// same body, so separate ones would reach the scans under one name anyway.
#[inline(never)]
pub(crate) fn reveal(outcome: Choice) -> bool {
    bool::from(outcome)
}

/// Fills `out` with bytes from `rng`, which hold a secret from then on. The
/// scans name the generator's state secret, so they take `out` as secret
/// after the call; whether the generator succeeded does not depend on what
/// it wrote, and the caller may branch on it.
#[inline(never)]
pub(crate) fn draw_secret(rng: &mut dyn Rng, out: &mut [u8]) -> Result<(), oxi_ssl_rand::Error> {
    rng.fill_bytes(out)
}
