//! The TLS 1.0 to 1.2 pseudorandom function, as OpenSSL's TLS1-PRF computes
//! it (RFC 2246 section 5 and RFC 5246 section 5).
//!
//! `P_hash(secret, seed)` is `HMAC(secret, A(1) || seed) || HMAC(secret,
//! A(2) || seed) || ...`, where `A(0) = seed` and `A(i) = HMAC(secret,
//! A(i - 1))`. TLS 1.2 takes the PRF as `P_hash` with the cipher suite's
//! hash; TLS 1.0 and 1.1, which OpenSSL selects with the MD5-SHA1 digest,
//! XOR `P_MD5` keyed with the first half of the secret with `P_SHA-1` keyed
//! with the second, the halves sharing the middle byte of an odd-length
//! secret. The seed is the label followed by the seed of the RFC, as
//! OpenSSL concatenates its `seed` parameters.
//!
//! Every derivation runs under a stack wipe, and the chaining values A(i)
//! and each block of output live in zeroizing storage.

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error, Hmac, Md5, Sha1};

/// `P_hash` over `D` (RFC 5246 section 5): fills `out` from `secret` and
/// `seed`, OpenSSL's TLS1-PRF with a digest other than MD5-SHA1.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `seed` is empty, which OpenSSL refuses;
/// `out` is then unchanged.
pub fn derive<D: Digest>(secret: &[u8], seed: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if seed.is_empty() {
        return Err(Error::InvalidParameter);
    }
    wiping_stack::<KDF_STACK_WORDS, _>(|| p_hash::<D>(secret, seed, out, false));
    Ok(())
}

/// The TLS 1.0 and 1.1 PRF (RFC 2246 section 5): `P_MD5(S1, seed) XOR
/// P_SHA-1(S2, seed)`, where S1 is the first and S2 the last
/// `ceil(secret.len() / 2)` bytes of `secret`. OpenSSL computes it for
/// TLS1-PRF with the MD5-SHA1 digest.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `seed` is empty; `out` is then
/// unchanged.
pub fn derive_md5_sha1(secret: &[u8], seed: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if seed.is_empty() {
        return Err(Error::InvalidParameter);
    }
    let half = secret.len().div_ceil(2);
    wiping_stack::<KDF_STACK_WORDS, _>(|| {
        p_hash::<Md5>(&secret[..half], seed, out, false);
        p_hash::<Sha1>(&secret[secret.len() - half..], seed, out, true);
    });
    Ok(())
}

/// [`derive()`] with the hash chosen at run time, and [`derive_md5_sha1`]
/// for [`Algorithm::Md5Sha1`].
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive()`].
pub fn derive_dyn(
    algorithm: Algorithm,
    secret: &[u8],
    seed: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if algorithm == Algorithm::Md5Sha1 {
        return derive_md5_sha1(secret, seed, out);
    }
    with_digest!(algorithm, D => derive::<D>(secret, seed, out))
}

/// `P_hash(secret, seed)` into `out`, or XORed into it when `xor` is set.
/// Out of line, so the constant-time scan (scripts/ct-scans/tls1-prf.scan)
/// roots it for each hash.
#[inline(never)]
fn p_hash<D: Digest>(secret: &[u8], seed: &[u8], out: &mut [u8], xor: bool) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(secret);
    let mut a = Zeroizing::new(D::ZEROED_OUTPUT);
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    mac.absorb(seed);
    mac.finish_into(&mut a);
    for chunk in out.chunks_mut(D::OUTPUT_LEN) {
        mac.absorb((*a).as_ref());
        mac.absorb(seed);
        mac.finish_into(&mut block);
        let block = &(*block).as_ref()[..chunk.len()];
        if xor {
            for (byte, mask) in chunk.iter_mut().zip(block) {
                *byte ^= mask;
            }
        } else {
            chunk.copy_from_slice(block);
        }
        mac.absorb((*a).as_ref());
        mac.finish_into(&mut a);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{derive, derive_dyn, derive_md5_sha1};
    use crate::{Algorithm, Digest, Error, Hmac, Md5, Sha1, Sha256};

    fn hmac<D: Digest>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut mac = Hmac::<D>::default();
        mac.set_key(key);
        for part in parts {
            mac.update(part);
        }
        let mut out = D::ZEROED_OUTPUT;
        mac.finalize_into(&mut out);
        out.as_ref().to_vec()
    }

    /// P_hash written out as RFC 5246 section 5 defines it.
    fn p_hash<D: Digest>(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
        let mut a = hmac::<D>(secret, &[seed]);
        let mut out = Vec::new();
        while out.len() < len {
            out.extend(hmac::<D>(secret, &[&a, seed]));
            a = hmac::<D>(secret, &[&a]);
        }
        out.truncate(len);
        out
    }

    #[test]
    fn p_hash_matches_rfc_5246() {
        for len in [0, 1, 31, 32, 33, 64, 100] {
            let mut out = alloc::vec![0u8; len];
            derive::<Sha256>(b"secret", b"label seed", &mut out).expect("valid");
            assert_eq!(
                out,
                p_hash::<Sha256>(b"secret", b"label seed", len),
                "{len}"
            );
        }
    }

    #[test]
    fn the_tls_1_0_prf_xors_md5_and_sha1_over_the_halves_of_the_secret() {
        for secret in [&b""[..], b"a", b"ab", b"abc", &[7u8; 48]] {
            let half = secret.len().div_ceil(2);
            let expected: Vec<u8> = p_hash::<Md5>(&secret[..half], b"seed", 50)
                .iter()
                .zip(p_hash::<Sha1>(&secret[secret.len() - half..], b"seed", 50))
                .map(|(a, b)| a ^ b)
                .collect();
            let mut out = [0u8; 50];
            derive_md5_sha1(secret, b"seed", &mut out).expect("valid");
            assert_eq!(out[..], expected, "{} bytes", secret.len());
            derive_dyn(Algorithm::Md5Sha1, secret, b"seed", &mut out).expect("valid");
            assert_eq!(out[..], expected, "{} bytes", secret.len());
        }
    }

    #[test]
    fn an_empty_seed_and_shake_are_refused() {
        let mut out = [5u8; 8];
        assert_eq!(
            derive::<Sha256>(b"s", b"", &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            derive_md5_sha1(b"s", b"", &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            derive_dyn(Algorithm::Shake256, b"s", b"x", &mut out),
            Err(Error::NotFixedLength)
        );
        assert_eq!(out, [5; 8]);
    }
}
