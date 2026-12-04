//! HKDF, the HMAC-based extract-and-expand key derivation function of
//! RFC 5869.
//!
//! [`extract`], [`expand`], and the one-shot [`derive()`] are generic over the
//! hash; [`extract_dyn`], [`expand_dyn`], and [`derive_dyn`] take an
//! [`Algorithm`] chosen at run time, as `openssl kdf HKDF` does with its
//! `mode` option.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_hash::{Sha256, hkdf};
//!
//! // RFC 5869 Appendix A.1.
//! let ikm = [0x0b; 22];
//! let salt: Vec<u8> = (0x00..=0x0c).collect();
//! let info: Vec<u8> = (0xf0..=0xf9).collect();
//! let mut okm = [0u8; 42];
//! hkdf::derive::<Sha256>(&salt, &ikm, &info, &mut okm)?;
//! assert_eq!(okm[..4], [0x3c, 0xb2, 0x5f, 0x25]);
//! # Ok::<(), oxi_ssl_hash::Error>(())
//! ```

use alloc::vec::Vec;

use zeroize::Zeroize;

use crate::{Algorithm, Digest, Error, Hmac};

/// Run `$body` with `$d` bound to the [`Digest`] type of `$algorithm`, or
/// return [`Error::NotFixedLength`] for SHAKE, which HMAC cannot key.
macro_rules! with_digest {
    ($algorithm:expr, $d:ident => $body:expr) => {
        match $algorithm {
            Algorithm::Sha1 => with_digest!(@run crate::Sha1, $d, $body),
            Algorithm::Sha224 => with_digest!(@run crate::Sha224, $d, $body),
            Algorithm::Sha256 => with_digest!(@run crate::Sha256, $d, $body),
            Algorithm::Sha384 => with_digest!(@run crate::Sha384, $d, $body),
            Algorithm::Sha512 => with_digest!(@run crate::Sha512, $d, $body),
            Algorithm::Sha512_224 => with_digest!(@run crate::Sha512_224, $d, $body),
            Algorithm::Sha512_256 => with_digest!(@run crate::Sha512_256, $d, $body),
            Algorithm::Sha3_224 => with_digest!(@run crate::Sha3_224, $d, $body),
            Algorithm::Sha3_256 => with_digest!(@run crate::Sha3_256, $d, $body),
            Algorithm::Sha3_384 => with_digest!(@run crate::Sha3_384, $d, $body),
            Algorithm::Sha3_512 => with_digest!(@run crate::Sha3_512, $d, $body),
            Algorithm::Shake128 | Algorithm::Shake256 => Err(Error::NotFixedLength),
        }
    };
    (@run $digest:ty, $d:ident, $body:expr) => {{
        type $d = $digest;
        $body
    }};
}

pub(crate) use with_digest;

/// The longest output [`expand`] gives with `D`: 255 hash lengths.
pub const fn max_output_len<D: Digest>() -> usize {
    255 * D::OUTPUT_LEN
}

/// HKDF-Extract (RFC 5869 §2.2): the pseudorandom key `HMAC(salt, ikm)`.
///
/// An empty salt is the RFC's "not provided": HMAC pads a short key with
/// zeros, so it equals a salt of `D::OUTPUT_LEN` zero bytes.
pub fn extract<D: Digest>(salt: &[u8], ikm: &[u8]) -> D::Output {
    let mut mac = Hmac::<D>::new(salt);
    mac.update(ikm);
    mac.finalize()
}

/// HKDF-Expand (RFC 5869 §2.3): fill `okm` from the pseudorandom key `prk`
/// and the context `info`.
///
/// # Errors
///
/// [`Error::OutputTooLong`] if `okm` is longer than
/// [`max_output_len::<D>()`](max_output_len); `okm` is then unchanged.
pub fn expand<D: Digest>(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), Error> {
    if okm.len() > max_output_len::<D>() {
        return Err(Error::OutputTooLong);
    }
    let keyed = Hmac::<D>::new(prk);
    let mut previous: Option<D::Output> = None;
    // T(i) = HMAC(PRK, T(i - 1) | info | i), with T(0) empty. The length
    // check above keeps the block count within the 255 counters.
    for (counter, block) in (1..=u8::MAX).zip(okm.chunks_mut(D::OUTPUT_LEN)) {
        let mut mac = keyed.clone();
        if let Some(t) = &previous {
            mac.update(t.as_ref());
        }
        mac.update(info);
        mac.update(&[counter]);
        let t = mac.finalize();
        block.copy_from_slice(&t.as_ref()[..block.len()]);
        if let Some(mut old) = previous.replace(t) {
            old.as_mut().zeroize();
        }
    }
    if let Some(mut last) = previous {
        last.as_mut().zeroize();
    }
    Ok(())
}

/// HKDF (RFC 5869 §2): [`extract`] then [`expand`] into `okm`.
///
/// # Errors
///
/// [`Error::OutputTooLong`] as for [`expand`].
pub fn derive<D: Digest>(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), Error> {
    if okm.len() > max_output_len::<D>() {
        return Err(Error::OutputTooLong);
    }
    let mut prk = extract::<D>(salt, ikm);
    let expanded = expand::<D>(prk.as_ref(), info, okm);
    prk.as_mut().zeroize();
    expanded
}

/// [`extract`] with the hash chosen at run time. The caller should zeroize
/// the returned key when done with it.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256.
pub fn extract_dyn(algorithm: Algorithm, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, Error> {
    with_digest!(algorithm, D => Ok(extract_to_vec::<D>(salt, ikm)))
}

fn extract_to_vec<D: Digest>(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut prk = extract::<D>(salt, ikm);
    let copy = prk.as_ref().to_vec();
    prk.as_mut().zeroize();
    copy
}

/// [`expand`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and
/// [`Error::OutputTooLong`] as for [`expand`].
pub fn expand_dyn(
    algorithm: Algorithm,
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => expand::<D>(prk, info, okm))
}

/// [`derive()`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and
/// [`Error::OutputTooLong`] as for [`expand`].
pub fn derive_dyn(
    algorithm: Algorithm,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive::<D>(salt, ikm, info, okm))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{derive, derive_dyn, expand, extract, extract_dyn, max_output_len};
    use crate::{Algorithm, Digest, Error, Sha1, Sha256, Sha512};

    #[test]
    fn the_longest_output_is_255_hash_lengths() {
        fn check<D: Digest>() {
            let max = max_output_len::<D>();
            assert_eq!(max, 255 * D::OUTPUT_LEN);
            let mut okm = vec![0u8; max];
            assert_eq!(expand::<D>(&[1; 32], b"info", &mut okm), Ok(()));
            let mut too_long = vec![7u8; max + 1];
            assert_eq!(
                derive::<D>(b"salt", b"ikm", b"info", &mut too_long),
                Err(Error::OutputTooLong)
            );
            assert!(too_long.iter().all(|&b| b == 7), "output written on error");
        }
        check::<Sha1>();
        check::<Sha256>();
        check::<Sha512>();
    }

    #[test]
    fn an_empty_salt_is_a_salt_of_zeros() {
        assert_eq!(
            extract::<Sha256>(&[], b"input key material"),
            extract::<Sha256>(&[0; 32], b"input key material")
        );
    }

    #[test]
    fn a_shorter_output_is_a_prefix_of_a_longer_one() {
        let mut long = [0u8; 100];
        derive::<Sha256>(b"salt", b"ikm", b"info", &mut long).expect("100 bytes is allowed");
        for len in [0, 1, 31, 32, 33, 64, 99] {
            let mut short = vec![0u8; len];
            derive::<Sha256>(b"salt", b"ikm", b"info", &mut short).expect("allowed");
            assert_eq!(short, long[..len], "{len} bytes");
        }
    }

    #[test]
    fn the_runtime_functions_match_the_generic_ones() {
        let mut generic = [0u8; 50];
        let mut runtime = [0u8; 50];
        derive::<Sha512>(b"s", b"k", b"i", &mut generic).expect("allowed");
        derive_dyn(Algorithm::Sha512, b"s", b"k", b"i", &mut runtime).expect("allowed");
        assert_eq!(generic, runtime);
        assert_eq!(
            extract_dyn(Algorithm::Sha1, b"s", b"k").expect("SHA-1 is fixed length"),
            extract::<Sha1>(b"s", b"k")
        );
    }

    #[test]
    fn shake_is_refused() {
        for algorithm in [Algorithm::Shake128, Algorithm::Shake256] {
            let mut okm = [0u8; 16];
            assert_eq!(
                derive_dyn(algorithm, b"s", b"k", b"i", &mut okm),
                Err(Error::NotFixedLength)
            );
            assert_eq!(
                extract_dyn(algorithm, b"s", b"k"),
                Err(Error::NotFixedLength)
            );
        }
    }
}
