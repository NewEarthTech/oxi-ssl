//! HKDF, the HMAC-based extract-and-expand key derivation function of
//! RFC 5869.
//!
//! [`extract`], [`expand`], and the one-shot [`derive()`] are generic over the
//! hash; [`extract_dyn`], [`expand_dyn`], and [`derive_dyn`] take an
//! [`Algorithm`] chosen at run time, as `openssl kdf HKDF` does with its
//! `mode` option.
//!
//! Each runs under a stack wipe, so no copy of the key material or a block
//! of output that register spills leave behind outlives the call.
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

use zeroize::Zeroizing;

use crate::algorithm::output_mut;
use crate::stack::wiping_stack;
use crate::{Algorithm, Digest, Error, Hmac};

/// The stack an HKDF derivation may use, in 64-bit words: one and a half times
/// the 1,832 bytes a derivation over any digest writes below its wipe in the
/// deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = 344;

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
            Algorithm::Md5 => with_digest!(@run crate::Md5, $d, $body),
            Algorithm::Md5Sha1 => with_digest!(@run crate::Md5Sha1, $d, $body),
            Algorithm::Ripemd160 => with_digest!(@run crate::Ripemd160, $d, $body),
            Algorithm::Sha256_192 => with_digest!(@run crate::Sha256_192, $d, $body),
            Algorithm::Blake2b512 => with_digest!(@run crate::Blake2b512, $d, $body),
            Algorithm::Blake2s256 => with_digest!(@run crate::Blake2s256, $d, $body),
            Algorithm::Keccak224 => with_digest!(@run crate::Keccak224, $d, $body),
            Algorithm::Keccak256 => with_digest!(@run crate::Keccak256, $d, $body),
            Algorithm::Keccak384 => with_digest!(@run crate::Keccak384, $d, $body),
            Algorithm::Keccak512 => with_digest!(@run crate::Keccak512, $d, $body),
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

/// HKDF-Extract (RFC 5869 §2.2): writes the pseudorandom key
/// `HMAC(salt, ikm)` into `prk`.
///
/// An empty salt is the RFC's "not provided": HMAC pads a short key with
/// zeros, so it equals a salt of `D::OUTPUT_LEN` zero bytes.
pub fn extract<D: Digest>(salt: &[u8], ikm: &[u8], prk: &mut D::Output) {
    wiping_stack::<STACK_WORDS, _>(|| hmac_extract::<D>(salt, ikm, prk));
}

/// [`extract`] without the stack wipe. Out of line, so the constant-time
/// scan (scripts/ct-scans/kdfs.scan) roots it for each hash.
#[inline(never)]
pub(crate) fn hmac_extract<D: Digest>(salt: &[u8], ikm: &[u8], prk: &mut D::Output) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(salt);
    mac.absorb(ikm);
    mac.finish_into(prk);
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
    wiping_stack::<STACK_WORDS, _>(|| hmac_expand::<D>(prk, info, okm));
    Ok(())
}

/// [`expand`] without the stack wipe, for an `okm` within the limit. Out of
/// line, so the constant-time scan (scripts/ct-scans/kdfs.scan) roots it
/// for each hash.
#[inline(never)]
pub(crate) fn hmac_expand<D: Digest>(prk: &[u8], info: &[u8], okm: &mut [u8]) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(prk);
    let mut t = Zeroizing::new(D::ZEROED_OUTPUT);
    // T(i) = HMAC(PRK, T(i - 1) | info | i), with T(0) empty. The length
    // check above keeps the block count within the 255 counters.
    for (counter, block) in (1..=u8::MAX).zip(okm.chunks_mut(D::OUTPUT_LEN)) {
        if counter > 1 {
            mac.absorb((*t).as_ref());
        }
        mac.absorb(info);
        mac.absorb(&[counter]);
        mac.finish_into(&mut t);
        block.copy_from_slice(&(*t).as_ref()[..block.len()]);
    }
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
    wiping_stack::<STACK_WORDS, _>(|| {
        let mut prk = Zeroizing::new(D::ZEROED_OUTPUT);
        hmac_extract::<D>(salt, ikm, &mut prk);
        hmac_expand::<D>((*prk).as_ref(), info, okm);
    });
    Ok(())
}

/// [`extract`] with the hash chosen at run time, into `prk`, which must be
/// [`Algorithm::output_len`] bytes long.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and
/// [`Error::WrongOutputLength`] if `prk` is not the hash's length; `prk` is
/// then unchanged.
pub fn extract_dyn(
    algorithm: Algorithm,
    salt: &[u8],
    ikm: &[u8],
    prk: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => {
        extract::<D>(salt, ikm, output_mut::<D>(prk)?);
        Ok(())
    })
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
    use alloc::vec::Vec;

    use super::{derive, derive_dyn, expand, expand_dyn, extract, extract_dyn, max_output_len};
    use crate::{Algorithm, Digest, Error, Sha1, Sha256, Sha512};

    fn prk<D: Digest>(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        let mut prk = D::ZEROED_OUTPUT;
        extract::<D>(salt, ikm, &mut prk);
        prk.as_ref().to_vec()
    }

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
            assert_eq!(
                expand::<D>(&[1; 32], b"info", &mut too_long),
                Err(Error::OutputTooLong)
            );
            assert!(too_long.iter().all(|&b| b == 7), "expand wrote on error");
        }
        check::<Sha1>();
        check::<Sha256>();
        check::<Sha512>();
    }

    /// Expand alone refuses one byte past 255 hash lengths for every hash,
    /// and writes nothing: past that, the 8-bit block counter would run out.
    #[test]
    fn expand_dyn_refuses_one_byte_past_255_hash_lengths() {
        for &algorithm in Algorithm::ALL.iter().filter(|a| !a.is_xof()) {
            let max = 255 * algorithm.output_len();
            let mut okm = vec![0u8; max];
            assert_eq!(expand_dyn(algorithm, &[1; 32], b"i", &mut okm), Ok(()));
            let mut too_long = vec![7u8; max + 1];
            assert_eq!(
                expand_dyn(algorithm, &[1; 32], b"i", &mut too_long),
                Err(Error::OutputTooLong),
                "{}",
                algorithm.name()
            );
            assert!(too_long.iter().all(|&b| b == 7), "{}", algorithm.name());
        }
    }

    #[test]
    fn an_empty_salt_is_a_salt_of_zeros() {
        assert_eq!(
            prk::<Sha256>(&[], b"input key material"),
            prk::<Sha256>(&[0; 32], b"input key material")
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
        let mut runtime_prk = [0u8; 20];
        extract_dyn(Algorithm::Sha1, b"s", b"k", &mut runtime_prk).expect("SHA-1 is fixed length");
        assert_eq!(runtime_prk.as_slice(), prk::<Sha1>(b"s", b"k"));
    }

    #[test]
    fn extract_dyn_refuses_a_key_buffer_of_the_wrong_length() {
        for len in [0, 19, 21, 64] {
            let mut prk = vec![7u8; len];
            assert_eq!(
                extract_dyn(Algorithm::Sha1, b"s", b"k", &mut prk),
                Err(Error::WrongOutputLength),
                "{len} bytes"
            );
            assert!(prk.iter().all(|&b| b == 7), "written on error");
        }
    }

    /// RFC 5869 Appendix A.2: 80 bytes of input, salt, and info, and 82
    /// bytes of output, three blocks chained through T(1) and T(2).
    #[test]
    fn three_chained_blocks_match_rfc_5869_test_case_2() {
        let ikm: Vec<u8> = (0x00..=0x4f).collect();
        let salt: Vec<u8> = (0x60..=0xaf).collect();
        let info: Vec<u8> = (0xb0..=0xff).collect();
        let mut okm = [0u8; 82];
        derive::<Sha256>(&salt, &ikm, &info, &mut okm).expect("82 bytes is allowed");
        let expected = [
            0xb1, 0x1e, 0x39, 0x8d, 0xc8, 0x03, 0x27, 0xa1, 0xc8, 0xe7, 0xf7, 0x8c, 0x59, 0x6a,
            0x49, 0x34, 0x4f, 0x01, 0x2e, 0xda, 0x2d, 0x4e, 0xfa, 0xd8, 0xa0, 0x50, 0xcc, 0x4c,
            0x19, 0xaf, 0xa9, 0x7c, 0x59, 0x04, 0x5a, 0x99, 0xca, 0xc7, 0x82, 0x72, 0x71, 0xcb,
            0x41, 0xc6, 0x5e, 0x59, 0x0e, 0x09, 0xda, 0x32, 0x75, 0x60, 0x0c, 0x2f, 0x09, 0xb8,
            0x36, 0x77, 0x93, 0xa9, 0xac, 0xa3, 0xdb, 0x71, 0xcc, 0x30, 0xc5, 0x81, 0x79, 0xec,
            0x3e, 0x87, 0xc1, 0x4c, 0x01, 0xd5, 0xc1, 0xf3, 0x43, 0x4f, 0x1d, 0x87,
        ];
        assert_eq!(okm, expected);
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
                extract_dyn(algorithm, b"s", b"k", &mut okm),
                Err(Error::NotFixedLength)
            );
        }
    }
}
