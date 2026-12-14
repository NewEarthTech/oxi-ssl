//! PBKDF2, the password-based key derivation function of RFC 8018 §5.2,
//! with HMAC as its pseudorandom function.
//!
//! [`derive()`] is generic over the hash; [`derive_dyn`] takes an
//! [`Algorithm`] chosen at run time, as `openssl kdf PBKDF2` does. Both run
//! under a stack wipe, so no copy of the password's HMAC states or a block
//! of output that register spills leave behind outlives the call.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_hash::{Sha256, pbkdf2};
//!
//! // RFC 7914 §11, the first PBKDF2-HMAC-SHA256 vector.
//! let mut key = [0u8; 64];
//! pbkdf2::derive::<Sha256>(b"passwd", b"salt", 1, &mut key)?;
//! assert_eq!(key[..4], [0x55, 0xac, 0x04, 0x6e]);
//! # Ok::<(), oxi_ssl_hash::Error>(())
//! ```

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::wiping_stack;
use crate::{Algorithm, Digest, Error, Hmac};

/// The stack a PBKDF2 derivation may use, in 64-bit words: one and a half times
/// the 1,864 bytes a derivation over any digest writes below its wipe in the
/// deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = 350;

/// The most blocks PBKDF2 gives: block indices are 32-bit and start at 1.
const MAX_BLOCKS: u64 = (1 << 32) - 1;

/// Fill `key` from `password` and `salt` with `iterations` rounds of
/// HMAC-`D` per block (RFC 8018 §5.2).
///
/// Each block is `T_i = U_1 ^ U_2 ^ ... ^ U_c`, where `U_1 = HMAC(password,
/// salt || INT(i))` and `U_j = HMAC(password, U_{j-1})`.
///
/// # Errors
///
/// [`Error::ZeroIterations`] if `iterations` is zero, and
/// [`Error::OutputTooLong`] if `key` is longer than 2^32 − 1 hash lengths.
/// `key` is then unchanged.
pub fn derive<D: Digest>(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key: &mut [u8],
) -> Result<(), Error> {
    check(key.len() as u64, D::OUTPUT_LEN, iterations)?;
    // The closure holds the iteration count, not its address, beside the
    // slices, so the constant-time scan of a caller's PKCS #12 derivation
    // (scripts/ct-scans/hash.scan) reads it as public.
    wiping_stack::<STACK_WORDS, _>(move || blocks::<D>(password, salt, iterations, key));
    Ok(())
}

/// The blocks of [`derive()`], once the parameters are checked. Out of
/// line, so the constant-time scan (scripts/ct-scans/kdfs.scan) roots it
/// for each hash.
#[inline(never)]
fn blocks<D: Digest>(password: &[u8], salt: &[u8], iterations: u32, key: &mut [u8]) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(password);
    let mut u = Zeroizing::new(D::ZEROED_OUTPUT);
    let mut t = Zeroizing::new(D::ZEROED_OUTPUT);
    for (index, block) in (1..=u32::MAX).zip(key.chunks_mut(D::OUTPUT_LEN)) {
        mac.absorb(salt);
        mac.absorb(&index.to_be_bytes());
        mac.finish_into(&mut u);
        (*t).as_mut().copy_from_slice((*u).as_ref());
        for _ in 1..iterations {
            mac.absorb((*u).as_ref());
            mac.finish_into(&mut u);
            for (t_byte, u_byte) in (*t).as_mut().iter_mut().zip((*u).as_ref()) {
                *t_byte ^= u_byte;
            }
        }
        block.copy_from_slice(&(*t).as_ref()[..block.len()]);
    }
}

/// [`derive()`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive()`].
pub fn derive_dyn(
    algorithm: Algorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive::<D>(password, salt, iterations, key))
}

/// The parameter checks of [`derive()`], on a key length in bytes.
fn check(key_len: u64, output_len: usize, iterations: u32) -> Result<(), Error> {
    if iterations == 0 {
        return Err(Error::ZeroIterations);
    }
    if key_len.div_ceil(output_len as u64) > MAX_BLOCKS {
        return Err(Error::OutputTooLong);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{check, derive, derive_dyn};
    use crate::{Algorithm, Digest, Error, Hmac, Sha1, Sha256};

    /// RFC 8018 §5.2 written out with a fresh HMAC per call.
    fn spec<D: Digest>(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
        let prf = |data: &[&[u8]]| {
            let mut mac = Hmac::<D>::default();
            mac.set_key(password);
            for part in data {
                mac.update(part);
            }
            let mut out = D::ZEROED_OUTPUT;
            mac.finalize_into(&mut out);
            out.as_ref().to_vec()
        };
        let mut key = Vec::new();
        let mut index = 1u32;
        while key.len() < len {
            let mut u = prf(&[salt, &index.to_be_bytes()]);
            let mut t = u.clone();
            for _ in 1..iterations {
                u = prf(&[&u]);
                t = t.iter().zip(&u).map(|(a, b)| a ^ b).collect();
            }
            key.extend_from_slice(&t);
            index += 1;
        }
        key.truncate(len);
        key
    }

    #[test]
    fn matches_the_rfc_8018_definition() {
        let password = [0x61; 100];
        for iterations in [1, 2, 3, 17] {
            for len in [0, 1, 19, 20, 21, 40, 41, 65] {
                let mut key = alloc::vec![0u8; len];
                derive::<Sha1>(&password, b"NaCl", iterations, &mut key).expect("valid");
                assert_eq!(key, spec::<Sha1>(&password, b"NaCl", iterations, len));
            }
        }
    }

    #[test]
    fn zero_iterations_are_refused() {
        let mut key = [5u8; 16];
        assert_eq!(
            derive::<Sha256>(b"p", b"s", 0, &mut key),
            Err(Error::ZeroIterations)
        );
        assert_eq!(key, [5; 16]);
    }

    /// RFC 8018 §5.2 step 1: the block index is a 32-bit integer from 1, so
    /// a key has at most 2^32 − 1 blocks. The bound is written out here
    /// rather than read from the constant it checks.
    #[test]
    fn the_longest_key_is_2_pow_32_minus_1_blocks() {
        let max = ((1u64 << 32) - 1) * 32;
        assert_eq!(check(max, 32, 1), Ok(()));
        assert_eq!(check(max + 1, 32, 1), Err(Error::OutputTooLong));
    }

    #[test]
    fn the_runtime_function_matches_the_generic_one() {
        let mut generic = [0u8; 45];
        let mut runtime = [0u8; 45];
        derive::<Sha256>(b"p", b"s", 3, &mut generic).expect("valid");
        derive_dyn(Algorithm::Sha256, b"p", b"s", 3, &mut runtime).expect("valid");
        assert_eq!(generic, runtime);
        assert_eq!(
            derive_dyn(Algorithm::Shake256, b"p", b"s", 3, &mut runtime),
            Err(Error::NotFixedLength)
        );
    }
}
