//! The ANSI X9.63 key derivation function, as SEC 1 version 2 section 3.6.1
//! gives it and OpenSSL's X963KDF (also named X942KDF-CONCAT) computes it.
//!
//! The output is `Hash(Z || Counter || SharedInfo)` for a 32-bit big-endian
//! counter from 1, block after block, cut to the length asked for. It
//! differs from the hash form of [SSKDF](crate::sskdf) only in putting the
//! counter after the secret instead of before it.
//!
//! Every derivation runs under a stack wipe, and each block of output lives
//! in zeroizing storage.

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error};

/// The most blocks the 32-bit counter numbers, from 1.
const MAX_BLOCKS: u64 = u32::MAX as u64;

/// Fills `out` from the shared secret `secret` and `shared_info` with the
/// hash `D`.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] if `secret` is empty, which OpenSSL refuses,
/// and [`Error::OutputTooLong`] if `out` needs more than 2^32 − 1 blocks;
/// `out` is then unchanged.
pub fn derive<D: Digest>(secret: &[u8], shared_info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if secret.is_empty() {
        return Err(Error::InvalidKeyLength);
    }
    if (out.len() as u64).div_ceil(D::OUTPUT_LEN as u64) > MAX_BLOCKS {
        return Err(Error::OutputTooLong);
    }
    wiping_stack::<KDF_STACK_WORDS, _>(|| blocks::<D>(secret, shared_info, out));
    Ok(())
}

/// The blocks of [`derive()`], once the parameters are checked. Out of
/// line, so the constant-time scan (scripts/ct-scans/kdfs.scan) sees the
/// lengths as parameters.
#[inline(never)]
fn blocks<D: Digest>(secret: &[u8], shared_info: &[u8], out: &mut [u8]) {
    let mut hash = D::default();
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    for (counter, chunk) in (1..=u32::MAX).zip(out.chunks_mut(D::OUTPUT_LEN)) {
        hash.update(secret);
        hash.update(&counter.to_be_bytes());
        hash.update(shared_info);
        hash.finalize_into(&mut block);
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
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
    secret: &[u8],
    shared_info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive::<D>(secret, shared_info, out))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{derive, derive_dyn};
    use crate::{Algorithm, Digest, Error, Sha1, Sha256};

    /// SEC 1 section 3.6.1 written out with a fresh hash per block.
    fn spec<D: Digest>(z: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut counter = 1u32;
        while out.len() < len {
            let input = [z, &counter.to_be_bytes(), info].concat();
            out.extend_from_slice(D::digest(&input).as_ref());
            counter += 1;
        }
        out.truncate(len);
        out
    }

    #[test]
    fn matches_sec_1() {
        for len in [0, 1, 19, 20, 21, 41, 100] {
            let mut out = alloc::vec![0u8; len];
            derive::<Sha1>(b"shared secret", b"info", &mut out).expect("valid");
            assert_eq!(out, spec::<Sha1>(b"shared secret", b"info", len), "{len}");
        }
    }

    #[test]
    fn an_empty_secret_and_shake_are_refused() {
        let mut out = [5u8; 8];
        assert_eq!(
            derive::<Sha256>(b"", b"i", &mut out),
            Err(Error::InvalidKeyLength)
        );
        assert_eq!(
            derive_dyn(Algorithm::Shake128, b"s", b"i", &mut out),
            Err(Error::NotFixedLength)
        );
        assert_eq!(out, [5; 8]);
    }
}
