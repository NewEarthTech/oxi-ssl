//! The one-step key derivation function of NIST SP 800-56C Rev. 2 section
//! 4, as OpenSSL's SSKDF computes it.
//!
//! Each block is `H(counter || Z || FixedInfo)` for a 32-bit big-endian
//! counter from 1, where the auxiliary function H is one of the three
//! section 4.1 allows:
//! - a hash ([`derive_hash`]);
//! - HMAC keyed with the salt ([`derive_hmac`]); an empty salt is the
//!   all-zero salt of the standard, since HMAC pads its key with zeros;
//! - KMAC128 or KMAC256 keyed with the salt, with the customization string
//!   "KDF" and an output of `mac_len` bytes ([`derive_kmac128`],
//!   [`derive_kmac256`]). With no salt, the key is the standard's default:
//!   164 zero bytes for KMAC128 and 132 for KMAC256.
//!
//! OpenSSL's `maclen` is the KMAC output of each block. When it is not set
//! it is the whole output, which then takes one KMAC call; when it is set it
//! must be 20, 28, 32, 48, or 64, or the length of the output. The KMAC key
//! takes OpenSSL's KMAC limits, 4 to 512 bytes.
//!
//! Every derivation runs under a stack wipe, and each block of output lives
//! in zeroizing storage.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::kmac::{Kmac, MAX_KEY_LEN, MIN_KEY_LEN};
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error, Hmac};

/// The most blocks the 32-bit counter numbers, from 1.
const MAX_BLOCKS: u64 = u32::MAX as u64;

/// The KMAC output lengths OpenSSL takes for `maclen`, besides the length of
/// the whole output.
const KMAC_MAC_LENS: [usize; 5] = [20, 28, 32, 48, 64];

/// Refuses an empty secret, which OpenSSL refuses, and an output of more
/// blocks than the counter numbers.
pub(crate) fn check(secret: &[u8], out_len: usize, block_len: usize) -> Result<(), Error> {
    if secret.is_empty() {
        return Err(Error::InvalidKeyLength);
    }
    if (out_len as u64).div_ceil(block_len as u64) > MAX_BLOCKS {
        return Err(Error::OutputTooLong);
    }
    Ok(())
}

/// SSKDF with the hash `D` as H: fills `out` from the shared secret
/// `secret` and `fixed_info` (OpenSSL's `info`).
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] if `secret` is empty, and
/// [`Error::OutputTooLong`] if `out` needs more than 2^32 − 1 blocks; `out`
/// is then unchanged.
pub fn derive_hash<D: Digest>(
    secret: &[u8],
    fixed_info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    check(secret, out.len(), D::OUTPUT_LEN)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| hash_blocks::<D>(secret, fixed_info, out));
    Ok(())
}

/// The blocks of [`derive_hash`], once the parameters are checked. Out of
/// line, so the constant-time scan (scripts/ct-scans/kdfs.scan) sees the
/// lengths as parameters.
#[inline(never)]
fn hash_blocks<D: Digest>(secret: &[u8], fixed_info: &[u8], out: &mut [u8]) {
    let mut hash = D::default();
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    for (counter, chunk) in (1..=u32::MAX).zip(out.chunks_mut(D::OUTPUT_LEN)) {
        hash.update(&counter.to_be_bytes());
        hash.update(secret);
        hash.update(fixed_info);
        hash.finalize_into(&mut block);
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
    }
}

/// SSKDF with HMAC over `D`, keyed with `salt`, as H.
///
/// # Errors
///
/// As for [`derive_hash`].
pub fn derive_hmac<D: Digest>(
    secret: &[u8],
    fixed_info: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    check(secret, out.len(), D::OUTPUT_LEN)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| hmac_blocks::<D>(secret, fixed_info, salt, out));
    Ok(())
}

/// The blocks of [`derive_hmac`], once the parameters are checked, out of
/// line for the constant-time scan.
#[inline(never)]
fn hmac_blocks<D: Digest>(secret: &[u8], fixed_info: &[u8], salt: &[u8], out: &mut [u8]) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(salt);
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    for (counter, chunk) in (1..=u32::MAX).zip(out.chunks_mut(D::OUTPUT_LEN)) {
        mac.absorb(&counter.to_be_bytes());
        mac.absorb(secret);
        mac.absorb(fixed_info);
        mac.finish_into(&mut block);
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
    }
}

/// [`derive_hash`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive_hash`].
pub fn derive_hash_dyn(
    algorithm: Algorithm,
    secret: &[u8],
    fixed_info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive_hash::<D>(secret, fixed_info, out))
}

/// [`derive_hmac`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive_hash`].
pub fn derive_hmac_dyn(
    algorithm: Algorithm,
    secret: &[u8],
    fixed_info: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive_hmac::<D>(secret, fixed_info, salt, out))
}

/// SSKDF with KMAC128 as H. `salt` is the KMAC key, or `None` for the
/// default of 164 zero bytes, and `mac_len` the output of each KMAC call, or
/// `None` for the whole output.
///
/// # Errors
///
/// As for [`derive_hash`], and [`Error::InvalidKeyLength`] if `salt` is
/// shorter than 4 bytes or longer than 512, and [`Error::InvalidParameter`]
/// if `mac_len` is not 20, 28, 32, 48, 64, or `out.len()`.
pub fn derive_kmac128(
    secret: &[u8],
    fixed_info: &[u8],
    salt: Option<&[u8]>,
    mac_len: Option<usize>,
    out: &mut [u8],
) -> Result<(), Error> {
    derive_kmac::<168>(secret, fixed_info, salt, mac_len, out)
}

/// SSKDF with KMAC256 as H, as [`derive_kmac128`] with a default salt of
/// 132 zero bytes.
///
/// # Errors
///
/// As for [`derive_kmac128`].
pub fn derive_kmac256(
    secret: &[u8],
    fixed_info: &[u8],
    salt: Option<&[u8]>,
    mac_len: Option<usize>,
    out: &mut [u8],
) -> Result<(), Error> {
    derive_kmac::<136>(secret, fixed_info, salt, mac_len, out)
}

fn derive_kmac<const RATE: usize>(
    secret: &[u8],
    fixed_info: &[u8],
    salt: Option<&[u8]>,
    mac_len: Option<usize>,
    out: &mut [u8],
) -> Result<(), Error> {
    let mac_len = mac_len.unwrap_or(out.len());
    if mac_len != out.len() && !KMAC_MAC_LENS.contains(&mac_len) {
        return Err(Error::InvalidParameter);
    }
    // SP 800-56C Rev. 2 section 4.1: the default salt is all zeros, as long
    // as the KMAC rate less 4 bytes.
    let default_salt = [0u8; 164];
    let salt = salt.unwrap_or(&default_salt[..RATE - 4]);
    if !(MIN_KEY_LEN..=MAX_KEY_LEN).contains(&salt.len()) {
        return Err(Error::InvalidKeyLength);
    }
    check(secret, out.len(), mac_len.max(1))?;
    let mut mac = Kmac::<RATE>::new(salt, b"KDF")?;
    let mut block = Zeroizing::new(Vec::new());
    block.resize(mac_len, 0);
    wiping_stack::<KDF_STACK_WORDS, _>(|| {
        kmac_blocks(&mut mac, secret, fixed_info, &mut block, out)
    });
    Ok(())
}

/// The blocks of [`derive_kmac128`] and [`derive_kmac256`], each as long as
/// `block`, once the parameters are checked, out of line for the
/// constant-time scan.
#[inline(never)]
fn kmac_blocks<const RATE: usize>(
    mac: &mut Kmac<RATE>,
    secret: &[u8],
    fixed_info: &[u8],
    block: &mut [u8],
    out: &mut [u8],
) {
    for (counter, chunk) in (1..=u32::MAX).zip(out.chunks_mut(block.len().max(1))) {
        mac.absorb(&counter.to_be_bytes());
        mac.absorb(secret);
        mac.absorb(fixed_info);
        mac.finish_into(block);
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{check, derive_hash, derive_hash_dyn, derive_hmac, derive_kmac128, derive_kmac256};
    use crate::{Algorithm, Digest, Error, Hmac, Kmac128, Kmac256, Sha1, Sha256};

    /// SP 800-56C Rev. 2 section 4.1 with a hash, written out.
    fn spec_hash<D: Digest>(z: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut counter = 1u32;
        while out.len() < len {
            out.extend_from_slice(D::digest(&[&counter.to_be_bytes(), z, info].concat()).as_ref());
            counter += 1;
        }
        out.truncate(len);
        out
    }

    #[test]
    fn the_hash_form_puts_the_counter_first() {
        for len in [0, 1, 20, 21, 45] {
            let mut out = alloc::vec![0u8; len];
            derive_hash::<Sha1>(b"Z", b"info", &mut out).expect("valid");
            assert_eq!(out, spec_hash::<Sha1>(b"Z", b"info", len), "{len}");
        }
    }

    #[test]
    fn the_hmac_form_keys_hmac_with_the_salt() {
        let mut out = [0u8; 40];
        derive_hmac::<Sha256>(b"Z", b"info", b"salt", &mut out).expect("valid");
        let mut expected = Vec::new();
        for counter in 1u32..=2 {
            let mut mac = Hmac::<Sha256>::default();
            mac.set_key(b"salt");
            mac.update(&counter.to_be_bytes());
            mac.update(b"Zinfo");
            let mut tag = [0u8; 32];
            mac.finalize_into(&mut tag);
            expected.extend_from_slice(&tag);
        }
        assert_eq!(out[..], expected[..40]);
    }

    #[test]
    fn the_kmac_form_defaults_to_one_call_and_a_zero_salt() {
        let mut out = [0u8; 50];
        derive_kmac128(b"Z", b"info", None, None, &mut out).expect("valid");
        let mut mac = Kmac128::new(&[0; 164], b"KDF").expect("valid");
        mac.update(&[0, 0, 0, 1]);
        mac.update(b"Zinfo");
        let mut expected = [0u8; 50];
        mac.finalize_into(&mut expected);
        assert_eq!(out, expected);

        let mut out = [0u8; 50];
        derive_kmac256(b"Z", b"info", Some(b"salt"), Some(20), &mut out).expect("valid");
        let mut expected = Vec::new();
        for counter in 1u32..=3 {
            let mut mac = Kmac256::new(b"salt", b"KDF").expect("valid");
            mac.update(&counter.to_be_bytes());
            mac.update(b"Zinfo");
            let mut block = [0u8; 20];
            mac.finalize_into(&mut block);
            expected.extend_from_slice(&block);
        }
        assert_eq!(out[..], expected[..50]);
    }

    #[test]
    fn openssls_limits_are_kept() {
        let mut out = [5u8; 16];
        assert_eq!(
            derive_hash::<Sha256>(b"", b"i", &mut out),
            Err(Error::InvalidKeyLength)
        );
        assert_eq!(
            derive_hash_dyn(Algorithm::Shake256, b"Z", b"i", &mut out),
            Err(Error::NotFixedLength)
        );
        for mac_len in [0, 1, 15, 17, 21, 65, 100] {
            assert_eq!(
                derive_kmac128(b"Z", b"i", None, Some(mac_len), &mut out),
                Err(Error::InvalidParameter),
                "{mac_len}"
            );
        }
        for mac_len in [16, 20, 28, 32, 48, 64] {
            assert_eq!(
                derive_kmac128(b"Z", b"i", None, Some(mac_len), &mut out),
                Ok(())
            );
        }
        let mut out = [5u8; 16];
        assert_eq!(
            derive_kmac128(b"Z", b"i", Some(b"abc"), None, &mut out),
            Err(Error::InvalidKeyLength)
        );
        assert_eq!(
            derive_kmac256(b"Z", b"i", Some(&[0; 513]), None, &mut out),
            Err(Error::InvalidKeyLength)
        );
        assert_eq!(out, [5; 16]);
    }

    /// The counter is 32 bits: 2^32 − 1 blocks are the most.
    #[test]
    fn the_longest_output_is_2_pow_32_minus_1_blocks() {
        let Ok(max) = usize::try_from(((1u64 << 32) - 1) * 32) else {
            // No length a 32-bit usize holds reaches the cap.
            assert_eq!(check(b"Z", usize::MAX, 32), Ok(()));
            return;
        };
        assert_eq!(check(b"Z", max, 32), Ok(()));
        assert_eq!(check(b"Z", max + 1, 32), Err(Error::OutputTooLong));
    }
}
