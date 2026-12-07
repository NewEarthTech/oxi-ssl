//! The key-based key derivation functions of NIST SP 800-108 Rev. 1, as
//! OpenSSL's KBKDF computes them with HMAC, CMAC, and KMAC.
//!
//! With HMAC or CMAC as the PRF, keyed with the key-derivation key `KI`:
//! - counter mode (section 4.1): `K(i) = PRF(KI, [i]_r || Label || 0x00 ||
//!   Context || [L]_32)`;
//! - feedback mode (section 4.2): `K(i) = PRF(KI, K(i - 1) || [i]_r ||
//!   Label || 0x00 || Context || [L]_32)`, with `K(0)` the IV, which is
//!   empty or as long as the PRF's output: the hash's for HMAC, the
//!   cipher's block for CMAC.
//!
//! `[i]_r` is the block counter from 1 in `r` = 8, 16, 24, or 32 bits,
//! `[L]_32` the output length in bits, and OpenSSL can leave out `[L]_32`
//! (`use-l`) and the zero byte (`use-separator`). OpenSSL calls the label
//! `salt`, the context `info`, and the IV `seed`.
//!
//! With KMAC (section 4.4) the output is one call, `KMAC(KI, Context, L,
//! Label)`: KMAC keyed with `KI` over the context, with the label as its
//! customization string. The mode, IV, counter, and fixed-input options do
//! not apply.
//!
//! Every derivation runs under a stack wipe, and each block of output lives
//! in zeroizing storage.

use oxi_ssl_symm::{BLOCK_SIZE, BlockCipher, Cmac, Cmac64};
use zeroize::{Zeroize, Zeroizing};

use crate::hkdf::with_digest;
use crate::kmac::Kmac;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error, Hmac};

/// How each block is chained to the one before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Counter mode, OpenSSL's default.
    #[default]
    Counter,
    /// Feedback mode: each block's input starts with the block before it,
    /// or the IV for the first block.
    Feedback,
}

/// The inputs of an HMAC-based KBKDF besides the key, with OpenSSL's
/// defaults from [`Default`]: counter mode, a 32-bit counter, the zero
/// separator and `[L]_32` included, and an empty label, context, and IV.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params<'a> {
    /// Counter or feedback mode.
    pub mode: Mode,
    /// The label (OpenSSL's `salt`).
    pub label: &'a [u8],
    /// The context (OpenSSL's `info`).
    pub context: &'a [u8],
    /// The IV of feedback mode (OpenSSL's `seed`): empty or as long as the
    /// hash's output. Counter mode ignores it.
    pub iv: &'a [u8],
    /// Whether `[L]_32` ends each block's input (OpenSSL's `use-l`).
    pub use_l: bool,
    /// Whether a zero byte separates the label and the context (OpenSSL's
    /// `use-separator`).
    pub use_separator: bool,
    /// The counter's width in bits, `r`: 8, 16, 24, or 32 (OpenSSL's `r`).
    pub counter_bits: u32,
}

impl Default for Params<'_> {
    fn default() -> Self {
        Self {
            mode: Mode::Counter,
            label: &[],
            context: &[],
            iv: &[],
            use_l: true,
            use_separator: true,
            counter_bits: 32,
        }
    }
}

/// The parameter checks of [`derive_hmac`], for a `hash_len`-byte PRF.
fn check(key: &[u8], params: &Params<'_>, out_len: usize, hash_len: usize) -> Result<(), Error> {
    if key.is_empty() {
        return Err(Error::InvalidKeyLength);
    }
    check_params(params, out_len, hash_len)
}

/// The checks of every PRF's parameters, for a PRF with `hash_len`-byte
/// output blocks.
fn check_params(params: &Params<'_>, out_len: usize, hash_len: usize) -> Result<(), Error> {
    if !matches!(params.counter_bits, 8 | 16 | 24 | 32) {
        return Err(Error::InvalidParameter);
    }
    if params.mode == Mode::Feedback && !params.iv.is_empty() && params.iv.len() != hash_len {
        return Err(Error::InvalidParameter);
    }
    // SP 800-108 Rev. 1 section 4: n = ceil(L / h) must be at most
    // 2^r - 1, and L must fit the 32 bits of [L]_32.
    let blocks = (out_len as u64).div_ceil(hash_len as u64);
    if blocks > (1u64 << params.counter_bits) - 1 || out_len as u64 * 8 > u64::from(u32::MAX) {
        return Err(Error::OutputTooLong);
    }
    Ok(())
}

/// KBKDF with HMAC over `D`, keyed with `key`, into `out`.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] if `key` is empty;
/// [`Error::InvalidParameter`] if the counter is not 8, 16, 24, or 32 bits,
/// or a feedback-mode IV is neither empty nor `D::OUTPUT_LEN` bytes; and
/// [`Error::OutputTooLong`] if `out` needs more than 2^r − 1 blocks or 2^32
/// − 1 bits. `out` is then unchanged.
pub fn derive_hmac<D: Digest>(
    key: &[u8],
    params: &Params<'_>,
    out: &mut [u8],
) -> Result<(), Error> {
    check(key, params, out.len(), D::OUTPUT_LEN)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| hmac_blocks::<D>(key, params, out));
    Ok(())
}

/// The blocks of [`derive_hmac`], once the parameters are checked. Out of
/// line, so the constant-time scan (scripts/ct-scans/kdfs.scan) sees the
/// parameters as parameters.
#[inline(never)]
fn hmac_blocks<D: Digest>(key: &[u8], params: &Params<'_>, out: &mut [u8]) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(key);
    prf_blocks(&mut mac, params, out);
}

/// A PRF the counter and feedback modes run over: HMAC or CMAC, keyed.
trait Prf {
    /// One output block, `[0; len]` when made.
    type Block: AsRef<[u8]> + Zeroize;

    fn zeroed() -> Self::Block;
    fn absorb(&mut self, data: &[u8]);
    fn finish(&mut self, block: &mut Self::Block);
}

impl<D: Digest> Prf for Hmac<D> {
    type Block = D::Output;

    fn zeroed() -> D::Output {
        D::ZEROED_OUTPUT
    }

    fn absorb(&mut self, data: &[u8]) {
        Hmac::absorb(self, data);
    }

    fn finish(&mut self, block: &mut D::Output) {
        self.finish_into(block);
    }
}

impl Prf for Cmac<&dyn BlockCipher> {
    type Block = [u8; BLOCK_SIZE];

    fn zeroed() -> Self::Block {
        [0; BLOCK_SIZE]
    }

    fn absorb(&mut self, data: &[u8]) {
        self.update(data);
    }

    fn finish(&mut self, block: &mut Self::Block) {
        self.finalize_into(block);
    }
}

impl Prf for Cmac64<&dyn BlockCipher<8>> {
    type Block = [u8; 8];

    fn zeroed() -> Self::Block {
        [0; 8]
    }

    fn absorb(&mut self, data: &[u8]) {
        self.update(data);
    }

    fn finish(&mut self, block: &mut Self::Block) {
        self.finalize_into(block);
    }
}

/// SP 800-108's counter or feedback mode over the keyed PRF `mac`.
#[inline(always)]
fn prf_blocks<M: Prf>(mac: &mut M, params: &Params<'_>, out: &mut [u8]) {
    let length_bits = (out.len() as u32).wrapping_mul(8).to_be_bytes();
    let counter_bytes = params.counter_bits as usize / 8;
    let mut block = Zeroizing::new(M::zeroed());
    let block_len = (*block).as_ref().len();
    for (counter, chunk) in (1..=u32::MAX).zip(out.chunks_mut(block_len)) {
        if params.mode == Mode::Feedback {
            if counter == 1 {
                mac.absorb(params.iv);
            } else {
                mac.absorb((*block).as_ref());
            }
        }
        mac.absorb(&counter.to_be_bytes()[4 - counter_bytes..]);
        mac.absorb(params.label);
        if params.use_separator {
            mac.absorb(&[0]);
        }
        mac.absorb(params.context);
        if params.use_l {
            mac.absorb(&length_bits);
        }
        mac.finish(&mut block);
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
    }
}

/// KBKDF with CMAC over the 16-byte block cipher `cipher`, already keyed
/// with the key-derivation key, into `out`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if the counter is not 8, 16, 24, or 32 bits,
/// or a feedback-mode IV is neither empty nor a block long; and
/// [`Error::OutputTooLong`] if `out` needs more than 2^r − 1 blocks or 2^32
/// − 1 bits. `out` is then unchanged.
pub fn derive_cmac(
    cipher: &dyn BlockCipher,
    params: &Params<'_>,
    out: &mut [u8],
) -> Result<(), Error> {
    check_params(params, out.len(), BLOCK_SIZE)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| cmac_blocks(cipher, params, out));
    Ok(())
}

/// [`derive_cmac`] over an 8-byte block cipher, Triple DES.
///
/// # Errors
///
/// As for [`derive_cmac`], with 8-byte blocks.
pub fn derive_cmac_64(
    cipher: &dyn BlockCipher<8>,
    params: &Params<'_>,
    out: &mut [u8],
) -> Result<(), Error> {
    check_params(params, out.len(), 8)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| cmac_blocks_64(cipher, params, out));
    Ok(())
}

/// The blocks of [`derive_cmac`]. Out of line and not generic, so the
/// constant-time scan (scripts/ct-scans/kdf-ciphers.scan) roots it.
#[inline(never)]
fn cmac_blocks(cipher: &dyn BlockCipher, params: &Params<'_>, out: &mut [u8]) {
    prf_blocks(&mut Cmac::new(cipher), params, out);
}

/// The blocks of [`derive_cmac_64`], rooted as [`cmac_blocks`] is.
#[inline(never)]
fn cmac_blocks_64(cipher: &dyn BlockCipher<8>, params: &Params<'_>, out: &mut [u8]) {
    prf_blocks(&mut Cmac64::new(cipher), params, out);
}

/// [`derive_hmac`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive_hmac`].
pub fn derive_hmac_dyn(
    algorithm: Algorithm,
    key: &[u8],
    params: &Params<'_>,
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive_hmac::<D>(key, params, out))
}

/// KBKDF with KMAC128: `KMAC128(key, context, 8 * out.len(), label)`.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] unless `key` is 4 to 512 bytes, and
/// [`Error::InvalidParameter`] if `label` is longer than 512 bytes, KMAC's
/// limits in OpenSSL. `out` is then unchanged.
pub fn derive_kmac128(
    key: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    derive_kmac::<168>(key, label, context, out)
}

/// KBKDF with KMAC256: `KMAC256(key, context, 8 * out.len(), label)`.
///
/// # Errors
///
/// As for [`derive_kmac128`].
pub fn derive_kmac256(
    key: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    derive_kmac::<136>(key, label, context, out)
}

fn derive_kmac<const RATE: usize>(
    key: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut mac = Kmac::<RATE>::new(key, label)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| {
        mac.absorb(context);
        mac.finish_into(out);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Mode, Params, check, derive_hmac, derive_hmac_dyn, derive_kmac128};
    use crate::{Algorithm, Error, Hmac, Kmac128, Sha256};

    fn hmac(parts: &[&[u8]]) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::default();
        mac.set_key(b"key");
        for part in parts {
            mac.update(part);
        }
        let mut out = [0u8; 32];
        mac.finalize_into(&mut out);
        out.to_vec()
    }

    /// SP 800-108 Rev. 1 sections 4.1 and 4.2 written out for three blocks
    /// of HMAC-SHA-256, with every combination of the options.
    #[test]
    fn counter_and_feedback_modes_follow_sp_800_108() {
        let iv = [0x11u8; 32];
        for mode in [Mode::Counter, Mode::Feedback] {
            for (use_l, use_separator) in
                [(true, true), (false, true), (true, false), (false, false)]
            {
                for counter_bits in [8, 16, 24, 32] {
                    let params = Params {
                        mode,
                        label: b"label",
                        context: b"context",
                        iv: &iv,
                        use_l,
                        use_separator,
                        counter_bits,
                    };
                    let mut expected = Vec::new();
                    let mut previous = iv.to_vec();
                    for i in 1u32..=3 {
                        let counter = &i.to_be_bytes()[4 - counter_bits as usize / 8..];
                        let separator: &[u8] = if use_separator { &[0] } else { &[] };
                        let length: &[u8] = if use_l { &[0, 0, 2, 128] } else { &[] };
                        let chain: &[u8] = if mode == Mode::Feedback {
                            &previous
                        } else {
                            &[]
                        };
                        let block =
                            hmac(&[chain, counter, b"label", separator, b"context", length]);
                        expected.extend_from_slice(&block);
                        previous = block;
                    }
                    let mut out = [0u8; 80];
                    derive_hmac::<Sha256>(b"key", &params, &mut out).expect("valid");
                    assert_eq!(out[..], expected[..80], "{params:?}");
                }
            }
        }
    }

    #[test]
    fn the_kmac_form_is_one_kmac_call() {
        let mut out = [0u8; 40];
        derive_kmac128(b"the key", b"label", b"context", &mut out).expect("valid");
        let mut mac = Kmac128::new(b"the key", b"label").expect("valid");
        mac.update(b"context");
        let mut expected = [0u8; 40];
        mac.finalize_into(&mut expected);
        assert_eq!(out, expected);
    }

    #[test]
    fn parameters_openssl_refuses_are_refused() {
        let mut out = [5u8; 16];
        let refuse = |key: &[u8], params: Params<'_>, out: &mut [u8]| {
            derive_hmac_dyn(Algorithm::Sha256, key, &params, out)
        };
        assert_eq!(
            refuse(b"", Params::default(), &mut out),
            Err(Error::InvalidKeyLength)
        );
        for counter_bits in [0, 7, 12, 31, 33, 64] {
            let params = Params {
                counter_bits,
                ..Params::default()
            };
            assert_eq!(refuse(b"k", params, &mut out), Err(Error::InvalidParameter));
        }
        for iv_len in [1, 31, 33, 64] {
            let iv = alloc::vec![1u8; iv_len];
            let params = Params {
                mode: Mode::Feedback,
                iv: &iv,
                ..Params::default()
            };
            assert_eq!(refuse(b"k", params, &mut out), Err(Error::InvalidParameter));
        }
        let iv = [1u8; 3];
        let counter = Params {
            iv: &iv,
            ..Params::default()
        };
        assert_eq!(refuse(b"k", counter, &mut out), Ok(()));
        let mut out = [5u8; 16];
        assert_eq!(
            derive_hmac_dyn(Algorithm::Shake128, b"k", &Params::default(), &mut out),
            Err(Error::NotFixedLength)
        );
        assert_eq!(
            derive_kmac128(b"abc", b"", b"", &mut out),
            Err(Error::InvalidKeyLength)
        );
        assert_eq!(out, [5; 16]);
    }

    /// n = ceil(L / h) may be at most 2^r - 1, and L at most 2^32 - 1 bits.
    #[test]
    fn the_counter_bounds_the_output() {
        let params = |counter_bits| Params {
            counter_bits,
            ..Params::default()
        };
        for r in [8, 16, 24] {
            let max = ((1usize << r) - 1) * 32;
            assert_eq!(check(b"k", &params(r), max, 32), Ok(()), "r = {r}");
            assert_eq!(
                check(b"k", &params(r), max + 1, 32),
                Err(Error::OutputTooLong),
                "r = {r}"
            );
        }
        let max = u32::MAX as usize / 8;
        assert_eq!(check(b"k", &params(32), max, 64), Ok(()));
        assert_eq!(
            check(b"k", &params(32), max + 1, 64),
            Err(Error::OutputTooLong)
        );
    }
}
