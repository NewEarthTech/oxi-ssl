//! AES-GCM-SIV (RFC 8452): nonce-misuse-resistant AEAD.

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, fixed_nonce, release_if};
use crate::ctr::xor_counter_keystream;
use crate::stack::wiping_stack;
use crate::{Aes, Aes128, Aes192, Aes256, BLOCK_SIZE, BlockCipher, Error, Ghash};

/// The nonce length, the only one RFC 8452 defines.
const NONCE_LEN: usize = 12;

/// The longest plaintext and associated data, 2^36 bytes (RFC 8452 §6).
const MAX_LEN: u64 = 1 << 36;

/// The stack a GCM-SIV call may use, in 64-bit words: at least one and a half
/// times the 1,216 bytes a call writes below its wipe in the deepest of the
/// three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 251;

/// AES-GCM-SIV over the key-generating key `C` (RFC 8452).
///
/// [`Aes128GcmSiv`] and [`Aes256GcmSiv`] are AEAD_AES_128_GCM_SIV and
/// AEAD_AES_256_GCM_SIV; [`Aes192GcmSiv`] is OpenSSL's `AES-192-GCM-SIV`,
/// which derives a 24-byte message key from three blocks. The nonce is 12
/// bytes and the tag 16, through the [`Aead`] trait. Each message derives
/// its own POLYVAL key and AES key from the nonce; both live in zeroized
/// heap homes for that call, and every call runs under a stack wipe.
///
/// ```
/// use oxi_ssl_symm::{Aead, Aes256GcmSiv};
///
/// let siv = Aes256GcmSiv::new(&[7; 32]);
/// let sealed = siv.seal(&[1; 12], b"header", b"attack at dawn")?;
/// assert_eq!(siv.open(&[1; 12], b"header", &sealed)?, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesGcmSiv<C> {
    key_generating_key: C,
}

/// AES-GCM-SIV with a 16-byte key.
pub type Aes128GcmSiv = AesGcmSiv<Aes128>;
/// AES-GCM-SIV with a 24-byte key, as OpenSSL offers it.
pub type Aes192GcmSiv = AesGcmSiv<Aes192>;
/// AES-GCM-SIV with a 32-byte key.
pub type Aes256GcmSiv = AesGcmSiv<Aes256>;

fn check_lengths(aad_len: usize, text_len: usize) -> Result<(), Error> {
    if aad_len as u64 > MAX_LEN || text_len as u64 > MAX_LEN {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// The message keys of RFC 8452 §4, derived in place in `keys`: for i = 0,
/// 1, ..., the first 8 bytes of AES_K(LE32(i) || nonce), 16 bytes of
/// authentication key and `enc_len` bytes of encryption key.
fn derive_keys(
    kgk: &dyn BlockCipher,
    nonce: &[u8; NONCE_LEN],
    enc_len: usize,
    keys: &mut [u8; 48],
) {
    let count = 2 + enc_len / 8;
    let mut blocks = [[0u8; BLOCK_SIZE]; 6];
    for (i, block) in (0u32..).zip(&mut blocks[..count]) {
        block[..4].copy_from_slice(&i.to_le_bytes());
        block[4..].copy_from_slice(nonce);
    }
    kgk.encrypt_blocks(&mut blocks[..count]);
    for (half, block) in keys.as_chunks_mut::<8>().0.iter_mut().zip(&blocks[..count]) {
        half.copy_from_slice(&block[..8]);
    }
    blocks.zeroize();
}

/// The tag before encryption (RFC 8452 §4): POLYVAL over the padded
/// associated data, the padded plaintext, and their lengths in bits, XOR
/// the nonce, with the top bit cleared. Written to `s`.
fn polyval_input(
    ghash: &Ghash,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
    s: &mut [u8; BLOCK_SIZE],
) {
    let mut accumulator = ghash.start();
    accumulator.update_polyval(aad);
    accumulator.update_polyval(plaintext);
    let mut lengths = [0u8; BLOCK_SIZE];
    lengths[..8].copy_from_slice(&(aad.len() as u64 * 8).to_le_bytes());
    lengths[8..].copy_from_slice(&(plaintext.len() as u64 * 8).to_le_bytes());
    accumulator.update_polyval(&lengths);
    accumulator.polyval_into(s);
    for (byte, n) in s.iter_mut().zip(nonce) {
        *byte ^= n;
    }
    s[BLOCK_SIZE - 1] &= 0x7f;
}

/// The next counter block: the first four bytes as a little-endian counter,
/// wrapping (RFC 8452 §4).
fn increment_le32(block: &mut [u8; BLOCK_SIZE]) {
    let mut counter = [0u8; 4];
    counter.copy_from_slice(&block[..4]);
    let next = u32::from_le_bytes(counter).wrapping_add(1);
    block[..4].copy_from_slice(&next.to_le_bytes());
}

/// CTR from the tag with its top bit set, in place.
fn ctr(cipher: &dyn BlockCipher, tag: &[u8; BLOCK_SIZE], data: &mut [u8]) {
    let mut counter = *tag;
    counter[BLOCK_SIZE - 1] |= 0x80;
    xor_counter_keystream(cipher, &counter, data, increment_le32);
}

/// The per-message POLYVAL key and AES key for `nonce`.
fn message_keys(
    kgk: &dyn BlockCipher,
    enc_len: usize,
    nonce: &[u8; NONCE_LEN],
) -> Result<(Ghash, Aes), Error> {
    let mut keys = [0u8; 48];
    derive_keys(kgk, nonce, enc_len, &mut keys);
    let ghash = Ghash::polyval(&keys.as_chunks::<BLOCK_SIZE>().0[0]);
    let aes = Aes::new(&keys[BLOCK_SIZE..BLOCK_SIZE + enc_len]);
    keys.zeroize();
    Ok((ghash, aes?))
}

#[inline(never)]
fn gcm_siv_seal(
    kgk: &dyn BlockCipher,
    enc_len: usize,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &mut [u8; BLOCK_SIZE],
) -> Result<(), Error> {
    let (ghash, aes) = message_keys(kgk, enc_len, nonce)?;
    polyval_input(&ghash, nonce, aad, buffer, tag);
    aes.encrypt_block(tag);
    ctr(&aes, tag, buffer);
    Ok(())
}

#[inline(never)]
fn gcm_siv_open(
    kgk: &dyn BlockCipher,
    enc_len: usize,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; BLOCK_SIZE],
) -> Result<(), Error> {
    let (ghash, aes) = message_keys(kgk, enc_len, nonce)?;
    ctr(&aes, tag, buffer);
    // The tag of a forged message is a forgery, so it is wiped after the
    // comparison.
    let mut expected = [0u8; BLOCK_SIZE];
    polyval_input(&ghash, nonce, aad, buffer, &mut expected);
    aes.encrypt_block(&mut expected);
    let valid = expected.ct_eq(tag);
    expected.zeroize();
    release_if(valid, buffer)
}

macro_rules! aes_gcm_siv {
    ($cipher:ty, $key_len:literal) => {
        impl AesGcmSiv<$cipher> {
            #[doc = concat!("Expand a ", $key_len, "-byte key-generating key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| Self {
                    key_generating_key: <$cipher>::new(key),
                })
            }
        }

        impl Aead for AesGcmSiv<$cipher> {
            const KEY_LEN: usize = $key_len;
            const NONCE_LEN: usize = NONCE_LEN;
            const TAG_LEN: usize = TAG_SIZE;

            fn seal_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<Tag, Error> {
                let nonce = fixed_nonce(nonce)?;
                check_lengths(aad.len(), buffer.len())?;
                let mut tag = [0u8; TAG_SIZE];
                wiping_stack::<STACK_WORDS, _>(|| {
                    gcm_siv_seal(
                        &self.key_generating_key,
                        $key_len,
                        nonce,
                        aad,
                        buffer,
                        &mut tag,
                    )
                })?;
                Ok(Tag::from(tag))
            }

            fn open_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                let nonce = fixed_nonce(nonce)?;
                check_lengths(aad.len(), buffer.len())?;
                wiping_stack::<STACK_WORDS, _>(|| {
                    gcm_siv_open(
                        &self.key_generating_key,
                        $key_len,
                        nonce,
                        aad,
                        buffer,
                        tag.as_bytes(),
                    )
                })
            }
        }
    };
}

aes_gcm_siv!(Aes128, 16);
aes_gcm_siv!(Aes192, 24);
aes_gcm_siv!(Aes256, 32);

impl<C> fmt::Debug for AesGcmSiv<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcmSiv").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_LEN, check_lengths, increment_le32};
    use crate::{Aead, Aes128GcmSiv, Error, Tag};

    #[test]
    fn lengths_up_to_two_to_the_36_bytes() {
        assert_eq!(MAX_LEN, 1 << 36);
        let Ok(max) = usize::try_from(MAX_LEN) else {
            // No length a 32-bit usize holds reaches the cap.
            assert_eq!(check_lengths(usize::MAX, usize::MAX), Ok(()));
            return;
        };
        assert_eq!(check_lengths(max, max), Ok(()));
        assert_eq!(check_lengths(max + 1, 0), Err(Error::MessageTooLong));
        assert_eq!(check_lengths(0, max + 1), Err(Error::MessageTooLong));
    }

    /// The counter is the first four bytes, little-endian, and wraps without
    /// carrying into the rest (RFC 8452 appendix C.3 exercises it too).
    #[test]
    fn the_counter_wraps_in_its_first_four_bytes() {
        let mut block = [0xff; 16];
        block[4] = 0x12;
        increment_le32(&mut block);
        assert_eq!(block[..4], [0; 4]);
        assert_eq!(block[4], 0x12);
        assert_eq!(block[5..], [0xff; 11]);
    }

    /// An empty message is authenticated too (the OpenSSL fix of
    /// CVE-2026-45446 concerns this case), and so is every piece of the
    /// associated data.
    #[test]
    fn an_empty_message_is_authenticated() {
        let siv = Aes128GcmSiv::new(&[2; 16]);
        let tag = siv
            .seal_in_place_detached(&[1; 12], b"aad", &mut [])
            .unwrap();
        siv.open_in_place_detached(&[1; 12], b"aad", &mut [], &tag)
            .unwrap();
        assert_eq!(
            siv.open_in_place_detached(&[1; 12], b"aae", &mut [], &tag),
            Err(Error::AuthenticationFailed)
        );
        let mut forged = *tag.as_bytes();
        forged[0] ^= 1;
        assert_eq!(
            siv.open_in_place_detached(&[1; 12], b"aad", &mut [], &Tag::from(forged)),
            Err(Error::AuthenticationFailed)
        );
    }
}
