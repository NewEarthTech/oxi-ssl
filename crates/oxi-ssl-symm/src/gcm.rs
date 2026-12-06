//! AES-GCM (NIST SP 800-38D).

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, release_if};
use crate::stack::wiping_stack;
use crate::{
    Aes128, Aes192, Aes256, Aria128, Aria192, Aria256, BLOCK_SIZE, BlockCipher, Error, Ghash,
};

/// The longest plaintext for one IV: 2^39 − 256 bits (SP 800-38D §5.2.1.1),
/// which keeps the 32-bit block counter from wrapping.
const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;

/// The longest associated data and IV: 2^64 − 1 bits, in whole bytes.
const MAX_AAD_LEN: u64 = (1 << 61) - 1;
const MAX_IV_LEN: u64 = (1 << 61) - 1;

/// The IV length that GCM uses directly as the start of J0, and that TLS and
/// RFC 5116 use.
const DIRECT_IV_LEN: usize = 12;

/// Counter blocks encrypted per call to the block cipher.
const BATCH: usize = 16;

/// The stack a GCM operation may use, in 64-bit words: one and a half times
/// the deepest a release build on x86-64 reaches (1056 bytes, to seal or
/// open with a 12-byte IV).
const STACK_WORDS: usize = 200;

/// GCM over a 128-bit block cipher `C` (NIST SP 800-38D): AES, or ARIA as
/// OpenSSL's `ARIA-128-GCM` and its kin and the TLS 1.2 suites of RFC 6209
/// run it.
///
/// [`Aes128Gcm`] and [`Aes256Gcm`] are the record ciphers of the TLS 1.3
/// suites `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. Through the
/// [`Aead`] trait the nonce is 12 bytes and the tag 16, as RFC 5116 and TLS
/// use them. [`AesGcm::encrypt_in_place_detached`] and
/// [`AesGcm::decrypt_in_place_detached`] are the general GCM-AE and GCM-AD of
/// SP 800-38D: an IV of any length from 1 byte, and on decryption a tag of 1
/// to 16 bytes, as `EVP_CTRL_AEAD_SET_TAG` accepts them.
///
/// The hash key H and the expanded AES key each live in one heap
/// allocation, so moving the value copies pointers, and they are zeroized on
/// drop. Building the value and every operation run under a stack wipe.
///
/// ```
/// use oxi_ssl_symm::{Aead, Aes128Gcm};
///
/// let gcm = Aes128Gcm::new(&[0; 16]);
/// // The GCM specification's test case 2: one zero block, zero IV.
/// let sealed = gcm.seal(&[0; 12], b"", &[0; 16])?;
/// assert_eq!(sealed[..4], [0x03, 0x88, 0xda, 0xce]);
/// assert_eq!(sealed[16..20], [0xab, 0x6e, 0x47, 0xd4]);
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesGcm<C> {
    cipher: C,
    /// GHASH under H = E_K(0^128), with nothing absorbed.
    ghash: Ghash,
}

/// AES-GCM with a 16-byte key.
pub type Aes128Gcm = AesGcm<Aes128>;
/// AES-GCM with a 24-byte key.
pub type Aes192Gcm = AesGcm<Aes192>;
/// AES-GCM with a 32-byte key.
pub type Aes256Gcm = AesGcm<Aes256>;
/// ARIA-GCM with a 16-byte key.
pub type Aria128Gcm = AesGcm<Aria128>;
/// ARIA-GCM with a 24-byte key.
pub type Aria192Gcm = AesGcm<Aria192>;
/// ARIA-GCM with a 32-byte key.
pub type Aria256Gcm = AesGcm<Aria256>;

impl<C: BlockCipher> AesGcm<C> {
    /// GCM over an expanded key, such as an [`crate::Aes`] chosen at run time.
    pub fn with_cipher(cipher: C) -> Self {
        wiping_stack::<STACK_WORDS, _>(|| Self::build(cipher))
    }

    /// GCM over `cipher` with H = E_K(0^128), built in place, without the
    /// stack wipe.
    fn build(cipher: C) -> Self {
        let mut h = [[0u8; BLOCK_SIZE]];
        cipher.encrypt_blocks(&mut h);
        let ghash = Ghash::with_key(&h[0]);
        h.zeroize();
        Self { cipher, ghash }
    }

    /// GCM-AE (SP 800-38D §7.1): encrypt `buffer` in place and return the
    /// 16-byte tag over `aad` and the ciphertext. A shorter tag is its first
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] for an empty IV, and
    /// [`Error::MessageTooLong`] for a plaintext over 2^36 − 32 bytes. On
    /// error `buffer` is unchanged.
    pub fn encrypt_in_place_detached(
        &self,
        iv: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<Tag, Error> {
        check_lengths(iv.len(), aad.len(), buffer.len())?;
        Ok(wiping_stack::<STACK_WORDS, _>(|| {
            let mut j0 = [0u8; BLOCK_SIZE];
            self.j0(iv, &mut j0);
            let mut tag = [0u8; BLOCK_SIZE];
            self.gctr(&j0, buffer, &mut tag);
            j0.zeroize();
            self.hash(aad, buffer, &mut tag);
            Tag::from(tag)
        }))
    }

    /// GCM-AD (SP 800-38D §7.2): check `tag`, which may be 1 to 16 bytes,
    /// against `aad` and the ciphertext in `buffer`, and decrypt `buffer` in
    /// place.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] for an empty IV,
    /// [`Error::InvalidTagLength`] for a tag outside 1 to 16 bytes,
    /// [`Error::MessageTooLong`] for a ciphertext over 2^36 − 32 bytes, and
    /// [`Error::AuthenticationFailed`] when the tag does not match; then
    /// `buffer` is all zeros.
    pub fn decrypt_in_place_detached(
        &self,
        iv: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag_bytes: &[u8],
    ) -> Result<(), Error> {
        check_lengths(iv.len(), aad.len(), buffer.len())?;
        if !(1..=TAG_SIZE).contains(&tag_bytes.len()) {
            return Err(Error::InvalidTagLength {
                len: tag_bytes.len(),
            });
        }
        wiping_stack::<STACK_WORDS, _>(|| {
            let mut j0 = [0u8; BLOCK_SIZE];
            self.j0(iv, &mut j0);
            // The tag of a forged ciphertext is a forgery, so it is wiped
            // after the comparison.
            let mut expected = [0u8; BLOCK_SIZE];
            self.hash(aad, buffer, &mut expected);
            self.gctr(&j0, buffer, &mut expected);
            j0.zeroize();
            let valid = expected[..tag_bytes.len()].ct_eq(tag_bytes);
            expected.zeroize();
            release_if(valid, buffer)
        })
    }

    /// The pre-counter block J0 (SP 800-38D §7.1 step 2), written to `j0`,
    /// which holds zeros.
    fn j0(&self, iv: &[u8], j0: &mut [u8; BLOCK_SIZE]) {
        if iv.len() == DIRECT_IV_LEN {
            j0[..DIRECT_IV_LEN].copy_from_slice(iv);
            j0[BLOCK_SIZE - 1] = 1;
        } else {
            let mut y = self.ghash.start();
            y.update_padded(iv);
            y.update_padded(&lengths_block(0, iv.len()));
            y.xor_into(j0);
        }
    }

    /// `tag` ⊕= S, where
    /// S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64).
    fn hash(&self, aad: &[u8], ciphertext: &[u8], tag: &mut [u8; BLOCK_SIZE]) {
        let mut y = self.ghash.start();
        y.update_padded(aad);
        y.update_padded(ciphertext);
        y.update_padded(&lengths_block(aad.len(), ciphertext.len()));
        y.xor_into(tag);
    }

    /// GCTR_K(inc32(J0), data) in place (SP 800-38D §6.5), and `tag` ⊕=
    /// E_K(J0), which rides in the first batch of counter blocks.
    fn gctr(&self, j0: &[u8; BLOCK_SIZE], mut data: &mut [u8], tag: &mut [u8; BLOCK_SIZE]) {
        let mut counter = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
        let mut blocks = [[0u8; BLOCK_SIZE]; BATCH];
        let mut skip = 1;
        loop {
            let count = (skip + data.len().div_ceil(BLOCK_SIZE)).min(BATCH);
            for block in &mut blocks[..count] {
                block[..12].copy_from_slice(&j0[..12]);
                block[12..].copy_from_slice(&counter.to_be_bytes());
                counter = counter.wrapping_add(1);
            }
            self.cipher.encrypt_blocks(&mut blocks[..count]);
            if skip == 1 {
                for (byte, mask) in tag.iter_mut().zip(&blocks[0]) {
                    *byte ^= mask;
                }
            }
            let keystream = blocks[skip..count].as_flattened();
            let used = keystream.len().min(data.len());
            for (byte, key) in data[..used].iter_mut().zip(keystream) {
                *byte ^= key;
            }
            data = &mut data[used..];
            skip = 0;
            if data.is_empty() {
                break;
            }
        }
        blocks.zeroize();
        counter.zeroize();
    }
}

fn check_lengths(iv_len: usize, aad_len: usize, text_len: usize) -> Result<(), Error> {
    if iv_len == 0 || iv_len as u64 > MAX_IV_LEN {
        return Err(Error::InvalidNonceLength { len: iv_len });
    }
    if text_len as u64 > MAX_PLAINTEXT_LEN || aad_len as u64 > MAX_AAD_LEN {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// [len(A)]_64 || [len(C)]_64, lengths in bits.
fn lengths_block(aad_len: usize, text_len: usize) -> [u8; BLOCK_SIZE] {
    let mut block = [0u8; BLOCK_SIZE];
    block[..8].copy_from_slice(&(aad_len as u64 * 8).to_be_bytes());
    block[8..].copy_from_slice(&(text_len as u64 * 8).to_be_bytes());
    block
}

macro_rules! gcm_over {
    ($cipher:ty, $key_len:literal) => {
        impl AesGcm<$cipher> {
            #[doc = concat!("Expand a ", $key_len, "-byte key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| Self::build(<$cipher>::new(key)))
            }
        }

        impl Aead for AesGcm<$cipher> {
            const KEY_LEN: usize = $key_len;
            const NONCE_LEN: usize = DIRECT_IV_LEN;
            const TAG_LEN: usize = TAG_SIZE;

            fn seal_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<Tag, Error> {
                check_nonce(nonce)?;
                self.encrypt_in_place_detached(nonce, aad, buffer)
            }

            fn open_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
                tag: &Tag,
            ) -> Result<(), Error> {
                check_nonce(nonce)?;
                self.decrypt_in_place_detached(nonce, aad, buffer, tag.as_bytes())
            }
        }
    };
}

gcm_over!(Aes128, 16);
gcm_over!(Aes192, 24);
gcm_over!(Aes256, 32);
gcm_over!(Aria128, 16);
gcm_over!(Aria192, 24);
gcm_over!(Aria256, 32);

fn check_nonce(nonce: &[u8]) -> Result<(), Error> {
    if nonce.len() != DIRECT_IV_LEN {
        return Err(Error::InvalidNonceLength { len: nonce.len() });
    }
    Ok(())
}

impl<C> fmt::Debug for AesGcm<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesGcm").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_AAD_LEN, MAX_PLAINTEXT_LEN, check_lengths};
    use crate::{Aes128Gcm, Error};

    /// Buffers of 64 GB and more cannot be allocated in a test, so the limits
    /// are checked at their boundaries through the lengths alone.
    #[test]
    fn plaintext_limit_is_two_to_the_39_minus_256_bits() {
        assert_eq!(MAX_PLAINTEXT_LEN * 8, (1 << 39) - 256);
        let Ok(max) = usize::try_from(MAX_PLAINTEXT_LEN) else {
            // No length a 32-bit usize holds reaches the cap.
            assert_eq!(check_lengths(12, 0, usize::MAX), Ok(()));
            return;
        };
        assert_eq!(check_lengths(12, 0, max), Ok(()));
        assert_eq!(check_lengths(12, 0, max + 1), Err(Error::MessageTooLong));
    }

    #[test]
    fn aad_limit_is_two_to_the_64_minus_1_bits() {
        let Ok(max) = usize::try_from(MAX_AAD_LEN) else {
            assert_eq!(check_lengths(12, usize::MAX, 0), Ok(()));
            return;
        };
        assert_eq!(check_lengths(12, max, 0), Ok(()));
        assert_eq!(check_lengths(12, max + 1, 0), Err(Error::MessageTooLong));
    }

    #[test]
    fn an_empty_iv_is_refused() {
        let gcm = Aes128Gcm::new(&[0; 16]);
        let mut buffer = [7; 4];
        assert_eq!(
            gcm.encrypt_in_place_detached(&[], b"", &mut buffer),
            Err(Error::InvalidNonceLength { len: 0 })
        );
        assert_eq!(buffer, [7; 4]);
    }

    #[test]
    fn a_one_byte_iv_is_accepted() {
        let gcm = Aes128Gcm::new(&[0; 16]);
        let mut buffer = [7; 4];
        let tag = gcm
            .encrypt_in_place_detached(&[1], b"", &mut buffer)
            .unwrap();
        gcm.decrypt_in_place_detached(&[1], b"", &mut buffer, tag.as_bytes())
            .unwrap();
        assert_eq!(buffer, [7; 4]);
    }

    #[test]
    fn tags_outside_one_to_sixteen_bytes_are_refused() {
        let gcm = Aes128Gcm::new(&[0; 16]);
        for len in [0, 17] {
            assert_eq!(
                gcm.decrypt_in_place_detached(&[0; 12], b"", &mut [0; 4], &[0; 17][..len]),
                Err(Error::InvalidTagLength { len })
            );
        }
    }

    /// A truncated tag is the first bytes of the full tag; one wrong bit in
    /// it still fails.
    #[test]
    fn truncated_tags_check_the_leading_bytes() {
        let gcm = Aes128Gcm::new(&[3; 16]);
        let mut buffer = [5; 20];
        let tag = gcm
            .encrypt_in_place_detached(&[9; 12], b"a", &mut buffer)
            .unwrap();
        let ciphertext = buffer;
        for len in 1..=16 {
            let mut opened = ciphertext;
            gcm.decrypt_in_place_detached(&[9; 12], b"a", &mut opened, &tag.as_bytes()[..len])
                .unwrap();
            assert_eq!(opened, [5; 20], "{len}-byte tag");
            let mut wrong = tag.as_bytes()[..len].to_vec();
            wrong[len - 1] ^= 0x80;
            let mut opened = ciphertext;
            assert_eq!(
                gcm.decrypt_in_place_detached(&[9; 12], b"a", &mut opened, &wrong),
                Err(Error::AuthenticationFailed),
                "{len}-byte tag"
            );
            assert_eq!(opened, [0; 20], "{len}-byte tag");
        }
    }
}
