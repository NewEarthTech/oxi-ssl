//! AES-GCM (NIST SP 800-38D).

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, release_if};
use crate::{Aes128, Aes192, Aes256, BLOCK_SIZE, BlockCipher, Error, Ghash};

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

/// GCM over a block cipher `C` (NIST SP 800-38D).
///
/// [`Aes128Gcm`] and [`Aes256Gcm`] are the record ciphers of the TLS 1.3
/// suites `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`. Through the
/// [`Aead`] trait the nonce is 12 bytes and the tag 16, as RFC 5116 and TLS
/// use them. [`AesGcm::encrypt_in_place_detached`] and
/// [`AesGcm::decrypt_in_place_detached`] are the general GCM-AE and GCM-AD of
/// SP 800-38D: an IV of any length from 1 byte, and on decryption a tag of 1
/// to 16 bytes, as `EVP_CTRL_AEAD_SET_TAG` accepts them.
///
/// The hash key H and the expanded AES key are zeroized on drop.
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

impl<C: BlockCipher> AesGcm<C> {
    /// GCM over an expanded key, such as an [`crate::Aes`] chosen at run time.
    pub fn with_cipher(cipher: C) -> Self {
        let mut h = [[0u8; BLOCK_SIZE]];
        cipher.encrypt_blocks(&mut h);
        let ghash = Ghash::new(&h[0]);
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
        let j0 = self.j0(iv);
        let mask = self.gctr(&j0, buffer);
        Ok(tag(self.hash(aad, buffer), mask))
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
        let j0 = self.j0(iv);
        let hash = self.hash(aad, buffer);
        let mask = self.gctr(&j0, buffer);
        let expected = tag(hash, mask);
        release_if(
            expected.as_bytes()[..tag_bytes.len()].ct_eq(tag_bytes),
            buffer,
        )
    }

    /// The pre-counter block J0 (SP 800-38D §7.1 step 2).
    fn j0(&self, iv: &[u8]) -> [u8; BLOCK_SIZE] {
        let mut j0 = [0u8; BLOCK_SIZE];
        if iv.len() == DIRECT_IV_LEN {
            j0[..DIRECT_IV_LEN].copy_from_slice(iv);
            j0[BLOCK_SIZE - 1] = 1;
        } else {
            let mut ghash = self.ghash.clone();
            ghash.update_padded(iv);
            ghash.update_block(&lengths_block(0, iv.len()));
            j0 = ghash.finalize();
        }
        j0
    }

    /// S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64).
    fn hash(&self, aad: &[u8], ciphertext: &[u8]) -> [u8; BLOCK_SIZE] {
        let mut ghash = self.ghash.clone();
        ghash.update_padded(aad);
        ghash.update_padded(ciphertext);
        ghash.update_block(&lengths_block(aad.len(), ciphertext.len()));
        ghash.finalize()
    }

    /// GCTR_K(inc32(J0), data) in place (SP 800-38D §6.5), and E_K(J0) for
    /// the tag, which rides in the first batch of counter blocks.
    fn gctr(&self, j0: &[u8; BLOCK_SIZE], mut data: &mut [u8]) -> [u8; BLOCK_SIZE] {
        let mut counter = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
        let mut blocks = [[0u8; BLOCK_SIZE]; BATCH];
        let mut mask = [0u8; BLOCK_SIZE];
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
                mask = blocks[0];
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
        mask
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

/// T = GCTR_K(J0, S) = E_K(J0) ⊕ S.
fn tag(mut hash: [u8; BLOCK_SIZE], mut mask: [u8; BLOCK_SIZE]) -> Tag {
    let tag: [u8; BLOCK_SIZE] = core::array::from_fn(|i| hash[i] ^ mask[i]);
    hash.zeroize();
    mask.zeroize();
    Tag::from(tag)
}

macro_rules! aes_gcm {
    ($cipher:ty, $key_len:literal) => {
        impl AesGcm<$cipher> {
            #[doc = concat!("Expand a ", $key_len, "-byte key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                Self::with_cipher(<$cipher>::new(key))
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

aes_gcm!(Aes128, 16);
aes_gcm!(Aes192, 24);
aes_gcm!(Aes256, 32);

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
        let max = usize::try_from(MAX_PLAINTEXT_LEN).unwrap();
        assert_eq!(MAX_PLAINTEXT_LEN * 8, (1 << 39) - 256);
        assert_eq!(check_lengths(12, 0, max), Ok(()));
        assert_eq!(check_lengths(12, 0, max + 1), Err(Error::MessageTooLong));
    }

    #[test]
    fn aad_limit_is_two_to_the_64_minus_1_bits() {
        let max = usize::try_from(MAX_AAD_LEN).unwrap();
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
