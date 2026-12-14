//! AES-CCM (NIST SP 800-38C, RFC 3610).

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, release_if};
use crate::ctr::{increment_be, xor_counter_keystream};
use crate::stack::wiping_stack;
use crate::{Aes128, Aes192, Aes256, Aria128, Aria192, Aria256, BLOCK_SIZE, BlockCipher, Error};

/// The nonce lengths SP 800-38C allows, 7 to 13 bytes; the length field of
/// the message then takes the other 8 to 2 bytes of a block, after the flags.
const NONCE_LENS: core::ops::RangeInclusive<usize> = 7..=13;

/// The nonce length of the [`Aead`] impls, as TLS uses CCM (RFC 6655, RFC
/// 8446).
const AEAD_NONCE_LEN: usize = 12;

/// The stack a CCM call may use, in 64-bit words: one and a half times the
/// 1,464 bytes a call writes below its wipe in the deepest of the three x86-64
/// builds the depth test measures (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = 275;

/// CCM over a 128-bit block cipher `C` (NIST SP 800-38C): AES, or ARIA as
/// OpenSSL's `ARIA-128-CCM` and its kin run it.
///
/// [`AesCcm::encrypt_in_place_detached`] and
/// [`AesCcm::decrypt_in_place_detached`] take every nonce length (7 to 13
/// bytes) and tag length (4, 6, 8, 10, 12, 14, or 16 bytes) SP 800-38C
/// allows, as OpenSSL's `AES-128-CCM` does, and associated data of any
/// length. A nonce of n bytes leaves 15 − n bytes to count the message, so
/// with a 13-byte nonce a message may be up to 65535 bytes long.
///
/// Through the [`Aead`] trait the nonce is 12 bytes and the tag 16, as the
/// TLS suites `TLS_AES_128_CCM_SHA256` (TLS 1.3) and
/// `TLS_RSA_WITH_AES_128_CCM` and its kin (TLS 1.2, RFC 6655) use them; the
/// `_CCM_8` suites' 8-byte tag takes the methods above.
///
/// The expanded key lives in one heap allocation, zeroized on drop. Every
/// operation runs under a stack wipe.
///
/// ```
/// use oxi_ssl_symm::Aes128Ccm;
///
/// let ccm = Aes128Ccm::new(&[7; 16]);
/// let mut buffer = *b"attack at dawn";
/// let mut tag = [0; 8];
/// ccm.encrypt_in_place_detached(&[1; 13], b"header", &mut buffer, &mut tag)?;
/// ccm.decrypt_in_place_detached(&[1; 13], b"header", &mut buffer, &tag)?;
/// assert_eq!(&buffer, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesCcm<C> {
    cipher: C,
}

/// AES-CCM with a 16-byte key.
pub type Aes128Ccm = AesCcm<Aes128>;
/// AES-CCM with a 24-byte key.
pub type Aes192Ccm = AesCcm<Aes192>;
/// AES-CCM with a 32-byte key.
pub type Aes256Ccm = AesCcm<Aes256>;
/// ARIA-CCM with a 16-byte key.
pub type Aria128Ccm = AesCcm<Aria128>;
/// ARIA-CCM with a 24-byte key.
pub type Aria192Ccm = AesCcm<Aria192>;
/// ARIA-CCM with a 32-byte key.
pub type Aria256Ccm = AesCcm<Aria256>;

impl<C: BlockCipher> AesCcm<C> {
    /// CCM over an expanded key, such as an [`crate::Aes`] chosen at run time.
    pub const fn with_cipher(cipher: C) -> Self {
        Self { cipher }
    }

    /// Generation-encryption (SP 800-38C §6.1): encrypt `buffer` in place
    /// and write the tag over `aad` and the plaintext to `tag`, whose length
    /// is the tag length.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] unless `nonce` is 7 to 13 bytes,
    /// [`Error::InvalidTagLength`] unless `tag` is 4, 6, 8, 10, 12, 14, or 16
    /// bytes, and [`Error::MessageTooLong`] when `buffer` is too long to
    /// count in the 15 − n bytes the nonce leaves. On error `buffer` and
    /// `tag` are unchanged.
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        check_lengths(nonce.len(), tag.len(), buffer.len())?;
        wiping_stack::<STACK_WORDS, _>(|| ccm_encrypt(&self.cipher, nonce, aad, buffer, tag));
        Ok(())
    }

    /// Decryption-verification (SP 800-38C §6.2): decrypt `buffer` in place
    /// and check `tag` against `aad` and the plaintext.
    ///
    /// # Errors
    ///
    /// As [`AesCcm::encrypt_in_place_detached`], and
    /// [`Error::AuthenticationFailed`] when the tag does not match; then
    /// `buffer` is all zeros.
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        check_lengths(nonce.len(), tag.len(), buffer.len())?;
        wiping_stack::<STACK_WORDS, _>(|| ccm_decrypt(&self.cipher, nonce, aad, buffer, tag))
    }
}

/// The checks of SP 800-38C §A.1: the nonce length n, the tag length t, and
/// a payload short enough to count in q = 15 − n bytes.
fn check_lengths(nonce_len: usize, tag_len: usize, payload_len: usize) -> Result<(), Error> {
    if !NONCE_LENS.contains(&nonce_len) {
        return Err(Error::InvalidNonceLength { len: nonce_len });
    }
    if !(4..=16).contains(&tag_len) || !tag_len.is_multiple_of(2) {
        return Err(Error::InvalidTagLength { len: tag_len });
    }
    let q = 15 - nonce_len;
    if q < 8 && (payload_len as u64) >> (8 * q) != 0 {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// CBC-MAC over formatted blocks: XORs each block into the chaining value
/// and runs the cipher on it, padding the input to whole blocks with zeros
/// when told.
struct CbcMac<'a> {
    cipher: &'a dyn BlockCipher,
    chain: &'a mut [u8; BLOCK_SIZE],
    filled: usize,
}

impl CbcMac<'_> {
    fn absorb(&mut self, data: &[u8]) {
        let mut data = data;
        while !data.is_empty() {
            let take = (BLOCK_SIZE - self.filled).min(data.len());
            for (byte, input) in self.chain[self.filled..].iter_mut().zip(&data[..take]) {
                *byte ^= input;
            }
            self.filled += take;
            data = &data[take..];
            if self.filled == BLOCK_SIZE {
                self.cipher
                    .encrypt_blocks(core::slice::from_mut(self.chain));
                self.filled = 0;
            }
        }
    }

    fn pad(&mut self) {
        if self.filled > 0 {
            self.cipher
                .encrypt_blocks(core::slice::from_mut(self.chain));
            self.filled = 0;
        }
    }
}

/// The counter block Ctr_i (SP 800-38C §A.3) with i = 0: flags q − 1, the
/// nonce, and a zero count.
fn counter_zero(nonce: &[u8]) -> [u8; BLOCK_SIZE] {
    let mut block = [0u8; BLOCK_SIZE];
    block[0] = (15 - nonce.len() - 1) as u8;
    block[1..=nonce.len()].copy_from_slice(nonce);
    block
}

/// The CBC-MAC T of SP 800-38C §6.1 steps 1 to 4, before it is masked:
/// B0 (the flags, the nonce, and the payload length), the associated data
/// with its length encoding (§A.2.2), and the payload, each padded with
/// zeros to whole blocks. Written to `mac`.
fn cbc_mac(
    cipher: &dyn BlockCipher,
    nonce: &[u8],
    aad: &[u8],
    payload: &[u8],
    tag_len: usize,
    mac: &mut [u8; BLOCK_SIZE],
) {
    let q = 15 - nonce.len();
    let adata = u8::from(!aad.is_empty());
    mac[0] = (adata << 6) | (((tag_len - 2) / 2) as u8) << 3 | (q - 1) as u8;
    mac[1..=nonce.len()].copy_from_slice(nonce);
    mac[1 + nonce.len()..].copy_from_slice(&(payload.len() as u64).to_be_bytes()[8 - q..]);
    cipher.encrypt_blocks(core::slice::from_mut(mac));
    let mut cbc = CbcMac {
        cipher,
        chain: mac,
        filled: 0,
    };
    if !aad.is_empty() {
        let len = aad.len() as u64;
        let mut header = [0u8; 10];
        let header = if len < (1 << 16) - (1 << 8) {
            header[..2].copy_from_slice(&(len as u16).to_be_bytes());
            &header[..2]
        } else if len < 1 << 32 {
            header[..2].copy_from_slice(&[0xff, 0xfe]);
            header[2..6].copy_from_slice(&(len as u32).to_be_bytes());
            &header[..6]
        } else {
            header[..2].copy_from_slice(&[0xff, 0xff]);
            header[2..].copy_from_slice(&len.to_be_bytes());
            &header[..]
        };
        cbc.absorb(header);
        cbc.absorb(aad);
        cbc.pad();
    }
    cbc.absorb(payload);
    cbc.pad();
}

/// `tag` = MSB_t(mac) ⊕ MSB_t(S0), S0 = CIPH_K(Ctr_0).
fn mask_tag(cipher: &dyn BlockCipher, nonce: &[u8], mac: &[u8; BLOCK_SIZE], tag: &mut [u8]) {
    let mut s0 = counter_zero(nonce);
    cipher.encrypt_blocks(core::slice::from_mut(&mut s0));
    for ((out, m), s) in tag.iter_mut().zip(mac).zip(&s0) {
        *out = m ^ s;
    }
    s0.zeroize();
}

/// Encrypt `data` in place with the keystream from Ctr_1.
fn ctr(cipher: &dyn BlockCipher, nonce: &[u8], data: &mut [u8]) {
    let mut counter = counter_zero(nonce);
    increment_be(&mut counter);
    xor_counter_keystream(cipher, &counter, data, increment_be);
}

#[inline(never)]
fn ccm_encrypt(
    cipher: &dyn BlockCipher,
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &mut [u8],
) {
    let mut mac = [0u8; BLOCK_SIZE];
    cbc_mac(cipher, nonce, aad, buffer, tag.len(), &mut mac);
    mask_tag(cipher, nonce, &mac, tag);
    mac.zeroize();
    ctr(cipher, nonce, buffer);
}

#[inline(never)]
fn ccm_decrypt(
    cipher: &dyn BlockCipher,
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8],
) -> Result<(), Error> {
    ctr(cipher, nonce, buffer);
    // The tag of a forged message is a forgery, so it is wiped after the
    // comparison.
    let mut mac = [0u8; BLOCK_SIZE];
    cbc_mac(cipher, nonce, aad, buffer, tag.len(), &mut mac);
    let mut expected = [0u8; TAG_SIZE];
    mask_tag(cipher, nonce, &mac, &mut expected[..tag.len()]);
    let valid = expected[..tag.len()].ct_eq(tag);
    mac.zeroize();
    expected.zeroize();
    release_if(valid, buffer)
}

macro_rules! ccm_over {
    ($cipher:ty, $key_len:literal) => {
        impl AesCcm<$cipher> {
            #[doc = concat!("Expand a ", $key_len, "-byte key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| Self::with_cipher(<$cipher>::new(key)))
            }
        }

        impl Aead for AesCcm<$cipher> {
            const KEY_LEN: usize = $key_len;
            const NONCE_LEN: usize = AEAD_NONCE_LEN;
            const TAG_LEN: usize = TAG_SIZE;

            fn seal_in_place_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                buffer: &mut [u8],
            ) -> Result<Tag, Error> {
                check_nonce(nonce)?;
                let mut tag = [0u8; TAG_SIZE];
                self.encrypt_in_place_detached(nonce, aad, buffer, &mut tag)?;
                Ok(Tag::from(tag))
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

ccm_over!(Aes128, 16);
ccm_over!(Aes192, 24);
ccm_over!(Aes256, 32);
ccm_over!(Aria128, 16);
ccm_over!(Aria192, 24);
ccm_over!(Aria256, 32);

fn check_nonce(nonce: &[u8]) -> Result<(), Error> {
    if nonce.len() != AEAD_NONCE_LEN {
        return Err(Error::InvalidNonceLength { len: nonce.len() });
    }
    Ok(())
}

impl<C> fmt::Debug for AesCcm<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesCcm").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Aes128Ccm, check_lengths};
    use crate::{Aes128, Error};

    /// Generation-encryption as SP 800-38C §6.1 and appendix A define it,
    /// one block cipher call at a time: the ciphertext and the tag.
    fn reference(
        key: &[u8; 16],
        nonce: &[u8],
        aad: &[u8],
        payload: &[u8],
        tag_len: usize,
    ) -> (Vec<u8>, Vec<u8>) {
        let cipher = Aes128::new(key);
        let q = 15 - nonce.len();
        let adata = if aad.is_empty() { 0 } else { 0x40 };
        let mut b = alloc::vec![adata | (((tag_len - 2) / 2) << 3) as u8 | (q - 1) as u8];
        b.extend_from_slice(nonce);
        b.extend_from_slice(&(payload.len() as u64).to_be_bytes()[8 - q..]);
        if !aad.is_empty() {
            let a = aad.len() as u64;
            if a < 0xff00 {
                b.extend_from_slice(&(a as u16).to_be_bytes());
            } else if a < 1 << 32 {
                b.extend_from_slice(&[0xff, 0xfe]);
                b.extend_from_slice(&(a as u32).to_be_bytes());
            } else {
                b.extend_from_slice(&[0xff, 0xff]);
                b.extend_from_slice(&a.to_be_bytes());
            }
            b.extend_from_slice(aad);
            b.resize(b.len().next_multiple_of(16), 0);
        }
        b.extend_from_slice(payload);
        b.resize(b.len().next_multiple_of(16), 0);
        let mut y = [0u8; 16];
        for block in b.chunks(16) {
            for (y, x) in y.iter_mut().zip(block) {
                *y ^= x;
            }
            cipher.encrypt_block(&mut y);
        }
        let counter = |i: usize| {
            let mut block = [0u8; 16];
            block[0] = (q - 1) as u8;
            block[1..=nonce.len()].copy_from_slice(nonce);
            block[16 - q..].copy_from_slice(&(i as u64).to_be_bytes()[8 - q..]);
            cipher.encrypt_block(&mut block);
            block
        };
        let tag = y[..tag_len]
            .iter()
            .zip(counter(0))
            .map(|(y, s)| y ^ s)
            .collect();
        let ciphertext = payload
            .chunks(16)
            .enumerate()
            .flat_map(|(i, chunk)| {
                chunk
                    .iter()
                    .zip(counter(i + 1))
                    .map(|(p, s)| p ^ s)
                    .collect::<Vec<u8>>()
            })
            .collect();
        (ciphertext, tag)
    }

    /// Associated data on both sides of the boundary where its length
    /// encoding grows from 2 bytes to 6 (2^16 − 2^8 bytes), against the
    /// definition.
    #[test]
    fn associated_data_length_encodings_match_the_definition() {
        let key = [9u8; 16];
        let ccm = Aes128Ccm::new(&key);
        for aad_len in [0, 1, 0xfeff, 0xff00, 0xff01] {
            let aad = alloc::vec![0x5a; aad_len];
            for (nonce_len, tag_len, len) in [(7, 4, 0), (11, 12, 33), (13, 16, 16)] {
                let nonce = alloc::vec![0x3c; nonce_len];
                let payload = alloc::vec![0x11; len];
                let mut buffer = payload.clone();
                let mut tag = alloc::vec![0; tag_len];
                ccm.encrypt_in_place_detached(&nonce, &aad, &mut buffer, &mut tag)
                    .unwrap();
                let expected = reference(&key, &nonce, &aad, &payload, tag_len);
                assert_eq!(
                    (buffer, tag),
                    expected,
                    "{aad_len}-byte aad, {nonce_len}-byte nonce"
                );
            }
        }
    }

    #[test]
    fn nonce_and_tag_lengths_are_those_of_sp_800_38c() {
        for nonce_len in 0..20 {
            for tag_len in 0..20 {
                let valid_nonce = (7..=13).contains(&nonce_len);
                let valid_tag = [4, 6, 8, 10, 12, 14, 16].contains(&tag_len);
                let expected = if !valid_nonce {
                    Err(Error::InvalidNonceLength { len: nonce_len })
                } else if !valid_tag {
                    Err(Error::InvalidTagLength { len: tag_len })
                } else {
                    Ok(())
                };
                assert_eq!(
                    check_lengths(nonce_len, tag_len, 0),
                    expected,
                    "{nonce_len}, {tag_len}"
                );
            }
        }
    }

    /// A nonce of n bytes counts the payload in 15 − n bytes, so the longest
    /// payload is 2^(8(15 − n)) − 1 bytes.
    #[test]
    fn the_payload_must_fit_its_length_field() {
        for nonce_len in 7..=13 {
            let bits = 8 * (15 - nonce_len);
            if bits < usize::BITS as usize {
                let max = (1usize << bits) - 1;
                assert_eq!(check_lengths(nonce_len, 16, max), Ok(()), "{nonce_len}");
                assert_eq!(
                    check_lengths(nonce_len, 16, max + 1),
                    Err(Error::MessageTooLong),
                    "{nonce_len}"
                );
            } else {
                assert_eq!(check_lengths(nonce_len, 16, usize::MAX), Ok(()));
            }
        }
    }

    #[test]
    fn a_13_byte_nonce_takes_65535_bytes_and_refuses_more() {
        let ccm = Aes128Ccm::new(&[1; 16]);
        let mut buffer = alloc::vec![0x24; 65536];
        let mut tag = [0; 16];
        assert_eq!(
            ccm.encrypt_in_place_detached(&[2; 13], b"", &mut buffer, &mut tag),
            Err(Error::MessageTooLong)
        );
        assert!(buffer.iter().all(|&byte| byte == 0x24));
        ccm.encrypt_in_place_detached(&[2; 13], b"", &mut buffer[..65535], &mut tag)
            .unwrap();
        ccm.decrypt_in_place_detached(&[2; 13], b"", &mut buffer[..65535], &tag)
            .unwrap();
        assert!(buffer.iter().all(|&byte| byte == 0x24));
    }

    /// Associated data on both sides of each length-encoding boundary
    /// (2^16 − 2^8 bytes) round-trips, and a changed tag fails on an empty
    /// payload too (the OpenSSL 4.1.1 fix for empty CCM ciphertexts).
    #[test]
    fn associated_data_across_the_encoding_boundary_and_empty_payloads() {
        let ccm = Aes128Ccm::new(&[3; 16]);
        for aad_len in [0, 1, 0xfeff, 0xff00, 0xff01] {
            let aad = alloc::vec![0x5a; aad_len];
            for len in [0, 1, 16, 33] {
                let mut buffer = alloc::vec![0x11; len];
                let mut tag = [0; 12];
                ccm.encrypt_in_place_detached(&[4; 11], &aad, &mut buffer, &mut tag)
                    .unwrap();
                let sealed = buffer.clone();
                ccm.decrypt_in_place_detached(&[4; 11], &aad, &mut buffer, &tag)
                    .unwrap();
                assert_eq!(buffer, alloc::vec![0x11; len]);
                tag[11] ^= 1;
                let mut buffer = sealed;
                assert_eq!(
                    ccm.decrypt_in_place_detached(&[4; 11], &aad, &mut buffer, &tag),
                    Err(Error::AuthenticationFailed)
                );
                assert!(buffer.iter().all(|&byte| byte == 0));
            }
        }
    }
}
