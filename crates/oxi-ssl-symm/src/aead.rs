//! The AEAD interface of RFC 5116.

use alloc::vec::Vec;
use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::Error;

/// The size of an authentication tag in bytes, for every AEAD in this crate.
pub const TAG_SIZE: usize = 16;

/// An authentication tag.
///
/// Tags are public, but equality runs in constant time, so comparing a
/// received tag with a computed one with `==` leaks nothing about where they
/// differ.
#[derive(Clone, Copy)]
pub struct Tag([u8; TAG_SIZE]);

impl Tag {
    /// The tag's bytes.
    pub const fn as_bytes(&self) -> &[u8; TAG_SIZE] {
        &self.0
    }
}

impl From<[u8; TAG_SIZE]> for Tag {
    fn from(bytes: [u8; TAG_SIZE]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Tag {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl ConstantTimeEq for Tag {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Tag {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Tag {}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tag(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// An authenticated cipher with associated data (RFC 5116).
///
/// Each key and nonce pair must encrypt at most one message. Encryption
/// returns the ciphertext and a tag; decryption checks the tag before it
/// releases any plaintext. When the tag does not match, decryption zeroes the
/// buffer and returns [`Error::AuthenticationFailed`], so no unauthenticated
/// plaintext escapes.
pub trait Aead {
    /// The length of a key in bytes.
    const KEY_LEN: usize;
    /// The length of a nonce in bytes.
    const NONCE_LEN: usize;
    /// The length of a tag in bytes.
    const TAG_LEN: usize;

    /// Encrypt `buffer` in place and return the tag over `aad` and the
    /// ciphertext.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] unless `nonce` is [`Self::NONCE_LEN`]
    /// bytes, and [`Error::MessageTooLong`] when `buffer` or `aad` exceeds the
    /// cipher's limit for one nonce. On error `buffer` is unchanged.
    fn seal_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<Tag, Error>;

    /// Check `tag` against `aad` and the ciphertext in `buffer`, then decrypt
    /// `buffer` in place.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidNonceLength`] unless `nonce` is [`Self::NONCE_LEN`]
    /// bytes, [`Error::MessageTooLong`] when `buffer` or `aad` exceeds the
    /// cipher's limit, and [`Error::AuthenticationFailed`] when the tag does
    /// not match; then `buffer` is all zeros.
    fn open_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Error>;

    /// Encrypt `plaintext` and return the ciphertext with the tag appended.
    ///
    /// # Errors
    ///
    /// As [`Aead::seal_in_place_detached`].
    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sealed = Vec::with_capacity(plaintext.len() + TAG_SIZE);
        sealed.extend_from_slice(plaintext);
        match self.seal_in_place_detached(nonce, aad, &mut sealed) {
            Ok(tag) => {
                sealed.extend_from_slice(tag.as_bytes());
                Ok(sealed)
            }
            Err(err) => {
                sealed.as_mut_slice().zeroize();
                Err(err)
            }
        }
    }

    /// Check and decrypt `sealed`, a ciphertext with its tag appended, and
    /// return the plaintext.
    ///
    /// # Errors
    ///
    /// As [`Aead::open_in_place_detached`]. With a nonce of the right length,
    /// a `sealed` shorter than a tag fails with
    /// [`Error::AuthenticationFailed`].
    fn open(&self, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        if nonce.len() != Self::NONCE_LEN {
            return Err(Error::InvalidNonceLength { len: nonce.len() });
        }
        let Some(split) = sealed.len().checked_sub(TAG_SIZE) else {
            return Err(Error::AuthenticationFailed);
        };
        let (ciphertext, tag) = sealed.split_at(split);
        let tag = Tag(tag.try_into().map_err(|_| Error::AuthenticationFailed)?);
        let mut plaintext = ciphertext.to_vec();
        self.open_in_place_detached(nonce, aad, &mut plaintext, &tag)?;
        Ok(plaintext)
    }
}

/// The nonce as an array, if it has the length `N`.
pub(crate) fn fixed_nonce<const N: usize>(nonce: &[u8]) -> Result<&[u8; N], Error> {
    nonce
        .try_into()
        .map_err(|_| Error::InvalidNonceLength { len: nonce.len() })
}

/// Zeroes `buffer` and fails, unless `valid`. The comparison that produced
/// `valid` ran in constant time; the branch here only reveals its result.
pub(crate) fn release_if(valid: Choice, buffer: &mut [u8]) -> Result<(), Error> {
    if bool::from(valid) {
        Ok(())
    } else {
        buffer.zeroize();
        Err(Error::AuthenticationFailed)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Aead, TAG_SIZE, Tag};
    use crate::testing::TestRng;
    use crate::{
        Aes128Ccm, Aes128Gcm, Aes128GcmSiv, Aes128Ocb, Aes192Ccm, Aes192Gcm, Aes192GcmSiv,
        Aes192Ocb, Aes256Ccm, Aes256Gcm, Aes256GcmSiv, Aes256Ocb, ChaCha20Poly1305, Error,
    };

    fn open_inverts_seal<A: Aead>(aead: &A, rng: &mut TestRng) {
        for len in 0..=100 {
            let nonce = rng.bytes(A::NONCE_LEN);
            let aad = rng.bytes(len % 37);
            let plaintext = rng.bytes(len);
            let mut buffer = plaintext.clone();
            let tag = aead
                .seal_in_place_detached(&nonce, &aad, &mut buffer)
                .unwrap();
            if len > 0 {
                assert_ne!(buffer, plaintext, "{len} bytes");
            }
            aead.open_in_place_detached(&nonce, &aad, &mut buffer, &tag)
                .unwrap();
            assert_eq!(buffer, plaintext, "{len} bytes");
        }
    }

    /// Flip each bit of the nonce, the associated data, the ciphertext, and
    /// the tag in turn: every change fails and leaves only zeros behind.
    fn every_one_bit_change_fails<A: Aead>(aead: &A, rng: &mut TestRng) {
        let nonce = rng.bytes(A::NONCE_LEN);
        let aad = rng.bytes(20);
        let mut ciphertext = rng.bytes(33);
        let tag = aead
            .seal_in_place_detached(&nonce, &aad, &mut ciphertext)
            .unwrap();
        let original = [nonce, aad, ciphertext, tag.as_bytes().to_vec()];
        for field in 0..original.len() {
            for bit in 0..8 * original[field].len() {
                let mut parts = original.clone();
                parts[field][bit / 8] ^= 1 << (bit % 8);
                let [nonce, aad, mut buffer, tag] = parts;
                let tag = Tag(tag.try_into().unwrap());
                let result = aead.open_in_place_detached(&nonce, &aad, &mut buffer, &tag);
                assert_eq!(
                    result,
                    Err(Error::AuthenticationFailed),
                    "field {field}, bit {bit}"
                );
                assert_eq!(buffer, [0; 33], "field {field}, bit {bit}");
            }
        }
    }

    fn open_rejects_input_shorter_than_a_tag<A: Aead>(aead: &A) {
        let nonce: Vec<u8> = (0..A::NONCE_LEN as u8).collect();
        let sealed = aead.seal(&nonce, b"", b"").unwrap();
        assert_eq!(sealed.len(), TAG_SIZE);
        assert_eq!(
            aead.open(&nonce, b"", &sealed[1..]),
            Err(Error::AuthenticationFailed)
        );
    }

    fn nonce_of_the_wrong_length_is_rejected<A: Aead>(aead: &A) {
        for len in [0, A::NONCE_LEN - 1, A::NONCE_LEN + 1] {
            let nonce = alloc::vec![0; len];
            assert_eq!(
                aead.seal(&nonce, b"", b"x"),
                Err(Error::InvalidNonceLength { len }),
                "seal, {len}-byte nonce"
            );
            assert_eq!(
                aead.open(&nonce, b"", &[0; 17]),
                Err(Error::InvalidNonceLength { len }),
                "open, {len}-byte nonce"
            );
        }
    }

    fn chacha20_poly1305() -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&[0x42; 32])
    }

    #[test]
    fn chacha20_poly1305_open_inverts_seal() {
        open_inverts_seal(&chacha20_poly1305(), &mut TestRng(1));
    }

    #[test]
    fn chacha20_poly1305_fails_on_every_one_bit_change() {
        every_one_bit_change_fails(&chacha20_poly1305(), &mut TestRng(2));
    }

    #[test]
    fn chacha20_poly1305_open_rejects_input_shorter_than_a_tag() {
        open_rejects_input_shorter_than_a_tag(&chacha20_poly1305());
    }

    #[test]
    fn chacha20_poly1305_rejects_nonces_of_the_wrong_length() {
        nonce_of_the_wrong_length_is_rejected(&chacha20_poly1305());
    }

    macro_rules! aes_aead_tests {
        ($module:ident, $aead:ty, $key_len:literal) => {
            mod $module {
                use super::*;

                fn aead() -> $aead {
                    <$aead>::new(&[0x24; $key_len])
                }

                #[test]
                fn open_inverts_seal() {
                    super::open_inverts_seal(&aead(), &mut TestRng($key_len));
                }

                #[test]
                fn fails_on_every_one_bit_change() {
                    every_one_bit_change_fails(&aead(), &mut TestRng($key_len + 1));
                }

                #[test]
                fn open_rejects_input_shorter_than_a_tag() {
                    super::open_rejects_input_shorter_than_a_tag(&aead());
                }

                #[test]
                fn rejects_nonces_of_the_wrong_length() {
                    nonce_of_the_wrong_length_is_rejected(&aead());
                }
            }
        };
    }

    aes_aead_tests!(aes128_gcm, Aes128Gcm, 16);
    aes_aead_tests!(aes192_gcm, Aes192Gcm, 24);
    aes_aead_tests!(aes256_gcm, Aes256Gcm, 32);
    aes_aead_tests!(aes128_ccm, Aes128Ccm, 16);
    aes_aead_tests!(aes192_ccm, Aes192Ccm, 24);
    aes_aead_tests!(aes256_ccm, Aes256Ccm, 32);
    aes_aead_tests!(aes128_ocb, Aes128Ocb, 16);
    aes_aead_tests!(aes192_ocb, Aes192Ocb, 24);
    aes_aead_tests!(aes256_ocb, Aes256Ocb, 32);
    aes_aead_tests!(aes128_gcm_siv, Aes128GcmSiv, 16);
    aes_aead_tests!(aes192_gcm_siv, Aes192GcmSiv, 24);
    aes_aead_tests!(aes256_gcm_siv, Aes256GcmSiv, 32);

    /// Every key of an AEAD stays behind a pointer, so moving one, as the
    /// TLS record layer does into a Box, copies pointers and no key.
    #[test]
    fn moving_an_aead_copies_pointers_not_keys() {
        let pointer = size_of::<usize>();
        assert_eq!(size_of::<Aes128Gcm>(), 2 * pointer);
        assert_eq!(size_of::<Aes256Gcm>(), 2 * pointer);
        assert_eq!(size_of::<ChaCha20Poly1305>(), pointer);
        assert_eq!(size_of::<Aes128Ccm>(), pointer);
        assert_eq!(size_of::<Aes256Ocb>(), 2 * pointer);
        assert_eq!(size_of::<Aes256GcmSiv>(), pointer);
    }

    #[test]
    fn tags_compare_by_value() {
        let mut bytes = [1; TAG_SIZE];
        assert_eq!(Tag(bytes), Tag([1; TAG_SIZE]));
        bytes[TAG_SIZE - 1] = 0;
        assert_ne!(Tag(bytes), Tag([1; TAG_SIZE]));
    }
}
