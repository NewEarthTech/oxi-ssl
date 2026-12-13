//! AES-SIV (RFC 5297): deterministic authenticated encryption, and with a
//! nonce as the last component of the associated data, nonce-based.

use alloc::boxed::Box;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Tag, release_if};
use crate::cmac::{Running, Subkeys, mac_finish, mac_once, mac_update, xor};
use crate::ctr::{increment_be, xor_counter_keystream};
use crate::doubling::double_be;
use crate::stack::wiping_stack;
use crate::{Aes128, Aes192, Aes256, BLOCK_SIZE, BlockCipher, Error};

/// The most associated data components S2V takes (RFC 5297 §2.6), so that
/// with the plaintext the vector holds at most 127 strings.
pub const SIV_MAX_ASSOCIATED_DATA: usize = 126;

/// The stack an SIV call may use, in 64-bit words: at least one and a half
/// times the 952 bytes a call writes below its wipe in the deepest of the three
/// x86-64 builds the depth test measures (`docs/research/residue.md`, "Stack
/// depth").
const STACK_WORDS: usize = 210;

/// AES-SIV over a block cipher `C` (RFC 5297): one key for S2V's CMAC and
/// one for CTR, the two halves of the SIV key.
///
/// [`Aes128Siv`], [`Aes192Siv`], and [`Aes256Siv`] take keys of 32, 48, and
/// 64 bytes, as OpenSSL's `AES-128-SIV`, `AES-192-SIV`, and `AES-256-SIV`
/// do. The associated data is a vector of strings; for nonce-based use, the
/// nonce is its last component. The synthetic IV, V, comes back as the
/// [`Tag`], and the ciphertext is as long as the plaintext: OpenSSL keeps V
/// apart the same way, where RFC 5297 writes V || C.
///
/// The AES keys and CMAC's subkeys live in heap allocations, zeroized on
/// drop. Every call runs under a stack wipe.
///
/// ```
/// use oxi_ssl_symm::Aes128Siv;
///
/// let siv = Aes128Siv::new(&[7; 32]);
/// let mut buffer = *b"attack at dawn";
/// let tag = siv.encrypt_in_place_detached(&[b"header", b"nonce"], &mut buffer)?;
/// siv.decrypt_in_place_detached(&[b"header", b"nonce"], &mut buffer, &tag)?;
/// assert_eq!(&buffer, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesSiv<C> {
    mac: C,
    keys: Box<Subkeys>,
    ctr: C,
}

/// AES-SIV with a 32-byte key.
pub type Aes128Siv = AesSiv<Aes128>;
/// AES-SIV with a 48-byte key.
pub type Aes192Siv = AesSiv<Aes192>;
/// AES-SIV with a 64-byte key.
pub type Aes256Siv = AesSiv<Aes256>;

impl<C: BlockCipher> AesSiv<C> {
    /// SIV over two expanded keys: `mac` for S2V, from the first half of the
    /// SIV key, and `ctr` for CTR, from the second.
    pub fn with_ciphers(mac: C, ctr: C) -> Self {
        wiping_stack::<STACK_WORDS, _>(|| Self::build(mac, ctr))
    }

    /// SIV over `mac` and `ctr` with CMAC's subkeys derived in place,
    /// without the stack wipe.
    fn build(mac: C, ctr: C) -> Self {
        let keys = Subkeys::derive(&mac);
        Self { mac, keys, ctr }
    }

    /// SIV-ENCRYPT (RFC 5297 §2.6): encrypt `buffer` in place and return the
    /// synthetic IV V over `associated_data` and the plaintext.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLong`] when `associated_data` has more than
    /// [`SIV_MAX_ASSOCIATED_DATA`] components; then `buffer` is unchanged.
    pub fn encrypt_in_place_detached(
        &self,
        associated_data: &[&[u8]],
        buffer: &mut [u8],
    ) -> Result<Tag, Error> {
        check_components(associated_data)?;
        let mut v = [0u8; BLOCK_SIZE];
        wiping_stack::<STACK_WORDS, _>(|| {
            siv_encrypt(
                &self.mac,
                &self.keys,
                &self.ctr,
                associated_data,
                buffer,
                &mut v,
            );
        });
        Ok(Tag::from(v))
    }

    /// SIV-DECRYPT (RFC 5297 §2.7): decrypt `buffer` in place with `tag` as
    /// the synthetic IV, then check it against `associated_data` and the
    /// plaintext.
    ///
    /// # Errors
    ///
    /// [`Error::MessageTooLong`] when `associated_data` has more than
    /// [`SIV_MAX_ASSOCIATED_DATA`] components, and
    /// [`Error::AuthenticationFailed`] when the synthetic IV does not match;
    /// then `buffer` is all zeros.
    pub fn decrypt_in_place_detached(
        &self,
        associated_data: &[&[u8]],
        buffer: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Error> {
        check_components(associated_data)?;
        wiping_stack::<STACK_WORDS, _>(|| {
            siv_decrypt(
                &self.mac,
                &self.keys,
                &self.ctr,
                associated_data,
                buffer,
                tag.as_bytes(),
            )
        })
    }
}

macro_rules! aes_siv {
    ($cipher:ty, $key_len:literal, $half:literal) => {
        impl AesSiv<$cipher> {
            #[doc = concat!("Use a ", $key_len, "-byte SIV key: its first ", $half, " bytes key S2V, the rest CTR.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                wiping_stack::<STACK_WORDS, _>(|| {
                    let halves = key.as_chunks::<$half>().0;
                    Self::build(<$cipher>::new(&halves[0]), <$cipher>::new(&halves[1]))
                })
            }
        }
    };
}

aes_siv!(Aes128, 32, 16);
aes_siv!(Aes192, 48, 24);
aes_siv!(Aes256, 64, 32);

impl<C> fmt::Debug for AesSiv<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesSiv").finish_non_exhaustive()
    }
}

fn check_components(associated_data: &[&[u8]]) -> Result<(), Error> {
    if associated_data.len() > SIV_MAX_ASSOCIATED_DATA {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// S2V (RFC 5297 §2.4) over `associated_data` and then `plaintext`, written
/// to `v`.
fn s2v(
    cipher: &dyn BlockCipher,
    keys: &Subkeys,
    associated_data: &[&[u8]],
    plaintext: &[u8],
    v: &mut [u8; BLOCK_SIZE],
) {
    let mut d = [0u8; BLOCK_SIZE];
    let mut mac = [0u8; BLOCK_SIZE];
    mac_once(cipher, keys, &[0; BLOCK_SIZE], &mut d);
    for component in associated_data {
        double_be(&mut d);
        mac_once(cipher, keys, component, &mut mac);
        xor(&mut d, &mac);
    }
    let mut last = [0u8; BLOCK_SIZE];
    let mut running = Running::new();
    let pending = if let Some(split) = plaintext.len().checked_sub(BLOCK_SIZE) {
        // T = Sn xorend D.
        let (head, tail) = plaintext.split_at(split);
        last.copy_from_slice(tail);
        xor(&mut last, &d);
        let pending = mac_update(cipher, &mut running, 0, head);
        mac_update(cipher, &mut running, pending, &last)
    } else {
        // T = dbl(D) ⊕ pad(Sn).
        double_be(&mut d);
        last[..plaintext.len()].copy_from_slice(plaintext);
        last[plaintext.len()] = 0x80;
        xor(&mut last, &d);
        mac_update(cipher, &mut running, 0, &last)
    };
    mac_finish(cipher, keys, &mut running, pending, v);
    d.zeroize();
    mac.zeroize();
    last.zeroize();
}

/// The first counter block Q: V with bits 63 and 31 cleared (RFC 5297 §2.6).
fn counter_of(v: &[u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
    let mut q = *v;
    q[8] &= 0x7f;
    q[12] &= 0x7f;
    q
}

#[inline(never)]
fn siv_encrypt(
    mac: &dyn BlockCipher,
    keys: &Subkeys,
    ctr: &dyn BlockCipher,
    associated_data: &[&[u8]],
    buffer: &mut [u8],
    v: &mut [u8; BLOCK_SIZE],
) {
    s2v(mac, keys, associated_data, buffer, v);
    xor_counter_keystream(ctr, &counter_of(v), buffer, increment_be);
}

#[inline(never)]
fn siv_decrypt(
    mac: &dyn BlockCipher,
    keys: &Subkeys,
    ctr: &dyn BlockCipher,
    associated_data: &[&[u8]],
    buffer: &mut [u8],
    v: &[u8; BLOCK_SIZE],
) -> Result<(), Error> {
    xor_counter_keystream(ctr, &counter_of(v), buffer, increment_be);
    // The S2V of a forged message is a forgery, so it is wiped after the
    // comparison.
    let mut expected = [0u8; BLOCK_SIZE];
    s2v(mac, keys, associated_data, buffer, &mut expected);
    let valid = expected.ct_eq(v);
    expected.zeroize();
    release_if(valid, buffer)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Aes128Siv, Aes256Siv, SIV_MAX_ASSOCIATED_DATA};
    use crate::testing::TestRng;
    use crate::{Error, Tag};

    #[test]
    fn decryption_inverts_encryption_for_every_length() {
        let mut rng = TestRng(70);
        let siv = Aes256Siv::new(&[3; 64]);
        for len in 0..70 {
            let plaintext = rng.bytes(len);
            let (a, b) = (rng.bytes(len % 7), rng.bytes(16));
            let mut buffer = plaintext.clone();
            let tag = siv
                .encrypt_in_place_detached(&[&a, &b], &mut buffer)
                .unwrap();
            siv.decrypt_in_place_detached(&[&a, &b], &mut buffer, &tag)
                .unwrap();
            assert_eq!(buffer, plaintext, "{len} bytes");
        }
    }

    /// Each component of the associated data counts on its own: moving bytes
    /// between components, adding an empty one, or reordering changes V.
    #[test]
    fn components_are_distinct_strings() {
        let siv = Aes128Siv::new(&[9; 32]);
        let tag = |ad: &[&[u8]]| siv.encrypt_in_place_detached(ad, &mut []).unwrap();
        let tags = [
            tag(&[]),
            tag(&[b""]),
            tag(&[b"", b""]),
            tag(&[b"ab"]),
            tag(&[b"a", b"b"]),
            tag(&[b"b", b"a"]),
        ];
        for (i, a) in tags.iter().enumerate() {
            for b in &tags[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// An empty message is authenticated too: a wrong V or associated data
    /// fails (the OpenSSL 4.1 fix of CVE-2026-45446 concerns this case).
    #[test]
    fn an_empty_message_is_authenticated() {
        let siv = Aes128Siv::new(&[9; 32]);
        let tag = siv.encrypt_in_place_detached(&[b"aad"], &mut []).unwrap();
        siv.decrypt_in_place_detached(&[b"aad"], &mut [], &tag)
            .unwrap();
        assert_eq!(
            siv.decrypt_in_place_detached(&[b"aae"], &mut [], &tag),
            Err(Error::AuthenticationFailed)
        );
        let mut forged = *tag.as_bytes();
        forged[15] ^= 1;
        assert_eq!(
            siv.decrypt_in_place_detached(&[b"aad"], &mut [], &Tag::from(forged)),
            Err(Error::AuthenticationFailed)
        );
    }

    #[test]
    fn every_one_bit_change_fails_and_leaves_zeros() {
        let siv = Aes128Siv::new(&[1; 32]);
        let mut ciphertext = [0x55; 21];
        let tag = siv
            .encrypt_in_place_detached(&[b"x"], &mut ciphertext)
            .unwrap();
        for bit in 0..8 * (ciphertext.len() + 16) {
            let mut buffer = ciphertext;
            let mut v = *tag.as_bytes();
            if bit < 8 * buffer.len() {
                buffer[bit / 8] ^= 1 << (bit % 8);
            } else {
                v[bit / 8 - buffer.len()] ^= 1 << (bit % 8);
            }
            assert_eq!(
                siv.decrypt_in_place_detached(&[b"x"], &mut buffer, &Tag::from(v)),
                Err(Error::AuthenticationFailed),
                "bit {bit}"
            );
            assert_eq!(buffer, [0; 21]);
        }
    }

    #[test]
    fn at_most_126_components_are_taken() {
        assert_eq!(SIV_MAX_ASSOCIATED_DATA, 126);
        let siv = Aes128Siv::new(&[1; 32]);
        let components: Vec<&[u8]> = alloc::vec![&[][..]; SIV_MAX_ASSOCIATED_DATA + 1];
        let mut buffer = [7; 3];
        assert!(
            siv.encrypt_in_place_detached(&components[..SIV_MAX_ASSOCIATED_DATA], &mut buffer)
                .is_ok()
        );
        assert_eq!(
            siv.encrypt_in_place_detached(&components, &mut buffer),
            Err(Error::MessageTooLong)
        );
        assert_eq!(
            siv.decrypt_in_place_detached(&components, &mut buffer, &Tag::from([0; 16])),
            Err(Error::MessageTooLong)
        );
    }
}
