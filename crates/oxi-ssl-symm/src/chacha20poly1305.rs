//! ChaCha20-Poly1305 (RFC 8439 §2.8).

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, fixed_nonce, release_if};
use crate::{ChaCha20, Error, Poly1305, chacha20_block};

/// The longest plaintext for one nonce: the keystream from block 1 to block
/// 2^32 − 1 (RFC 8439 §2.8).
const MAX_PLAINTEXT_LEN: u64 = ((1 << 32) - 1) * 64;

/// The ChaCha20-Poly1305 AEAD of RFC 8439 §2.8, the record cipher of the
/// TLS 1.3 suite `TLS_CHACHA20_POLY1305_SHA256`.
///
/// Keys are 32 bytes, nonces 12, tags 16. A plaintext may be up to
/// 2^38 − 64 bytes long. The key is zeroized on drop.
pub struct ChaCha20Poly1305 {
    key: [u8; 32],
}

impl ChaCha20Poly1305 {
    /// Use `key`.
    pub fn new(key: &[u8; 32]) -> Self {
        Self { key: *key }
    }

    /// The keystream for `nonce`, positioned at block 1, and the Poly1305 key
    /// from the first 32 bytes of block 0 (RFC 8439 §2.6).
    fn start(&self, nonce: &[u8; 12]) -> (ChaCha20, Poly1305) {
        let mut block0 = chacha20_block(&self.key, 0, nonce);
        let mut mac_key = [0u8; 32];
        mac_key.copy_from_slice(&block0[..32]);
        let mac = Poly1305::new(&mac_key);
        block0.zeroize();
        mac_key.zeroize();
        (ChaCha20::new(&self.key, nonce, 1), mac)
    }
}

/// The MAC input of RFC 8439 §2.8 after the ciphertext: padding, then the
/// lengths of the associated data and the ciphertext.
fn finish_mac(mut mac: Poly1305, aad_len: usize, ciphertext_len: usize) -> Tag {
    mac.pad_to_block();
    mac.update(&(aad_len as u64).to_le_bytes());
    mac.update(&(ciphertext_len as u64).to_le_bytes());
    Tag::from(mac.finalize())
}

fn mac_aad(mac: &mut Poly1305, aad: &[u8]) {
    mac.update(aad);
    mac.pad_to_block();
}

fn check_length(len: usize) -> Result<(), Error> {
    if len as u64 > MAX_PLAINTEXT_LEN {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

impl Aead for ChaCha20Poly1305 {
    const KEY_LEN: usize = 32;
    const NONCE_LEN: usize = 12;
    const TAG_LEN: usize = TAG_SIZE;

    fn seal_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<Tag, Error> {
        let nonce = fixed_nonce(nonce)?;
        check_length(buffer.len())?;
        let (mut stream, mut mac) = self.start(nonce);
        mac_aad(&mut mac, aad);
        // Encrypt and authenticate a chunk at a time while it is in cache.
        for chunk in buffer.chunks_mut(4096) {
            stream.apply_keystream(chunk)?;
            mac.update(chunk);
        }
        Ok(finish_mac(mac, aad.len(), buffer.len()))
    }

    fn open_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &Tag,
    ) -> Result<(), Error> {
        let nonce = fixed_nonce(nonce)?;
        check_length(buffer.len())?;
        let (mut stream, mut mac) = self.start(nonce);
        mac_aad(&mut mac, aad);
        mac.update(buffer);
        let expected = finish_mac(mac, aad.len(), buffer.len());
        release_if(expected.ct_eq(tag), buffer)?;
        stream.apply_keystream(buffer)
    }
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl fmt::Debug for ChaCha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChaCha20Poly1305").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_PLAINTEXT_LEN, check_length};
    use crate::Error;

    /// A 256 GB buffer cannot be allocated in a test, so the limit is checked
    /// at its boundary through the length alone. The keystream behind it
    /// stops at the same point (see the ChaCha20 tests).
    #[test]
    fn plaintext_limit_is_two_to_the_38_minus_64_bytes() {
        let max = usize::try_from(MAX_PLAINTEXT_LEN).unwrap();
        assert_eq!(MAX_PLAINTEXT_LEN, (1 << 38) - 64);
        assert_eq!(check_length(max), Ok(()));
        assert_eq!(check_length(max + 1), Err(Error::MessageTooLong));
    }
}
