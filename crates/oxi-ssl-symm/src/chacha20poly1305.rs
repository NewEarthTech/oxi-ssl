//! ChaCha20-Poly1305 (RFC 8439 §2.8).

use alloc::boxed::Box;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::aead::{Aead, TAG_SIZE, Tag, fixed_nonce, release_if};
use crate::chacha20::{KeyNonce, xor_keystream_at};
use crate::stack::wiping_stack;
use crate::{Error, Poly1305};

/// The longest plaintext for one nonce: the keystream from block 1 to block
/// 2^32 − 1 (RFC 8439 §2.8).
const MAX_PLAINTEXT_LEN: u64 = ((1 << 32) - 1) * 64;

/// The stack a seal or open may use, in 64-bit words: at least one and a
/// half times the deepest a release build on x86-64 reaches (928 bytes, and
/// 1456 in an x86-64-v3 build, whose eight-block pass spills 32-byte
/// registers).
const STACK_WORDS: usize = 304;

/// The ChaCha20-Poly1305 AEAD of RFC 8439 §2.8, the record cipher of the
/// TLS 1.3 suite `TLS_CHACHA20_POLY1305_SHA256`.
///
/// Keys are 32 bytes, nonces 12, tags 16. A plaintext may be up to
/// 2^38 − 64 bytes long. The key lives in one heap allocation, so moving the
/// value copies a pointer, and it is zeroized on drop. Sealing and opening
/// run under a stack wipe.
pub struct ChaCha20Poly1305 {
    key: Box<[u8; 32]>,
}

impl ChaCha20Poly1305 {
    /// Use `key`.
    pub fn new(key: &[u8; 32]) -> Self {
        let mut home = Box::new([0u8; 32]);
        home.copy_from_slice(key);
        Self { key: home }
    }
}

/// The bytes encrypted and authenticated together, while they are in the
/// first-level cache: a whole number of ChaCha20 and Poly1305 blocks.
const CHUNK_LEN: usize = 4096;

/// The Poly1305 key for `input`: the first 32 bytes of ChaCha20 block 0
/// (RFC 8439 §2.6).
fn one_time_mac(input: &KeyNonce) -> Poly1305 {
    let mut key = [0u8; 32];
    xor_keystream_at(input, 0, &mut key);
    let mac = Poly1305::with_key(&key);
    key.zeroize();
    mac
}

/// Run `chunk_op` on each chunk of `buffer` with the counter of the
/// ChaCha20 block the chunk starts at. The ciphertext starts at block 1.
fn for_each_chunk(buffer: &mut [u8], mut chunk_op: impl FnMut(&mut [u8], u32)) {
    let mut counter = 1u32;
    for chunk in buffer.chunks_mut(CHUNK_LEN) {
        chunk_op(chunk, counter);
        counter = counter.wrapping_add((CHUNK_LEN / 64) as u32);
    }
}

fn mac_aad(mac: &mut Poly1305, aad: &[u8]) {
    mac.absorb(aad);
    mac.pad_to_block();
}

/// The MAC input of RFC 8439 §2.8 after the ciphertext: padding, then the
/// lengths of the associated data and the ciphertext. Writes the tag to
/// `tag`.
fn finish_mac(mac: &mut Poly1305, aad_len: usize, ciphertext_len: usize, tag: &mut [u8; 16]) {
    mac.pad_to_block();
    mac.absorb(&(aad_len as u64).to_le_bytes());
    mac.absorb(&(ciphertext_len as u64).to_le_bytes());
    mac.finish_into(tag);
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
        wiping_stack::<STACK_WORDS, _>(|| {
            let mut input = KeyNonce::zeroed();
            input.set(&self.key, nonce);
            let mut mac = one_time_mac(&input);
            mac_aad(&mut mac, aad);
            for_each_chunk(buffer, |chunk, counter| {
                xor_keystream_at(&input, counter, chunk);
                mac.absorb(chunk);
            });
            let mut tag = [0u8; TAG_SIZE];
            finish_mac(&mut mac, aad.len(), buffer.len(), &mut tag);
            Ok(Tag::from(tag))
        })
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
        wiping_stack::<STACK_WORDS, _>(|| {
            let mut input = KeyNonce::zeroed();
            input.set(&self.key, nonce);
            let mut mac = one_time_mac(&input);
            mac_aad(&mut mac, aad);
            // One pass: each chunk is authenticated, then decrypted while it
            // is in cache. A forgery's plaintext is zeroed below before the
            // buffer goes back to the caller, as GCM's is.
            for_each_chunk(buffer, |chunk, counter| {
                mac.absorb(chunk);
                xor_keystream_at(&input, counter, chunk);
            });
            // The tag of a forged ciphertext is a forgery, so it is wiped
            // after the comparison.
            let mut expected = [0u8; TAG_SIZE];
            finish_mac(&mut mac, aad.len(), buffer.len(), &mut expected);
            let valid = expected.ct_eq(tag.as_bytes());
            expected.zeroize();
            release_if(valid, buffer)
        })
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
    use alloc::vec::Vec;

    use super::{CHUNK_LEN, ChaCha20Poly1305, MAX_PLAINTEXT_LEN, check_length};
    use crate::testing::TestRng;
    use crate::{Aead, ChaCha20, Error, Poly1305, chacha20_block};

    /// RFC 8439 §2.8 put together from the parts' public APIs, with the
    /// keystream taken in one call: the ciphertext and tag a seal must give.
    fn compose(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, [u8; 16]) {
        let mut block = [0u8; 64];
        chacha20_block(key, 0, nonce, &mut block);
        let mut ciphertext = plaintext.to_vec();
        ChaCha20::new(key, nonce, 1)
            .apply_keystream(&mut ciphertext)
            .unwrap();
        let mut mac = Poly1305::new(block[..32].try_into().unwrap());
        let padding = |len: usize| [0u8; 16][..(16 - len % 16) % 16].to_vec();
        mac.update(aad);
        mac.update(&padding(aad.len()));
        mac.update(&ciphertext);
        mac.update(&padding(ciphertext.len()));
        mac.update(&(aad.len() as u64).to_le_bytes());
        mac.update(&(ciphertext.len() as u64).to_le_bytes());
        (ciphertext, mac.finalize())
    }

    /// Messages that span several chunks, and lengths around the chunk and
    /// block edges, seal to what the parts give and open back.
    #[test]
    fn seal_spans_chunks_as_the_parts_compose() {
        let mut rng = TestRng(7);
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let aad = rng.bytes(21);
        let aead = ChaCha20Poly1305::new(&key);
        for len in [
            0,
            1,
            63,
            64,
            65,
            CHUNK_LEN - 1,
            CHUNK_LEN,
            CHUNK_LEN + 1,
            3 * CHUNK_LEN + 100,
        ] {
            let plaintext = rng.bytes(len);
            let (ciphertext, tag) = compose(&key, &nonce, &aad, &plaintext);
            let mut buffer = plaintext.clone();
            let sealed = aead
                .seal_in_place_detached(&nonce, &aad, &mut buffer)
                .unwrap();
            assert_eq!(buffer, ciphertext, "{len} bytes");
            assert_eq!(sealed.as_bytes(), &tag, "{len} bytes");
            aead.open_in_place_detached(&nonce, &aad, &mut buffer, &sealed)
                .unwrap();
            assert_eq!(buffer, plaintext, "{len} bytes");
        }
    }

    /// A 256 GB buffer cannot be allocated in a test, so the limit is checked
    /// at its boundary through the length alone. The keystream behind it
    /// stops at the same point (see the ChaCha20 tests).
    #[test]
    fn plaintext_limit_is_two_to_the_38_minus_64_bytes() {
        assert_eq!(MAX_PLAINTEXT_LEN, (1 << 38) - 64);
        let Ok(max) = usize::try_from(MAX_PLAINTEXT_LEN) else {
            // No length a 32-bit usize holds reaches the cap.
            assert_eq!(check_length(usize::MAX), Ok(()));
            return;
        };
        assert_eq!(check_length(max), Ok(()));
        assert_eq!(check_length(max + 1), Err(Error::MessageTooLong));
    }
}
