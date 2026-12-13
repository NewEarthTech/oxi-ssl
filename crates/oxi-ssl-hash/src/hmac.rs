//! HMAC (FIPS 198-1, RFC 2104).

use alloc::boxed::Box;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::Digest;
use crate::stack::wiping_stack;

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// The stack an HMAC operation may use, in 64-bit words: at least one and a
/// half times the 664 bytes an operation over any digest writes below its wipe
/// in the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = 200;

/// HMAC over the fixed-output hash `D`.
///
/// [`set_key`](Hmac::set_key) absorbs the key, padded to the block, into two
/// states: `H(K0 ^ ipad)` and `H(K0 ^ opad)`. Those two are all the MAC
/// keeps of the key, and every message starts from the first of them. Each
/// state wipes itself when it is dropped or keyed again, and the key, its
/// hash, and its padded form are never stored. The states live in one heap
/// allocation, so moving the MAC copies a pointer: they are as good as the
/// key. Every method runs under a stack wipe, which clears the copies of
/// them that the compression function spills.
///
/// [`finalize_into`](Hmac::finalize_into) writes the tag and leaves the MAC
/// keyed and ready for the next message under the same key, so one value
/// serves every block of HKDF and every iteration of PBKDF2.
///
/// [`Default`] is HMAC under the empty key, so there is no unkeyed state. It
/// absorbs the empty key only when a message starts without
/// [`set_key`](Hmac::set_key), so keying a default MAC hashes one key.
///
/// # Examples
///
/// ```
/// use oxi_ssl_hash::{Hmac, Sha256};
///
/// let mut mac = Hmac::<Sha256>::default();
/// mac.set_key(b"key");
/// mac.update(b"The quick brown fox jumps over the lazy dog");
/// let mut tag = [0u8; 32];
/// mac.finalize_into(&mut tag);
/// assert_eq!(tag[..4], [0xf7, 0xbc, 0x83, 0xf4]);
/// ```
pub struct Hmac<D: Digest> {
    states: Box<States<D>>,
    /// Whether a key, the empty key included, has been absorbed. Until one
    /// is, the three states are fresh, and the first message keys the MAC
    /// with the empty key.
    keyed: bool,
}

/// The three hash states of an [`Hmac`], in its one heap allocation.
struct States<D> {
    /// `H(K0 ^ ipad)`: where every message starts.
    inner_start: D,
    /// `H(K0 ^ opad)`: where every tag's outer hash starts.
    outer_start: D,
    /// The message so far, from `inner_start`. Finishing a tag also runs the
    /// outer hash here, so it needs no state of its own.
    running: D,
}

impl<D: Digest> Clone for Hmac<D> {
    /// Copies the states into a new allocation, with no temporary.
    fn clone(&self) -> Self {
        let mut copy = Self::default();
        copy.clone_from(self);
        copy
    }

    /// Copies `source` field by field into this MAC's own storage, with no
    /// temporary.
    fn clone_from(&mut self, source: &Self) {
        let (to, from) = (&mut *self.states, &*source.states);
        to.inner_start.clone_from(&from.inner_start);
        to.outer_start.clone_from(&from.outer_start);
        to.running.clone_from(&from.running);
        self.keyed = source.keyed;
    }
}

impl<D: Digest> Default for Hmac<D> {
    /// HMAC under the empty key.
    fn default() -> Self {
        Self {
            states: Box::new(States {
                inner_start: D::default(),
                outer_start: D::default(),
                running: D::default(),
            }),
            keyed: false,
        }
    }
}

impl<D: Digest> Hmac<D> {
    /// Replaces the key and starts a new message under it. A key longer than
    /// `D::BLOCK_LEN` bytes is hashed first and a shorter one is padded with
    /// zeros (FIPS 198-1 section 4, steps 1 to 3).
    pub fn set_key(&mut self, key: &[u8]) {
        wiping_stack::<STACK_WORDS, _>(|| self.rekey(key));
    }

    /// Feeds message bytes.
    pub fn update(&mut self, data: &[u8]) {
        wiping_stack::<STACK_WORDS, _>(|| self.absorb(data));
    }

    /// Writes the full-length tag, `H((K0 ^ opad) || H((K0 ^ ipad) ||
    /// message))`, into `out`, and starts a new message under the same key.
    pub fn finalize_into(&mut self, out: &mut D::Output) {
        wiping_stack::<STACK_WORDS, _>(|| self.finish_into(out));
    }

    /// Whether `tag` equals the full-length tag, compared in constant time,
    /// and starts a new message under the same key. A truncated or extended
    /// tag never verifies.
    pub fn verify(&mut self, tag: &[u8]) -> bool {
        wiping_stack::<STACK_WORDS, _>(|| {
            let mut computed = Zeroizing::new(D::ZEROED_OUTPUT);
            self.finish_into(&mut computed);
            (*computed).as_ref().ct_eq(tag).into()
        })
    }

    /// [`Hmac::set_key`] without the stack wipe, for callers in this crate
    /// that run under their own. Out of line, so the constant-time scan
    /// (scripts/ct-scans/kmac-hmac.scan) roots it for each hash.
    #[inline(never)]
    pub(crate) fn rekey(&mut self, key: &[u8]) {
        let states = &mut *self.states;
        let mut hashed = Zeroizing::new(D::ZEROED_OUTPUT);
        let key = if key.len() > D::BLOCK_LEN {
            states.running = D::default();
            states.running.update(key);
            states.running.finalize_into(&mut hashed);
            (*hashed).as_ref()
        } else {
            key
        };
        absorb_padded_key(&mut states.inner_start, key, IPAD);
        absorb_padded_key(&mut states.outer_start, key, OPAD);
        states.running.clone_from(&states.inner_start);
        self.keyed = true;
    }

    /// Keys a default MAC with the empty key before its first message.
    fn key_if_default(&mut self) {
        if !crate::counter::public_flag(&self.keyed) {
            self.rekey(&[]);
        }
    }

    /// [`Hmac::update`] without the stack wipe.
    pub(crate) fn absorb(&mut self, data: &[u8]) {
        self.key_if_default();
        self.states.running.update(data);
    }

    /// [`Hmac::finalize_into`] without the stack wipe. Out of line, so the
    /// constant-time scan (scripts/ct-scans/kmac-hmac.scan) roots it for
    /// each hash.
    #[inline(never)]
    pub(crate) fn finish_into(&mut self, out: &mut D::Output) {
        self.key_if_default();
        let states = &mut *self.states;
        states.running.finalize_into(out);
        states.running.clone_from(&states.outer_start);
        states.running.update(out.as_ref());
        states.running.finalize_into(out);
        states.running.clone_from(&states.inner_start);
    }
}

/// Starts `state` over and absorbs `K0 ^ pad`, where `K0` is `key` padded
/// with zeros to the block length, through a small buffer that wipes itself.
/// Assigning the fresh state drops the old one, which wipes it in place.
fn absorb_padded_key<D: Digest>(state: &mut D, key: &[u8], pad: u8) {
    *state = D::default();
    let mut chunk = Zeroizing::new([0u8; 32]);
    for part in key.chunks(chunk.len()) {
        for (out, byte) in chunk.iter_mut().zip(part) {
            *out = byte ^ pad;
        }
        state.update(&chunk[..part.len()]);
    }
    chunk.fill(pad);
    let mut remaining = D::BLOCK_LEN.saturating_sub(key.len());
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        state.update(&chunk[..take]);
        remaining -= take;
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::Hmac;
    use crate::{
        Digest, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512,
        Sha512_224, Sha512_256,
    };

    fn digest<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut state = D::default();
        for part in parts {
            state.update(part);
        }
        let mut out = D::ZEROED_OUTPUT;
        state.finalize_into(&mut out);
        out.as_ref().to_vec()
    }

    /// HMAC built step by step as FIPS 198-1 section 4 writes it, with the
    /// padded key `K0` held whole.
    fn fips_198_1<D: Digest>(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut k0 = if key.len() > D::BLOCK_LEN {
            digest::<D>(&[key])
        } else {
            key.to_vec()
        };
        k0.resize(D::BLOCK_LEN, 0);
        let ipad: Vec<u8> = k0.iter().map(|byte| byte ^ 0x36).collect();
        let opad: Vec<u8> = k0.iter().map(|byte| byte ^ 0x5c).collect();
        let inner = digest::<D>(&[&ipad, message]);
        digest::<D>(&[&opad, &inner])
    }

    fn tag<D: Digest>(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut mac = Hmac::<D>::default();
        mac.set_key(key);
        mac.update(message);
        let mut out = D::ZEROED_OUTPUT;
        mac.finalize_into(&mut out);
        out.as_ref().to_vec()
    }

    /// Compares `Hmac<D>` with the FIPS 198-1 construction for keys shorter
    /// than, equal to, and longer than the block, on one MAC rekeyed for
    /// each and finished twice per key.
    fn check_keys_around_the_block<D: Digest>() {
        let block = D::BLOCK_LEN;
        let mut mac = Hmac::<D>::default();
        let mut out = D::ZEROED_OUTPUT;
        for key_len in [0, 1, block - 1, block, block + 1, 2 * block + 5] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 3) as u8).collect();
            let message = b"what do ya want for nothing?";
            let expected = fips_198_1::<D>(&key, message);
            assert_eq!(
                tag::<D>(&key, message),
                expected,
                "block {block}, key {key_len} bytes"
            );
            mac.update(b"a message under the previous key");
            mac.set_key(&key);
            for round in 0..2 {
                mac.update(message);
                mac.finalize_into(&mut out);
                assert_eq!(
                    out.as_ref(),
                    expected,
                    "block {block}, key {key_len}, round {round}"
                );
            }
        }
    }

    #[test]
    fn keys_shorter_equal_and_longer_than_the_block_follow_fips_198_1() {
        check_keys_around_the_block::<Sha1>();
        check_keys_around_the_block::<Sha224>();
        check_keys_around_the_block::<Sha256>();
        check_keys_around_the_block::<Sha384>();
        check_keys_around_the_block::<Sha512>();
        check_keys_around_the_block::<Sha512_224>();
        check_keys_around_the_block::<Sha512_256>();
        check_keys_around_the_block::<Sha3_224>();
        check_keys_around_the_block::<Sha3_256>();
        check_keys_around_the_block::<Sha3_384>();
        check_keys_around_the_block::<Sha3_512>();
    }

    #[test]
    fn short_key_matches_rfc_4231_test_case_1() {
        let expected = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(tag::<Sha256>(&[0x0b; 20], b"Hi There"), expected);
    }

    #[test]
    fn key_longer_than_the_block_matches_rfc_4231_test_case_6() {
        let expected = [
            0x80, 0xb2, 0x42, 0x63, 0xc7, 0xc1, 0xa3, 0xeb, 0xb7, 0x14, 0x93, 0xc1, 0xdd, 0x7b,
            0xe8, 0xb4, 0x9b, 0x46, 0xd1, 0xf4, 0x1b, 0x4a, 0xee, 0xc1, 0x12, 0x1b, 0x01, 0x37,
            0x83, 0xf8, 0xf3, 0x52, 0x6b, 0x56, 0xd0, 0x37, 0xe0, 0x5f, 0x25, 0x98, 0xbd, 0x0f,
            0xd2, 0x21, 0x5d, 0x6a, 0x1e, 0x52, 0x95, 0xe6, 0x4f, 0x73, 0xf6, 0x3f, 0x0a, 0xec,
            0x8b, 0x91, 0x5a, 0x98, 0x5d, 0x78, 0x65, 0x98,
        ];
        let message = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(tag::<Sha512>(&[0xaa; 131], message), expected);
    }

    #[test]
    fn the_default_is_the_empty_key() {
        let mut mac = Hmac::<Sha256>::default();
        mac.update(b"message");
        let mut out = [0u8; 32];
        mac.finalize_into(&mut out);
        assert_eq!(out.as_slice(), fips_198_1::<Sha256>(&[], b"message"));
        let mut unused = Hmac::<Sha256>::default();
        unused.finalize_into(&mut out);
        assert_eq!(out.as_slice(), fips_198_1::<Sha256>(&[], b""));
        let mut copy = Hmac::<Sha256>::default().clone();
        assert!(copy.verify(&fips_198_1::<Sha256>(&[], b"")));
    }

    #[test]
    fn a_clone_carries_on_the_message() {
        let mut mac = Hmac::<Sha256>::default();
        mac.set_key(b"key");
        mac.update(b"mess");
        let mut copy = Hmac::<Sha256>::default();
        copy.clone_from(&mac);
        let mut fresh = mac.clone();
        for each in [&mut mac, &mut copy, &mut fresh] {
            each.update(b"age");
            let mut out = [0u8; 32];
            each.finalize_into(&mut out);
            assert_eq!(out.as_slice(), tag::<Sha256>(b"key", b"message"));
        }
    }

    fn correct_tag() -> Vec<u8> {
        tag::<Sha256>(b"key", b"message")
    }

    /// Verifies `tag` twice on one MAC, so the second call also checks that
    /// the first left the MAC keyed for a new message.
    fn verify(tag: &[u8]) -> bool {
        let mut mac = Hmac::<Sha256>::default();
        mac.set_key(b"key");
        mac.update(b"message");
        let first = mac.verify(tag);
        mac.update(b"message");
        assert_eq!(mac.verify(tag), first, "verify did not restart the message");
        first
    }

    #[test]
    fn verify_accepts_the_full_tag() {
        assert!(verify(&correct_tag()));
    }

    #[test]
    fn verify_rejects_a_wrong_byte_at_every_position() {
        let correct = correct_tag();
        for position in 0..correct.len() {
            for flip in [0x01, 0x80, 0xff] {
                let mut tag = correct.clone();
                tag[position] ^= flip;
                assert!(!verify(&tag), "byte {position} xor {flip:#04x}");
            }
        }
    }

    #[test]
    fn verify_rejects_every_truncation_and_extension() {
        let correct = correct_tag();
        for len in 0..correct.len() {
            assert!(!verify(&correct[..len]), "{len} bytes");
        }
        let mut extended = correct.clone();
        extended.push(0);
        assert!(!verify(&extended));
        assert!(!verify(&[0u8; 64]));
    }

    /// The keyed states stay behind one pointer, so moving a MAC, as a caller
    /// returning a keyed one does, copies no midstate.
    #[test]
    fn moving_a_mac_copies_a_pointer_not_the_states() {
        assert!(size_of::<Hmac<Sha256>>() <= 2 * size_of::<usize>());
        assert!(size_of::<Hmac<Sha3_512>>() <= 2 * size_of::<usize>());
    }
}
