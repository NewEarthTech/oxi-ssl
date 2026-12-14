//! Poly1305 (RFC 8439 §2.5).
//!
//! The accumulator h is held as h0 + h1·2^64 + h2·2^128 in three 64-bit
//! words, h2 a few bits wide, and `r` as r0 + r1·2^64, so a block costs four
//! 64 × 64 → 128-bit products and two small ones. Clamping makes r0 and r1
//! less than 2^60 and r1 a multiple of 4, so a product that lands at 2^128
//! folds back as r1·2^128 ≡ (5/4)·r1 (mod 2^130 − 5) without leaving 64
//! bits, and every sum of products fits a `u128`. The final reduction
//! chooses between h and h − p with `subtle`'s constant-time select. No
//! branch or index depends on the key or the message.

use alloc::boxed::Box;

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use crate::stack::wiping_stack;

/// The size of a Poly1305 block in bytes.
const BLOCK_LEN: usize = 16;

/// The stack a Poly1305 operation may use, in 64-bit words: one and a half
/// times the 280 bytes an operation writes below its wipe in the deepest of the
/// three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 53;

/// The key, the accumulator, and the buffered message bytes, in the one heap
/// allocation a [`Poly1305`] owns. Zeroized on drop.
struct Secrets {
    /// The clamped `r` as r0 + r1·2^64.
    r: [u64; 2],
    /// `s`, the second half of the key, added at the end.
    s: [u8; 16],
    /// The accumulator as h0 + h1·2^64 + h2·2^128.
    h: [u64; 3],
    /// Message bytes waiting for a whole block.
    pending: [u8; BLOCK_LEN],
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        self.h.zeroize();
        self.pending.zeroize();
    }
}

/// The Poly1305 one-time authenticator of RFC 8439 §2.5.
///
/// A key must authenticate one message only. The key, the accumulator, and
/// any buffered message bytes live in one heap allocation, so moving the MAC
/// copies a pointer, and they are zeroized on drop.
///
/// ```
/// use oxi_ssl_symm::Poly1305;
///
/// let mut mac = Poly1305::new(&[1; 32]);
/// mac.update(b"Cryptographic Forum ");
/// mac.update(b"Research Group");
/// let tag: [u8; 16] = mac.finalize();
/// # let _ = tag;
/// ```
pub struct Poly1305 {
    secrets: Box<Secrets>,
    /// How many bytes of `secrets.pending` hold message bytes.
    pending_len: usize,
}

impl Poly1305 {
    /// Start a MAC under the 32-byte one-time key `r || s`.
    pub fn new(key: &[u8; 32]) -> Self {
        wiping_stack::<STACK_WORDS, _>(|| Self::with_key(key))
    }

    /// [`Poly1305::new`] without the stack wipe, for callers that run under
    /// their own. Builds `r` and `s` in place in the MAC's allocation.
    pub(crate) fn with_key(key: &[u8; 32]) -> Self {
        let mut secrets = Box::new(Secrets {
            r: [0; 2],
            s: [0; 16],
            h: [0; 3],
            pending: [0; BLOCK_LEN],
        });
        let mut r = [0u8; 16];
        r.copy_from_slice(&key[..16]);
        let mut clamped = u128::from_le_bytes(r) & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
        r.zeroize();
        secrets.r = [clamped as u64, (clamped >> 64) as u64];
        clamped.zeroize();
        secrets.s.copy_from_slice(&key[16..]);
        Self {
            secrets,
            pending_len: 0,
        }
    }

    /// Add `data` to the message.
    pub fn update(&mut self, data: &[u8]) {
        wiping_stack::<STACK_WORDS, _>(|| self.absorb(data));
    }

    /// [`Poly1305::update`] without the stack wipe.
    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        let Secrets { r, h, pending, .. } = &mut *self.secrets;
        if self.pending_len > 0 {
            let take = (BLOCK_LEN - self.pending_len).min(data.len());
            pending[self.pending_len..self.pending_len + take].copy_from_slice(&data[..take]);
            self.pending_len += take;
            data = &data[take..];
            if self.pending_len < BLOCK_LEN {
                return;
            }
            blocks(r, h, core::slice::from_ref(pending), 1);
            self.pending_len = 0;
        }
        let (whole, rest) = data.as_chunks::<BLOCK_LEN>();
        blocks(r, h, whole, 1);
        pending[..rest.len()].copy_from_slice(rest);
        self.pending_len = rest.len();
    }

    /// Add zero bytes until the message is a whole number of blocks, as the
    /// AEAD construction of RFC 8439 §2.8 pads the associated data and the
    /// ciphertext.
    pub(crate) fn pad_to_block(&mut self) {
        if self.pending_len > 0 {
            let Secrets { r, h, pending, .. } = &mut *self.secrets;
            pending[self.pending_len..].fill(0);
            blocks(r, h, core::slice::from_ref(pending), 1);
            self.pending_len = 0;
        }
    }

    /// The tag of the message.
    pub fn finalize(mut self) -> [u8; 16] {
        wiping_stack::<STACK_WORDS, _>(|| {
            let mut tag = [0; 16];
            self.finish_into(&mut tag);
            tag
        })
    }

    /// Write the tag of the message to `tag`, without the stack wipe. The
    /// MAC is spent: it must only be dropped after this.
    pub(crate) fn finish_into(&mut self, tag: &mut [u8; 16]) {
        let Secrets { r, s, h, pending } = &mut *self.secrets;
        if self.pending_len > 0 {
            // The last partial block gets a 1 byte after the message and
            // zeros after that, and no 2^128 bit.
            pending[self.pending_len] = 1;
            pending[self.pending_len + 1..].fill(0);
            blocks(r, h, core::slice::from_ref(pending), 0);
            self.pending_len = 0;
        }
        let [h0, h1, h2] = *h;
        // `blocks` leaves h2 ≤ 4, so h < 5·2^128 < 2p: one conditional
        // subtraction of p reduces it. g = h + 5, which reaches 2^130, bit 2
        // of g2, exactly when h ≥ p; then h − p is g − 2^130, whose low 128
        // bits are g0 and g1. g2 ≤ 5, so bit 2 is all of g2 >> 2.
        let (g0, carry) = h0.overflowing_add(5);
        let (g1, carry) = h1.carrying_add(0, carry);
        let g2 = h2 + u64::from(carry);
        let use_g = Choice::from((g2 >> 2) as u8);
        let h0 = u64::conditional_select(&h0, &g0, use_g);
        let h1 = u64::conditional_select(&h1, &g1, use_g);

        // The tag is h mod 2^128, plus s.
        let h = u128::from(h0) | u128::from(h1) << 64;
        *tag = h.wrapping_add(u128::from_le_bytes(*s)).to_le_bytes();
    }
}

/// Absorb whole blocks into `h` under `r`, each with `hibit` added at 2^128
/// (1 for a whole block, 0 for a final block that carries its own 1 byte).
///
/// Each step is h ← (h + m)·r mod 2^130 − 5, partly reduced. With h2 ≤ 6
/// after adding the block, the column sums are
///
/// - d0 = h0·r0 + h1·s1 < 2^126, where s1 = r1 + r1/4 = (5/4)·r1 stands for
///   r1·2^128;
/// - d1 = h0·r1 + h1·r0 + h2·s1 + ⌊d0 / 2^64⌋ < 2^126;
/// - d2 = h2·r0 + ⌊d1 / 2^64⌋ < 2^63.4, the bits from 2^128 up.
///
/// d2's bits from 2^130 up fold back multiplied by 5: d2 + ⌊d2 / 4⌋ still
/// fits 64 bits, and h2 ends at most 4.
fn blocks(r: &[u64; 2], h: &mut [u64; 3], data: &[[u8; BLOCK_LEN]], hibit: u64) {
    let [r0, r1] = *r;
    let s1 = r1 + (r1 >> 2);
    let wide = |x: u64, y: u64| u128::from(x) * u128::from(y);
    let [mut h0, mut h1, mut h2] = *h;
    for block in data {
        let m = u128::from_le_bytes(*block);
        let (sum, carry) = h0.overflowing_add(m as u64);
        let (high, carry) = h1.carrying_add((m >> 64) as u64, carry);
        h2 += hibit + u64::from(carry);

        let d0 = wide(sum, r0) + wide(high, s1);
        let d1 = wide(sum, r1) + wide(high, r0) + u128::from(h2 * s1) + (d0 >> 64);
        let d2 = h2 * r0 + (d1 >> 64) as u64;

        // d2·2^128 with d2 = 4q + t is t·2^128 + q·2^130 ≡ t·2^128 + 5q.
        let (sum, carry) = (d0 as u64).overflowing_add((d2 & !3) + (d2 >> 2));
        let (high, carry) = (d1 as u64).carrying_add(0, carry);
        h0 = sum;
        h1 = high;
        h2 = (d2 & 3) + u64::from(carry);
    }
    *h = [h0, h1, h2];
}

#[cfg(test)]
mod tests {
    use super::Poly1305;
    use crate::testing::TestRng;

    fn mac(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
        let mut mac = Poly1305::new(key);
        mac.update(message);
        mac.finalize()
    }

    #[test]
    fn tag_does_not_depend_on_how_updates_split_the_message() {
        let mut rng = TestRng(5);
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let message = rng.bytes(100);
        let whole = mac(&key, &message);
        for first in 0..=message.len() {
            for second in [0, 1, 15, 16, 17, 40] {
                let second = (first + second).min(message.len());
                let mut split = Poly1305::new(&key);
                split.update(&message[..first]);
                split.update(&message[first..second]);
                split.update(&message[second..]);
                assert_eq!(split.finalize(), whole, "split at {first} and {second}");
            }
        }
    }

    /// With r = 1 and s = 0 the tag is the sum of the blocks, each with its
    /// 2^128 bit, mod 2^130 − 5 and then mod 2^128. Blocks of all ones push h
    /// past p again and again, which exercises the final reduction. The
    /// expected value is computed here with h split as `high`·2^128 + `low`.
    #[test]
    fn final_reduction_subtracts_p_when_h_reaches_it() {
        let mut key = [0u8; 32];
        key[0] = 1;
        let p_low: u128 = u128::MAX - 4;
        let p_high: u8 = 3;
        let (mut low, mut high) = (0u128, 0u8);
        for blocks in 1..=8 {
            // Each block is 2^129 − 1 = 1·2^128 + (2^128 − 1).
            let (sum, carry) = low.overflowing_add(u128::MAX);
            low = sum;
            high += 1 + u8::from(carry);
            while high > p_high || (high == p_high && low >= p_low) {
                let (difference, borrow) = low.overflowing_sub(p_low);
                low = difference;
                high -= p_high + u8::from(borrow);
            }
            let message = alloc::vec![0xff; 16 * blocks];
            assert_eq!(mac(&key, &message), low.to_le_bytes(), "{blocks} blocks");
        }
    }

    /// h mod 2^130 − 5, then mod 2^128, for h = h0 + h1·2^64 + h2·2^128,
    /// worked out as `high`·2^128 + `low`.
    fn reduce_reference(h: [u64; 3]) -> u128 {
        let mut low = u128::from(h[0]) | u128::from(h[1]) << 64;
        let mut high = u128::from(h[2]);
        let (p_low, p_high) = (u128::MAX - 4, 3u128);
        while high > p_high || (high == p_high && low >= p_low) {
            let (difference, borrow) = low.overflowing_sub(p_low);
            low = difference;
            high -= p_high + u128::from(borrow);
        }
        low
    }

    /// The final reduction over the values `blocks` can leave h at, h2 up
    /// to 4: the largest h, 5·2^128 − 1, and the inputs around p and 2^130
    /// where the result switches to h − p.
    #[test]
    fn final_reduction_at_the_bounds() {
        let max = u64::MAX;
        let cases = [
            [max, max, 4],
            [max - 4, max, 3],
            [max - 5, max, 3],
            [max - 3, max, 3],
            [max, max, 3],
            [0, 0, 4],
            [4, 0, 4],
            [max, max, 2],
            [0, 0, 0],
            [1, 0, 0],
        ];
        for h in cases {
            let mut mac = Poly1305::new(&[0; 32]);
            mac.secrets.h = h;
            assert_eq!(
                mac.finalize(),
                reduce_reference(h).to_le_bytes(),
                "h {h:x?}"
            );
        }
    }

    /// The largest clamped r and blocks of all ones push every product to
    /// its bound; h2 stays at most 4 after every block, as the final
    /// reduction needs.
    #[test]
    fn blocks_leave_h2_at_most_4() {
        let mut mac = Poly1305::new(&[0xff; 32]);
        for _ in 0..64 {
            mac.update(&[0xff; 16]);
            assert!(mac.secrets.h[2] <= 4, "h2 = {}", mac.secrets.h[2]);
        }
    }
}
