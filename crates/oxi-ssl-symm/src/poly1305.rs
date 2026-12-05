//! Poly1305 (RFC 8439 §2.5).
//!
//! The accumulator and `r` are held in three limbs of 44, 44, and 42 bits, so
//! each product of limbs fits a `u128` with room to sum three of them. The
//! reduction uses 2^130 ≡ 5 (mod 2^130 − 5): a limb product that lands at
//! 2^132 or above folds back multiplied by 20. The final reduction chooses
//! between h and h − p with `subtle`'s constant-time select. No branch or
//! index depends on the key or the message.

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

const MASK44: u64 = (1 << 44) - 1;
const MASK42: u64 = (1 << 42) - 1;

/// The size of a Poly1305 block in bytes.
const BLOCK_LEN: usize = 16;

/// The Poly1305 one-time authenticator of RFC 8439 §2.5.
///
/// A key must authenticate one message only. The key, the accumulator, and
/// any buffered message bytes are zeroized on drop.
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
    /// The clamped `r` in limbs.
    r: [u64; 3],
    /// `s`, the second half of the key, added at the end.
    s: [u8; 16],
    /// The accumulator in limbs.
    h: [u64; 3],
    /// Message bytes waiting for a whole block.
    pending: [u8; BLOCK_LEN],
    pending_len: usize,
}

impl Poly1305 {
    /// Start a MAC under the 32-byte one-time key `r || s`.
    pub fn new(key: &[u8; 32]) -> Self {
        let mut r = [0u8; 16];
        r.copy_from_slice(&key[..16]);
        let mut clamped = u128::from_le_bytes(r) & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
        r.zeroize();
        let limbs = [
            clamped as u64 & MASK44,
            (clamped >> 44) as u64 & MASK44,
            (clamped >> 88) as u64,
        ];
        clamped.zeroize();
        let mut s = [0u8; 16];
        s.copy_from_slice(&key[16..]);
        Self {
            r: limbs,
            s,
            h: [0; 3],
            pending: [0; BLOCK_LEN],
            pending_len: 0,
        }
    }

    /// Add `data` to the message.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.pending_len > 0 {
            let take = (BLOCK_LEN - self.pending_len).min(data.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&data[..take]);
            self.pending_len += take;
            data = &data[take..];
            if self.pending_len < BLOCK_LEN {
                return;
            }
            let block = self.pending;
            self.blocks(&block, 1);
            self.pending_len = 0;
        }
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        self.blocks(blocks.as_flattened(), 1);
        self.pending[..rest.len()].copy_from_slice(rest);
        self.pending_len = rest.len();
    }

    /// Add zero bytes until the message is a whole number of blocks, as the
    /// AEAD construction of RFC 8439 §2.8 pads the associated data and the
    /// ciphertext.
    pub(crate) fn pad_to_block(&mut self) {
        if self.pending_len > 0 {
            self.pending[self.pending_len..].fill(0);
            let block = self.pending;
            self.blocks(&block, 1);
            self.pending_len = 0;
        }
    }

    /// The tag of the message.
    pub fn finalize(mut self) -> [u8; 16] {
        if self.pending_len > 0 {
            // The last partial block gets a 1 byte after the message and
            // zeros after that, and no 2^128 bit.
            let mut block = [0u8; BLOCK_LEN];
            block[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
            block[self.pending_len] = 1;
            self.blocks(&block, 0);
            block.zeroize();
        }
        let [h0, h1, h2] = self.h;
        // `blocks` leaves h0 < 2^44, h1 < 2^44 + 2^7, and h2 < 2^42, so
        // h < 2^130 + 2^89 < 2p: one conditional subtraction of p reduces it,
        // and no carry pass is needed first. g = h + 5 − 2^130, carried
        // through the limbs: g1 < 2^45, so g2 ≤ 2^42 + 1, and h ≥ p exactly
        // when g does not borrow, which is when bit 42 of g2 is set.
        let g0 = h0 + 5;
        let g1 = h1 + (g0 >> 44);
        let g2 = h2 + (g1 >> 44);
        let use_g = Choice::from((g2 >> 42) as u8);
        let h0 = u64::conditional_select(&h0, &(g0 & MASK44), use_g);
        let h1 = u64::conditional_select(&h1, &(g1 & MASK44), use_g);
        let h2 = u64::conditional_select(&h2, &g2, use_g);

        // The tag is h mod 2^128, so h2's bits from 40 up, 2^130 among them,
        // fall out. h1 may still run past 44 bits, so the limbs are added,
        // not ORed.
        let h = u128::from(h0)
            .wrapping_add(u128::from(h1) << 44)
            .wrapping_add(u128::from(h2) << 88);
        let tag = h.wrapping_add(u128::from_le_bytes(self.s)).to_le_bytes();
        self.h = [h0, h1, h2];
        tag
    }

    /// Absorb whole blocks, each with `hibit` added at 2^128 (1 for a whole
    /// block, 0 for a final block that carries its own 1 byte).
    fn blocks(&mut self, data: &[u8], hibit: u64) {
        let [r0, r1, r2] = self.r;
        let s1 = 20 * r1;
        let s2 = 20 * r2;
        let [mut h0, mut h1, mut h2] = self.h;
        for block in data.as_chunks::<BLOCK_LEN>().0 {
            let m = u128::from_le_bytes(*block);
            h0 += m as u64 & MASK44;
            h1 += (m >> 44) as u64 & MASK44;
            h2 += (m >> 88) as u64 | hibit << 40;

            let wide = |a: u64, b: u64| u128::from(a) * u128::from(b);
            let d0 = wide(h0, r0) + wide(h1, s2) + wide(h2, s1);
            let mut d1 = wide(h0, r1) + wide(h1, r0) + wide(h2, s2);
            let mut d2 = wide(h0, r2) + wide(h1, r1) + wide(h2, r0);

            d1 += d0 >> 44;
            h0 = d0 as u64 & MASK44;
            d2 += d1 >> 44;
            h1 = d1 as u64 & MASK44;
            h2 = d2 as u64 & MASK42;
            h0 += 5 * (d2 >> 42) as u64;
            h1 += h0 >> 44;
            h0 &= MASK44;
        }
        self.h = [h0, h1, h2];
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        self.h.zeroize();
        self.pending.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{MASK42, MASK44, Poly1305};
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

    /// h mod 2^130 − 5, then mod 2^128, from limbs of 44, 44, and 42 bits that
    /// may each run past their width, worked out as `high`·2^128 + `low`.
    fn reduce_reference(h: [u64; 3]) -> u128 {
        // h2·2^88 reaches past 2^128 by h2's bits from 40 up.
        let mut high = u128::from(h[2] >> 40);
        let mut low = 0u128;
        for part in [
            u128::from(h[0]),
            u128::from(h[1]) << 44,
            u128::from(h[2]) << 88,
        ] {
            let (sum, carry) = low.overflowing_add(part);
            low = sum;
            high += u128::from(carry);
        }
        let (p_low, p_high) = (u128::MAX - 4, 3u128);
        while high > p_high || (high == p_high && low >= p_low) {
            let (difference, borrow) = low.overflowing_sub(p_low);
            low = difference;
            high -= p_high + u128::from(borrow);
        }
        low
    }

    /// The final reduction at the bounds `blocks` leaves the limbs in:
    /// h0 < 2^44, h1 < 2^44 + 2^7, h2 < 2^42. All ones in every limb, with
    /// h1 at its bound, is the largest h; around p are the inputs where the
    /// result switches to h − p; and h1 past 44 bits under an odd h2, with
    /// h < p, is where the limbs must be added rather than ORed.
    #[test]
    fn final_reduction_at_the_limb_bounds() {
        let p = [MASK44 - 4, MASK44, MASK42];
        let cases = [
            [MASK44, MASK44 + (1 << 7), MASK42],
            [MASK44, MASK44 + 1, MASK42],
            [MASK44, MASK44, MASK42],
            p,
            [p[0] - 1, p[1], p[2]],
            [p[0] + 1, p[1], p[2]],
            [0, MASK44 + (1 << 7), MASK42],
            [0, MASK44 + (1 << 7), 1],
            [MASK44, MASK44 + (1 << 7), MASK42 - 1],
        ];
        for h in cases {
            let mut mac = Poly1305::new(&[0; 32]);
            mac.h = h;
            assert_eq!(
                mac.finalize(),
                reduce_reference(h).to_le_bytes(),
                "h {h:x?}"
            );
        }
    }
}
