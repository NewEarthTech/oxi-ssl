//! Byte-string steps of the decryption paddings that must not depend on a
//! secret: moving a message whose position is secret to the front of its
//! buffer, and writing a secret number as bytes.

use oxi_ssl_bignum::Uint;
use subtle::{Choice, ConditionallySelectable};

/// Moves `buf[shift..]` to the front of `buf` and fills the rest with zeros,
/// for any `shift` up to `buf.len()`.
///
/// It is a barrel shifter: stage `j` moves every byte down by `2^j` places,
/// or leaves it, as bit `j` of `shift` says. Every stage reads and writes
/// every byte at addresses that depend on `buf.len()` only, so neither the
/// time nor the memory touched depends on `shift`.
pub(super) fn shift_left(buf: &mut [u8], shift: u32) {
    let len = buf.len();
    let mut distance = 1usize;
    let mut stage = 0u32;
    while distance <= len {
        let take = Choice::from(((shift >> stage) & 1) as u8);
        for i in 0..len {
            let moved = buf.get(i + distance).copied().unwrap_or(0);
            if let Some(byte) = buf.get_mut(i) {
                byte.conditional_assign(&moved, take);
            }
        }
        distance <<= 1;
        stage += 1;
    }
}

/// I2OSP (RFC 8017 §4.1) of `x` into `out`, for an `x` below
/// `256^out.len()`: the low `out.len()` bytes of `x`, big-endian.
///
/// Unlike [`Uint::write_be_bytes`] it has no outcome that depends on the
/// value: every caller's value fits, and the bytes are read from the limbs
/// at positions that depend on the lengths only.
pub(super) fn write_be(x: &Uint, out: &mut [u8]) {
    let limbs = x.as_limbs();
    for (index, slot) in out.iter_mut().rev().enumerate() {
        let limb = limbs.get(index / 8).copied().unwrap_or(0);
        *slot = (limb >> (8 * (index % 8))) as u8;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn shift_left_matches_a_plain_shift_at_every_distance() {
        for len in [0usize, 1, 2, 3, 7, 8, 9, 31, 64, 129, 256, 257] {
            let original: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37) | 1).collect();
            for shift in 0..=len {
                let mut buf = original.clone();
                shift_left(&mut buf, shift as u32);
                let mut expected = original[shift..].to_vec();
                expected.resize(len, 0);
                assert_eq!(buf, expected, "len {len}, shift {shift}");
            }
        }
    }

    #[test]
    fn write_be_pads_and_truncates_to_the_buffer() {
        let x = Uint::from_be_bytes(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
        let mut out = [0xffu8; 12];
        write_be(&x, &mut out);
        assert_eq!(out, [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mut low = [0u8; 9];
        write_be(&x, &mut low);
        assert_eq!(low, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }
}
