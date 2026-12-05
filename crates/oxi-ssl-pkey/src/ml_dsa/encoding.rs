//! Bit packing of polynomials and the hint encoding (FIPS 204 section 7.1,
//! Algorithms 16 to 21).
//!
//! IntegerToBits writes the least significant bit first and BitsToBytes
//! fills each byte from its least significant bit, so packing a polynomial
//! appends each coefficient's low `bits` bits to a little-endian bit stream.
//! Packing and unpacking loop over positions only, never over values, so
//! they run in the same time for secret polynomials.

use super::poly::{N, Poly};

/// SimpleBitPack (Algorithm 16) when `offset` is `None`, or BitPack
/// (Algorithm 17) with b = `offset`: writes `offset − w_i`, or `w_i`, in
/// `bits` bits each into `out`, which is 32·`bits` bytes long.
pub(super) fn pack(w: &Poly, offset: Option<i32>, bits: u32, out: &mut [u8]) {
    let mut acc: u64 = 0;
    let mut filled = 0;
    let mut bytes = out.iter_mut();
    for &c in &w.0 {
        let value = offset.map_or(c, |b| b - c) as u32;
        acc |= u64::from(value) << filled;
        filled += bits;
        while filled >= 8 {
            if let Some(byte) = bytes.next() {
                *byte = acc as u8;
            }
            acc >>= 8;
            filled -= 8;
        }
    }
}

/// SimpleBitUnpack (Algorithm 18) when `offset` is `None`, or BitUnpack
/// (Algorithm 19) with b = `offset`: reads 256 values of `bits` bits each
/// from `v`, which is 32·`bits` bytes long, into `w` as `value` or
/// `offset − value`.
pub(super) fn unpack(v: &[u8], offset: Option<i32>, bits: u32, w: &mut Poly) {
    let mask = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut filled = 0;
    let mut bytes = v.iter();
    for c in &mut w.0 {
        while filled < bits {
            let byte = bytes.next().copied().unwrap_or(0);
            acc |= u64::from(byte) << filled;
            filled += 8;
        }
        let value = (acc & mask) as i32;
        *c = offset.map_or(value, |b| b - value);
        acc >>= bits;
        filled -= bits;
    }
}

/// HintBitPack (Algorithm 20): the positions of the ones of each hint
/// polynomial, then the running count after each polynomial, into `out` of
/// ω + k bytes. `h` must hold at most ω ones.
pub(super) fn hint_bit_pack(h: &[Poly], omega: usize, out: &mut [u8]) {
    out.fill(0);
    let (positions, counts) = out.split_at_mut(omega);
    let mut index = 0;
    for (poly, count) in h.iter().zip(counts) {
        for (j, _) in poly.0.iter().enumerate().filter(|&(_, &bit)| bit != 0) {
            if let Some(slot) = positions.get_mut(index) {
                *slot = j as u8;
            }
            index += 1;
        }
        *count = index as u8;
    }
}

/// HintBitUnpack (Algorithm 21): reads `y` of ω + k bytes into `h`, or
/// returns `false` (⊥) when `y` is not the encoding HintBitPack would write:
/// a count that falls or passes ω, positions that do not rise within a
/// polynomial, or a nonzero byte after the last position.
pub(super) fn hint_bit_unpack(y: &[u8], omega: usize, h: &mut [Poly]) -> bool {
    let (positions, counts) = y.split_at(omega.min(y.len()));
    let mut index = 0;
    for (poly, &count) in h.iter_mut().zip(counts) {
        poly.0 = [0; N];
        let count = usize::from(count);
        // `positions` holds ω bytes, so `get` refuses a count below the
        // last one (a reversed range) and a count past ω.
        let Some(run) = positions.get(index..count) else {
            return false;
        };
        if run.windows(2).any(|pair| pair[0] >= pair[1]) {
            return false;
        }
        for &j in run {
            poly.0[usize::from(j)] = 1;
        }
        index = count;
    }
    positions
        .get(index..)
        .is_some_and(|rest| rest.iter().all(|&b| b == 0))
}

#[cfg(test)]
mod tests {
    use super::{hint_bit_pack, hint_bit_unpack, pack, unpack};
    use crate::ml_dsa::poly::{N, Poly};

    fn hints(ones: &[(usize, usize)]) -> [Poly; 2] {
        let mut h = [Poly::ZERO, Poly::ZERO];
        for &(i, j) in ones {
            h[i].0[j] = 1;
        }
        h
    }

    #[test]
    fn bit_pack_then_unpack_returns_every_coefficient_in_range() {
        let mut w = Poly::ZERO;
        for (i, c) in w.0.iter_mut().enumerate() {
            *c = (i as i32 * 37) % 9 - 4;
        }
        let mut bytes = [0u8; 32 * 4];
        pack(&w, Some(4), 4, &mut bytes);
        let mut back = Poly::ZERO;
        unpack(&bytes, Some(4), 4, &mut back);
        assert_eq!(back.0, w.0);
    }

    #[test]
    fn simple_bit_pack_puts_the_first_coefficient_in_the_low_bits() {
        let mut w = Poly::ZERO;
        w.0[0] = 0x3ff;
        w.0[1] = 0x001;
        let mut bytes = [0u8; 32 * 10];
        pack(&w, None, 10, &mut bytes);
        assert_eq!(bytes[..3], [0xff, 0x07, 0x00]);
    }

    #[test]
    fn hint_bit_unpack_reverses_hint_bit_pack() {
        let h = hints(&[(0, 3), (0, 200), (1, 0), (1, 255)]);
        let mut y = [0u8; 5 + 2];
        hint_bit_pack(&h, 5, &mut y);
        let mut back = [Poly::ZERO, Poly::ZERO];
        assert!(hint_bit_unpack(&y, 5, &mut back));
        assert_eq!([back[0].0, back[1].0], [h[0].0, h[1].0]);
    }

    #[test]
    fn hint_bit_unpack_rejects_positions_that_do_not_rise() {
        let y = [7, 3, 0, 0, 0, 2, 2];
        assert!(!hint_bit_unpack(&y, 5, &mut [Poly::ZERO, Poly::ZERO]));
    }

    #[test]
    fn hint_bit_unpack_accepts_equal_positions_in_different_polynomials() {
        let y = [7, 7, 0, 0, 0, 1, 2];
        assert!(hint_bit_unpack(&y, 5, &mut [Poly::ZERO, Poly::ZERO]));
    }

    #[test]
    fn hint_bit_unpack_rejects_a_falling_count() {
        let y = [1, 2, 0, 0, 0, 2, 1];
        assert!(!hint_bit_unpack(&y, 5, &mut [Poly::ZERO, Poly::ZERO]));
    }

    #[test]
    fn hint_bit_unpack_rejects_a_count_past_omega() {
        let y = [1, 2, 3, 4, 5, 5, 6];
        assert!(!hint_bit_unpack(&y, 5, &mut [Poly::ZERO, Poly::ZERO]));
    }

    #[test]
    fn hint_bit_unpack_rejects_nonzero_padding() {
        let y = [1, 2, 0, 9, 0, 1, 2];
        assert!(!hint_bit_unpack(&y, 5, &mut [Poly::ZERO, Poly::ZERO]));
    }

    #[test]
    fn hint_bit_pack_writes_counts_after_the_positions() {
        let h = hints(&[(1, N - 1)]);
        let mut y = [0xaau8; 3 + 2];
        hint_bit_pack(&h, 3, &mut y);
        assert_eq!(y, [255, 0, 0, 0, 1]);
    }
}
