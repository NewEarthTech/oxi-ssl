//! Bit packing of polynomials and the hint encoding (FIPS 204 section 7.1,
//! Algorithms 16 to 21).
//!
//! IntegerToBits writes the least significant bit first and BitsToBytes
//! fills each byte from its least significant bit, so packing a polynomial
//! appends each coefficient's low `bits` bits to a little-endian bit stream.
//! Packing and unpacking loop over positions only, never over values, so
//! they run in the same time for secret polynomials.

use super::poly::{N, Poly};

/// A width ML-DSA packs coefficients in: s1 and s2 take 3 or 4 bits
/// (bitlen(2η)), w1 4 or 6, t1 10, t0 13 (d), and z and y 18 or 20
/// (1 + bitlen(γ1 − 1)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Width {
    Bits3 = 3,
    Bits4 = 4,
    Bits6 = 6,
    Bits10 = 10,
    Bits13 = 13,
    Bits18 = 18,
    Bits20 = 20,
}

impl Width {
    pub(super) const fn bits(self) -> u32 {
        self as u32
    }

    /// The length of a packed polynomial: 32·bits bytes.
    pub(super) const fn packed_len(self) -> usize {
        32 * self as usize
    }
}

/// Calls `$f::<BITS>($args)` with BITS the number of bits of `$width`, so
/// that each width runs code compiled for it.
macro_rules! for_width {
    ($width:expr, $f:ident($($arg:expr),*)) => {
        match $width {
            Width::Bits3 => $f::<3>($($arg),*),
            Width::Bits4 => $f::<4>($($arg),*),
            Width::Bits6 => $f::<6>($($arg),*),
            Width::Bits10 => $f::<10>($($arg),*),
            Width::Bits13 => $f::<13>($($arg),*),
            Width::Bits18 => $f::<18>($($arg),*),
            Width::Bits20 => $f::<20>($($arg),*),
        }
    };
}

/// SimpleBitPack (Algorithm 16) when `offset` is `None`, or BitPack
/// (Algorithm 17) with b = `offset`: writes `offset − w_i`, or `w_i`, in
/// `width` bits each into `out`, which is 32·bits bytes long.
///
/// It stays out of line. Where it shared a codegen unit with verification
/// and inlined into its loop over the rows of w, that loop took 1.25 more
/// instructions a coefficient.
#[inline(never)]
pub(super) fn pack(w: &Poly, offset: Option<i32>, width: Width, out: &mut [u8]) {
    for_width!(width, pack_bits(w, offset, out));
}

/// SimpleBitUnpack (Algorithm 18) when `offset` is `None`, or BitUnpack
/// (Algorithm 19) with b = `offset`: reads 256 values of `width` bits each
/// from `v`, which is 32·bits bytes long, into `w` as `value` or
/// `offset − value`.
pub(super) fn unpack(v: &[u8], offset: Option<i32>, width: Width, w: &mut Poly) {
    for_width!(width, unpack_bits(v, offset, w));
}

/// [`pack`] for `BITS` bits, a group of eight coefficients at a time: eight
/// values fill exactly `BITS` bytes, so each group starts on a byte and the
/// compiler unrolls it into fixed shifts.
fn pack_bits<const BITS: u32>(w: &Poly, offset: Option<i32>, out: &mut [u8]) {
    let groups = w.0.as_chunks::<8>().0.iter();
    for (group, bytes) in groups.zip(out.chunks_exact_mut(BITS as usize)) {
        let mut acc: u64 = 0;
        let mut filled = 0;
        let mut bytes = bytes.iter_mut();
        for &c in group {
            let value = offset.map_or(c, |b| b - c) as u32;
            acc |= u64::from(value) << filled;
            filled += BITS;
            while filled >= 8 {
                if let Some(byte) = bytes.next() {
                    *byte = acc as u8;
                }
                acc >>= 8;
                filled -= 8;
            }
        }
    }
}

/// [`unpack`] for `BITS` bits, a group of eight coefficients at a time, as
/// [`pack_bits`] writes them.
fn unpack_bits<const BITS: u32>(v: &[u8], offset: Option<i32>, w: &mut Poly) {
    let mask = (1u64 << BITS) - 1;
    let groups = w.0.as_chunks_mut::<8>().0.iter_mut();
    for (group, bytes) in groups.zip(v.chunks_exact(BITS as usize)) {
        let mut acc: u64 = 0;
        let mut filled = 0;
        let mut bytes = bytes.iter();
        for c in group {
            while filled < BITS {
                let byte = bytes.next().copied().unwrap_or(0);
                acc |= u64::from(byte) << filled;
                filled += 8;
            }
            let value = (acc & mask) as i32;
            *c = offset.map_or(value, |b| b - value);
            acc >>= BITS;
            filled -= BITS;
        }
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
    use super::{Width, hint_bit_pack, hint_bit_unpack, pack, unpack};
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
        pack(&w, Some(4), Width::Bits4, &mut bytes);
        let mut back = Poly::ZERO;
        unpack(&bytes, Some(4), Width::Bits4, &mut back);
        assert_eq!(back.0, w.0);
    }

    const WIDTHS: [Width; 7] = [
        Width::Bits3,
        Width::Bits4,
        Width::Bits6,
        Width::Bits10,
        Width::Bits13,
        Width::Bits18,
        Width::Bits20,
    ];

    /// IntegerToBits then BitsToBytes (Algorithms 9 and 11) as FIPS 204
    /// writes them, a bit at a time: bit j of value i is bit i·bits + j of
    /// the stream.
    fn reference_pack(values: &[u32; N], bits: u32) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec![0u8; 32 * bits as usize];
        for (i, &value) in values.iter().enumerate() {
            for j in 0..bits {
                let position = i * bits as usize + j as usize;
                out[position / 8] |= (((value >> j) & 1) as u8) << (position % 8);
            }
        }
        out
    }

    #[test]
    fn every_width_packs_the_fips_204_bit_stream_and_unpacks_it_back() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        for width in WIDTHS {
            let bits = width.bits();
            for round in 0..64 {
                // Pseudorandom values over the whole width, with its extremes.
                let values: [u32; N] = core::array::from_fn(|i| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    match (round + i) % 32 {
                        0 => 0,
                        1 => (1 << bits) - 1,
                        _ => (state as u32) & ((1 << bits) - 1),
                    }
                });
                let expected = reference_pack(&values, bits);
                let plain = Poly(values.map(|v| v as i32));
                let mut packed = alloc::vec![0u8; width.packed_len()];
                pack(&plain, None, width, &mut packed);
                assert_eq!(packed, expected, "{width:?}, SimpleBitPack");
                let mut back = Poly::ZERO;
                unpack(&packed, None, width, &mut back);
                assert_eq!(back.0, plain.0, "{width:?}, SimpleBitUnpack");
                // BitPack with b = 2^(bits − 1) stores b − w for w in
                // [b − 2^bits + 1, b].
                let b = 1 << (bits - 1);
                let centered = Poly(values.map(|v| b - v as i32));
                pack(&centered, Some(b), width, &mut packed);
                assert_eq!(packed, expected, "{width:?}, BitPack");
                unpack(&packed, Some(b), width, &mut back);
                assert_eq!(back.0, centered.0, "{width:?}, BitUnpack");
            }
        }
    }

    #[test]
    fn simple_bit_pack_puts_the_first_coefficient_in_the_low_bits() {
        let mut w = Poly::ZERO;
        w.0[0] = 0x3ff;
        w.0[1] = 0x001;
        let mut bytes = [0u8; 32 * 10];
        pack(&w, None, Width::Bits10, &mut bytes);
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
