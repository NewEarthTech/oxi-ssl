//! Polynomials over Z_q with q = 3329 (FIPS 203 sections 2.4, 4.2 and 4.3):
//! arithmetic modulo q, compression, byte encoding, sampling, and the NTT.
//!
//! Every coefficient is reduced, in [0, q). The coefficients of s, e, y, e1,
//! e2, the message, and the values derived from them are secret, so no
//! operation on a coefficient branches, selects, indexes memory, or divides:
//! every reduction is the exact multiply and shift of [`reduce`], which needs
//! no correction step, and Compress multiplies and shifts. SampleNTT alone
//! branches, on SHAKE128 output that comes from the public seed ρ.
//!
//! A polynomial wipes its coefficients when it drops, and every operation
//! works in place, so a secret polynomial is never copied or moved.

use alloc::boxed::Box;
use core::ops::{AddAssign, SubAssign};

use oxi_ssl_hash::{Shake128, Xof, XofReader};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroizing;

/// The number of coefficients, n.
pub(super) const N: usize = 256;
/// The modulus q.
const Q: u16 = 3329;
const Q32: u32 = Q as u32;
/// The length of ByteEncode12 of one polynomial.
pub(super) const ENCODED12_LEN: usize = 384;

/// The largest value [`reduce`] is given: a coefficient of
/// [`Accumulator`], a sum of four products each below 2(q − 1)². Every
/// other caller passes less: a sum or difference below 2q, a product below
/// q², a 12-bit value, or a CBD coefficient below q + 3.
const REDUCE_MAX: u32 = 8 * (Q32 - 1) * (Q32 - 1);

/// ceil(2^39 / q) = (2^39 + 3253) / q.
const REDUCE_MUL: u64 = (1u64 << 39).div_ceil(Q as u64);

const _: () = assert!(REDUCE_MAX as u64 * (Q as u64 * REDUCE_MUL - (1 << 39)) < 1 << 39);

/// x mod q for x <= [`REDUCE_MAX`], exactly, with no branch or select.
///
/// The quotient (x · REDUCE_MUL) >> 39 is floor(x / q): x · REDUCE_MUL / 2^39
/// exceeds x / q by 3253 x / (q · 2^39), and while x < 2^39 / 3253, about
/// 1.69 · 10^8, that excess is below 1/q, the least distance from x / q up
/// to the next integer. REDUCE_MAX is about 8.86 · 10^7, the constant
/// assertion above checks it against that bound, and the product stays
/// below 2^54.
fn reduce(x: u32) -> u16 {
    let quotient = ((u64::from(x) * REDUCE_MUL) >> 39) as u32;
    (x - quotient * Q32) as u16
}

fn add(a: u16, b: u16) -> u16 {
    reduce(u32::from(a) + u32::from(b))
}

fn sub(a: u16, b: u16) -> u16 {
    reduce(u32::from(a) + Q32 - u32::from(b))
}

fn mul(a: u16, b: u16) -> u16 {
    reduce(u32::from(a) * u32::from(b))
}

/// BitRev7(i): the seven low bits of i in reverse order.
const fn bit_rev7(i: usize) -> usize {
    ((i as u8).reverse_bits() >> 1) as usize
}

/// 17^e mod q. ζ = 17 is a primitive 256th root of unity modulo q.
const fn zeta_pow(e: usize) -> u16 {
    let mut power = 1;
    let mut i = 0;
    while i < e {
        power = power * 17 % Q32;
        i += 1;
    }
    power as u16
}

/// ζ^BitRev7(i) mod q, the factors of Algorithms 9 and 10 (the first table of
/// Appendix A).
const ZETAS: [u16; 128] = {
    let mut table = [0; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = zeta_pow(bit_rev7(i));
        i += 1;
    }
    table
};

/// ζ^(2 BitRev7(i) + 1) mod q, the moduli X² − γ of Algorithm 11 (the second
/// table of Appendix A).
const GAMMAS: [u16; 128] = {
    let mut table = [0; 128];
    let mut i = 0;
    while i < 128 {
        table[i] = zeta_pow(2 * bit_rev7(i) + 1);
        i += 1;
    }
    table
};

/// 128⁻¹ mod q, the final factor of Algorithm 10.
const N_INVERSE: u16 = 3303;

/// Compress_d divides by q through a multiplication by COMPRESS_MUL =
/// ceil(2^35 / q) and a shift by 35. That equals floor(n / q) for every
/// n < 2^23: the error is below n / 2^35 < 2^-12, less than the 1/q gap
/// between n / q and the next integer. The bound is sufficient, not tight:
/// a shift of 34 also gives floor(n / q) on every input Compress makes.
const COMPRESS_SHIFT: u32 = 35;
const COMPRESS_MUL: u64 = (1u64 << COMPRESS_SHIFT).div_ceil(Q as u64);

/// Compress_d (equation 4.7): round(2^d x / q) mod 2^d, for 1 <= d < 12.
///
/// q is odd, so 2^d x / q is never half way between integers, and rounding it
/// is floor((2^d x + (q − 1) / 2) / q), whose numerator is below 2^23.
fn compress(x: u16, d: usize) -> u16 {
    let numerator = (u64::from(x) << d) + u64::from((Q - 1) / 2);
    let quotient = (numerator * COMPRESS_MUL) >> COMPRESS_SHIFT;
    (quotient as u16) & ((1 << d) - 1)
}

/// Decompress_d (equation 4.8): round(q y / 2^d), for y < 2^d.
///
/// For d = 1, y is a bit of the message, and the compiler turns arithmetic
/// on a known single bit into a select, so the bit picks 0 or (q + 1) / 2
/// through `subtle`.
fn decompress(y: u16, d: usize) -> u16 {
    if d == 1 {
        return u16::conditional_select(&0, &Q.div_ceil(2), Choice::from(y as u8));
    }
    ((u32::from(y) * Q32 + (1 << (d - 1))) >> d) as u16
}

/// A width ML-KEM compresses coefficients to: d_u and d_v of FIPS 203
/// Table 2, and 1 for the message.
#[derive(Clone, Copy, Debug)]
pub(super) enum Width {
    One = 1,
    Four = 4,
    Five = 5,
    Ten = 10,
    Eleven = 11,
}

/// Runs `$body` with the const `$d` set to the bits of `$width`, so packing
/// compiles to constant shifts for each width.
macro_rules! with_width {
    ($width:expr, $d:ident => $body:expr) => {
        match $width {
            Width::One => {
                const $d: usize = 1;
                $body
            }
            Width::Four => {
                const $d: usize = 4;
                $body
            }
            Width::Five => {
                const $d: usize = 5;
                $body
            }
            Width::Ten => {
                const $d: usize = 10;
                $body
            }
            Width::Eleven => {
                const $d: usize = 11;
                $body
            }
        }
    };
}

/// The bit packing of ByteEncode_D (Algorithm 5) of `map` applied to each
/// value: each result's D low bits, least significant first, so eight
/// values fill D bytes. The bytes go straight to `out`, with no buffer.
fn pack<const D: usize>(values: &[u16; N], out: &mut [u8], map: impl Fn(u16) -> u16) {
    for (group, bytes) in values
        .as_chunks::<8>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<D>().0)
    {
        let mut bits = 0u128;
        for (k, &value) in group.iter().enumerate() {
            bits |= u128::from(map(value)) << (D * k);
        }
        for (k, byte) in bytes.iter_mut().enumerate() {
            *byte = (bits >> (8 * k)) as u8;
        }
    }
}

/// The bit unpacking of ByteDecode_D (Algorithm 6), with `map` applied to
/// each D-bit value as it is written to `values`.
fn unpack<const D: usize>(bytes: &[u8], values: &mut [u16; N], map: impl Fn(u16) -> u16) {
    let mask = (1u128 << D) - 1;
    for (group, bytes) in values
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(bytes.as_chunks::<D>().0)
    {
        let mut bits = 0u128;
        for (k, &byte) in bytes.iter().enumerate() {
            bits |= u128::from(byte) << (8 * k);
        }
        for (k, value) in group.iter_mut().enumerate() {
            *value = map(((bits >> (D * k)) & mask) as u16);
        }
    }
}

/// An element of R_q, or the NTT representation of one in T_q: 256
/// coefficients, each in [0, q). The coefficients wipe themselves when the
/// polynomial drops, since most polynomials in ML-KEM are secret.
#[derive(Clone)]
pub(super) struct Poly(Zeroizing<[u16; N]>);

impl AddAssign<&Poly> for Poly {
    fn add_assign(&mut self, other: &Poly) {
        for (a, &b) in self.0.iter_mut().zip(other.0.iter()) {
            *a = add(*a, b);
        }
    }
}

impl SubAssign<&Poly> for Poly {
    fn sub_assign(&mut self, other: &Poly) {
        for (a, &b) in self.0.iter_mut().zip(other.0.iter()) {
            *a = sub(*a, b);
        }
    }
}

impl Poly {
    pub(super) fn zero() -> Self {
        Self(Zeroizing::new([0; N]))
    }

    /// `count` zero polynomials in one heap allocation, the home a secret
    /// vector is built in.
    pub(super) fn zeros(count: usize) -> Box<[Self]> {
        (0..count).map(|_| Self::zero()).collect()
    }

    /// ByteEncode12 (Algorithm 5).
    pub(super) fn encode12(&self, out: &mut [u8; ENCODED12_LEN]) {
        pack::<12>(&self.0, out, |x| x);
    }

    /// ByteDecode12 (Algorithm 6) into this polynomial, which reduces each
    /// 12-bit value modulo q.
    pub(super) fn decode12(&mut self, bytes: &[u8; ENCODED12_LEN]) {
        unpack::<12>(bytes, &mut self.0, |x| reduce(u32::from(x)));
    }

    /// ByteEncode_d(Compress_d(self)) into 32d bytes, d the bits of `width`.
    pub(super) fn compress_encode(&self, width: Width, out: &mut [u8]) {
        with_width!(width, D => pack::<D>(&self.0, out, |x| compress(x, D)));
    }

    /// Decompress_d(ByteDecode_d(bytes)) of 32d bytes into this polynomial, d
    /// the bits of `width`.
    pub(super) fn decode_decompress(&mut self, bytes: &[u8], width: Width) {
        with_width!(width, D => unpack::<D>(bytes, &mut self.0, |y| decompress(y, D)));
    }

    /// SampleNTT (Algorithm 7) of ρ ‖ j ‖ i into this polynomial, which is
    /// entry Â[i, j] of the K-PKE matrix (Algorithm 13, line 5).
    ///
    /// The loop runs until 256 coefficients are accepted, with no bound, as
    /// Appendix B recommends.
    pub(super) fn sample_ntt(&mut self, rho: &[u8; 32], j: u8, i: u8) {
        let mut xof = Shake128::default();
        xof.update(rho);
        xof.update(&[j, i]);
        let mut reader = xof.finalize_xof();
        let mut count = 0;
        // One SHAKE128 block, a whole number of the 3-byte reads of line 5.
        let mut block = [0u8; 168];
        while count < N {
            reader.read(&mut block);
            for &[c0, c1, c2] in block.as_chunks::<3>().0 {
                let d1 = u16::from(c0) | (u16::from(c1 & 0x0f) << 8);
                let d2 = u16::from(c1 >> 4) | (u16::from(c2) << 4);
                for d in [d1, d2] {
                    if d < Q && count < N {
                        self.0[count] = d;
                        count += 1;
                    }
                }
            }
        }
    }

    /// SamplePolyCBD_η (Algorithm 8) of 64η bytes into this polynomial, for
    /// η = 2 or 3.
    ///
    /// Coefficient i is x − y, where x is the sum of input bits 2iη to
    /// 2iη + η − 1 and y the sum of the next η bits. A mask and shift adds
    /// the bits of every η-bit field of a word at once, so the work does not
    /// depend on the secret bits.
    pub(super) fn sample_cbd(&mut self, eta: usize, bytes: &[u8]) {
        if eta == 3 {
            // Three bytes hold four coefficients of 3 + 3 bits.
            let words = bytes.as_chunks::<3>().0;
            for (&[b0, b1, b2], coefficients) in words.iter().zip(self.0.as_chunks_mut::<4>().0) {
                let bits = u32::from_le_bytes([b0, b1, b2, 0]);
                let ones = 0x0024_9249;
                let sums = (bits & ones) + ((bits >> 1) & ones) + ((bits >> 2) & ones);
                for (k, c) in coefficients.iter_mut().enumerate() {
                    let x = (sums >> (6 * k)) & 0x7;
                    let y = (sums >> (6 * k + 3)) & 0x7;
                    *c = reduce(x + Q32 - y);
                }
            }
        } else {
            // Four bytes hold eight coefficients of 2 + 2 bits.
            let words = bytes.as_chunks::<4>().0;
            for (&word, coefficients) in words.iter().zip(self.0.as_chunks_mut::<8>().0) {
                let bits = u32::from_le_bytes(word);
                let sums = (bits & 0x5555_5555) + ((bits >> 1) & 0x5555_5555);
                for (k, c) in coefficients.iter_mut().enumerate() {
                    let x = (sums >> (4 * k)) & 0x3;
                    let y = (sums >> (4 * k + 2)) & 0x3;
                    *c = reduce(x + Q32 - y);
                }
            }
        }
    }

    /// NTT (Algorithm 9), in place.
    pub(super) fn ntt(&mut self) {
        for len in [128, 64, 32, 16, 8, 4, 2] {
            let zetas = &ZETAS[N / 2 / len..N / len];
            for (block, &zeta) in self.0.chunks_exact_mut(2 * len).zip(zetas) {
                let (low, high) = block.split_at_mut(len);
                for (a, b) in low.iter_mut().zip(high) {
                    let t = mul(zeta, *b);
                    *b = sub(*a, t);
                    *a = add(*a, t);
                }
            }
        }
    }

    /// NTT⁻¹ (Algorithm 10), in place.
    pub(super) fn inverse_ntt(&mut self) {
        for len in [2, 4, 8, 16, 32, 64, 128] {
            let zetas = ZETAS[N / 2 / len..N / len].iter().rev();
            for (block, &zeta) in self.0.chunks_exact_mut(2 * len).zip(zetas) {
                let (low, high) = block.split_at_mut(len);
                for (a, b) in low.iter_mut().zip(high) {
                    let t = *a;
                    *a = add(t, *b);
                    *b = mul(zeta, sub(*b, t));
                }
            }
        }
        for c in self.0.iter_mut() {
            *c = mul(*c, N_INVERSE);
        }
    }
}

/// A sum of products in T_q, each coefficient left unreduced so that a dot
/// product of vectors reduces once per coefficient instead of once per term.
/// The sums wipe themselves when the accumulator drops.
pub(super) struct Accumulator(Zeroizing<[u32; N]>);

impl Accumulator {
    pub(super) fn new() -> Self {
        Self(Zeroizing::new([0; N]))
    }

    /// Adds a ×_Tq b: MultiplyNTTs (Algorithm 11), with BaseCaseMultiply
    /// (Algorithm 12) on each pair of coefficients.
    ///
    /// Each call adds less than 2q² to a coefficient, so the sum of up to
    /// four products that K-PKE forms stays within [`REDUCE_MAX`].
    pub(super) fn add_product(&mut self, a: &Poly, b: &Poly) {
        let sums = self.0.as_chunks_mut::<2>().0.iter_mut();
        let a_pairs = a.0.as_chunks::<2>().0;
        let b_pairs = b.0.as_chunks::<2>().0;
        for (((sum, &[a0, a1]), &[b0, b1]), gamma) in sums.zip(a_pairs).zip(b_pairs).zip(GAMMAS) {
            let a1_b1_gamma = u32::from(mul(a1, b1)) * u32::from(gamma);
            let [a0, a1, b0, b1] = [a0, a1, b0, b1].map(u32::from);
            sum[0] += a0 * b0 + a1_b1_gamma;
            sum[1] += a0 * b1 + a1 * b0;
        }
    }

    /// Writes the sum, reduced, to `out` and starts the next sum from zero.
    pub(super) fn drain_into(&mut self, out: &mut Poly) {
        for (c, sum) in out.0.iter_mut().zip(self.0.iter_mut()) {
            *c = reduce(*sum);
            *sum = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use oxi_ssl_hash::{Shake128, Xof, XofReader};

    use super::{
        Accumulator, GAMMAS, N, Poly, Q, Q32, REDUCE_MAX, Width, ZETAS, compress, decompress,
        reduce,
    };

    /// Deterministic test bytes: SHAKE128 of `label`.
    fn bytes(label: &[u8], len: usize) -> Vec<u8> {
        let mut xof = Shake128::default();
        xof.update(label);
        let mut out = vec![0u8; len];
        xof.finalize_xof().read(&mut out);
        out
    }

    /// A polynomial with reduced pseudo-random coefficients.
    fn poly(label: &[u8]) -> Poly {
        let mut p = Poly::zero();
        for (c, pair) in p.0.iter_mut().zip(bytes(label, 2 * N).as_chunks::<2>().0) {
            *c = u16::from_le_bytes(*pair) % Q;
        }
        p
    }

    #[test]
    fn reduce_matches_remainder_for_every_value_it_is_given() {
        let wrong = (0..=REDUCE_MAX)
            .filter(|&x| u32::from(reduce(x)) != x % Q32)
            .count();
        assert_eq!(wrong, 0);
    }

    #[test]
    fn compress_matches_the_rounding_definition_for_every_coefficient() {
        for d in [1, 4, 5, 10, 11] {
            for x in 0..Q {
                // round(2^d x / q) = floor((2^(d+1) x + q) / 2q), exactly.
                let rounded = ((u64::from(x) << (d + 1)) + u64::from(Q)) / (2 * u64::from(Q));
                let expected = (rounded % (1 << d)) as u16;
                assert_eq!(compress(x, d), expected, "d = {d}, x = {x}");
            }
        }
    }

    #[test]
    fn decompress_matches_the_rounding_definition_for_every_input() {
        for d in [1, 4, 5, 10, 11] {
            for y in 0..1u16 << d {
                // round(q y / 2^d) = floor((2 q y + 2^d) / 2^(d+1)), exactly.
                let expected = (2 * u32::from(Q) * u32::from(y) + (1 << d)) >> (d + 1);
                assert_eq!(u32::from(decompress(y, d)), expected, "d = {d}, y = {y}");
            }
        }
    }

    #[test]
    fn compress_undoes_decompress() {
        for d in [1, 4, 5, 10, 11] {
            for y in 0..1u16 << d {
                assert_eq!(compress(decompress(y, d), d), y, "d = {d}, y = {y}");
            }
        }
    }

    #[test]
    fn zeta_tables_match_appendix_a() {
        assert_eq!(ZETAS[..8], [1, 1729, 2580, 3289, 2642, 630, 1897, 848]);
        assert_eq!(
            ZETAS[120..],
            [1722, 1212, 1874, 1029, 2110, 2935, 885, 2154]
        );
        let negate = |z: u16| Q - z;
        assert_eq!(
            GAMMAS[..8],
            [
                17,
                negate(17),
                2761,
                negate(2761),
                583,
                negate(583),
                2649,
                negate(2649)
            ]
        );
        assert_eq!(
            GAMMAS[120..],
            [
                2110,
                negate(2110),
                2935,
                negate(2935),
                885,
                negate(885),
                2154,
                negate(2154)
            ]
        );
    }

    #[test]
    fn inverse_ntt_undoes_ntt() {
        let original = poly(b"round trip");
        let mut p = original.clone();
        p.ntt();
        p.inverse_ntt();
        assert_eq!(*p.0, *original.0);
    }

    #[test]
    fn multiplying_in_the_ntt_domain_matches_the_negacyclic_product() {
        let a = poly(b"factor a");
        let b = poly(b"factor b");
        // f g mod (X^256 + 1), straight from the definition of R_q.
        let mut expected = [0i64; N];
        for (i, &ai) in a.0.iter().enumerate() {
            for (j, &bj) in b.0.iter().enumerate() {
                let term = i64::from(ai) * i64::from(bj);
                if i + j < N {
                    expected[i + j] += term;
                } else {
                    expected[i + j - N] -= term;
                }
            }
        }
        let expected = expected.map(|c| c.rem_euclid(i64::from(Q)) as u16);

        let (mut a_hat, mut b_hat) = (a.clone(), b.clone());
        a_hat.ntt();
        b_hat.ntt();
        let mut sum = Accumulator::new();
        sum.add_product(&a_hat, &b_hat);
        let mut product = Poly::zero();
        sum.drain_into(&mut product);
        product.inverse_ntt();
        assert_eq!(*product.0, expected);
    }

    /// Algorithm 8 as written: bits, then sums of η bits.
    fn cbd_from_bits(eta: usize, input: &[u8]) -> [u16; N] {
        let bit = |k: usize| u16::from(input[k / 8] >> (k % 8) & 1);
        core::array::from_fn(|i| {
            let x: u16 = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
            let y: u16 = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
            (x + Q - y) % Q
        })
    }

    #[test]
    fn sample_cbd_matches_algorithm_8_bit_by_bit() {
        for eta in [2, 3] {
            let input = bytes(b"cbd", 64 * eta);
            let mut p = Poly::zero();
            p.sample_cbd(eta, &input);
            assert_eq!(*p.0, cbd_from_bits(eta, &input), "eta = {eta}");
        }
    }

    #[test]
    fn decode12_reduces_values_at_or_above_q() {
        let mut encoded = [0u8; 384];
        // The first two values are 4095 and 3329.
        encoded[..3].copy_from_slice(&[0xff, 0x1f, 0xd0]);
        let mut p = Poly::zero();
        p.decode12(&encoded);
        assert_eq!(p.0[..2], [4095 - Q, 0]);
    }

    #[test]
    fn decode12_undoes_encode12() {
        let original = poly(b"encode 12");
        let mut encoded = [0u8; 384];
        original.encode12(&mut encoded);
        let mut decoded = Poly::zero();
        decoded.decode12(&encoded);
        assert_eq!(*decoded.0, *original.0);
    }

    #[test]
    fn compressed_encodings_round_trip_through_decompression() {
        for width in [
            Width::One,
            Width::Four,
            Width::Five,
            Width::Ten,
            Width::Eleven,
        ] {
            let original = poly(b"compress");
            let mut encoded = vec![0u8; 32 * width as usize];
            original.compress_encode(width, &mut encoded);
            let mut again = vec![0u8; 32 * width as usize];
            let mut decoded = Poly::zero();
            decoded.decode_decompress(&encoded, width);
            decoded.compress_encode(width, &mut again);
            assert_eq!(again, encoded, "{width:?}");
        }
    }
}
