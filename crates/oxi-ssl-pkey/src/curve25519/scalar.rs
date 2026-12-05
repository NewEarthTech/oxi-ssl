//! Integers modulo L = 2^252 + 27742317777372353535851937790883648493, the
//! order of the edwards25519 base point.
//!
//! Multiplication is Montgomery multiplication with R = 2^256, so no secret
//! value is ever divided.

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

const N: usize = 4;

const L: [u64; N] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// -L^-1 mod 2^64.
const N0: u64 = 0xd2b5_1da3_1254_7e1b;

/// R mod L.
const R1: [u64; N] = [
    0xd6ec_3174_8d98_951d,
    0xc6ef_5bf4_737d_cf70,
    0xffff_ffff_ffff_fffe,
    0x0fff_ffff_ffff_ffff,
];

/// R^2 mod L.
const R2: [u64; N] = [
    0xa406_11e3_449c_0f01,
    0xd00e_1ba7_6885_9347,
    0xceec_73d2_17f5_be65,
    0x0399_411b_7c30_9a3d,
];

/// An integer in [0, L), as little-endian 64-bit limbs. Scalars hold the
/// signing key and the nonce, so a scalar is neither `Copy` nor `Clone`, is
/// built in place by the `assign` methods, and zeroizes on drop.
pub(crate) struct Scalar([u64; N]);

impl Scalar {
    pub(crate) const ZERO: Self = Self([0; N]);

    /// Sets self to the 256-bit little-endian integer `bytes` reduced modulo
    /// L.
    pub(crate) fn assign_bytes_mod_order(&mut self, bytes: &[u8; 32]) {
        let mut x = load(bytes);
        mont_mul(&mut self.0, &x, &R1);
        x.zeroize();
    }

    /// Sets self to the 512-bit little-endian integer `bytes` reduced modulo
    /// L.
    pub(crate) fn assign_bytes_mod_order_wide(&mut self, bytes: &[u8; 64]) {
        let (low, high) = bytes.split_at(32);
        // low + high R = mont(low, R) + mont(high, R^2).
        let mut x = load(high);
        let mut high_part = [0u64; N];
        mont_mul(&mut high_part, &x, &R2);
        x = load(low);
        mont_mul(&mut self.0, &x, &R1);
        add_mod(&mut self.0, &high_part);
        x.zeroize();
        high_part.zeroize();
    }

    /// The integer `bytes` encodes when it is below L. Runs in variable time,
    /// for public input only.
    pub(crate) fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let x = load(bytes);
        let (_, borrow) = sub(&x, &L);
        (borrow == 1).then_some(Self(x))
    }

    /// self * b + c mod L. The product self * b is zeroized before this
    /// returns; only the sum leaves.
    pub(crate) fn mul_add(&self, b: &Self, c: &Self) -> Self {
        // mont(mont(a, b), R^2) = a b R^-1 R^2 R^-1 = a b.
        let mut t = Self::ZERO;
        mont_mul(&mut t.0, &self.0, &b.0);
        let mut sum = Self::ZERO;
        mont_mul(&mut sum.0, &t.0, &R2);
        add_mod(&mut sum.0, &c.0);
        sum
    }

    /// The 32-byte little-endian encoding of a public scalar.
    pub(crate) fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(&self.0) {
            *chunk = limb.to_le_bytes();
        }
        out
    }

    /// Writes to `digits` the signed radix-16 digits d_i in [-8, 8), the last
    /// in [0, 8], with sum d_i 16^i equal to self. The digits come straight
    /// from the limbs, so no byte copy of the scalar is made.
    pub(crate) fn write_radix16(&self, digits: &mut [i8; 64]) {
        for (nibbles, limb) in digits.as_chunks_mut::<16>().0.iter_mut().zip(&self.0) {
            for (digit, shift) in nibbles.iter_mut().zip((0..64).step_by(4)) {
                *digit = ((limb >> shift) & 15) as i8;
            }
        }
        let mut carry = 0i8;
        for digit in &mut digits[..63] {
            *digit += carry;
            carry = (*digit + 8) >> 4;
            *digit -= carry << 4;
        }
        digits[63] += carry;
    }

    /// The width-`width` signed digits of a public scalar, least significant
    /// first, with sum d_i 2^i equal to self: each nonzero digit is odd and
    /// below 2^(width - 1) in size, and is followed by at least `width - 1`
    /// zeros (the width-w NAF of Hankerson, Menezes, and Vanstone, "Guide to
    /// Elliptic Curve Cryptography", 2004, algorithm 3.35). Runs in variable
    /// time, for public scalars only; `width` is 2 to 8.
    pub(crate) fn vartime_signed_digits(&self, width: u32) -> [i8; 256] {
        let window = 1u64 << width;
        // A negative digit adds at most 2^(width - 1) to k, which stays
        // below L + 2^7 < 2^256, so four limbs hold it.
        let mut k = self.0;
        let mut digits = [0i8; 256];
        for digit in &mut digits {
            if k[0] & 1 == 1 {
                let low = k[0] & (window - 1);
                if low < window / 2 {
                    *digit = low as i8;
                    k[0] -= low;
                } else {
                    *digit = (low as i64 - window as i64) as i8;
                    let mut carry = window - low;
                    for limb in &mut k {
                        let (sum, overflow) = limb.overflowing_add(carry);
                        *limb = sum;
                        carry = u64::from(overflow);
                    }
                }
            }
            for i in 0..N - 1 {
                k[i] = (k[i] >> 1) | (k[i + 1] << 63);
            }
            k[N - 1] >>= 1;
        }
        digits
    }
}

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Scalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn load(bytes: &[u8]) -> [u64; N] {
    let mut limbs = [0u64; N];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_le_bytes(*chunk);
    }
    limbs
}

/// a - b and the borrow out, 0 or 1.
fn sub(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut borrow = 0u64;
    for ((o, &x), &y) in out.iter_mut().zip(a).zip(b) {
        let (d, b1) = x.overflowing_sub(y);
        let (d, b2) = d.overflowing_sub(borrow);
        *o = d;
        borrow = u64::from(b1 | b2);
    }
    (out, borrow)
}

/// x - L when x >= L, else x, in place, for x < 2L. The difference it
/// computes is zeroized.
fn reduce_once(x: &mut [u64; N]) {
    let (mut d, borrow) = sub(x, &L);
    let below = Choice::from(borrow as u8);
    for (limb, d) in x.iter_mut().zip(&d) {
        limb.conditional_assign(d, !below);
    }
    d.zeroize();
}

/// a + b mod L in place, for a, b < L. 2L < 2^256, so the sum cannot carry
/// out.
fn add_mod(a: &mut [u64; N], b: &[u64; N]) {
    let mut carry = 0u64;
    for (x, &y) in a.iter_mut().zip(b) {
        let (t, c1) = x.overflowing_add(y);
        let (t, c2) = t.overflowing_add(carry);
        *x = t;
        carry = u64::from(c1 | c2);
    }
    reduce_once(a);
}

/// Writes a b R^-1 mod L to `out`, for a < 2^256 and b < L, which keeps the
/// result below 2L before the final subtraction. The accumulator is zeroized
/// before this returns.
fn mont_mul(out: &mut [u64; N], a: &[u64; N], b: &[u64; N]) {
    let mut t = [0u64; N + 2];
    for &ai in a {
        let mut carry = 0u128;
        for (tj, &bj) in t.iter_mut().zip(b) {
            let s = u128::from(*tj) + u128::from(ai) * u128::from(bj) + carry;
            *tj = s as u64;
            carry = s >> 64;
        }
        let s = u128::from(t[N]) + carry;
        t[N] = s as u64;
        t[N + 1] = (s >> 64) as u64;

        let m = t[0].wrapping_mul(N0);
        let s = u128::from(t[0]) + u128::from(m) * u128::from(L[0]);
        let mut carry = s >> 64;
        for j in 1..N {
            let s = u128::from(t[j]) + u128::from(m) * u128::from(L[j]) + carry;
            t[j - 1] = s as u64;
            carry = s >> 64;
        }
        let s = u128::from(t[N]) + carry;
        t[N - 1] = s as u64;
        t[N] = t[N + 1] + (s >> 64) as u64;
        t[N + 1] = 0;
    }
    out.copy_from_slice(&t[..N]);
    t.zeroize();
    reduce_once(out);
}

#[cfg(test)]
mod tests {
    use super::{L, R1, R2, Scalar, load};

    fn l_bytes() -> [u8; 32] {
        Scalar(L).to_bytes()
    }

    fn reduced(bytes: &[u8; 32]) -> Scalar {
        let mut s = Scalar::ZERO;
        s.assign_bytes_mod_order(bytes);
        s
    }

    fn reduced_wide(bytes: &[u8; 64]) -> Scalar {
        let mut s = Scalar::ZERO;
        s.assign_bytes_mod_order_wide(bytes);
        s
    }

    #[test]
    fn l_reduces_to_zero() {
        assert_eq!(reduced(&l_bytes()).to_bytes(), [0; 32]);
    }

    #[test]
    fn l_is_not_canonical() {
        assert!(Scalar::from_canonical_bytes(&l_bytes()).is_none());
    }

    #[test]
    fn l_minus_one_is_canonical() {
        let mut bytes = l_bytes();
        bytes[0] -= 1;
        assert!(Scalar::from_canonical_bytes(&bytes).is_some());
    }

    #[test]
    fn two_to_256_reduces_to_r_mod_l() {
        let mut wide = [0u8; 64];
        wide[32] = 1;
        assert_eq!(reduced_wide(&wide).to_bytes(), Scalar(R1).to_bytes());
    }

    #[test]
    fn all_ones_wide_plus_one_is_r_squared() {
        // 2^512 - 1 + 1 = R^2.
        let wide = reduced_wide(&[0xff; 64]);
        let mut one = [0u8; 32];
        one[0] = 1;
        let one = reduced(&one);
        assert_eq!(wide.mul_add(&one, &one).to_bytes(), Scalar(R2).to_bytes());
    }

    #[test]
    fn mul_add_wraps_l_minus_one_squared_to_one() {
        let mut bytes = l_bytes();
        bytes[0] -= 1;
        let minus_one = Scalar(load(&bytes));
        let zero = Scalar([0; 4]);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(minus_one.mul_add(&minus_one, &zero).to_bytes(), one);
    }

    /// The digits of L - 1, 2^252, and a pattern of every width sum to the
    /// scalar, and each nonzero digit is odd, in range, and followed by
    /// width - 1 zeros.
    #[test]
    fn signed_digits_sum_to_the_scalar_and_are_sparse() {
        let mut minus_one = l_bytes();
        minus_one[0] -= 1;
        let mut two_252 = [0u8; 32];
        two_252[31] = 0x10;
        let mut pattern = [0u8; 32];
        for (i, byte) in pattern.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(0x9d) ^ 0x5a;
        }
        pattern[31] &= 0x0f;
        for bytes in [minus_one, two_252, pattern, [0; 32]] {
            for width in 2..=8 {
                let digits = Scalar(load(&bytes)).vartime_signed_digits(width);
                let mut sum = [0i32; 32];
                for (i, &d) in digits.iter().enumerate() {
                    sum[i / 8] += i32::from(d) << (i % 8);
                }
                let mut out = [0u8; 32];
                let mut carry = 0i32;
                for (o, s) in out.iter_mut().zip(sum) {
                    let v = s + carry;
                    *o = (v & 0xff) as u8;
                    carry = v >> 8;
                }
                assert_eq!(carry, 0, "width {width}");
                assert_eq!(out, bytes, "width {width}");
                let half = 1i16 << (width - 1);
                for (i, &d) in digits.iter().enumerate() {
                    if d != 0 {
                        assert!(d % 2 != 0 && (-half..half).contains(&i16::from(d)));
                        let next = &digits[i + 1..(i + width as usize).min(256)];
                        assert!(next.iter().all(|&z| z == 0), "width {width}, digit {i}");
                    }
                }
            }
        }
    }

    #[test]
    fn radix16_digits_sum_to_the_scalar() {
        let mut bytes = l_bytes();
        bytes[0] -= 1;
        let mut digits = [0i8; 64];
        Scalar(load(&bytes)).write_radix16(&mut digits);
        assert!(digits[..63].iter().all(|d| (-8..8).contains(d)));
        let mut sum = [0i64; 33];
        for (i, &d) in digits.iter().enumerate() {
            sum[i / 2] += i64::from(d) << (4 * (i % 2));
        }
        let mut out = [0u8; 32];
        let mut carry = 0i64;
        for (o, s) in out.iter_mut().zip(sum) {
            let v = s + carry;
            *o = (v & 0xff) as u8;
            carry = v >> 8;
        }
        assert_eq!(out, bytes);
    }
}
