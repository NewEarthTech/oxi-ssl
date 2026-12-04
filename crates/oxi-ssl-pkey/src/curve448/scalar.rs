//! Integers modulo L = 2^446 -
//! 13818066809895115352007386748515426880336692474882178609894547503885, the
//! order of the edwards448 base point.
//!
//! Multiplication is Montgomery multiplication with R = 2^448, so no secret
//! value is ever divided.

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

const N: usize = 7;

const L: [u64; N] = [
    0x2378_c292_ab58_44f3,
    0x216c_c272_8dc5_8f55,
    0xc44e_db49_aed6_3690,
    0xffff_ffff_7cca_23e9,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x3fff_ffff_ffff_ffff,
];

/// -L^-1 mod 2^64.
const N0: u64 = 0x03bd_440f_ae91_8bc5;

/// R mod L.
const R1: [u64; N] = [
    0x721c_f5b5_529e_ec34,
    0x7a4c_f635_c8e9_c2ab,
    0xeec4_92d9_44a7_25bf,
    0x0000_0002_0cd7_7058,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

/// R^2 mod L.
const R2: [u64; N] = [
    0xe353_9257_049b_9b60,
    0x7af3_2c4b_c1b1_95d9,
    0x0d66_de23_88ea_1859,
    0xae17_cf72_5ee4_d838,
    0x1a9c_c14b_a3c4_7c44,
    0x2052_bcb7_e4d0_70af,
    0x3402_a939_f823_b729,
];

/// R^3 mod L.
const R3: [u64; N] = [
    0x62db_79e2_5f9b_74ed,
    0x32d5_3358_4f61_d636,
    0x3e0d_0c8b_5fa7_4964,
    0x1787_69ed_878d_fcda,
    0xe4c7_1af8_6754_b842,
    0xed66_e7f4_2bab_736d,
    0x0d30_a4f6_9d3a_f5f1,
];

/// An integer in [0, L), as little-endian 64-bit limbs. Scalars hold the
/// signing key and the nonce, so a scalar is neither `Copy` nor `Clone`, is
/// built in place by the `assign` methods, and zeroizes on drop.
pub(crate) struct Scalar([u64; N]);

impl Scalar {
    pub(crate) const ZERO: Self = Self([0; N]);

    /// Sets self to the 448-bit little-endian integer `bytes` reduced modulo
    /// L.
    pub(crate) fn assign_bytes_mod_order(&mut self, bytes: &[u8; 56]) {
        let mut x = load(bytes);
        mont_mul(&mut self.0, &x, &R1);
        x.zeroize();
    }

    /// Sets self to the 912-bit little-endian integer `bytes` reduced modulo
    /// L.
    pub(crate) fn assign_bytes_mod_order_wide(&mut self, bytes: &[u8; 114]) {
        let (low, rest) = bytes.split_at(56);
        let (middle, high) = rest.split_at(56);
        // low + middle R + high R^2 = mont(low, R) + mont(middle, R^2)
        // + mont(high, R^3).
        let mut x = load(high);
        mont_mul(&mut self.0, &x, &R3);
        let mut part = [0u64; N];
        x = load(middle);
        mont_mul(&mut part, &x, &R2);
        add_mod(&mut self.0, &part);
        x = load(low);
        mont_mul(&mut part, &x, &R1);
        add_mod(&mut self.0, &part);
        x.zeroize();
        part.zeroize();
    }

    /// The integer `bytes` encodes when it is below L. Runs in variable time,
    /// for public input only.
    pub(crate) fn from_canonical_bytes(bytes: &[u8; 57]) -> Option<Self> {
        let (value, top) = bytes.split_at(56);
        let x = load(value);
        let (_, borrow) = sub(&x, &L);
        (top == [0] && borrow == 1).then_some(Self(x))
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

    /// The 56-byte little-endian encoding of a public scalar.
    pub(crate) fn to_bytes(&self) -> [u8; 56] {
        let mut out = [0u8; 56];
        for (chunk, limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(&self.0) {
            *chunk = limb.to_le_bytes();
        }
        out
    }

    /// Writes to `digits` the signed radix-16 digits d_i in [-8, 8), the last
    /// in [0, 8], with sum d_i 16^i equal to self. The digits come straight
    /// from the limbs, so no byte copy of the scalar is made.
    pub(crate) fn write_radix16(&self, digits: &mut [i8; 112]) {
        for (nibbles, limb) in digits.as_chunks_mut::<16>().0.iter_mut().zip(&self.0) {
            for (digit, shift) in nibbles.iter_mut().zip((0..64).step_by(4)) {
                *digit = ((limb >> shift) & 15) as i8;
            }
        }
        let mut carry = 0i8;
        for digit in &mut digits[..111] {
            *digit += carry;
            carry = (*digit + 8) >> 4;
            *digit -= carry << 4;
        }
        digits[111] += carry;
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

/// Little-endian limbs of up to 56 bytes.
fn load(bytes: &[u8]) -> [u64; N] {
    let mut limbs = [0u64; N];
    for (i, &byte) in bytes.iter().enumerate() {
        limbs[i / 8] |= u64::from(byte) << (8 * (i % 8));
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

/// a + b mod L in place, for a, b < L. 2L < 2^448, so the sum cannot carry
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

/// Writes a b R^-1 mod L to `out`, for a < 2^448 and b < L, which keeps the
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
    use super::{L, R1, R3, Scalar, load};

    fn l_bytes() -> [u8; 56] {
        Scalar(L).to_bytes()
    }

    fn reduced(bytes: &[u8; 56]) -> Scalar {
        let mut s = Scalar::ZERO;
        s.assign_bytes_mod_order(bytes);
        s
    }

    fn reduced_wide(bytes: &[u8; 114]) -> Scalar {
        let mut s = Scalar::ZERO;
        s.assign_bytes_mod_order_wide(bytes);
        s
    }

    fn canonical(bytes: [u8; 56]) -> [u8; 57] {
        let mut out = [0u8; 57];
        out[..56].copy_from_slice(&bytes);
        out
    }

    #[test]
    fn l_reduces_to_zero() {
        assert_eq!(reduced(&l_bytes()).to_bytes(), [0; 56]);
    }

    #[test]
    fn l_is_not_canonical() {
        assert!(Scalar::from_canonical_bytes(&canonical(l_bytes())).is_none());
    }

    #[test]
    fn l_minus_one_is_canonical() {
        let mut bytes = l_bytes();
        bytes[0] -= 1;
        assert!(Scalar::from_canonical_bytes(&canonical(bytes)).is_some());
    }

    #[test]
    fn nonzero_top_byte_is_not_canonical() {
        let mut bytes = [0u8; 57];
        bytes[56] = 1;
        assert!(Scalar::from_canonical_bytes(&bytes).is_none());
    }

    #[test]
    fn two_to_448_reduces_to_r_mod_l() {
        let mut wide = [0u8; 114];
        wide[56] = 1;
        assert_eq!(reduced_wide(&wide).to_bytes(), Scalar(R1).to_bytes());
    }

    #[test]
    fn two_to_896_reduces_to_r_squared_mod_l() {
        let mut wide = [0u8; 114];
        wide[112] = 1;
        assert_eq!(reduced_wide(&wide).to_bytes(), Scalar(super::R2).to_bytes());
    }

    #[test]
    fn all_ones_wide_plus_one_is_two_to_912() {
        // 2^912 = R^2 2^16; 2^16 R^3 = R^2 2^16 R, so mont(2^16, R^3) is it.
        let wide = reduced_wide(&[0xff; 114]);
        let mut one = [0u8; 56];
        one[0] = 1;
        let one = reduced(&one);
        let mut expected = Scalar::ZERO;
        super::mont_mul(&mut expected.0, &load(&[0, 0, 1]), &R3);
        assert_eq!(wide.mul_add(&one, &one).to_bytes(), expected.to_bytes());
    }

    #[test]
    fn mul_add_wraps_l_minus_one_squared_to_one() {
        let mut bytes = l_bytes();
        bytes[0] -= 1;
        let minus_one = Scalar(load(&bytes));
        let zero = Scalar([0; 7]);
        let mut one = [0u8; 56];
        one[0] = 1;
        assert_eq!(minus_one.mul_add(&minus_one, &zero).to_bytes(), one);
    }

    #[test]
    fn radix16_digits_sum_to_the_scalar() {
        let mut bytes = l_bytes();
        bytes[0] -= 1;
        let mut digits = [0i8; 112];
        Scalar(load(&bytes)).write_radix16(&mut digits);
        assert!(digits[..111].iter().all(|d| (-8..8).contains(d)));
        let mut sum = [0i64; 57];
        for (i, &d) in digits.iter().enumerate() {
            sum[i / 2] += i64::from(d) << (4 * (i % 2));
        }
        let mut out = [0u8; 56];
        let mut carry = 0i64;
        for (o, s) in out.iter_mut().zip(sum) {
            let v = s + carry;
            *o = (v & 0xff) as u8;
            carry = v >> 8;
        }
        assert_eq!(out, bytes);
    }
}
