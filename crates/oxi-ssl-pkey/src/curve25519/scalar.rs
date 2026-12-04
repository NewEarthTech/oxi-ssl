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

/// An integer in [0, L), as little-endian 64-bit limbs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Scalar([u64; N]);

impl Scalar {
    /// The 256-bit little-endian integer `bytes`, reduced modulo L.
    pub(crate) fn from_bytes_mod_order(bytes: &[u8; 32]) -> Self {
        Self(mont_mul(&load(bytes), &R1))
    }

    /// The 512-bit little-endian integer `bytes`, reduced modulo L.
    pub(crate) fn from_bytes_mod_order_wide(bytes: &[u8; 64]) -> Self {
        let (low, high) = bytes.split_at(32);
        // low + high R = mont(low, R) + mont(high, R^2).
        Self(add_mod(
            &mont_mul(&load(low), &R1),
            &mont_mul(&load(high), &R2),
        ))
    }

    /// The integer `bytes` encodes when it is below L. Runs in variable time,
    /// for public input only.
    pub(crate) fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let x = load(bytes);
        let (_, borrow) = sub(&x, &L);
        (borrow == 1).then_some(Self(x))
    }

    /// self * b + c mod L.
    pub(crate) fn mul_add(&self, b: &Self, c: &Self) -> Self {
        // mont(mont(a, b), R^2) = a b R^-1 R^2 R^-1 = a b.
        let product = mont_mul(&mont_mul(&self.0, &b.0), &R2);
        Self(add_mod(&product, &c.0))
    }

    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.0) {
            *chunk = limb.to_le_bytes();
        }
        out
    }

    /// Signed radix-16 digits d_i in [-8, 8), the last in [0, 8], with
    /// sum d_i 16^i equal to self.
    pub(crate) fn to_radix16(self) -> [i8; 64] {
        let mut digits = [0i8; 64];
        for (pair, byte) in digits
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(self.to_bytes())
        {
            *pair = [(byte & 15) as i8, (byte >> 4) as i8];
        }
        let mut carry = 0i8;
        for digit in &mut digits[..63] {
            *digit += carry;
            carry = (*digit + 8) >> 4;
            *digit -= carry << 4;
        }
        digits[63] += carry;
        digits
    }
}

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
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

/// x - L when x >= L, else x, for x < 2L.
fn reduce_once(x: &[u64; N]) -> [u64; N] {
    let (d, borrow) = sub(x, &L);
    let keep = Choice::from(borrow as u8);
    core::array::from_fn(|i| u64::conditional_select(&d[i], &x[i], keep))
}

/// a + b mod L for a, b < L. 2L < 2^256, so the sum cannot carry out.
fn add_mod(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
    let mut sum = [0u64; N];
    let mut carry = 0u64;
    for ((s, &x), &y) in sum.iter_mut().zip(a).zip(b) {
        let (t, c1) = x.overflowing_add(y);
        let (t, c2) = t.overflowing_add(carry);
        *s = t;
        carry = u64::from(c1 | c2);
    }
    reduce_once(&sum)
}

/// a b R^-1 mod L for a < 2^256 and b < L, which keeps the result below 2L
/// before the final subtraction.
fn mont_mul(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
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
    reduce_once(&core::array::from_fn(|i| t[i]))
}

#[cfg(test)]
mod tests {
    use super::{L, R1, R2, Scalar, load};

    fn l_bytes() -> [u8; 32] {
        Scalar(L).to_bytes()
    }

    #[test]
    fn l_reduces_to_zero() {
        assert_eq!(Scalar::from_bytes_mod_order(&l_bytes()).to_bytes(), [0; 32]);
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
        assert_eq!(
            Scalar::from_bytes_mod_order_wide(&wide).to_bytes(),
            Scalar(R1).to_bytes()
        );
    }

    #[test]
    fn all_ones_wide_plus_one_is_r_squared() {
        // 2^512 - 1 + 1 = R^2.
        let reduced = Scalar::from_bytes_mod_order_wide(&[0xff; 64]);
        let mut one = [0u8; 32];
        one[0] = 1;
        let one = Scalar::from_bytes_mod_order(&one);
        assert_eq!(
            reduced.mul_add(&one, &one).to_bytes(),
            Scalar(R2).to_bytes()
        );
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

    #[test]
    fn radix16_digits_sum_to_the_scalar() {
        let mut bytes = l_bytes();
        bytes[0] -= 1;
        let digits = Scalar(load(&bytes)).to_radix16();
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
