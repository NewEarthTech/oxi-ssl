//! The field of integers modulo p = 2^255 - 19.
//!
//! An element is five 51-bit limbs, least significant first. Every operation
//! returns limbs below 2^52, which keeps every product in `mul` below 2^128.
//! The value an element holds may be at or above p until `write_bytes`
//! reduces it.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

const MASK: u64 = (1 << 51) - 1;

/// 4p, limb by limb. Adding it before a subtraction keeps every limb positive
/// for a subtrahend whose limbs are below 2^52.
const FOUR_P: [u64; 5] = [4 * (MASK - 18), 4 * MASK, 4 * MASK, 4 * MASK, 4 * MASK];

const P: [u64; 5] = [MASK - 18, MASK, MASK, MASK, MASK];

/// A field element. It is not `Copy`: on secret paths the elements live in
/// state that zeroizes on drop, and a copy is spelled `clone`.
#[derive(Clone)]
pub(crate) struct Fe([u64; 5]);

impl Fe {
    pub(crate) const ZERO: Self = Self([0; 5]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// The element with the five 51-bit `limbs` of a canonical value, the
    /// form the base point tables hold.
    pub(crate) const fn from_limbs(limbs: &[u64; 5]) -> Self {
        Self(*limbs)
    }

    /// Reads 255 bits, little-endian, ignoring the top bit of the last byte.
    /// Values from p to 2^255 - 1 are kept and reduce as arithmetic proceeds.
    pub(crate) const fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self([
            load8(bytes, 0) & MASK,
            (load8(bytes, 6) >> 3) & MASK,
            (load8(bytes, 12) >> 6) & MASK,
            (load8(bytes, 19) >> 1) & MASK,
            (load8(bytes, 24) >> 12) & MASK,
        ])
    }

    /// Writes the canonical 32-byte encoding of the value modulo p to `out`.
    /// The reduced copy it works on is zeroized before it returns, so no
    /// copy of a secret is left behind.
    pub(crate) fn write_bytes(&self, out: &mut [u8; 32]) {
        let mut reduced = self.clone();
        reduced.reduce();
        let l = &reduced.0;
        for (i, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            // Word i holds bits 64i to 64i + 63: the top of limb i and the
            // bottom of limb i + 1.
            *chunk = ((l[i] >> (13 * i)) | (l[i + 1] << (51 - 13 * i))).to_le_bytes();
        }
        reduced.zeroize();
    }

    /// The canonical 32-byte encoding of a public value.
    pub(crate) fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.write_bytes(&mut out);
        out
    }

    /// Reduces the value fully into [0, p), with every limb below 2^51.
    fn reduce(&mut self) {
        carry(&mut self.0);
        // The value is below 2p now, so subtracting p leaves it in [-p, p).
        // Subtract p, then add it back when the result went negative.
        let mut borrow = 0i64;
        for (limb, p) in self.0.iter_mut().zip(P) {
            let v = *limb as i64 - p as i64 + borrow;
            *limb = (v as u64) & MASK;
            borrow = v >> 51;
        }
        let negative = Choice::from((borrow & 1) as u8);
        let mut c = 0u64;
        for (limb, p) in self.0.iter_mut().zip(P) {
            let v = *limb + u64::conditional_select(&0, &p, negative) + c;
            *limb = v & MASK;
            c = v >> 51;
        }
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut sum = Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]));
        carry(&mut sum.0);
        sum
    }

    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let mut difference = Self(core::array::from_fn(|i| self.0[i] + FOUR_P[i] - rhs.0[i]));
        carry(&mut difference.0);
        difference
    }

    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// The product, schoolbook on the limbs (Bernstein, Duif, Lange,
    /// Schwabe, and Yang 2012, section 3). Every limb product is one 64 by
    /// 64-bit multiplication: the factor 19 is applied to a limb below 2^52
    /// in 64 bits, where 19 times it stays below 2^57.
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = rhs.0;
        // 2^255 = 19 mod p, so a limb product that lands at 2^(51k) for k >= 5
        // folds back to 2^(51(k-5)) times 19.
        let [b1_19, b2_19, b3_19, b4_19] = [b1 * 19, b2 * 19, b3 * 19, b4 * 19];
        Self(carry_wide([
            m(a0, b0) + m(a1, b4_19) + m(a2, b3_19) + m(a3, b2_19) + m(a4, b1_19),
            m(a0, b1) + m(a1, b0) + m(a2, b4_19) + m(a3, b3_19) + m(a4, b2_19),
            m(a0, b2) + m(a1, b1) + m(a2, b0) + m(a3, b4_19) + m(a4, b3_19),
            m(a0, b3) + m(a1, b2) + m(a2, b1) + m(a3, b0) + m(a4, b4_19),
            m(a0, b4) + m(a1, b3) + m(a2, b2) + m(a3, b1) + m(a4, b0),
        ]))
    }

    /// The square: 15 limb products instead of 25, each cross term once
    /// with a doubled factor.
    pub(crate) fn square(&self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let [a0_2, a1_2, a2_2, a3_2] = [a0 * 2, a1 * 2, a2 * 2, a3 * 2];
        let [a3_19, a4_19] = [a3 * 19, a4 * 19];
        Self(carry_wide([
            m(a0, a0) + m(a1_2, a4_19) + m(a2_2, a3_19),
            m(a0_2, a1) + m(a2_2, a4_19) + m(a3, a3_19),
            m(a0_2, a2) + m(a1, a1) + m(a3_2, a4_19),
            m(a0_2, a3) + m(a1_2, a2) + m(a4, a4_19),
            m(a0_2, a4) + m(a1_2, a3) + m(a2, a2),
        ]))
    }

    /// Squares `k` times.
    pub(crate) fn pow2k(&self, k: u32) -> Self {
        let mut x = self.clone();
        for _ in 0..k {
            x = x.square();
        }
        x
    }

    pub(crate) fn mul_small(&self, k: u32) -> Self {
        Self(carry_wide(self.0.map(|limb| m(limb, u64::from(k)))))
    }

    /// self^(2^250 - 1). xn is self^(2^n - 1); each is zeroized on drop,
    /// since a power of a secret is as secret as it is.
    fn pow_2_250_minus_1(&self) -> Self {
        let x2 = Zeroizing::new(self.square().mul(self));
        let x4 = Zeroizing::new(x2.pow2k(2).mul(&x2));
        let x5 = Zeroizing::new(x4.square().mul(self));
        let x10 = Zeroizing::new(x5.pow2k(5).mul(&x5));
        let x20 = Zeroizing::new(x10.pow2k(10).mul(&x10));
        let x40 = Zeroizing::new(x20.pow2k(20).mul(&x20));
        let x50 = Zeroizing::new(x40.pow2k(10).mul(&x10));
        let x100 = Zeroizing::new(x50.pow2k(50).mul(&x50));
        let x200 = Zeroizing::new(x100.pow2k(100).mul(&x100));
        x200.pow2k(50).mul(&x50)
    }

    /// self^((p - 5) / 8) = self^(2^252 - 3).
    pub(crate) fn pow_p58(&self) -> Self {
        let x250 = Zeroizing::new(self.pow_2_250_minus_1());
        x250.pow2k(2).mul(self)
    }

    /// The multiplicative inverse, self^(p - 2); zero maps to zero.
    pub(crate) fn invert(&self) -> Self {
        // p - 2 = 8 (p - 5) / 8 + 3.
        let cube = Zeroizing::new(self.square().mul(self));
        let x252 = Zeroizing::new(self.pow_p58());
        x252.pow2k(3).mul(&cube)
    }

    /// Whether the canonical value is odd, the sign RFC 8032 encodes.
    pub(crate) fn is_negative(&self) -> Choice {
        Choice::from(self.to_bytes()[0] & 1)
    }
}

impl Fe {
    /// Sets self to `other` when `choice` is set, in constant time.
    pub(crate) fn conditional_assign(&mut self, other: &Self, choice: Choice) {
        for (a, b) in self.0.iter_mut().zip(&other.0) {
            a.conditional_assign(b, choice);
        }
    }

    /// Swaps `a` and `b` when `choice` is set, in constant time.
    pub(crate) fn conditional_swap(a: &mut Self, b: &mut Self, choice: Choice) {
        for (x, y) in a.0.iter_mut().zip(&mut b.0) {
            u64::conditional_swap(x, y, choice);
        }
    }
}

impl Zeroize for Fe {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ConstantTimeEq for Fe {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_bytes().ct_eq(&other.to_bytes())
    }
}

const fn load8(bytes: &[u8; 32], offset: usize) -> u64 {
    let mut word = 0u64;
    let mut i = 0;
    while i < 8 {
        word |= (bytes[offset + i] as u64) << (8 * i);
        i += 1;
    }
    word
}

/// Brings limbs below 2^54 down to limbs 1..4 below 2^51 and limb 0 below
/// 2^51 + 2^8, in place, without changing the value modulo p.
fn carry(l: &mut [u64; 5]) {
    for i in 0..4 {
        l[i + 1] += l[i] >> 51;
        l[i] &= MASK;
    }
    let top = l[4] >> 51;
    l[4] &= MASK;
    l[0] += top * 19;
}

/// The 128-bit product of two limbs.
#[inline(always)]
fn m(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}

/// Carries 128-bit limb sums below 2^116 into limbs below 2^52.
#[inline(always)]
fn carry_wide(mut c: [u128; 5]) -> [u64; 5] {
    for i in 0..4 {
        c[i + 1] += c[i] >> 51;
        c[i] &= u128::from(MASK);
    }
    let top = c[4] >> 51;
    c[4] &= u128::from(MASK);
    c[0] += top * 19;
    c[1] += c[0] >> 51;
    c[0] &= u128::from(MASK);
    c.map(|limb| limb as u64)
}

#[cfg(test)]
mod tests {
    use super::Fe;
    use subtle::ConstantTimeEq;

    fn p_bytes() -> [u8; 32] {
        let mut bytes = [0xff; 32];
        bytes[0] = 0xed;
        bytes[31] = 0x7f;
        bytes
    }

    #[test]
    fn p_encodes_as_zero() {
        assert_eq!(Fe::from_bytes(&p_bytes()).to_bytes(), [0u8; 32]);
    }

    #[test]
    fn p_plus_one_encodes_as_one() {
        let mut bytes = p_bytes();
        bytes[0] += 1;
        assert_eq!(Fe::from_bytes(&bytes).to_bytes(), Fe::ONE.to_bytes());
    }

    #[test]
    fn two_to_255_minus_one_encodes_as_eighteen() {
        let bytes = [0xff; 32];
        let mut expected = [0u8; 32];
        expected[0] = 18;
        assert_eq!(Fe::from_bytes(&bytes).to_bytes(), expected);
    }

    #[test]
    fn top_bit_is_ignored() {
        let mut bytes = [0u8; 32];
        bytes[31] = 0x80;
        assert_eq!(Fe::from_bytes(&bytes).to_bytes(), [0u8; 32]);
    }

    #[test]
    fn minus_one_squared_is_one() {
        let minus_one = Fe::ZERO.sub(&Fe::ONE);
        assert_eq!(minus_one.square().to_bytes(), Fe::ONE.to_bytes());
    }

    #[test]
    fn minus_one_encodes_as_p_minus_one() {
        let mut expected = p_bytes();
        expected[0] -= 1;
        assert_eq!(Fe::ZERO.sub(&Fe::ONE).to_bytes(), expected);
    }

    #[test]
    fn invert_of_large_value_multiplies_to_one() {
        let x = Fe::from_bytes(&[0xfe; 32]);
        assert_eq!(x.mul(&x.invert()).to_bytes(), Fe::ONE.to_bytes());
    }

    #[test]
    fn invert_of_zero_is_zero() {
        assert_eq!(Fe::ZERO.invert().to_bytes(), [0u8; 32]);
    }

    #[test]
    fn square_matches_mul_on_maximal_limbs() {
        let x = Fe::from_bytes(&[0xff; 32]).add(&Fe::from_bytes(&[0xff; 32]));
        assert_eq!(x.square().to_bytes(), x.mul(&x).to_bytes());
    }

    #[test]
    fn product_of_unreduced_inputs_matches_reference() {
        // (2^255 - 1)^2 mod p = 18^2 = 324.
        let x = Fe::from_bytes(&[0xff; 32]);
        let mut expected = [0u8; 32];
        expected[..2].copy_from_slice(&324u16.to_le_bytes());
        assert_eq!(x.mul(&x).to_bytes(), expected);
    }

    #[test]
    fn mul_small_matches_mul() {
        let x = Fe::from_bytes(&[0xa7; 32]);
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&121_665u32.to_le_bytes());
        let k = Fe::from_bytes(&k);
        assert!(bool::from(x.mul_small(121_665).ct_eq(&x.mul(&k))));
    }

    #[test]
    fn neg_adds_to_zero() {
        let x = Fe::from_bytes(&[0x5a; 32]);
        assert!(bool::from(x.add(&x.neg()).ct_eq(&Fe::ZERO)));
    }
}
