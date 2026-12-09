//! The field of integers modulo p = 2^255 - 19.
//!
//! An element is five 51-bit limbs, least significant first. Every operation
//! returns limbs below 2^52, which keeps every product in `mul` below 2^128.
//! The value an element holds may be at or above p until `write_bytes`
//! reduces it. A [`Loose`] sum or difference skips the carry when the next
//! operation is a product, which accepts limbs up to 2^54.
//!
//! The operations the X25519 ladder runs in its loop are `#[inline]`, so
//! they inline into it the same way whichever codegen units the ladder and
//! this module land in. Left to LLVM, that placement moved the ladder's
//! instruction count by up to 5% (docs/PERFORMANCE.md, the X25519 row).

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

    /// The product, schoolbook on the limbs (`mul_limbs`).
    #[inline(always)]
    pub(crate) fn mul(&self, rhs: &impl Factor) -> Self {
        Self(mul_limbs(&self.0, rhs.limbs()))
    }

    #[inline]
    pub(crate) fn square(&self) -> Self {
        Self(square_limbs(&self.0))
    }

    /// self + rhs without the carry, for one multiplication or squaring.
    #[inline]
    pub(crate) fn add_loose(&self, rhs: &Self) -> Loose {
        Loose(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }

    /// self - rhs without the carry, for one multiplication or squaring.
    #[inline]
    pub(crate) fn sub_loose(&self, rhs: &Self) -> Loose {
        Loose(core::array::from_fn(|i| self.0[i] + FOUR_P[i] - rhs.0[i]))
    }

    /// The same value as a factor, moved, not copied.
    pub(crate) fn into_loose(self) -> Loose {
        Loose(self.0)
    }

    /// Squares `k` times.
    pub(crate) fn pow2k(&self, k: u32) -> Self {
        let mut x = self.clone();
        for _ in 0..k {
            x = x.square();
        }
        x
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
    #[inline]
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

/// A sum or difference of two elements before its carry: limbs below
/// 2^53 + 2^52, which a product or a square accepts as a factor and carries
/// back into an [`Fe`]. Another addition or subtraction could push a limb
/// past what the product accepts, or below zero, so this type has neither:
/// its one use is as a factor. It holds secrets on secret paths and is
/// zeroized there like an [`Fe`].
pub(crate) struct Loose([u64; 5]);

impl Loose {
    pub(crate) const ZERO: Self = Self([0; 5]);

    #[inline(always)]
    pub(crate) fn mul(&self, rhs: &impl Factor) -> Fe {
        Fe(mul_limbs(&self.0, rhs.limbs()))
    }

    #[inline]
    pub(crate) fn square(&self) -> Fe {
        Fe(square_limbs(&self.0))
    }

    /// The product with a small constant.
    #[inline]
    pub(crate) fn mul_small(&self, k: u32) -> Fe {
        Fe(carry_wide(self.0.map(|limb| m(limb, u64::from(k)))))
    }
}

impl Zeroize for Loose {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// A value a product takes as a factor: an [`Fe`] or a [`Loose`], with
/// limbs below 2^54.
pub(crate) trait Factor {
    fn limbs(&self) -> &[u64; 5];
}

impl Factor for Fe {
    fn limbs(&self) -> &[u64; 5] {
        &self.0
    }
}

impl Factor for Loose {
    fn limbs(&self) -> &[u64; 5] {
        &self.0
    }
}

impl<T: Factor + Zeroize> Factor for Zeroizing<T> {
    fn limbs(&self) -> &[u64; 5] {
        (**self).limbs()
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

/// The product of two elements whose limbs are below 2^54, schoolbook on
/// the limbs (Bernstein, Duif, Lange, Schwabe, and Yang 2012, section 3).
/// Every limb product is one 64 by 64-bit multiplication: the factor 19 is
/// applied to the 64-bit limb, where 19 times 2^54 stays below 2^59, and
/// each column sums five products below 2^113.
#[inline(always)]
fn mul_limbs(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    let [a0, a1, a2, a3, a4] = *a;
    let [b0, b1, b2, b3, b4] = *b;
    // 2^255 = 19 mod p, so a limb product that lands at 2^(51k) for k >= 5
    // folds back to 2^(51(k-5)) times 19.
    let [b1_19, b2_19, b3_19, b4_19] = [b1 * 19, b2 * 19, b3 * 19, b4 * 19];
    carry_wide([
        m(a0, b0) + m(a1, b4_19) + m(a2, b3_19) + m(a3, b2_19) + m(a4, b1_19),
        m(a0, b1) + m(a1, b0) + m(a2, b4_19) + m(a3, b3_19) + m(a4, b2_19),
        m(a0, b2) + m(a1, b1) + m(a2, b0) + m(a3, b4_19) + m(a4, b3_19),
        m(a0, b3) + m(a1, b2) + m(a2, b1) + m(a3, b0) + m(a4, b4_19),
        m(a0, b4) + m(a1, b3) + m(a2, b2) + m(a3, b1) + m(a4, b0),
    ])
}

/// The square of an element whose limbs are below 2^54: 15 limb products
/// instead of 25, each cross term once with a doubled factor.
#[inline(always)]
fn square_limbs(a: &[u64; 5]) -> [u64; 5] {
    let [a0, a1, a2, a3, a4] = *a;
    let [a0_2, a1_2, a2_2, a3_2] = [a0 * 2, a1 * 2, a2 * 2, a3 * 2];
    let [a3_19, a4_19] = [a3 * 19, a4 * 19];
    carry_wide([
        m(a0, a0) + m(a1_2, a4_19) + m(a2_2, a3_19),
        m(a0_2, a1) + m(a2_2, a4_19) + m(a3, a3_19),
        m(a0_2, a2) + m(a1, a1) + m(a3_2, a4_19),
        m(a0_2, a3) + m(a1_2, a2) + m(a4, a4_19),
        m(a0_2, a4) + m(a1_2, a3) + m(a2, a2),
    ])
}

/// The 128-bit product of two limbs.
#[inline(always)]
fn m(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}

/// Carries 128-bit limb sums below 2^115 into limbs below 2^52. Every
/// carry is below 2^64, so it moves as a 64-bit value, put together from
/// the two 64-bit halves of its sum: written as `(sum >> 51) as u64`, the
/// carry stays 128 bits wide in the code LLVM emits wherever inlining lets
/// it prove the sum small, which made the X25519 ladder 5% slower. Only 19
/// times the carry out of the top limb, below 2^69, needs 128 bits, and
/// adding it to the low limb carries less than 2^19 into the next.
#[inline(always)]
fn carry_wide(c: [u128; 5]) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut carry = 0u64;
    for (limb, column) in out.iter_mut().zip(c) {
        let (low, overflow) = (column as u64).overflowing_add(carry);
        let high = (column >> 64) as u64 + u64::from(overflow);
        *limb = low & MASK;
        carry = (low >> 51) | (high << 13);
    }
    let low = u128::from(out[0]) + u128::from(carry) * 19;
    out[0] = low as u64 & MASK;
    out[1] += (low >> 51) as u64;
    out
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
        let loose = x.add_loose(&Fe::ZERO);
        assert!(bool::from(loose.mul_small(121_665).ct_eq(&x.mul(&k))));
    }

    /// The largest limbs a loose sum and a loose difference can hold, from
    /// inputs with every limb at 2^52 - 1, multiply and square to what the
    /// carried values do.
    #[test]
    fn loose_factors_at_their_bounds_match_carried_ones() {
        let x = Fe([(1 << 52) - 1; 5]);
        let sum = x.add_loose(&x);
        let difference = x.sub_loose(&Fe::ZERO);
        let carried_sum = x.add(&x);
        let carried_difference = x.sub(&Fe::ZERO);
        assert_eq!(
            sum.mul(&difference).to_bytes(),
            carried_sum.mul(&carried_difference).to_bytes()
        );
        assert_eq!(
            difference.square().to_bytes(),
            carried_difference.square().to_bytes()
        );
        assert_eq!(sum.square().to_bytes(), carried_sum.square().to_bytes());
        assert_eq!(
            difference.mul_small(121_665).to_bytes(),
            carried_difference
                .add_loose(&Fe::ZERO)
                .mul_small(121_665)
                .to_bytes()
        );
    }

    #[test]
    fn neg_adds_to_zero() {
        let x = Fe::from_bytes(&[0x5a; 32]);
        assert!(bool::from(x.add(&x.neg()).ct_eq(&Fe::ZERO)));
    }
}
