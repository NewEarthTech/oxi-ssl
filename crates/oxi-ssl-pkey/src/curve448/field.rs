//! The field of integers modulo p = 2^448 - 2^224 - 1.
//!
//! An element is eight 56-bit limbs, least significant first. Every operation
//! returns limbs below 2^56 + 8, which keeps every sum of products in `mul`
//! below 2^128. The value an element holds may be at or above p until
//! `write_bytes` reduces it.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

const MASK: u64 = (1 << 56) - 1;

const P: [u64; 8] = [MASK, MASK, MASK, MASK, MASK - 1, MASK, MASK, MASK];

/// 2p, limb by limb. Adding it before a subtraction keeps every limb positive
/// for a subtrahend whose limbs are below 2^56 + 8.
const TWO_P: [u64; 8] = [
    2 * MASK,
    2 * MASK,
    2 * MASK,
    2 * MASK,
    2 * (MASK - 1),
    2 * MASK,
    2 * MASK,
    2 * MASK,
];

/// A field element. It is not `Copy`: on secret paths the elements live in
/// state that zeroizes on drop, and a copy is spelled `clone`.
#[derive(Clone)]
pub(crate) struct Fe([u64; 8]);

impl Fe {
    pub(crate) const ZERO: Self = Self([0; 8]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    /// Reads 448 bits, little-endian. Values from p to 2^448 - 1 are kept and
    /// reduce as arithmetic proceeds.
    pub(crate) const fn from_bytes(bytes: &[u8; 56]) -> Self {
        let mut limbs = [0u64; 8];
        let mut i = 0;
        while i < 56 {
            limbs[i / 7] |= (bytes[i] as u64) << (8 * (i % 7));
            i += 1;
        }
        Self(limbs)
    }

    /// Writes the canonical 56-byte encoding of the value modulo p to `out`.
    /// The reduced copy it works on is zeroized before it returns, so no
    /// copy of a secret is left behind.
    pub(crate) fn write_bytes(&self, out: &mut [u8; 56]) {
        let mut reduced = self.clone();
        reduced.reduce();
        for (chunk, limb) in out.as_chunks_mut::<7>().0.iter_mut().zip(&reduced.0) {
            chunk.copy_from_slice(&limb.to_le_bytes()[..7]);
        }
        reduced.zeroize();
    }

    /// The canonical 56-byte encoding of a public value.
    pub(crate) fn to_bytes(&self) -> [u8; 56] {
        let mut out = [0u8; 56];
        self.write_bytes(&mut out);
        out
    }

    /// Reduces the value fully into [0, p), with every limb below 2^56.
    fn reduce(&mut self) {
        carry(&mut self.0);
        // The value is below 2p now, so subtracting p leaves it in [-p, p).
        // Subtract p, then add it back when the result went negative.
        let mut borrow = 0i64;
        for (limb, p) in self.0.iter_mut().zip(P) {
            let v = *limb as i64 - p as i64 + borrow;
            *limb = (v as u64) & MASK;
            borrow = v >> 56;
        }
        let negative = Choice::from((borrow & 1) as u8);
        let mut c = 0u64;
        for (limb, p) in self.0.iter_mut().zip(P) {
            let v = *limb + u64::conditional_select(&0, &p, negative) + c;
            *limb = v & MASK;
            c = v >> 56;
        }
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut sum = Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]));
        carry(&mut sum.0);
        sum
    }

    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let mut difference = Self(core::array::from_fn(|i| self.0[i] + TWO_P[i] - rhs.0[i]));
        carry(&mut difference.0);
        difference
    }

    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let a = self.0.map(u128::from);
        let b = rhs.0.map(u128::from);
        let mut c = [0u128; 15];
        for (i, ai) in a.iter().enumerate() {
            for (j, bj) in b.iter().enumerate() {
                c[i + j] += ai * bj;
            }
        }
        Self(fold_and_carry(c))
    }

    pub(crate) fn square(&self) -> Self {
        let a = self.0.map(u128::from);
        let mut c = [0u128; 15];
        for (i, ai) in a.iter().enumerate() {
            c[2 * i] += ai * ai;
            let twice = ai * 2;
            for (j, aj) in a.iter().enumerate().skip(i + 1) {
                c[i + j] += twice * aj;
            }
        }
        Self(fold_and_carry(c))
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
        let k = u128::from(k);
        let mut c = [0u128; 15];
        for (out, limb) in c.iter_mut().zip(self.0) {
            *out = u128::from(limb) * k;
        }
        Self(fold_and_carry(c))
    }

    /// self^(2^222 - 1). xn is self^(2^n - 1); each is zeroized on drop,
    /// since a power of a secret is as secret as it is.
    fn pow_2_222_minus_1(&self) -> Self {
        let x2 = Zeroizing::new(self.square().mul(self));
        let x3 = Zeroizing::new(x2.square().mul(self));
        let x6 = Zeroizing::new(x3.pow2k(3).mul(&x3));
        let x12 = Zeroizing::new(x6.pow2k(6).mul(&x6));
        let x24 = Zeroizing::new(x12.pow2k(12).mul(&x12));
        let x30 = Zeroizing::new(x24.pow2k(6).mul(&x6));
        let x48 = Zeroizing::new(x24.pow2k(24).mul(&x24));
        let x96 = Zeroizing::new(x48.pow2k(48).mul(&x48));
        let x192 = Zeroizing::new(x96.pow2k(96).mul(&x96));
        x192.pow2k(30).mul(&x30)
    }

    /// self^((p - 3) / 4) = self^(2^446 - 2^222 - 1).
    pub(crate) fn pow_p34(&self) -> Self {
        // 2^446 - 2^222 - 1 = (2^223 - 1) 2^223 + (2^222 - 1).
        let x222 = Zeroizing::new(self.pow_2_222_minus_1());
        let x223 = Zeroizing::new(x222.square().mul(self));
        x223.pow2k(223).mul(&x222)
    }

    /// The multiplicative inverse, self^(p - 2); zero maps to zero.
    pub(crate) fn invert(&self) -> Self {
        // p - 2 = 4 (p - 3) / 4 + 1.
        let x = Zeroizing::new(self.pow_p34());
        x.pow2k(2).mul(self)
    }

    /// Whether the canonical value is odd, the sign RFC 8032 encodes.
    pub(crate) fn is_negative(&self) -> Choice {
        Choice::from(self.to_bytes()[0] & 1)
    }

    pub(crate) fn is_zero(&self) -> Choice {
        self.ct_eq(&Self::ZERO)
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

/// Brings limbs below 2^58 down to limbs below 2^56, except limbs 0 and 4,
/// which stay below 2^56 + 8, in place, without changing the value modulo p.
fn carry(l: &mut [u64; 8]) {
    for i in 0..7 {
        l[i + 1] += l[i] >> 56;
        l[i] &= MASK;
    }
    // 2^448 = 2^224 + 1 mod p.
    let top = l[7] >> 56;
    l[7] &= MASK;
    l[0] += top;
    l[4] += top;
}

/// Reduces a 15-limb product, each limb below 2^118, to limbs of at most 2^56.
fn fold_and_carry(mut c: [u128; 15]) -> [u64; 8] {
    // 2^(56k) for k >= 8 is 2^448 2^(56(k-8)) = (2^224 + 1) 2^(56(k-8)), so
    // limb k adds into limbs k - 4 and k - 8. Going from the top down folds
    // limbs 12 to 14 into 8 to 10 before those fold in turn.
    for k in (8..15).rev() {
        let limb = c[k];
        c[k - 4] += limb;
        c[k - 8] += limb;
    }
    let mask = u128::from(MASK);
    for _ in 0..2 {
        for i in 0..7 {
            c[i + 1] += c[i] >> 56;
            c[i] &= mask;
        }
        let top = c[7] >> 56;
        c[7] &= mask;
        c[0] += top;
        c[4] += top;
    }
    core::array::from_fn(|i| c[i] as u64)
}

#[cfg(test)]
mod tests {
    use super::Fe;
    use subtle::ConstantTimeEq;

    fn p_bytes() -> [u8; 56] {
        let mut bytes = [0xff; 56];
        bytes[28] = 0xfe;
        bytes
    }

    #[test]
    fn p_encodes_as_zero() {
        assert_eq!(Fe::from_bytes(&p_bytes()).to_bytes(), [0u8; 56]);
    }

    #[test]
    fn p_plus_one_encodes_as_one() {
        // p + 1 = 2^448 - 2^224.
        let mut bytes = [0xff; 56];
        bytes[..28].fill(0);
        assert_eq!(Fe::from_bytes(&bytes).to_bytes(), Fe::ONE.to_bytes());
    }

    #[test]
    fn two_to_448_minus_one_encodes_as_two_to_224() {
        let mut expected = [0u8; 56];
        expected[28] = 1;
        assert_eq!(Fe::from_bytes(&[0xff; 56]).to_bytes(), expected);
    }

    #[test]
    fn minus_one_squared_is_one() {
        let minus_one = Fe::ZERO.sub(&Fe::ONE);
        assert_eq!(minus_one.square().to_bytes(), Fe::ONE.to_bytes());
    }

    #[test]
    fn minus_one_encodes_as_p_minus_one() {
        let mut expected = p_bytes();
        expected[0] = 0xfe;
        assert_eq!(Fe::ZERO.sub(&Fe::ONE).to_bytes(), expected);
    }

    #[test]
    fn invert_of_large_value_multiplies_to_one() {
        let x = Fe::from_bytes(&[0xfe; 56]);
        assert_eq!(x.mul(&x.invert()).to_bytes(), Fe::ONE.to_bytes());
    }

    #[test]
    fn invert_of_zero_is_zero() {
        assert_eq!(Fe::ZERO.invert().to_bytes(), [0u8; 56]);
    }

    #[test]
    fn square_matches_mul_on_maximal_limbs() {
        let x = Fe::from_bytes(&[0xff; 56]).add(&Fe::from_bytes(&[0xff; 56]));
        assert_eq!(x.square().to_bytes(), x.mul(&x).to_bytes());
    }

    #[test]
    fn product_of_unreduced_inputs_matches_reference() {
        // (2^448 - 1)^2 = (2^224)^2 = 2^448 = 2^224 + 1 mod p.
        let x = Fe::from_bytes(&[0xff; 56]);
        let mut expected = [0u8; 56];
        expected[0] = 1;
        expected[28] = 1;
        assert_eq!(x.mul(&x).to_bytes(), expected);
    }

    #[test]
    fn mul_small_matches_mul() {
        let x = Fe::from_bytes(&[0xa7; 56]);
        let mut k = [0u8; 56];
        k[..2].copy_from_slice(&39_081u16.to_le_bytes());
        assert!(bool::from(
            x.mul_small(39_081).ct_eq(&x.mul(&Fe::from_bytes(&k)))
        ));
    }

    #[test]
    fn neg_adds_to_zero() {
        let x = Fe::from_bytes(&[0x5a; 56]);
        assert!(bool::from(x.add(&x.neg()).is_zero()));
    }
}
