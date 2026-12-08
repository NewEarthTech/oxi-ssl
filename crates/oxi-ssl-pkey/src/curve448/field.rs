//! The field of integers modulo p = 2^448 - 2^224 - 1.
//!
//! An element is eight 56-bit limbs, least significant first. Every operation
//! returns limbs below 2^56 + 8, which keeps every sum of products in `mul`
//! below 2^128. The value an element holds may be at or above p until
//! `write_bytes` reduces it.
//!
//! Products split each factor into halves at φ = 2^224, the four low limbs
//! and the four high, and use p = φ^2 - φ - 1, so φ^2 = φ + 1: with
//! `a = a0 + a1 φ`, `a b = (a0 b0 + a1 b1) + ((a0 + a1)(b0 + b1) - a0 b0) φ`,
//! three products of halves instead of four, and no reduction beyond
//! carrying (Hamburg, "Ed448-Goldilocks, a new elliptic curve", 2015,
//! section 4).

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
        let a = halves(&self.0);
        let b = halves(&rhs.0);
        Self(karatsuba(|half, c| column(&a[half], &b[half], c)))
    }

    pub(crate) fn square(&self) -> Self {
        let a = halves(&self.0);
        let twice = a.map(|half| half.map(|limb| 2 * limb));
        Self(karatsuba(|half, c| {
            square_column(&a[half], &twice[half], c)
        }))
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
        Self(carry_wide(self.0.map(|limb| u128::from(limb) * k)))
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
/// A limb up to 2^63 carries as well, as long as limb 7 is below 2^58.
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

/// The halves of an element's limbs at φ = 2^224, low and high, and their
/// sum.
#[inline(always)]
fn halves(a: &[u64; 8]) -> [[u64; 4]; 3] {
    let low = [a[0], a[1], a[2], a[3]];
    let high = [a[4], a[5], a[6], a[7]];
    [low, high, core::array::from_fn(|i| low[i] + high[i])]
}

#[inline(always)]
fn product(x: u64, y: u64) -> u128 {
    u128::from(x) * u128::from(y)
}

/// Column `c` of the product of two halves: the sum of `x_i y_j` over
/// `i + j = c`.
#[inline(always)]
fn column(x: &[u64; 4], y: &[u64; 4], c: usize) -> u128 {
    let mut sum = 0;
    for i in c.saturating_sub(3)..=c.min(3) {
        sum += product(x[i], y[c - i]);
    }
    sum
}

/// Column `c` of the square of a half `x`, with `twice` holding `2 x`:
/// each cross product once, doubled, and the square on the diagonal.
#[inline(always)]
fn square_column(x: &[u64; 4], twice: &[u64; 4], c: usize) -> u128 {
    let mut sum = 0;
    for i in c.saturating_sub(3)..=c.min(3) {
        let j = c - i;
        if i < j {
            sum += product(twice[i], x[j]);
        } else if i == j {
            sum += product(x[i], x[i]);
        }
    }
    sum
}

/// Limbs `k` and `k + 4` of a product before carrying, given `col(h, c)`,
/// column `c` of the product of halves `h`: 0 for the low halves, 1 for the
/// high, 2 for their sums. With `P0`, `P1`, and `P2` those products, limb
/// `k` is `P0[k] + P1[k] + P2[k + 4] - P0[k + 4]` and limb `k + 4` is
/// `P1[k + 4] + P2[k] + P2[k + 4] - P0[k]`. Each difference is a sum of
/// products, since `P2` holds every product `P0` does, so neither goes
/// below zero. With factors' limbs below 2^57, a limb stays below 2^120,
/// and its carry fits in a word.
#[inline(always)]
fn limb_pair(col: &impl Fn(usize, usize) -> u128, k: usize) -> (u128, u128) {
    let above = |half: usize| if k + 4 < 7 { col(half, k + 4) } else { 0 };
    let shared = above(2);
    let low = col(0, k);
    let first = (low + col(1, k) + shared).wrapping_sub(above(0));
    let second = (above(1) + col(2, k) + shared).wrapping_sub(low);
    (first, second)
}

/// The product from its half products (`limb_pair`), carried down to limbs
/// below 2^56 but limbs 1 and 5, which stay below 2^56 + 2. The pairs come
/// in the order 3, 0, 1, 2, so that the carries out of limbs 3 and 7 go
/// into limbs 4, 0, and 4 (2^448 = 2^224 + 1) before those are carried.
#[inline(always)]
fn karatsuba(col: impl Fn(usize, usize) -> u128) -> [u64; 8] {
    let split = |x: u128| ((x >> 56) as u64, x as u64 & MASK);
    let (low, high) = limb_pair(&col, 3);
    let (carry3, mut l3) = split(low);
    let (carry7, mut l7) = split(high);
    let (low, high) = limb_pair(&col, 0);
    let (carry0, mut l0) = split(low + u128::from(carry7));
    let (carry4, mut l4) = split(high + u128::from(carry7) + u128::from(carry3));
    let (low, high) = limb_pair(&col, 1);
    let (carry1, mut l1) = split(low + u128::from(carry0));
    let (carry5, mut l5) = split(high + u128::from(carry4));
    let (low, high) = limb_pair(&col, 2);
    let (carry2, l2) = split(low + u128::from(carry1));
    let (carry6, l6) = split(high + u128::from(carry5));
    l3 += carry2;
    l7 += carry6;
    let (carry3, carry7) = (l3 >> 56, l7 >> 56);
    l3 &= MASK;
    l7 &= MASK;
    l0 += carry7;
    l4 += carry3 + carry7;
    l1 += l0 >> 56;
    l0 &= MASK;
    l5 += l4 >> 56;
    l4 &= MASK;
    [l0, l1, l2, l3, l4, l5, l6, l7]
}

/// Carries eight limbs below 2^118 down to limbs below 2^56, except limbs 0
/// and 4, which stay below 2^56 + 2.
fn carry_wide(mut r: [u128; 8]) -> [u64; 8] {
    let mask = u128::from(MASK);
    for i in 4..7 {
        r[i + 1] += r[i] >> 56;
        r[i] &= mask;
    }
    // 2^448 = 2^224 + 1 mod p.
    let top = r[7] >> 56;
    r[7] &= mask;
    r[0] += top;
    r[4] += top;
    for i in 0..4 {
        r[i + 1] += r[i] >> 56;
        r[i] &= mask;
    }
    let mut limbs = r.map(|limb| limb as u64);
    carry(&mut limbs);
    limbs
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
