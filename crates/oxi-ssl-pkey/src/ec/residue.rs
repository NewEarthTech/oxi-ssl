//! Arithmetic modulo an odd prime held in `N` 64-bit limbs, in Montgomery
//! form. Field elements (modulo p) and scalars (modulo n) are both
//! [`Residue`]s; a zero-sized [`Modulus`] marker picks the prime.
//!
//! Every operation runs in time that depends only on `N`: no branch, index, or
//! loop bound depends on a value. Selections go through `subtle`. The one
//! exception is [`Residue::pow_public`], whose exponent is a public constant.

use core::marker::PhantomData;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::Zeroize;

/// An odd prime modulus `M` of `N` little-endian limbs, with the constants
/// Montgomery arithmetic needs, all derived from `M` at compile time.
pub(crate) trait Modulus<const N: usize>: Copy + 'static {
    /// The modulus, least significant limb first.
    const M: [u64; N];
    /// `-M^-1 mod 2^64`.
    const INV: u64 = neg_inverse_mod_2_64(Self::M[0]);
    /// `R mod M` with `R = 2^(64 N)`: one in Montgomery form.
    const R: [u64; N] = shl_mod(one(), &Self::M, 64 * N);
    /// `R^2 mod M`, which moves a value into Montgomery form.
    const R2: [u64; N] = shl_mod(one(), &Self::M, 128 * N);
    /// `M - 2`, the Fermat inversion exponent.
    const M_MINUS_2: [u64; N] = sub_small(Self::M, 2);
    /// The number of significant bits in `M`.
    const BITS: usize = bit_length(&Self::M);
}

/// A value modulo `M`, kept in Montgomery form (`a R mod M`) and always fully
/// reduced into `[0, M)`.
pub(crate) struct Residue<M, const N: usize> {
    limbs: [u64; N],
    modulus: PhantomData<M>,
}

impl<M, const N: usize> Clone for Residue<M, N> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M, const N: usize> Copy for Residue<M, N> {}

impl<M: Modulus<N>, const N: usize> Residue<M, N> {
    pub(crate) const ZERO: Self = Self::from_montgomery([0; N]);
    pub(crate) const ONE: Self = Self::from_montgomery(M::R);

    /// Wraps limbs that are already in Montgomery form and below `M`.
    pub(crate) const fn from_montgomery(limbs: [u64; N]) -> Self {
        Self {
            limbs,
            modulus: PhantomData,
        }
    }

    /// Moves `x < M` into Montgomery form.
    fn from_canonical(x: &[u64; N]) -> Self {
        Self::from_montgomery(mont_mul(x, &M::R2, &M::M, M::INV))
    }

    /// The canonical value in `[0, M)`, least significant limb first.
    pub(crate) fn canonical(&self) -> [u64; N] {
        mont_mul(&self.limbs, &one(), &M::M, M::INV)
    }

    /// Parses a big-endian integer of `bytes.len() <= 8 N` bytes. None when
    /// the value is `M` or more. The value itself does not affect timing.
    pub(crate) fn from_be_bytes(bytes: &[u8]) -> CtOption<Self> {
        let mut x = Self::ZERO;
        let below = x.assign_be_bytes(bytes);
        CtOption::new(x, below)
    }

    /// Overwrites `self` with the big-endian integer of `bytes.len() <= 8 N`
    /// bytes and returns whether it is below `M`. The value goes straight
    /// into `self`, which suits a secret: no other copy of it is kept.
    pub(crate) fn assign_be_bytes(&mut self, bytes: &[u8]) -> Choice {
        read_be_bytes(bytes, &mut self.limbs);
        let below = is_below(&self.limbs, &M::M);
        self.limbs = mont_mul(&self.limbs, &M::R2, &M::M, M::INV);
        below
    }

    /// Parses a big-endian integer below `2 M` and reduces it modulo `M`.
    pub(crate) fn from_be_bytes_reduced(bytes: &[u8]) -> Self {
        let mut x = [0; N];
        read_be_bytes(bytes, &mut x);
        Self::from_canonical(&sub_if_at_least(&x, 0, &M::M))
    }

    /// Writes the canonical value big-endian into `out`, which must hold the
    /// value; leading bytes beyond `8 N` are zero.
    pub(crate) fn write_be_bytes(&self, out: &mut [u8]) {
        let mut x = self.canonical();
        limbs_to_be_bytes(&x, out);
        x.zeroize();
    }

    pub(crate) fn is_zero(&self) -> Choice {
        self.limbs.ct_eq(&[0; N])
    }

    /// Whether the canonical value is odd.
    pub(crate) fn is_odd(&self) -> Choice {
        let low = self.canonical()[0] & 1;
        Choice::from(u8::from(low == 1))
    }

    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let (sum, carry) = add_limbs(&self.limbs, &rhs.limbs);
        Self::from_montgomery(sub_if_at_least(&sum, carry, &M::M))
    }

    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let (difference, borrow) = sub_limbs(&self.limbs, &rhs.limbs);
        let wrapped = Choice::from(u8::from(borrow == 1));
        let mut correction = [0; N];
        for (c, &m) in correction.iter_mut().zip(&M::M) {
            *c = u64::conditional_select(&0, &m, wrapped);
        }
        Self::from_montgomery(add_limbs(&difference, &correction).0)
    }

    pub(crate) fn double(&self) -> Self {
        self.add(self)
    }

    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        Self::from_montgomery(mont_mul(&self.limbs, &rhs.limbs, &M::M, M::INV))
    }

    pub(crate) fn square(&self) -> Self {
        self.mul(self)
    }

    /// `self^exponent` by square-and-multiply. The exponent's bits decide
    /// branches, so it must be public; `self` may be secret.
    pub(crate) fn pow_public(&self, exponent: &[u64; N]) -> Self {
        let mut acc = Self::ONE;
        let mut started = false;
        for limb in exponent.iter().rev() {
            for bit in (0..64).rev() {
                if started {
                    acc = acc.square();
                }
                if (limb >> bit) & 1 == 1 {
                    acc = acc.mul(self);
                    started = true;
                }
            }
        }
        acc
    }

    /// The inverse by Fermat's little theorem, `self^(M - 2)`. Zero maps to
    /// zero. Constant time in `self`.
    pub(crate) fn invert(&self) -> Self {
        self.pow_public(&M::M_MINUS_2)
    }
}

impl<M: Modulus<N>, const N: usize> ConditionallySelectable for Residue<M, N> {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut limbs = [0; N];
        for ((out, a), b) in limbs.iter_mut().zip(&a.limbs).zip(&b.limbs) {
            *out = u64::conditional_select(a, b, choice);
        }
        Self::from_montgomery(limbs)
    }
}

impl<M, const N: usize> ConstantTimeEq for Residue<M, N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.limbs.ct_eq(&other.limbs)
    }
}

impl<M, const N: usize> Zeroize for Residue<M, N> {
    fn zeroize(&mut self) {
        self.limbs.zeroize();
    }
}

#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = u128::from(a) + u128::from(b) + u128::from(carry);
    (wide as u64, (wide >> 64) as u64)
}

#[inline(always)]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let wide = u128::from(a).wrapping_sub(u128::from(b) + u128::from(borrow));
    (wide as u64, (wide >> 127) as u64)
}

#[inline(always)]
fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = u128::from(acc) + u128::from(a) * u128::from(b) + u128::from(carry);
    (wide as u64, (wide >> 64) as u64)
}

fn add_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0; N];
    let mut carry = 0;
    for ((out, &a), &b) in out.iter_mut().zip(a).zip(b) {
        (*out, carry) = adc(a, b, carry);
    }
    (out, carry)
}

fn sub_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0; N];
    let mut borrow = 0;
    for ((out, &a), &b) in out.iter_mut().zip(a).zip(b) {
        (*out, borrow) = sbb(a, b, borrow);
    }
    (out, borrow)
}

/// Reduces `high * 2^(64 N) + x`, known to be below `2 m`, into `[0, m)`.
fn sub_if_at_least<const N: usize>(x: &[u64; N], high: u64, m: &[u64; N]) -> [u64; N] {
    let (difference, borrow) = sub_limbs(x, m);
    let (_, borrow) = sbb(high, 0, borrow);
    let keep = Choice::from(u8::from(borrow == 1));
    let mut out = [0; N];
    for ((out, d), x) in out.iter_mut().zip(&difference).zip(x) {
        *out = u64::conditional_select(d, x, keep);
    }
    out
}

/// Montgomery multiplication `a b R^-1 mod m` for `a, b < m`, by the coarsely
/// integrated operand scanning method (Koc, Acar, and Kaliski, "Analyzing and
/// comparing Montgomery multiplication algorithms", IEEE Micro, 1996).
fn mont_mul<const N: usize>(a: &[u64; N], b: &[u64; N], m: &[u64; N], inv: u64) -> [u64; N] {
    let mut t = [0u64; N];
    let mut t_high = 0u64;
    for &b_i in b {
        let mut carry = 0;
        for (t_j, &a_j) in t.iter_mut().zip(a) {
            (*t_j, carry) = mac(*t_j, a_j, b_i, carry);
        }
        let (sum, top) = adc(t_high, carry, 0);
        t_high = sum;

        let q = t[0].wrapping_mul(inv);
        let (_, mut carry) = mac(t[0], q, m[0], 0);
        for j in 1..N {
            (t[j - 1], carry) = mac(t[j], q, m[j], carry);
        }
        let (sum, carry) = adc(t_high, carry, 0);
        t[N - 1] = sum;
        t_high = top + carry;
    }
    sub_if_at_least(&t, t_high, m)
}

/// Reads up to `8 N` big-endian bytes into little-endian limbs.
fn read_be_bytes<const N: usize>(bytes: &[u8], limbs: &mut [u64; N]) {
    limbs.fill(0);
    for (limb, chunk) in limbs.iter_mut().zip(bytes.rchunks(8)) {
        *limb = chunk
            .iter()
            .fold(0, |acc, &byte| (acc << 8) | u64::from(byte));
    }
}

/// Whether `x < m`, from the borrow of `x - m` alone.
fn is_below<const N: usize>(x: &[u64; N], m: &[u64; N]) -> Choice {
    let mut borrow = 0;
    for (&x, &m) in x.iter().zip(m) {
        (_, borrow) = sbb(x, m, borrow);
    }
    Choice::from(u8::from(borrow == 1))
}

/// Writes little-endian limbs as big-endian bytes, filling all of `out`.
fn limbs_to_be_bytes<const N: usize>(limbs: &[u64; N], out: &mut [u8]) {
    out.fill(0);
    for (chunk, &limb) in out.rchunks_mut(8).zip(limbs) {
        for (shift, byte) in chunk.iter_mut().rev().enumerate() {
            *byte = (limb >> (8 * shift)) as u8;
        }
    }
}

const fn one<const N: usize>() -> [u64; N] {
    let mut x = [0; N];
    x[0] = 1;
    x
}

/// `-m0^-1 mod 2^64` by Newton iteration; each step doubles the correct bits.
const fn neg_inverse_mod_2_64(m0: u64) -> u64 {
    let mut inverse: u64 = 1;
    let mut step = 0;
    while step < 6 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inverse)));
        step += 1;
    }
    inverse.wrapping_neg()
}

/// `x 2^shift mod m` for `x < m`, one doubling at a time. Compile time only.
pub(crate) const fn shl_mod<const N: usize>(
    mut x: [u64; N],
    m: &[u64; N],
    shift: usize,
) -> [u64; N] {
    let mut round = 0;
    while round < shift {
        let mut carry = 0;
        let mut i = 0;
        while i < N {
            let next = x[i] >> 63;
            x[i] = (x[i] << 1) | carry;
            carry = next;
            i += 1;
        }
        if carry == 1 || !less_than(&x, m) {
            let mut borrow = 0;
            let mut i = 0;
            while i < N {
                let wide = (x[i] as u128).wrapping_sub(m[i] as u128 + borrow as u128);
                x[i] = wide as u64;
                borrow = (wide >> 127) as u64;
                i += 1;
            }
        }
        round += 1;
    }
    x
}

const fn less_than<const N: usize>(a: &[u64; N], b: &[u64; N]) -> bool {
    let mut i = N;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `x - small` for `x >= small`. Compile time only.
pub(crate) const fn sub_small<const N: usize>(mut x: [u64; N], small: u64) -> [u64; N] {
    let mut borrow = small;
    let mut i = 0;
    while i < N {
        let (value, under) = x[i].overflowing_sub(borrow);
        x[i] = value;
        borrow = under as u64;
        i += 1;
    }
    x
}

/// `(m + 1) / 4`, which is `(m >> 2) + 1` for `m = 3 mod 4`: raising a square
/// to this power gives a square root. Compile time only.
pub(crate) const fn sqrt_exponent<const N: usize>(m: &[u64; N]) -> [u64; N] {
    let mut x = [0; N];
    let mut i = 0;
    while i < N {
        x[i] = m[i] >> 2;
        if i + 1 < N {
            x[i] |= m[i + 1] << 62;
        }
        i += 1;
    }
    let mut carry = 1;
    let mut i = 0;
    while i < N {
        let (value, over) = x[i].overflowing_add(carry);
        x[i] = value;
        carry = over as u64;
        i += 1;
    }
    x
}

/// The number of significant bits in `m`. Compile time only.
pub(crate) const fn bit_length<const N: usize>(m: &[u64; N]) -> usize {
    let mut i = N;
    while i > 0 {
        i -= 1;
        if m[i] != 0 {
            return 64 * i + (64 - m[i].leading_zeros() as usize);
        }
    }
    0
}

/// Parses big-endian hex (as printed in SP 800-186) into little-endian limbs.
/// Compile time only: a malformed literal stops the build.
pub(crate) const fn limbs_from_hex<const N: usize>(hex: &str) -> [u64; N] {
    let digits = hex.as_bytes();
    assert!(digits.len() <= 16 * N, "hex literal too long");
    let mut limbs = [0; N];
    let mut position = 0;
    while position < digits.len() {
        let digit = digits[digits.len() - 1 - position];
        let value = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => panic!("not a hex digit"),
        };
        limbs[position / 16] |= (value as u64) << (4 * (position % 16));
        position += 1;
    }
    limbs
}

#[cfg(test)]
mod tests {
    use super::super::curves::{P256Field, P256Order, P384Field, P384Order, P521Field, P521Order};
    use super::{Modulus, Residue, limbs_from_hex};

    type Fe = Residue<P256Field, 4>;
    type Fe521 = Residue<P521Field, 9>;

    fn fe(hex: &str) -> Fe {
        Fe::from_canonical(&limbs_from_hex(hex))
    }

    fn canonical(x: Fe) -> [u64; 4] {
        x.canonical()
    }

    #[test]
    fn moduli_have_their_standard_bit_lengths() {
        let bits = [
            P256Field::BITS,
            P256Order::BITS,
            P384Field::BITS,
            P384Order::BITS,
            P521Field::BITS,
            P521Order::BITS,
        ];
        assert_eq!(bits, [256, 256, 384, 384, 521, 521]);
    }

    #[test]
    fn neg_inverse_satisfies_montgomery_identity() {
        assert_eq!(P256Field::M[0].wrapping_mul(P256Field::INV), u64::MAX);
    }

    #[test]
    fn one_round_trips_through_montgomery_form() {
        assert_eq!(canonical(Fe::ONE), [1, 0, 0, 0]);
    }

    #[test]
    fn p_minus_one_plus_one_wraps_to_zero() {
        let p_minus_one = fe("ffffffff00000001000000000000000000000000fffffffffffffffffffffffe");
        assert_eq!(canonical(p_minus_one.add(&Fe::ONE)), [0; 4]);
    }

    #[test]
    fn zero_minus_one_is_p_minus_one() {
        let expected =
            limbs_from_hex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffe");
        assert_eq!(canonical(Fe::ZERO.sub(&Fe::ONE)), expected);
    }

    #[test]
    fn p_minus_one_squared_is_one() {
        let p_minus_one = Fe::ZERO.sub(&Fe::ONE);
        assert_eq!(canonical(p_minus_one.square()), [1, 0, 0, 0]);
    }

    #[test]
    fn product_matches_known_value() {
        let a = fe("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
        let b = fe("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
        let expected =
            limbs_from_hex("823cd15f6dd3c71933565064513a6b2bd183e554c6a08622f713ebbbface98be");
        assert_eq!(canonical(a.mul(&b)), expected);
    }

    #[test]
    fn inverse_times_value_is_one() {
        let a = fe("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
        assert_eq!(canonical(a.mul(&a.invert())), [1, 0, 0, 0]);
    }

    #[test]
    fn inverse_of_zero_is_zero() {
        assert_eq!(canonical(Fe::ZERO.invert()), [0; 4]);
    }

    #[test]
    fn p521_inverse_times_value_is_one() {
        let a = Fe521::from_canonical(&limbs_from_hex(
            "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        ));
        let mut one = [0u64; 9];
        one[0] = 1;
        assert_eq!(a.mul(&a.invert()).canonical(), one);
    }

    #[test]
    fn from_be_bytes_rejects_the_modulus() {
        let mut bytes = [0u8; 32];
        Fe::ZERO.sub(&Fe::ONE).write_be_bytes(&mut bytes);
        bytes[31] += 1;
        assert!(bool::from(Fe::from_be_bytes(&bytes).is_none()));
    }

    #[test]
    fn from_be_bytes_accepts_modulus_minus_one() {
        let mut bytes = [0u8; 32];
        Fe::ZERO.sub(&Fe::ONE).write_be_bytes(&mut bytes);
        assert!(bool::from(Fe::from_be_bytes(&bytes).is_some()));
    }

    #[test]
    fn bytes_round_trip() {
        let hex = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
        let mut bytes = [0u8; 32];
        fe(hex).write_be_bytes(&mut bytes);
        let again = Fe::from_be_bytes(&bytes).unwrap();
        assert_eq!(canonical(again), limbs_from_hex(hex));
    }
}
