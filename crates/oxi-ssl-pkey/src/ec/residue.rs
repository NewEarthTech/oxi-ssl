//! Arithmetic modulo an odd prime held in `N` 64-bit limbs, in Montgomery
//! form. Field elements (modulo p) and scalars (modulo n) are both
//! [`Residue`]s; a zero-sized [`Modulus`] marker picks the prime.
//!
//! Every operation runs in time that depends only on `N`: no branch, index, or
//! loop bound depends on a value. Selections go through `subtle`. The two
//! exceptions are [`Residue::pow_public`], whose exponent is a public
//! constant, and [`Residue::invert_public`], which takes only public values.
//!
//! A modulus may keep its residues loosely reduced, anywhere below
//! `2^(64 N)`, with arithmetic of its own ([`Modulus::add`] and the rest);
//! every comparison and every output then reduces them first
//! ([`Modulus::canonicalize`]). P-256's field does (`p256`).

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

    /// Montgomery reduction of a low half alone: `(t + Q M) / R` for the
    /// `Q < R` that makes the sum a multiple of `R`, which is at most `M`.
    /// A prime of special form overrides the generic rounds with its own.
    #[inline(always)]
    fn reduce_low(t: [u64; N]) -> [u64; N] {
        reduce_low::<Self, N>(t)
    }

    /// `a + b`. The arithmetic below keeps residues in `[0, M)`; a modulus
    /// that overrides it with looser bounds overrides
    /// [`Modulus::canonicalize`] too.
    #[inline(always)]
    fn add(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (sum, carry) = add_limbs(a, b);
        sub_if_at_least::<Self, N>(&sum, carry)
    }

    /// `a - b`.
    #[inline(always)]
    fn sub(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (difference, borrow) = sub_limbs(a, b);
        let wrapped = Choice::from(u8::from(borrow));
        let mut correction = [0; N];
        for (c, &m) in correction.iter_mut().zip(&Self::M) {
            *c = u64::conditional_select(&0, &m, wrapped);
        }
        add_limbs(&difference, &correction).0
    }

    /// `a 2^bits`, for `bits` from 1 to 3, by doubling.
    #[inline(always)]
    fn shl(a: &[u64; N], bits: u32) -> [u64; N] {
        let mut x = *a;
        for _ in 0..bits {
            x = Self::add(&x, &x);
        }
        x
    }

    /// The Montgomery product `a b R^-1`.
    #[inline(always)]
    fn mul(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        mont_mul::<Self, N>(a, b)
    }

    /// The Montgomery square `a^2 R^-1`.
    #[inline(always)]
    fn square(a: &[u64; N]) -> [u64; N] {
        mont_square::<Self, N>(a)
    }

    /// `a^(M - 2)`, the inverse by Fermat's little theorem, by sliding
    /// windows ([`Residue::pow_public`]); a prime with a short addition
    /// chain for `M - 2` overrides it. Zero maps to zero.
    fn invert(a: &[u64; N]) -> [u64; N] {
        Residue::<Self, N>::from_montgomery(*a)
            .pow_public(&Self::M_MINUS_2)
            .limbs
    }

    /// The residue in `[0, M)` equal to `x`, for limbs the arithmetic above
    /// returned.
    #[inline(always)]
    fn canonicalize(x: &[u64; N]) -> [u64; N] {
        *x
    }
}

/// A value modulo `M`, kept in Montgomery form (`a R mod M`), in `[0, M)`
/// unless the modulus keeps its residues loosely reduced
/// ([`Modulus::canonicalize`]).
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
        Self::from_montgomery(mont_mul::<M, N>(x, &M::R2))
    }

    /// The value of canonical limbs, least significant first, or None when
    /// it is `M` or more.
    pub(crate) fn from_limbs(x: &[u64; N]) -> CtOption<Self> {
        CtOption::new(Self::from_canonical(x), is_below(x, &M::M))
    }

    /// The canonical value in `[0, M)`, least significant limb first.
    pub(crate) fn canonical(&self) -> [u64; N] {
        mont_mul::<M, N>(&M::canonicalize(&self.limbs), &one())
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
        self.limbs = mont_mul::<M, N>(&self.limbs, &M::R2);
        below
    }

    /// Parses a big-endian integer below `2 M` and reduces it modulo `M`.
    pub(crate) fn from_be_bytes_reduced(bytes: &[u8]) -> Self {
        let mut x = [0; N];
        read_be_bytes(bytes, &mut x);
        Self::from_canonical(&sub_if_at_least::<M, N>(&x, false))
    }

    /// Writes the canonical value big-endian into `out`, which must hold the
    /// value; leading bytes beyond `8 N` are zero.
    pub(crate) fn write_be_bytes(&self, out: &mut [u8]) {
        let mut x = self.canonical();
        limbs_to_be_bytes(&x, out);
        x.zeroize();
    }

    pub(crate) fn is_zero(&self) -> Choice {
        M::canonicalize(&self.limbs).ct_eq(&[0; N])
    }

    /// Whether the value is zero, in variable time, for public values: zero
    /// is the limbs of 0 or, for a modulus whose residues stay below
    /// `2^(64 N) < 2 M`, of `M`.
    pub(crate) fn is_zero_vartime(&self) -> bool {
        self.limbs == [0; N] || self.limbs == M::M
    }

    /// Whether the canonical value is above `(M - 1) / 2`.
    pub(crate) fn is_above_half(&self) -> Choice {
        let mut half = M::M;
        shift_right(&mut half, false);
        let mut value = self.canonical();
        let above = is_below(&half, &value);
        value.zeroize();
        above
    }

    /// Whether the canonical value is odd.
    pub(crate) fn is_odd(&self) -> Choice {
        let low = self.canonical()[0] & 1;
        Choice::from(u8::from(low == 1))
    }

    #[inline(always)]
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        Self::from_montgomery(M::add(&self.limbs, &rhs.limbs))
    }

    #[inline(always)]
    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        Self::from_montgomery(M::sub(&self.limbs, &rhs.limbs))
    }

    #[inline(always)]
    pub(crate) fn double(&self) -> Self {
        Self::from_montgomery(M::shl(&self.limbs, 1))
    }

    /// `2^bits self`, for `bits` from 1 to 3.
    #[inline(always)]
    pub(crate) fn mul_pow2(&self, bits: u32) -> Self {
        Self::from_montgomery(M::shl(&self.limbs, bits))
    }

    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline(always)]
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        Self::from_montgomery(M::mul(&self.limbs, &rhs.limbs))
    }

    #[inline(always)]
    pub(crate) fn square(&self) -> Self {
        Self::from_montgomery(M::square(&self.limbs))
    }

    /// `self^exponent` by sliding windows of up to five bits over the odd
    /// powers `self, self^3, ..., self^31` (Menezes, van Oorschot, and
    /// Vanstone, Handbook of Applied Cryptography, 1996, algorithm 14.85).
    /// The exponent's bits decide branches and table positions, so it must be
    /// public; `self` may be secret, and the table of its powers is wiped.
    pub(crate) fn pow_public(&self, exponent: &[u64; N]) -> Self {
        let bit = |i: usize| (exponent[i / 64] >> (i % 64)) & 1 == 1;
        let mut odd = [*self; 16];
        let mut square = self.square();
        for i in 1..odd.len() {
            odd[i] = odd[i - 1].mul(&square);
        }
        let mut acc = Self::ONE;
        let mut started = false;
        let mut i = 64 * N;
        while i > 0 {
            if !bit(i - 1) {
                if started {
                    acc = acc.square();
                }
                i -= 1;
                continue;
            }
            let mut low = i.saturating_sub(5);
            while !bit(low) {
                low += 1;
            }
            let mut window = 0;
            for j in (low..i).rev() {
                window = (window << 1) | usize::from(bit(j));
                if started {
                    acc = acc.square();
                }
            }
            acc = if started {
                acc.mul(&odd[window >> 1])
            } else {
                odd[window >> 1]
            };
            started = true;
            i = low;
        }
        odd.zeroize();
        square.zeroize();
        acc
    }

    /// The inverse of a public value, by the binary extended Euclidean
    /// algorithm (Hankerson, Menezes, and Vanstone, "Guide to Elliptic Curve
    /// Cryptography", 2004, algorithm 2.22). Its branches and loop counts
    /// follow the value, so it takes only public inputs: ECDSA verification
    /// inverts `s` with it. Zero maps to zero.
    pub(crate) fn invert_public(&self) -> Self {
        let mut u = self.canonical();
        if u == [0; N] {
            return Self::ZERO;
        }
        let mut v = M::M;
        let (mut x1, mut x2) = (one::<N>(), [0u64; N]);
        let unit = one::<N>();
        while u != unit && v != unit {
            while u[0] & 1 == 0 {
                shift_right(&mut u, false);
                halve::<M, N>(&mut x1);
            }
            while v[0] & 1 == 0 {
                shift_right(&mut v, false);
                halve::<M, N>(&mut x2);
            }
            if is_below(&u, &v).into() {
                v = sub_limbs(&v, &u).0;
                x2 = sub_mod::<M, N>(&x2, &x1);
            } else {
                u = sub_limbs(&u, &v).0;
                x1 = sub_mod::<M, N>(&x1, &x2);
            }
        }
        Self::from_canonical(if u == unit { &x1 } else { &x2 })
    }

    /// The inverse by Fermat's little theorem, `self^(M - 2)`. Zero maps to
    /// zero. Constant time in `self`.
    pub(crate) fn invert(&self) -> Self {
        Self::from_montgomery(M::invert(&self.limbs))
    }

    /// ORs the limbs of `other` under `mask` into `self`: starting from
    /// zero, with a mask of all ones for one entry of a table and zero for
    /// the others, a read of that entry that reads them all.
    #[inline(always)]
    pub(crate) fn or_masked(&mut self, other: &Self, mask: u64) {
        for (limb, &other) in self.limbs.iter_mut().zip(&other.limbs) {
            *limb |= other & mask;
        }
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

impl<M: Modulus<N>, const N: usize> ConstantTimeEq for Residue<M, N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        M::canonicalize(&self.limbs).ct_eq(&M::canonicalize(&other.limbs))
    }
}

impl<M, const N: usize> Zeroize for Residue<M, N> {
    fn zeroize(&mut self) {
        self.limbs.zeroize();
    }
}

#[inline(always)]
pub(crate) fn adc(a: u64, b: u64, carry: bool) -> (u64, bool) {
    a.carrying_add(b, carry)
}

#[inline(always)]
pub(super) fn sbb(a: u64, b: u64, borrow: bool) -> (u64, bool) {
    a.borrowing_sub(b, borrow)
}

/// `acc + a b + carry` as its low and high words.
#[inline(always)]
fn mac(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    a.carrying_mul_add(b, carry, acc)
}

fn add_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], bool) {
    let mut out = [0; N];
    let mut carry = false;
    for ((out, &a), &b) in out.iter_mut().zip(a).zip(b) {
        (*out, carry) = adc(a, b, carry);
    }
    (out, carry)
}

fn sub_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], bool) {
    let mut out = [0; N];
    let mut borrow = false;
    for ((out, &a), &b) in out.iter_mut().zip(a).zip(b) {
        (*out, borrow) = sbb(a, b, borrow);
    }
    (out, borrow)
}

/// Reduces `high * 2^(64 N) + x`, known to be below `2 M`, into `[0, M)`.
#[inline(always)]
fn sub_if_at_least<M: Modulus<N>, const N: usize>(x: &[u64; N], high: bool) -> [u64; N] {
    let (difference, borrow) = sub_limbs(x, &M::M);
    let (_, borrow) = u64::from(high).borrowing_sub(0, borrow);
    let keep = Choice::from(u8::from(borrow));
    let mut out = [0; N];
    for ((out, d), x) in out.iter_mut().zip(&difference).zip(x) {
        *out = u64::conditional_select(d, x, keep);
    }
    out
}

/// Montgomery multiplication `a b R^-1 mod M` for `a, b < M`.
#[inline(always)]
fn mont_mul<M: Modulus<N>, const N: usize>(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
    let (low, high) = mul_wide(a, b);
    mont_finish::<M, N>(low, &high)
}

/// Montgomery squaring, `a^2 R^-1 mod M` for `a < M`.
#[inline(always)]
fn mont_square<M: Modulus<N>, const N: usize>(a: &[u64; N]) -> [u64; N] {
    let (low, high) = square_wide(a);
    mont_finish::<M, N>(low, &high)
}

/// `(high R + low) R^-1 mod M` for a product `high R + low` of two values
/// below `M`. Montgomery reduction of the low half alone gives
/// `(low + Q M) / R`, at most `M`, and `high` is below `M`, so their sum is
/// below `2 M` and one conditional subtraction finishes.
#[inline(always)]
fn mont_finish<M: Modulus<N>, const N: usize>(low: [u64; N], high: &[u64; N]) -> [u64; N] {
    let reduced = M::reduce_low(low);
    let (sum, carry) = add_limbs(&reduced, high);
    sub_if_at_least::<M, N>(&sum, carry)
}

/// `(low + Q M) / R` with `Q < R` chosen so that `R` divides the sum: one
/// limb of `Q` per round, each round clearing the lowest limb and shifting
/// down by one (Montgomery, "Modular multiplication without trial division",
/// Mathematics of Computation, 1985).
#[inline(always)]
pub(crate) fn reduce_low<M: Modulus<N>, const N: usize>(mut t: [u64; N]) -> [u64; N] {
    for _ in 0..N {
        let q = t[0].wrapping_mul(M::INV);
        let (_, mut carry) = mac(t[0], q, M::M[0], 0);
        for j in 1..N {
            (t[j - 1], carry) = mac(t[j], q, M::M[j], carry);
        }
        t[N - 1] = carry;
    }
    t
}

/// The limb at position `k` of a `2 N`-limb value held as two halves.
#[inline(always)]
fn limb<'a, const N: usize>(
    low: &'a mut [u64; N],
    high: &'a mut [u64; N],
    k: usize,
) -> &'a mut u64 {
    if k < N { &mut low[k] } else { &mut high[k - N] }
}

/// The full product `a b` as its low and high halves, row by row.
#[inline(always)]
pub(super) fn mul_wide<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], [u64; N]) {
    let (mut low, mut high) = ([0u64; N], [0u64; N]);
    for (i, &b_i) in b.iter().enumerate() {
        let mut carry = 0;
        for (j, &a_j) in a.iter().enumerate() {
            let slot = limb(&mut low, &mut high, i + j);
            (*slot, carry) = mac(*slot, a_j, b_i, carry);
        }
        high[i] = carry;
    }
    (low, high)
}

/// The full square `a^2`: each cross product `a_i a_j` with `i < j` once,
/// doubled, plus the diagonal squares.
#[inline(always)]
pub(super) fn square_wide<const N: usize>(a: &[u64; N]) -> ([u64; N], [u64; N]) {
    let (mut low, mut high) = ([0u64; N], [0u64; N]);
    for i in 0..N {
        let mut carry = 0;
        for j in i + 1..N {
            let slot = limb(&mut low, &mut high, i + j);
            (*slot, carry) = mac(*slot, a[i], a[j], carry);
        }
        *limb(&mut low, &mut high, i + N) = carry;
    }
    let mut shifted_out = 0;
    for k in 0..2 * N {
        let slot = limb(&mut low, &mut high, k);
        let next = *slot >> 63;
        *slot = (*slot << 1) | shifted_out;
        shifted_out = next;
    }
    let mut carry = false;
    for (i, &a_i) in a.iter().enumerate() {
        let square = u128::from(a_i) * u128::from(a_i);
        let slot = limb(&mut low, &mut high, 2 * i);
        (*slot, carry) = adc(*slot, square as u64, carry);
        let slot = limb(&mut low, &mut high, 2 * i + 1);
        (*slot, carry) = adc(*slot, (square >> 64) as u64, carry);
    }
    (low, high)
}

/// Shifts `x` right by one bit, bringing `top` in as the highest bit.
fn shift_right<const N: usize>(x: &mut [u64; N], top: bool) {
    let mut above = u64::from(top);
    for limb in x.iter_mut().rev() {
        let low = *limb & 1;
        *limb = (*limb >> 1) | (above << 63);
        above = low;
    }
}

/// `x / 2 mod M` for `x < M`, in variable time.
fn halve<M: Modulus<N>, const N: usize>(x: &mut [u64; N]) {
    if x[0] & 1 == 0 {
        shift_right(x, false);
    } else {
        let (sum, carry) = add_limbs(x, &M::M);
        *x = sum;
        shift_right(x, carry);
    }
}

/// `a - b mod M` for `a, b < M`, in variable time.
fn sub_mod<M: Modulus<N>, const N: usize>(a: &[u64; N], b: &[u64; N]) -> [u64; N] {
    let (difference, borrow) = sub_limbs(a, b);
    if borrow {
        add_limbs(&difference, &M::M).0
    } else {
        difference
    }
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
pub(super) fn is_below<const N: usize>(x: &[u64; N], m: &[u64; N]) -> Choice {
    let mut borrow = false;
    for (&x, &m) in x.iter().zip(m) {
        (_, borrow) = sbb(x, m, borrow);
    }
    Choice::from(u8::from(borrow))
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

    fn public_inverse_matches_fermat<M: Modulus<N>, const N: usize>() {
        let mut x = Residue::<M, N>::ONE;
        let step = Residue::<M, N>::ONE
            .double()
            .double()
            .add(&Residue::<M, N>::ONE);
        for _ in 0..200 {
            assert_eq!(x.invert_public().canonical(), x.invert().canonical());
            assert_eq!(
                x.neg().invert_public().canonical(),
                x.neg().invert().canonical()
            );
            x = x.mul(&step).add(&Residue::<M, N>::ONE);
        }
        assert_eq!(Residue::<M, N>::ZERO.invert_public().canonical(), [0; N]);
    }

    #[test]
    fn public_inverse_matches_fermat_on_every_modulus() {
        public_inverse_matches_fermat::<P256Field, 4>();
        public_inverse_matches_fermat::<P256Order, 4>();
        public_inverse_matches_fermat::<P384Field, 6>();
        public_inverse_matches_fermat::<P384Order, 6>();
        public_inverse_matches_fermat::<P521Field, 9>();
        public_inverse_matches_fermat::<P521Order, 9>();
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
