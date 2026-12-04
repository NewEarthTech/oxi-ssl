//! Constant-time GCD and modular inversion.
//!
//! The core is the optimized binary GCD of Pornin, "Optimized Binary GCD for
//! Modular Inversion" (2020), Algorithm 2, with `k = 32`. Each outer step
//! runs 31 iterations of the binary GCD on 64-bit approximations of `a` and
//! `b` (their top 33 and low 31 bits), collecting the update factors, then
//! applies those factors to the full values. The coefficients `u` and `v`
//! are divided by `2^31` modulo `m` at every step, Montgomery style, so the
//! final `v` needs no correction.
//!
//! Every step runs a fixed number of times that depends on the widths of
//! the operands only.

use alloc::vec;
use alloc::vec::Vec;

use subtle::{Choice, ConstantTimeEq, CtOption};
use zeroize::Zeroize;

use crate::limb;
use crate::{Modulus, Uint};

/// Inner iterations per outer step.
const INNER: u32 = 31;
const LOW_MASK: u64 = (1 << INNER) - 1;

/// The coefficient pair `(u, v)` kept modulo an odd `m` for inversion.
struct Coefficients<'a> {
    u: Vec<u64>,
    v: Vec<u64>,
    m: &'a [u64],
    m0inv: u64,
}

impl Uint {
    /// `self^-1 mod m`, when `self` and `m` are coprime and `m > 1`.
    ///
    /// For odd `m` the time depends on the widths of `self` and `m` only.
    /// For even `m`, `self` must be odd, and the parity of each operand and
    /// whether `self` is 1 show in the timing; the result is computed as
    /// `(1 + (self - t) m) / self` with `t = m^-1 mod self`, which needs
    /// only an odd-modulus inverse and an exact division.
    pub fn inv_mod(&self, m: &Uint) -> CtOption<Uint> {
        let width = m.nlimbs();
        let none = || CtOption::new(Uint::zero(width), Choice::from(0));
        if bool::from(m.is_odd()) {
            return inv_mod_odd(self, m);
        }
        if !bool::from(self.is_odd()) {
            return none();
        }
        let x = self;
        let Ok(x_modulus) = Modulus::new(x) else {
            // x is 1, its own inverse modulo any m > 1.
            let m_gt_one = subtle::ConstantTimeGreater::ct_gt(m, &Uint::one(1));
            return CtOption::new(Uint::one(width), m_gt_one);
        };
        let m_mod_x = x_modulus.reduce(m);
        let t = inv_mod_odd(&m_mod_x, x);
        let is_some = t.is_some();
        let t = Option::from(t).unwrap_or_else(|| Uint::zero(x.nlimbs()));
        let mut k = x.clone();
        k.sub_assign(&t);
        let mut numerator = k.mul(m);
        numerator.add_assign(&Uint::one(1));
        let quotient = div_exact(numerator.as_limbs(), x.as_limbs());
        let result = Uint::from_limbs(quotient)
            .resize(width)
            .unwrap_or_else(|_| Uint::zero(width));
        CtOption::new(result, is_some & !m.is_zero())
    }

    /// The greatest common divisor, at the wider operand's width;
    /// `gcd(0, 0) = 0`.
    pub fn gcd(&self, rhs: &Uint) -> Uint {
        let (odd, shift) = gcd_parts(self, rhs);
        let mut g = odd;
        limb::shl_secret(&mut g, shift);
        let mut out = Uint::from_limbs(g);
        out.conditional_assign(&widen(rhs, out.nlimbs()), self.is_zero());
        out.conditional_assign(&widen(self, out.nlimbs()), rhs.is_zero());
        out
    }

    /// The least common multiple, in `self.nlimbs() + rhs.nlimbs()` limbs;
    /// 0 when either operand is 0.
    pub fn lcm(&self, rhs: &Uint) -> Uint {
        let width = self.nlimbs().max(rhs.nlimbs());
        let (odd, shift) = gcd_parts(self, rhs);
        let mut a = widen(self, width).as_limbs().to_vec();
        limb::shr_secret(&mut a, shift);
        let quotient = div_exact(&a, &odd);
        a.zeroize();
        let quotient = Uint::from_limbs(quotient)
            .resize(self.nlimbs())
            .unwrap_or_else(|_| Uint::zero(1));
        let product = quotient.mul(rhs);
        let zero = Uint::zero(product.nlimbs());
        product.select(&zero, self.is_zero() | rhs.is_zero())
    }
}

/// `x^-1 mod m` for odd `m`.
fn inv_mod_odd(x: &Uint, m: &Uint) -> CtOption<Uint> {
    let width = x.nlimbs().max(m.nlimbs());
    let mut a = widen(x, width).as_limbs().to_vec();
    let mut b = widen(m, width).as_limbs().to_vec();
    let mut coefficients = Coefficients {
        u: Uint::one(m.nlimbs()).as_limbs().to_vec(),
        v: vec![0; m.nlimbs()],
        m: m.as_limbs(),
        m0inv: limb::neg_inv64(m.as_limbs().first().copied().unwrap_or(1)),
    };
    run(&mut a, &mut b, Some(&mut coefficients));
    let one = Uint::one(width);
    let invertible =
        limb::eq(&b, one.as_limbs()) & limb::choice(limb::is_zero(&a)) & !m.ct_eq(&Uint::one(1));
    a.zeroize();
    b.zeroize();
    coefficients.u.zeroize();
    let v = core::mem::take(&mut coefficients.v);
    CtOption::new(Uint::from_limbs(v), invertible)
}

/// `gcd(x, y)` split as `(g, s)` with `g` odd (or 0) and `gcd = g 2^s`.
fn gcd_parts(x: &Uint, y: &Uint) -> (Vec<u64>, u64) {
    let width = x.nlimbs().max(y.nlimbs());
    let mut a = widen(x, width).as_limbs().to_vec();
    let mut b = widen(y, width).as_limbs().to_vec();
    let both: Vec<u64> = a.iter().zip(&b).map(|(p, q)| p | q).collect();
    let shift = trailing_zeros(&both).min(64 * width as u64 - 1);
    limb::shr_secret(&mut a, shift);
    limb::shr_secret(&mut b, shift);
    let b_even = !limb::choice(b.first().copied().unwrap_or(0));
    limb::cond_swap(&mut a, &mut b, b_even);
    run(&mut a, &mut b, None);
    a.zeroize();
    (b, shift)
}

/// The binary GCD of `a` and odd `b` (equal widths). Leaves `a = 0` and
/// `b = gcd`; with coefficients, keeps `a = u y` and `b = v y` modulo `m`
/// for the original `a = y`.
fn run(a: &mut [u64], b: &mut [u64], mut coefficients: Option<&mut Coefficients<'_>>) {
    let width = a.len();
    // Each inner iteration shortens len(a) + len(b) by at least one bit
    // until a = 0, and they start at no more than 128 width bits together.
    // One outer step more than that bound is a margin.
    let outer = (128 * width - 1).div_ceil(INNER as usize) + 1;
    let mut next_a = vec![0u64; width];
    let mut next_b = vec![0u64; width];
    for _ in 0..outer {
        let (approx_a, approx_b) = approximations(a, b);
        let [mut f0, mut g0, mut f1, mut g1] = inner(approx_a, approx_b);
        let negative_a = combine_shift(&mut next_a, a, b, f0, g0);
        let negative_b = combine_shift(&mut next_b, a, b, f1, g1);
        limb::cond_negate(&mut next_a, negative_a);
        limb::cond_negate(&mut next_b, negative_b);
        (f0, g0) = negate_pair(f0, g0, negative_a);
        (f1, g1) = negate_pair(f1, g1, negative_b);
        a.copy_from_slice(&next_a);
        b.copy_from_slice(&next_b);
        if let Some(c) = coefficients.as_deref_mut() {
            let u = combine_mod(&c.u, &c.v, f0, g0, c.m, c.m0inv);
            let v = combine_mod(&c.u, &c.v, f1, g1, c.m, c.m0inv);
            c.u.zeroize();
            c.v.zeroize();
            c.u = u;
            c.v = v;
        }
    }
    next_a.zeroize();
    next_b.zeroize();
}

/// 64-bit stand-ins for `a` and `b`: the low 31 bits of each, below the 33
/// bits of each that start 33 bits under the top of the longer one (or
/// under bit 64, if both are shorter).
fn approximations(a: &[u64], b: &[u64]) -> (u64, u64) {
    let mut length = 0u64;
    for (index, (&x, &y)) in a.iter().zip(b).enumerate() {
        let word = x | y;
        let here = 64 * index as u64 + limb::word_bits(word);
        length = select(limb::nonzero(word), here, length);
    }
    let short = limb::sbb(length, 64, 0).1;
    let length = select(short, 64, length);
    let shift = length - 33;
    let top_a = extract(a, shift);
    let top_b = extract(b, shift);
    let low = |words: &[u64]| words.first().copied().unwrap_or(0) & LOW_MASK;
    ((top_a << INNER) | low(a), (top_b << INNER) | low(b))
}

/// The 64 bits of `words` starting at a secret bit position.
fn extract(words: &[u64], shift: u64) -> u64 {
    let index = shift / 64;
    let bit = shift % 64;
    let (mut low, mut high) = (0u64, 0u64);
    for (i, &word) in words.iter().enumerate() {
        let i = i as u64;
        low |= word & limb::mask(1 ^ limb::nonzero(i ^ index));
        high |= word & limb::mask(1 ^ limb::nonzero(i ^ (index + 1)));
    }
    (low >> bit) | ((high << 1) << (63 - bit))
}

/// 31 iterations of the binary GCD on the approximations; returns the
/// update factors `[f0, g0, f1, g1]`, with new `a = (f0 a + g0 b) / 2^31`
/// and new `b = (f1 a + g1 b) / 2^31`.
fn inner(mut a: u64, mut b: u64) -> [i64; 4] {
    let (mut f0, mut g0, mut f1, mut g1) = (1i64, 0i64, 0i64, 1i64);
    for _ in 0..INNER {
        let odd = a & 1;
        let swap = limb::mask(odd & limb::sbb(a, b, 0).1);
        let t = (a ^ b) & swap;
        a ^= t;
        b ^= t;
        let t = (f0 ^ f1) & swap as i64;
        f0 ^= t;
        f1 ^= t;
        let t = (g0 ^ g1) & swap as i64;
        g0 ^= t;
        g1 ^= t;
        let take = limb::mask(odd);
        a = a.wrapping_sub(b & take);
        f0 = f0.wrapping_sub(f1 & take as i64);
        g0 = g0.wrapping_sub(g1 & take as i64);
        a >>= 1;
        f1 = f1.wrapping_add(f1);
        g1 = g1.wrapping_add(g1);
    }
    [f0, g0, f1, g1]
}

/// `out = |a f + b g| / 2^31` (exact); returns whether `a f + b g < 0`.
/// `out` holds the two's complement when negative; the caller negates it.
fn combine_shift(out: &mut [u64], a: &[u64], b: &[u64], f: i64, g: i64) -> Choice {
    let mut acc: i128 = 0;
    let mut previous = 0u64;
    for (index, (&x, &y)) in a.iter().zip(b).enumerate() {
        acc += i128::from(x) * i128::from(f) + i128::from(y) * i128::from(g);
        let word = acc as u64;
        acc >>= 64;
        if let Some(slot) = index.checked_sub(1).and_then(|i| out.get_mut(i)) {
            *slot = (previous >> INNER) | (word << (64 - INNER));
        }
        previous = word;
    }
    if let Some(last) = out.last_mut() {
        *last = (previous >> INNER) | ((acc as u64) << (64 - INNER));
    }
    limb::choice((acc >> 127) as u64)
}

/// `(u f + v g) / 2^31 mod m`, for `u, v < m` and `|f| + |g| <= 2^31`.
fn combine_mod(u: &[u64], v: &[u64], f: i64, g: i64, m: &[u64], m0inv: u64) -> Vec<u64> {
    let low = u
        .first()
        .copied()
        .unwrap_or(0)
        .wrapping_mul(f as u64)
        .wrapping_add(v.first().copied().unwrap_or(0).wrapping_mul(g as u64));
    // q m cancels the low 31 bits, so the shift below is exact.
    let q = low.wrapping_mul(m0inv) & LOW_MASK;
    let mut out = vec![0u64; m.len()];
    let mut acc: i128 = 0;
    let mut previous = 0u64;
    for (index, ((&x, &y), &z)) in u.iter().zip(v).zip(m).enumerate() {
        acc += i128::from(x) * i128::from(f)
            + i128::from(y) * i128::from(g)
            + i128::from(z) * i128::from(q);
        let word = acc as u64;
        acc >>= 64;
        if let Some(slot) = index.checked_sub(1).and_then(|i| out.get_mut(i)) {
            *slot = (previous >> INNER) | (word << (64 - INNER));
        }
        previous = word;
    }
    if let Some(last) = out.last_mut() {
        *last = (previous >> INNER) | ((acc as u64) << (64 - INNER));
    }
    // The result r lies in (-m, 2m); `high` is its word above the width.
    let mut high = (acc >> INNER) as u64;
    let negative = limb::choice(high >> 63);
    high = high.wrapping_add(limb::cond_add_assign(&mut out, m, negative));
    let mut reduced = out.clone();
    let borrow = limb::sub_assign(&mut reduced, m);
    limb::cond_assign(
        &mut out,
        &reduced,
        limb::choice(limb::nonzero(high) | (1 ^ borrow)),
    );
    reduced.zeroize();
    out
}

/// `(-f, -g)` when `choice` is set.
fn negate_pair(f: i64, g: i64, choice: Choice) -> (i64, i64) {
    let m = limb::mask(u64::from(choice.unwrap_u8())) as i64;
    ((f ^ m).wrapping_sub(m), (g ^ m).wrapping_sub(m))
}

/// `if bit { a } else { b }` on words.
fn select(bit: u64, a: u64, b: u64) -> u64 {
    b ^ (limb::mask(bit) & (a ^ b))
}

/// Trailing zero bits of `words`, `64 * len` for zero.
fn trailing_zeros(words: &[u64]) -> u64 {
    let mut count = 0u64;
    let mut found = 0u64;
    for &word in words {
        let here = limb::word_trailing_zeros(word);
        count += here & limb::mask(1 ^ found);
        found |= limb::nonzero(word);
    }
    count
}

/// `x / d` for an odd `d` that divides `x` exactly (Hensel division: each
/// quotient word is the low word times `d^-1 mod 2^64`). The quotient has
/// `x.len()` words.
fn div_exact(x: &[u64], d: &[u64]) -> Vec<u64> {
    let mut rest = x.to_vec();
    let mut quotient = vec![0u64; x.len()];
    let dinv = limb::neg_inv64(d.first().copied().unwrap_or(1)).wrapping_neg();
    for index in 0..rest.len() {
        let q = rest[index].wrapping_mul(dinv);
        quotient[index] = q;
        let mut borrow = 0u64;
        let mut carry = 0u64;
        for (offset, slot) in rest[index..].iter_mut().enumerate() {
            let product;
            (product, carry) = limb::mac(0, q, d.get(offset).copied().unwrap_or(0), carry);
            (*slot, borrow) = limb::sbb(*slot, product, borrow);
        }
    }
    rest.zeroize();
    quotient
}

/// `x` zero-extended to `width` limbs (never truncated).
fn widen(x: &Uint, width: usize) -> Uint {
    x.resize(width.max(x.nlimbs()))
        .unwrap_or_else(|_| x.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inverse(x: u64, m: u64) -> Option<u64> {
        Option::from(Uint::from_u64(x, 1).inv_mod(&Uint::from_u64(m, 1)))
            .map(|v: Uint| v.as_limbs()[0])
    }

    fn reference_inverse(x: u64, m: u64) -> Option<u64> {
        let (mut r0, mut r1) = (i128::from(m), i128::from(x % m));
        let (mut t0, mut t1) = (0i128, 1i128);
        while r1 != 0 {
            let q = r0 / r1;
            (r0, r1) = (r1, r0 - q * r1);
            (t0, t1) = (t1, t0 - q * t1);
        }
        (r0 == 1 && m > 1).then(|| t0.rem_euclid(i128::from(m)) as u64)
    }

    #[test]
    fn inv_mod_matches_extended_euclid_for_odd_moduli() {
        let moduli = [
            3u64,
            5,
            97,
            65537,
            0xffff_ffff_ffff_ffc5,
            u64::MAX,
            0x8000_0000_0000_0001,
        ];
        let values = [0u64, 1, 2, 3, 12345, 0xdead_beef, u64::MAX - 1, 1 << 63];
        for &m in &moduli {
            for &x in &values {
                assert_eq!(inverse(x, m), reference_inverse(x, m), "{x} mod {m}");
            }
        }
    }

    #[test]
    fn inv_mod_matches_extended_euclid_for_even_moduli() {
        let moduli = [2u64, 4, 96, 1 << 40, 0xffff_ffff_ffff_fff0];
        let values = [1u64, 3, 65537, 0xdead_beef, u64::MAX];
        for &m in &moduli {
            for &x in &values {
                assert_eq!(inverse(x, m), reference_inverse(x, m), "{x} mod {m}");
            }
        }
    }

    #[test]
    fn inv_mod_of_an_even_value_modulo_an_even_modulus_is_none() {
        assert_eq!(inverse(4, 10), None);
    }

    #[test]
    fn gcd_of_two_even_values() {
        let g = Uint::from_u64(12, 1).gcd(&Uint::from_u64(18, 1));
        assert_eq!(g.as_limbs(), &[6]);
    }

    #[test]
    fn gcd_with_zero_is_the_other_operand() {
        let g = Uint::from_u64(0, 1).gcd(&Uint::from_u64(18, 2));
        assert_eq!(g.as_limbs(), &[18, 0]);
    }

    #[test]
    fn lcm_of_two_even_values() {
        let l = Uint::from_u64(12, 1).lcm(&Uint::from_u64(18, 1));
        assert_eq!(l.as_limbs(), &[36, 0]);
    }

    #[test]
    fn div_exact_divides_a_two_limb_multiple() {
        let d = [0xffff_ffff_ffff_ffc5u64];
        let product = Uint::from_u64(d[0], 1).mul(&Uint::from_u64(0x1234_5678_9abc_def1, 1));
        assert_eq!(
            div_exact(product.as_limbs(), &d),
            alloc::vec![0x1234_5678_9abc_def1, 0]
        );
    }
}
