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
//! the operands only, and every buffer that holds an operand or a
//! coefficient is wiped when it drops.

use alloc::vec::Vec;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater, CtOption};
use zeroize::Zeroizing;

use crate::limb;
use crate::{Modulus, Uint};

/// Inner iterations per outer step.
const INNER: u32 = 31;
const LOW_MASK: u64 = (1 << INNER) - 1;

/// The coefficient pair `(u, v)` kept modulo an odd `m` for inversion, and
/// the buffers each step writes the next pair into.
struct Coefficients<'a> {
    u: Zeroizing<Vec<u64>>,
    v: Zeroizing<Vec<u64>>,
    next_u: Zeroizing<Vec<u64>>,
    next_v: Zeroizing<Vec<u64>>,
    m: &'a [u64],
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
        let mut inverse = Uint::zero(m.nlimbs());
        let invertible = self.inv_mod_by_parity(m, &mut inverse);
        CtOption::new(inverse, invertible)
    }

    /// Writes `self^-1 mod m` into `out` by the algorithm the parity of `m`
    /// picks, the one branch of [`Uint::inv_mod`] whose outcome shows.
    /// Out of line, so the constant-time scan
    /// (scripts/ct-scans/rsa-bignum.scan) can name it public and still scan
    /// the rest of [`Uint::inv_mod`].
    #[inline(never)]
    fn inv_mod_by_parity(&self, m: &Uint, out: &mut Uint) -> Choice {
        if bool::from(m.is_odd()) {
            self.inv_mod_odd(m, out)
        } else {
            self.inv_mod_even(m, out)
        }
    }

    /// The greatest common divisor, at the wider operand's width;
    /// `gcd(0, 0) = 0`.
    pub fn gcd(&self, rhs: &Uint) -> Uint {
        // The binary GCD gives gcd(0, y) = y and gcd(x, 0) = x by itself.
        let mut shift = 0;
        let mut g = gcd_parts(self, rhs, &mut shift);
        limb::shl_secret(&mut g, shift);
        Uint::from_limbs(&g)
    }

    /// The least common multiple, in `self.nlimbs() + rhs.nlimbs()` limbs;
    /// 0 when either operand is 0.
    pub fn lcm(&self, rhs: &Uint) -> Uint {
        // self / gcd times rhs, which is 0 when either is 0 by itself.
        let width = self.nlimbs().max(rhs.nlimbs());
        let mut shift = 0;
        let odd = gcd_parts(self, rhs, &mut shift);
        let mut a = limb::widened(self.as_limbs(), width);
        limb::shr_secret(&mut a, shift);
        let mut quotient = limb::scratch(width);
        div_exact(&mut quotient, &a, &odd);
        Uint::from_limbs(&quotient[..self.nlimbs()]).mul(rhs)
    }

    /// Writes `self^-1 mod m`, for odd `m`, into `out` (of `m`'s width), and
    /// returns whether it exists; the value is meaningless when it does not.
    /// The time depends on the widths only.
    pub(crate) fn inv_mod_odd(&self, m: &Uint, out: &mut Uint) -> Choice {
        let width = self.nlimbs().max(m.nlimbs());
        let mut a = limb::widened(self.as_limbs(), width);
        let mut b = limb::widened(m.as_limbs(), width);
        let mut coefficients = Coefficients {
            u: limb::widened(&[1], m.nlimbs()),
            v: limb::scratch(m.nlimbs()),
            next_u: limb::scratch(m.nlimbs()),
            next_v: limb::scratch(m.nlimbs()),
            m: m.as_limbs(),
        };
        run(&mut a, &mut b, Some(&mut coefficients));
        let one = Uint::one(width);
        for (o, &v) in out.as_limbs_mut().iter_mut().zip(coefficients.v.iter()) {
            *o = v;
        }
        limb::eq(&b, one.as_limbs()) & limb::is_zero(&a) & !m.ct_eq(&Uint::one(1))
    }

    /// Writes `self^-1 mod m`, for even `m`, into `out` (of `m`'s width), and
    /// returns whether it exists, as [`Uint::inv_mod`] describes.
    fn inv_mod_even(&self, m: &Uint, out: &mut Uint) -> Choice {
        let width = m.nlimbs();
        if !bool::from(self.is_odd()) {
            return Choice::from(0);
        }
        let x = self;
        let Ok(x_modulus) = Modulus::new(x) else {
            // x is 1, its own inverse modulo any m > 1.
            *out = Uint::one(width);
            return m.ct_gt(&Uint::one(1));
        };
        let m_mod_x = x_modulus.reduce(m);
        let mut t = Uint::zero(x.nlimbs());
        let invertible = m_mod_x.inv_mod_odd(x, &mut t);
        let mut k = x.clone();
        k.sub_assign(&t);
        let mut numerator = k.mul(m);
        numerator.add_assign(&Uint::one(1));
        // The quotient is below m, so its low limbs hold it.
        let mut quotient = limb::scratch(numerator.nlimbs());
        div_exact(&mut quotient, numerator.as_limbs(), x.as_limbs());
        for (o, &q) in out.as_limbs_mut().iter_mut().zip(quotient.iter()) {
            *o = q;
        }
        invertible & !m.is_zero()
    }
}

/// `gcd(x, y)` split as `g` odd (or 0) and `shift`, with `gcd = g 2^shift`.
/// The shift goes out through its own slot, so that no value beside the
/// buffer's length is secret.
fn gcd_parts(x: &Uint, y: &Uint, shift_out: &mut u64) -> Zeroizing<Vec<u64>> {
    let width = x.nlimbs().max(y.nlimbs());
    let mut a = limb::widened(x.as_limbs(), width);
    let mut b = limb::widened(y.as_limbs(), width);
    let mut both = limb::scratch(width);
    for (o, (&p, &q)) in both.iter_mut().zip(a.iter().zip(b.iter())) {
        *o = p | q;
    }
    // Both zero gives 64 width; keep the shift below the width.
    let shift = u64::conditional_select(
        &limb::trailing_zeros(&both),
        &(64 * width as u64 - 1),
        limb::is_zero(&both),
    );
    limb::shr_secret(&mut a, shift);
    limb::shr_secret(&mut b, shift);
    let b_even = !limb::choice(b.first().copied().unwrap_or(0));
    limb::cond_swap(&mut a, &mut b, b_even);
    run(&mut a, &mut b, None);
    *shift_out = shift;
    b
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
    let mut next_a = limb::scratch(width);
    let mut next_b = limb::scratch(width);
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
            combine_mod(&mut c.next_u, &c.u, &c.v, f0, g0, c.m);
            combine_mod(&mut c.next_v, &c.u, &c.v, f1, g1, c.m);
            core::mem::swap(&mut c.u, &mut c.next_u);
            core::mem::swap(&mut c.v, &mut c.next_v);
        }
    }
}

/// 64-bit stand-ins for `a` and `b`: the low 31 bits of each, below the 33
/// bits of each that start 33 bits under the top of the longer one (or
/// under bit 64, if both are shorter).
///
/// One pass finds the top word where either is nonzero, keeping that word
/// of each and the word below it, chosen by `subtle` at every word; both
/// below `2^64` keep an empty top word over word 0. The two words of each
/// then shift up until the top bit of the longer is bit 127 of the pair,
/// by amounts that are secret but below 64, so every shift is a plain one.
fn approximations(a: &[u64], b: &[u64]) -> (u64, u64) {
    let first = |words: &[u64]| words.first().copied().unwrap_or(0);
    let (mut a_high, mut a_low, mut b_high, mut b_low) = (0u64, first(a), 0u64, first(b));
    for ((x, y), (x_below, y_below)) in a.iter().zip(b).skip(1).zip(a.iter().zip(b)) {
        let nonzero = !(x | y).ct_eq(&0);
        a_high.conditional_assign(x, nonzero);
        a_low.conditional_assign(x_below, nonzero);
        b_high.conditional_assign(y, nonzero);
        b_low.conditional_assign(y_below, nonzero);
    }
    let top = limb::word_bits(a_high | b_high);
    let up = 64 - top;
    // `x << n` and `x >> n` for n up to 64, each as two shifts below 64.
    let shl = |x: u64, n: u64| (x << (n / 2)) << (n - n / 2);
    let shr = |x: u64, n: u64| (x >> (n / 2)) >> (n - n / 2);
    let approximate = |high: u64, low: u64, words: &[u64]| {
        ((shl(high, up) | shr(low, top)) & !LOW_MASK) | (first(words) & LOW_MASK)
    };
    (approximate(a_high, a_low, a), approximate(b_high, b_low, b))
}

/// 31 iterations of the binary GCD on the approximations; returns the
/// update factors `[f0, g0, f1, g1]`, with new `a = (f0 a + g0 b) / 2^31`
/// and new `b = (f1 a + g1 b) / 2^31`.
fn inner(mut a: u64, mut b: u64) -> [i64; 4] {
    let (mut f0, mut g0, mut f1, mut g1) = (1i64, 0i64, 0i64, 1i64);
    for _ in 0..INNER {
        let odd = limb::choice(a);
        let swap = odd & limb::choice(limb::sbb(a, b, 0).1);
        u64::conditional_swap(&mut a, &mut b, swap);
        i64::conditional_swap(&mut f0, &mut f1, swap);
        i64::conditional_swap(&mut g0, &mut g1, swap);
        a = a.wrapping_sub(u64::conditional_select(&0, &b, odd));
        f0 = f0.wrapping_sub(i64::conditional_select(&0, &f1, odd));
        g0 = g0.wrapping_sub(i64::conditional_select(&0, &g1, odd));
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

/// `out = (u f + v g) / 2^31 mod m`, for `u, v < m` and `|f| + |g| <=
/// 2^31`, all of `m`'s width.
fn combine_mod(out: &mut [u64], u: &[u64], v: &[u64], f: i64, g: i64, m: &[u64]) {
    // Recomputed per call rather than kept beside the buffers' lengths, so
    // that no length shares a stack slot with a secret.
    let m0inv = limb::neg_inv64(m.first().copied().unwrap_or(1));
    let low = u
        .first()
        .copied()
        .unwrap_or(0)
        .wrapping_mul(f as u64)
        .wrapping_add(v.first().copied().unwrap_or(0).wrapping_mul(g as u64));
    // q m cancels the low 31 bits, so the shift below is exact.
    let q = low.wrapping_mul(m0inv) & LOW_MASK;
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
    high = high.wrapping_add(limb::cond_add_assign(out, m, negative));
    let borrow = limb::borrow(out, m);
    limb::cond_sub_assign(out, m, !high.ct_eq(&0) | !limb::choice(borrow));
}

/// `(-f, -g)` when `choice` is set.
fn negate_pair(f: i64, g: i64, choice: Choice) -> (i64, i64) {
    (
        i64::conditional_select(&f, &f.wrapping_neg(), choice),
        i64::conditional_select(&g, &g.wrapping_neg(), choice),
    )
}

/// `quotient = x / d` for an odd `d` that divides `x` exactly (Hensel
/// division: each quotient word is the low word times `d^-1 mod 2^64`).
/// `quotient` has `x.len()` words.
fn div_exact(quotient: &mut [u64], x: &[u64], d: &[u64]) {
    let mut rest = limb::widened(x, x.len());
    let dinv = limb::neg_inv64(d.first().copied().unwrap_or(1)).wrapping_neg();
    for (index, q_slot) in quotient.iter_mut().enumerate().take(rest.len()) {
        let q = rest[index].wrapping_mul(dinv);
        *q_slot = q;
        let mut borrow = 0u64;
        let mut carry = 0u64;
        for (offset, slot) in rest[index..].iter_mut().enumerate() {
            let product;
            (product, carry) = limb::mac(0, q, d.get(offset).copied().unwrap_or(0), carry);
            (*slot, borrow) = limb::sbb(*slot, product, borrow);
        }
    }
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
            1u64,
            3,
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

    /// A deterministic test generator (xorshift64).
    struct Xorshift(u64);

    impl Xorshift {
        fn uint(&mut self, len: usize) -> Uint {
            let limbs: Vec<u64> = (0..len)
                .map(|_| {
                    self.0 ^= self.0 << 13;
                    self.0 ^= self.0 >> 7;
                    self.0 ^= self.0 << 17;
                    self.0
                })
                .collect();
            Uint::from_limbs(&limbs)
        }
    }

    /// Every update the outer steps apply, at every width to 64 limbs: the
    /// inverse modulo an odd modulus, times the value, is 1, for a value
    /// below the modulus, one of all ones, and one wider than the modulus.
    #[test]
    fn inv_mod_odd_inverts_at_every_width_to_64() {
        let mut rng = Xorshift(0x1a2b_3c4d_5e6f_7081);
        for len in 1..=64 {
            let mut m = rng.uint(len);
            m.as_limbs_mut()[0] |= 1;
            m.as_limbs_mut()[len - 1] |= 1 << 63;
            let values = [
                rng.uint(len).rem(&m),
                Uint::from_limbs(&alloc::vec![u64::MAX; len]),
                rng.uint(len + 1),
            ];
            for x in &values {
                let mut inverse = Uint::zero(len);
                let exists = bool::from(x.inv_mod_odd(&m, &mut inverse));
                assert_eq!(exists, x.gcd(&m) == Uint::one(1), "{len} limbs");
                if exists {
                    let product = x.rem(&m).mul(&inverse).rem(&m);
                    assert!(product == Uint::one(1), "{len} limbs");
                }
            }
        }
    }

    /// The approximations as Pornin defines them, by shifting the whole
    /// values: the 33 bits below the top of the longer (or below bit 64),
    /// over the low 31 bits.
    fn reference_approximations(a: &[u64], b: &[u64]) -> (u64, u64) {
        let length = |words: &[u64]| {
            (0..words.len())
                .rev()
                .find(|&i| words[i] != 0)
                .map_or(0, |i| 64 * i + 64 - words[i].leading_zeros() as usize)
        };
        let shift = length(a).max(length(b)).max(64) - 33;
        let approximate = |words: &[u64]| {
            let mut top = alloc::vec![0u64; words.len()];
            limb::shr_public(&mut top, words, shift);
            (top[0] << INNER) | (words[0] & LOW_MASK)
        };
        (approximate(a), approximate(b))
    }

    #[test]
    fn approximations_take_the_top_33_and_low_31_bits() {
        let mut rng = Xorshift(0x0a99_0c5e_0000_0001);
        for len in 1..=9 {
            for trial in 0..200 {
                let mut a = rng.uint(len).as_limbs().to_vec();
                let mut b = rng.uint(len).as_limbs().to_vec();
                // Shorten either or both to a random word and bit.
                let (top_a, top_b) = (trial % len, (trial / 3) % len);
                for (words, top) in [(&mut a, top_a), (&mut b, top_b)] {
                    for word in &mut words[top + 1..] {
                        *word = 0;
                    }
                    words[top] >>= (trial * 7) % 64;
                }
                if trial % 11 == 0 {
                    b.fill(0);
                }
                assert_eq!(
                    approximations(&a, &b),
                    reference_approximations(&a, &b),
                    "{len} limbs, trial {trial}"
                );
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
    fn gcd_with_zero_on_either_side_or_both() {
        let eighteen = Uint::from_u64(18, 2);
        let zero = Uint::from_u64(0, 1);
        assert_eq!(eighteen.gcd(&zero).as_limbs(), &[18, 0]);
        assert_eq!(zero.gcd(&zero).as_limbs(), &[0]);
    }

    #[test]
    fn lcm_with_zero_on_either_side_is_zero() {
        let eighteen = Uint::from_u64(18, 1);
        let zero = Uint::from_u64(0, 1);
        assert!(bool::from(eighteen.lcm(&zero).is_zero()));
        assert!(bool::from(zero.lcm(&eighteen).is_zero()));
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
        let mut quotient = [u64::MAX; 2];
        div_exact(&mut quotient, product.as_limbs(), &d);
        assert_eq!(quotient, [0x1234_5678_9abc_def1, 0]);
    }
}
