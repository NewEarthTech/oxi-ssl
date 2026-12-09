//! Inversion modulo an odd 256-bit modulus in constant time by the divsteps
//! of Bernstein and Yang, "Fast constant-time gcd computation and modular
//! inversion" (TCHES 2019), for P-256's group order, where a Montgomery
//! multiplication costs about twice what one modulo the field prime does
//! and Fermat's little theorem took a quarter of a signature.
//!
//! One divstep maps `(δ, f, g)`, with `f` odd, to `(1 - δ, g, (g - f) / 2)`
//! when `δ > 0` and `g` is odd, and otherwise to
//! `(1 + δ, f, (g + (g mod 2) f) / 2)`. From `δ = 1`, `f = m`, and `g = x`
//! below `m < 2^256`, 742 divsteps leave `g = 0` and `f = ±gcd(m, x)`
//! (their Theorem 11.2: `⌊(49 d + 80) / 17⌋` divsteps for `d = 256`), and
//! the same steps applied to `d = 0` and `e = 1` modulo `m` leave
//! `d = ±x^-1`. Every divstep depends only on `δ` and the low bits of `f`
//! and `g`, so they go 62 at a time on one word of each, building the 2 by 2
//! matrix of the 62 steps, which then updates the full values.
//!
//! The steps choose by masks that `subtle` makes from `δ`'s sign and `g`'s
//! parity; no branch, index, or loop bound depends on a value.

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use super::residue::{Modulus, shl_mod};

/// Divsteps a batch, and batches: 744 divsteps, at least the 742 a 256-bit
/// modulus needs.
const STEPS: u32 = 62;
const BATCHES: usize = 12;

/// A signed integer of five 64-bit limbs, two's complement, least
/// significant first.
type Signed = [u64; 5];

/// A mask of all ones when `bit` is 1 and zero when it is 0, made by
/// `subtle`.
#[inline(always)]
fn mask(bit: u64) -> u64 {
    u64::conditional_select(&0, &u64::MAX, Choice::from((bit & 1) as u8))
}

/// `x` negated where `mask` is all ones, kept where it is zero.
#[inline(always)]
fn negate_where(x: u64, mask: u64) -> u64 {
    (x ^ mask).wrapping_sub(mask)
}

/// 62 divsteps on `δ` and the low words of `f` and `g`. Returns the matrix
/// `[u, v, q, r]` with `2^62 f' = u f + v g` and `2^62 g' = q f + r g` for
/// the full values, each entry at most `2^62` in size, and leaves `δ` as the
/// steps left it. The word of `g` halves each step, so its top bit goes
/// wrong after the first; after `s` steps only its low `64 - s` bits are
/// right, and each step reads bit 0 alone.
fn divsteps(delta: &mut u64, f: u64, g: u64) -> [u64; 4] {
    let (mut f, mut g) = (f, g);
    let (mut u, mut v, mut q, mut r) = (1u64, 0u64, 0u64, 1u64);
    let mut d = *delta;
    for _ in 0..STEPS {
        let odd = mask(g);
        let swap = odd & mask(d.wrapping_neg() >> 63);
        // When δ > 0 and g is odd: (δ, f, g) = (-δ, g, -f), and the rows of
        // the matrix swap the same way.
        d = negate_where(d, swap);
        let t = (f ^ g) & swap;
        f ^= t;
        g = negate_where(g ^ t, swap);
        let t = (u ^ q) & swap;
        u ^= t;
        q = negate_where(q ^ t, swap);
        let t = (v ^ r) & swap;
        v ^= t;
        r = negate_where(r ^ t, swap);
        // Then g + f when g is odd, halved; f's row doubles instead.
        g = g.wrapping_add(f & odd) >> 1;
        q = q.wrapping_add(u & odd);
        r = r.wrapping_add(v & odd);
        u <<= 1;
        v <<= 1;
        d = d.wrapping_add(1);
    }
    *delta = d;
    [u, v, q, r]
}

/// The limb `i` of a signed value as a signed 128-bit integer: the top limb
/// carries the sign.
#[inline(always)]
fn limb(x: &Signed, i: usize) -> i128 {
    if i == 4 {
        i128::from(x[4] as i64)
    } else {
        i128::from(x[i])
    }
}

/// `(a x + b y + c m) / 2^62` for `a` and `b` at most `2^62` in size and
/// `c` below `2^62`, where the sum is a multiple of `2^62`.
fn combine(a: u64, x: &Signed, b: u64, y: &Signed, c: u64, m: &[u64; 4]) -> Signed {
    let (a, b, c) = (i128::from(a as i64), i128::from(b as i64), i128::from(c));
    let mut out = [0u64; 5];
    let mut carry: i128 = 0;
    let mut below = 0u64;
    for i in 0..5 {
        let mi = if i < 4 { i128::from(m[i]) } else { 0 };
        let sum = carry + a * limb(x, i) + b * limb(y, i) + c * mi;
        let word = sum as u64;
        carry = sum >> 64;
        if i > 0 {
            out[i - 1] = (below >> STEPS) | (word << (64 - STEPS));
        }
        below = word;
    }
    out[4] = (below >> STEPS) | ((carry as u64) << (64 - STEPS));
    out
}

/// `x` with `m` subtracted when `x` is at least `m`, for `x` in `(-m, 2m)`,
/// which leaves it in `(-m, m)`.
fn reduce_below(x: &Signed, m: &[u64; 4]) -> Signed {
    let mut less = [0u64; 5];
    let mut borrow = false;
    for i in 0..5 {
        let mi = if i < 4 { m[i] } else { 0 };
        (less[i], borrow) = x[i].borrowing_sub(mi, borrow);
    }
    let keep = mask(less[4] >> 63);
    core::array::from_fn(|i| (x[i] & keep) | (less[i] & !keep))
}

/// `x^-1 mod M` for a residue `x` in Montgomery form, and so for the value
/// `a` it stands for, `a^-1` in Montgomery form; zero maps to zero. `M` is
/// odd and below 2^256. The intermediate values, all as secret as `a`, are
/// wiped.
pub(super) fn invert<M: Modulus<4>>(x: &[u64; 4]) -> [u64; 4] {
    let m = M::M;
    // -m^-1 mod 2^62, for the multiple of m that makes a sum divisible by
    // 2^62.
    let m_inv = M::INV & ((1 << STEPS) - 1);
    let mut f: Signed = [m[0], m[1], m[2], m[3], 0];
    let mut g: Signed = [x[0], x[1], x[2], x[3], 0];
    let mut d: Signed = [0; 5];
    let mut e: Signed = [1, 0, 0, 0, 0];
    let mut delta = 1u64;
    for _ in 0..BATCHES {
        let mut matrix = divsteps(&mut delta, f[0], g[0]);
        let [u, v, q, r] = matrix;
        let new_f = combine(u, &f, v, &g, 0, &m);
        g = combine(q, &f, r, &g, 0, &m);
        f = new_f;
        // d and e stay in (-m, m): the sum is below 2^62 m in size before
        // the multiple of m, which adds less than 2^62 m.
        let low = |a: u64, b: u64| {
            a.wrapping_mul(d[0])
                .wrapping_add(b.wrapping_mul(e[0]))
                .wrapping_mul(m_inv)
                & ((1 << STEPS) - 1)
        };
        let (cd, ce) = (low(u, v), low(q, r));
        let new_d = reduce_below(&combine(u, &d, v, &e, cd, &m), &m);
        e = reduce_below(&combine(q, &d, r, &e, ce, &m), &m);
        d = new_d;
        matrix.zeroize();
    }
    // f = ±1, the sign in its top bit, and d f = 1 / x mod m.
    let sign = mask(f[4] >> 63);
    let mut inverse: Signed = core::array::from_fn(|i| d[i] ^ sign);
    let mut carry = sign & 1;
    for limb in &mut inverse {
        (*limb, carry) = {
            let (sum, over) = limb.overflowing_add(carry);
            (sum, u64::from(over))
        };
    }
    // Into [0, m): add m when negative.
    let negative = mask(inverse[4] >> 63);
    let mut out = [0u64; 4];
    let mut over = false;
    for i in 0..4 {
        (out[i], over) = inverse[i].carrying_add(m[i] & negative, over);
    }
    // x = a R, so 1 / x = a^-1 R^-1; a^-1 R is that times R^3 R^-1.
    let r3: [u64; 4] = const { shl_mod(one(), &M::M, 768) };
    let result = M::mul(&out, &r3);
    for x in [&mut f, &mut g, &mut d, &mut e, &mut inverse] {
        x.zeroize();
    }
    out.zeroize();
    delta.zeroize();
    result
}

const fn one() -> [u64; 4] {
    [1, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::super::curves::{P256Field, P256Order};
    use super::super::residue::{Modulus, Residue};

    /// Values below n: 0, 1, 2, n - 1, n - 2, powers of two, limbs of all
    /// ones, and pseudo-random values.
    fn values<M: Modulus<4>>() -> Vec<[u64; 4]> {
        let n = M::M;
        let mut out = alloc::vec![
            [0; 4],
            [1, 0, 0, 0],
            [2, 0, 0, 0],
            [n[0] - 1, n[1], n[2], n[3]],
            [n[0] - 2, n[1], n[2], n[3]],
            [0, 0, 0, 1 << 62],
            [u64::MAX, 0, 0, 0],
            [u64::MAX, u64::MAX, u64::MAX, 0],
            [0, 0, 1, 0],
        ];
        let mut state = 0x0123_4567_89ab_cdefu64;
        for _ in 0..300 {
            let mut x = [0u64; 4];
            for limb in &mut x {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *limb = state;
            }
            x[3] >>= state % 3;
            if bool::from(super::super::residue::is_below(&x, &n)) {
                out.push(x);
            }
        }
        out
    }

    #[test]
    fn divsteps_invert_as_fermat_does() {
        for x in values::<P256Order>() {
            let fermat = Residue::<P256Order, 4>::from_montgomery(x)
                .pow_public(&P256Order::M_MINUS_2)
                .canonical();
            let divsteps = Residue::<P256Order, 4>::from_montgomery(super::invert::<P256Order>(&x))
                .canonical();
            assert_eq!(divsteps, fermat, "{x:x?}");
        }
    }

    /// The batch update keeps d and e in (-m, m): a value from m up to 2m
    /// comes down by m, and one below m stays, negative or not. Random
    /// inputs never take them that far, so this is the test of it.
    #[test]
    fn values_at_or_above_m_come_back_below_it() {
        let m = <P256Order as Modulus<4>>::M;
        let signed = |x: [u64; 4], negative: bool| {
            let value: [u64; 5] = [x[0], x[1], x[2], x[3], 0];
            if !negative {
                return value;
            }
            let mut out = [0u64; 5];
            let mut borrow = false;
            for i in 0..5 {
                (out[i], borrow) = 0u64.borrowing_sub(value[i], borrow);
            }
            out
        };
        let plus = |x: [u64; 4], small: u64| {
            let (r0, c) = x[0].overflowing_add(small);
            let (r1, c) = x[1].carrying_add(0, c);
            let (r2, c) = x[2].carrying_add(0, c);
            let (r3, c) = x[3].carrying_add(0, c);
            [r0, r1, r2, r3, u64::from(c)]
        };
        assert_eq!(super::reduce_below(&plus(m, 0), &m), [0; 5]);
        assert_eq!(super::reduce_below(&plus(m, 5), &m), [5, 0, 0, 0, 0]);
        let below = [m[0] - 1, m[1], m[2], m[3]];
        assert_eq!(
            super::reduce_below(&signed(below, false), &m),
            signed(below, false)
        );
        assert_eq!(
            super::reduce_below(&signed(below, true), &m),
            signed(below, true)
        );
        assert_eq!(
            super::reduce_below(&signed([5, 0, 0, 0], true), &m),
            signed([5, 0, 0, 0], true)
        );
    }

    /// The same modulo P-256's field prime, a second modulus with other
    /// limbs, through the generic arithmetic.
    #[test]
    fn divsteps_invert_modulo_the_field_prime() {
        #[derive(Clone, Copy)]
        struct Field;
        impl Modulus<4> for Field {
            const M: [u64; 4] = <P256Field as Modulus<4>>::M;
        }
        for x in values::<Field>() {
            let fermat = Residue::<Field, 4>::from_montgomery(x)
                .pow_public(&Field::M_MINUS_2)
                .canonical();
            let divsteps =
                Residue::<Field, 4>::from_montgomery(super::invert::<Field>(&x)).canonical();
            assert_eq!(divsteps, fermat, "{x:x?}");
        }
    }
}
