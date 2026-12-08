//! Arithmetic modulo P-256's field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
//! for [`Residue`](super::residue::Residue), in Montgomery form with
//! R = 2^256, kept loosely reduced: a residue is any value below 2^256, so
//! `p` itself and values up to `2^256 - 1` stand for their remainders.
//!
//! Since `2^256 = 2^224 - 2^192 - 2^96 + 1 (mod p)`, a carry out of the top
//! limb folds back in as that small value, added and subtracted at fixed bit
//! positions. Folding replaces the conditional subtraction that full
//! reduction takes after every operation, and it needs no select: the carry
//! goes in as a number, never as a mask. Only comparisons and outputs reduce
//! fully, by one subtraction of `p` chosen through `subtle`
//! ([`canonicalize`]).
//!
//! p is `-1` modulo `2^64`, so each Montgomery round's multiplier is the
//! lowest limb itself, and adding that multiple of p moves it up by shifts
//! (Gueron and Krasnov, "Fast prime field elliptic-curve cryptography with
//! 256-bit primes", Journal of Cryptographic Engineering, 2015, section 3).
//!
//! The group order's residues keep the generic arithmetic, reduced below n,
//! with an addition chain for the inverse.

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use super::curves::P256Order;
use super::residue::{Modulus, adc, mul_wide, sbb, square_wide};

/// `x + c (2^256 - p)`, for `c < 2^32`, as its low 256 bits and the bit
/// above them. `2^256 - p` is `2^224 - 2^192 - 2^96 + 1`: the positive
/// terms go in by one chain of additions and the negative by one of
/// subtractions, each of `c` shifted into place. The sum is not negative,
/// so the bit above is the carry of the first chain less the borrow of the
/// second.
#[inline(always)]
fn fold(x: &[u64; 4], c: u64) -> ([u64; 4], u64) {
    let (r0, k) = adc(x[0], c, false);
    let (r1, k) = adc(x[1], 0, k);
    let (r2, k) = adc(x[2], 0, k);
    let (r3, k) = adc(x[3], c << 32, k);
    let (r1, b) = sbb(r1, c << 32, false);
    let (r2, b) = sbb(r2, 0, b);
    let (r3, b) = sbb(r3, c, b);
    ([r0, r1, r2, r3], u64::from(k) - u64::from(b))
}

/// `x - c (2^256 - p)`, for `c < 2^32`, as its low 256 bits and the borrow
/// out of them, for a difference above `-2^256`.
#[inline(always)]
fn unfold(x: &[u64; 4], c: u64) -> ([u64; 4], u64) {
    let (r0, b) = sbb(x[0], c, false);
    let (r1, b) = sbb(x[1], 0, b);
    let (r2, b) = sbb(x[2], 0, b);
    let (r3, b) = sbb(x[3], c << 32, b);
    let (r1, k) = adc(r1, c << 32, false);
    let (r2, k) = adc(r2, 0, k);
    let (r3, k) = adc(r3, c, k);
    ([r0, r1, r2, r3], u64::from(b) - u64::from(k))
}

/// `a + b`. The sum is below `2^257`; its carry folds back in, and when
/// that carries again, the value left is below `2^256 - p` and the second
/// fold cannot carry.
#[inline(always)]
pub(super) fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (s0, c) = adc(a[0], b[0], false);
    let (s1, c) = adc(a[1], b[1], c);
    let (s2, c) = adc(a[2], b[2], c);
    let (s3, c) = adc(a[3], b[3], c);
    let (sum, carry) = fold(&[s0, s1, s2, s3], u64::from(c));
    fold(&sum, carry).0
}

/// `a - b`. A borrow takes `2^256 - p` off; when that borrows again, the
/// value was below `2^256 - p`, and taking it off once more leaves it at or
/// above `p`, with no borrow.
#[inline(always)]
pub(super) fn sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (d0, c) = sbb(a[0], b[0], false);
    let (d1, c) = sbb(a[1], b[1], c);
    let (d2, c) = sbb(a[2], b[2], c);
    let (d3, c) = sbb(a[3], b[3], c);
    let (difference, borrow) = unfold(&[d0, d1, d2, d3], u64::from(c));
    unfold(&difference, borrow).0
}

/// `a 2^bits`, for `bits` from 1 to 31: the bits shifted out of the top
/// limb fold back in, and when that carries, the value left is below
/// `2^(224 + bits)` and the second fold cannot carry.
#[inline(always)]
pub(super) fn shl(a: &[u64; 4], bits: u32) -> [u64; 4] {
    let shifted = [
        a[0] << bits,
        (a[1] << bits) | (a[0] >> (64 - bits)),
        (a[2] << bits) | (a[1] >> (64 - bits)),
        (a[3] << bits) | (a[2] >> (64 - bits)),
    ];
    let (folded, carry) = fold(&shifted, a[3] >> (64 - bits));
    fold(&folded, carry).0
}

/// Montgomery reduction of a low half: `(t + Q p) / 2^256 <= p`, one limb of
/// `Q` a round. Each round's multiplier `q` is the lowest limb, and
/// `q p = q 2^256 - q 2^224 + q 2^192 + q 2^96 - q`: the `-q` clears the
/// lowest limb, `q 2^96` arrives as `q` shifted by 32 bits into the next two
/// limbs, and `q (2^256 - 2^224 + 2^192)` is `q` times the top limb of p.
#[inline(always)]
pub(super) fn reduce_low(mut t: [u64; 4]) -> [u64; 4] {
    for _ in 0..4 {
        let q = t[0];
        let top = u128::from(q) * 0xffff_ffff_0000_0001;
        let (r0, c) = adc(t[1], q << 32, false);
        let (r1, c) = adc(t[2], q >> 32, c);
        let (r2, c) = adc(t[3], top as u64, c);
        let r3 = ((top >> 64) as u64) + u64::from(c);
        t = [r0, r1, r2, r3];
    }
    t
}

/// `(high 2^256 + low) / 2^256 mod p` for a product of two values below
/// `2^256`: the reduced low half is at most `p` and `high` is below
/// `2^256`, so when their sum carries, what is left is below `p` and the
/// fold cannot carry again.
#[inline(always)]
fn finish(low: [u64; 4], high: &[u64; 4]) -> [u64; 4] {
    let reduced = reduce_low(low);
    let (s0, c) = adc(reduced[0], high[0], false);
    let (s1, c) = adc(reduced[1], high[1], c);
    let (s2, c) = adc(reduced[2], high[2], c);
    let (s3, c) = adc(reduced[3], high[3], c);
    fold(&[s0, s1, s2, s3], u64::from(c)).0
}

/// The Montgomery product `a b 2^-256 mod p`.
#[inline(always)]
pub(super) fn mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let (low, high) = mul_wide(a, b);
    finish(low, &high)
}

/// The Montgomery square `a^2 2^-256 mod p`.
#[inline(always)]
pub(super) fn square(a: &[u64; 4]) -> [u64; 4] {
    let (low, high) = square_wide(a);
    finish(low, &high)
}

/// `a^(p - 2)`, the inverse, by an addition chain of 255 squarings and 12
/// multiplications. With `xk = a^(2^k - 1)`, `p - 2` is, from the top, 32
/// ones, 31 zeros and a one, 96 zeros, 94 ones, a zero, and a one. The
/// powers of a secret are as secret as it is and are wiped.
pub(super) fn invert(a: &[u64; 4]) -> [u64; 4] {
    let squarings = |x: &[u64; 4], times: usize| {
        let mut y = *x;
        for _ in 0..times {
            y = square(&y);
        }
        y
    };
    let mut x2 = mul(&square(a), a);
    let mut x3 = mul(&square(&x2), a);
    let mut x6 = mul(&squarings(&x3, 3), &x3);
    let mut x12 = mul(&squarings(&x6, 6), &x6);
    let mut x15 = mul(&squarings(&x12, 3), &x3);
    let mut x30 = mul(&squarings(&x15, 15), &x15);
    let mut x32 = mul(&squarings(&x30, 2), &x2);
    let mut t = mul(&squarings(&x32, 32), a);
    t = mul(&squarings(&t, 128), &x32);
    t = mul(&squarings(&t, 32), &x32);
    t = mul(&squarings(&t, 30), &x30);
    let inverse = mul(&squarings(&t, 2), a);
    for x in [
        &mut x2, &mut x3, &mut x6, &mut x12, &mut x15, &mut x30, &mut x32, &mut t,
    ] {
        x.zeroize();
    }
    inverse
}

/// `(n - 2) mod 2^128`, the low half of the order's inversion exponent.
const ORDER_EXPONENT_LOW: u128 = 0xbce6_faad_a717_9e84_f3b9_cac2_fc63_254f;

/// `a^(n - 2)` modulo P-256's group order n, the inverse, in Montgomery
/// form. The top half of `n - 2` is 32 ones, 32 zeros, and 64 ones, which
/// an addition chain makes from `xk = a^(2^k - 1)`; the low half goes by
/// sliding windows of up to five bits over `a, a^3, ..., a^31` (Menezes,
/// van Oorschot, and Vanstone, Handbook of Applied Cryptography, 1996,
/// algorithm 14.85): 255 squarings and about 40 multiplications. The
/// exponent is public; the powers of `a` are wiped.
pub(super) fn invert_order(a: &[u64; 4]) -> [u64; 4] {
    let mul = |x: &[u64; 4], y: &[u64; 4]| <P256Order as Modulus<4>>::mul(x, y);
    let square = |x: &[u64; 4]| <P256Order as Modulus<4>>::square(x);
    let squarings = |x: &[u64; 4], times: usize| {
        let mut y = *x;
        for _ in 0..times {
            y = square(&y);
        }
        y
    };
    let mut x2 = mul(&square(a), a);
    let mut x4 = mul(&squarings(&x2, 2), &x2);
    let mut x8 = mul(&squarings(&x4, 4), &x4);
    let mut x16 = mul(&squarings(&x8, 8), &x8);
    let mut x32 = mul(&squarings(&x16, 16), &x16);
    let mut t = squarings(&x32, 32);
    t = mul(&squarings(&t, 32), &x32);
    t = mul(&squarings(&t, 32), &x32);
    let mut odd = [*a; 16];
    let mut a2 = square(a);
    for i in 1..odd.len() {
        odd[i] = mul(&odd[i - 1], &a2);
    }
    let bit = |i: usize| (ORDER_EXPONENT_LOW >> i) & 1 == 1;
    let mut i = 128;
    while i > 0 {
        if !bit(i - 1) {
            t = square(&t);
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
            t = square(&t);
        }
        t = mul(&t, &odd[window >> 1]);
        i = low;
    }
    for x in [&mut x2, &mut x4, &mut x8, &mut x16, &mut x32, &mut a2] {
        x.zeroize();
    }
    odd.zeroize();
    t
}

/// The value in `[0, p)` that `x` stands for: `x - p` when `x` is at or
/// above `p`, which `x + 2^256 - p` carrying shows.
pub(super) fn canonicalize(x: &[u64; 4]) -> [u64; 4] {
    let (less_p, carry) = fold(x, 1);
    let at_least_p = Choice::from(carry as u8);
    core::array::from_fn(|i| u64::conditional_select(&x[i], &less_p[i], at_least_p))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::super::curves::P256Field;
    use super::super::residue::Modulus;

    /// P-256's prime with the generic arithmetic, which keeps residues
    /// below p: the reference.
    #[derive(Clone, Copy)]
    struct Exact;

    impl Modulus<4> for Exact {
        const M: [u64; 4] = <P256Field as Modulus<4>>::M;
    }

    /// Values below 2^256 at the edges of the loose range: zero, one, p and
    /// its neighbours, 2^256 - p and its neighbours, the top of the range,
    /// powers of two at limb edges, and pseudo-random values, some of them
    /// moved above p.
    fn loose_values() -> Vec<[u64; 4]> {
        let p = Exact::M;
        let minus = |x: [u64; 4], small: u64| {
            let (r0, b) = x[0].overflowing_sub(small);
            let (r1, b) = x[1].borrowing_sub(0, b);
            let (r2, b) = x[2].borrowing_sub(0, b);
            [r0, r1, r2, x[3].borrowing_sub(0, b).0]
        };
        let plus = |x: [u64; 4], small: u64| {
            let (r0, c) = x[0].overflowing_add(small);
            let (r1, c) = x[1].carrying_add(0, c);
            let (r2, c) = x[2].carrying_add(0, c);
            [r0, r1, r2, x[3].carrying_add(0, c).0]
        };
        let r_minus_p = [1, 0xffff_ffff_0000_0000, u64::MAX, 0x0000_0000_ffff_fffe];
        let mut out = alloc::vec![
            [0; 4],
            [1, 0, 0, 0],
            minus(p, 1),
            p,
            plus(p, 1),
            plus(p, 0xffff_ffff),
            [u64::MAX; 4],
            minus([u64::MAX; 4], 1),
            minus(r_minus_p, 1),
            r_minus_p,
            plus(r_minus_p, 1),
            [0, 0, 0, 1 << 63],
            [0, 1, 0, 0],
            [u64::MAX, 0, u64::MAX, 0],
            [0, u64::MAX, 0, u64::MAX],
        ];
        let mut state = 0x0123_4567_89ab_cdefu64;
        for i in 0..40 {
            let mut x = [0u64; 4];
            for limb in &mut x {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *limb = state;
            }
            if i % 2 == 0 {
                x[3] |= 0xffff_ffff_0000_0000;
            }
            out.push(x);
        }
        out
    }

    fn reduced(x: &[u64; 4]) -> [u64; 4] {
        let canonical = super::canonicalize(x);
        assert!(bool::from(super::super::residue::is_below(
            &canonical,
            &Exact::M
        )));
        canonical
    }

    #[test]
    fn loose_arithmetic_matches_the_reduced_arithmetic() {
        let values = loose_values();
        for a in &values {
            let ra = reduced(a);
            assert_eq!(reduced(&super::square(a)), Exact::square(&ra));
            for bits in 1..=3 {
                assert_eq!(reduced(&super::shl(a, bits)), Exact::shl(&ra, bits));
            }
            for b in &values {
                let rb = reduced(b);
                assert_eq!(reduced(&super::add(a, b)), Exact::add(&ra, &rb));
                assert_eq!(reduced(&super::sub(a, b)), Exact::sub(&ra, &rb));
                assert_eq!(reduced(&super::mul(a, b)), Exact::mul(&ra, &rb));
            }
        }
    }

    #[test]
    fn addition_chain_inverts_as_fermat_does() {
        for a in loose_values() {
            let ra = reduced(&a);
            let fermat = super::super::residue::Residue::<Exact, 4>::from_montgomery(ra)
                .pow_public(&Exact::M_MINUS_2)
                .canonical();
            let chain = super::super::residue::Residue::<Exact, 4>::from_montgomery(reduced(
                &super::invert(&a),
            ))
            .canonical();
            assert_eq!(chain, fermat);
        }
    }

    /// P-256's group order with the generic inverse.
    #[derive(Clone, Copy)]
    struct GenericOrder;

    impl Modulus<4> for GenericOrder {
        const M: [u64; 4] = <super::P256Order as Modulus<4>>::M;
    }

    #[test]
    fn order_inverse_matches_fermat() {
        let n = GenericOrder::M;
        for a in loose_values() {
            if bool::from(super::super::residue::is_below(&a, &n)) {
                let fermat = super::super::residue::Residue::<GenericOrder, 4>::from_montgomery(a)
                    .pow_public(&GenericOrder::M_MINUS_2)
                    .canonical();
                let chain = super::super::residue::Residue::<GenericOrder, 4>::from_montgomery(
                    super::invert_order(&a),
                )
                .canonical();
                assert_eq!(chain, fermat, "{a:x?}");
            }
        }
    }

    #[test]
    fn canonicalize_takes_p_off_values_at_or_above_p() {
        let p = Exact::M;
        assert_eq!(super::canonicalize(&p), [0; 4]);
        assert_eq!(
            super::canonicalize(&[u64::MAX; 4]),
            [0, 0xffff_ffff_0000_0000, u64::MAX, 0x0000_0000_ffff_fffe]
        );
        let below = [u64::MAX - 1, 0xffff_ffff, 0, 0xffff_ffff_0000_0001];
        assert_eq!(super::canonicalize(&below), below);
    }
}
