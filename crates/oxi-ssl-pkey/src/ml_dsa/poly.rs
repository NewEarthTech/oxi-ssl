//! Polynomials of R_q = Z_q[X]/(X^256 + 1), reduction mod q, and the NTT
//! (FIPS 204 sections 7.5 and 7.6, Appendices A and B).
//!
//! A coefficient is an `i32`. Each function says which range it takes and
//! which it returns. Every reduction is arithmetic: Montgomery reduction
//! (Algorithm 49), a Barrett-style reduction by the nearest multiple of 2^23,
//! and the sign mask of an arithmetic shift to add q to a negative value. No
//! reduction branches, divides, or indexes memory by a coefficient.

use zeroize::Zeroize;

/// The modulus q = 2^23 − 2^13 + 1.
pub(super) const Q: i32 = 8_380_417;
/// The number of coefficients of a polynomial.
pub(super) const N: usize = 256;
/// q^−1 mod 2^32 (Algorithm 49, line 1).
const QINV: i32 = 58_728_449;
/// ζ = 1753, a primitive 512th root of unity mod q (Table 1).
const ZETA: i64 = 1753;
const Q64: i64 = Q as i64;
/// 2^32 mod q: the Montgomery form of 1.
const MONT: i64 = (1 << 32) % Q64;

/// A polynomial of R_q, or an element of T_q, the NTT domain.
#[derive(Clone)]
pub(super) struct Poly(pub(super) [i32; N]);

impl Poly {
    pub(super) const ZERO: Self = Self([0; N]);
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

const fn pow_mod(base: i64, mut exponent: u32) -> i64 {
    let mut result = 1;
    let mut square = base % Q64;
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = result * square % Q64;
        }
        square = square * square % Q64;
        exponent >>= 1;
    }
    result
}

/// ζ^BitRev8(m) mod q for m = 0..256 (Appendix B), times 2^32 so that a
/// Montgomery reduction of a product with one leaves the plain product.
const ZETAS: [i32; N] = {
    let mut zetas = [0; N];
    let mut m = 0;
    while m < N {
        let exponent = (m as u8).reverse_bits() as u32;
        zetas[m] = (pow_mod(ZETA, exponent) * MONT % Q64) as i32;
        m += 1;
    }
    zetas
};

/// 256^−1 · 2^64 mod q. Algorithm 42 scales by f = 256^−1 at the end. The
/// two extra factors of 2^32 cancel the Montgomery reduction that applies
/// this constant and the one that formed each pointwise product.
const INVERSE_SCALE: i32 = {
    let inverse_256 = pow_mod(256, Q as u32 - 2);
    (inverse_256 * MONT % Q64 * MONT % Q64) as i32
};

/// a · 2^−32 mod q, in (−q, q), for |a| < 2^31·q (Algorithm 49).
pub(super) fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - i64::from(t) * Q64) >> 32) as i32
}

/// A representative of a mod q in (−q, q), for |a| ≤ 2^31 − 2^22 − 1.
///
/// It subtracts the multiple of q whose quotient is a / 2^23 rounded to the
/// nearest integer, which approximates a / q because q is close to 2^23.
pub(super) fn reduce(a: i32) -> i32 {
    let quotient = (a + (1 << 22)) >> 23;
    a - quotient * Q
}

/// a + q if a is negative, else a: maps (−q, q) to [0, q).
pub(super) fn add_q_if_negative(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// a mod q in [0, q), for |a| ≤ 2^31 − 2^22 − 1.
pub(super) fn freeze(a: i32) -> i32 {
    add_q_if_negative(reduce(a))
}

/// a mod± q, the representative in (−(q − 1)/2, (q − 1)/2], for a in
/// [0, q).
pub(super) fn center(a: i32) -> i32 {
    a - (Q & (((Q - 1) / 2 - a) >> 31))
}

/// |a|, without a branch.
pub(super) fn abs(a: i32) -> i32 {
    let sign = a >> 31;
    (a ^ sign) - sign
}

/// The NTT of `w` in place (Algorithm 41), with Montgomery reduction.
///
/// Takes coefficients with |w_i| < q and returns |ŵ_i| < 9q: each of the
/// eight layers adds at most q.
pub(super) fn ntt(w: &mut Poly) {
    let mut len = N / 2;
    while len >= 1 {
        let zetas = &ZETAS[N / 2 / len..N / len];
        for (block, &zeta) in w.0.chunks_exact_mut(2 * len).zip(zetas) {
            let (low, high) = block.split_at_mut(len);
            for (a, b) in low.iter_mut().zip(high) {
                let t = montgomery_reduce(i64::from(zeta) * i64::from(*b));
                *b = *a - t;
                *a += t;
            }
        }
        len /= 2;
    }
}

/// NTT^−1 in place (Algorithm 42) of a sum of products formed with
/// [`multiply_accumulate`].
///
/// Each such product carries a factor 2^−32 from its Montgomery reduction,
/// and this function multiplies it back, so the result is the plain inverse
/// transform of the pointwise product. Takes |ŵ_i| < 2^29 and returns
/// coefficients in (−q, q). Every sum is reduced as it is formed, so no
/// coefficient grows past 2q between layers.
pub(super) fn inverse_ntt(w: &mut Poly) {
    let mut len = 1;
    while len < N {
        let zetas = ZETAS[N / 2 / len..N / len].iter().rev();
        for (block, &zeta) in w.0.chunks_exact_mut(2 * len).zip(zetas) {
            let (low, high) = block.split_at_mut(len);
            for (a, b) in low.iter_mut().zip(high) {
                let t = *a;
                *a = reduce(t + *b);
                *b = montgomery_reduce(-i64::from(zeta) * i64::from(t - *b));
            }
        }
        len *= 2;
    }
    for a in &mut w.0 {
        *a = montgomery_reduce(i64::from(INVERSE_SCALE) * i64::from(*a));
    }
}

/// acc += â ∘ b̂ (Algorithms 44 and 45), each product Montgomery-reduced.
///
/// Takes â with |â_i| < q and b̂ with |b̂_i| < 9q, so each product is in
/// (−q, q) and a sum of up to seven products stays below 7q.
pub(super) fn multiply_accumulate(acc: &mut Poly, a: &Poly, b: &Poly) {
    for ((c, &x), &y) in acc.0.iter_mut().zip(&a.0).zip(&b.0) {
        *c += montgomery_reduce(i64::from(x) * i64::from(y));
    }
}

/// out = Â ∘ v̂ (Algorithm 48), each entry a sum of Montgomery-reduced
/// products; see [`multiply_accumulate`].
pub(super) fn matrix_vector<const K: usize, const L: usize>(
    a: &[[Poly; L]; K],
    v: &[Poly; L],
    out: &mut [Poly; K],
) {
    for (row, entry) in a.iter().zip(out.iter_mut()) {
        entry.0 = [0; N];
        for (a, v) in row.iter().zip(v) {
            multiply_accumulate(entry, a, v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        N, Poly, Q, Q64, ZETA, ZETAS, abs, center, freeze, inverse_ntt, montgomery_reduce,
        multiply_accumulate, ntt, pow_mod, reduce,
    };

    /// The product of a and b in Z_q[X]/(X^256 + 1), by the schoolbook method.
    fn negacyclic_product(a: &Poly, b: &Poly) -> [i64; N] {
        let mut product = [0i64; N];
        for (i, &x) in a.0.iter().enumerate() {
            for (j, &y) in b.0.iter().enumerate() {
                let term = i64::from(x) * i64::from(y) % Q64;
                if i + j < N {
                    product[i + j] += term;
                } else {
                    product[i + j - N] -= term;
                }
            }
        }
        product.map(|c| c.rem_euclid(Q64))
    }

    /// Deterministic coefficients spread over (−q, q).
    fn pseudo_random_poly(seed: u64) -> Poly {
        let mut state = seed;
        let mut poly = Poly::ZERO;
        for c in &mut poly.0 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *c = ((state >> 33) % (2 * Q as u64 - 1)) as i32 - (Q - 1);
        }
        poly
    }

    #[test]
    fn zetas_match_fips_204_appendix_b() {
        let plain: alloc::vec::Vec<_> = [1usize, 2, 8, 64, 128, 255]
            .iter()
            .map(|&m| pow_mod(ZETA, u32::from((m as u8).reverse_bits())))
            .collect();
        assert_eq!(
            plain,
            [4_808_194, 3_765_607, 7_778_734, 3_073_009, 1753, 7_648_983]
        );
    }

    #[test]
    fn zetas_are_in_montgomery_form() {
        // montgomery_reduce(x · ζ·2^32) = x·ζ.
        let reduced = montgomery_reduce(i64::from(ZETAS[128]));
        assert_eq!(freeze(reduced), ZETA as i32);
    }

    #[test]
    fn ntt_product_matches_schoolbook_negacyclic_product() {
        for seed in 0..4 {
            let a = pseudo_random_poly(seed);
            let b = pseudo_random_poly(seed + 100);
            let expected = negacyclic_product(&a, &b);
            let (mut a_hat, mut b_hat) = (a.clone(), b.clone());
            ntt(&mut a_hat);
            ntt(&mut b_hat);
            let mut product = Poly::ZERO;
            multiply_accumulate(&mut product, &a_hat, &b_hat);
            inverse_ntt(&mut product);
            let actual = product.0.map(|c| i64::from(freeze(c)));
            assert_eq!(actual, expected, "seed {seed}");
        }
    }

    #[test]
    fn reduce_stays_within_q_at_the_extremes_of_its_range() {
        let limit = i32::MAX - (1 << 22);
        for a in [-limit, -limit + 1, -Q, -1, 0, 1, Q, limit - 1, limit] {
            let r = reduce(a);
            assert!(r.abs() < Q, "reduce({a}) = {r}");
            assert_eq!((i64::from(a) - i64::from(r)) % Q64, 0, "reduce({a})");
        }
    }

    #[test]
    fn montgomery_reduce_divides_by_2_to_the_32_mod_q() {
        let bound = (1i64 << 31) * Q64;
        for a in [
            -bound + 1,
            -bound + 2,
            -1,
            0,
            1,
            12_345_678_901,
            bound - 2,
            bound - 1,
        ] {
            let r = montgomery_reduce(a);
            assert!(r.abs() < Q, "montgomery_reduce({a}) = {r}");
            assert_eq!((i64::from(r) * (1 << 32) - a).rem_euclid(Q64), 0, "{a}");
        }
    }

    #[test]
    fn center_and_abs_give_the_symmetric_representative() {
        let half = (Q - 1) / 2;
        let pairs: alloc::vec::Vec<_> = [0, 1, half, half + 1, Q - 1]
            .iter()
            .map(|&a| (center(a), abs(center(a))))
            .collect();
        assert_eq!(
            pairs,
            [(0, 0), (1, 1), (half, half), (-half, half), (-1, 1)]
        );
    }
}
