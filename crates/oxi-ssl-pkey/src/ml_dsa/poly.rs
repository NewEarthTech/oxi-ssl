//! Polynomials of R_q = Z_q[X]/(X^256 + 1), reduction mod q, and the NTT
//! (FIPS 204 sections 7.5 and 7.6, Appendices A and B).
//!
//! A coefficient is an `i32`. Each function says which range it takes and
//! which it returns. Every reduction takes a quotient by multiplication and
//! shift and multiplies it back, exactly over its input range, so none needs
//! a correction step: Montgomery reduction (Algorithm 49), the nearest
//! multiple of 2^23 inside the inverse NTT, and x − q·⌊x/q⌋ for [`mod_q`]
//! and [`mod_pm_q`]. No coefficient becomes a mask or a select, and none
//! decides a branch, divides, or indexes memory.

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

/// (q − 1)/2, the largest value of a representative mod± q.
const HALF_Q: i32 = (Q - 1) / 2;

/// The largest value [`rem_q`] is given: 2q − 1 offset by 2q + (q − 1)/2 in
/// [`mod_pm_q`].
const REM_MAX: u32 = (4 * Q - 1 + HALF_Q) as u32;

/// ⌈2^49 / q⌉.
const REM_MUL: u64 = (1u64 << 49).div_ceil(Q as u64);

const _: () = assert!(REM_MAX as u64 * (Q as u64 * REM_MUL - (1 << 49)) < 1 << 49);

/// x mod q for x ≤ [`REM_MAX`], exactly, with no correction step.
///
/// (x · REM_MUL) >> 49 is ⌊x / q⌋: x · REM_MUL / 2^49 exceeds x / q by
/// x·e / (q·2^49), where e = q · REM_MUL − 2^49, and the constant assertion
/// above keeps x·e below 2^49, so the excess stays under 1/q, the least
/// distance from x / q up to the next integer. The product stays below 2^53.
fn rem_q(x: u32) -> i32 {
    let quotient = ((u64::from(x) * REM_MUL) >> 49) as u32;
    (x - quotient * Q as u32) as i32
}

/// a mod q, in [0, q), for |a| < 2q.
pub(super) fn mod_q(a: i32) -> i32 {
    rem_q((a + 2 * Q) as u32)
}

/// a mod± q (FIPS 204 section 2.3), in [−(q − 1)/2, (q − 1)/2], for
/// |a| < 2q.
pub(super) fn mod_pm_q(a: i32) -> i32 {
    rem_q((a + 2 * Q + HALF_Q) as u32) - HALF_Q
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
        HALF_Q, N, Poly, Q, Q64, ZETA, ZETAS, inverse_ntt, mod_pm_q, mod_q, montgomery_reduce,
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
        assert_eq!(mod_q(reduced), ZETA as i32);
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
            let actual = product.0.map(|c| i64::from(mod_q(c)));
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
    fn mod_q_and_mod_pm_q_match_their_definitions_on_their_whole_domain() {
        let first_mismatch = (-2 * Q + 1..2 * Q).find(|&a| {
            let reduced = a.rem_euclid(Q);
            let centered = if reduced > HALF_Q {
                reduced - Q
            } else {
                reduced
            };
            (mod_q(a), mod_pm_q(a)) != (reduced, centered)
        });
        assert_eq!(first_mismatch, None);
    }
}
