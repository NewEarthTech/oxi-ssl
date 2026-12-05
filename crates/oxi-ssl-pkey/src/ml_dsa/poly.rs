//! Polynomials of R_q = Z_q[X]/(X^256 + 1), reduction mod q, and the NTT
//! (FIPS 204 sections 7.5 and 7.6, Appendices A and B).
//!
//! Four types hold a polynomial:
//!
//! - [`Poly`]: coefficients as signed integers, each function stating
//!   their range.
//! - [`Ntt`]: an element of T_q as [`ntt`] returns it, as unsigned
//!   representatives below 18q, in the coefficient order of FIPS 204
//!   Algorithm 41.
//! - [`Scaled`]: an element of T_q kept to be multiplied, each coefficient
//!   times 2^32/256 mod q, in [0, 2q). A product with it carries the factor
//!   256^−1 that Algorithm 42 applies after the inverse transform, so
//!   [`inverse_ntt`] leaves that step out. Only [`scale`], which takes an
//!   [`Ntt`], and [`Scaled::sample`] make one.
//! - [`Product`]: a sum of products of an [`Ntt`] and a [`Scaled`]
//!   operand. Only [`multiply`], [`multiply_accumulate`],
//!   [`multiply_subtract`] and [`row_product`] make one, and it is the only
//!   input [`inverse_ntt`] takes, so every inverse transform gets the factor
//!   256^−1 exactly once.
//!
//! Only this module reads or writes the coefficients of the last three, so
//! none can pass for another.
//!
//! The transforms and products use Montgomery reduction (Algorithm 49) in
//! its unsigned form: x·2^−32 mod q is x plus the multiple of q that clears
//! its low 32 bits, shifted down, which lies in [0, 2q) for x < 2^32·q.
//! Unsigned 32 × 32 → 64-bit products are what SSE2's `pmuludq` computes,
//! so the compiler vectorizes the transforms with x86-64's baseline SIMD;
//! the signed form needs a multiplication SSE2 lacks. Each layer of the
//! forward transform adds 2q to the bound, and the inverse transform
//! reduces its sums once, at its fourth layer.
//!
//! The arithmetic follows Seiler, "Faster AVX2 optimized NTT multiplication
//! for Ring-LWE lattice cryptography" (IACR ePrint 2018/039): Montgomery
//! twiddle factors with their products by −q^−1 precomputed, lazy
//! reduction between layers, and the last two layers of the forward
//! transform (the first two of the inverse) merged into one pass over
//! groups of four coefficients.
//!
//! No coefficient becomes a mask or a select, and none decides a branch,
//! divides, or indexes memory: every quotient is a multiplication and a
//! shift, exact over the range its function states.

use zeroize::Zeroize;

/// The modulus q = 2^23 − 2^13 + 1.
pub(super) const Q: i32 = 8_380_417;
/// q as an unsigned representative.
const QU: u32 = Q as u32;
/// The number of coefficients of a polynomial.
pub(super) const N: usize = 256;
/// q^−1 mod 2^32 (Algorithm 49, line 1).
const QINV: u32 = 58_728_449;
/// −q^−1 mod 2^32: the factor that gives the multiple of q clearing the low
/// 32 bits of a product.
const QNEG: u32 = QINV.wrapping_neg();
/// ζ = 1753, a primitive 512th root of unity mod q (Table 1).
const ZETA: i64 = 1753;
const Q64: i64 = Q as i64;
/// 2^32 mod q: the Montgomery form of 1.
const MONT: i64 = (1 << 32) % Q64;

const _: () = assert!(QU.wrapping_mul(QINV) == 1);

/// A polynomial of R_q with signed coefficients.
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

/// An element of T_q as [`ntt`] returns it (see the module docs).
pub(super) struct Ntt([u32; N]);

impl Ntt {
    pub(super) const ZERO: Self = Self([0; N]);
}

impl Zeroize for Ntt {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// An element of T_q kept to be multiplied: each coefficient times 2^32/256
/// mod q, in [0, 2q) (see the module docs).
#[derive(Clone)]
pub(super) struct Scaled([u32; N]);

impl Scaled {
    pub(super) const ZERO: Self = Self([0; N]);

    /// The [`Scaled`] form of an element of T_q that `fill` writes, with
    /// coefficients below 2^32, such as a sample of ExpandA. `fill` writes
    /// in place, so no copy of the element is left anywhere else.
    pub(super) fn sample(&mut self, fill: impl FnOnce(&mut [u32; N])) {
        fill(&mut self.0);
        for c in &mut self.0 {
            *c = montgomery(u64::from(*c) * u64::from(SCALE));
        }
    }
}

impl Zeroize for Scaled {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// A sum of products, the input of [`inverse_ntt`] (see the module docs).
pub(super) struct Product([u32; N]);

impl Product {
    pub(super) const ZERO: Self = Self([0; N]);
}

impl Zeroize for Product {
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
const ZETAS: [u32; N] = {
    let mut zetas = [0; N];
    let mut m = 0;
    while m < N {
        let exponent = (m as u8).reverse_bits() as u32;
        zetas[m] = (pow_mod(ZETA, exponent) * MONT % Q64) as u32;
        m += 1;
    }
    zetas
};

/// ZETAS[m] · −q^−1 mod 2^32, which gives the low half of the Montgomery
/// reduction of a product with ZETAS[m] without waiting for the product.
const ZETAS_QNEG: [u32; N] = {
    let mut out = [0; N];
    let mut m = 0;
    while m < N {
        out[m] = ZETAS[m].wrapping_mul(QNEG);
        m += 1;
    }
    out
};

/// 256^−1 · 2^64 mod q: a Montgomery reduction of a product with it leaves
/// the product times 2^32/256, the factor of a [`Scaled`] coefficient.
const SCALE: u32 = {
    let inverse_256 = pow_mod(256, Q as u32 - 2);
    (inverse_256 * MONT % Q64 * MONT % Q64) as u32
};

const _: () = assert!(SCALE < QU);

/// x · 2^−32 mod q, in [0, 2q), for x < 2^32·q (Algorithm 49 with the
/// unsigned representative): m clears the low 32 bits of x + m·q, and the
/// quotient (x + m·q) / 2^32 is below x / 2^32 + q.
fn montgomery(x: u64) -> u32 {
    let m = ((x & 0xffff_ffff) * u64::from(QNEG)) & 0xffff_ffff;
    ((x + m * u64::from(QU)) >> 32) as u32
}

/// b · ZETAS[m] · 2^−32 mod q, in [0, 2q), for any b, given ZETAS[m] and
/// ZETAS_QNEG[m]: b · ZETAS[m] < 2^32·q, so [`montgomery`] applies.
fn twiddle(b: u32, zeta: u32, zeta_qneg: u32) -> u32 {
    let m = (u64::from(b) * u64::from(zeta_qneg)) & 0xffff_ffff;
    ((u64::from(b) * u64::from(zeta) + m * u64::from(QU)) >> 32) as u32
}

/// A representative of x mod q in [0, 2q), for any x: x minus q times
/// ⌊x / 2^23⌋, which is at most ⌊x / q⌋ and falls short of it by less than
/// x·2^13 / 2^46 + 1 < q / 2^23 · 2^9 + 1.
fn reduce(x: u32) -> u32 {
    x - (x >> 23) * QU
}

/// The bound below which [`mod_q`] is exact.
pub(super) const MOD_Q_DOMAIN: u32 = 1 << 29;

/// ⌈2^52 / q⌉.
const REM_MUL: u64 = (1u64 << 52).div_ceil(Q as u64);

const _: () = assert!(MOD_Q_DOMAIN as u64 * (Q as u64 * REM_MUL - (1 << 52)) < 1 << 52);
const _: () = assert!(REM_MUL < 1 << 32);

/// x mod q, in [0, q), for x below [`MOD_Q_DOMAIN`], exactly, with no
/// correction step.
///
/// (x · REM_MUL) >> 52 is ⌊x / q⌋: x · REM_MUL / 2^52 exceeds x / q by
/// x·e / (q·2^52), where e = q · REM_MUL − 2^52, and the constant assertion
/// above keeps x·e below 2^52, so the excess stays under 1/q, the least
/// distance from x / q up to the next integer. REM_MUL is below 2^32, so the
/// product is one unsigned 32 × 32-bit multiplication.
pub(super) fn mod_q(x: u32) -> i32 {
    let quotient = ((u64::from(x) * REM_MUL) >> 52) as u32;
    (x - quotient * QU) as i32
}

/// (q − 1)/2, the largest value of a representative mod± q.
pub(super) const HALF_Q: u32 = (QU - 1) / 2;

/// x mod± q (FIPS 204 section 2.3), in [−(q − 1)/2, (q − 1)/2], for x below
/// [`MOD_Q_DOMAIN`] − (q − 1)/2.
pub(super) fn mod_pm_q(x: u32) -> i32 {
    mod_q(x + HALF_Q) - HALF_Q as i32
}

/// The twiddle factors of one butterfly of the two layers that work inside
/// groups of four coefficients, one per group, in arrays a loop over the
/// groups reads in order.
struct GroupTwiddles {
    zeta: [u32; N / 4],
    zeta_qneg: [u32; N / 4],
}

/// The twiddles ZETAS[first + step·g] for the groups g = 0..64, with step
/// negative for the inverse transform's descending order.
const fn group_twiddles(first: usize, step: isize) -> GroupTwiddles {
    let mut out = GroupTwiddles {
        zeta: [0; N / 4],
        zeta_qneg: [0; N / 4],
    };
    let mut g = 0;
    while g < N / 4 {
        let m = (first as isize + step * g as isize) as usize;
        out.zeta[g] = ZETAS[m];
        out.zeta_qneg[g] = ZETAS_QNEG[m];
        g += 1;
    }
    out
}

/// Layer 7 of Algorithm 41 (len = 2) pairs coefficients 0 and 2, 1 and 3 of
/// group g under ζ[64 + g]; layer 8 (len = 1) pairs 0 and 1 under
/// ζ[128 + 2g] and 2 and 3 under ζ[129 + 2g].
const FORWARD_LEN2: GroupTwiddles = group_twiddles(64, 1);
const FORWARD_LEN1_LOW: GroupTwiddles = group_twiddles(128, 2);
const FORWARD_LEN1_HIGH: GroupTwiddles = group_twiddles(129, 2);
/// Algorithm 42 runs the same layers in reverse with the twiddles counted
/// down from the end: ζ[255 − 2g] and ζ[254 − 2g] at len = 1, then
/// ζ[127 − g] at len = 2.
const INVERSE_LEN1_LOW: GroupTwiddles = group_twiddles(255, -2);
const INVERSE_LEN1_HIGH: GroupTwiddles = group_twiddles(254, -2);
const INVERSE_LEN2: GroupTwiddles = group_twiddles(127, -1);

/// One layer of Algorithm 41 with half-block length `len` ≥ 4 in place: each
/// butterfly adds less than 2q to the bound of its pair.
fn forward_layer(w: &mut [u32; N], len: usize) {
    let first = N / 2 / len;
    let twiddles = ZETAS[first..2 * first]
        .iter()
        .zip(&ZETAS_QNEG[first..2 * first]);
    for (block, (&zeta, &zeta_qneg)) in w.chunks_exact_mut(2 * len).zip(twiddles) {
        let (low, high) = block.split_at_mut(len);
        for (a, b) in low.iter_mut().zip(high) {
            let t = twiddle(*b, zeta, zeta_qneg);
            *b = *a + 2 * QU - t;
            *a += t;
        }
    }
}

/// The NTT of `f` into `out` (Algorithm 41).
///
/// Takes coefficients with |f_i| < q and returns ŵ_i < 18q: the first layer
/// offsets them by q into (0, 2q), and each of the eight layers adds less
/// than 2q.
pub(super) fn ntt(f: &Poly, out: &mut Ntt) {
    // Layer 1 (len = 128), reading f.
    let (low, high) = out.0.split_at_mut(N / 2);
    let (f_low, f_high) = f.0.split_at(N / 2);
    for (((a, b), &x), &y) in low.iter_mut().zip(high).zip(f_low).zip(f_high) {
        let x = (x + Q) as u32;
        let t = twiddle((y + Q) as u32, ZETAS[1], ZETAS_QNEG[1]);
        *a = x + t;
        *b = x + 2 * QU - t;
    }
    for len in [64, 32, 16, 8, 4] {
        forward_layer(&mut out.0, len);
    }
    // Layers 7 and 8 (len = 2 and 1) per group of four coefficients.
    let twiddles = (FORWARD_LEN2.zeta.iter().zip(&FORWARD_LEN2.zeta_qneg))
        .zip(
            FORWARD_LEN1_LOW
                .zeta
                .iter()
                .zip(&FORWARD_LEN1_LOW.zeta_qneg),
        )
        .zip(
            FORWARD_LEN1_HIGH
                .zeta
                .iter()
                .zip(&FORWARD_LEN1_HIGH.zeta_qneg),
        );
    for (group, (((&z2, &z2q), (&z1, &z1q)), (&z1h, &z1hq))) in
        out.0.as_chunks_mut::<4>().0.iter_mut().zip(twiddles)
    {
        let [a0, a1, a2, a3] = *group;
        let (t2, t3) = (twiddle(a2, z2, z2q), twiddle(a3, z2, z2q));
        let (b0, b1, b2, b3) = (a0 + t2, a1 + t3, a0 + 2 * QU - t2, a1 + 2 * QU - t3);
        let (t1, t3) = (twiddle(b1, z1, z1q), twiddle(b3, z1h, z1hq));
        *group = [b0 + t1, b0 + 2 * QU - t1, b2 + t3, b2 + 2 * QU - t3];
    }
}

/// One layer of Algorithm 42 with half-block length `len` ≥ 4 in place,
/// for coefficients below `bound`: sums below 2·`bound`, reduced to [0, 2q)
/// when `REDUCE`, and differences, offset by `bound` to stay positive,
/// multiplied by the twiddle into [0, 2q).
fn inverse_layer<const REDUCE: bool>(w: &mut [u32; N], len: usize, bound: u32) {
    let first = N / 2 / len;
    let twiddles = ZETAS[first..2 * first]
        .iter()
        .zip(&ZETAS_QNEG[first..2 * first])
        .rev();
    for (block, (&zeta, &zeta_qneg)) in w.chunks_exact_mut(2 * len).zip(twiddles) {
        let (low, high) = block.split_at_mut(len);
        for (a, b) in low.iter_mut().zip(high) {
            let difference = *b + bound - *a;
            *a += *b;
            if REDUCE {
                *a = reduce(*a);
            }
            *b = twiddle(difference, zeta, zeta_qneg);
        }
    }
}

/// 256 · NTT^−1(ŵ) in place, returned as its coefficients: Algorithm 42
/// without the multiplication by 256^−1 at its end, which the [`Scaled`]
/// operand of every product that forms ŵ carries instead.
///
/// The butterfly ζ · (b − a) of Algorithm 42 lines 11 to 13 is computed as
/// ζ · (b + bound − a), the bound of the layer's input keeping it positive.
/// Takes ŵ_i < 16q and returns coefficients below 32q: the sums double the
/// bound at each layer, from 16q to 256q after four, where they are reduced
/// to [0, 2q), and from there to 32q after the last four; the differences
/// are multiplied into [0, 2q). No value reaches 512q < 2^32.
pub(super) fn inverse_ntt(w: &mut Product) -> &[u32; N] {
    // Layers 1 and 2 (len = 1 and 2) per group of four coefficients.
    let twiddles = (INVERSE_LEN1_LOW
        .zeta
        .iter()
        .zip(&INVERSE_LEN1_LOW.zeta_qneg))
    .zip(
        INVERSE_LEN1_HIGH
            .zeta
            .iter()
            .zip(&INVERSE_LEN1_HIGH.zeta_qneg),
    )
    .zip(INVERSE_LEN2.zeta.iter().zip(&INVERSE_LEN2.zeta_qneg));
    for (group, (((&z1, &z1q), (&z1h, &z1hq)), (&z2, &z2q))) in
        w.0.as_chunks_mut::<4>().0.iter_mut().zip(twiddles)
    {
        let [a0, a1, a2, a3] = *group;
        let (b0, b1) = (a0 + a1, twiddle(a1 + 16 * QU - a0, z1, z1q));
        let (b2, b3) = (a2 + a3, twiddle(a3 + 16 * QU - a2, z1h, z1hq));
        *group = [
            b0 + b2,
            b1 + b3,
            twiddle(b2 + 32 * QU - b0, z2, z2q),
            twiddle(b3 + 32 * QU - b1, z2, z2q),
        ];
    }
    inverse_layer::<false>(&mut w.0, 4, 64 * QU);
    inverse_layer::<true>(&mut w.0, 8, 128 * QU);
    inverse_layer::<false>(&mut w.0, 16, 2 * QU);
    inverse_layer::<false>(&mut w.0, 32, 4 * QU);
    inverse_layer::<false>(&mut w.0, 64, 8 * QU);
    inverse_layer::<false>(&mut w.0, 128, 16 * QU);
    &w.0
}

/// The [`Scaled`] form of an [`ntt`] output.
pub(super) fn scale(a: &Ntt, out: &mut Scaled) {
    for (c, &x) in out.0.iter_mut().zip(&a.0) {
        *c = montgomery(u64::from(x) * u64::from(SCALE));
    }
}

/// out = â ∘ b̂ (Algorithm 45): each product Montgomery-reduced into [0, 2q),
/// for â < 18q and b̂ < 2q, whose product stays below 2^32·q.
pub(super) fn multiply(out: &mut Product, a: &Ntt, b: &Scaled) {
    for ((c, &x), &y) in out.0.iter_mut().zip(&a.0).zip(&b.0) {
        *c = montgomery(u64::from(x) * u64::from(y));
    }
}

/// acc += â ∘ b̂ (Algorithms 44 and 45), as [`multiply`]: a sum of k
/// products stays below 2kq.
pub(super) fn multiply_accumulate(acc: &mut Product, a: &Ntt, b: &Scaled) {
    for ((c, &x), &y) in acc.0.iter_mut().zip(&a.0).zip(&b.0) {
        *c += montgomery(u64::from(x) * u64::from(y));
    }
}

/// acc −= â ∘ b̂ (Algorithm 46), as 2q minus each product, which keeps every
/// coefficient positive and adds less than 2q to its bound.
pub(super) fn multiply_subtract(acc: &mut Product, a: &Ntt, b: &Scaled) {
    for ((c, &x), &y) in acc.0.iter_mut().zip(&a.0).zip(&b.0) {
        *c += 2 * QU - montgomery(u64::from(x) * u64::from(y));
    }
}

/// out = Σ_j Â[j] ∘ v̂[j], one row of Algorithm 48: below 2ℓq ≤ 14q.
pub(super) fn row_product<const L: usize>(row: &[Scaled; L], v: &[Ntt; L], out: &mut Product) {
    let (first, rest) = (row.split_first(), v.split_first());
    if let (Some((a, row)), Some((x, v))) = (first, rest) {
        multiply(out, x, a);
        for (a, x) in row.iter().zip(v) {
            multiply_accumulate(out, x, a);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{
        HALF_Q, MOD_Q_DOMAIN, N, Ntt, Poly, Product, Q, Q64, QU, Scaled, ZETA, ZETAS, inverse_ntt,
        mod_pm_q, mod_q, montgomery, multiply, multiply_accumulate, multiply_subtract, ntt,
        pow_mod, reduce, scale, twiddle,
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

    /// A deterministic generator of 64-bit values.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 16
        }

        /// A value in [0, bound).
        fn below(&mut self, bound: u32) -> u32 {
            (self.next() % u64::from(bound)) as u32
        }

        /// Coefficients spread over (−q, q), with the extremes ±(q − 1)
        /// every 16th coefficient.
        fn poly(&mut self) -> Poly {
            let mut poly = Poly::ZERO;
            for (i, c) in poly.0.iter_mut().enumerate() {
                *c = match i % 16 {
                    0 => Q - 1,
                    8 => 1 - Q,
                    _ => self.below(2 * QU - 1) as i32 - (Q - 1),
                };
            }
            poly
        }
    }

    /// The NTT and inverse NTT this module had before the unsigned forms:
    /// signed Montgomery reduction and coefficients in (−9q, 9q), checked
    /// against the schoolbook product. The new transforms must agree with
    /// it mod q.
    mod reference {
        use super::super::{N, Q, Q64};

        const QINV: i32 = 58_728_449;

        fn montgomery_reduce(a: i64) -> i32 {
            let t = (a as i32).wrapping_mul(QINV);
            ((a - i64::from(t) * Q64) >> 32) as i32
        }

        fn zeta(m: usize) -> i64 {
            i64::from(super::super::ZETAS[m])
        }

        pub(super) fn ntt(w: &mut [i32; N]) {
            let mut len = N / 2;
            let mut m = 0;
            while len >= 1 {
                for block in w.chunks_exact_mut(2 * len) {
                    m += 1;
                    let (low, high) = block.split_at_mut(len);
                    for (a, b) in low.iter_mut().zip(high) {
                        let t = montgomery_reduce(zeta(m) * i64::from(*b));
                        *b = *a - t;
                        *a += t;
                    }
                }
                len /= 2;
            }
        }

        /// Algorithm 42 with its final multiplication by 256^−1, on
        /// coefficients reduced mod q.
        pub(super) fn inverse_ntt(w: &mut [i64; N]) {
            let mut len = 1;
            let mut m = N;
            while len < N {
                for block in w.chunks_exact_mut(2 * len) {
                    m -= 1;
                    let (low, high) = block.split_at_mut(len);
                    for (a, b) in low.iter_mut().zip(high) {
                        let t = *a;
                        *a = (t + *b) % Q64;
                        let difference = (t - *b) % Q64;
                        *b = i64::from(montgomery_reduce(-zeta(m) * difference));
                    }
                }
                len *= 2;
            }
            let inverse_256 = super::super::pow_mod(256, Q as u32 - 2);
            for a in w {
                *a = (*a * inverse_256).rem_euclid(Q64);
            }
        }
    }

    #[test]
    fn zetas_match_fips_204_appendix_b() {
        let plain: Vec<_> = [1usize, 2, 8, 64, 128, 255]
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
        // montgomery(x · ζ·2^32) = x·ζ.
        let reduced = montgomery(u64::from(ZETAS[128]));
        assert_eq!(reduced % QU, ZETA as u32);
    }

    #[test]
    fn montgomery_divides_by_2_to_the_32_mod_q_into_0_to_2q() {
        let limit = (1u64 << 32) * u64::from(QU);
        for x in [0, 1, 2, 12_345_678_901, limit / 2, limit - 2, limit - 1] {
            let r = montgomery(x);
            assert!(r < 2 * QU, "montgomery({x}) = {r}");
            let back = (u128::from(r) << 32) % u128::from(QU);
            assert_eq!(back, u128::from(x) % u128::from(QU), "{x}");
        }
    }

    #[test]
    fn twiddle_is_below_2q_for_every_32_bit_input() {
        for m in [1, 64, 128, 255] {
            for b in [0, 1, QU - 1, 18 * QU, 512 * QU - 1, u32::MAX] {
                let t = twiddle(b, ZETAS[m], ZETAS[m].wrapping_mul(super::QNEG));
                assert!(t < 2 * QU, "twiddle({b}, ζ[{m}]) = {t}");
                let expected = u64::from(b) * u64::from(ZETAS[m]) % u64::from(QU);
                let got = (u128::from(t) << 32) % u128::from(QU);
                assert_eq!(got, u128::from(expected), "{b}, ζ[{m}]");
            }
        }
    }

    #[test]
    fn reduce_is_below_2q_and_congruent_at_the_extremes() {
        for x in [0, 1, QU - 1, QU, 2 * QU, 256 * QU - 1, 511 * QU, u32::MAX] {
            let r = reduce(x);
            assert!(r < 2 * QU, "reduce({x}) = {r}");
            assert_eq!((x - r) % QU, 0, "reduce({x})");
        }
    }

    #[test]
    fn mod_q_and_mod_pm_q_match_their_definitions_on_their_whole_domain() {
        let first_mismatch = (0..MOD_Q_DOMAIN).find(|&x| mod_q(x) != (x % QU) as i32);
        assert_eq!(first_mismatch, None);
        let first_mismatch = (0..MOD_Q_DOMAIN - HALF_Q).find(|&x| {
            let reduced = (x % QU) as i32;
            let centered = if reduced > HALF_Q as i32 {
                reduced - Q
            } else {
                reduced
            };
            mod_pm_q(x) != centered
        });
        assert_eq!(first_mismatch, None);
    }

    #[test]
    fn ntt_matches_the_signed_reference_mod_q_and_stays_below_18q() {
        let mut rng = Lcg(1);
        for _ in 0..200 {
            let f = rng.poly();
            let mut expected = f.0;
            reference::ntt(&mut expected);
            let mut hat = Ntt::ZERO;
            ntt(&f, &mut hat);
            for (i, (&got, &want)) in hat.0.iter().zip(&expected).enumerate() {
                assert!(got < 18 * QU, "coefficient {i}: {got}");
                assert_eq!(got % QU, want.rem_euclid(Q) as u32, "coefficient {i}");
            }
        }
    }

    /// An element of T_q with every coefficient below `bound`, its largest
    /// value `bound − 1` every 16th coefficient.
    fn ntt_below(rng: &mut Lcg, bound: u32) -> Product {
        let mut hat = Product::ZERO;
        for (i, c) in hat.0.iter_mut().enumerate() {
            *c = if i % 16 == 3 {
                bound - 1
            } else {
                rng.below(bound)
            };
        }
        hat
    }

    #[test]
    fn inverse_ntt_matches_the_reference_up_to_256_and_stays_below_32q() {
        let mut rng = Lcg(2);
        for bound in [1, 2 * QU, 16 * QU] {
            for _ in 0..100 {
                let hat = ntt_below(&mut rng, bound);
                let mut expected = hat.0.map(|c| i64::from(c % QU));
                reference::inverse_ntt(&mut expected);
                let mut w = Product(hat.0);
                let w = inverse_ntt(&mut w);
                for (i, (&got, &want)) in w.iter().zip(&expected).enumerate() {
                    assert!(got < 32 * QU, "coefficient {i}: {got}");
                    let want = (want * 256).rem_euclid(Q64) as u32;
                    assert_eq!(got % QU, want, "bound {bound}, coefficient {i}");
                }
            }
        }
    }

    #[test]
    fn inverse_ntt_takes_every_coefficient_at_16q_minus_1() {
        let mut w = Product([16 * QU - 1; N]);
        let w = inverse_ntt(&mut w);
        assert!(w.iter().all(|&c| c < 32 * QU));
        let mut expected = [Q64 - 1; N];
        reference::inverse_ntt(&mut expected);
        let got: Vec<i64> = w.iter().map(|&c| i64::from(c % QU)).collect();
        let want: Vec<i64> = expected
            .iter()
            .map(|&c| (c * 256).rem_euclid(Q64))
            .collect();
        assert_eq!(got, want);
    }

    /// The scaled form of `f`'s NTT, as a key keeps s1, s2, and t0.
    fn scaled_ntt(f: &Poly) -> Scaled {
        let mut hat = Ntt::ZERO;
        ntt(f, &mut hat);
        let mut out = Scaled::ZERO;
        scale(&hat, &mut out);
        out
    }

    #[test]
    fn ntt_product_matches_schoolbook_negacyclic_product() {
        let mut rng = Lcg(3);
        for _ in 0..4 {
            let (a, b, c) = (rng.poly(), rng.poly(), rng.poly());
            let mut a_hat = Ntt::ZERO;
            ntt(&a, &mut a_hat);
            let b_scaled = scaled_ntt(&b);
            let c_scaled = scaled_ntt(&c);
            assert!(b_scaled.0.iter().all(|&x| x < 2 * QU));
            // a·b + a·b − a·c, through every product form.
            let mut product = Product::ZERO;
            multiply(&mut product, &a_hat, &b_scaled);
            multiply_accumulate(&mut product, &a_hat, &b_scaled);
            multiply_subtract(&mut product, &a_hat, &c_scaled);
            let product = inverse_ntt(&mut product);
            let (ab, ac) = (negacyclic_product(&a, &b), negacyclic_product(&a, &c));
            for (i, &got) in product.iter().enumerate() {
                let want = (2 * ab[i] - ac[i]).rem_euclid(Q64);
                assert_eq!(i64::from(got % QU), want, "coefficient {i}");
            }
        }
    }

    #[test]
    fn scale_multiplies_by_2_to_the_32_over_256() {
        let a = [0, 1, QU - 1, 18 * QU - 1, u32::MAX];
        let mut padded = [0u32; N];
        padded[..a.len()].copy_from_slice(&a);
        let mut out = Scaled::ZERO;
        scale(&Ntt(padded), &mut out);
        let factor = (1u128 << 32) * u128::from(pow_mod(256, Q as u32 - 2) as u64);
        for (&x, &got) in a.iter().zip(&out.0) {
            assert!(got < 2 * QU);
            let want = u128::from(x) * factor % u128::from(QU);
            assert_eq!(u128::from(got % QU), want, "{x}");
        }
    }
}
