//! Power2Round, Decompose, and the hint functions (FIPS 204 section 7.4,
//! Algorithms 35 to 40).
//!
//! Signing applies Power2Round, Decompose, and MakeHint to secret values.
//! Power2Round and Decompose take each quotient by a shift or by a
//! multiplication with a fixed-point reciprocal and multiply it back, so they
//! divide nothing and no value becomes a mask or a select. MakeHint compares
//! two high parts through `subtle`. UseHint runs only in verification, on
//! public values, and branches.

use subtle::ConstantTimeEq;

use super::params::D;
use super::poly::Q;

/// Power2Round (Algorithm 35) of r in [0, q): (r1, r0) with
/// r = r1·2^d + r0 and r0 in (−2^(d−1), 2^(d−1)].
pub(super) fn power2round(r: i32) -> (i32, i32) {
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    (r1, r - (r1 << D))
}

/// γ2, the low-order rounding range of a parameter set, with the constants
/// Decompose derives from it.
#[derive(Clone, Copy)]
pub(super) struct Gamma2 {
    gamma2: i32,
    /// (q − 1)/(2γ2): the number of high parts, and the one Decompose wraps
    /// to zero.
    wrap: i32,
    /// ⌈2^48 / (2γ2)⌉.
    reciprocal: u64,
}

/// The fixed-point position of [`Gamma2::reciprocal`].
const RECIPROCAL_SHIFT: u32 = 48;

// Decompose finds the wrap at r − r0 = q − 1 by this identity.
const _: () = assert!(Q - 1 == (1 << 23) - (1 << 13));

impl Gamma2 {
    pub(super) const fn new(gamma2: i32) -> Self {
        let alpha = 2 * gamma2 as u64;
        Self {
            gamma2,
            wrap: (Q - 1) / (2 * gamma2),
            reciprocal: (1u64 << RECIPROCAL_SHIFT).div_ceil(alpha),
        }
    }

    pub(super) fn value(self) -> i32 {
        self.gamma2
    }

    /// bitlen((q − 1)/(2γ2) − 1), the width of a w1 coefficient in
    /// w1Encode (Algorithm 28): 6 for ML-DSA-44, 4 for the others.
    pub(super) fn w1_bits(self) -> u32 {
        i32::BITS - (self.wrap - 1).leading_zeros()
    }

    /// Decompose (Algorithm 36) of r in [0, q): (r1, r0) with
    /// r ≡ r1·2γ2 + r0 mod q, r0 in (−γ2, γ2] or, where r1 wraps to zero,
    /// r0 = r − q.
    ///
    /// r0 = r mod± 2γ2 means r1 = ⌊(r + γ2 − 1) / 2γ2⌋. The numerator is
    /// below 2^24 and 2γ2 above 2^17, so multiplying by ⌈2^48 / 2γ2⌉ and
    /// shifting gives that floor exactly: the reciprocal's rounding error
    /// adds less than 2^−24 to a quotient whose fraction is at most
    /// 1 − 1/(2γ2).
    pub(super) fn decompose(self, r: i32) -> (i32, i32) {
        let numerator = (r + self.gamma2 - 1) as u64;
        let quotient = ((numerator * self.reciprocal) >> RECIPROCAL_SHIFT) as i32;
        let high = quotient * 2 * self.gamma2;
        // Algorithm 36 lines 3 to 5: if r − r0 = q − 1, then r1 is 0 and
        // r0 drops by one. high is a multiple of 2γ2 in [0, q − 1], and
        // q − 1 = 2^23 − 2^13 while the next multiple down is below
        // 2^23 − 2^13 − 2^17, so ⌊(high + 2^13) / 2^23⌋ is 1 in that case
        // and 0 otherwise.
        let wraps = (high + (1 << 13)) >> 23;
        (quotient - wraps * self.wrap, r - high - wraps)
    }

    /// HighBits (Algorithm 37) of r in [0, q).
    pub(super) fn high_bits(self, r: i32) -> i32 {
        self.decompose(r).0
    }

    /// LowBits (Algorithm 38) of r in [0, q).
    pub(super) fn low_bits(self, r: i32) -> i32 {
        self.decompose(r).1
    }

    /// MakeHint (Algorithm 39) as 1 or 0: whether HighBits(r) and
    /// HighBits(r + z) differ, given both r and r + z reduced to [0, q).
    pub(super) fn make_hint(self, r: i32, r_plus_z: i32) -> i32 {
        let differ = self.high_bits(r).ct_ne(&self.high_bits(r_plus_z));
        i32::from(differ.unwrap_u8())
    }

    /// UseHint (Algorithm 40) of r in [0, q) and a hint bit.
    #[inline]
    pub(super) fn use_hint(self, hint: bool, r: i32) -> i32 {
        let (r1, r0) = self.decompose(r);
        match (hint, r0 > 0) {
            (false, _) => r1,
            (true, true) => (r1 + 1) % self.wrap,
            (true, false) => (r1 - 1).rem_euclid(self.wrap),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_hash::{Shake128, Xof, XofReader};

    use super::{Gamma2, power2round};
    use crate::ml_dsa::poly::{Q, mod_pm_q};

    const GAMMA2_44: i32 = (Q - 1) / 88;
    const GAMMA2_65: i32 = (Q - 1) / 32;

    /// r mod± α: the representative in (−α/2, α/2] (FIPS 204 section 2.3).
    fn mod_pm(r: i32, alpha: i32) -> i32 {
        let m = r.rem_euclid(alpha);
        if m > alpha / 2 { m - alpha } else { m }
    }

    /// Decompose exactly as Algorithm 36 writes it, with division.
    fn decompose_by_definition(r: i32, gamma2: i32) -> (i32, i32) {
        let r0 = mod_pm(r, 2 * gamma2);
        if r - r0 == Q - 1 {
            (0, r0 - 1)
        } else {
            ((r - r0) / (2 * gamma2), r0)
        }
    }

    #[test]
    fn decompose_matches_algorithm_36_for_every_r_and_both_gamma2() {
        for gamma2 in [GAMMA2_44, GAMMA2_65] {
            let fast = Gamma2::new(gamma2);
            let first_mismatch =
                (0..Q).find(|&r| fast.decompose(r) != decompose_by_definition(r, gamma2));
            assert_eq!(first_mismatch, None, "gamma2 = {gamma2}");
        }
    }

    #[test]
    fn power2round_matches_algorithm_35_for_every_r() {
        let first_mismatch = (0..Q).find(|&r| {
            let r0 = mod_pm(r, 1 << 13);
            power2round(r) != ((r - r0) >> 13, r0)
        });
        assert_eq!(first_mismatch, None);
    }

    #[test]
    fn w1_bits_is_six_for_ml_dsa_44_and_four_otherwise() {
        assert_eq!(
            [
                Gamma2::new(GAMMA2_44).w1_bits(),
                Gamma2::new(GAMMA2_65).w1_bits()
            ],
            [6, 4]
        );
    }

    #[test]
    fn use_hint_wraps_the_high_part_modulo_its_range() {
        let gamma2 = Gamma2::new(GAMMA2_44);
        // r = q − 1 decomposes to (0, −1): a hint moves 0 down to 43.
        // r = 43·2γ2 + 1 decomposes to (43, 1): a hint moves 43 up to 0.
        let top = 43 * 2 * GAMMA2_44 + 1;
        assert_eq!(
            [gamma2.use_hint(true, Q - 1), gamma2.use_hint(true, top)],
            [43, 0]
        );
    }

    #[test]
    fn make_hint_is_one_exactly_when_the_high_parts_differ() {
        for gamma2 in [GAMMA2_44, GAMMA2_65] {
            let fast = Gamma2::new(gamma2);
            let shifts = [0, 1, -1, gamma2, -gamma2, 2 * gamma2 + 1, -2 * gamma2 - 1];
            // Every 997th r, and the edges of the wrap: q − γ2 − 1 has the
            // last high part, q − γ2 and q − 1 wrap to high part 0.
            let edges = [0, gamma2, gamma2 + 1, Q - gamma2 - 1, Q - gamma2, Q - 1];
            let rs = (0..Q).step_by(997).chain(edges);
            let first_mismatch = rs
                .flat_map(|r| shifts.map(|shift| (r, (r + shift).rem_euclid(Q))))
                .find(|&(r, moved)| {
                    let differ = decompose_by_definition(r, gamma2).0
                        != decompose_by_definition(moved, gamma2).0;
                    fast.make_hint(r, moved) != i32::from(differ)
                });
            assert_eq!(first_mismatch, None, "gamma2 = {gamma2}");
        }
    }

    /// C2SP CCTV's ML-DSA field-accumulated vector, which the conformance
    /// crate keeps with its source and pinned commit.
    const FIELD_ACCUMULATED: &str =
        include_str!("../../../oxi-ssl-conformance/vectors/cctv/ML-DSA-field-accumulated.kat");

    /// Appends `value` in ASCII decimal and a newline.
    fn push_decimal(out: &mut Vec<u8>, value: i32) {
        if value < 0 {
            out.push(b'-');
        }
        let mut digits = [0u8; 10];
        let mut rest = value.unsigned_abs();
        let mut start = digits.len();
        loop {
            start -= 1;
            digits[start] = b'0' + (rest % 10) as u8;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        out.extend_from_slice(&digits[start..]);
        out.push(b'\n');
    }

    /// For every r in [0, q), twelve values written as decimal lines into one
    /// SHAKE128: r mod± q and its magnitude, Power2Round's r1 and r0 mod q,
    /// then HighBits, UseHint(1, ·), LowBits, and |LowBits| for each γ2. The
    /// first 32 bytes of output are the recorded hash.
    #[test]
    fn cctv_field_accumulated_hash_matches() {
        let line = FIELD_ACCUMULATED
            .lines()
            .find_map(|line| line.strip_prefix("hash = "))
            .expect("the vector records a hash");
        let gammas = [Gamma2::new(GAMMA2_44), Gamma2::new(GAMMA2_65)];
        let mut shake = Shake128::default();
        let mut buffer = Vec::with_capacity(1 << 16);
        for r in 0..Q {
            let centered = mod_pm_q(r as u32);
            push_decimal(&mut buffer, centered);
            push_decimal(&mut buffer, centered.abs());
            let (r1, r0) = power2round(r);
            push_decimal(&mut buffer, r1);
            push_decimal(&mut buffer, r0.rem_euclid(Q));
            for gamma2 in gammas {
                let low = gamma2.low_bits(r);
                push_decimal(&mut buffer, gamma2.high_bits(r));
                push_decimal(&mut buffer, gamma2.use_hint(true, r));
                push_decimal(&mut buffer, low);
                push_decimal(&mut buffer, low.abs());
            }
            if buffer.len() > (1 << 16) - 256 {
                shake.update(&buffer);
                buffer.clear();
            }
        }
        shake.update(&buffer);
        let mut hash = [0u8; 32];
        shake.reader().read(&mut hash);
        let hex: Vec<u8> = hash
            .iter()
            .flat_map(|byte| [byte >> 4, byte & 15])
            .map(|nibble| b"0123456789abcdef"[usize::from(nibble)])
            .collect();
        assert_eq!(hex, line.as_bytes());
    }
}
