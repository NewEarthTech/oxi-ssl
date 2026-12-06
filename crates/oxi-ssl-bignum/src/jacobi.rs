//! The Jacobi symbol of public values, by the binary algorithm (Cohen, "A
//! Course in Computational Algebraic Number Theory", 1993, Algorithm 1.4.10,
//! with subtraction in place of division).
//!
//! For a prime `p` it is the Legendre symbol, Euler's criterion
//! `a^((p - 1) / 2) mod p` as 1, -1, or 0, at the cost of shifts and
//! subtractions rather than an exponentiation: for a safe prime
//! `p = 2q + 1` it says whether `a` lies in the subgroup of order `q`.

use alloc::vec::Vec;

use crate::Uint;
use crate::limb;

impl Uint {
    /// The Jacobi symbol `(self / n)` for an odd `n > 0`: 1, -1, or 0 when
    /// `self` and `n` share a factor. `None` for an even `n` or zero.
    ///
    /// Both values are public: the time depends on them.
    pub fn jacobi_vartime(&self, n: &Uint) -> Option<i8> {
        if !bool::from(n.is_odd()) {
            return None;
        }
        let width = n.nlimbs();
        let mut a: Vec<u64> = self.rem(n).as_limbs().to_vec();
        let mut m: Vec<u64> = n.as_limbs().to_vec();
        let mut shifted = alloc::vec![0u64; width];
        let mut symbol = 1i8;
        loop {
            if a.iter().all(|&word| word == 0) {
                let one = m.first() == Some(&1) && m.iter().skip(1).all(|&word| word == 0);
                return Some(if one { symbol } else { 0 });
            }
            // a = 2^k a', and (2 / m) is -1 exactly when m is 3 or 5 mod 8.
            let zeros = trailing_zeros_vartime(&a);
            if zeros > 0 {
                limb::shr_public(&mut shifted, &a, zeros);
                a.copy_from_slice(&shifted);
                if zeros % 2 == 1 && matches!(low(&m) & 7, 3 | 5) {
                    symbol = -symbol;
                }
            }
            // Quadratic reciprocity for odd a and m, then a - m, which is
            // even, in place of a mod m.
            if limb::borrow(&a, &m) == 1 {
                core::mem::swap(&mut a, &mut m);
                if low(&a) & 3 == 3 && low(&m) & 3 == 3 {
                    symbol = -symbol;
                }
            }
            limb::sub_assign(&mut a, &m);
        }
    }
}

/// The number of trailing zero bits of a nonzero public value.
fn trailing_zeros_vartime(words: &[u64]) -> usize {
    let index = words.iter().position(|&word| word != 0).unwrap_or(0);
    64 * index
        + words
            .get(index)
            .map_or(0, |word| word.trailing_zeros() as usize)
}

/// The low word.
fn low(words: &[u64]) -> u64 {
    words.first().copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use crate::Uint;

    /// The Jacobi symbol by factoring `n` and taking Euler's criterion for
    /// each prime factor.
    fn reference(a: u64, n: u64) -> i8 {
        let mut symbol = 1i8;
        let mut rest = n;
        let mut p = 3;
        while rest > 1 {
            while rest.is_multiple_of(p) {
                rest /= p;
                let power = (0..(p - 1) / 2).fold(1u64, |acc, _| acc * (a % p) % p);
                symbol *= match power {
                    0 => 0,
                    1 => 1,
                    _ => -1,
                };
            }
            p += 2;
        }
        symbol
    }

    #[test]
    fn matches_euler_for_small_odd_moduli() {
        for n in (1u64..300).step_by(2) {
            for a in 0..2 * n + 3 {
                let got = Uint::from_u64(a, 1).jacobi_vartime(&Uint::from_u64(n, 2));
                assert_eq!(got, Some(reference(a, n)), "({a} / {n})");
            }
        }
    }

    #[test]
    fn refuses_an_even_modulus() {
        assert_eq!(Uint::one(1).jacobi_vartime(&Uint::from_u64(10, 1)), None);
        assert_eq!(Uint::one(1).jacobi_vartime(&Uint::zero(1)), None);
    }
}
