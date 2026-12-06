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
    use subtle::ConstantTimeEq;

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

    /// `2^bits` in the limbs it needs.
    fn power_of_two(bits: usize) -> Uint {
        let mut limbs = alloc::vec![0u64; bits / 64 + 1];
        limbs[bits / 64] = 1 << (bits % 64);
        Uint::from_limbs(&limbs)
    }

    /// `2^bits - 2^middle - small` at the width of `2^bits - 1`.
    fn below_power_of_two(bits: usize, middle: Option<usize>, small: i64) -> Uint {
        let mut p = power_of_two(bits);
        if let Some(middle) = middle {
            p.sub_assign(&power_of_two(middle));
        }
        if small >= 0 {
            p.sub_assign(&Uint::from_u64(small.unsigned_abs(), 1));
        } else {
            p.add_assign(&Uint::from_u64(small.unsigned_abs(), 1));
        }
        p.resize(bits.div_ceil(64)).expect("below 2^bits")
    }

    /// Runs `f` on its own thread and returns its result, or fails once
    /// `seconds` have passed, so that a loop that never ends fails the test
    /// rather than hanging it.
    fn within<T: Send + 'static>(seconds: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || send.send(f()));
        receive
            .recv_timeout(std::time::Duration::from_secs(seconds))
            .expect("finishes before the deadline")
    }

    /// Values with whole zero limbs at the bottom, such as 2^64, 3 2^64,
    /// 2^65, p - 2^64, and 2^128 + 2^64, which a peer may send as a public
    /// key, against Euler's criterion. The primes have 3 to 20 limbs and
    /// cover each odd residue modulo 8: 2^130 - 5 is 3, 2^255 - 19 is 5,
    /// 2^224 - 2^96 + 1 is 1, and 2^521 - 1 and 2^1279 - 1 are 7.
    #[test]
    fn values_with_zero_low_limbs_match_euler() {
        let primes = [
            below_power_of_two(130, None, 5),
            below_power_of_two(255, None, 19),
            below_power_of_two(224, Some(96), -1),
            below_power_of_two(521, None, 1),
            below_power_of_two(1279, None, 1),
        ];
        let mut cases = alloc::vec::Vec::new();
        for p in &primes {
            let n = p.nlimbs();
            let mut values = alloc::vec::Vec::new();
            for k in 0..n {
                for low in [1u64, 3, 5, 7, 0x8000_0000_0000_0001] {
                    let mut limbs = alloc::vec![0u64; n];
                    limbs[k] = low;
                    values.push(Uint::from_limbs(&limbs));
                }
                for bit in [0, 1, 2, 63].map(|j| 64 * k + j) {
                    values.push(power_of_two(bit));
                }
            }
            let mut sum = power_of_two(128);
            sum.add_assign(&power_of_two(64));
            let mut below = p.clone();
            below.sub_assign(&power_of_two(64));
            values.extend([sum, below]);
            let mut half = p.clone();
            half.sub_assign(&Uint::one(1));
            let mut shifted = alloc::vec![0u64; n];
            crate::limb::shr_public(&mut shifted, half.as_limbs(), 1);
            let half = Uint::from_limbs(&shifted);
            let modulus = crate::Modulus::new(p).expect("odd");
            for value in values {
                let power = modulus.pow_vartime(&modulus.to_residue(&value.rem(p)), &half);
                let euler = if bool::from(power.ct_eq(&modulus.one())) {
                    1
                } else if bool::from(power.ct_eq(&modulus.zero())) {
                    0
                } else {
                    -1
                };
                cases.push((value, p.clone(), euler));
            }
        }
        let count = cases.len();
        let wrong = within(60, move || {
            cases
                .into_iter()
                .filter(|(value, p, euler)| value.jacobi_vartime(p) != Some(*euler))
                .count()
        });
        assert_eq!((wrong, count), (0, 370));
    }

    #[test]
    fn refuses_an_even_modulus() {
        assert_eq!(Uint::one(1).jacobi_vartime(&Uint::from_u64(10, 1)), None);
        assert_eq!(Uint::one(1).jacobi_vartime(&Uint::zero(1)), None);
    }
}
